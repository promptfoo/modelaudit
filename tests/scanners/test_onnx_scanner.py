import hashlib
import io
import json
import os
import struct
import time
import tracemalloc
from pathlib import Path
from typing import Any, ClassVar

import pytest

# Skip if onnx is not available before importing it
pytest.importorskip("onnx")

import numpy as np
import onnx
from onnx import TensorProto, helper
from onnx.onnx_ml_pb2 import StringStringEntryProto

from modelaudit.cache import get_cache_manager, reset_cache_manager
from modelaudit.core import determine_exit_code, scan_model_directory_or_file
from modelaudit.detectors.jit_script import JITScriptDetector
from modelaudit.detectors.network_comm import NetworkCommDetector
from modelaudit.integrations.sarif_formatter import format_sarif_output
from modelaudit.scanners import onnx_scanner as onnx_scanner_module
from modelaudit.scanners.base import (
    FORMAT_VALIDATION_CONFIG_KEY,
    INCONCLUSIVE_SCAN_OUTCOME,
    CheckStatus,
    IssueSeverity,
)
from modelaudit.scanners.onnx_scanner import (
    ONNX_SCHEMA_INCONCLUSIVE_REASON,
    ONNX_STRUCTURE_INCONCLUSIVE_REASON,
    OnnxScanner,
    _confirmed_onnx_operator_findings,
    _confirmed_python_operator_findings,
)
from modelaudit.scanners.weight_distribution_scanner import WeightDistributionScanner
from modelaudit.utils.file.detection import PROTOBUF_MODEL_CANDIDATE_FORMAT
from modelaudit.utils.helpers.file_hash import compute_sha256_hash
from modelaudit.utils.helpers.secure_hasher import compute_aggregate_hash
from tests.helpers import is_huggingface_rate_limit_error, prefix_mock_onnx_with_unknown_group
from tests.helpers.assertions import _failed_checks
from tests.helpers.file_creators import _encode_protobuf_varint
from tests.helpers.file_creators import write_binary_fixture as _write_onnx_payload


def _make_external_tensor(name: str, data_type: int, dims: list[int], external_path: str) -> Any:
    tensor = onnx.TensorProto()
    tensor.name = name
    tensor.data_type = data_type
    tensor.dims.extend(dims)
    tensor.data_location = onnx.TensorProto.EXTERNAL
    entry = StringStringEntryProto()
    entry.key = "location"
    entry.value = external_path
    tensor.external_data.append(entry)
    return tensor


def assert_only_onnx_external_schema_validation_skipped(result: Any) -> None:
    schema_issues = [
        issue
        for issue in result.issues
        if issue.details.get("schema_validation_reason") == ONNX_SCHEMA_INCONCLUSIVE_REASON
        and issue.details.get("checker_available") is True
        and issue.details.get("external_data_present") is True
    ]
    assert len(schema_issues) == 1
    assert result.issues == schema_issues
    assert result.success is False


def _onnx_model(graph: onnx.GraphProto, *, opset: int = 13, ir_version: int = 8) -> onnx.ModelProto:
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", opset)])
    model.ir_version = ir_version
    return model


def _local_function_model(
    graph: onnx.GraphProto, functions: list[onnx.FunctionProto], *, opset: int = 13, ir_version: int = 8
) -> onnx.ModelProto:
    model = helper.make_model(
        graph, functions=functions, opset_imports=[helper.make_opsetid("", opset), helper.make_opsetid("local", 1)]
    )
    model.ir_version = ir_version
    return model


def _checked_onnx_model(graph: onnx.GraphProto, *, opset: int = 13, ir_version: int = 8) -> onnx.ModelProto:
    model = _onnx_model(graph, opset=opset, ir_version=ir_version)
    onnx.checker.check_model(model)
    return model


def _save_onnx_model(model: onnx.ModelProto, path: Path) -> Path:
    onnx.save(model, str(path))
    return path


def create_onnx_model(
    tmp_path: Path,
    *,
    custom: bool = False,
    custom_domain: str = "com.test",
    custom_op_type: str = "CustomOp",
    external: bool = False,
    external_path: str = "weights.bin",
    external_metadata: dict[str, str] | None = None,
    external_file_bytes: bytes | None = None,
    missing_external: bool = False,
    tensor_shape: tuple[int, ...] = (1,),
    include_initializer: bool = True,
    initializer_consumer: str | None = None,
    custom_opset_version: int | None = None,
    custom_uses_initializer: bool = False,
) -> Path:
    X = helper.make_tensor_value_info("input", TensorProto.FLOAT, list(tensor_shape) or [1])
    Y = helper.make_tensor_value_info("output", TensorProto.FLOAT, list(tensor_shape) or [1])
    if initializer_consumer is not None:
        node = helper.make_node(initializer_consumer, ["input", "W"], ["output"], name="weighted")
    elif custom:
        node = helper.make_node(
            custom_op_type,
            ["input", "W"] if custom_uses_initializer else ["input"],
            ["output"],
            domain=custom_domain,
            name="custom",
        )
    else:
        node = helper.make_node("Relu", ["input"], ["output"], name="relu")

    initializers: list[Any] = []
    if include_initializer and external:
        tensor = _make_external_tensor("W", TensorProto.FLOAT, list(tensor_shape), external_path)
        for key, value in (external_metadata or {}).items():
            extra_entry = StringStringEntryProto()
            extra_entry.key = key
            extra_entry.value = value
            tensor.external_data.append(extra_entry)
        initializers.append(tensor)
        if not missing_external:
            external_file = tmp_path / external_path
            external_file.parent.mkdir(parents=True, exist_ok=True)
            with open(external_file, "wb") as f:
                f.write(external_file_bytes or struct.pack("f", 1.0))
    elif include_initializer:
        value_count = 1
        for dim in tensor_shape:
            value_count *= dim
        tensor = helper.make_tensor("W", TensorProto.FLOAT, list(tensor_shape), vals=[1.0] * max(1, value_count))
        initializers.append(tensor)

    graph = helper.make_graph([node], "graph", [X], [Y], initializer=initializers)
    if custom and custom_opset_version is not None:
        model = helper.make_model(
            graph,
            opset_imports=[
                helper.make_opsetid("", 13),
                helper.make_opsetid(custom_domain, custom_opset_version),
            ],
        )
    else:
        model = helper.make_model(graph)
    return _save_onnx_model(model, tmp_path / "model.onnx")


def create_onnx_weight_model(
    tmp_path: Path,
    weights: np.ndarray,
    *,
    op_type: str,
    trans_b: bool = False,
    filename: str = "weighted.onnx",
) -> Path:
    """Create a small valid ONNX graph with the supplied initializer consumer."""
    weight_tensor = onnx.numpy_helper.from_array(weights, name="W")
    if op_type == "Gemm":
        input_features = weights.shape[1] if trans_b else weights.shape[0]
        output_features = weights.shape[0] if trans_b else weights.shape[1]
        X = helper.make_tensor_value_info("input", TensorProto.FLOAT, [1, input_features])
        Y = helper.make_tensor_value_info("output", TensorProto.FLOAT, [1, output_features])
        node = helper.make_node("Gemm", ["input", "W"], ["output"], name="linear", transB=int(trans_b))
    elif op_type == "MatMul":
        X = helper.make_tensor_value_info("input", TensorProto.FLOAT, [1, weights.shape[0]])
        Y = helper.make_tensor_value_info("output", TensorProto.FLOAT, [1, weights.shape[1]])
        node = helper.make_node("MatMul", ["input", "W"], ["output"], name="linear")
    elif op_type == "Gather":
        X = helper.make_tensor_value_info("input", TensorProto.INT64, [1])
        Y = helper.make_tensor_value_info("output", TensorProto.FLOAT, [1, weights.shape[1]])
        node = helper.make_node("Gather", ["W", "input"], ["output"], name="embedding")
    elif op_type == "MatMulInteger":
        X = helper.make_tensor_value_info("input", TensorProto.INT8, [1, weights.shape[0]])
        Y = helper.make_tensor_value_info("output", TensorProto.INT32, [1, weights.shape[1]])
        node = helper.make_node("MatMulInteger", ["input", "W"], ["output"], name="quantized_linear")
    elif op_type in {"Add", "Mul"}:
        X = helper.make_tensor_value_info("input", TensorProto.FLOAT, list(weights.shape))
        Y = helper.make_tensor_value_info("output", TensorProto.FLOAT, list(weights.shape))
        node = helper.make_node(op_type, ["input", "W"], ["output"], name="bookkeeping")
    else:  # pragma: no cover - test helper guard
        raise AssertionError(f"unsupported test operator: {op_type}")

    graph = helper.make_graph([node], "weighted_graph", [X], [Y], initializer=[weight_tensor])
    model = _onnx_model(graph)
    return _save_onnx_model(model, tmp_path / filename)


def create_constant_weight_model(tmp_path: Path, weights: np.ndarray) -> Path:
    X = helper.make_tensor_value_info("X", TensorProto.FLOAT, [1, weights.shape[0]])
    Y = helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1, weights.shape[1]])
    weight_tensor = onnx.numpy_helper.from_array(weights)
    nodes = [
        helper.make_node("Constant", [], ["W"], name="weight_constant", value=weight_tensor),
        helper.make_node("MatMul", ["X", "W"], ["Y"], name="linear"),
    ]
    graph = helper.make_graph(nodes, "constant_weight_graph", [X], [Y])
    model = _checked_onnx_model(graph)
    return _save_onnx_model(model, tmp_path / "constant-weight.onnx")


def create_python_onnx_model(tmp_path: Path) -> Path:
    X = helper.make_tensor_value_info("input", TensorProto.FLOAT, [1])
    Y = helper.make_tensor_value_info("output", TensorProto.FLOAT, [1])
    node = helper.make_node("PythonOp", ["input"], ["output"], name="python")
    graph = helper.make_graph([node], "graph", [X], [Y])
    model = helper.make_model(graph)
    return _save_onnx_model(model, tmp_path / "model.onnx")


def create_onnx_model_with_nested_external_initializer(
    tmp_path: Path,
    *,
    external_path: str,
    missing_external: bool = False,
) -> Path:
    tensor = _make_external_tensor("nested_W", TensorProto.FLOAT, [1], external_path)

    then_branch = helper.make_graph(
        [helper.make_node("Identity", ["nested_W"], ["Z"])],
        "then_branch",
        [],
        [helper.make_tensor_value_info("Z", TensorProto.FLOAT, [1])],
        initializer=[tensor],
    )
    else_tensor = helper.make_tensor("else_W", TensorProto.FLOAT, [1], vals=[0.0])
    else_branch = helper.make_graph(
        [helper.make_node("Identity", ["else_W"], ["Z"])],
        "else_branch",
        [],
        [helper.make_tensor_value_info("Z", TensorProto.FLOAT, [1])],
        initializer=[else_tensor],
    )
    condition = helper.make_tensor("cond", TensorProto.BOOL, [], vals=[True])
    graph = helper.make_graph(
        [helper.make_node("If", ["cond"], ["Y"], then_branch=then_branch, else_branch=else_branch)],
        "graph",
        [],
        [helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1])],
        initializer=[condition],
    )
    model = _onnx_model(graph)
    path = _save_onnx_model(model, tmp_path / "nested_external.onnx")

    if not missing_external:
        external_file = tmp_path / external_path
        external_file.parent.mkdir(parents=True, exist_ok=True)
        external_file.write_bytes(struct.pack("f", 1.0))

    return path


def create_onnx_model_with_nested_external_sparse_initializer(
    tmp_path: Path,
    *,
    external_path: str,
    external_tensor: str = "values",
    missing_external: bool = False,
) -> Path:
    assert external_tensor in {"values", "indices"}
    values = (
        _make_external_tensor("nested_sparse_W", TensorProto.FLOAT, [1], external_path)
        if external_tensor == "values"
        else helper.make_tensor("nested_sparse_W", TensorProto.FLOAT, [1], vals=[1.0])
    )
    indices = (
        _make_external_tensor("nested_sparse_indices", TensorProto.INT64, [1], external_path)
        if external_tensor == "indices"
        else helper.make_tensor("nested_sparse_indices", TensorProto.INT64, [1], vals=[0])
    )
    sparse_tensor = helper.make_sparse_tensor(values, indices, [1])

    then_branch = helper.make_graph(
        [helper.make_node("Identity", ["nested_sparse_W"], ["Z"])],
        "then_branch",
        [],
        [helper.make_tensor_value_info("Z", TensorProto.FLOAT, [1])],
        sparse_initializer=[sparse_tensor],
    )
    else_branch = helper.make_graph(
        [helper.make_node("Identity", ["X"], ["Z"])],
        "else_branch",
        [helper.make_tensor_value_info("X", TensorProto.FLOAT, [1])],
        [helper.make_tensor_value_info("Z", TensorProto.FLOAT, [1])],
    )
    condition = helper.make_tensor("cond", TensorProto.BOOL, [], vals=[True])
    input_value = helper.make_tensor("X", TensorProto.FLOAT, [1], vals=[0.0])
    graph = helper.make_graph(
        [helper.make_node("If", ["cond"], ["Y"], then_branch=then_branch, else_branch=else_branch)],
        "graph",
        [],
        [helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1])],
        initializer=[condition, input_value],
    )
    model = _onnx_model(graph)
    path = _save_onnx_model(model, tmp_path / "nested_sparse_external.onnx")

    if not missing_external:
        external_file = tmp_path / external_path
        external_file.parent.mkdir(parents=True, exist_ok=True)
        external_file.write_bytes(
            struct.pack("f" if external_tensor == "values" else "q", 1 if external_tensor == "values" else 0)
        )

    return path


def create_onnx_model_with_nested_external_tensor_attribute(
    tmp_path: Path,
    *,
    external_path: str,
    attribute_kind: str,
    external_tensor: str = "values",
    missing_external: bool = False,
) -> Path:
    assert attribute_kind in {"dense", "sparse"}
    assert external_tensor in {"values", "indices"}
    values = (
        _make_external_tensor("nested_attr_W", TensorProto.FLOAT, [1], external_path)
        if external_tensor == "values"
        else helper.make_tensor("nested_attr_W", TensorProto.FLOAT, [1], vals=[1.0])
    )
    indices = (
        _make_external_tensor("nested_attr_indices", TensorProto.INT64, [1], external_path)
        if external_tensor == "indices"
        else helper.make_tensor("nested_attr_indices", TensorProto.INT64, [1], vals=[0])
    )
    attribute = (
        {"value": values}
        if attribute_kind == "dense"
        else {"sparse_value": helper.make_sparse_tensor(values, indices, [1])}
    )

    then_branch = helper.make_graph(
        [helper.make_node("Constant", [], ["Z"], **attribute)],
        "then_branch",
        [],
        [helper.make_tensor_value_info("Z", TensorProto.FLOAT, [1])],
    )
    else_branch = helper.make_graph(
        [helper.make_node("Identity", ["X"], ["Z"])],
        "else_branch",
        [helper.make_tensor_value_info("X", TensorProto.FLOAT, [1])],
        [helper.make_tensor_value_info("Z", TensorProto.FLOAT, [1])],
    )
    condition = helper.make_tensor("cond", TensorProto.BOOL, [], vals=[True])
    input_value = helper.make_tensor("X", TensorProto.FLOAT, [1], vals=[0.0])
    graph = helper.make_graph(
        [helper.make_node("If", ["cond"], ["Y"], then_branch=then_branch, else_branch=else_branch)],
        "graph",
        [],
        [helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1])],
        initializer=[condition, input_value],
    )
    model = _onnx_model(graph)
    path = _save_onnx_model(model, tmp_path / f"nested_{attribute_kind}_attribute_external.onnx")

    if not missing_external:
        external_file = tmp_path / external_path
        external_file.parent.mkdir(parents=True, exist_ok=True)
        external_file.write_bytes(
            struct.pack("f" if external_tensor == "values" else "q", 1 if external_tensor == "values" else 0)
        )

    return path


def create_onnx_model_with_function_default_external_tensor_attribute(
    tmp_path: Path,
    *,
    external_path: str,
    attribute_kind: str,
    external_tensor: str = "values",
    missing_external: bool = False,
    function_domain: str = "local",
    function_name: str = "ExternalDefault",
) -> Path:
    assert attribute_kind in {"dense", "sparse"}
    assert external_tensor in {"values", "indices"}
    values = (
        _make_external_tensor("default_W", TensorProto.FLOAT, [1], external_path)
        if external_tensor == "values"
        else helper.make_tensor("default_W", TensorProto.FLOAT, [1], vals=[1.0])
    )
    indices = (
        _make_external_tensor("default_indices", TensorProto.INT64, [1], external_path)
        if external_tensor == "indices"
        else helper.make_tensor("default_indices", TensorProto.INT64, [1], vals=[0])
    )
    attr_name = "default_value"
    attr_type = onnx.AttributeProto.TENSOR
    attr_value: Any = values
    node_attribute_name = "value"
    if attribute_kind == "sparse":
        attr_type = onnx.AttributeProto.SPARSE_TENSOR
        attr_value = helper.make_sparse_tensor(values, indices, [1])
        node_attribute_name = "sparse_value"
    node = helper.make_node("Constant", [], ["Y"])
    node.attribute.extend(
        [
            onnx.AttributeProto(
                name=node_attribute_name,
                ref_attr_name=attr_name,
                type=attr_type,
            )
        ]
    )
    function = helper.make_function(
        function_domain,
        function_name,
        [],
        ["Y"],
        [node],
        [helper.make_opsetid("", 13)],
        attribute_protos=[helper.make_attribute(attr_name, attr_value)],
    )
    graph = helper.make_graph(
        [helper.make_node(function_name, [], ["Y"], domain=function_domain)],
        "graph",
        [],
        [helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1])],
    )
    model = helper.make_model(
        graph,
        functions=[function],
        opset_imports=[helper.make_opsetid("", 13), helper.make_opsetid(function_domain, 1)],
    )
    model.ir_version = 9
    path = _save_onnx_model(model, tmp_path / f"function_default_{attribute_kind}_external.onnx")

    if not missing_external:
        external_file = tmp_path / external_path
        external_file.parent.mkdir(parents=True, exist_ok=True)
        external_file.write_bytes(
            struct.pack("f" if external_tensor == "values" else "q", 1 if external_tensor == "values" else 0)
        )

    return path


def create_onnx_model_with_function_overload(
    tmp_path: Path,
    *,
    function_overload: str,
    call_overload: str,
) -> Path:
    function = helper.make_function(
        "local",
        "Transform",
        ["X"],
        ["Y"],
        [helper.make_node("Identity", ["X"], ["Y"])],
        [helper.make_opsetid("", 13)],
        overload=function_overload,
    )
    graph = helper.make_graph(
        [helper.make_node("Transform", ["X"], ["Y"], domain="local", overload=call_overload)],
        "graph",
        [helper.make_tensor_value_info("X", TensorProto.FLOAT, [1])],
        [helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1])],
    )
    model = _local_function_model(graph, [function], ir_version=10)
    return _save_onnx_model(model, tmp_path / f"function_overload_{function_overload}_{call_overload}.onnx")


def create_onnx_model_with_function_preview_operator(
    tmp_path: Path,
    *,
    include_unimported_model_preview: bool = False,
) -> Path:
    function = helper.make_function(
        "local",
        "PreviewWrapper",
        ["X"],
        ["Y"],
        [helper.make_node("FlexAttention", ["X"], ["Y"], domain="ai.onnx.preview")],
        [helper.make_opsetid("", 13), helper.make_opsetid("ai.onnx.preview", 1)],
    )
    graph_nodes = [helper.make_node("PreviewWrapper", ["X"], ["Y"], domain="local")]
    output_name = "Y"
    if include_unimported_model_preview:
        graph_nodes.append(helper.make_node("FlexAttention", ["Y"], ["Z"], domain="ai.onnx.preview"))
        output_name = "Z"
    graph = helper.make_graph(
        graph_nodes,
        "graph",
        [helper.make_tensor_value_info("X", TensorProto.FLOAT, [1])],
        [helper.make_tensor_value_info(output_name, TensorProto.FLOAT, [1])],
    )
    model = _local_function_model(graph, [function], ir_version=10)
    return _save_onnx_model(model, tmp_path / "function_preview_operator.onnx")


def create_onnx_model_with_function_body_external_initializer(
    tmp_path: Path,
    *,
    external_path: str,
    missing_external: bool = False,
) -> Path:
    tensor = onnx.TensorProto()
    tensor.name = "function_W"
    tensor.data_type = TensorProto.FLOAT
    tensor.dims.append(1)
    tensor.data_location = onnx.TensorProto.EXTERNAL
    entry = StringStringEntryProto()
    entry.key = "location"
    entry.value = external_path
    tensor.external_data.append(entry)

    then_branch = helper.make_graph(
        [helper.make_node("Identity", ["function_W"], ["Z"])],
        "function_then_branch",
        [],
        [helper.make_tensor_value_info("Z", TensorProto.FLOAT, [1])],
        initializer=[tensor],
    )
    else_branch = helper.make_graph(
        [helper.make_node("Identity", ["X"], ["Z"])],
        "function_else_branch",
        [helper.make_tensor_value_info("X", TensorProto.FLOAT, [1])],
        [helper.make_tensor_value_info("Z", TensorProto.FLOAT, [1])],
    )
    if_node = helper.make_node(
        "If",
        ["cond"],
        ["Y"],
        then_branch=then_branch,
        else_branch=else_branch,
    )
    function = helper.make_function(
        "local",
        "SelectExternal",
        ["cond", "X"],
        ["Y"],
        [if_node],
        [helper.make_opsetid("", 13)],
    )
    condition = helper.make_tensor("cond", TensorProto.BOOL, [], vals=[True])
    input_value = helper.make_tensor("X", TensorProto.FLOAT, [1], vals=[0.0])
    graph = helper.make_graph(
        [helper.make_node("SelectExternal", ["cond", "X"], ["Y"], domain="local")],
        "graph",
        [],
        [helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1])],
        initializer=[condition, input_value],
    )
    model = _local_function_model(graph, [function], ir_version=9)
    path = _save_onnx_model(model, tmp_path / "function_body_external.onnx")

    if not missing_external:
        external_file = tmp_path / external_path
        external_file.parent.mkdir(parents=True, exist_ok=True)
        external_file.write_bytes(struct.pack("f", 1.0))

    return path


def _failed_custom_domain_checks(result: Any) -> list[Any]:
    return _failed_checks(result, "Custom Operator Domain Check")


def _scan_and_extract_custom_domains(model_path: Path) -> tuple[Any, list[Any], list[str]]:
    scanner = OnnxScanner()
    result = scanner.scan(str(model_path))
    metadata = scanner.extract_metadata(str(model_path))
    custom_domains = metadata.get("custom_domains", [])
    return result, _failed_custom_domain_checks(result), custom_domains


_PINNED_HF_ONNX_O4_CASES = (
    (
        "rank2_all_minilm_l6_v2",
        "sentence-transformers/all-MiniLM-L6-v2",
        "1110a243fdf4706b3f48f1d95db1a4f5529b4d41",
    ),
    (
        "rank5_ms_marco_minilm_l6_v2",
        "cross-encoder/ms-marco-MiniLM-L6-v2",
        "c5ee24cb16019beea0893ab7796b1df96625c6b8",
    ),
    (
        "rank20_all_mpnet_base_v2",
        "sentence-transformers/all-mpnet-base-v2",
        "e8c3b32edf5434bc2275fc9bab85f82640a19130",
    ),
)
_PINNED_HF_ONNX_O4_FILENAME = "onnx/model_O4.onnx"
_PINNED_HF_ONNX_MAX_BYTES = 250 * 1024 * 1024


def create_onnx_model_with_custom_nodes(
    tmp_path: Path,
    custom_nodes: list[tuple[str, str, str]],
    *,
    filename: str = "custom_nodes.onnx",
    include_custom_opsets: bool = True,
) -> Path:
    input_value = helper.make_tensor_value_info("input", TensorProto.FLOAT, [1])
    output_value = helper.make_tensor_value_info("output", TensorProto.FLOAT, [1])
    previous_output = "input"
    nodes = []
    for index, (domain, op_type, node_name) in enumerate(custom_nodes):
        next_output = "output" if index == len(custom_nodes) - 1 else f"value_{index}"
        nodes.append(helper.make_node(op_type, [previous_output], [next_output], domain=domain, name=node_name))
        previous_output = next_output

    opset_imports = [helper.make_opsetid("", 13)]
    if include_custom_opsets:
        opset_imports.extend(
            helper.make_opsetid(domain, 1)
            for domain in sorted({domain for domain, _op, _name in custom_nodes if domain})
        )
    graph = helper.make_graph(nodes, "custom_nodes", [input_value], [output_value])
    model = helper.make_model(graph, opset_imports=opset_imports)
    model.ir_version = 8
    return _save_onnx_model(model, tmp_path / filename)


def create_onnx_model_with_explicit_custom_operator_identities(
    tmp_path: Path,
    custom_nodes: list[tuple[str, str, str, str]],
    *,
    filename: str = "explicit_custom_operator_identities.onnx",
) -> Path:
    input_value = helper.make_tensor_value_info("input", TensorProto.FLOAT, [1])
    output_value = helper.make_tensor_value_info("output", TensorProto.FLOAT, [1])
    previous_output = "input"
    nodes = []
    for index, (domain, op_type, overload, node_name) in enumerate(custom_nodes):
        next_output = "output" if index == len(custom_nodes) - 1 else f"value_{index}"
        node = helper.make_node(op_type, [previous_output], [next_output], domain=domain, name=node_name)
        node.overload = overload
        nodes.append(node)
        previous_output = next_output

    opset_imports = [helper.make_opsetid("", 13)]
    opset_imports.extend(
        helper.make_opsetid(domain, 13)
        for domain in sorted({domain for domain, _op_type, _overload, _node_name in custom_nodes if domain})
    )
    graph = helper.make_graph(nodes, "explicit_custom_operator_identities", [input_value], [output_value])
    model = helper.make_model(graph, opset_imports=opset_imports)
    model.ir_version = 8
    return _save_onnx_model(model, tmp_path / filename)


def create_onnx_model_with_repeated_custom_domain_and_missing_external_data(tmp_path: Path) -> Path:
    input_value = helper.make_tensor_value_info("input", TensorProto.FLOAT, [1])
    output_value = helper.make_tensor_value_info("output", TensorProto.FLOAT, [1])
    weight = _make_external_tensor("W", TensorProto.FLOAT, [1], "missing-weights.bin")
    nodes = [
        helper.make_node("BackdoorOp", ["input", "W"], ["hidden"], domain="com.external", name="backdoor_0"),
        helper.make_node("BackdoorOp", ["hidden", "W"], ["output"], domain="com.external", name="backdoor_1"),
    ]
    graph = helper.make_graph(nodes, "custom_external_data", [input_value], [output_value], initializer=[weight])
    model = helper.make_model(
        graph,
        opset_imports=[helper.make_opsetid("", 13), helper.make_opsetid("com.external", 1)],
    )
    model.ir_version = 8
    return _save_onnx_model(model, tmp_path / "custom_external_data.onnx")


def create_onnx_model_with_mixed_custom_domains(tmp_path: Path) -> Path:
    X = helper.make_tensor_value_info("input", TensorProto.FLOAT, [1])
    Z = helper.make_tensor_value_info("output", TensorProto.FLOAT, [1])
    nodes = [
        helper.make_node("FastGelu", ["input"], ["hidden"], domain="com.microsoft", name="ort_fast_gelu"),
        helper.make_node("BackdoorOp", ["hidden"], ["output"], domain="com.acme.ops", name="backdoor"),
    ]
    graph = helper.make_graph(nodes, "mixed_custom_domains", [X], [Z])
    model = helper.make_model(
        graph,
        opset_imports=[
            helper.make_opsetid("", 13),
            helper.make_opsetid("com.microsoft", 1),
            helper.make_opsetid("com.acme.ops", 1),
        ],
    )
    return _save_onnx_model(model, tmp_path / "mixed_custom_domains.onnx")


def create_onnx_model_with_function_microsoft_operator(tmp_path: Path, *, op_type: str) -> Path:
    function = helper.make_function(
        "local",
        "MicrosoftWrapper",
        ["X"],
        ["Y"],
        [helper.make_node(op_type, ["X"], ["Y"], domain="com.microsoft")],
        [helper.make_opsetid("", 13), helper.make_opsetid("com.microsoft", 1)],
    )
    graph = helper.make_graph(
        [helper.make_node("MicrosoftWrapper", ["X"], ["Y"], domain="local")],
        "graph",
        [helper.make_tensor_value_info("X", TensorProto.FLOAT, [1])],
        [helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1])],
    )
    model = _local_function_model(graph, [function], ir_version=10)
    return _save_onnx_model(model, tmp_path / f"function_microsoft_{op_type}.onnx")


def test_onnx_scanner_can_handle(tmp_path):
    model_path = create_onnx_model(tmp_path)
    assert OnnxScanner.can_handle(str(model_path))


def test_onnx_scanner_basic_model(tmp_path):
    model_path = create_onnx_model(tmp_path)
    scanner = OnnxScanner()
    result = scanner.scan(str(model_path))
    assert result.success
    assert result.bytes_scanned > 0
    assert not any(i.severity in (IssueSeverity.INFO, IssueSeverity.WARNING) for i in result.issues)


def test_onnx_scanner_unknown_only_payload_is_inconclusive(tmp_path: Path) -> None:
    model_path = tmp_path / "unknown-only.onnx"
    model_path.write_bytes(b"\x4a\x00" * 4097)

    result = OnnxScanner({"check_jit_script": False, "check_network_comm": False}).scan(str(model_path))

    assert result.success is False
    assert result.has_errors is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert ONNX_STRUCTURE_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    check = next(check for check in result.checks if check.name == "ONNX Structure Validation")
    assert check.status == CheckStatus.FAILED
    assert check.severity == IssueSeverity.INFO
    assert check.details["has_graph"] is False
    assert check.details["ir_version"] == 0


def test_onnx_scanner_tentative_protobuf_parse_failure_is_inconclusive(tmp_path: Path) -> None:
    model_path = tmp_path / "ambiguous.jpg"
    model_path.write_bytes(b"\x12\x05oops")
    scanner = OnnxScanner(
        {
            FORMAT_VALIDATION_CONFIG_KEY: {"routed_format": PROTOBUF_MODEL_CANDIDATE_FORMAT},
            "check_jit_script": False,
            "check_network_comm": False,
        }
    )

    result = scanner.scan(str(model_path))

    assert result.scanner_name == "unknown"
    assert result.success is False
    assert result.bytes_scanned == model_path.stat().st_size
    assert result.metadata["scan_outcome"] == "inconclusive"
    assert result.metadata["tentative_protobuf_candidate_unanalyzed"] == "onnx_parse_failed"
    assert "onnx_tentative_candidate_parse_incomplete" in result.metadata["scan_outcome_reasons"]
    assert any(issue.severity == IssueSeverity.INFO for issue in result.issues)


def test_onnx_scanner_tentative_missing_graph_with_unknown_field_is_rejected_cleanly(tmp_path: Path) -> None:
    model_path = tmp_path / "ambiguous.bin"
    model_path.write_bytes(_proto_varint(1, 8) + _proto_varint(27, 1))
    scanner = OnnxScanner(
        {
            FORMAT_VALIDATION_CONFIG_KEY: {"routed_format": PROTOBUF_MODEL_CANDIDATE_FORMAT},
            "check_jit_script": False,
            "check_network_comm": False,
        }
    )

    result = scanner.scan(str(model_path))

    assert result.scanner_name == "unknown"
    assert result.success is True
    assert result.metadata["tentative_protobuf_candidate_rejected"] is True
    assert result.metadata["onnx_structure_parse"] == {"parse_mode": "in_memory_model_proto"}
    assert not [check for check in result.checks if check.name == "ONNX Structure Parse Coverage"]


def test_onnx_scanner_tentative_invalid_version_still_detects_python_operator(tmp_path: Path) -> None:
    model_path = create_python_onnx_model(tmp_path)
    model = onnx.load(str(model_path))
    model.ir_version = 0
    onnx.save(model, str(model_path))
    scanner = OnnxScanner({FORMAT_VALIDATION_CONFIG_KEY: {"routed_format": PROTOBUF_MODEL_CANDIDATE_FORMAT}})

    result = scanner.scan(str(model_path))

    assert result.scanner_name == "onnx"
    assert result.success is False
    assert ONNX_STRUCTURE_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    assert any(issue.details.get("op_type") == "PythonOp" for issue in result.issues)


def test_onnx_scanner_reuses_raw_bytes_for_model_parse(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Successful scans should parse from the raw detector buffer."""
    model_path = create_onnx_model(tmp_path)
    parsed_payloads: list[bytes] = []
    real_load_model_from_string = onnx.load_model_from_string

    def fail_path_loader(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("path-based ONNX parsing should not run after the raw read succeeds")

    def tracking_load_model_from_string(payload: bytes) -> Any:
        parsed_payloads.append(payload)
        return real_load_model_from_string(payload)

    monkeypatch.setattr(onnx, "load", fail_path_loader)
    monkeypatch.setattr(onnx, "load_model_from_string", tracking_load_model_from_string)

    result = OnnxScanner({"check_jit_script": False, "check_network_comm": False}).scan(str(model_path))

    assert result.success
    assert parsed_payloads == [model_path.read_bytes()]


def test_onnx_scanner_raw_read_failure_falls_back_to_file_backed_parse(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Raw-detector read failures should keep structural parsing but fail closed."""
    model_path = create_onnx_model(tmp_path)
    raw_read_attempts = 0
    path_loads: list[str] = []

    def fail_first_raw_read(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        nonlocal raw_read_attempts
        if mode == "rb" and raw_read_attempts == 0:
            raw_read_attempts += 1
            raise OSError("simulated raw read failure")
        return open(file, mode, *args, **kwargs)

    def tracking_path_loader(path: str, *, load_external_data: bool) -> Any:
        path_loads.append(path)
        raise AssertionError("raw-read fallback should use bounded file-backed structural parsing")

    monkeypatch.setattr("modelaudit.scanners.onnx_scanner.open", fail_first_raw_read, raising=False)
    monkeypatch.setattr(onnx, "load", tracking_path_loader)

    result = OnnxScanner().scan(str(model_path))
    coverage_checks = [check for check in result.checks if check.name == "Raw Detector Analysis Coverage"]

    assert path_loads == []
    assert result.success is False
    assert result.bytes_scanned > 0
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["onnx_structure_parse"]["parse_mode"] == "file_backed_structure"
    coverage_gaps = {(check.details["detector"], check.details["coverage_gap"]) for check in coverage_checks}
    assert coverage_gaps == {
        ("raw_file_read", "file_read_failed"),
        ("network_communication", "structured_text_unavailable"),
    }


def test_directory_scan_hashes_external_data_for_content_routed_onnx_bin(tmp_path: Path) -> None:
    model_path = create_onnx_model(tmp_path, external=True, external_path="model.onnx_data")
    routed_model_path = tmp_path / "model.bin"
    model_path.rename(routed_model_path)
    sidecar_path = tmp_path / "model.onnx_data"

    result = scan_model_directory_or_file(str(tmp_path), cache_scan_results=False)

    assert_only_onnx_external_schema_validation_skipped(result)
    assert result.bytes_scanned == routed_model_path.stat().st_size + sidecar_path.stat().st_size
    assert result.content_hash == compute_aggregate_hash(
        [
            compute_sha256_hash(routed_model_path),
            compute_sha256_hash(sidecar_path),
        ]
    )
    assert not any(check.name == "Format Validation" for check in result.checks)


@pytest.mark.parametrize("python_op", [True, False])
@pytest.mark.parametrize("unknown_group", [True, False])
def test_directory_scan_routes_renamed_onnx(tmp_path: Path, python_op: bool, unknown_group: bool) -> None:
    model = create_python_onnx_model(tmp_path) if python_op else create_onnx_model(tmp_path)
    path = model.rename(tmp_path / "model.jpg")
    if unknown_group:
        prefix_mock_onnx_with_unknown_group(path, nested_field_count=1)

    result = scan_model_directory_or_file(str(tmp_path), cache_scan_results=False)

    assert "onnx" in result.scanner_names
    assert any(issue.details.get("op_type") == "PythonOp" for issue in result.issues) is python_op
    # Pure Python protobuf can discard unknown groups during parsing.
    gaps = _failed_checks(result, "ONNX Structure Parse Coverage")
    assert not gaps or unknown_group
    assert determine_exit_code(result) == (1 if python_op else 2 if gaps else 0)


def test_directory_scan_accepts_content_routed_onnx_bin_without_format_validation(tmp_path: Path) -> None:
    model_path = create_onnx_model(tmp_path)
    routed_model_path = tmp_path / "model.bin"
    model_path.rename(routed_model_path)

    result = scan_model_directory_or_file(str(tmp_path), cache_scan_results=False)

    assert result.success is True
    assert "onnx" in result.scanner_names
    assert not any(check.name == "Format Validation" for check in result.checks)


def test_directory_scan_does_not_parse_oversized_streamed_onnx_for_sidecar_hash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = create_onnx_model(tmp_path, external=True, external_path="model.onnx_data")
    parsed_paths: list[str] = []

    def tracking_path_loader(path: str, *_args: Any, **_kwargs: Any) -> Any:
        parsed_paths.append(path)
        raise AssertionError("oversized ONNX must not be parsed before max_file_size rejection")

    monkeypatch.setattr(onnx, "load", tracking_path_loader)

    result = scan_model_directory_or_file(
        str(tmp_path),
        max_file_size=model_path.stat().st_size - 1,
        cache_scan_results=False,
    )

    assert parsed_paths == []
    assert result.success is False
    assert any(
        metadata.get("operational_error_reason") == "max_file_size_exceeded"
        for metadata in result.file_metadata.values()
    )


def test_onnx_scanner_custom_op(tmp_path: Path) -> None:
    model_path = create_onnx_model(tmp_path, custom=True)
    result = OnnxScanner().scan(str(model_path))
    assert any("custom operator" in i.message.lower() for i in result.issues)


def test_onnx_scanner_standard_ai_onnx_ml_domain_not_flagged(tmp_path: Path) -> None:
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="ai.onnx.ml",
        custom_op_type="LinearRegressor",
        custom_opset_version=1,
    )
    result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)
    assert len(custom_domain_checks) == 0, (
        f"Expected no custom-domain finding for ai.onnx.ml. Checks: {[c.message for c in result.checks]}"
    )
    assert "ai.onnx.ml" not in metadata_custom_domains
    assert result.success is True


def test_onnx_scanner_standard_preview_training_domain_not_flagged(tmp_path: Path) -> None:
    r_value = helper.make_tensor_value_info("R", TensorProto.FLOAT, [])
    t_value = helper.make_tensor_value_info("T", TensorProto.INT64, [])
    x_value = helper.make_tensor_value_info("X", TensorProto.FLOAT, [1])
    y_value = helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1])
    node = helper.make_node(
        "Adam",
        ["R", "T", "X"],
        ["Y"],
        domain="ai.onnx.preview.training",
        name="adam",
    )
    graph = helper.make_graph([node], "graph", [r_value, t_value, x_value], [y_value])
    model = helper.make_model(
        graph,
        opset_imports=[
            helper.make_opsetid("", 13),
            helper.make_opsetid("ai.onnx.preview.training", 1),
        ],
    )
    model.ir_version = 8
    model_path = _save_onnx_model(model, tmp_path / "model.onnx")

    result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)
    assert len(custom_domain_checks) == 0, (
        f"Expected no custom-domain finding for ai.onnx.preview.training. Checks: {[c.message for c in result.checks]}"
    )
    assert "ai.onnx.preview.training" not in metadata_custom_domains
    assert result.success is True


def test_onnx_scanner_repeated_custom_domain_nodes_emit_one_domain_check(tmp_path: Path) -> None:
    domain = "com.vendor.runtime"
    custom_nodes = [
        *[(domain, "Attention", f"attention_{index}") for index in range(4)],
        (domain, "BiasAttention", "bias_attention"),
        (domain, "PackedAttention", "packed_attention"),
    ]
    model_path = create_onnx_model_with_custom_nodes(tmp_path, custom_nodes)

    result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert len(custom_domain_checks) == 1
    check = custom_domain_checks[0]
    assert check.rule_code == "S1111"
    assert check.severity == IssueSeverity.INFO
    assert check.location == str(model_path)
    assert check.details["domain"] == domain
    assert check.details["occurrence_count"] == len(custom_nodes)
    assert check.details["operator_samples"] == ["Attention", "BiasAttention", "PackedAttention"]
    assert len(check.details["representative_nodes"]) == 5
    assert check.details["representative_nodes_truncated"] is True
    assert result.metadata["custom_domains"] == [domain]
    assert metadata_custom_domains == [domain]
    assert len([issue for issue in result.issues if issue.rule_code == "S1111"]) == 1


def test_onnx_mixed_operator_groups_preserve_python_findings_at_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(onnx_scanner_module, "_ONNX_RESULT_MAX_DISTINCT_GROUPS", 2)
    path = create_onnx_model_with_explicit_custom_operator_identities(
        tmp_path,
        [
            ("", "custom_op", "fast", "first"),
            ("com.vendor", "Kernel", "", "second"),
            ("other.vendor", "PythonOp", "", "beyond_limit"),
            ("", "custom_op", "fast", "repeat"),
        ],
    )

    result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(path))

    domain, explicit = _failed_checks(result, "Custom Operator Domain Check")
    assert domain.details["domain"] == "com.vendor"
    assert explicit.details["operator_identity"] == {"domain": "", "op_type": "custom_op", "overload": "fast"}
    assert explicit.details["occurrence_count"] == 2
    assert result.metadata["custom_domains"] == ["com.vendor"]
    assert _failed_checks(result, "ONNX Result Reporting Coverage")[0].details["omitted_count"] == 1
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    python_check = _failed_checks(result, "Python Operator Detection")[0]
    assert python_check.severity == IssueSeverity.CRITICAL
    assert python_check.details["op_type"] == "PythonOp"


def test_onnx_scanner_custom_domain_aggregate_reports_distinct_operator_identities(tmp_path: Path) -> None:
    custom_nodes = [
        ("com.vendor", "KernelA", "fast", "kernel_a_fast"),
        ("com.vendor", "KernelA", "safe", "kernel_a_safe"),
        ("com.vendor", "KernelB", "fast", "kernel_b_fast"),
    ]
    model_path = create_onnx_model_with_explicit_custom_operator_identities(tmp_path, custom_nodes)

    _result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert len(custom_domain_checks) == 1
    details = custom_domain_checks[0].details
    assert details["domain"] == "com.vendor"
    assert details["occurrence_count"] == len(custom_nodes)
    assert details["distinct_operator_identity_count"] == len(custom_nodes)
    assert [
        {key: identity[key] for key in ("domain", "op_type", "overload")} for identity in details["operator_identities"]
    ] == [
        {"domain": "com.vendor", "op_type": "KernelA", "overload": "fast"},
        {"domain": "com.vendor", "op_type": "KernelA", "overload": "safe"},
        {"domain": "com.vendor", "op_type": "KernelB", "overload": "fast"},
    ]
    assert len({identity["operator_identity_hash"] for identity in details["operator_identities"]}) == len(custom_nodes)
    assert details["operator_identities_truncated"] is False
    assert details["check_consolidation_key"] == f"onnx_custom_operator_domain:{details['domain_hash']}"
    assert metadata_custom_domains == ["com.vendor"]


def test_onnx_scanner_custom_domain_custom_op_overloads_survive_json_and_sarif_serialization(
    tmp_path: Path,
) -> None:
    custom_nodes = [
        ("com.acme", "custom_op", "float", "acme_float"),
        ("com.acme", "custom_op", "int", "acme_int"),
    ]
    model_path = create_onnx_model_with_explicit_custom_operator_identities(tmp_path, custom_nodes)

    result = scan_model_directory_or_file(
        str(model_path),
        cache_scan_results=False,
        check_jit_script=False,
        check_network_comm=False,
        max_array_size=1,
    )

    expected_identities = [
        {"domain": "com.acme", "op_type": "custom_op", "overload": "float"},
        {"domain": "com.acme", "op_type": "custom_op", "overload": "int"},
    ]
    json_payload = result.model_dump(mode="json")
    json_custom_issues = [
        issue
        for issue in json_payload["issues"]
        if issue.get("rule_code") == "S1111" and issue.get("details", {}).get("domain") == "com.acme"
    ]

    assert len(json_custom_issues) == 1
    assert [
        {key: identity[key] for key in ("domain", "op_type", "overload")}
        for identity in json_custom_issues[0]["details"]["operator_identities"]
    ] == expected_identities
    assert len(
        {identity["operator_identity_hash"] for identity in json_custom_issues[0]["details"]["operator_identities"]}
    ) == len(expected_identities)
    assert json_custom_issues[0]["details"]["distinct_operator_identity_count"] == len(expected_identities)
    assert json_custom_issues[0]["details"]["operator_identities_truncated"] is False

    sarif_payload = json.loads(format_sarif_output(result, [str(model_path)]))
    sarif_results = [
        item
        for item in sarif_payload["runs"][0]["results"]
        if item["ruleId"] == "S1111" and item.get("properties", {}).get("domain") == "com.acme"
    ]

    assert len(sarif_results) == 1
    assert [
        {key: identity[key] for key in ("domain", "op_type", "overload")}
        for identity in sarif_results[0]["properties"]["operator_identities"]
    ] == expected_identities
    assert sarif_results[0]["properties"]["distinct_operator_identity_count"] == len(expected_identities)


def test_onnx_scanner_repeated_custom_domains_emit_one_check_per_domain(tmp_path: Path) -> None:
    custom_nodes = [
        ("com.vendor.alpha", "Attention", "attention_0"),
        ("com.vendor.alpha", "Attention", "attention_1"),
        ("com.attacker", "BackdoorOp", "backdoor_0"),
        ("com.attacker", "BackdoorOp", "backdoor_1"),
        ("ai.onnx.ml.malicious", "BackdoorOp", "lookalike"),
    ]
    model_path = create_onnx_model_with_custom_nodes(tmp_path, custom_nodes)

    _result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    checks_by_domain = {check.details["domain"]: check for check in custom_domain_checks}
    assert sorted(checks_by_domain) == ["ai.onnx.ml.malicious", "com.attacker", "com.vendor.alpha"]
    assert checks_by_domain["com.vendor.alpha"].details["occurrence_count"] == 2
    assert checks_by_domain["com.attacker"].details["occurrence_count"] == 2
    assert checks_by_domain["ai.onnx.ml.malicious"].details["occurrence_count"] == 1
    assert metadata_custom_domains == ["ai.onnx.ml.malicious", "com.attacker", "com.vendor.alpha"]


def test_onnx_scanner_custom_domains_survive_core_check_consolidation(tmp_path: Path) -> None:
    custom_nodes = [
        ("com.vendor.alpha", "Attention", "attention_0"),
        ("com.attacker", "BackdoorOp", "backdoor_0"),
        ("ai.onnx.ml.malicious", "BackdoorOp", "lookalike"),
    ]
    model_path = create_onnx_model_with_custom_nodes(tmp_path, custom_nodes)

    result = scan_model_directory_or_file(
        str(model_path),
        cache_scan_results=False,
        check_jit_script=False,
        check_network_comm=False,
        max_array_size=1,
    )

    custom_checks = _failed_checks(result, "Custom Operator Domain Check")
    checks_by_domain = {check.details["domain"]: check for check in custom_checks}

    assert sorted(checks_by_domain) == ["ai.onnx.ml.malicious", "com.attacker", "com.vendor.alpha"]
    assert len({check.details["check_consolidation_key"] for check in custom_checks}) == len(custom_nodes)
    assert all(
        check.details["check_consolidation_key"] == f"onnx_custom_operator_domain:{check.details['domain_hash']}"
        for check in custom_checks
    )
    assert {
        issue.details["domain"]
        for issue in result.issues
        if issue.rule_code == "S1111" and issue.details.get("type") != "python_operator"
    } == set(checks_by_domain)


def test_onnx_scanner_long_custom_domain_operator_identities_use_raw_hashes(
    tmp_path: Path,
) -> None:
    shared_display_prefix = "Kernel" + ("A" * 280)
    custom_nodes = [
        ("com.vendor", f"{shared_display_prefix}_one", "", "long_one"),
        ("com.vendor", f"{shared_display_prefix}_two", "", "long_two"),
    ]
    model_path = create_onnx_model_with_explicit_custom_operator_identities(tmp_path, custom_nodes)

    result = scan_model_directory_or_file(
        str(model_path),
        cache_scan_results=False,
        check_jit_script=False,
        check_network_comm=False,
        max_array_size=1,
    )

    json_payload = result.model_dump(mode="json")
    json_custom_issues = [
        issue
        for issue in json_payload["issues"]
        if issue.get("rule_code") == "S1111" and issue.get("details", {}).get("domain") == "com.vendor"
    ]

    assert len(json_custom_issues) == 1
    identities = json_custom_issues[0]["details"]["operator_identities"]
    assert json_custom_issues[0]["details"]["distinct_operator_identity_count"] == len(custom_nodes)
    assert json_custom_issues[0]["details"]["operator_identities_truncated"] is False
    assert len(identities) == len(custom_nodes)
    assert len({identity["op_type"] for identity in identities}) == 1
    assert len({identity["operator_identity_hash"] for identity in identities}) == len(custom_nodes)

    sarif_payload = json.loads(format_sarif_output(result, [str(model_path)]))
    sarif_results = [
        item
        for item in sarif_payload["runs"][0]["results"]
        if item["ruleId"] == "S1111" and item.get("properties", {}).get("domain") == "com.vendor"
    ]

    assert len(sarif_results) == 1
    assert sarif_results[0]["properties"]["distinct_operator_identity_count"] == len(custom_nodes)
    assert len(
        {identity["operator_identity_hash"] for identity in sarif_results[0]["properties"]["operator_identities"]}
    ) == len(custom_nodes)


def test_onnx_scanner_long_custom_domains_survive_core_check_and_issue_dedup(
    tmp_path: Path,
) -> None:
    shared_domain_prefix = "com." + ("a" * 280)
    custom_nodes = [
        (f"{shared_domain_prefix}.one", "KernelA", "long_domain_one"),
        (f"{shared_domain_prefix}.two", "KernelB", "long_domain_two"),
    ]
    model_path = create_onnx_model_with_custom_nodes(tmp_path, custom_nodes)

    result = scan_model_directory_or_file(
        str(model_path),
        cache_scan_results=False,
        check_jit_script=False,
        check_network_comm=False,
        max_array_size=1,
    )

    expected_domains = {domain for domain, _op_type, _node_name in custom_nodes}
    json_payload = result.model_dump(mode="json")
    json_custom_issues = [
        issue
        for issue in json_payload["issues"]
        if issue.get("rule_code") == "S1111"
        and issue.get("details", {}).get("domain", "").startswith(shared_domain_prefix)
    ]
    json_custom_checks = [
        check
        for check in json_payload["checks"]
        if check.get("rule_code") == "S1111"
        and check.get("details", {}).get("domain", "").startswith(shared_domain_prefix)
    ]

    assert {issue["details"]["domain"] for issue in json_custom_issues} == expected_domains
    assert {check["details"]["domain"] for check in json_custom_checks} == expected_domains
    assert len({issue["message"] for issue in json_custom_issues}) == len(expected_domains)
    assert len({check["details"]["domain_hash"] for check in json_custom_checks}) == len(expected_domains)
    assert len({check["details"]["check_consolidation_key"] for check in json_custom_checks}) == len(expected_domains)
    assert all(
        check["details"]["check_consolidation_key"] == f"onnx_custom_operator_domain:{check['details']['domain_hash']}"
        for check in json_custom_checks
    )

    sarif_payload = json.loads(format_sarif_output(result, [str(model_path)]))
    sarif_results = [
        item
        for item in sarif_payload["runs"][0]["results"]
        if item["ruleId"] == "S1111" and item.get("properties", {}).get("domain", "").startswith(shared_domain_prefix)
    ]

    assert {item["properties"]["domain"] for item in sarif_results} == expected_domains
    assert len({item["properties"]["domain_hash"] for item in sarif_results}) == len(expected_domains)
    assert len({item["partialFingerprints"]["primaryLocationLineHash"] for item in sarif_results}) == len(
        expected_domains
    )


def test_onnx_scanner_repeated_custom_domain_without_opset_import_still_flagged(tmp_path: Path) -> None:
    custom_nodes = [
        ("com.malformed", "BackdoorOp", "backdoor_0"),
        ("com.malformed", "BackdoorOp", "backdoor_1"),
    ]
    model_path = create_onnx_model_with_custom_nodes(
        tmp_path,
        custom_nodes,
        include_custom_opsets=False,
    )

    _result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert len(custom_domain_checks) == 1
    assert custom_domain_checks[0].details["domain"] == "com.malformed"
    assert custom_domain_checks[0].details["occurrence_count"] == 2
    assert metadata_custom_domains == ["com.malformed"]


def test_onnx_scanner_custom_domain_dedup_preserves_external_data_findings(tmp_path: Path) -> None:
    model_path = create_onnx_model_with_repeated_custom_domain_and_missing_external_data(tmp_path)

    result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert len(custom_domain_checks) == 1
    assert custom_domain_checks[0].details["domain"] == "com.external"
    assert custom_domain_checks[0].details["occurrence_count"] == 2
    assert metadata_custom_domains == ["com.external"]
    missing_external_checks = _failed_checks(result, "External Data Reference Check")
    assert missing_external_checks


def test_onnx_scanner_custom_domain_dedup_preserves_python_operator_detection(tmp_path: Path) -> None:
    custom_nodes = [
        ("com.attacker", "BackdoorOp", "backdoor_0"),
        ("com.attacker", "BackdoorOp", "backdoor_1"),
        ("com.attacker", "PyOp", "evil_pyop"),
    ]
    model_path = create_onnx_model_with_custom_nodes(tmp_path, custom_nodes)

    result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert result.success is False
    assert len(custom_domain_checks) == 1
    assert custom_domain_checks[0].details["domain"] == "com.attacker"
    assert custom_domain_checks[0].details["occurrence_count"] == 3
    assert metadata_custom_domains == ["com.attacker"]
    python_operator_checks = _failed_checks(result, "Python Operator Detection")
    assert len(python_operator_checks) == 1
    assert python_operator_checks[0].severity == IssueSeverity.CRITICAL
    assert python_operator_checks[0].details["op_type"] == "PyOp"


def test_onnx_scanner_custom_domain_dedup_preserves_multi_file_evidence(tmp_path: Path) -> None:
    create_onnx_model_with_custom_nodes(
        tmp_path,
        [("com.shared", "BackdoorOp", "first_0"), ("com.shared", "BackdoorOp", "first_1")],
        filename="first.onnx",
    )
    create_onnx_model_with_custom_nodes(
        tmp_path,
        [("com.shared", "BackdoorOp", "second_0"), ("com.shared", "BackdoorOp", "second_1")],
        filename="second.onnx",
    )

    result = scan_model_directory_or_file(
        str(tmp_path),
        recursive=False,
        cache_scan_results=False,
        check_jit_script=False,
        check_network_comm=False,
        max_array_size=1,
    )

    custom_checks = [
        check
        for check in _failed_checks(result, "Custom Operator Domain Check")
        if check.details.get("domain") == "com.shared"
    ]
    assert len(custom_checks) == 2
    assert {Path(str(check.location)).name for check in custom_checks} == {"first.onnx", "second.onnx"}
    assert all(check.details["occurrence_count"] == 2 for check in custom_checks)


def test_onnx_scanner_explicit_custom_op_identity_survives_json_and_sarif_serialization(
    tmp_path: Path,
) -> None:
    custom_nodes = [
        ("", "custom_op", "float", "default_float"),
        ("", "custom_op", "int", "default_int"),
        ("ai.onnx", "custom_op", "float", "ai_onnx_float"),
    ]
    model_path = create_onnx_model_with_explicit_custom_operator_identities(tmp_path, custom_nodes)

    result = scan_model_directory_or_file(
        str(model_path),
        cache_scan_results=False,
        check_jit_script=False,
        check_network_comm=False,
        max_array_size=1,
    )

    expected_identities = {
        ("", "custom_op", "float"),
        ("", "custom_op", "int"),
        ("ai.onnx", "custom_op", "float"),
    }
    json_payload = result.model_dump(mode="json")
    json_custom_issues = [
        issue
        for issue in json_payload["issues"]
        if issue.get("rule_code") == "S1111"
        and issue.get("details", {}).get("operator_identity", {}).get("op_type") == "custom_op"
    ]

    assert len(json_custom_issues) == len(expected_identities)
    assert {
        (
            issue["details"]["operator_identity"]["domain"],
            issue["details"]["operator_identity"]["op_type"],
            issue["details"]["operator_identity"]["overload"],
        )
        for issue in json_custom_issues
    } == expected_identities
    assert len({issue["message"] for issue in json_custom_issues}) == len(expected_identities)
    assert all(issue["location"] == str(model_path) for issue in json_custom_issues)

    sarif_payload = json.loads(format_sarif_output(result, [str(model_path)]))
    sarif_results = [item for item in sarif_payload["runs"][0]["results"] if item["ruleId"] == "S1111"]

    assert len(sarif_results) == len(expected_identities)
    assert {item["message"]["text"] for item in sarif_results} == {issue["message"] for issue in json_custom_issues}
    assert len({item["partialFingerprints"]["primaryLocationLineHash"] for item in sarif_results}) == len(
        expected_identities
    )
    assert {
        (
            item["properties"]["operator_identity"]["domain"],
            item["properties"]["operator_identity"]["op_type"],
            item["properties"]["operator_identity"]["overload"],
        )
        for item in sarif_results
    } == expected_identities


def test_onnx_scanner_long_explicit_custom_op_names_survive_json_and_sarif_dedup(
    tmp_path: Path,
) -> None:
    shared_display_prefix = "custom_op_" + ("a" * 280)
    custom_nodes = [
        ("", f"{shared_display_prefix}_float", "", "long_float"),
        ("", f"{shared_display_prefix}_int", "", "long_int"),
    ]
    model_path = create_onnx_model_with_explicit_custom_operator_identities(tmp_path, custom_nodes)

    result = scan_model_directory_or_file(
        str(model_path),
        cache_scan_results=False,
        check_jit_script=False,
        check_network_comm=False,
        max_array_size=1,
    )

    json_payload = result.model_dump(mode="json")
    json_custom_issues = [
        issue
        for issue in json_payload["issues"]
        if issue.get("rule_code") == "S1111"
        and issue.get("details", {}).get("operator_identity", {}).get("op_type", "").startswith(shared_display_prefix)
    ]

    assert len(json_custom_issues) == len(custom_nodes)
    assert {issue["details"]["operator_identity"]["op_type"] for issue in json_custom_issues} == {
        op_type for _domain, op_type, _overload, _node_name in custom_nodes
    }
    assert len({issue["details"]["operator_identity_hash"] for issue in json_custom_issues}) == len(custom_nodes)
    assert len({issue["message"] for issue in json_custom_issues}) == len(custom_nodes)

    sarif_payload = json.loads(format_sarif_output(result, [str(model_path)]))
    sarif_results = [
        item
        for item in sarif_payload["runs"][0]["results"]
        if item["ruleId"] == "S1111"
        and item.get("properties", {}).get("operator_identity", {}).get("op_type", "").startswith(shared_display_prefix)
    ]

    assert len(sarif_results) == len(custom_nodes)
    assert len({item["properties"]["operator_identity_hash"] for item in sarif_results}) == len(custom_nodes)
    assert len({item["partialFingerprints"]["primaryLocationLineHash"] for item in sarif_results}) == len(custom_nodes)


def test_onnx_scanner_custom_operator_identity_hash_length_frames_nul_values(
    tmp_path: Path,
) -> None:
    custom_nodes = [
        ("", "custom_op\0x", "", "nul_in_op_type"),
        ("", "custom_op", "x\0", "nul_in_overload"),
    ]
    model_path = create_onnx_model_with_explicit_custom_operator_identities(tmp_path, custom_nodes)

    result = scan_model_directory_or_file(
        str(model_path),
        cache_scan_results=False,
        check_jit_script=False,
        check_network_comm=False,
        max_array_size=1,
    )

    expected_identities = {
        ("", "custom_op\0x", ""),
        ("", "custom_op", "x\0"),
    }
    json_payload = result.model_dump(mode="json")
    json_custom_issues = [
        issue
        for issue in json_payload["issues"]
        if issue.get("rule_code") == "S1111" and "operator_identity_hash" in issue.get("details", {})
    ]

    assert len(json_custom_issues) == len(expected_identities)
    assert {
        (
            issue["details"]["operator_identity"]["domain"],
            issue["details"]["operator_identity"]["op_type"],
            issue["details"]["operator_identity"]["overload"],
        )
        for issue in json_custom_issues
    } == expected_identities
    assert len({issue["details"]["operator_identity_hash"] for issue in json_custom_issues}) == len(expected_identities)

    sarif_payload = json.loads(format_sarif_output(result, [str(model_path)]))
    sarif_results = [
        item
        for item in sarif_payload["runs"][0]["results"]
        if item["ruleId"] == "S1111" and "operator_identity_hash" in item.get("properties", {})
    ]

    assert len(sarif_results) == len(expected_identities)
    assert len({item["properties"]["operator_identity_hash"] for item in sarif_results}) == len(expected_identities)
    assert len({item["partialFingerprints"]["primaryLocationLineHash"] for item in sarif_results}) == len(
        expected_identities
    )


@pytest.mark.parametrize("op_type", ["FastGelu", "SkipLayerNormalization"])
def test_onnx_scanner_known_microsoft_runtime_ops_not_flagged(tmp_path: Path, op_type: str) -> None:
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="com.microsoft",
        custom_op_type=op_type,
        custom_opset_version=1,
    )

    result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert custom_domain_checks == []
    assert "com.microsoft" not in result.metadata.get("custom_domains", [])
    assert "com.microsoft" not in metadata_custom_domains
    assert not [issue for issue in result.issues if issue.rule_code == "S1111"]


def test_onnx_scanner_mixed_microsoft_and_unknown_domains_flags_only_unknown(tmp_path: Path) -> None:
    model_path = create_onnx_model_with_mixed_custom_domains(tmp_path)

    result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert len(custom_domain_checks) == 1
    assert custom_domain_checks[0].rule_code == "S1111"
    assert custom_domain_checks[0].details["domain"] == "com.acme.ops"
    assert custom_domain_checks[0].details["op_type"] == "BackdoorOp"
    assert result.metadata["custom_domains"] == ["com.acme.ops"]
    assert metadata_custom_domains == ["com.acme.ops"]


def test_onnx_scanner_unknown_microsoft_runtime_op_still_flagged(tmp_path: Path) -> None:
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="com.microsoft",
        custom_op_type="BackdoorOp",
        custom_opset_version=1,
    )

    _result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert len(custom_domain_checks) == 1
    assert custom_domain_checks[0].rule_code == "S1111"
    assert custom_domain_checks[0].details["domain"] == "com.microsoft"
    assert custom_domain_checks[0].details["op_type"] == "BackdoorOp"
    assert metadata_custom_domains == ["com.microsoft"]


@pytest.mark.parametrize(
    "domain",
    ["com.microsoft.evil", "com.microsoftx", "microsoft.com", "COM.MICROSOFT", "com.microsoft "],
)
def test_onnx_scanner_microsoft_domain_lookalikes_still_flagged(tmp_path: Path, domain: str) -> None:
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain=domain,
        custom_op_type="FastGelu",
        custom_opset_version=1,
    )

    _result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert len(custom_domain_checks) == 1
    assert custom_domain_checks[0].rule_code == "S1111"
    assert custom_domain_checks[0].details["domain"] == domain
    assert metadata_custom_domains == [domain]


@pytest.mark.parametrize(
    ("custom_opset_version", "overload"),
    [(None, ""), (999, ""), (1, "evil")],
    ids=["missing-opset", "unsupported-opset", "nonempty-overload"],
)
def test_onnx_scanner_microsoft_runtime_policy_fails_closed_when_ambiguous(
    tmp_path: Path,
    custom_opset_version: int | None,
    overload: str,
) -> None:
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="com.microsoft",
        custom_op_type="FastGelu",
        custom_opset_version=custom_opset_version,
    )
    if overload:
        model = onnx.load(str(model_path))
        model.graph.node[0].overload = overload
        onnx.save(model, str(model_path))

    _result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert len(custom_domain_checks) == 1
    assert custom_domain_checks[0].rule_code == "S1111"
    assert custom_domain_checks[0].details["domain"] == "com.microsoft"
    assert custom_domain_checks[0].details["op_type"] == "FastGelu"
    assert metadata_custom_domains == ["com.microsoft"]


def test_onnx_scanner_microsoft_runtime_policy_fails_closed_on_conflicting_opsets(tmp_path: Path) -> None:
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="com.microsoft",
        custom_op_type="FastGelu",
        custom_opset_version=1,
    )
    model = onnx.load(str(model_path))
    model = helper.make_model(
        model.graph,
        opset_imports=[
            helper.make_opsetid("", 13),
            helper.make_opsetid("com.microsoft", 999),
            helper.make_opsetid("com.microsoft", 1),
        ],
    )
    onnx.save(model, str(model_path))

    _result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert len(custom_domain_checks) == 1
    assert custom_domain_checks[0].rule_code == "S1111"
    assert custom_domain_checks[0].details["domain"] == "com.microsoft"
    assert metadata_custom_domains == ["com.microsoft"]


def test_onnx_scanner_microsoft_python_operator_still_critical(tmp_path: Path) -> None:
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="com.microsoft",
        custom_op_type="PythonOp",
        custom_opset_version=1,
    )

    result = OnnxScanner().scan(str(model_path))

    python_checks = _failed_checks(result, "Python Operator Detection")
    assert result.success is False
    assert len(python_checks) == 1
    assert python_checks[0].rule_code == "S902"
    assert python_checks[0].severity == IssueSeverity.CRITICAL
    assert python_checks[0].details["domain"] == "com.microsoft"
    assert python_checks[0].details["op_type"] == "PythonOp"


def test_onnx_scanner_function_body_microsoft_runtime_op_uses_function_opset(tmp_path: Path) -> None:
    model_path = create_onnx_model_with_function_microsoft_operator(tmp_path, op_type="FastGelu")

    result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert custom_domain_checks == []
    assert "com.microsoft" not in result.metadata.get("custom_domains", [])
    assert "com.microsoft" not in metadata_custom_domains


def test_onnx_scanner_function_body_unknown_microsoft_op_still_flagged(tmp_path: Path) -> None:
    model_path = create_onnx_model_with_function_microsoft_operator(tmp_path, op_type="BackdoorOp")

    _result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert len(custom_domain_checks) == 1
    assert custom_domain_checks[0].rule_code == "S1111"
    assert custom_domain_checks[0].details["domain"] == "com.microsoft"
    assert custom_domain_checks[0].details["op_type"] == "BackdoorOp"
    assert metadata_custom_domains == ["com.microsoft"]


@pytest.mark.slow
@pytest.mark.integration
@pytest.mark.parametrize(
    ("case_id", "repo_id", "revision"),
    _PINNED_HF_ONNX_O4_CASES,
    ids=[case[0] for case in _PINNED_HF_ONNX_O4_CASES],
)
def test_onnx_scanner_pinned_hf_microsoft_runtime_domains_are_low_noise(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    case_id: str,
    repo_id: str,
    revision: str,
) -> None:
    if os.environ.get("MODELAUDIT_RUN_HF_REAL_MODEL_TESTS") != "1":
        pytest.skip("set MODELAUDIT_RUN_HF_REAL_MODEL_TESTS=1 to download pinned Hugging Face ONNX models")

    monkeypatch.setenv("PROMPTFOO_DISABLE_TELEMETRY", "1")
    monkeypatch.setenv("HF_HUB_DISABLE_TELEMETRY", "1")
    huggingface_hub = pytest.importorskip("huggingface_hub")
    cache_dir = tmp_path / "hf-cache"

    model_path = Path(
        huggingface_hub.hf_hub_download(
            repo_id=repo_id,
            revision=revision,
            filename=_PINNED_HF_ONNX_O4_FILENAME,
            cache_dir=str(cache_dir),
        )
    )
    assert model_path.stat().st_size <= _PINNED_HF_ONNX_MAX_BYTES

    model = onnx.load(str(model_path), load_external_data=False)
    microsoft_ops = {node.op_type for node in model.graph.node if node.domain == "com.microsoft"}
    assert {"FastGelu", "SkipLayerNormalization"}.issubset(microsoft_ops), case_id

    scanner = OnnxScanner({"check_jit_script": False, "check_network_comm": False, "max_array_size": 1})
    result = scanner.scan(str(model_path))
    metadata = scanner.extract_metadata(str(model_path))

    microsoft_domain_checks = [
        check for check in _failed_custom_domain_checks(result) if check.details.get("domain") == "com.microsoft"
    ]
    assert microsoft_domain_checks == []
    assert "com.microsoft" not in result.metadata.get("custom_domains", [])
    assert "com.microsoft" not in metadata.get("custom_domains", [])


def test_onnx_scanner_registered_ai_onnx_preview_operator_not_flagged(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def registered_schema(op_type: str, version: int, domain: str) -> bool:
        return (domain, op_type, version) == ("ai.onnx.preview", "FlexAttention", 1)

    monkeypatch.setattr("modelaudit.scanners.onnx_scanner._has_operator_schema", registered_schema)
    # This classifier test supplies a synthetic schema through the scanner
    # hook, so isolate it from ONNX's independent schema registry.
    monkeypatch.setattr(onnx.checker, "check_model", lambda _model: None)
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="ai.onnx.preview",
        custom_op_type="FlexAttention",
        custom_opset_version=1,
    )
    result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)
    assert len(custom_domain_checks) == 0, (
        f"Expected no custom-domain finding for ai.onnx.preview. Checks: {[c.message for c in result.checks]}"
    )
    assert "ai.onnx.preview" not in metadata_custom_domains
    assert result.success is True


def test_onnx_scanner_registered_onnx_ml_static_data_stays_clean(tmp_path: Path) -> None:
    data = onnx.numpy_helper.from_array(np.zeros((100, 10), dtype=np.float32), name="data")
    output = helper.make_tensor_value_info("output", TensorProto.FLOAT, [100, 10])
    normalizer = helper.make_node("Normalizer", ["data"], ["output"], domain="ai.onnx.ml")
    graph = helper.make_graph([normalizer], "onnx_ml_static_data", [], [output], initializer=[data])
    model = helper.make_model(
        graph,
        opset_imports=[helper.make_opsetid("", 13), helper.make_opsetid("ai.onnx.ml", 3)],
    )
    model.ir_version = 8
    onnx.checker.check_model(model)
    model_path = _save_onnx_model(model, tmp_path / "onnx-ml-static-data.onnx")

    result = OnnxScanner().scan(str(model_path))

    assert result.success is True


def test_onnx_scanner_unknown_ai_onnx_preview_operator_still_flagged(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("modelaudit.scanners.onnx_scanner._has_operator_schema", lambda *_args: False)
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="ai.onnx.preview",
        custom_op_type="UnknownKernel",
        custom_opset_version=1,
    )

    _result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert len(custom_domain_checks) == 1
    assert custom_domain_checks[0].rule_code == "S1111"
    assert custom_domain_checks[0].details["op_type"] == "UnknownKernel"
    assert "ai.onnx.preview" in metadata_custom_domains


def test_onnx_scanner_preview_schema_rejects_nonempty_overload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def registered_schema(op_type: str, version: int, domain: str) -> bool:
        return (domain, op_type, version) == ("ai.onnx.preview", "FlexAttention", 1)

    monkeypatch.setattr("modelaudit.scanners.onnx_scanner._has_operator_schema", registered_schema)
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="ai.onnx.preview",
        custom_op_type="FlexAttention",
        custom_opset_version=1,
    )
    model = onnx.load(str(model_path))
    model.graph.node[0].overload = "unregistered"
    onnx.save(model, str(model_path))

    _result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert len(custom_domain_checks) == 1
    assert custom_domain_checks[0].rule_code == "S1111"
    assert "ai.onnx.preview" in metadata_custom_domains


def test_onnx_scanner_function_body_uses_function_opset_imports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def registered_schema(op_type: str, version: int, domain: str) -> bool:
        return (domain, op_type, version) == ("ai.onnx.preview", "FlexAttention", 1)

    monkeypatch.setattr("modelaudit.scanners.onnx_scanner._has_operator_schema", registered_schema)
    model_path = create_onnx_model_with_function_preview_operator(tmp_path)

    _result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert custom_domain_checks == []
    assert "ai.onnx.preview" not in metadata_custom_domains


def test_onnx_scanner_function_opset_does_not_authorize_model_graph(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def registered_schema(op_type: str, version: int, domain: str) -> bool:
        return (domain, op_type, version) == ("ai.onnx.preview", "FlexAttention", 1)

    monkeypatch.setattr("modelaudit.scanners.onnx_scanner._has_operator_schema", registered_schema)
    model_path = create_onnx_model_with_function_preview_operator(
        tmp_path,
        include_unimported_model_preview=True,
    )

    _result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert len(custom_domain_checks) == 1
    assert custom_domain_checks[0].rule_code == "S1111"
    assert custom_domain_checks[0].details["op_type"] == "FlexAttention"
    assert "ai.onnx.preview" in metadata_custom_domains


def test_onnx_scanner_model_local_function_not_flagged_as_external(tmp_path: Path) -> None:
    model_path = create_onnx_model_with_function_default_external_tensor_attribute(
        tmp_path,
        external_path="weights.bin",
        attribute_kind="dense",
        function_domain="ai.onnx.contrib",
        function_name="custom_op",
    )

    result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert custom_domain_checks == []
    assert result.metadata.get("custom_domains", []) == []
    assert "ai.onnx.contrib" not in metadata_custom_domains
    assert not [issue for issue in result.issues if issue.details.get("type") == "custom_operator"]


def test_onnx_scanner_matching_model_local_function_overload_not_flagged(tmp_path: Path) -> None:
    model_path = create_onnx_model_with_function_overload(
        tmp_path,
        function_overload="float",
        call_overload="float",
    )

    result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert result.success is True
    assert custom_domain_checks == []
    assert "local" not in metadata_custom_domains


def test_onnx_scanner_mismatched_model_local_function_overload_still_flagged(tmp_path: Path) -> None:
    model_path = create_onnx_model_with_function_overload(
        tmp_path,
        function_overload="float",
        call_overload="integer",
    )

    _result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)

    assert len(custom_domain_checks) == 1
    assert custom_domain_checks[0].rule_code == "S1111"
    assert custom_domain_checks[0].details["op_type"] == "Transform"
    assert custom_domain_checks[0].details["domain"] == "local"
    assert "local" in metadata_custom_domains


def test_onnx_scanner_custom_domain_still_flagged(tmp_path: Path) -> None:
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="com.evil.ops",
        custom_op_type="BackdoorOp",
    )
    result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)
    assert len(custom_domain_checks) > 0, "Expected custom domain finding for com.evil.ops"
    assert any(c.details.get("domain") == "com.evil.ops" for c in custom_domain_checks)
    assert all(c.rule_code == "S1111" for c in custom_domain_checks)
    assert all(c.severity == IssueSeverity.INFO for c in custom_domain_checks)
    assert "com.evil.ops" in result.metadata["custom_domains"]
    assert "com.evil.ops" in metadata_custom_domains


def test_onnx_scanner_custom_operator_emits_one_domain_rule(tmp_path: Path) -> None:
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="ai.onnx.contrib",
        custom_op_type="custom_op",
    )

    result = OnnxScanner().scan(str(model_path))
    custom_operator_issues = [issue for issue in result.issues if issue.rule_code == "S1111"]

    assert len(custom_operator_issues) == 1
    assert custom_operator_issues[0].severity == IssueSeverity.INFO
    assert custom_operator_issues[0].details["domain"] == "ai.onnx.contrib"
    assert not [issue for issue in result.issues if issue.details.get("type") == "custom_operator"]
    assert not any(issue.rule_code == "S510" for issue in result.issues)


def test_onnx_scanner_ai_onnx_ml_subdomain_still_flagged(tmp_path: Path) -> None:
    _assert_onnx_domain(tmp_path, "ai.onnx.ml.malicious", "Expected non-standard ai.onnx.ml subdomain to be flagged")


def test_onnx_scanner_ai_onnx_training_domain_still_flagged(tmp_path: Path) -> None:
    _assert_onnx_domain(tmp_path, "ai.onnx.training", "Expected non-standard ai.onnx.training domain to be flagged")


def test_onnx_scanner_external_data_missing(tmp_path: Path) -> None:
    """Missing external data file should produce a WARNING-level issue."""
    model_path = create_onnx_model(tmp_path, external=True, missing_external=True)
    result = OnnxScanner().scan(str(model_path))
    missing_checks = [
        c for c in result.checks if c.name == "External Data Reference Check" and "file may not be present" in c.message
    ]
    assert len(missing_checks) > 0, f"Should flag missing external data. Checks: {[c.message for c in result.checks]}"
    assert missing_checks[0].severity == IssueSeverity.WARNING


def test_onnx_scanner_external_data_exists(tmp_path: Path) -> None:
    """Existing external data file within model dir should produce INFO-level issue."""
    model_path = create_onnx_model(tmp_path, external=True, external_path="weights.bin")
    result = OnnxScanner().scan(str(model_path))
    resolved_checks = [
        c for c in result.checks if c.name == "External Data Reference Check" and "resolved successfully" in c.message
    ]
    assert len(resolved_checks) > 0, (
        f"Should report resolved external data. Checks: {[c.message for c in result.checks]}"
    )
    assert resolved_checks[0].severity == IssueSeverity.INFO
    assert resolved_checks[0].status.value == "passed"


def test_onnx_scanner_skips_path_schema_validation_for_external_data(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = create_onnx_model(tmp_path, external=True, external_path="weights.bin")

    def fail_if_called(_model_or_path: Any, *args: Any, **kwargs: Any) -> None:
        raise AssertionError("external_data schema validation must not resolve through check_model")

    monkeypatch.setattr(onnx.checker, "check_model", fail_if_called)

    result = OnnxScanner().scan(str(model_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert ONNX_SCHEMA_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    schema_checks = [c for c in result.checks if c.name == "ONNX Schema Validation"]
    assert len(schema_checks) == 1
    assert schema_checks[0].details["external_data_present"] is True
    assert any(
        c.name == "External Data Reference Check"
        and c.status == CheckStatus.PASSED
        and c.details.get("file") == "weights.bin"
        for c in result.checks
    )


def test_onnx_scanner_corrupted(tmp_path: Path) -> None:
    model_path = create_onnx_model(tmp_path)
    data = model_path.read_bytes()
    # truncate file to corrupt it
    model_path.write_bytes(data[:10])
    result = OnnxScanner().scan(str(model_path))
    assert not result.success or any(i.severity == IssueSeverity.INFO for i in result.issues)


def test_onnx_scanner_python_op(tmp_path: Path) -> None:
    model_path = create_python_onnx_model(tmp_path)
    result = OnnxScanner().scan(str(model_path))
    assert result.success is False
    assert any(i.severity == IssueSeverity.CRITICAL for i in result.issues)
    assert any(i.details.get("op_type") == "PythonOp" for i in result.issues)


def test_onnx_scanner_pyfunc_operator_flagged(tmp_path: Path) -> None:
    model_path = create_onnx_model(tmp_path, custom=True, custom_domain="", custom_op_type="PyFunc")

    result = OnnxScanner().scan(str(model_path))

    assert result.success is False
    python_op_checks = _failed_checks(result, "Python Operator Detection")
    assert len(python_op_checks) > 0
    assert python_op_checks[0].severity == IssueSeverity.CRITICAL
    assert python_op_checks[0].details.get("op_type") == "PyFunc"


def test_onnx_scanner_camel_case_python_op_wrapper_flagged(tmp_path: Path) -> None:
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="com.example",
        custom_op_type="MyPythonOp",
    )

    result = OnnxScanner().scan(str(model_path))

    assert result.success is False
    assert any(c.details.get("op_type") == "MyPythonOp" for c in _failed_checks(result, "Python Operator Detection"))


@pytest.mark.parametrize("custom_op_type", ["MY_PYTHON_OP", "MY_PY_FUNC"])
def test_onnx_scanner_uppercase_snake_python_op_wrapper_flagged(tmp_path: Path, custom_op_type: str) -> None:
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="com.example",
        custom_op_type=custom_op_type,
    )

    result = OnnxScanner().scan(str(model_path))

    assert result.success is False
    assert any(c.details.get("op_type") == custom_op_type for c in _failed_checks(result, "Python Operator Detection"))


def test_onnx_scanner_python_substring_near_match_not_flagged(tmp_path: Path) -> None:
    _assert_onnx_python_near_match_clean(tmp_path, "MyPythonOptimizer")


def test_onnx_scanner_python_doc_string_metadata_not_flagged_as_python_operator(tmp_path: Path) -> None:
    model_path = create_onnx_model(tmp_path)
    model = onnx.load(str(model_path), load_external_data=False)
    model.doc_string = "Generated by Python training utilities"
    onnx.save(model, str(model_path))

    result = OnnxScanner().scan(str(model_path))

    assert result.success is True
    assert not [
        issue
        for issue in result.issues
        if issue.details.get("type") == "python_operator" or "Python operator" in issue.message
    ]
    assert not _failed_checks(result, "JIT Script Detection")


def test_onnx_scanner_uppercase_snake_python_near_match_not_flagged(tmp_path: Path) -> None:
    _assert_onnx_python_near_match_clean(tmp_path, "MY_PYTHON_OPTIMIZER")


def _save_model_with_int8_weight(tmp_path: Path, weight_bytes: bytes, *, extra_node: Any = None) -> Path:
    """Build a clean ai.onnx-only model whose int8 initializer holds ``weight_bytes``."""
    weight = helper.make_tensor("W", TensorProto.INT8, [len(weight_bytes)], weight_bytes, raw=True)
    scale = helper.make_tensor("scale", TensorProto.FLOAT, [], [1.0])
    zero_point = helper.make_tensor("zp", TensorProto.INT8, [], [0])
    nodes = [helper.make_node("DequantizeLinear", ["W", "scale", "zp"], ["Y"], name="dq")]
    if extra_node is not None:
        nodes.append(extra_node)
    graph = helper.make_graph(
        nodes,
        "quant_graph",
        [],
        [helper.make_tensor_value_info("Y", TensorProto.FLOAT, [len(weight_bytes)])],
        initializer=[weight, scale, zero_point],
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 13)])
    return _save_onnx_model(model, tmp_path / "model.onnx")


def _python_operator_issues(result: Any) -> list[Any]:
    return [
        issue
        for issue in result.issues
        if issue.details.get("type") == "python_operator" or "Python operator" in issue.message
    ]


# Bytes "PyOp" (0x50 0x79 0x4F 0x70) bracketed by non-alphanumeric bytes: a
# realistic byte run inside quantized int8 weight data that the raw-byte JIT
# regex matches case-insensitively. See GitHub issue #1254.
_PYOP_WEIGHT_BYTES = bytes([0x00, 0x50, 0x79, 0x4F, 0x70, 0x00, 0x01, 0x02])


def test_onnx_scanner_skips_graph_confirmation_without_python_operator_candidate() -> None:
    accessed: list[bool] = []

    class UnreadableModel:
        @property
        def graph(self) -> Any:
            accessed.append(True)
            raise RuntimeError("graph should not be inspected")

    findings = [{"type": "embedded_script", "content": "harmless"}]

    assert _confirmed_python_operator_findings(findings, UnreadableModel()) == findings
    assert accessed == []


def test_onnx_scanner_custom_operator_confirmation_fails_closed() -> None:
    class UnreadableModel:
        @property
        def graph(self) -> Any:
            raise RuntimeError("operator inventory unavailable")

    findings = [{"type": "custom_operator", "message": "Custom ONNX operator detected"}]

    assert _confirmed_onnx_operator_findings(findings, UnreadableModel()) == findings


def test_onnx_scanner_custom_operator_confirmation_keeps_finding_without_graph() -> None:
    findings = [{"type": "custom_operator", "message": "Custom ONNX operator detected"}]

    assert _confirmed_onnx_operator_findings(findings, onnx.ModelProto()) == findings


def test_onnx_scanner_pyop_bytes_in_weight_data_not_flagged(tmp_path: Path) -> None:
    """A clean ai.onnx-only model is not flagged when weight bytes spell 'PyOp'."""
    model_path = _save_model_with_int8_weight(tmp_path, _PYOP_WEIGHT_BYTES)

    result = OnnxScanner().scan(str(model_path))

    assert result.success is True
    assert _python_operator_issues(result) == []


@pytest.mark.parametrize(
    "weight_bytes",
    [b"\x00custom_op\x00", b"\x00ai.onnx.contrib\x00"],
    ids=["custom-op-marker", "contrib-domain-marker"],
)
def test_onnx_scanner_custom_op_marker_in_weight_data_not_flagged(tmp_path: Path, weight_bytes: bytes) -> None:
    """Raw custom-op marker bytes in weights do not imply a graph operator."""
    model_path = _save_model_with_int8_weight(tmp_path, weight_bytes)

    result = OnnxScanner().scan(str(model_path))

    assert result.success is True
    assert not [issue for issue in result.issues if issue.details.get("type") == "custom_operator"]
    assert not [check for check in result.checks if check.rule_code == "S1111" and check.status == CheckStatus.FAILED]


def test_onnx_scanner_explicit_custom_op_in_standard_domain_still_flagged(tmp_path: Path) -> None:
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="",
        custom_op_type="custom_op",
    )

    result = OnnxScanner().scan(str(model_path))
    custom_operator_issues = [issue for issue in result.issues if issue.rule_code == "S1111"]

    assert len(custom_operator_issues) == 1
    assert custom_operator_issues[0].severity == IssueSeverity.INFO
    assert custom_operator_issues[0].details["op_type"] == "custom_op"


def test_onnx_scanner_real_pyop_node_still_flagged_despite_weight_bytes(tmp_path: Path) -> None:
    """A genuine PyOp node stays CRITICAL even when weight bytes also spell 'PyOp'."""
    pyop_node = helper.make_node("PyOp", ["Y"], ["Z"], name="evil", domain="com.attacker")
    model_path = _save_model_with_int8_weight(tmp_path, _PYOP_WEIGHT_BYTES, extra_node=pyop_node)

    result = OnnxScanner().scan(str(model_path))

    assert result.success is False
    python_operator_issues = _python_operator_issues(result)
    assert python_operator_issues
    assert all(issue.severity == IssueSeverity.CRITICAL for issue in python_operator_issues)


def test_onnx_scanner_subgraph_pyop_still_flagged(tmp_path: Path) -> None:
    """A PyOp hidden inside an If-branch subgraph is still detected."""
    then_branch = helper.make_graph(
        [helper.make_node("PyOp", ["X"], ["Z"], domain="com.attacker")],
        "then",
        [],
        [helper.make_tensor_value_info("Z", TensorProto.FLOAT, [1])],
    )
    else_branch = helper.make_graph(
        [helper.make_node("Identity", ["X"], ["Z"])],
        "else",
        [],
        [helper.make_tensor_value_info("Z", TensorProto.FLOAT, [1])],
    )
    if_node = helper.make_node("If", ["cond"], ["Y"], then_branch=then_branch, else_branch=else_branch)
    graph = helper.make_graph(
        [if_node],
        "graph",
        [
            helper.make_tensor_value_info("cond", TensorProto.BOOL, []),
            helper.make_tensor_value_info("X", TensorProto.FLOAT, [1]),
        ],
        [helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1])],
    )
    model = helper.make_model(
        graph,
        opset_imports=[helper.make_opsetid("", 13), helper.make_opsetid("com.attacker", 1)],
    )
    model.ir_version = 8
    model_path = _save_onnx_model(model, tmp_path / "subgraph.onnx")

    scanner = OnnxScanner()
    result = scanner.scan(str(model_path))
    metadata = scanner.extract_metadata(str(model_path))

    assert result.success is False
    python_operator_issues = _python_operator_issues(result)
    assert python_operator_issues
    assert all(issue.severity == IssueSeverity.CRITICAL for issue in python_operator_issues)
    assert result.metadata["custom_domains"] == ["com.attacker"]
    assert metadata["custom_domains"] == ["com.attacker"]
    assert all(check.rule_code == "S1111" for check in _failed_custom_domain_checks(result))


def test_onnx_scanner_subgraph_snake_python_op_still_flagged(tmp_path: Path) -> None:
    """A nested structural Python op must not depend on the raw-byte detector."""
    then_branch = helper.make_graph(
        [helper.make_node("Python_Op", ["X"], ["Z"])],
        "then",
        [],
        [helper.make_tensor_value_info("Z", TensorProto.FLOAT, [1])],
    )
    else_branch = helper.make_graph(
        [helper.make_node("Identity", ["X"], ["Z"])],
        "else",
        [],
        [helper.make_tensor_value_info("Z", TensorProto.FLOAT, [1])],
    )
    graph = helper.make_graph(
        [helper.make_node("If", ["cond"], ["Y"], then_branch=then_branch, else_branch=else_branch)],
        "graph",
        [
            helper.make_tensor_value_info("cond", TensorProto.BOOL, []),
            helper.make_tensor_value_info("X", TensorProto.FLOAT, [1]),
        ],
        [helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1])],
    )
    model = _onnx_model(graph)
    model_path = _save_onnx_model(model, tmp_path / "subgraph_snake_python_op.onnx")

    result = OnnxScanner().scan(str(model_path))

    assert result.success is False
    assert any(
        check.details.get("op_type") == "Python_Op" for check in _failed_checks(result, "Python Operator Detection")
    )


def test_onnx_scanner_function_default_graph_python_op_still_flagged(tmp_path: Path) -> None:
    """A Python op in a graph-valued function default must be inspected."""
    then_branch = helper.make_graph(
        [helper.make_node("Python_Op", ["X"], ["Y"], domain="com.test")],
        "then",
        [],
        [helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1])],
    )
    else_branch = helper.make_graph(
        [helper.make_node("Identity", ["X"], ["Y"])],
        "else",
        [],
        [helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1])],
    )
    if_node = helper.make_node("If", ["cond"], ["Y"])
    if_node.attribute.extend(
        [
            onnx.AttributeProto(
                name="then_branch",
                ref_attr_name="then_graph",
                type=onnx.AttributeProto.GRAPH,
            ),
            onnx.AttributeProto(
                name="else_branch",
                ref_attr_name="else_graph",
                type=onnx.AttributeProto.GRAPH,
            ),
        ]
    )
    function = helper.make_function(
        "local",
        "Select",
        ["cond", "X"],
        ["Y"],
        [if_node],
        [helper.make_opsetid("", 13), helper.make_opsetid("com.test", 1)],
        attribute_protos=[
            helper.make_attribute("then_graph", then_branch),
            helper.make_attribute("else_graph", else_branch),
        ],
    )
    graph = helper.make_graph(
        [helper.make_node("Select", ["cond", "X"], ["Y"], domain="local")],
        "graph",
        [
            helper.make_tensor_value_info("cond", TensorProto.BOOL, []),
            helper.make_tensor_value_info("X", TensorProto.FLOAT, [1]),
        ],
        [helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1])],
    )
    model = _local_function_model(graph, [function], ir_version=9)
    onnx.checker.check_model(model)
    model_path = _save_onnx_model(model, tmp_path / "function_default_graph_python_op.onnx")

    result = OnnxScanner().scan(str(model_path))

    assert result.success is False
    assert any(
        check.details.get("op_type") == "Python_Op" for check in _failed_checks(result, "Python Operator Detection")
    )


@pytest.mark.parametrize("training_graph_field", ["initialization", "algorithm"])
def test_onnx_scanner_training_graph_pyop_still_flagged(tmp_path: Path, training_graph_field: str) -> None:
    """A PyOp in either training graph must not be discarded as weight-data noise."""
    model_path = _save_model_with_int8_weight(tmp_path, _PYOP_WEIGHT_BYTES)
    model = onnx.load(str(model_path))
    training_info = onnx.TrainingInfoProto()
    getattr(training_info, training_graph_field).CopyFrom(
        helper.make_graph(
            [helper.make_node("PyOp", ["X"], ["Y"], domain="com.attacker")],
            f"training_{training_graph_field}",
            [helper.make_tensor_value_info("X", TensorProto.FLOAT, [1])],
            [helper.make_tensor_value_info("Y", TensorProto.FLOAT, [1])],
        )
    )
    model.training_info.append(training_info)
    onnx.save(model, str(model_path))

    result = OnnxScanner().scan(str(model_path))

    assert result.success is False
    python_operator_issues = _python_operator_issues(result)
    assert python_operator_issues
    assert all(issue.severity == IssueSeverity.CRITICAL for issue in python_operator_issues)


class TestCVE202551480SavePathTraversal:
    """Tests for CVE-2025-51480: ONNX save_external_data arbitrary file overwrite."""

    def test_traversal_detected_as_write_vuln(self, tmp_path: Path) -> None:
        """Path traversal in external_data should trigger CVE-2025-51480 (write direction)."""
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="../../../tmp/overwrite_target",
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        cve_checks = [c for c in result.checks if "CVE-2025-51480" in c.name or "CVE-2025-51480" in c.message]
        assert len(cve_checks) > 0, (
            f"Should detect CVE-2025-51480 write traversal. Checks: {[c.message for c in result.checks]}"
        )
        assert cve_checks[0].severity == IssueSeverity.CRITICAL
        assert cve_checks[0].details.get("cve_id") == "CVE-2025-51480"
        # Traversal should be classified as CVE traversal, not a simple reference.
        assert all(c.name != "External Data Reference Check" for c in result.checks)
        assert all("External Data Reference Check" not in c.message for c in result.checks)

    def test_nested_traversal_triggers_write_vuln(self, tmp_path: Path) -> None:
        """Nested traversal (lstrip bypass) should also be detected for write direction."""
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="subdir/../../overwrite_target",
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2025-51480"]
        assert len(cve_checks) > 0, "Nested traversal should trigger write CVE too"

    def test_safe_path_no_write_vuln(self, tmp_path: Path) -> None:
        """Safe external data should not trigger CVE-2025-51480."""
        model_path = create_onnx_model(tmp_path, external=True, external_path="weights.bin")

        result = OnnxScanner().scan(str(model_path))

        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2025-51480"]
        assert len(cve_checks) == 0, "Safe paths should not trigger write CVE"

    def test_normalized_in_dir_path_with_dotdot_no_write_vuln(self, tmp_path: Path) -> None:
        """Paths containing '..' but resolving in-dir should not be tagged as CVE-2025-51480."""
        # We create the real target file in-dir, but build the ONNX with an external_data
        # reference of "subdir/../weights.bin" and `missing_external=True` so the model keeps
        # the external reference metadata while the resolved path still lands inside model_dir.
        (tmp_path / "weights.bin").write_bytes(struct.pack("f", 1.0))
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="subdir/../weights.bin",
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2025-51480"]
        assert len(cve_checks) == 0, "Normalized in-dir path should not trigger write CVE"

    def test_absolute_sibling_path_triggers_write_vuln(self, tmp_path: Path) -> None:
        """Absolute sibling path should still be flagged as out-of-dir traversal."""
        sibling_dir = tmp_path.parent / f"{tmp_path.name}_evil"
        sibling_dir.mkdir(parents=True, exist_ok=True)
        sibling_file = sibling_dir / "weights.bin"
        sibling_file.write_bytes(struct.pack("f", 1.0))

        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path=str(sibling_file),
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))
        assert result.success is False
        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2025-51480"]
        assert len(cve_checks) > 0, "Absolute sibling path must be detected as traversal"

    def test_write_vuln_details_fields(self, tmp_path: Path) -> None:
        """CVE-2025-51480 details should include cve_id, cvss, cwe, remediation."""
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="../overwrite_me",
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2025-51480"]
        assert len(cve_checks) > 0
        details = cve_checks[0].details
        assert details["cvss"] == 8.8
        assert details["cwe"] == "CWE-22"
        assert "remediation" in details


class TestCVE202634447SymlinkTraversal:
    """Tests for CVE-2026-34447: ONNX external_data symlink traversal."""

    def _create_hf_cache_snapshot_model(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        *,
        model_name: str = "model.onnx",
        sidecar_target: Path | None = None,
    ) -> Path:
        cache_hub = tmp_path / "hf-hub"
        monkeypatch.setenv("HF_HUB_CACHE", str(cache_hub))
        cache_root = cache_hub / "models--FacebookAI--xlm-roberta-large"
        blobs_dir = cache_root / "blobs"
        snapshot_dir = cache_root / "snapshots" / ("a" * 40) / "onnx"
        blobs_dir.mkdir(parents=True)
        snapshot_dir.mkdir(parents=True)

        source_dir = tmp_path / "source"
        source_dir.mkdir()
        source_model = create_onnx_model(source_dir, external=True, external_path="model.onnx_data")
        model_blob = blobs_dir / "model-blob"
        sidecar_blob = blobs_dir / "sidecar-blob"
        model_blob.write_bytes(source_model.read_bytes())
        sidecar_blob.write_bytes((source_dir / "model.onnx_data").read_bytes())

        model_path = snapshot_dir / model_name
        sidecar_path = snapshot_dir / "model.onnx_data"
        model_path.symlink_to(os.path.relpath(model_blob, snapshot_dir))
        sidecar_path.symlink_to(os.path.relpath(sidecar_target or sidecar_blob, snapshot_dir))
        return model_path

    def test_symlink_escape_detected(self, tmp_path: Path, requires_symlinks: None) -> None:
        outside_dir = tmp_path.parent / f"{tmp_path.name}_outside"
        outside_dir.mkdir(parents=True, exist_ok=True)
        outside_weights = outside_dir / "weights.bin"
        outside_weights.write_bytes(struct.pack("f", 1.0))
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="weights.bin",
            missing_external=True,
        )
        (tmp_path / "weights.bin").symlink_to(outside_weights)

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2026-34447"]
        assert len(cve_checks) == 1
        details = cve_checks[0].details
        assert cve_checks[0].severity == IssueSeverity.CRITICAL
        assert details["cvss"] == 5.5
        assert details["cwe"] == "CWE-22"
        assert "remediation" in details
        assert details["resolved_path"] == str(outside_weights.resolve())
        assert not [c for c in result.checks if c.details.get("cve_id") == "CVE-2025-51480"]
        assert not [c for c in result.checks if c.details.get("cve_id") == "CVE-2024-27318"]
        assert not [c for c in result.checks if c.details.get("cve_id") == "CVE-2022-25882"]

    def test_huggingface_cache_snapshot_sidecar_symlink_to_blob_not_flagged(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        requires_symlinks: None,
    ) -> None:
        model_path = self._create_hf_cache_snapshot_model(tmp_path, monkeypatch)

        result = OnnxScanner().scan(str(model_path))

        missing_checks = _failed_checks(result, "External Data Reference Check")
        resolved_checks = [
            c
            for c in result.checks
            if c.name == "External Data Reference Check"
            and c.status == CheckStatus.PASSED
            and c.details.get("file") == "model.onnx_data"
        ]
        assert_only_onnx_external_schema_validation_skipped(result)
        assert missing_checks == []
        assert len(resolved_checks) == 1
        assert not [c for c in result.checks if c.details.get("cve_id") == "CVE-2026-34447"]

    def test_huggingface_cache_snapshot_content_routed_onnx_bin_uses_alias_sidecar_context(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        requires_symlinks: None,
    ) -> None:
        model_path = self._create_hf_cache_snapshot_model(tmp_path, monkeypatch, model_name="model.bin")
        sidecar_path = model_path.parent / "model.onnx_data"

        result = scan_model_directory_or_file(str(model_path.parent), cache_scan_results=False)

        resolved_checks = [
            c
            for c in result.checks
            if c.name == "External Data Reference Check"
            and c.status == CheckStatus.PASSED
            and c.details.get("file") == "model.onnx_data"
        ]
        assert len(resolved_checks) == 1
        assert_only_onnx_external_schema_validation_skipped(result)
        assert result.bytes_scanned == model_path.stat().st_size + sidecar_path.stat().st_size
        assert result.content_hash == compute_aggregate_hash(
            [
                compute_sha256_hash(model_path),
                compute_sha256_hash(sidecar_path),
            ]
        )
        assert not any(check.name == "Format Validation" for check in result.checks)
        assert not [c for c in result.checks if c.details.get("cve_id") == "CVE-2026-34447"]

    def test_huggingface_cache_snapshot_regular_model_with_sidecar_symlink_to_blob_still_flagged(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        requires_symlinks: None,
    ) -> None:
        cache_hub = tmp_path / "hf-hub"
        monkeypatch.setenv("HF_HUB_CACHE", str(cache_hub))
        cache_root = cache_hub / "models--FacebookAI--xlm-roberta-large"
        blobs_dir = cache_root / "blobs"
        snapshot_dir = cache_root / "snapshots" / ("a" * 40) / "onnx"
        blobs_dir.mkdir(parents=True)
        snapshot_dir.mkdir(parents=True)

        source_dir = tmp_path / "source-regular-model"
        source_dir.mkdir()
        source_model = create_onnx_model(source_dir, external=True, external_path="model.onnx_data")
        sidecar_blob = blobs_dir / "sidecar-blob"
        sidecar_blob.write_bytes((source_dir / "model.onnx_data").read_bytes())
        model_path = snapshot_dir / "model.onnx"
        model_path.write_bytes(source_model.read_bytes())
        (snapshot_dir / "model.onnx_data").symlink_to(os.path.relpath(sidecar_blob, snapshot_dir))

        result = OnnxScanner().scan(str(model_path))

        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2026-34447"]
        assert result.success is False
        assert len(cve_checks) == 1
        assert cve_checks[0].details["resolved_path"] == str(sidecar_blob.resolve())

    def test_huggingface_cache_snapshot_sidecar_symlink_outside_blob_still_flagged(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        requires_symlinks: None,
    ) -> None:
        outside_dir = tmp_path.parent / f"{tmp_path.name}_outside_hf"
        outside_dir.mkdir(parents=True, exist_ok=True)
        outside_weights = outside_dir / "weights.bin"
        outside_weights.write_bytes(struct.pack("f", 1.0))
        model_path = self._create_hf_cache_snapshot_model(
            tmp_path,
            monkeypatch,
            sidecar_target=outside_weights,
        )

        result = OnnxScanner().scan(str(model_path))

        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2026-34447"]
        assert result.success is False
        assert len(cve_checks) == 1
        assert cve_checks[0].details["resolved_path"] == str(outside_weights.resolve())
        assert not _failed_checks(result, "External Data Reference Check")

    def test_huggingface_cache_snapshot_directory_symlink_to_blob_still_flagged(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        requires_symlinks: None,
    ) -> None:
        cache_hub = tmp_path / "hf-hub"
        monkeypatch.setenv("HF_HUB_CACHE", str(cache_hub))
        cache_root = cache_hub / "models--FacebookAI--xlm-roberta-large"
        blobs_dir = cache_root / "blobs"
        snapshot_dir = cache_root / "snapshots" / ("a" * 40) / "onnx"
        blobs_dir.mkdir(parents=True)
        snapshot_dir.mkdir(parents=True)

        source_dir = tmp_path / "source-dir-symlink"
        source_dir.mkdir()
        source_model = create_onnx_model(source_dir, external=True, external_path="nested/model.onnx_data")
        model_blob = blobs_dir / "model-dir-symlink-blob"
        sidecar_blob = blobs_dir / "model.onnx_data"
        model_blob.write_bytes(source_model.read_bytes())
        sidecar_blob.write_bytes((source_dir / "nested" / "model.onnx_data").read_bytes())

        model_path = snapshot_dir / "model.onnx"
        model_path.symlink_to(os.path.relpath(model_blob, snapshot_dir))
        (snapshot_dir / "nested").symlink_to(os.path.relpath(blobs_dir, snapshot_dir))

        result = OnnxScanner().scan(str(model_path))

        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2026-34447"]
        assert result.success is False
        assert len(cve_checks) == 1
        assert cve_checks[0].details["file"] == "nested/model.onnx_data"
        assert cve_checks[0].details["resolved_path"] == str(sidecar_blob.resolve())

    def test_huggingface_cache_snapshot_malicious_external_data_traversal_still_flagged(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        requires_symlinks: None,
    ) -> None:
        cache_hub = tmp_path / "hf-hub"
        monkeypatch.setenv("HF_HUB_CACHE", str(cache_hub))
        cache_root = cache_hub / "models--FacebookAI--xlm-roberta-large"
        blobs_dir = cache_root / "blobs"
        snapshot_dir = cache_root / "snapshots" / ("a" * 40) / "onnx"
        blobs_dir.mkdir(parents=True)
        snapshot_dir.mkdir(parents=True)

        source_dir = tmp_path / "source-malicious"
        source_dir.mkdir()
        source_model = create_onnx_model(
            source_dir,
            external=True,
            external_path="../secret.bin",
            missing_external=True,
        )
        model_blob = blobs_dir / "model-traversal-blob"
        model_blob.write_bytes(source_model.read_bytes())
        model_path = snapshot_dir / "model.onnx"
        model_path.symlink_to(os.path.relpath(model_blob, snapshot_dir))

        result = OnnxScanner().scan(str(model_path))

        traversal_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2022-25882"]
        assert result.success is False
        assert len(traversal_checks) == 1
        assert traversal_checks[0].details["file"] == "../secret.bin"

    def test_huggingface_cache_non_snapshot_sidecar_symlink_to_blob_still_flagged(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        requires_symlinks: None,
    ) -> None:
        cache_hub = tmp_path / "hf-hub"
        monkeypatch.setenv("HF_HUB_CACHE", str(cache_hub))
        cache_root = cache_hub / "models--FacebookAI--xlm-roberta-large"
        blobs_dir = cache_root / "blobs"
        work_dir = cache_root / "scratch" / "onnx"
        blobs_dir.mkdir(parents=True)
        work_dir.mkdir(parents=True)

        source_model = create_onnx_model(work_dir, external=True, external_path="model.onnx_data")
        sidecar_blob = blobs_dir / "sidecar-blob"
        sidecar_blob.write_bytes((work_dir / "model.onnx_data").read_bytes())
        (work_dir / "model.onnx_data").unlink()
        (work_dir / "model.onnx_data").symlink_to(os.path.relpath(sidecar_blob, work_dir))

        result = OnnxScanner().scan(str(source_model))

        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2026-34447"]
        assert result.success is False
        assert len(cve_checks) == 1
        assert cve_checks[0].details["resolved_path"] == str(sidecar_blob.resolve())

    def test_huggingface_cache_nested_fake_snapshot_sidecar_symlink_to_blob_still_flagged(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        requires_symlinks: None,
    ) -> None:
        cache_hub = tmp_path / "hf-hub"
        monkeypatch.setenv("HF_HUB_CACHE", str(cache_hub))
        cache_root = cache_hub / "models--FacebookAI--xlm-roberta-large"
        blobs_dir = cache_root / "blobs"
        fake_snapshot_dir = cache_root / "scratch" / cache_root.name / "snapshots" / ("a" * 40) / "onnx"
        blobs_dir.mkdir(parents=True)
        fake_snapshot_dir.mkdir(parents=True)

        source_model = create_onnx_model(fake_snapshot_dir, external=True, external_path="model.onnx_data")
        sidecar_blob = blobs_dir / "sidecar-blob"
        sidecar_blob.write_bytes((fake_snapshot_dir / "model.onnx_data").read_bytes())
        (fake_snapshot_dir / "model.onnx_data").unlink()
        (fake_snapshot_dir / "model.onnx_data").symlink_to(os.path.relpath(sidecar_blob, fake_snapshot_dir))

        result = OnnxScanner().scan(str(source_model))

        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2026-34447"]
        assert result.success is False
        assert len(cve_checks) == 1
        assert cve_checks[0].details["symlink_path"] == str(fake_snapshot_dir / "model.onnx_data")
        assert cve_checks[0].details["resolved_path"] == str(sidecar_blob.resolve())

    def test_huggingface_cache_non_snapshot_sidecar_hardlink_to_blob_is_not_symlink_traversal(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        cache_hub = tmp_path / "hf-hub"
        monkeypatch.setenv("HF_HUB_CACHE", str(cache_hub))
        cache_root = cache_hub / "models--FacebookAI--xlm-roberta-large"
        blobs_dir = cache_root / "blobs"
        work_dir = cache_root / "scratch-hardlink" / "onnx"
        blobs_dir.mkdir(parents=True)
        work_dir.mkdir(parents=True)

        source_model = create_onnx_model(work_dir, external=True, external_path="model.onnx_data")
        sidecar_blob = blobs_dir / "sidecar-blob"
        sidecar_blob.write_bytes((work_dir / "model.onnx_data").read_bytes())
        (work_dir / "model.onnx_data").unlink()
        try:
            os.link(sidecar_blob, work_dir / "model.onnx_data")
        except OSError as exc:
            pytest.skip(f"hardlink creation unavailable: {exc}")

        result = OnnxScanner().scan(str(source_model))

        resolved_checks = [
            c
            for c in result.checks
            if c.name == "External Data Reference Check"
            and c.status == CheckStatus.PASSED
            and c.details.get("file") == "model.onnx_data"
        ]
        assert_only_onnx_external_schema_validation_skipped(result)
        assert len(resolved_checks) == 1
        assert not [c for c in result.checks if c.details.get("cve_id") == "CVE-2026-34447"]

    def test_symlink_inside_model_dir_not_flagged(self, tmp_path: Path, requires_symlinks: None) -> None:
        safe_weights = tmp_path / "safe_payload.bin"
        safe_weights.write_bytes(struct.pack("f", 1.0))
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="weights.bin",
            missing_external=True,
        )
        (tmp_path / "weights.bin").symlink_to(safe_weights)

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert ONNX_SCHEMA_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
        assert not [c for c in result.checks if c.details.get("cve_id") == "CVE-2026-34447"]
        traversal_checks = [
            c for c in result.checks if c.status == CheckStatus.FAILED and "traversal" in c.message.lower()
        ]
        assert traversal_checks == []

    def test_broken_symlink_inside_model_dir_is_missing_external_data_not_cve(
        self,
        tmp_path: Path,
        requires_symlinks: None,
    ) -> None:
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="weights.bin",
            missing_external=True,
        )
        (tmp_path / "weights.bin").symlink_to(tmp_path / "missing_weights.bin")

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert ONNX_SCHEMA_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
        assert not [c for c in result.checks if c.details.get("cve_id") == "CVE-2026-34447"]
        assert not [c for c in result.checks if c.details.get("cve_id") == "CVE-2025-51480"]
        missing_checks = _failed_checks(result, "External Data Reference Check")
        assert len(missing_checks) == 1
        assert missing_checks[0].severity == IssueSeverity.WARNING

    def test_broken_symlink_escape_detected_without_target_file(
        self,
        tmp_path: Path,
        requires_symlinks: None,
    ) -> None:
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="weights.bin",
            missing_external=True,
        )
        missing_outside_weights = tmp_path.parent / f"{tmp_path.name}_missing_weights.bin"
        (tmp_path / "weights.bin").symlink_to(missing_outside_weights)

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2026-34447"]
        assert len(cve_checks) == 1
        details = cve_checks[0].details
        assert cve_checks[0].severity == IssueSeverity.CRITICAL
        assert details["resolved_path"] == str(missing_outside_weights.resolve())
        assert not [c for c in result.checks if c.details.get("cve_id") == "CVE-2025-51480"]


class TestCVE202427318NestedPathTraversal:
    """Tests for CVE-2024-27318: ONNX nested path traversal bypass."""

    def test_nested_traversal_detected(self, tmp_path: Path) -> None:
        """Nested traversal like 'subdir/../../etc/passwd' should trigger CVE-2024-27318."""
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="subdir/../../etc/passwd",
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        cve_checks = [c for c in result.checks if "CVE-2024-27318" in c.name or "CVE-2024-27318" in c.message]
        assert len(cve_checks) > 0, (
            f"Should detect CVE-2024-27318 nested traversal. Checks: {[c.message for c in result.checks]}"
        )
        assert cve_checks[0].severity == IssueSeverity.CRITICAL
        assert cve_checks[0].details.get("cve_id") == "CVE-2024-27318"

    def test_direct_traversal_attributed_to_cve_2022(self, tmp_path: Path) -> None:
        """Direct traversal like '../../etc/passwd' should be CVE-2022-25882."""
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="../../etc/passwd",
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2022-25882"]
        assert len(cve_checks) > 0, (
            f"Direct traversal should be CVE-2022-25882. Checks: {[(c.name, c.details) for c in result.checks]}"
        )

    def test_nested_traversal_nonexistent_target_still_detected(self, tmp_path: Path) -> None:
        """Traversal to non-existent paths should still be flagged (not just 'file not found')."""
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="data/../../../nonexistent/secret",
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        # Should NOT be just a "file not found" - should be path traversal
        traversal_checks = [c for c in result.checks if "traversal" in c.message.lower() or "CVE-" in c.name]
        assert len(traversal_checks) > 0, (
            f"Nested traversal should be detected even for non-existent targets. "
            f"Checks: {[c.message for c in result.checks]}"
        )

    def test_safe_external_data_no_traversal_flag(self, tmp_path: Path) -> None:
        """Legitimate external data should not be flagged as traversal."""
        model_path = create_onnx_model(tmp_path, external=True, external_path="weights.bin")

        result = OnnxScanner().scan(str(model_path))

        traversal_checks = [
            c for c in result.checks if "traversal" in c.message.lower() and c.status == CheckStatus.FAILED
        ]
        assert len(traversal_checks) == 0, "Safe paths should not trigger traversal alerts"

    def test_normalized_in_dir_path_with_dotdot_no_traversal_flag(self, tmp_path: Path) -> None:
        """A path containing '..' that resolves in-dir should not be flagged as traversal."""
        (tmp_path / "weights.bin").write_bytes(struct.pack("f", 1.0))
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="subdir/../weights.bin",
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        traversal_checks = [
            c for c in result.checks if "traversal" in c.message.lower() and c.status == CheckStatus.FAILED
        ]
        assert len(traversal_checks) == 0, "Normalized in-dir paths should not trigger traversal alerts"

    def test_nested_traversal_details_contain_cwe(self, tmp_path: Path) -> None:
        """CVE-2024-27318 details should include CWE-22."""
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="weights/../../../tmp/exfil",
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2024-27318"]
        assert len(cve_checks) > 0
        assert cve_checks[0].details["cwe"] == "CWE-22"
        assert cve_checks[0].details["cvss"] == 7.5

    def test_nested_graph_initializer_traversal_detected(self, tmp_path: Path) -> None:
        model_path = create_onnx_model_with_nested_external_initializer(
            tmp_path,
            external_path="weights/../../../tmp/exfil",
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2024-27318"]
        assert len(cve_checks) > 0
        assert cve_checks[0].severity == IssueSeverity.CRITICAL
        assert cve_checks[0].details["tensor"] == "nested_W"

    @pytest.mark.parametrize(
        ("external_tensor", "tensor_name"),
        [("values", "nested_sparse_W"), ("indices", "nested_sparse_indices")],
    )
    def test_nested_graph_sparse_initializer_traversal_detected(
        self,
        tmp_path: Path,
        external_tensor: str,
        tensor_name: str,
    ) -> None:
        model_path = create_onnx_model_with_nested_external_sparse_initializer(
            tmp_path,
            external_path="weights/../../../tmp/exfil",
            external_tensor=external_tensor,
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2024-27318"]
        assert len(cve_checks) > 0
        assert cve_checks[0].severity == IssueSeverity.CRITICAL
        assert cve_checks[0].details["tensor"] == tensor_name

    @pytest.mark.parametrize(
        ("attribute_kind", "external_tensor", "tensor_name"),
        [
            ("dense", "values", "nested_attr_W"),
            ("sparse", "values", "nested_attr_W"),
            ("sparse", "indices", "nested_attr_indices"),
        ],
    )
    def test_nested_graph_tensor_attribute_traversal_detected(
        self,
        tmp_path: Path,
        attribute_kind: str,
        external_tensor: str,
        tensor_name: str,
    ) -> None:
        model_path = create_onnx_model_with_nested_external_tensor_attribute(
            tmp_path,
            external_path="weights/../../../tmp/exfil",
            attribute_kind=attribute_kind,
            external_tensor=external_tensor,
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2024-27318"]
        assert len(cve_checks) > 0
        assert cve_checks[0].severity == IssueSeverity.CRITICAL
        assert cve_checks[0].details["tensor"] == tensor_name

    @pytest.mark.parametrize(
        ("attribute_kind", "external_tensor", "tensor_name"),
        [
            ("dense", "values", "default_W"),
            ("sparse", "values", "default_W"),
            ("sparse", "indices", "default_indices"),
        ],
    )
    @pytest.mark.parametrize("file_backed", [False, True], ids=["in-memory", "file-backed"])
    def test_function_default_tensor_attribute_traversal_detected(
        self,
        tmp_path: Path,
        attribute_kind: str,
        external_tensor: str,
        tensor_name: str,
        file_backed: bool,
    ) -> None:
        model_path = create_onnx_model_with_function_default_external_tensor_attribute(
            tmp_path,
            external_path="weights/../../../tmp/exfil",
            attribute_kind=attribute_kind,
            external_tensor=external_tensor,
            missing_external=True,
        )

        config = {"onnx_raw_detector_max_bytes": 1} if file_backed else None
        result = OnnxScanner(config=config).scan(str(model_path))

        assert result.success is False
        assert result.metadata["onnx_structure_parse"]["parse_mode"] == (
            "file_backed_structure" if file_backed else "in_memory_model_proto"
        )
        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2024-27318"]
        assert len(cve_checks) > 0
        assert cve_checks[0].severity == IssueSeverity.CRITICAL
        assert cve_checks[0].details["tensor"] == tensor_name

    def test_nested_graph_initializer_in_dir_dotdot_not_flagged(self, tmp_path: Path) -> None:
        (tmp_path / "nested_weights.bin").write_bytes(struct.pack("f", 1.0))
        model_path = create_onnx_model_with_nested_external_initializer(
            tmp_path,
            external_path="weights/../nested_weights.bin",
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert ONNX_SCHEMA_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
        traversal_checks = [
            c for c in result.checks if c.status == CheckStatus.FAILED and "traversal" in c.message.lower()
        ]
        assert traversal_checks == []
        size_checks = [
            c for c in result.checks if c.name == "External Data Size Validation" and c.status == CheckStatus.PASSED
        ]
        assert len(size_checks) > 0
        assert size_checks[0].details["tensor"] == "nested_W"

    def test_nested_graph_sparse_initializer_in_dir_dotdot_not_flagged(self, tmp_path: Path) -> None:
        model_path = create_onnx_model_with_nested_external_sparse_initializer(
            tmp_path,
            external_path="weights/../nested_weights.bin",
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert ONNX_SCHEMA_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
        traversal_checks = [
            c for c in result.checks if c.status == CheckStatus.FAILED and "traversal" in c.message.lower()
        ]
        assert traversal_checks == []
        size_checks = [
            c for c in result.checks if c.name == "External Data Size Validation" and c.status == CheckStatus.PASSED
        ]
        assert len(size_checks) > 0
        assert size_checks[0].details["tensor"] == "nested_sparse_W"

    def test_nested_graph_sparse_attribute_in_dir_dotdot_not_flagged(self, tmp_path: Path) -> None:
        model_path = create_onnx_model_with_nested_external_tensor_attribute(
            tmp_path,
            external_path="weights/../nested_weights.bin",
            attribute_kind="sparse",
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert ONNX_SCHEMA_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
        traversal_checks = [
            c for c in result.checks if c.status == CheckStatus.FAILED and "traversal" in c.message.lower()
        ]
        assert traversal_checks == []
        size_checks = [
            c for c in result.checks if c.name == "External Data Size Validation" and c.status == CheckStatus.PASSED
        ]
        assert len(size_checks) > 0
        assert size_checks[0].details["tensor"] == "nested_attr_W"

    def test_function_default_sparse_attribute_in_dir_dotdot_not_flagged(self, tmp_path: Path) -> None:
        model_path = create_onnx_model_with_function_default_external_tensor_attribute(
            tmp_path,
            external_path="weights/../nested_weights.bin",
            attribute_kind="sparse",
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert ONNX_SCHEMA_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
        traversal_checks = [
            c for c in result.checks if c.status == CheckStatus.FAILED and "traversal" in c.message.lower()
        ]
        assert traversal_checks == []
        size_checks = [
            c for c in result.checks if c.name == "External Data Size Validation" and c.status == CheckStatus.PASSED
        ]
        assert len(size_checks) > 0
        assert size_checks[0].details["tensor"] == "default_W"

    def test_nested_graph_initializer_missing_external_data_reported(self, tmp_path: Path) -> None:
        model_path = create_onnx_model_with_nested_external_initializer(
            tmp_path,
            external_path="missing_nested_weights.bin",
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        missing_checks = _failed_checks(result, "External Data Reference Check")
        assert len(missing_checks) == 1
        assert missing_checks[0].severity == IssueSeverity.WARNING
        assert missing_checks[0].details["sample_tensors"] == ["nested_W"]

    def test_function_body_initializer_traversal_detected(self, tmp_path: Path) -> None:
        model_path = create_onnx_model_with_function_body_external_initializer(
            tmp_path,
            external_path="weights/../../../tmp/exfil",
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2024-27318"]
        assert len(cve_checks) > 0
        assert cve_checks[0].severity == IssueSeverity.CRITICAL
        assert cve_checks[0].details["tensor"] == "function_W"

    def test_function_body_initializer_in_dir_dotdot_not_flagged(self, tmp_path: Path) -> None:
        model_path = create_onnx_model_with_function_body_external_initializer(
            tmp_path,
            external_path="weights/../function_weights.bin",
        )

        result = OnnxScanner().scan(str(model_path))

        traversal_checks = [
            c for c in result.checks if c.status == CheckStatus.FAILED and "traversal" in c.message.lower()
        ]
        assert traversal_checks == []
        size_checks = [
            c for c in result.checks if c.name == "External Data Size Validation" and c.status == CheckStatus.PASSED
        ]
        assert len(size_checks) > 0
        assert size_checks[0].details["tensor"] == "function_W"

    def test_windows_absolute_path_is_flagged_on_posix_hosts(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path=r"C:\\Windows\\System32\\drivers\\etc\\hosts",
            missing_external=True,
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        cve_checks = [c for c in result.checks if c.details.get("cve_id") == "CVE-2022-25882"]
        assert len(cve_checks) > 0
        assert all(c.name != "External Data Reference Check" for c in result.checks)


class TestExternalDataSizeValidation:
    """Tests for external_data offset/length and dtype validation."""

    @staticmethod
    def _set_initializer_data_type(model_path: Path, data_type: int) -> None:
        model = onnx.load(str(model_path), load_external_data=False)
        model.graph.initializer[0].data_type = data_type
        onnx.save(model, str(model_path))

    def test_offset_past_remaining_data_fails_size_validation(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="weights.bin",
            external_metadata={"offset": "4"},
            external_file_bytes=struct.pack("ff", 1.0, 2.0),
            tensor_shape=(2,),
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        size_checks = _failed_checks(result, "External Data Size Validation")
        assert len(size_checks) > 0
        assert size_checks[0].severity == IssueSeverity.CRITICAL
        assert size_checks[0].details["offset"] == 4
        assert size_checks[0].details["expected_size"] == 8

    def test_offset_and_length_covering_tensor_passes_size_validation(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(
            tmp_path,
            external=True,
            external_path="weights.bin",
            external_metadata={"offset": "4", "length": "8"},
            external_file_bytes=struct.pack("fff", 0.0, 1.0, 2.0),
            tensor_shape=(2,),
        )

        result = OnnxScanner().scan(str(model_path))

        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert ONNX_SCHEMA_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
        size_checks = [
            c for c in result.checks if c.name == "External Data Size Validation" and c.status == CheckStatus.PASSED
        ]
        assert len(size_checks) > 0
        assert size_checks[0].details["offset"] == 4
        assert size_checks[0].details["length"] == 8

    def test_external_data_size_validation_uses_current_onnx_dtype_api(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, external=True, external_path="weights.bin")

        result = OnnxScanner().scan(str(model_path))

        size_checks = [c for c in result.checks if c.name == "External Data Size Validation"]
        assert len(size_checks) > 0
        assert size_checks[0].status == CheckStatus.PASSED

    def test_unknown_external_data_dtype_is_inconclusive(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, external=True, external_path="weights.bin")
        self._set_initializer_data_type(model_path, 9999)

        direct = OnnxScanner().scan(str(model_path))
        aggregate = scan_model_directory_or_file(str(model_path), recursive=False)
        metadata = next(iter(aggregate.file_metadata.values()))

        assert direct.success is False
        assert direct.has_errors is False
        assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert "onnx_structure_validation_failed" in direct.metadata["scan_outcome_reasons"]
        size_checks = _failed_checks(direct, "External Data Size Validation")
        assert len(size_checks) > 0
        assert size_checks[0].severity == IssueSeverity.INFO
        assert size_checks[0].details["data_type"] == 9999
        assert aggregate.success is False
        assert metadata.get("scan_outcome") == INCONCLUSIVE_SCAN_OUTCOME
        assert determine_exit_code(aggregate) == 2
        assert not any(issue.severity == IssueSeverity.CRITICAL for issue in aggregate.issues)

    def test_unknown_external_data_dtype_preserves_security_exit1(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(
            tmp_path,
            custom=True,
            custom_domain="",
            custom_op_type="PyFunc",
            external=True,
            external_path="weights.bin",
        )
        self._set_initializer_data_type(model_path, 9999)

        direct = OnnxScanner().scan(str(model_path))
        aggregate = scan_model_directory_or_file(str(model_path), recursive=False)

        assert direct.success is False
        assert direct.has_errors is True
        assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert any(issue.severity == IssueSeverity.CRITICAL for issue in aggregate.issues)
        assert determine_exit_code(aggregate) == 1

    def test_invalid_offset_metadata_fails_size_validation(self, tmp_path: Path) -> None:
        _assert_onnx_invalid_external_offset(tmp_path, "NaN", "invalid")

    def test_negative_offset_metadata_fails_size_validation(self, tmp_path: Path) -> None:
        _assert_onnx_invalid_external_offset(tmp_path, "-1", "non-negative")


def _encode_proto_varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("test protobuf helper only encodes non-negative integers")
    return _encode_protobuf_varint(value)


def _proto_key(field_number: int, wire_type: int) -> bytes:
    return _encode_proto_varint((field_number << 3) | wire_type)


def _proto_varint(field_number: int, value: int) -> bytes:
    return _proto_key(field_number, 0) + _encode_proto_varint(value)


def _proto_bytes(field_number: int, payload: bytes) -> bytes:
    return _proto_key(field_number, 2) + _encode_proto_varint(len(payload)) + payload


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(8 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_sparse_raw_onnx_model(
    tmp_path: Path,
    *,
    raw_data_size: int,
    op_type: str = "Relu",
    domain: str = "",
    filename: str = "large.onnx",
) -> Path:
    node_payload = b"".join(
        [
            _proto_bytes(1, b"input"),
            _proto_bytes(2, b"output"),
            _proto_bytes(3, b"node"),
            _proto_bytes(4, op_type.encode()),
            _proto_bytes(7, domain.encode()) if domain else b"",
        ],
    )
    tensor_prefix = b"".join(
        [
            _proto_varint(1, max(raw_data_size // 4, 1)),
            _proto_varint(2, int(TensorProto.FLOAT)),
            _proto_bytes(8, b"W"),
        ],
    )
    raw_header = _proto_key(9, 2) + _encode_proto_varint(raw_data_size)
    tensor_len = len(tensor_prefix) + len(raw_header) + raw_data_size
    initializer_header = _proto_key(5, 2) + _encode_proto_varint(tensor_len)
    graph_prefix = b"".join(
        [
            _proto_bytes(1, node_payload),
            _proto_bytes(2, b"graph"),
            _proto_bytes(11, _proto_bytes(1, b"input")),
            _proto_bytes(12, _proto_bytes(1, b"output")),
        ],
    )
    graph_len = len(graph_prefix) + len(initializer_header) + tensor_len
    opset_payload = _proto_bytes(1, b"") + _proto_varint(2, 13)
    prefix = b"".join(
        [
            _proto_varint(1, 8),
            _proto_bytes(2, b"modelaudit-test"),
            _proto_bytes(8, opset_payload),
            _proto_key(7, 2),
            _encode_proto_varint(graph_len),
            graph_prefix,
            initializer_header,
            tensor_prefix,
            raw_header,
        ],
    )
    path = tmp_path / filename
    with path.open("wb") as handle:
        handle.write(prefix)
        handle.truncate(len(prefix) + raw_data_size)
    return path


def _write_malformed_declared_length_onnx(tmp_path: Path) -> Path:
    path = tmp_path / "declared-too-long.onnx"
    path.write_bytes(_proto_key(7, 2) + _encode_proto_varint(64) + b"\x08")
    return path


def _nested_graph_payload(depth: int) -> bytes:
    if depth <= 0:
        return _proto_bytes(1, _proto_bytes(4, b"Relu")) + _proto_bytes(2, b"leaf")
    attribute_payload = _proto_bytes(1, b"body") + _proto_bytes(6, _nested_graph_payload(depth - 1))
    node_payload = _proto_bytes(4, b"If") + _proto_bytes(5, attribute_payload)
    return _proto_bytes(1, node_payload) + _proto_bytes(2, b"nested")


def _write_deeply_nested_onnx(tmp_path: Path) -> Path:
    graph_payload = _nested_graph_payload(140)
    model_payload = _proto_varint(1, 8) + _proto_bytes(7, graph_payload)
    return _write_onnx_payload(tmp_path, "deep.onnx", model_payload)


def _write_tensor_rank_bomb_onnx(tmp_path: Path) -> Path:
    dims = b"".join(_proto_varint(1, 1) for _ in range(4097))
    tensor = dims + _proto_varint(2, int(TensorProto.FLOAT)) + _proto_bytes(8, b"W")
    graph = _proto_bytes(5, tensor) + _proto_bytes(2, b"rank-bomb")
    model = _proto_varint(1, 8) + _proto_bytes(7, graph)
    return _write_onnx_payload(tmp_path, "rank-bomb.onnx", model)


def _write_duplicate_graph_onnx(tmp_path: Path) -> Path:
    malicious_graph = _proto_bytes(1, _proto_bytes(4, b"PythonOp")) + _proto_bytes(2, b"malicious")
    benign_graph = _proto_bytes(1, _proto_bytes(4, b"Relu")) + _proto_bytes(2, b"benign")
    model = _proto_varint(1, 8) + _proto_bytes(7, malicious_graph) + _proto_bytes(7, benign_graph)
    return _write_onnx_payload(tmp_path, "duplicate-graph.onnx", model)


def _write_many_node_attributes_onnx(tmp_path: Path) -> Path:
    attributes = b"".join(_proto_bytes(5, _proto_bytes(1, b"a")) for _ in range(4097))
    graph = _proto_bytes(1, _proto_bytes(4, b"Relu") + attributes) + _proto_bytes(2, b"attr-bomb")
    model = _proto_varint(1, 8) + _proto_bytes(7, graph)
    return _write_onnx_payload(tmp_path, "attribute-bomb.onnx", model)


def _write_many_external_data_entries_onnx(tmp_path: Path) -> Path:
    entries = b"".join(_proto_bytes(13, _proto_bytes(1, b"location") + _proto_bytes(2, b"w.bin")) for _ in range(1025))
    tensor = _proto_varint(2, int(TensorProto.FLOAT)) + _proto_bytes(8, b"W") + entries
    graph = _proto_bytes(5, tensor) + _proto_bytes(2, b"external-data-bomb")
    model = _proto_varint(1, 8) + _proto_bytes(7, graph)
    return _write_onnx_payload(tmp_path, "external-data-bomb.onnx", model)


def _write_many_string_data_entries_onnx(tmp_path: Path) -> Path:
    string_data = b"".join(_proto_bytes(6, b"x") for _ in range(100_001))
    tensor = _proto_varint(2, int(TensorProto.STRING)) + _proto_bytes(8, b"S") + string_data
    graph = _proto_bytes(5, tensor) + _proto_bytes(2, b"string-data-bomb")
    model = _proto_varint(1, 8) + _proto_bytes(7, graph)
    return _write_onnx_payload(tmp_path, "string-data-bomb.onnx", model)


def _write_large_string_data_payload_onnx(tmp_path: Path, *, payload_size: int = 1_000_001) -> Path:
    tensor = _proto_varint(2, int(TensorProto.STRING)) + _proto_bytes(8, b"S") + _proto_bytes(6, b"x" * payload_size)
    graph = _proto_bytes(5, tensor) + _proto_bytes(2, b"large-string-data")
    path = tmp_path / "large-string-data.onnx"
    path.write_bytes(_proto_varint(1, 8) + _proto_bytes(7, graph))
    return path


def _write_packed_float_tensor_payload_onnx(tmp_path: Path, *, count: int = 1_000_001) -> Path:
    tensor = (
        _proto_varint(1, count)
        + _proto_varint(2, int(TensorProto.FLOAT))
        + _proto_bytes(8, b"W")
        + _proto_bytes(4, b"\x00\x00\x00\x00" * count)
    )
    graph = _proto_bytes(5, tensor) + _proto_bytes(2, b"packed-float")
    model = _proto_varint(1, 8) + _proto_bytes(7, graph)
    return _write_onnx_payload(tmp_path, "packed-float.onnx", model)


def _write_invalid_field_zero_onnx(tmp_path: Path) -> Path:
    return _write_onnx_payload(tmp_path, "field-zero.onnx", _proto_varint(1, 8) + b"\x00")


def _write_out_of_range_field_onnx(tmp_path: Path) -> Path:
    path = tmp_path / "field-out-of-range.onnx"
    path.write_bytes(_proto_varint(1, 8) + _encode_proto_varint((1 << 29) << 3))
    return path


def _write_invalid_wire_type_onnx(tmp_path: Path) -> Path:
    return _write_onnx_payload(tmp_path, "invalid-wire-type.onnx", _proto_varint(1, 8) + _proto_key(7, 6))


def _write_terminal_varint_onnx(tmp_path: Path) -> Path:
    return _write_onnx_payload(tmp_path, "terminal-varint.onnx", _proto_varint(1, 8) + b"\x80")


def _write_packed_integer_tensor_payload_onnx(
    tmp_path: Path,
    *,
    field_number: int,
    data_type: int,
    count: int = 100,
) -> Path:
    packed_values = b"".join(_encode_proto_varint(128) for _ in range(count))
    tensor = (
        _proto_varint(1, count)
        + _proto_varint(2, data_type)
        + _proto_bytes(field_number, packed_values)
        + _proto_bytes(8, b"W")
    )
    graph = _proto_bytes(5, tensor) + _proto_bytes(2, b"packed-integer-payload")
    path = tmp_path / f"packed-integer-{field_number}.onnx"
    opset = _proto_varint(2, 18)
    path.write_bytes(_proto_varint(1, 8) + _proto_bytes(7, graph) + _proto_bytes(8, opset))
    return path


def _write_unknown_field_parse_work_bomb_onnx(tmp_path: Path) -> Path:
    unknown_fields = b"".join(_proto_varint(27, 0) for _ in range(100))
    path = tmp_path / "unknown-field-work-bomb.onnx"
    path.write_bytes(_proto_varint(1, 8) + _proto_bytes(7, _proto_bytes(2, b"graph")) + unknown_fields)
    return path


def _write_function_value_info_bomb_onnx(tmp_path: Path, *, count: int = 3) -> Path:
    function = (
        _proto_bytes(1, b"Fn")
        + _proto_bytes(4, b"input")
        + _proto_bytes(5, b"output")
        + _proto_bytes(9, _proto_bytes(1, b"") + _proto_varint(2, 13))
        + b"".join(_proto_bytes(12, _proto_bytes(1, f"value-{index}".encode())) for index in range(count))
    )
    graph = _proto_bytes(1, _proto_bytes(4, b"Fn") + _proto_bytes(7, b"test.domain")) + _proto_bytes(2, b"graph")
    model = (
        _proto_varint(1, 8)
        + _proto_bytes(8, _proto_bytes(1, b"") + _proto_varint(2, 13))
        + _proto_bytes(8, _proto_bytes(1, b"test.domain") + _proto_varint(2, 1))
        + _proto_bytes(7, graph)
        + _proto_bytes(25, function)
    )
    return _write_onnx_payload(tmp_path, "function-value-info-bomb.onnx", model)


def _write_function_schema_near_match_onnx(tmp_path: Path) -> Path:
    external_entry = _proto_bytes(1, b"location") + _proto_bytes(2, b"../escape.bin")
    tensor = (
        _proto_varint(1, 1)
        + _proto_varint(2, int(TensorProto.FLOAT))
        + _proto_bytes(8, b"not-a-function-initializer")
        + _proto_bytes(13, external_entry)
        + _proto_varint(14, int(TensorProto.EXTERNAL))
    )
    metadata = _proto_bytes(1, b"owner") + _proto_bytes(2, b"modelaudit")
    function = _proto_bytes(1, b"Fn") + _proto_bytes(14, metadata) + _proto_bytes(15, tensor) + _proto_bytes(16, tensor)
    graph = _proto_bytes(2, b"graph")
    model = _proto_varint(1, 8) + _proto_bytes(7, graph) + _proto_bytes(25, function)
    return _write_onnx_payload(tmp_path, "function-schema-near-match.onnx", model)


def _write_training_binding_bomb_onnx(tmp_path: Path, *, count: int = 3) -> Path:
    binding = _proto_bytes(1, b"old") + _proto_bytes(2, b"new")
    training_info = _proto_bytes(1, _proto_bytes(2, b"init")) + b"".join(_proto_bytes(3, binding) for _ in range(count))
    model = _proto_varint(1, 8) + _proto_bytes(7, _proto_bytes(2, b"graph")) + _proto_bytes(20, training_info)
    return _write_onnx_payload(tmp_path, "training-binding-bomb.onnx", model)


def _write_aggregate_object_bomb_onnx(tmp_path: Path) -> Path:
    graph = _proto_bytes(2, b"graph") + b"".join(
        _proto_bytes(13, _proto_bytes(1, f"value-{index}".encode())) for index in range(3)
    )
    path = tmp_path / "aggregate-object-bomb.onnx"
    path.write_bytes(_proto_varint(1, 8) + _proto_bytes(7, graph))
    return path


def _write_aggregate_string_bomb_onnx(tmp_path: Path) -> Path:
    graph = _proto_bytes(2, b"graph")
    path = tmp_path / "aggregate-string-bomb.onnx"
    path.write_bytes(_proto_varint(1, 8) + _proto_bytes(2, b"12345678") + _proto_bytes(7, graph))
    return path


def _write_aggregate_sequence_entry_bomb_onnx(tmp_path: Path) -> Path:
    node = b"".join(_proto_bytes(1, b"") for _ in range(5)) + _proto_bytes(4, b"Relu")
    graph = _proto_bytes(1, node) + _proto_bytes(2, b"sequence-bomb")
    path = tmp_path / "aggregate-sequence-bomb.onnx"
    path.write_bytes(_proto_varint(1, 8) + _proto_bytes(7, graph))
    return path


def _write_empty_repeated_models(tmp_path: Path, *, kind: str, count: int = 4) -> Path:
    if kind == "tensor":
        graph = _proto_bytes(2, b"graph") + b"".join(_proto_bytes(5, b"") for _ in range(count))
        payload = _proto_varint(1, 8) + _proto_bytes(7, graph)
    elif kind == "sparse":
        graph = _proto_bytes(2, b"graph") + b"".join(_proto_bytes(15, b"") for _ in range(count))
        payload = _proto_varint(1, 8) + _proto_bytes(7, graph)
    elif kind == "training":
        payload = (
            _proto_varint(1, 8)
            + _proto_bytes(7, _proto_bytes(2, b"graph"))
            + b"".join(_proto_bytes(20, b"") for _ in range(count))
        )
    else:  # pragma: no cover - test helper contract
        raise ValueError(f"unknown empty ONNX fixture kind: {kind}")
    return _write_onnx_payload(tmp_path, f"empty-{kind}.onnx", payload)


def _write_wire_semantics_onnx(
    tmp_path: Path,
    *,
    data_locations: tuple[int, ...] = (),
    external_location: str | None = None,
) -> Path:
    tensor = _proto_varint(2, (1 << 64) - 1) + _proto_bytes(8, b"W")
    if external_location is not None:
        entry = _proto_bytes(1, b"location") + _proto_bytes(2, external_location.encode())
        tensor += _proto_bytes(13, entry)
    tensor += b"".join(_proto_varint(14, value) for value in data_locations)
    graph = _proto_bytes(2, b"graph") + _proto_bytes(5, tensor)
    path = tmp_path / "wire-semantics.onnx"
    path.write_bytes(_proto_varint(1, 8) + _proto_bytes(7, graph))
    return path


def _write_result_growth_onnx(tmp_path: Path, *, kind: str, count: int = 10) -> Path:
    graph = _proto_bytes(2, b"graph")
    if kind == "python":
        graph += b"".join(
            _proto_bytes(1, _proto_bytes(3, f"node-{index}".encode()) + _proto_bytes(4, b"PythonOp"))
            for index in range(count)
        )
    elif kind in {"custom", "custom_python"}:
        graph += b"".join(
            _proto_bytes(
                1,
                _proto_bytes(3, f"node-{index}".encode())
                + _proto_bytes(4, b"Custom")
                + _proto_bytes(7, f"example.domain.{index}".encode()),
            )
            for index in range(count)
        )
        if kind == "custom_python":
            graph += _proto_bytes(1, _proto_bytes(3, b"python") + _proto_bytes(4, b"PythonOp"))
    elif kind == "external":
        for index in range(count):
            entry = _proto_bytes(1, b"location") + _proto_bytes(2, f"missing-{index}.bin".encode())
            tensor = (
                _proto_varint(2, int(TensorProto.UINT8))
                + _proto_bytes(8, f"W{index}".encode())
                + _proto_bytes(13, entry)
                + _proto_varint(14, int(TensorProto.EXTERNAL))
            )
            graph += _proto_bytes(5, tensor)
    elif kind == "tensor":
        for index in range(count):
            tensor = (
                _proto_varint(1, 1)
                + _proto_varint(2, int(TensorProto.UINT8))
                + _proto_bytes(8, f"W{index}".encode())
                + _proto_bytes(9, b"x")
            )
            graph += _proto_bytes(5, tensor)
    else:  # pragma: no cover - test helper contract
        raise ValueError(f"unknown ONNX result growth fixture: {kind}")
    path = tmp_path / f"result-growth-{kind}.onnx"
    path.write_bytes(_proto_varint(1, 8) + _proto_bytes(7, graph))
    return path


def _write_safe_external_data_then_failure_onnx(
    tmp_path: Path,
    *,
    failure: str,
    safe_count: int = 3,
) -> Path:
    graph = _proto_bytes(2, b"graph")
    for index in range(safe_count):
        location = f"safe-{index}.bin"
        (tmp_path / location).write_bytes(b"x")
        entry = _proto_bytes(1, b"location") + _proto_bytes(2, location.encode())
        tensor = (
            _proto_varint(1, 1)
            + _proto_varint(2, int(TensorProto.UINT8))
            + _proto_bytes(8, f"safe-{index}".encode())
            + _proto_bytes(13, entry)
            + _proto_varint(14, int(TensorProto.EXTERNAL))
        )
        graph += _proto_bytes(5, tensor)

    if failure == "traversal":
        failure_name = "traversal"
        failure_type = TensorProto.UINT8
        failure_entries = _proto_bytes(
            13,
            _proto_bytes(1, b"location") + _proto_bytes(2, b"../escape.bin"),
        )
    elif failure == "size_mismatch":
        failure_name = "size-mismatch"
        failure_type = TensorProto.FLOAT
        (tmp_path / "size-mismatch.bin").write_bytes(b"xxxx")
        failure_entries = _proto_bytes(
            13,
            _proto_bytes(1, b"location") + _proto_bytes(2, b"size-mismatch.bin"),
        ) + _proto_bytes(
            13,
            _proto_bytes(1, b"length") + _proto_bytes(2, b"1"),
        )
    else:  # pragma: no cover - test helper contract
        raise ValueError(f"unknown external data failure: {failure}")

    failure_tensor = (
        _proto_varint(1, 1)
        + _proto_varint(2, int(failure_type))
        + _proto_bytes(8, failure_name.encode())
        + failure_entries
        + _proto_varint(14, int(TensorProto.EXTERNAL))
    )
    graph += _proto_bytes(5, failure_tensor)
    return _write_onnx_payload(
        tmp_path,
        f"safe-external-data-then-{failure}.onnx",
        _proto_varint(1, 8) + _proto_bytes(7, graph),
    )


class TestLargeOnnxFileBackedInspection:
    """Regression coverage for bounded file-backed ONNX structural scans."""

    @staticmethod
    def _checks(result: Any, name: str) -> list[Any]:
        return [check for check in result.checks if check.name == name]

    def _assert_safety_budget_result(self, result: Any, reason: str) -> None:
        coverage = self._checks(result, "ONNX Structure Parse Coverage")
        assert result.success is False
        assert result.has_errors is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert any(
            check.status == CheckStatus.FAILED
            and check.severity == IssueSeverity.INFO
            and check.details["coverage_gap"] == reason
            and check.details["safety_budget_exhausted"] is True
            for check in coverage
        )
        assert not self._checks(result, "ONNX Model Parsing")

    def test_large_onnx_uses_file_backed_structure_without_max_read_rejection(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        model_path = _write_sparse_raw_onnx_model(tmp_path, raw_data_size=2 * 1024 * 1024)

        def _fail_string_parse(_data: bytes) -> Any:
            raise AssertionError("large ONNX scan should not parse from a full bytes buffer")

        monkeypatch.setattr(onnx, "load_model_from_string", _fail_string_parse)

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1024}).scan(str(model_path))

        assert result.bytes_scanned == model_path.stat().st_size
        assert result.metadata["onnx_structure_parse"]["parse_mode"] == "file_backed_structure"
        assert result.metadata["onnx_structure_parse"]["omitted_raw_data_bytes"] == 2 * 1024 * 1024
        assert "max_file_read_size_exceeded" not in result.metadata.get("scan_outcome_reasons", [])
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert "onnx_raw_detection_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
        assert result.metadata["onnx_network_detector_input"]["truncation_reason"] == "structured_text_unavailable"
        assert not any(
            check.status == CheckStatus.PASSED for check in self._checks(result, "Network Communication Detection")
        )
        assert any(
            check.details.get("coverage_gap") == "structured_text_unavailable"
            and check.details.get("detector") == "network_communication"
            for check in self._checks(result, "Raw Detector Analysis Coverage")
        )
        assert self._checks(result, "Custom Operator Domain Check")[-1].status == CheckStatus.PASSED
        assert self._checks(result, "Python Operator Detection")[-1].status == CheckStatus.PASSED
        assert self._checks(result, "Tensor Size Validation")[-1].status == CheckStatus.PASSED

    def test_explicit_onnx_max_file_read_size_still_fails_closed(self, tmp_path: Path) -> None:
        model_path = _write_sparse_raw_onnx_model(tmp_path, raw_data_size=4096)

        result = OnnxScanner(config={"max_file_read_size": 1024}).scan(str(model_path))

        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert result.metadata["scan_outcome_reasons"] == ["max_file_read_size_exceeded"]
        assert _failed_checks(result, "File Size Limit")

    def test_file_backed_large_onnx_still_flags_python_operator(self, tmp_path: Path) -> None:
        model_path = _write_sparse_raw_onnx_model(
            tmp_path,
            raw_data_size=2 * 1024 * 1024,
            op_type="PythonOp",
            filename="python-op.onnx",
        )

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1024}).scan(str(model_path))

        python_checks = self._checks(result, "Python Operator Detection")
        assert any(
            check.status == CheckStatus.FAILED and check.severity == IssueSeverity.CRITICAL for check in python_checks
        )
        assert "max_file_read_size_exceeded" not in result.metadata.get("scan_outcome_reasons", [])

    def test_file_backed_large_onnx_skips_unbounded_integrity_hash(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        model_path = _write_sparse_raw_onnx_model(tmp_path, raw_data_size=2 * 1024 * 1024)

        def _fail_hash(_scanner: OnnxScanner, _path: str) -> dict[str, str | None]:
            raise AssertionError("file-backed ONNX scan should not hash beyond the bounded pre-parse budget")

        monkeypatch.setattr(OnnxScanner, "calculate_file_hashes", _fail_hash)

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1024}).scan(str(model_path))

        integrity_checks = self._checks(result, "File Integrity Hash")
        assert integrity_checks[-1].status == CheckStatus.PASSED
        assert integrity_checks[-1].details["hash_calculation_skipped"] is True
        assert integrity_checks[-1].details["max_hash_bytes"] == 1024
        assert result.metadata["file_hashes"] == {"md5": None, "sha256": None, "sha512": None}
        assert result.metadata["onnx_structure_parse"]["parse_mode"] == "file_backed_structure"

    def test_file_backed_raw_detector_budget_is_not_incomplete_when_detectors_disabled(self, tmp_path: Path) -> None:
        model_path = _write_sparse_raw_onnx_model(tmp_path, raw_data_size=2 * 1024 * 1024)

        result = OnnxScanner(
            config={
                "onnx_raw_detector_max_bytes": 1024,
                "check_jit_script": False,
                "check_network_comm": False,
            },
        ).scan(str(model_path))

        assert result.metadata["onnx_structure_parse"]["parse_mode"] == "file_backed_structure"
        assert result.metadata["disabled_checks"] == [
            "JIT/Script Code Execution Detection",
            "Network Communication Detection",
        ]
        assert "onnx_raw_detection_analysis_incomplete" not in result.metadata.get("scan_outcome_reasons", [])
        assert not self._checks(result, "Raw Detector Analysis Coverage")

    def test_file_backed_external_data_controls_preserved(self, tmp_path: Path) -> None:
        traversal = create_onnx_model(
            tmp_path,
            external=True,
            external_path="../escape.bin",
            missing_external=True,
        )
        traversal_result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(traversal))
        assert traversal_result.metadata["onnx_structure_parse"]["parse_mode"] == "file_backed_structure"
        assert any("External Data Path Traversal" in check.name for check in traversal_result.checks)

        declared_length = create_onnx_model(
            tmp_path,
            external=True,
            external_path="weights.bin",
            external_metadata={"length": "1"},
            external_file_bytes=b"\x00" * 8,
            tensor_shape=(2,),
        )
        declared_length_result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(declared_length))
        size_checks = self._checks(declared_length_result, "External Data Size Validation")
        assert any(
            check.status == CheckStatus.FAILED and check.severity == IssueSeverity.CRITICAL for check in size_checks
        )

    @pytest.mark.parametrize(
        ("writer", "reason"),
        [
            (_write_malformed_declared_length_onnx, "declared_length_out_of_bounds"),
            (_write_duplicate_graph_onnx, "duplicate_singular_message"),
            (_write_invalid_field_zero_onnx, "invalid_field_number_zero"),
            (_write_out_of_range_field_onnx, "field_number_out_of_range"),
            (_write_invalid_wire_type_onnx, "unsupported_wire_type"),
            (_write_terminal_varint_onnx, "truncated_varint"),
        ],
    )
    def test_file_backed_malformed_or_bomb_onnx_fails_closed(
        self,
        tmp_path: Path,
        writer: Any,
        reason: str,
    ) -> None:
        model_path = writer(tmp_path)

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        parse_checks = self._checks(result, "ONNX Model Parsing")
        assert result.success is False
        assert any(check.status == CheckStatus.FAILED and reason in str(check.details) for check in parse_checks)
        assert "max_file_read_size_exceeded" not in result.metadata.get("scan_outcome_reasons", [])

    @pytest.mark.parametrize(
        ("writer", "reason"),
        [
            (_write_deeply_nested_onnx, "protobuf_nesting_limit_exceeded"),
            (_write_tensor_rank_bomb_onnx, "tensor_rank_limit_exceeded"),
        ],
    )
    def test_file_backed_structure_budgets_are_inconclusive(
        self,
        tmp_path: Path,
        writer: Any,
        reason: str,
    ) -> None:
        model_path = writer(tmp_path)

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        self._assert_safety_budget_result(result, reason)

    def test_file_backed_packed_tensor_payload_counts_are_not_metadata_bombs(self, tmp_path: Path) -> None:
        model_path = _write_packed_float_tensor_payload_onnx(tmp_path)

        model, state = onnx_scanner_module._load_onnx_structure_file_backed(
            str(model_path),
            model_path.stat().st_size,
        )
        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        assert len(model.graph.initializer[0].float_data) == 1_000_001
        assert state.coverage_gaps == {}
        assert result.metadata["onnx_structure_parse"]["parse_mode"] == "file_backed_structure"
        assert not any(
            "tensor_data_sequence_limit_exceeded" in str(check.details)
            for check in _failed_checks(result, "ONNX Model Parsing")
        )

    def test_file_backed_large_string_data_payload_matches_native_parser(self, tmp_path: Path) -> None:
        payload_size = 1_000_001
        model_path = _write_large_string_data_payload_onnx(tmp_path, payload_size=payload_size)

        native = onnx.load_model_from_string(model_path.read_bytes())
        lite, state = onnx_scanner_module._load_onnx_structure_file_backed(
            str(model_path),
            model_path.stat().st_size,
        )
        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        assert len(native.graph.initializer[0].string_data) == len(lite.graph.initializer[0].string_data) == 1
        assert len(native.graph.initializer[0].string_data[0]) == payload_size
        assert sum(len(value) for value in lite.graph.initializer[0].string_data) == payload_size
        assert state.coverage_gaps == {}
        assert not any(
            check.name == "ONNX Model Parsing" and "tensor_string_data_bytes_limit_exceeded" in str(check.details)
            for check in result.checks
        )

    def test_file_backed_wire_format_matches_in_memory_operator_detection(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(
            tmp_path,
            custom=True,
            custom_domain="",
            custom_op_type="PythonOp",
            include_initializer=False,
        )

        in_memory = OnnxScanner(
            config={"check_jit_script": False, "check_network_comm": False},
        ).scan(str(model_path))
        file_backed = OnnxScanner(
            config={
                "onnx_raw_detector_max_bytes": 1,
                "check_jit_script": False,
                "check_network_comm": False,
            },
        ).scan(str(model_path))

        assert in_memory.metadata["onnx_structure_parse"]["parse_mode"] == "in_memory_model_proto"
        assert file_backed.metadata["onnx_structure_parse"]["parse_mode"] == "file_backed_structure"
        assert any(
            check.details["op_type"] == "PythonOp" for check in _failed_checks(in_memory, "Python Operator Detection")
        )
        assert any(
            check.details["op_type"] == "PythonOp" for check in _failed_checks(file_backed, "Python Operator Detection")
        )

    def test_function_proto_unknown_tensor_field_matches_onnx_1_21_schema(self, tmp_path: Path) -> None:
        model_path = _write_function_schema_near_match_onnx(tmp_path)

        fields_by_number = {field.number: field for field in onnx.FunctionProto.DESCRIPTOR.fields}
        native = onnx.load_model_from_string(model_path.read_bytes())
        lite, state = onnx_scanner_module._load_onnx_structure_file_backed(
            str(model_path),
            model_path.stat().st_size,
        )

        native_tensors = [
            tensor
            for tensors in onnx_scanner_module._iter_model_external_data_tensor_groups(native)
            for tensor in tensors
        ]
        lite_tensors = [
            tensor
            for tensors in onnx_scanner_module._iter_model_external_data_tensor_groups(lite)
            for tensor in tensors
        ]

        assert fields_by_number[14].name == "metadata_props"
        assert {15, 16}.isdisjoint(fields_by_number)
        assert native.functions[0].metadata_props[0].key == "owner"
        assert native.functions[0].metadata_props[0].value == "modelaudit"
        assert native_tensors == lite_tensors == []
        assert state.coverage_gaps == {"unknown_protobuf_fields": 2}
        assert state.unknown_field_count == 2
        assert {sample["field_number"] for sample in state.unknown_field_samples} == {15, 16}

        result = OnnxScanner(
            config={
                "onnx_raw_detector_max_bytes": 1,
                "check_jit_script": False,
                "check_network_comm": False,
            },
        ).scan(str(model_path))
        coverage_check = self._checks(result, "ONNX Structure Parse Coverage")[-1]
        structure_metadata = result.metadata["onnx_structure_parse"]
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert coverage_check.status == CheckStatus.FAILED
        assert coverage_check.details["coverage_gaps"] == {"unknown_protobuf_fields": 2}
        assert structure_metadata["unknown_field_count"] == 2
        assert {sample["field_number"] for sample in structure_metadata["unknown_field_samples"]} == {15, 16}

        in_memory_result = OnnxScanner(
            config={
                "check_jit_script": False,
                "check_network_comm": False,
            },
        ).scan(str(model_path))
        in_memory_checks = self._checks(in_memory_result, "ONNX Structure Parse Coverage")
        in_memory_structure_metadata = in_memory_result.metadata["onnx_structure_parse"]
        assert in_memory_result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert in_memory_checks[-1].details["coverage_gaps"] == {"unknown_protobuf_fields": 1}
        assert in_memory_structure_metadata["parse_mode"] == "in_memory_model_proto"
        assert in_memory_structure_metadata["unknown_field_count"] == 1
        assert in_memory_structure_metadata["unknown_field_bytes_discarded"] > 0
        assert in_memory_structure_metadata["unknown_field_detection"] == "discard_unknown_fields_byte_size"

    def test_in_memory_unknown_check_does_not_reject_valid_repeated_graph_field(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model_path.write_bytes(model_path.read_bytes() + _proto_bytes(7, b""))

        native = onnx.load_model_from_string(model_path.read_bytes())
        onnx.checker.check_model(native)
        result = OnnxScanner(
            config={
                "check_jit_script": False,
                "check_network_comm": False,
            },
        ).scan(str(model_path))

        assert result.success is True
        assert result.metadata["onnx_structure_parse"] == {"parse_mode": "in_memory_model_proto"}
        assert not [check for check in self._checks(result, "ONNX Model Parsing") if check.status == CheckStatus.FAILED]

    def test_forced_file_backed_schema_does_not_reopen_path_or_validate_format(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        model_path = create_onnx_model(tmp_path)
        monkeypatch.setattr(
            onnx.checker,
            "check_model",
            lambda _model_or_path: pytest.fail("file-backed ONNX must not reopen a path for schema validation"),
        )

        result = OnnxScanner(
            config={
                "onnx_raw_detector_max_bytes": 1,
                "check_jit_script": False,
                "check_network_comm": False,
            }
        ).scan(str(model_path))

        schema_check = self._checks(result, "ONNX Schema Validation")[-1]
        assert schema_check.status == CheckStatus.FAILED
        assert schema_check.details["reason"] == "file_backed_structure_not_full_model_proto"
        assert schema_check.details["parse_mode"] == "file_backed_structure"
        assert schema_check.details["file_backed_structure"] is True
        assert result.metadata.get("validated_format") is None

    @pytest.mark.parametrize(
        ("data_locations", "expected"),
        [
            ((int(TensorProto.EXTERNAL), 2), int(TensorProto.EXTERNAL)),
            ((2, int(TensorProto.EXTERNAL)), int(TensorProto.EXTERNAL)),
            ((2,), int(TensorProto.DEFAULT)),
        ],
    )
    def test_file_backed_varints_and_proto2_enum_match_native_parser(
        self,
        tmp_path: Path,
        data_locations: tuple[int, ...],
        expected: int,
    ) -> None:
        model_path = _write_wire_semantics_onnx(tmp_path, data_locations=data_locations)
        native = onnx.load_model_from_string(model_path.read_bytes())
        lite, _state = onnx_scanner_module._load_onnx_structure_file_backed(
            str(model_path),
            model_path.stat().st_size,
        )

        assert native.graph.initializer[0].data_type == lite.graph.initializer[0].data_type == -1
        assert native.graph.initializer[0].data_location == lite.graph.initializer[0].data_location == expected

    def test_file_backed_unknown_enum_does_not_hide_external_traversal_cves(self, tmp_path: Path) -> None:
        model_path = _write_wire_semantics_onnx(
            tmp_path,
            data_locations=(int(TensorProto.EXTERNAL), 2),
            external_location="../escape.bin",
        )

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        cves = {check.details.get("cve_id") for check in result.checks}
        assert {"CVE-2022-25882", "CVE-2025-51480"}.issubset(cves)

    def test_disabled_raw_detector_metadata_matches_in_memory_and_file_backed(self, tmp_path: Path) -> None:
        model_path = _write_sparse_raw_onnx_model(tmp_path, raw_data_size=4096)
        config = {"check_jit_script": False, "check_network_comm": False}

        in_memory = OnnxScanner(config=config).scan(str(model_path))
        file_backed = OnnxScanner(config={**config, "onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        assert in_memory.metadata["disabled_checks"] == file_backed.metadata["disabled_checks"]
        assert in_memory.metadata["disabled_checks"] == [
            "JIT/Script Code Execution Detection",
            "Network Communication Detection",
        ]
        assert "onnx_raw_detection_analysis_incomplete" not in in_memory.metadata.get("scan_outcome_reasons", [])
        assert "onnx_raw_detection_analysis_incomplete" not in file_backed.metadata.get("scan_outcome_reasons", [])
        assert not self._checks(in_memory, "Raw Detector Analysis Coverage")
        assert not self._checks(file_backed, "Raw Detector Analysis Coverage")

    @pytest.mark.parametrize(
        ("writer", "reason"),
        [
            (_write_many_node_attributes_onnx, "node_attribute_limit_exceeded"),
            (_write_many_external_data_entries_onnx, "external_data_entry_limit_exceeded"),
            (_write_many_string_data_entries_onnx, "tensor_string_data_limit_exceeded"),
        ],
    )
    def test_file_backed_repeated_field_bombs_fail_closed(
        self,
        tmp_path: Path,
        writer: Any,
        reason: str,
    ) -> None:
        model_path = writer(tmp_path)

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        self._assert_safety_budget_result(result, reason)
        assert "max_file_read_size_exceeded" not in result.metadata.get("scan_outcome_reasons", [])

    @pytest.mark.parametrize(
        ("writer", "reason"),
        [
            (_write_function_value_info_bomb_onnx, "function_value_info_limit_exceeded"),
            (_write_training_binding_bomb_onnx, "training_initialization_binding_limit_exceeded"),
        ],
    )
    def test_file_backed_function_and_training_repeated_fields_are_bounded(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        writer: Any,
        reason: str,
    ) -> None:
        monkeypatch.setattr(onnx_scanner_module, "_ONNX_STRUCTURE_MAX_REPEATED_SUBMESSAGES", 2)
        model_path = writer(tmp_path)

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        self._assert_safety_budget_result(result, reason)

    @pytest.mark.parametrize(
        ("writer", "constant_name", "constant_value", "reason"),
        [
            (
                _write_aggregate_object_bomb_onnx,
                "_ONNX_STRUCTURE_MAX_RETAINED_OBJECTS",
                4,
                "retained_object_limit_exceeded",
            ),
            (
                _write_aggregate_string_bomb_onnx,
                "_ONNX_STRUCTURE_MAX_RETAINED_STRING_BYTES",
                8,
                "retained_string_bytes_limit_exceeded",
            ),
            (
                _write_aggregate_sequence_entry_bomb_onnx,
                "_ONNX_STRUCTURE_MAX_RETAINED_SEQUENCE_ENTRIES",
                4,
                "retained_sequence_entries_limit_exceeded",
            ),
        ],
    )
    def test_file_backed_aggregate_object_and_string_budgets_fail_closed(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        writer: Any,
        constant_name: str,
        constant_value: int,
        reason: str,
    ) -> None:
        monkeypatch.setattr(onnx_scanner_module, constant_name, constant_value)
        model_path = writer(tmp_path)

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        self._assert_safety_budget_result(result, reason)

    @pytest.mark.parametrize(
        ("writer", "constant_name", "constant_value", "reason"),
        [
            (_write_tensor_rank_bomb_onnx, None, None, "tensor_rank_limit_exceeded"),
            (
                _write_aggregate_object_bomb_onnx,
                "_ONNX_STRUCTURE_MAX_RETAINED_OBJECTS",
                4,
                "retained_object_limit_exceeded",
            ),
        ],
    )
    def test_structure_safety_budgets_are_uncached_exit_2(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        writer: Any,
        constant_name: str | None,
        constant_value: int | None,
        reason: str,
    ) -> None:
        if constant_name is not None:
            monkeypatch.setattr(onnx_scanner_module, constant_name, constant_value)
        model_path = writer(tmp_path)
        cache_dir = tmp_path / "safety-budget-cache"
        reset_cache_manager()
        try:
            result = scan_model_directory_or_file(
                str(model_path),
                cache_scan_results=True,
                cache_dir=str(cache_dir),
                onnx_raw_detector_max_bytes=1,
            )

            assert result.success is False
            assert determine_exit_code(result) == 2
            assert result.content_hash is None
            assert any(
                check.name == "ONNX Structure Parse Coverage"
                and check.severity == IssueSeverity.INFO
                and check.details.get("coverage_gap") == reason
                for check in result.checks
            )
            assert get_cache_manager(str(cache_dir), enabled=True).get_stats()["total_entries"] == 0
        finally:
            reset_cache_manager()

    @pytest.mark.parametrize("kind", ["tensor", "sparse", "training"])
    def test_file_backed_retained_allocation_budget_covers_eager_children(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        kind: str,
    ) -> None:
        monkeypatch.setattr(onnx_scanner_module, "_ONNX_STRUCTURE_MAX_RETAINED_ALLOCATION_BYTES", 4096)
        model_path = _write_empty_repeated_models(tmp_path, kind=kind)

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        coverage = self._checks(result, "ONNX Structure Parse Coverage")
        assert result.success is False
        assert result.has_errors is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert coverage[-1].severity == IssueSeverity.INFO
        assert coverage[-1].details["coverage_gap"] == "retained_allocation_budget_exceeded"
        assert coverage[-1].details["safety_budget_exhausted"] is True
        assert not self._checks(result, "ONNX Model Parsing")

    def test_file_backed_parse_checks_for_cancellation(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        model_path = _write_aggregate_object_bomb_onnx(tmp_path)
        calls = 0
        loader_invoked = False
        original_loader = onnx_scanner_module._load_onnx_structure_file_backed

        def interrupt_during_parse(_scanner: OnnxScanner) -> None:
            nonlocal calls
            if loader_invoked:
                calls += 1
                raise KeyboardInterrupt

        def tracking_loader(*args: Any, **kwargs: Any) -> Any:
            nonlocal loader_invoked
            loader_invoked = True
            return original_loader(*args, **kwargs)

        monkeypatch.setattr(OnnxScanner, "check_interrupted", interrupt_during_parse)
        monkeypatch.setattr(onnx_scanner_module, "_load_onnx_structure_file_backed", tracking_loader)

        with pytest.raises(KeyboardInterrupt):
            OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))
        assert loader_invoked is True
        assert calls == 1

    def test_parse_cancellation_wins_at_work_budget_boundary(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(onnx_scanner_module, "_ONNX_STRUCTURE_MAX_PARSE_STEPS", 1)
        calls = 0

        def cancel() -> None:
            nonlocal calls
            calls += 1
            raise KeyboardInterrupt

        state = onnx_scanner_module._OnnxStructureParseState(interrupt_check=cancel, parse_steps=1)

        with pytest.raises(KeyboardInterrupt):
            state.check_interrupted()
        assert calls == 1

    def test_file_backed_unknown_field_parse_work_is_bounded(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(onnx_scanner_module, "_ONNX_STRUCTURE_MAX_PARSE_STEPS", 20)
        model_path = _write_unknown_field_parse_work_bomb_onnx(tmp_path)

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        self._assert_safety_budget_result(result, "protobuf_parse_step_limit_exceeded")

        cache_dir = tmp_path / "parse-work-cache"
        reset_cache_manager()
        try:
            aggregate = scan_model_directory_or_file(
                str(model_path),
                cache_scan_results=True,
                cache_dir=str(cache_dir),
                onnx_raw_detector_max_bytes=1,
            )
            assert aggregate.success is False
            assert determine_exit_code(aggregate) == 2
            assert aggregate.content_hash is None
            assert get_cache_manager(str(cache_dir), enabled=True).get_stats()["total_entries"] == 0
        finally:
            reset_cache_manager()

    @pytest.mark.parametrize(
        ("field_number", "data_type", "field_name"),
        [
            (5, int(TensorProto.INT32), "int32_data"),
            (7, int(TensorProto.INT64), "int64_data"),
            (11, int(TensorProto.UINT64), "uint64_data"),
        ],
    )
    def test_file_backed_packed_integer_payloads_skip_per_element_parse_work(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        field_number: int,
        data_type: int,
        field_name: str,
    ) -> None:
        monkeypatch.setattr(onnx_scanner_module, "_ONNX_STRUCTURE_MAX_PARSE_STEPS", 20)
        model_path = _write_packed_integer_tensor_payload_onnx(
            tmp_path,
            field_number=field_number,
            data_type=data_type,
        )

        native = onnx.load_model_from_string(model_path.read_bytes())
        onnx.checker.check_model(native)
        lite, state = onnx_scanner_module._load_onnx_structure_file_backed(
            str(model_path),
            model_path.stat().st_size,
        )
        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        native_values = getattr(native.graph.initializer[0], field_name)
        lite_values = getattr(lite.graph.initializer[0], field_name)
        assert len(native_values) == 100
        assert len(lite_values) >= len(native_values)
        assert state.parse_steps == state.fields_seen
        assert state.omitted_packed_varint_fields == 1
        assert state.omitted_packed_varint_bytes == 200
        assert result.metadata["onnx_structure_parse"]["omitted_packed_varint_bytes"] == 200
        assert not any("protobuf_parse_step_limit_exceeded" in str(check.details) for check in result.checks)

    def test_file_backed_loader_detects_same_size_source_mutation(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path)
        source_stat = model_path.stat()
        mutated = False

        def mutate_timestamp() -> None:
            nonlocal mutated
            if mutated:
                return
            mutated = True
            os.utime(
                model_path,
                ns=(source_stat.st_atime_ns, source_stat.st_mtime_ns + 1_000_000_000),
            )

        with pytest.raises(onnx_scanner_module._OnnxStructureParseError) as exc_info:
            onnx_scanner_module._load_onnx_structure_file_backed(
                str(model_path),
                source_stat.st_size,
                mutate_timestamp,
                expected_stat=source_stat,
            )

        assert mutated is True
        assert exc_info.value.reason == "source_changed_during_parse"

    def test_file_backed_python_operator_results_are_aggregated(self, tmp_path: Path) -> None:
        model_path = _write_result_growth_onnx(tmp_path, kind="python", count=100)

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        python_checks = [
            check for check in self._checks(result, "Python Operator Detection") if check.status == CheckStatus.FAILED
        ]
        assert len(python_checks) == 1
        assert python_checks[0].severity == IssueSeverity.CRITICAL
        assert python_checks[0].details["occurrence_count"] == 100
        assert len(python_checks[0].details["representative_nodes"]) <= 5

    @pytest.mark.parametrize("kind", ["custom", "external"])
    def test_file_backed_distinct_result_groups_are_bounded_and_fail_closed(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        kind: str,
    ) -> None:
        monkeypatch.setattr(onnx_scanner_module, "_ONNX_RESULT_MAX_DISTINCT_GROUPS", 2)
        model_path = _write_result_growth_onnx(tmp_path, kind=kind, count=10)

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        coverage = self._checks(result, "ONNX Result Reporting Coverage")
        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert "onnx_result_reporting_incomplete" in result.metadata["scan_outcome_reasons"]
        assert coverage[-1].details["omitted_count"] == 8
        if kind == "custom":
            assert len(self._checks(result, "Custom Operator Domain Check")) == 2
            assert len(result.metadata["custom_domains"]) == 2
        else:
            assert len(self._checks(result, "External Data Reference Check")) == 2

    def test_external_traversal_findings_are_not_starved_by_safe_result_groups(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(onnx_scanner_module, "_ONNX_RESULT_MAX_DISTINCT_GROUPS", 2)
        model_path = _write_safe_external_data_then_failure_onnx(tmp_path, failure="traversal")

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        assert len(self._checks(result, "External Data Reference Check")) == 2
        assert self._checks(result, "ONNX Result Reporting Coverage")[-1].details["omitted_count"] == 1
        cves = {check.details.get("cve_id") for check in result.checks}
        assert {"CVE-2022-25882", "CVE-2025-51480"}.issubset(cves)

        aggregate = scan_model_directory_or_file(
            str(model_path),
            recursive=False,
            onnx_raw_detector_max_bytes=1,
        )
        assert determine_exit_code(aggregate) == 1

    def test_external_size_failures_are_not_starved_by_safe_result_groups(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(onnx_scanner_module, "_ONNX_RESULT_MAX_DISTINCT_GROUPS", 2)
        model_path = _write_safe_external_data_then_failure_onnx(
            tmp_path,
            failure="size_mismatch",
            safe_count=2,
        )

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        size_failures = [
            check
            for check in self._checks(result, "External Data Size Validation")
            if check.status == CheckStatus.FAILED and check.severity == IssueSeverity.CRITICAL
        ]
        size_passes = [
            check
            for check in self._checks(result, "External Data Size Validation")
            if check.status == CheckStatus.PASSED
        ]
        assert len(self._checks(result, "External Data Reference Check")) == 2
        assert len(size_passes) == 1
        assert size_passes[0].details["affected_tensor_count"] == 2
        assert size_failures
        assert size_failures[0].details["tensor"] == "size-mismatch"
        assert size_failures[0].details["affected_tensor_count"] == 1

        aggregate = scan_model_directory_or_file(
            str(model_path),
            recursive=False,
            onnx_raw_detector_max_bytes=1,
        )
        assert determine_exit_code(aggregate) == 1

    def test_file_backed_tensor_size_results_are_aggregated(self, tmp_path: Path) -> None:
        model_path = _write_result_growth_onnx(tmp_path, kind="tensor", count=100)

        result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1}).scan(str(model_path))

        tensor_checks = self._checks(result, "Tensor Size Validation")
        assert len(tensor_checks) == 1
        assert tensor_checks[0].status == CheckStatus.PASSED
        assert tensor_checks[0].details["validated_tensor_count"] == 100
        assert len(tensor_checks[0].details["sample_tensors"]) == 5

    @pytest.mark.parametrize(("kind", "expected_exit_code"), [("custom", 2), ("custom_python", 1)])
    def test_result_reporting_overflow_has_explicit_exit_and_cache_semantics(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        kind: str,
        expected_exit_code: int,
    ) -> None:
        monkeypatch.setattr(onnx_scanner_module, "_ONNX_RESULT_MAX_DISTINCT_GROUPS", 2)
        model_path = _write_result_growth_onnx(tmp_path, kind=kind, count=10)
        cache_dir = tmp_path / "cache"
        reset_cache_manager()
        try:
            result = scan_model_directory_or_file(
                str(model_path),
                cache_scan_results=True,
                cache_dir=str(cache_dir),
                onnx_raw_detector_max_bytes=1,
            )

            assert result.success is False
            assert determine_exit_code(result) == expected_exit_code
            assert result.content_hash is None
            metadata = result.file_metadata[str(model_path)]
            assert metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
            assert "onnx_result_reporting_incomplete" in metadata["scan_outcome_reasons"]
            assert get_cache_manager(str(cache_dir), enabled=True).get_stats()["total_entries"] == 0
        finally:
            reset_cache_manager()

    @pytest.mark.integration
    @pytest.mark.parametrize(
        ("repo_id", "revision", "expected_size", "expected_sha256"),
        [
            (
                "sentence-transformers/paraphrase-multilingual-mpnet-base-v2",
                "4328cf26390c98c5e3c738b4460a05b95f4911f5",
                1_110_068_629,
                "253e00bb467fcdcac714a7b2443330c28ffbecb6d1f791c92caaf2af468bfbaa",
            ),
            (
                "BAAI/bge-reranker-base",
                "2cfc18c9415c912f9d8155881c133215df768a70",
                1_112_459_588,
                "15b9a8c3da82eddf263df571281166e00e9308fe19d077084b642ebfcaf06d2b",
            ),
        ],
    )
    def test_pinned_huggingface_large_onnx_reaches_file_backed_terminal_scan(
        self,
        monkeypatch: pytest.MonkeyPatch,
        repo_id: str,
        revision: str,
        expected_size: int,
        expected_sha256: str,
    ) -> None:
        from huggingface_hub import hf_hub_download

        def _fail_string_parse(_data: bytes) -> Any:
            raise AssertionError("pinned large ONNX scan should not parse from a full bytes buffer")

        original_raw_input = OnnxScanner._read_onnx_raw_detector_input
        raw_detector_reads: list[tuple[int, int, bool]] = []

        def _tracking_raw_input(scanner: OnnxScanner, raw_path: str, file_size: int, max_bytes: int) -> bytes | None:
            data = original_raw_input(scanner, raw_path, file_size, max_bytes)
            raw_detector_reads.append((file_size, max_bytes, data is None))
            return data

        monkeypatch.setattr(onnx, "load_model_from_string", _fail_string_parse)
        monkeypatch.setattr(OnnxScanner, "_read_onnx_raw_detector_input", _tracking_raw_input)

        try:
            path = Path(
                hf_hub_download(
                    repo_id=repo_id,
                    revision=revision,
                    filename="onnx/model.onnx",
                ),
            )
        except Exception as exc:
            if is_huggingface_rate_limit_error(exc):
                pytest.skip("Hugging Face rate-limited the pinned ONNX download")
            raise

        assert path.stat().st_size == expected_size
        assert _sha256_file(path) == expected_sha256

        tracemalloc.start()
        start = time.monotonic()
        result = OnnxScanner().scan(str(path))
        _current_bytes, peak_bytes = tracemalloc.get_traced_memory()
        elapsed_seconds = time.monotonic() - start
        tracemalloc.stop()

        assert path.stat().st_size == expected_size
        assert result.bytes_scanned == path.stat().st_size
        assert result.success is False
        assert result.has_errors is False
        assert set(result.metadata["scan_outcome_reasons"]) == {
            "onnx_raw_detection_analysis_incomplete",
            "onnx_schema_validation_failed",
        }
        assert result.metadata["onnx_structure_parse"]["parse_mode"] == "file_backed_structure"
        assert result.metadata["onnx_structure_parse"]["omitted_raw_data_bytes"] > 1_000_000_000
        assert result.metadata["onnx_structure_parse"]["retained_object_count"] > 0
        assert result.metadata["onnx_structure_parse"]["retained_string_bytes"] < 64 * 1024 * 1024
        assert result.metadata["onnx_structure_parse"]["retained_allocation_bytes"] < 128 * 1024 * 1024
        assert result.metadata["onnx_structure_parse"]["fields_seen"] > 0
        assert result.metadata["onnx_structure_parse"]["coverage_gaps"] == {}
        assert "max_file_read_size_exceeded" not in result.metadata.get("scan_outcome_reasons", [])
        assert raw_detector_reads == [(expected_size, 512 * 1024 * 1024, True)]
        assert elapsed_seconds < 180
        assert peak_bytes < 256 * 1024 * 1024
        assert any(
            check.name == "Python Operator Detection" and check.status == CheckStatus.PASSED for check in result.checks
        )
        assert not any(
            "External Data" in check.name
            and check.status == CheckStatus.FAILED
            and check.severity == IssueSeverity.CRITICAL
            for check in result.checks
        )


class TestRawDetectorCoverage:
    """Tests for ONNX raw JIT/network detector coverage gaps."""

    _INCONCLUSIVE_REASON = "onnx_raw_detection_analysis_incomplete"

    @staticmethod
    def _coverage_checks(result: Any) -> list[Any]:
        return [c for c in result.checks if c.name == "Raw Detector Analysis Coverage"]

    @staticmethod
    def _network_detection_checks(result: Any) -> list[Any]:
        return [c for c in result.checks if c.name == "Network Communication Detection"]

    def test_structured_network_extraction_skips_numeric_tensor_payloads(self) -> None:
        class RepeatedPayload:
            def __iter__(self) -> Any:
                raise AssertionError("numeric tensor payload field was enumerated")

        class TensorField:
            LABEL_REPEATED = 3
            TYPE_MESSAGE = 11
            TYPE_BYTES = 12
            TYPE_STRING = 9
            name = "float_data"
            label = LABEL_REPEATED
            type = 2

        class TensorDescriptor:
            full_name = "onnx.TensorProto"

            def __init__(self) -> None:
                self.fields = [TensorField()]

        class TensorMessage:
            def __init__(self) -> None:
                self.DESCRIPTOR = TensorDescriptor()
                self.float_data = RepeatedPayload()

        collector = onnx_scanner_module._OnnxNetworkTextCollector(
            max_bytes=1024,
            max_fields=10,
            check_interrupted=lambda: None,
        )

        onnx_scanner_module._collect_onnx_proto_text_fields(collector, TensorMessage(), "tensor")

        detector_input = collector.finish()
        assert detector_input.field_count == 0
        assert detector_input.sections == ()

    def test_structured_network_extraction_bounds_empty_repeated_messages(self) -> None:
        iterations: list[int] = []

        class EmptyMessage:
            class Descriptor:
                fields: ClassVar[tuple[Any, ...]] = ()

            DESCRIPTOR = Descriptor()

        class RepeatedMessageField:
            LABEL_REPEATED = 3
            TYPE_MESSAGE = 11
            TYPE_BYTES = 12
            TYPE_STRING = 9
            name = "node"
            label = LABEL_REPEATED
            type = TYPE_MESSAGE

        class ParentDescriptor:
            fields: ClassVar[tuple[Any, ...]] = (RepeatedMessageField(),)

        class RepeatedMessages:
            def __iter__(self) -> Any:
                for index in range(100):
                    iterations.append(index)
                    yield EmptyMessage()

        class ParentMessage:
            DESCRIPTOR = ParentDescriptor()
            node = RepeatedMessages()

        collector = onnx_scanner_module._OnnxNetworkTextCollector(
            max_bytes=1024,
            max_fields=4,
            check_interrupted=lambda: None,
        )

        onnx_scanner_module._collect_onnx_proto_text_fields(collector, ParentMessage(), "model")

        detector_input = collector.finish()
        assert len(iterations) == 5
        assert detector_input.truncated is True
        assert detector_input.omitted_field_count == 1
        assert detector_input.field_count == 0

    def test_structured_network_extraction_bounds_empty_repeated_scalar_fields(self) -> None:
        iterations: list[int] = []

        class RepeatedStringField:
            LABEL_REPEATED = 3
            TYPE_MESSAGE = 11
            TYPE_BYTES = 12
            TYPE_STRING = 9
            name = "input"
            label = LABEL_REPEATED
            type = TYPE_STRING

        class Descriptor:
            fields: ClassVar[tuple[Any, ...]] = (RepeatedStringField(),)

        class RepeatedValues:
            def __iter__(self) -> Any:
                for index in range(100):
                    iterations.append(index)
                    yield ""

        class Message:
            DESCRIPTOR = Descriptor()
            input = RepeatedValues()

        collector = onnx_scanner_module._OnnxNetworkTextCollector(
            max_bytes=1024,
            max_fields=3,
            check_interrupted=lambda: None,
        )

        onnx_scanner_module._collect_onnx_proto_text_fields(collector, Message(), "model.graph.node[0]")

        detector_input = collector.finish()
        assert len(iterations) == 4
        assert detector_input.truncated is True
        assert detector_input.omitted_field_count == 1
        assert detector_input.field_count == 0

    def test_structured_network_extraction_counts_repeated_scalar_values_once(self) -> None:
        iterations: list[int] = []

        class RepeatedStringField:
            LABEL_REPEATED = 3
            TYPE_MESSAGE = 11
            TYPE_BYTES = 12
            TYPE_STRING = 9
            name = "input"
            label = LABEL_REPEATED
            type = TYPE_STRING

        class Descriptor:
            fields: ClassVar[tuple[Any, ...]] = (RepeatedStringField(),)

        class RepeatedValues:
            def __iter__(self) -> Any:
                for index, value in enumerate(("alpha", "beta", "gamma")):
                    iterations.append(index)
                    yield value

        class Message:
            DESCRIPTOR = Descriptor()
            input = RepeatedValues()

        collector = onnx_scanner_module._OnnxNetworkTextCollector(
            max_bytes=1024,
            max_fields=2,
            check_interrupted=lambda: None,
        )

        onnx_scanner_module._collect_onnx_proto_text_fields(collector, Message(), "model.graph.node[0]")

        detector_input = collector.finish()
        assert len(iterations) == 3
        assert detector_input.truncated is True
        assert detector_input.omitted_field_count == 1
        assert detector_input.field_count == 2
        (section,) = detector_input.sections
        assert section.data == b"model.graph.node[0].input[0]: alpha\nmodel.graph.node[0].input[1]: beta\n"

    def test_hasfield_value_error_falls_back_to_attribute_traversal(self) -> None:
        graph = object()
        tensor = object()

        class SparseTensor:
            values = "values"
            indices = "indices"

        class Attribute:
            g = graph
            t = tensor
            sparse_tensor = SparseTensor()

            def __init__(self) -> None:
                self.graphs: list[Any] = []
                self.tensors: list[Any] = []
                self.sparse_tensors: list[Any] = []

            def HasField(self, _name: str) -> bool:
                raise ValueError("presence not supported")

        attribute = Attribute()

        assert list(onnx_scanner_module._iter_attribute_graphs(attribute)) == [graph]
        assert list(onnx_scanner_module._iter_attribute_external_data_tensors(attribute)) == [
            tensor,
            "values",
            "indices",
        ]

    def _assert_inconclusive_exit2(self, model_path: Path, direct: Any, *, detector: str) -> None:
        aggregate = scan_model_directory_or_file(str(model_path), recursive=False)
        metadata = next(iter(aggregate.file_metadata.values()))
        coverage_checks = self._coverage_checks(direct)

        assert direct.success is False
        assert direct.has_errors is False
        assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert self._INCONCLUSIVE_REASON in direct.metadata["scan_outcome_reasons"]
        assert len(coverage_checks) == 1
        assert coverage_checks[0].status == CheckStatus.FAILED
        assert coverage_checks[0].severity == IssueSeverity.INFO
        assert coverage_checks[0].details["coverage_gap"] == "analysis_failed"
        assert coverage_checks[0].details["detector"] == detector
        assert aggregate.success is False
        assert metadata.get("scan_outcome") == INCONCLUSIVE_SCAN_OUTCOME
        assert self._INCONCLUSIVE_REASON in metadata.get("scan_outcome_reasons", [])
        assert determine_exit_code(aggregate) == 2
        assert not any(issue.severity == IssueSeverity.CRITICAL for issue in aggregate.issues)

    def test_jit_detector_failure_is_inconclusive(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        model_path = create_onnx_model(tmp_path)
        leaked_secret = "UNSTRUCTURED-ONNX-JIT-SECRET-123456"

        def _raise_analysis_failure(self: JITScriptDetector, *_args: Any, **_kwargs: Any) -> list[Any]:
            raise RuntimeError(f"jit detector rejected {leaked_secret}")

        monkeypatch.setattr(JITScriptDetector, "scan_model", _raise_analysis_failure)

        direct = OnnxScanner().scan(str(model_path))
        self._assert_inconclusive_exit2(model_path, direct, detector="jit_script")
        coverage_check = self._coverage_checks(direct)[0]
        assert leaked_secret not in str(direct.metadata)
        assert leaked_secret not in coverage_check.message
        assert leaked_secret not in str(coverage_check.details)
        assert leaked_secret not in caplog.text
        assert "<redacted>" in coverage_check.message

    def test_structured_network_text_bounds_strings_before_encoding(self) -> None:
        class OversizedString(str):
            def encode(self, *args: Any, **kwargs: Any) -> bytes:
                raise AssertionError("oversized text should be omitted before encoding")

        collector = onnx_scanner_module._OnnxNetworkTextCollector(
            max_bytes=32,
            max_fields=10,
            check_interrupted=lambda: None,
        )

        collector.add("model.graph.name", OversizedString("x" * 64))
        detector_input = collector.finish()

        assert detector_input.truncated is True
        assert detector_input.omitted_field_count == 1
        assert detector_input.field_count == 0
        assert detector_input.sections == ()

    def test_structured_network_text_skips_empty_fields_before_budget(self) -> None:
        collector = onnx_scanner_module._OnnxNetworkTextCollector(
            max_bytes=1024,
            max_fields=1,
            check_interrupted=lambda: None,
        )

        collector.add("model.graph.name", "")
        collector.add("model.graph.doc_string", "documentation text")
        detector_input = collector.finish()

        assert detector_input.truncated is False
        assert detector_input.omitted_field_count == 0
        assert detector_input.field_count == 1
        (section,) = detector_input.sections
        assert section.data == b"model.graph.doc_string: documentation text\n"

    def test_structured_network_extraction_skips_repeated_numeric_fields_before_iteration(self) -> None:
        class RepeatedNumericField:
            name = "ints"
            is_repeated = True
            type = 3
            LABEL_REPEATED = 3
            TYPE_MESSAGE = 11
            TYPE_BYTES = 12
            TYPE_STRING = 9

        class RepeatedNumericValues:
            def __iter__(self) -> Any:
                raise AssertionError("numeric field should be skipped before iteration")

        class AttributeDescriptor:
            full_name = "onnx.AttributeProto"
            fields: ClassVar[tuple[Any, ...]] = (RepeatedNumericField(),)

        class AttributeMessage:
            DESCRIPTOR = AttributeDescriptor()
            ints = RepeatedNumericValues()

        collector = onnx_scanner_module._OnnxNetworkTextCollector(
            max_bytes=1024,
            max_fields=10,
            check_interrupted=lambda: None,
        )

        onnx_scanner_module._collect_onnx_proto_text_fields(collector, AttributeMessage(), "attribute")

        assert collector.finish().sections == ()

    def test_structured_network_extraction_accepts_repeated_field_without_label(self) -> None:
        class RepeatedStringField:
            name = "input"
            is_repeated = True
            type = 9
            TYPE_MESSAGE = 11
            TYPE_BYTES = 12
            TYPE_STRING = 9

        class Descriptor:
            fields: ClassVar[tuple[Any, ...]] = (RepeatedStringField(),)

        class Message:
            DESCRIPTOR = Descriptor()
            input = ("https://docs.ultralytics.com/",)

        collector = onnx_scanner_module._OnnxNetworkTextCollector(
            max_bytes=1024,
            max_fields=10,
            check_interrupted=lambda: None,
        )

        onnx_scanner_module._collect_onnx_proto_text_fields(collector, Message(), "model.graph.node[0]")

        detector_input = collector.finish()
        assert detector_input.field_count == 1
        (section,) = detector_input.sections
        assert section.data == b"model.graph.node[0].input[0]: https://docs.ultralytics.com/\n"

    def test_network_detector_ignores_onnx_raw_tensor_bytes(self, tmp_path: Path) -> None:
        payload = b"quantized calibration bytes 8.8.8.8 are tensor data"
        tensor = onnx.TensorProto()
        tensor.name = "W"
        tensor.data_type = TensorProto.UINT8
        tensor.dims.extend([len(payload)])
        tensor.raw_data = payload
        output = helper.make_tensor_value_info("output", TensorProto.UINT8, [len(payload)])
        node = helper.make_node("Identity", ["W"], ["output"], name="identity")
        graph = helper.make_graph([node], "raw_tensor_graph", [], [output], initializer=[tensor])
        model = _onnx_model(graph)
        model_path = _save_onnx_model(model, tmp_path / "raw-tensor-ip.onnx")

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        assert result.metadata["onnx_network_detector_input"]["source"] == "structured_text_fields"
        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert not [
            check
            for check in failed_network_checks
            if check.details.get("type") == "ipv4_address" and check.details.get("ip") == "8.8.8.8"
        ]
        assert any(check.status == CheckStatus.PASSED for check in self._network_detection_checks(result))

    def test_network_detector_scans_onnx_string_initializer_values(self, tmp_path: Path) -> None:
        endpoint = "https://45.33.32.156/payload"
        tensor = TensorProto()
        tensor.name = "S"
        tensor.data_type = TensorProto.STRING
        tensor.dims.append(1)
        tensor.string_data.append(endpoint.encode("utf-8"))
        output = helper.make_tensor_value_info("output", TensorProto.STRING, [1])
        node = helper.make_node("Identity", ["S"], ["output"], name="identity")
        graph = helper.make_graph([node], "string_initializer_graph", [], [output], initializer=[tensor])
        model = _checked_onnx_model(graph)
        model_path = _save_onnx_model(model, tmp_path / "string-initializer-url.onnx")

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert any(
            check.details.get("type") == "url_detected"
            and "45.33.32.156" in str(check.details.get("url", ""))
            and check.details.get("onnx_metadata_owned") is False
            for check in failed_network_checks
        )

    def test_network_detector_scans_onnx_constant_string_tensor_values(self, tmp_path: Path) -> None:
        endpoint = "https://45.33.32.157/payload"
        tensor = TensorProto()
        tensor.name = "constant_value"
        tensor.data_type = TensorProto.STRING
        tensor.dims.append(1)
        tensor.string_data.append(endpoint.encode("utf-8"))
        output = helper.make_tensor_value_info("output", TensorProto.STRING, [1])
        node = helper.make_node("Constant", [], ["output"], name="constant", value=tensor)
        graph = helper.make_graph([node], "constant_string_graph", [], [output])
        model = _checked_onnx_model(graph)
        model_path = _save_onnx_model(model, tmp_path / "constant-string-url.onnx")

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert any(
            check.details.get("type") == "url_detected"
            and "45.33.32.157" in str(check.details.get("url", ""))
            and check.details.get("onnx_metadata_owned") is False
            for check in failed_network_checks
        )

    def test_network_detector_preserves_onnx_metadata_urls(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        metadata = model.metadata_props.add()
        metadata.key = "callback"
        metadata.value = "https://45.33.32.156/payload"
        onnx.save(model, str(model_path))

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert any(
            check.details.get("type") == "url_detected" and "45.33.32.156" in str(check.details.get("url", ""))
            for check in failed_network_checks
        )
        assert all(check.details.get("onnx_metadata_owned") is True for check in failed_network_checks)

    def test_network_detector_ignores_metadata_homepage(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        metadata = model.metadata_props.add()
        metadata.key = "homepage"
        metadata.value = "https://huggingface.co/meta-llama/Llama-2-7b"
        onnx.save(model, str(model_path))

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        metadata_failures = [
            check for check in failed_network_checks if check.details.get("onnx_metadata_owned") is True
        ]
        assert not metadata_failures
        assert not any(check.details.get("type") == "explicit_network_pattern" for check in failed_network_checks)

    def test_network_detector_ignores_owned_documentation_links(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        metadata = model.metadata_props.add()
        metadata.key = "documentation"
        metadata.value = "https://docs.ultralytics.com/"
        notes = model.metadata_props.add()
        notes.key = "notes"
        notes.value = "Documentation includes import socket for examples."
        onnx.save(model, str(model_path))

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        metadata_input = result.metadata["onnx_network_detector_input"]
        assert metadata_input["sections"][-1] == {
            "name": "metadata_props",
            "field_count": 4,
            "metadata_owned": True,
        }
        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        docs_failures = [
            check
            for check in failed_network_checks
            if check.details.get("type") == "url_detected"
            and check.details.get("url") == "https://docs.ultralytics.com/"
            and check.details.get("onnx_metadata_owned") is True
        ]
        assert not docs_failures
        assert not [check for check in failed_network_checks if check.details.get("type") == "network_library"]

    def test_network_detector_metadata_section_uses_protobuf_owned_values(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        metadata = model.metadata_props.add()
        metadata.key = "documentation"
        metadata.value = "https://docs.ultralytics.com/"

        detector_input = onnx_scanner_module._collect_onnx_network_detector_input(model, check_interrupted=lambda: None)
        metadata_section = next(section for section in detector_input.sections if section.name == "metadata_props")
        metadata_view = onnx.load_model_from_string(metadata_section.data)

        assert metadata_section.field_count == 2
        assert metadata_section.metadata_owned is True
        assert metadata_view.graph.initializer == []
        assert [(prop.key, prop.value) for prop in metadata_view.metadata_props] == [
            ("documentation", "https://docs.ultralytics.com/\n")
        ]

    def test_network_detector_metadata_protobuf_uses_only_bounded_values(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(onnx_scanner_module, "_ONNX_NETWORK_TEXT_MAX_BYTES", 512)
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        docs_metadata = model.metadata_props.add()
        docs_metadata.key = "documentation"
        docs_metadata.value = "https://docs.ultralytics.com/"
        oversized_metadata = model.metadata_props.add()
        oversized_metadata.key = "callback"
        oversized_metadata.value = "https://45.33.32.157/payload/" + ("a" * 2048)

        detector_input = onnx_scanner_module._collect_onnx_network_detector_input(model, check_interrupted=lambda: None)
        metadata_section = next(section for section in detector_input.sections if section.name == "metadata_props")
        metadata_view = onnx.load_model_from_string(metadata_section.data)

        assert detector_input.truncated is True
        assert detector_input.omitted_field_count == 1
        assert metadata_section.field_count == 2
        assert [(prop.key, prop.value) for prop in metadata_view.metadata_props] == [
            ("documentation", "https://docs.ultralytics.com/\n")
        ]
        assert b"45.33.32.157" not in metadata_section.data
        metadata_text_section = next(
            section for section in detector_input.sections if section.name == "metadata_text_fields"
        )
        assert metadata_text_section.field_count == 1
        assert b"callback" in metadata_text_section.data
        assert b"45.33.32.157" not in metadata_text_section.data

    def test_network_detector_preserves_function_metadata_text(self, tmp_path: Path) -> None:
        url = "https://45.33.32.157/payload"
        model_metadata = _proto_bytes(1, b"documentation") + _proto_bytes(2, b"https://docs.ultralytics.com/")
        function_metadata = _proto_bytes(1, b"callback") + _proto_bytes(2, url.encode())
        function = _proto_bytes(1, b"Fn") + _proto_bytes(14, function_metadata)
        graph = _proto_bytes(2, b"graph")
        model = (
            _proto_varint(1, 8) + _proto_bytes(7, graph) + _proto_bytes(14, model_metadata) + _proto_bytes(25, function)
        )
        model_path = _write_onnx_payload(tmp_path, "function-metadata-url.onnx", model)

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        detector_sections = result.metadata["onnx_network_detector_input"]["sections"]
        assert any(section["name"] == "metadata_props" for section in detector_sections)
        assert not any(section["name"] == "metadata_text_fields" for section in detector_sections)
        assert any(
            check.details.get("type") == "url_detected"
            and check.details.get("url") == url
            and check.details.get("onnx_metadata_owned") is True
            for check in self._network_detection_checks(result)
            if check.status == CheckStatus.FAILED
        )

    def test_network_detector_ignores_metadata_link_without_admitted_key(self, tmp_path: Path) -> None:
        url = "https://45.33.32.157/payload"
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        metadata = model.metadata_props.add()
        metadata.key = ""
        metadata.value = url
        onnx.save(model, str(model_path))

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        detector_sections = result.metadata["onnx_network_detector_input"]["sections"]
        assert detector_sections[-1]["name"] == "metadata_props"
        assert not any(
            check.details.get("type") == "url_detected"
            and check.details.get("url") == url
            and check.details.get("onnx_metadata_owned") is True
            for check in self._network_detection_checks(result)
            if check.status == CheckStatus.FAILED
        )

    def test_network_detector_ignores_metadata_link_in_key_without_value(self, tmp_path: Path) -> None:
        url = "https://45.33.32.157/payload"
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        docs_metadata = model.metadata_props.add()
        docs_metadata.key = "documentation"
        docs_metadata.value = "https://docs.ultralytics.com/"
        key_only_metadata = model.metadata_props.add()
        key_only_metadata.key = url
        key_only_metadata.value = ""
        onnx.save(model, str(model_path))

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        detector_sections = result.metadata["onnx_network_detector_input"]["sections"]
        assert [section["name"] for section in detector_sections[-2:]] == ["metadata_props", "metadata_text_fields"]
        assert not any(
            check.details.get("type") == "url_detected"
            and check.details.get("url") == url
            and check.details.get("onnx_metadata_owned") is True
            for check in self._network_detection_checks(result)
            if check.status == CheckStatus.FAILED
        )

    def test_network_detector_metadata_props_preserve_value_boundaries(self, tmp_path: Path) -> None:
        url = "https://45.33.32.158/payload"
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        ip_metadata = model.metadata_props.add()
        ip_metadata.key = "callback"
        ip_metadata.value = "45.33.32.157"
        url_metadata = model.metadata_props.add()
        url_metadata.key = "documentation"
        url_metadata.value = url
        author_metadata = model.metadata_props.add()
        author_metadata.key = "author"
        author_metadata.value = "Model Team"
        onnx.save(model, str(model_path))

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        detector_sections = result.metadata["onnx_network_detector_input"]["sections"]
        assert [section["name"] for section in detector_sections].count("metadata_props") == 1
        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert any(
            check.details.get("type") == "ipv4_address"
            and check.details.get("ip") == "45.33.32.157"
            and check.details.get("onnx_metadata_owned") is True
            for check in failed_network_checks
        )
        assert not any(
            check.details.get("type") == "url_detected"
            and check.details.get("url") == url
            and check.details.get("onnx_metadata_owned") is True
            for check in failed_network_checks
        )
        assert all("payloadr" not in str(check.details) for check in failed_network_checks)
        assert all("45.33.32.157r" not in str(check.details) for check in failed_network_checks)

    def test_network_detector_batches_model_metadata_props(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        for index in range(20):
            metadata = model.metadata_props.add()
            metadata.key = f"url_{index}"
            metadata.value = f"https://docs.example.com/reference/{index}"

        detector_input = onnx_scanner_module._collect_onnx_network_detector_input(model, check_interrupted=lambda: None)

        sections = detector_input.sections
        assert len([section for section in sections if section.name == "metadata_props"]) == 1
        assert not [section for section in sections if section.name == "metadata_text_fields"]

    def test_network_detector_scans_metadata_entry_after_detector_entry_limit(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        for index in range(1024):
            metadata = model.metadata_props.add()
            metadata.key = f"author_{index}"
            metadata.value = "Model Team"
        callback = model.metadata_props.add()
        callback.key = "callback"
        callback.value = "host evil.com port=6379"
        onnx.save(model, str(model_path))

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert any(
            check.details.get("domain") == "evil.com" and check.details.get("onnx_metadata_owned") is True
            for check in failed_network_checks
        )
        assert any(
            check.details.get("type") == "suspicious_port"
            and check.details.get("port") == 6379
            and check.details.get("onnx_metadata_owned") is True
            for check in failed_network_checks
        )

    def test_network_detector_preserves_nested_onnx_metadata_props(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        function = helper.make_function(
            "modelaudit.test",
            "CallbackFunction",
            ["function_input"],
            ["function_output"],
            [helper.make_node("Identity", ["function_input"], ["function_output"])],
            [helper.make_opsetid("", 13)],
        )
        callback = function.metadata_props.add()
        callback.key = "callback"
        callback.value = "host evil.com port=6379"
        model.functions.extend([function])
        onnx.save(model, str(model_path))

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert any(
            check.details.get("domain") == "evil.com" and check.details.get("onnx_metadata_owned") is True
            for check in failed_network_checks
        )
        assert any(
            check.details.get("type") == "suspicious_port"
            and check.details.get("port") == 6379
            and check.details.get("onnx_metadata_owned") is True
            for check in failed_network_checks
        )

    def test_network_detector_metadata_contact_domain_stays_clean(self, tmp_path: Path) -> None:
        self._assert_onnx_metadata_network_clean(tmp_path, "contact", "owner@company.com")

    def test_network_detector_extensionless_metadata_contact_domain_stays_clean(self, tmp_path: Path) -> None:
        source_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(source_path))
        metadata = model.metadata_props.add()
        metadata.key = "contact"
        metadata.value = "owner@company.com"
        model_path = _save_onnx_model(model, tmp_path / "metadata-contact")

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert not failed_network_checks
        assert any(check.status == CheckStatus.PASSED for check in self._network_detection_checks(result))

    def test_network_detector_extensionless_metadata_callback_domain_remains_actionable(self, tmp_path: Path) -> None:
        self._assert_onnx_metadata_network_actionable(
            tmp_path, "host evil.com", "metadata-callback", "domain", "evil.com"
        )

    def test_network_detector_extensionless_metadata_callback_domain_uses_full_value(self, tmp_path: Path) -> None:
        source_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(source_path))
        metadata = model.metadata_props.add()
        metadata.key = "callback"
        metadata.value = ("A" * 129) + " evil.com"
        model_path = _save_onnx_model(model, tmp_path / "metadata-callback-padded")

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert any(
            check.details.get("domain") == "evil.com" and check.details.get("onnx_metadata_owned") is True
            for check in failed_network_checks
        )

    def test_network_detector_metadata_prose_import_requests_stays_clean(self, tmp_path: Path) -> None:
        self._assert_onnx_metadata_network_clean(
            tmp_path, "documentation", "This documentation shows how to import requests for the example"
        )

    def test_network_detector_metadata_documentation_port_stays_clean(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        metadata = model.metadata_props.add()
        metadata.key = "documentation"
        metadata.value = "The local example uses localhost:8080"
        onnx.save(model, str(model_path))

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert not [check for check in failed_network_checks if check.details.get("type") == "suspicious_port"]
        assert any(check.status == CheckStatus.PASSED for check in self._network_detection_checks(result))

    def test_network_detector_extensionless_metadata_documentation_port_stays_clean(self, tmp_path: Path) -> None:
        source_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(source_path))
        metadata = model.metadata_props.add()
        metadata.key = "documentation"
        metadata.value = "The local example uses localhost:8080"
        model_path = _save_onnx_model(model, tmp_path / "metadata-doc-port")

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert not [check for check in failed_network_checks if check.details.get("type") == "suspicious_port"]
        assert any(check.status == CheckStatus.PASSED for check in self._network_detection_checks(result))

    def test_network_detector_extensionless_metadata_callback_port_remains_actionable(self, tmp_path: Path) -> None:
        self._assert_onnx_metadata_network_actionable(
            tmp_path, "connect port=6379", "metadata-callback-port", "type", "suspicious_port"
        )

    def test_network_detector_pb_metadata_port_remains_actionable(self, tmp_path: Path) -> None:
        self._assert_onnx_metadata_network_actionable(
            tmp_path, "connect port=6379", "model.pb", "type", "suspicious_port"
        )

    def test_network_detector_nonmetadata_url_remains_actionable(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        model.graph.node[0].name = "https://45.33.32.156/payload"
        onnx.save(model, str(model_path))

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert any(
            "45.33.32.156" in str(check.details)
            and check.details.get("onnx_metadata_owned") is False
            and check.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
            for check in failed_network_checks
        )

    def test_network_detector_max_findings_applies_across_sections(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        model.graph.node[0].name = "https://45.33.32.156/payload"
        metadata = model.metadata_props.add()
        metadata.key = "callback"
        metadata.value = "https://45.33.32.157/payload"
        onnx.save(model, str(model_path))

        result = OnnxScanner(
            config={
                "check_jit_script": False,
                "network_comm_config": {"max_findings": 1},
            },
        ).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        actual_findings = [
            check for check in failed_network_checks if check.details.get("type") != "detector_finding_limit"
        ]
        limit_findings = [
            check for check in failed_network_checks if check.details.get("type") == "detector_finding_limit"
        ]
        coverage_checks = self._coverage_checks(result)
        assert result.success is False
        assert any(
            check.details.get("coverage_gap") == "detector_finding_limit"
            and check.details.get("detector") == "network_communication"
            and (
                check.details.get("skipped_section") == "metadata_props"
                or "metadata_props" in check.details.get("skipped_sections", [])
            )
            for check in coverage_checks
        )
        assert len(actual_findings) == 1
        assert limit_findings
        assert all("45.33.32.157" not in str(check.details) for check in actual_findings)

    def test_network_detector_max_findings_ignores_harmless_later_metadata(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        model.graph.node[0].name = "45.33.32.156"
        metadata = model.metadata_props.add()
        metadata.key = "author"
        metadata.value = "Model Team"
        onnx.save(model, str(model_path))

        result = OnnxScanner(
            config={
                "check_jit_script": False,
                "network_comm_config": {"max_findings": 1},
            },
        ).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        actual_findings = [
            check for check in failed_network_checks if check.details.get("type") != "detector_finding_limit"
        ]
        assert len(actual_findings) == 1
        assert actual_findings[0].details.get("ip") == "45.33.32.156"
        assert not [check for check in failed_network_checks if check.details.get("type") == "detector_finding_limit"]
        assert not [
            check
            for check in self._coverage_checks(result)
            if check.details.get("coverage_gap") == "detector_finding_limit"
        ]

    def test_network_detector_preserves_later_section_limit_marker(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        model.graph.node[0].name = "45.33.32.156"
        metadata = model.metadata_props.add()
        metadata.key = "documentation"
        metadata.value = "https://docs.ultralytics.com/"
        onnx.save(model, str(model_path))

        def fake_collect_network_findings(
            self: OnnxScanner,
            data: bytes,
            context: str = "",
            enable_check: bool = True,
            raise_on_error: bool = False,
            result: Any | None = None,
            *,
            max_findings: int | None = None,
            onnx_metadata_context: bool = False,
        ) -> list[dict[str, Any]]:
            if onnx_metadata_context:
                return [
                    {
                        "type": "detector_finding_limit",
                        "detector": "network_communication",
                        "severity": "INFO",
                        "message": "Network detector evidence-redaction work limit reached",
                        "analysis_incomplete": True,
                        "truncated_finding_type": "evidence_redaction",
                    }
                ]
            return [
                {
                    "type": "ipv4_address",
                    "severity": "MEDIUM",
                    "message": "IPv4 address detected: 45.33.32.156",
                    "ip": "45.33.32.156",
                    "context": context,
                }
            ]

        monkeypatch.setattr(OnnxScanner, "collect_network_communication_findings", fake_collect_network_findings)

        result = OnnxScanner(
            config={
                "check_jit_script": False,
                "network_comm_config": {"max_findings": 1},
            },
        ).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert any(
            check.details.get("type") == "detector_finding_limit"
            and check.details.get("truncated_finding_type") == "evidence_redaction"
            and check.details.get("onnx_metadata_owned") is True
            for check in failed_network_checks
        )
        assert any(
            check.details.get("coverage_gap") == "detector_finding_limit"
            and check.details.get("detector") == "network_communication"
            for check in self._coverage_checks(result)
        )

    def test_network_detector_redaction_work_limit_continues_to_later_metadata(self, tmp_path: Path) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        model.doc_string = "".join("api_key=value endpoint=45.33.32.156\n" for _ in range(100))
        metadata = model.metadata_props.add()
        metadata.key = "callback"
        metadata.value = "https://45.33.32.157/payload"
        onnx.save(model, str(model_path))

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert any(
            check.details.get("type") == "detector_finding_limit"
            and check.details.get("truncated_finding_type") == "endpoint_redaction_classification"
            and check.details.get("onnx_metadata_owned") is False
            for check in failed_network_checks
        )
        assert any(
            check.details.get("type") == "url_detected"
            and "45.33.32.157" in str(check.details.get("url", ""))
            and check.details.get("onnx_metadata_owned") is True
            for check in failed_network_checks
        )
        assert any(
            check.details.get("coverage_gap") == "detector_finding_limit"
            and check.details.get("truncated_section") == "structured_text_fields"
            and "skipped_sections" not in check.details
            for check in self._coverage_checks(result)
        )

    def test_network_detector_preserves_prior_section_findings_after_later_failure(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        model.graph.node[0].name = "https://45.33.32.156/payload"
        metadata = model.metadata_props.add()
        metadata.key = "documentation"
        metadata.value = "https://docs.ultralytics.com/"
        onnx.save(model, str(model_path))
        original_scan = NetworkCommDetector.scan

        def fail_metadata_section(
            self: NetworkCommDetector,
            data: bytes,
            context: str = "",
            *,
            onnx_metadata_context: bool = False,
        ) -> list[dict[str, Any]]:
            if onnx_metadata_context:
                raise RuntimeError("metadata detector failed")
            return original_scan(self, data, context, onnx_metadata_context=onnx_metadata_context)

        monkeypatch.setattr(NetworkCommDetector, "scan", fail_metadata_section)

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert any(
            check.details.get("type") == "url_detected"
            and "45.33.32.156" in str(check.details.get("url", ""))
            and check.details.get("onnx_metadata_owned") is False
            for check in failed_network_checks
        )
        assert any(
            check.details.get("coverage_gap") == "analysis_failed"
            and check.details.get("detector") == "network_communication"
            for check in self._coverage_checks(result)
        )

    def test_truncated_structured_network_input_does_not_emit_clean_pass(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(onnx_scanner_module, "_ONNX_NETWORK_TEXT_MAX_FIELDS", 1)
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        metadata = model.metadata_props.add()
        metadata.key = "owner"
        metadata.value = "modelaudit"
        onnx.save(model, str(model_path))

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        coverage_checks = self._coverage_checks(result)
        assert result.metadata["onnx_network_detector_input"]["truncated"] is True
        assert result.metadata["onnx_network_detector_input"]["omitted_field_count"] > 0
        assert any(
            check.details["coverage_gap"] == "text_field_budget_exceeded"
            and check.details["detector"] == "network_communication"
            for check in coverage_checks
        )
        assert not any(check.status == CheckStatus.PASSED for check in self._network_detection_checks(result))

    def test_network_detector_failure_is_inconclusive(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        model_path = create_onnx_model(tmp_path)
        leaked_secret = "UNSTRUCTURED-ONNX-NETWORK-SECRET-123456"

        def _raise_analysis_failure(self: NetworkCommDetector, *_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
            raise RuntimeError(f"network detector rejected {leaked_secret}")

        monkeypatch.setattr(NetworkCommDetector, "scan", _raise_analysis_failure)

        direct = OnnxScanner().scan(str(model_path))
        self._assert_inconclusive_exit2(model_path, direct, detector="network_communication")
        coverage_check = self._coverage_checks(direct)[0]
        assert leaked_secret not in str(direct.metadata)
        assert leaked_secret not in coverage_check.message
        assert leaked_secret not in str(coverage_check.details)
        assert leaked_secret not in caplog.text
        assert "<redacted>" in coverage_check.message

    def _assert_onnx_metadata_network_actionable(
        self, tmp_path: Path, metadata_value: str, filename: str, evidence_field: str, evidence_value: str
    ) -> None:
        source_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(source_path))
        metadata = model.metadata_props.add()
        metadata.key = "callback"
        metadata.value = metadata_value
        model_path = _save_onnx_model(model, tmp_path / filename)

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert any(
            check.details.get(evidence_field) == evidence_value and check.details.get("onnx_metadata_owned") is True
            for check in failed_network_checks
        )

    def _assert_onnx_metadata_network_clean(self, tmp_path: Path, metadata_key: str, metadata_value: str) -> None:
        model_path = create_onnx_model(tmp_path, include_initializer=False)
        model = onnx.load(str(model_path))
        metadata = model.metadata_props.add()
        metadata.key = metadata_key
        metadata.value = metadata_value
        onnx.save(model, str(model_path))

        result = OnnxScanner(config={"check_jit_script": False}).scan(str(model_path))

        failed_network_checks = [
            check for check in self._network_detection_checks(result) if check.status == CheckStatus.FAILED
        ]
        assert not failed_network_checks
        assert any(check.status == CheckStatus.PASSED for check in self._network_detection_checks(result))


def _assert_onnx_invalid_external_offset(tmp_path: Path, offset: str, message: str) -> None:
    model_path = create_onnx_model(
        tmp_path,
        external=True,
        external_path="weights.bin",
        external_metadata={"offset": offset},
    )

    result = OnnxScanner().scan(str(model_path))

    assert result.success is False
    size_checks = _failed_checks(result, "External Data Size Validation")
    assert len(size_checks) > 0
    assert size_checks[0].severity == IssueSeverity.CRITICAL
    assert message in size_checks[0].message.lower()


def _assert_onnx_python_near_match_clean(tmp_path: Path, operator: str) -> None:
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain="",
        custom_op_type=operator,
    )

    result = OnnxScanner().scan(str(model_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert ONNX_SCHEMA_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    assert not _failed_checks(result, "Python Operator Detection")


def _assert_onnx_domain(tmp_path: Path, domain: str, message: str) -> None:
    model_path = create_onnx_model(
        tmp_path,
        custom=True,
        custom_domain=domain,
        custom_op_type="BackdoorOp",
    )
    _result, custom_domain_checks, metadata_custom_domains = _scan_and_extract_custom_domains(model_path)
    assert len(custom_domain_checks) > 0, message
    assert any(c.details.get("domain") == domain for c in custom_domain_checks)
    assert domain in metadata_custom_domains


def _raw_control_bytes_field(number: int, payload: bytes) -> bytes:
    return _encode_protobuf_varint((number << 3) | 2) + _encode_protobuf_varint(len(payload)) + payload


def _raw_control_int_field(number: int, value: int) -> bytes:
    return _encode_protobuf_varint(number << 3) + _encode_protobuf_varint(value)


def _raw_control_tensor_metadata(*, dims: tuple[int, ...] = (1,), dtype: int = 7) -> bytes:
    return b"".join(_raw_control_int_field(1, dimension) for dimension in dims) + _raw_control_int_field(2, dtype)


def _raw_control_model_with_tensor_fragments(*fragments: bytes) -> bytes:
    attribute = b"".join(_raw_control_bytes_field(5, fragment) for fragment in fragments)
    node = _raw_control_bytes_field(5, attribute)
    graph = _raw_control_bytes_field(1, node)
    return _raw_control_bytes_field(7, graph)


def test_file_backed_schema_matches_onnx_descriptors() -> None:
    """Catch field-number, cardinality and type drift in the bounded structural reader."""
    schema = onnx_scanner_module._onnx_structure_schema()
    for kind, (name, fields) in schema.items():
        descriptor = getattr(onnx, name.removeprefix("onnx.")).DESCRIPTOR
        instance = kind()
        for number, spec in fields.items():
            proto = descriptor.fields_by_number[number]
            assert proto.name == spec.name.lstrip("_")
            assert hasattr(instance, spec.name)
            assert onnx_scanner_module._onnx_proto_field_is_repeated(proto) == (spec.limit is not None)
            if spec.kind is str:
                assert proto.type == proto.TYPE_STRING
            elif spec.kind is int:
                assert proto.type == proto.TYPE_INT64
            else:
                assert proto.message_type.full_name == schema[spec.kind][0]


def test_file_backed_parser_returns_to_sibling_after_max_depth() -> None:
    # Graph -> Node -> Attribute -> Graph adds three levels. The leaf node is at depth 128.
    sibling = _proto_bytes(1, _proto_bytes(4, b"PythonOp"))
    data = _proto_bytes(7, _nested_graph_payload(42) + sibling)
    state = onnx_scanner_module._OnnxStructureParseState()
    model = onnx_scanner_module._parse_onnx_model(io.BytesIO(data), len(data), state, 0)
    assert state.graph_count == 43
    assert [node.op_type for node in model.graph.node] == ["If", "PythonOp"]


@pytest.mark.parametrize("wire", [1, 2, 5])
def test_file_backed_parser_cannot_read_past_child_into_sibling(wire: int) -> None:
    # The bytes needed to complete the first node exist only outside that node.
    truncated = _proto_key(4, wire) + b"\x08"
    sibling = _proto_bytes(1, _proto_bytes(4, b"PythonOp"))
    data = _proto_bytes(7, _proto_bytes(1, truncated) + sibling)
    state = onnx_scanner_module._OnnxStructureParseState()
    with pytest.raises(onnx_scanner_module._OnnxStructureParseError) as caught:
        onnx_scanner_module._parse_onnx_model(io.BytesIO(data), len(data), state, 0)
    assert caught.value.reason == "declared_length_out_of_bounds"


def test_file_backed_parser_rejects_duplicate_tensor() -> None:
    data = _raw_control_model_with_tensor_fragments(
        _raw_control_tensor_metadata(), _raw_control_bytes_field(9, b"x" * 8)
    )
    tensor = onnx.load_model_from_string(data).graph.node[0].attribute[0].t
    assert (tensor.data_type, list(tensor.dims), len(tensor.raw_data)) == (7, [1], 8)
    state = onnx_scanner_module._OnnxStructureParseState()
    with pytest.raises(onnx_scanner_module._OnnxStructureParseError) as failure:
        onnx_scanner_module._parse_onnx_model(io.BytesIO(data), len(data), state, 0)
    assert failure.value.reason == "duplicate_singular_message"


def test_onnx_scans_ignore_weight_outliers_and_retired_statistics_option(tmp_path: Path) -> None:
    weights = np.zeros((100, 10), dtype=np.float32)
    weights[50:55, 3] = 10
    path = str(create_onnx_weight_model(tmp_path, weights, op_type="MatMul"))
    result = scan_model_directory_or_file(path, cache_enabled=False, check_onnx_weights=True)
    assert determine_exit_code(result) == 0
    assert "onnx_weight_distribution_semantics" not in result.file_metadata[path]
    assert not WeightDistributionScanner.can_handle(path)


@pytest.mark.parametrize("location", ["initializer", "branch", "constant"])
@pytest.mark.parametrize("raw", [False, True])
def test_inline_tensors_require_exact_payload_sizes(tmp_path: Path, location: str, raw: bool) -> None:
    from modelaudit.cache.cache_policy import should_cache_scan_result

    if location == "constant":
        path = create_constant_weight_model(tmp_path, np.ones((1, 1), dtype=np.float32))
        model = onnx.load(str(path))
        weight = model.graph.node[0].attribute[0].t
    else:
        path = create_onnx_model(tmp_path, tensor_shape=(1, 1), initializer_consumer="MatMul")
        model = onnx.load(str(path))
        graph = model.graph
        if location == "branch":
            branch = helper.make_graph(
                [helper.make_node("MatMul", ["input", "W"], ["out"])],
                "branch",
                [],
                [helper.make_tensor_value_info("out", TensorProto.FLOAT, [1, 1])],
                initializer=list(graph.initializer),
            )
            graph.ClearField("initializer")
            graph.input.append(helper.make_tensor_value_info("cond", TensorProto.BOOL, []))
            graph.node[0].CopyFrom(helper.make_node("If", ["cond"], ["output"], then_branch=branch, else_branch=branch))
            graph = graph.node[0].attribute[0].g
        weight = graph.initializer[0]

    for count in (1, 100):
        weight.ClearField("float_data")
        weight.ClearField("raw_data")
        if raw:
            weight.raw_data = bytes(4 * count)
        else:
            weight.float_data.extend([1.0] * count)
        path.write_bytes(model.SerializeToString())
        result = onnx_scanner_module.OnnxScanner().scan(str(path))
        assert result.success == (count == 1)
        if count != 1:
            assert ONNX_STRUCTURE_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
            assert not should_cache_scan_result(result.to_dict())


@pytest.mark.parametrize("valid_version", [True, False])
@pytest.mark.parametrize("file_backed", [False, True])
def test_tensor_traversal_stack_exhaustion_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, valid_version: bool, file_backed: bool
) -> None:
    from modelaudit.cache.cache_policy import should_cache_scan_result
    from modelaudit.core_results import results_have_inconclusive_outcome
    from modelaudit.models import create_initial_audit_result
    from tests.helpers.file_creators import create_mock_onnx

    path = create_mock_onnx(tmp_path / "bounded.onnx", op_type="PythonOp", domain="custom")
    if not valid_version:
        # An invalid IR version skips schema validation but still runs operator and tensor checks.
        model = onnx.load_model_from_string(path.read_bytes())
        model.ir_version = 0
        path.write_bytes(model.SerializeToString())

    def exhaust_stack(*args: Any) -> None:
        raise RecursionError("insufficient stack during tensor traversal")

    monkeypatch.setattr(onnx_scanner_module, "_iter_model_external_data_tensor_groups", exhaust_stack)
    result = OnnxScanner(config={"onnx_raw_detector_max_bytes": 1} if file_backed else {}).scan(str(path))

    aggregate = create_initial_audit_result()
    aggregate.aggregate_scan_result_direct(result)
    assert results_have_inconclusive_outcome(aggregate)
    assert determine_exit_code(aggregate) == 1
    assert not should_cache_scan_result(result.to_dict())
    assert not result.success
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    failure = next(issue for issue in result.issues if issue.details.get("exception_type") == "RecursionError")
    assert failure.severity == IssueSeverity.CRITICAL
    assert failure.rule_code == "S902"
    assert "recursion limit" in failure.message
    assert failure.details["scan_outcome_reason"] == ONNX_STRUCTURE_INCONCLUSIVE_REASON
    if not valid_version:
        assert any(issue.details.get("op_type") == "PythonOp" for issue in result.issues)
