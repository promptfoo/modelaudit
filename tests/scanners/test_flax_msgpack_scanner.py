import json
import os
import struct
import subprocess
import sys
import tracemalloc
from collections.abc import Iterator
from functools import partial
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

import pytest

from tests.cache_lifecycle import IsolatedCacheManager
from tests.helpers.assertions import _failed_checks
from tests.helpers.cache import assert_inconclusive_not_cached as _assert_inconclusive_aggregate_not_cached

# Skip if msgpack is not available before importing it
pytest.importorskip("msgpack")

import msgpack

from modelaudit.cache import get_cache_manager, reset_cache_manager
from modelaudit.core import determine_exit_code, scan_model_directory_or_file
from modelaudit.integrations.sarif_formatter import _create_results
from modelaudit.scanner_results import INCONCLUSIVE_SCAN_OUTCOME
from modelaudit.scanners.base import Check, CheckStatus, IssueSeverity, ScanResult
from modelaudit.scanners.flax_msgpack_scanner import (
    _STREAM_TEXT_CHUNK_BYTES,
    _STREAM_TEXT_OVERLAP_CHARS,
    _UNBOUNDED_GETATTR_PATTERN,
    FlaxMsgpackScanner,
    _FlaxStreamSummary,
    _matching_jax_transforms,
    _pattern_has_stream_unsafe_repeat,
)
from modelaudit.utils.file.detection import FLAX_MSGPACK_STRUCTURE_READ_BYTES
from tests.helpers.text import LowerCountingText as _LowerCountingText


def create_msgpack_file(path: Path, data: Any) -> None:
    path.write_bytes(msgpack.packb(data, use_bin_type=True))


def _flax_ndarray_ext_value(
    shape_values: list[int],
    dtype: str,
    payload: bytes,
    *,
    code: int = 1,
) -> Any:
    return msgpack.ExtType(code, msgpack.packb((shape_values, dtype, payload), use_bin_type=True))


def _write_sparse_large_flax_tensor(
    path: Path,
    tensor_size: int,
    *,
    trailing_reduce: bool = False,
    body_bytes: bytes | None = None,
) -> None:
    with path.open("wb") as output:
        output.write(b"\x82" if trailing_reduce else b"\x81")
        output.write(msgpack.packb("params") + b"\x81" + msgpack.packb("embedding"))
        output.write(b"\xc6" + struct.pack(">I", tensor_size))
        if body_bytes is None:
            output.seek(tensor_size - 1, os.SEEK_CUR)
            output.write(b"\0")
        else:
            output.write(body_bytes)
        if trailing_reduce:
            output.write(msgpack.packb("__reduce__") + msgpack.packb("os.system"))


def _write_sparse_large_flax_ndarray_ext(
    path: Path,
    tensor_size: int,
    *,
    code: int = 1,
    dtype: str = "float32",
    shape_values: list[int] | None = None,
    body_prefix: bytes = b"",
    trailing_body: bytes = b"",
    wrap_in_params: bool = True,
) -> None:
    shape_values = [tensor_size // 4] if shape_values is None else shape_values
    metadata = b"\x93" + msgpack.packb(shape_values) + msgpack.packb(dtype) + b"\xc6" + struct.pack(">I", tensor_size)
    ext_size = len(metadata) + tensor_size + len(trailing_body)
    with path.open("wb") as output:
        if wrap_in_params:
            output.write(b"\x81")
            output.write(msgpack.packb("params") + b"\x81" + msgpack.packb("embedding"))
        output.write(b"\xc9" + struct.pack(">I", ext_size) + bytes([code]))
        output.write(metadata)
        if len(body_prefix) > tensor_size:
            raise ValueError("body_prefix cannot exceed tensor_size")
        output.write(body_prefix)
        remaining = tensor_size - len(body_prefix)
        if remaining:
            output.seek(remaining - 1, os.SEEK_CUR)
            output.write(b"\0")
        output.write(trailing_body)


def test_matching_jax_transforms_reuses_lowered_value_text() -> None:
    value = _LowerCountingText("dynamic_eval payload")

    assert _matching_jax_transforms("weights", value) == ["dynamic_eval"]
    assert value.lower_calls == 1


def test_flax_msgpack_valid_checkpoint(tmp_path: Path) -> None:
    path = tmp_path / "model.msgpack"
    create_msgpack_file(path, {"params": {"kernel": [[0.1, 0.2]]}, "opt_state": {"step": 1000}})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success and not result.issues
    assert result.metadata["top_level_type"] == "dict"
    assert result.metadata["top_level_keys"] == ["params", "opt_state"]


def test_flax_scan_reuses_ml_structure_analysis(tmp_path: Path) -> None:
    """Analyze the bounded summary once without materializing a checkpoint tree."""
    path = tmp_path / "converted.msgpack"
    create_msgpack_file(path, {"tensor": b"0" * 4096, "payload": "x" * 4096})

    scanner = FlaxMsgpackScanner()
    with patch.object(scanner, "_analyze_ml_structure", wraps=scanner._analyze_ml_structure) as analyze:
        result = scanner.scan(str(path))

    analyze.assert_called_once()
    assert isinstance(analyze.call_args.args[0], _FlaxStreamSummary)
    assert result.metadata["jax_metadata"]["tensor_count"] == 1


def test_flax_streamed_metadata_respects_text_budget(tmp_path: Path) -> None:
    """Bound metadata text without losing streamed tensor accounting."""
    path = tmp_path / "metadata.msgpack"
    create_msgpack_file(path, {"metadata": "x" * 64, "params": {"attention": b"\0" * 4096}})

    bounded = FlaxMsgpackScanner(config={"max_msgpack_bounded_text_chars": 16}).scan(str(path))
    visible = FlaxMsgpackScanner(config={"max_msgpack_bounded_text_chars": 1024}).scan(str(path))

    assert bounded.success is True
    assert visible.success is True
    assert "attention" not in bounded.metadata["jax_metadata"]["architecture_hints"]
    assert "attention" in visible.metadata["jax_metadata"]["architecture_hints"]
    assert bounded.metadata["estimated_parameters"] == visible.metadata["estimated_parameters"] == 1024


def test_flax_msgpack_malicious_content_marks_scan_unsuccessful(tmp_path: Path) -> None:
    path = tmp_path / "malicious.msgpack"
    create_msgpack_file(path, {"params": {}, "__reduce__": "os.system"})

    _assert_flax_key(path, "Suspicious object attribute detected: __reduce__", "root/__reduce__", "__reduce__")


def test_flax_msgpack_byte_encoded_dangerous_key_is_critical(tmp_path: Path) -> None:
    path = tmp_path / "byte_reduce_key.msgpack"
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}, b"__reduce__": "os.system"})

    _assert_flax_key(path, "Suspicious object attribute detected: __reduce__", "root/__reduce__", "__reduce__")


def test_flax_msgpack_byte_encoded_dangerous_top_level_key_is_critical(tmp_path: Path) -> None:
    path = tmp_path / "byte_top_level_reduce_key.msgpack"
    create_msgpack_file(path, {b"__reduce__": "custom_deserialize"})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert any(
        check.name == "Top-Level Key Security Check" and check.details["dangerous_keys"] == ["__reduce__"]
        for check in result.checks
    )


def test_flax_msgpack_byte_encoded_standard_key_is_recognized(tmp_path: Path) -> None:
    path = tmp_path / "byte_params_key.msgpack"
    create_msgpack_file(path, {b"params": {b"weights": b"\x00" * 4096}})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is True
    assert any(
        check.name == "Flax Checkpoint Format Detection"
        and check.status == CheckStatus.PASSED
        and check.details["found_standard_keys"] == ["params"]
        for check in result.checks
    )


def test_flax_msgpack_byte_encoded_shape_key_is_validated(tmp_path: Path) -> None:
    path = tmp_path / "byte_shape_key.msgpack"
    # The finding must preserve the sign and width of each encoded dimension.
    shape = [-1, -33, -129, -32769, -(2**40), 128, 256, 65536, 2**40]
    create_msgpack_file(path, {b"params": {b"shape": shape}})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success
    issue = next(issue for issue in result.issues if issue.details.get("shape") == shape)
    assert issue.location == "root/params"
    assert "negative dimensions" in issue.message


def test_flax_msgpack_byte_encoded_function_metadata_key_is_value_aware(tmp_path: Path) -> None:
    path = tmp_path / "byte_restore_fn_key.msgpack"
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}, b"restore_fn": "eval"})

    _assert_flax_key(path, "Suspicious object attribute value detected: restore_fn", "root/restore_fn", "restore_fn")


def test_flax_msgpack_byte_encoded_function_metadata_value_is_checked(tmp_path: Path) -> None:
    path = tmp_path / "byte_restore_fn_value.msgpack"
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}, b"restore_fn": b"eval"})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.message == "Suspicious object attribute value detected: restore_fn"
        and issue.location == "root/restore_fn"
        and issue.details["suspicious_key"] == "restore_fn"
        and issue.details["value_sample"] == "eval"
        for issue in result.issues
    )


def test_flax_msgpack_byte_encoded_benign_function_metadata_value_is_not_critical(tmp_path: Path) -> None:
    path = tmp_path / "byte_benign_restore_fn_value.msgpack"
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}, b"restore_fn": b"custom_deserialize"})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is True
    assert not [
        issue for issue in result.issues if issue.severity == IssueSeverity.CRITICAL and "restore_fn" in issue.message
    ]


def test_flax_msgpack_byte_encoded_benign_near_match_key_is_not_critical(tmp_path: Path) -> None:
    path = tmp_path / "byte_benign_near_match_key.msgpack"
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}, b"__reducer__": "custom_deserialize"})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is True
    assert not [
        issue for issue in result.issues if issue.severity == IssueSeverity.CRITICAL and "__reducer__" in issue.message
    ]


def test_flax_msgpack_over_budget_padded_restore_fn_dangerous_value_is_critical(tmp_path: Path) -> None:
    path = tmp_path / "over_budget_padded_restore_fn.msgpack"
    padded_callable = (" " * (_STREAM_TEXT_CHUNK_BYTES + 7)) + "eval" + ("\n" * (_STREAM_TEXT_CHUNK_BYTES + 11))
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}, "restore_fn": padded_callable})

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 16}).scan(str(path))

    assert result.success is False
    restore_fn_issue = next(
        issue
        for issue in result.issues
        if issue.severity == IssueSeverity.CRITICAL
        and issue.message == "Suspicious object attribute value detected: restore_fn"
    )
    assert restore_fn_issue.location == "root/restore_fn"
    assert restore_fn_issue.details["value_sample"] == "eval"


def test_flax_msgpack_over_budget_padded_restore_fn_benign_value_is_not_critical(tmp_path: Path) -> None:
    path = tmp_path / "over_budget_padded_benign_restore_fn.msgpack"
    padded_callable = (
        (" " * (_STREAM_TEXT_CHUNK_BYTES + 7)) + "custom_deserialize" + ("\n" * (_STREAM_TEXT_CHUNK_BYTES + 11))
    )
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}, "restore_fn": padded_callable})

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 16}).scan(str(path))

    assert result.success is True
    assert not [
        issue for issue in result.issues if issue.severity == IssueSeverity.CRITICAL and "restore_fn" in issue.message
    ]


@pytest.mark.parametrize("binary", [False, True])
def test_flax_streamed_restore_fn_suffix_invalidates_padded_name(tmp_path: Path, binary: bool) -> None:
    path = tmp_path / "padded_prefix.msgpack"
    value = "eval" + " " * _STREAM_TEXT_CHUNK_BYTES + "safe"
    create_msgpack_file(path, {"params": {}, "restore_fn": value.encode() if binary else value})

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 16}).scan(str(path))

    assert result.success
    assert not any(check.name == "Object Attribute Security Check" for check in result.checks)


def test_flax_msgpack_binary_function_metadata_value_still_critical(tmp_path: Path) -> None:
    path = tmp_path / "binary_callable.msgpack"
    create_msgpack_file(path, {"params": {"eval_fn": b"eval", "compiled_fn": b"exec"}})

    result = FlaxMsgpackScanner().scan(str(path))

    findings = {
        check.message
        for check in result.checks
        if check.name == "Object Attribute Security Check" and check.status == CheckStatus.FAILED
    }
    assert "Suspicious object attribute value detected: eval_fn" in findings
    assert "Suspicious object attribute value detected: compiled_fn" in findings


def test_flax_msgpack_binary_function_metadata_near_matches_stay_benign(tmp_path: Path) -> None:
    path = tmp_path / "binary_callable_near_match.msgpack"
    create_msgpack_file(path, {"params": {"eval_fn": b"evaluate", "compiled_fn": b"\xffexec"}})

    result = FlaxMsgpackScanner().scan(str(path))

    assert not any(
        check.name == "Object Attribute Security Check" and "attribute value" in check.message
        for check in result.checks
    )


def test_flax_msgpack_deduplicates_transform_in_key_and_value(tmp_path: Path) -> None:
    path = tmp_path / "duplicate_transform.msgpack"
    create_msgpack_file(path, {"runtime_eval": "runtime_eval"})

    result = FlaxMsgpackScanner().scan(str(path))

    transform_checks = [
        check
        for check in result.checks
        if check.name == "JAX Transform Security Check" and check.details.get("transform") == "runtime_eval"
    ]
    assert len(transform_checks) == 1


def test_flax_msgpack_jax_transform_dedup_does_not_scan_existing_checks() -> None:
    class NonIterableChecks(list[Check]):
        def __iter__(self) -> Iterator[Check]:
            raise AssertionError("transform deduplication must not scan prior checks")

    result = ScanResult("flax_msgpack")
    result.checks = NonIterableChecks()

    FlaxMsgpackScanner._add_jax_transform_check("runtime_eval", "runtime_eval", "root/key", result)
    FlaxMsgpackScanner._add_jax_transform_check("runtime_eval", "runtime_eval", "root/key", result)

    assert len(result.checks) == 1


def test_flax_msgpack_function_metadata_keys_require_a_dangerous_callable(tmp_path: Path) -> None:
    dangerous = {
        "restore_fn": "eval",
        "jax_fn": "exec",
        "compiled_fn": "compile",
        "exec_fn": "os.system",
        "transform_fn": "subprocess.run",
        "__tree_flatten__": "__import__",
        "__tree_unflatten__": "subprocess.Popen",
    }
    path = tmp_path / "callbacks.msgpack"
    create_msgpack_file(path, {"params": dict.fromkeys(dangerous, "custom_deserialize"), **dangerous})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert not any(
        issue.severity == IssueSeverity.CRITICAL and (issue.location or "").startswith("root/params/")
        for issue in result.issues
    )
    findings = {
        issue.details["suspicious_key"]: issue.details["value_sample"]
        for issue in result.issues
        if issue.severity == IssueSeverity.CRITICAL and "suspicious_key" in issue.details
    }
    assert findings == dangerous


def test_flax_msgpack_jax_internal_key_metadata_is_not_critical(tmp_path: Path) -> None:
    """JAX internal metadata key names should not become critical without dangerous values."""
    path = tmp_path / "benign_jax_internal_keys.msgpack"
    create_msgpack_file(
        path,
        {
            "params": {"w": [1, 2, 3]},
            "__jax_array__": {"dtype": "float32", "shape": [3]},
            "__tree_flatten__": "tree_def",
            "__tree_unflatten__": "tree_def",
        },
    )

    result = FlaxMsgpackScanner().scan(str(path))

    critical_messages = [issue.message for issue in result.issues if issue.severity == IssueSeverity.CRITICAL]
    assert not any("__jax_array__" in message for message in critical_messages)
    assert not any("__tree_flatten__" in message for message in critical_messages)
    assert not any("__tree_unflatten__" in message for message in critical_messages)


def test_flax_msgpack_metadata_system_os_keys_not_critical(tmp_path: Path) -> None:
    """Environment-like top-level metadata keys should not be unconditional criticals."""
    path = tmp_path / "benign_system_metadata.msgpack"
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}, "system": "linux", "os": "linux-x86_64"})

    result = FlaxMsgpackScanner().scan(str(path))

    assert not [
        issue
        for issue in result.issues
        if issue.severity == IssueSeverity.CRITICAL and "top-level keys" in issue.message.lower()
    ]


def test_flax_msgpack_respects_file_size_limit(tmp_path: Path) -> None:
    """Scanner should fail closed before reading files larger than max_file_read_size."""
    path = tmp_path / "too_large.msgpack"
    create_msgpack_file(path, {"params": {"w": list(range(64))}})

    result = FlaxMsgpackScanner(config={"max_file_read_size": 10}).scan(str(path))

    assert result.success is False
    size_checks = _failed_checks(result, "File Size Limit")
    assert len(size_checks) == 1


def test_flax_msgpack_max_file_size_zero_preserves_default_read_cap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Core unlimited max_file_size should not disable Flax full-read protection."""
    monkeypatch.setattr(FlaxMsgpackScanner, "default_max_file_read_size", 10)
    path = tmp_path / "too_large_default.msgpack"
    create_msgpack_file(path, {"params": {"w": list(range(64))}})

    result = FlaxMsgpackScanner(config={"max_file_size": 0}).scan(str(path))

    assert result.success is False
    checks = {check.name: check for check in result.checks}
    assert checks["File Size Limit"].status == CheckStatus.FAILED
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "max_file_read_size_exceeded" in result.metadata["scan_outcome_reasons"]


def test_flax_msgpack_scans_trailing_msgpack_objects(tmp_path: Path) -> None:
    path = tmp_path / "trailing_malicious.msgpack"
    path.write_bytes(
        msgpack.packb({"params": {"notes": "evaluate(safely)"}}) + msgpack.packb({"__reduce__": "os.system"})
    )

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert result.metadata["msgpack_object_count"] == 2
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.message == "Suspicious object attribute detected: __reduce__"
        and issue.location == "root[msgpack_object_1]/__reduce__"
        for issue in result.issues
    )
    assert all(issue.location != "root/params/notes" for issue in result.issues)


def test_flax_msgpack_stops_when_first_object_exhausts_node_budget(tmp_path: Path) -> None:
    """Coverage exhaustion must stop before unbounded work on the object remainder."""
    path = tmp_path / "trailing_after_budget.msgpack"
    payload = msgpack.packb({"params": list(range(8))}, use_bin_type=True)
    payload += msgpack.packb("eval('x')", use_bin_type=True)
    path.write_bytes(payload)

    result = FlaxMsgpackScanner(config={"max_msgpack_structure_nodes": 4}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert FlaxMsgpackScanner.STRUCTURE_BUDGET_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    assert not any(issue.location == "root[msgpack_object_1]" for issue in result.issues)


def test_flax_msgpack_trailing_objects_do_not_dilute_primary_scan_budget(tmp_path: Path) -> None:
    """Many trailing objects must not shrink the primary checkpoint's security traversal."""
    path = tmp_path / "primary_before_many_trailing.msgpack"
    payload = msgpack.packb({"params": ["safe", "eval('x')"]}, use_bin_type=True)
    payload += b"".join(msgpack.packb("safe", use_bin_type=True) for _ in range(3))
    path.write_bytes(payload)

    result = FlaxMsgpackScanner(config={"max_msgpack_structure_nodes": 4}).scan(str(path))

    assert result.success is False
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.message == r"Suspicious code pattern detected: eval\s*\("
        and issue.location == "root/params[1]"
        for issue in result.issues
    )


def test_flax_msgpack_trailing_objects_share_an_aggregate_node_budget(tmp_path: Path) -> None:
    path = tmp_path / "bounded_trailing_stream.msgpack"
    payload = msgpack.packb({"params": [1]}, use_bin_type=True)
    payload += b"".join(msgpack.packb(["a", "b", "c", "d"], use_bin_type=True) for _ in range(12))
    path.write_bytes(payload)

    result = FlaxMsgpackScanner(
        config={
            "max_msgpack_stream_objects": 32,
            "max_msgpack_structure_nodes": 5,
        }
    ).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert FlaxMsgpackScanner.STRUCTURE_BUDGET_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    budget_checks = [check for check in result.checks if check.name == "Flax MessagePack Structure Budget"]
    assert len(budget_checks) == 1
    assert budget_checks[0].details["max_allowed"] == 5


def test_flax_msgpack_trailing_findings_do_not_replace_primary_metadata(tmp_path: Path) -> None:
    path = tmp_path / "three_checkpoints.msgpack"
    primary = {"params": {"encoder": [1]}}
    trailing = ({"optimizer": "adam"}, {"restore_fn": "eval"})
    path.write_bytes(b"".join(msgpack.packb(obj, use_bin_type=True) for obj in (primary, *trailing)))

    # Both independent budgets are full when the object limit is reached.
    config = {"max_msgpack_structure_nodes": 4, "max_msgpack_stream_objects": 3}
    result = FlaxMsgpackScanner(config=config).scan(str(path))

    assert result.metadata["msgpack_object_count"] == 3
    assert result.metadata["msgpack_stream_analyzed_nodes"] == 8
    assert result.metadata["top_level_keys"] == ["params"]
    assert not result.metadata["jax_metadata"]["has_optimizer_state"]
    assert any(
        issue.location == "root[msgpack_object_2]/restore_fn" and issue.severity == IssueSeverity.CRITICAL
        for issue in result.issues
    )


def test_flax_msgpack_node_budget_stops_before_incomplete_nested_object(tmp_path: Path) -> None:
    path = tmp_path / "nested_after_node_budget.msgpack"
    # The child array declares one value but has no body. Reading past the budget would report truncation.
    path.write_bytes(b"\x91\x91")

    result = FlaxMsgpackScanner(config={"max_msgpack_structure_nodes": 1}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.STRUCTURE_BUDGET_INCONCLUSIVE_REASON]


def test_flax_msgpack_benign_trailing_dict_object_is_info_only(tmp_path: Path) -> None:
    """Valid trailing dict objects should be scanned without warning-level stream noise."""
    path = tmp_path / "benign_two_objects.msgpack"
    payload = msgpack.packb({"params": {"a": [1, 2]}}, use_bin_type=True)
    payload += msgpack.packb({"params": {"b": [3, 4]}}, use_bin_type=True)
    path.write_bytes(payload)

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is True
    assert result.metadata.get("msgpack_object_count") == 2
    stream_checks = _failed_checks(result, "Msgpack Stream Integrity Check")
    assert len(stream_checks) == 1
    assert stream_checks[0].severity == IssueSeverity.INFO
    assert stream_checks[0].details["trailing_objects_are_container_like"] is True


def test_flax_msgpack_scalar_trailing_junk_stays_warning(tmp_path: Path) -> None:
    """Scalar trailing bytes are still surfaced as warning-level stream integrity findings."""
    path = tmp_path / "scalar_trailing_junk.msgpack"
    payload = msgpack.packb({"params": {"w": [1, 2, 3]}}, use_bin_type=True) + b"garbage"
    path.write_bytes(payload)

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is True
    stream_checks = _failed_checks(result, "Msgpack Stream Integrity Check")
    assert len(stream_checks) == 1
    assert stream_checks[0].severity == IssueSeverity.WARNING
    assert stream_checks[0].details["trailing_objects_are_container_like"] is False


@pytest.mark.parametrize(
    ("trailer_name", "trailer"),
    [
        ("partial_fixmap", b"\x81\xa1"),
        ("partial_array16", b"\xdc"),
        ("partial_array32", b"\xdd"),
        ("partial_map16", b"\xde"),
        ("partial_map32", b"\xdf"),
    ],
)
def test_flax_msgpack_incomplete_trailing_object_fails_closed(
    tmp_path: Path,
    trailer_name: str,
    trailer: bytes,
) -> None:
    """A partial trailing object must not disappear into the streaming unpacker buffer."""
    path = tmp_path / f"incomplete_trailing_{trailer_name}.msgpack"
    payload = msgpack.packb({"params": {"w": [1, 2, 3]}}, use_bin_type=True) + trailer
    path.write_bytes(payload)

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.TRUNCATED_STREAM_INCONCLUSIVE_REASON]
    assert any(
        check.details["parse_error"] == "incomplete trailing msgpack object"
        and check.details["analysis_incomplete"] is True
        and (check.details["stream_size"] == len(payload))
        for check in _failed_checks(result, "Msgpack Parse Check")
    )


def test_flax_msgpack_clean_eof_and_valid_width_prefixed_trailer_remain_complete(tmp_path: Path) -> None:
    """Clean EOF and valid concatenated containers must remain distinguishable from truncation."""
    primary = msgpack.packb({"params": {"w": [1, 2, 3]}}, use_bin_type=True)
    clean_path = tmp_path / "clean_eof.msgpack"
    clean_path.write_bytes(primary)
    concatenated_path = tmp_path / "valid_array16_trailer.msgpack"
    concatenated_path.write_bytes(primary + msgpack.packb(list(range(16)), use_bin_type=True))

    clean_result = FlaxMsgpackScanner().scan(str(clean_path))
    concatenated_result = FlaxMsgpackScanner().scan(str(concatenated_path))

    assert clean_result.success is True
    assert "scan_outcome" not in clean_result.metadata
    assert concatenated_result.success is True
    assert concatenated_result.metadata["msgpack_object_count"] == 2
    assert FlaxMsgpackScanner.TRUNCATED_STREAM_INCONCLUSIVE_REASON not in concatenated_result.metadata.get(
        "scan_outcome_reasons", []
    )


def test_flax_msgpack_truncated_width_prefixed_trailer_exits_with_error_and_is_not_cached(tmp_path: Path) -> None:
    path = tmp_path / "truncated_map16_trailer.msgpack"
    path.write_bytes(msgpack.packb({"params": {"w": [1]}}, use_bin_type=True) + b"\xde")

    _assert_inconclusive_aggregate_not_cached(
        path,
        FlaxMsgpackScanner.TRUNCATED_STREAM_INCONCLUSIVE_REASON,
        tmp_path / "truncated-stream-cache",
    )


def test_flax_msgpack_truncated_trailer_at_stream_object_limit_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "truncated_trailer_at_object_limit.msgpack"
    path.write_bytes(msgpack.packb({"params": {"w": [1]}}, use_bin_type=True) + b"\xdc")

    result = FlaxMsgpackScanner(config={"max_msgpack_stream_objects": 1}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.TRUNCATED_STREAM_INCONCLUSIVE_REASON]
    assert not [check for check in result.checks if check.name == "Msgpack Stream Object Limit"]


@pytest.mark.parametrize(
    "trailer",
    [
        pytest.param(b"\xa5ab", id="fixstr-body"),
        pytest.param(b"\xd9\x05ab", id="str8-body"),
        pytest.param(b"\xc6\x00\x00\x00\x05ab", id="bin32-body"),
        pytest.param(b"\xc1", id="reserved-marker"),
    ],
)
def test_flax_msgpack_truncated_scalar_at_stream_object_limit_fails_closed(
    tmp_path: Path,
    trailer: bytes,
) -> None:
    path = tmp_path / "truncated_scalar_at_object_limit.msgpack"
    path.write_bytes(msgpack.packb({"params": {"w": [1]}}, use_bin_type=True) + trailer)

    result = FlaxMsgpackScanner(config={"max_msgpack_stream_objects": 1}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.TRUNCATED_STREAM_INCONCLUSIVE_REASON]
    assert not [check for check in result.checks if check.name == "Msgpack Stream Object Limit"]


def test_flax_msgpack_caps_trailing_stream_object_count(tmp_path: Path) -> None:
    """Too many trailing msgpack objects should fail closed without materializing the full stream."""
    path = tmp_path / "many_objects.msgpack"
    payload = msgpack.packb({"params": {"root": [1]}}, use_bin_type=True)
    payload += b"".join(msgpack.packb({"params": {"n": [index]}}, use_bin_type=True) for index in range(8))
    path.write_bytes(payload)

    result = FlaxMsgpackScanner(config={"max_msgpack_stream_objects": 4}).scan(str(path))

    assert result.success is False
    assert result.metadata.get("operational_error") is True
    assert result.metadata.get("operational_error_reason") == "msgpack_stream_object_limit_exceeded"
    object_limit_checks = _failed_checks(result, "Msgpack Stream Object Limit")
    assert len(object_limit_checks) == 1
    assert object_limit_checks[0].details["max_msgpack_stream_objects"] == 4


@pytest.mark.parametrize(
    "trailer",
    [
        pytest.param(b"\x92\x01", id="partial-array-body"),
        pytest.param(b"\x81\xa1k", id="partial-map-body"),
    ],
)
def test_flax_msgpack_stream_object_limit_reports_unvalidated_container_trailer(
    tmp_path: Path,
    trailer: bytes,
) -> None:
    path = tmp_path / "unvalidated_container_at_object_limit.msgpack"
    path.write_bytes(msgpack.packb({}, use_bin_type=True) + trailer)

    result = FlaxMsgpackScanner(config={"max_msgpack_stream_objects": 1}).scan(str(path))

    assert result.success is False
    assert result.metadata["operational_error_reason"] == "msgpack_stream_object_limit_exceeded"
    limit_check = next(check for check in result.checks if check.name == "Msgpack Stream Object Limit")
    assert "unvalidated trailing data" in limit_check.message


@pytest.mark.parametrize(
    "key",
    [
        pytest.param("x" * 17, id="string"),
        pytest.param(b"x" * 17, id="binary"),
        pytest.param(msgpack.ExtType(1, b"x" * 17), id="extension"),
    ],
)
def test_flax_msgpack_fails_closed_before_stringifying_oversized_map_key(tmp_path: Path, key: object) -> None:
    path = tmp_path / "oversized_key.msgpack"
    create_msgpack_file(path, {key: 0})

    result = FlaxMsgpackScanner(config={"max_msgpack_key_length": 16}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.DECODE_LIMIT_INCONCLUSIVE_REASON]
    decode_check = next(check for check in result.checks if check.name == "Msgpack Decode Budget")
    assert "map key length 17 exceeds max_msgpack_key_length(16)" in decode_check.details["error"]


def test_flax_msgpack_oversized_key_is_rejected_before_reading_body(tmp_path: Path) -> None:
    path = tmp_path / "oversized_key_preflight.msgpack"
    # A bin8 key declaring 17 bytes without a body must hit the 16-byte limit before a body read.
    path.write_bytes(b"\x81\xc4\x11")

    result = FlaxMsgpackScanner(config={"max_msgpack_key_length": 16}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.DECODE_LIMIT_INCONCLUSIVE_REASON]


def test_flax_msgpack_accepts_map_key_at_length_limit(tmp_path: Path) -> None:
    path = tmp_path / "bounded_key.msgpack"
    create_msgpack_file(path, {"params": {b"x" * 16: 0}})

    result = FlaxMsgpackScanner(config={"max_msgpack_key_length": 16}).scan(str(path))

    assert result.success is True


def test_flax_msgpack_complex_map_keys_consume_node_budget(tmp_path: Path) -> None:
    path = tmp_path / "complex_key.msgpack"
    key_item_count = 1000
    payload = b"\x81\xdc" + struct.pack(">H", key_item_count) + (b"\x01" * key_item_count) + b"\x00"
    path.write_bytes(payload)

    result = FlaxMsgpackScanner(
        config={
            "max_items_per_container": 2000,
            "max_msgpack_structure_nodes": 2,
        }
    ).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    budget_checks = [check for check in result.checks if check.name == "Flax MessagePack Structure Budget"]
    assert len(budget_checks) == 1
    assert budget_checks[0].details["max_allowed"] == 2


def _check_flax_peak(path: Path) -> None:
    # Warm the same wire formats before measuring, including coverage bookkeeping.
    trailer = b"\xdd\x00\x00\x00\x01\xc0"  # array32 containing nil
    path.write_bytes(msgpack.packb([2**40] * 16) + trailer)
    scanner = FlaxMsgpackScanner()
    scanner._scan_msgpack_stream_from_path(str(path), scanner._create_result())

    # Retaining these 8,192 non-interned integers would require over 256 KiB.
    path.write_bytes(msgpack.packb([2**40] * 8192) + trailer)
    result = scanner._create_result()
    # Keep filesystem-specific read buffers out of the parser's allocation budget.
    with patch("modelaudit.scanners.flax_msgpack_scanner.open", partial(open, buffering=4096), create=True):
        tracemalloc.start()
        try:
            summary = scanner._scan_msgpack_stream_from_path(str(path), result)
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

    assert summary is not None and summary.top_level_type == "list"
    assert result.metadata["msgpack_object_count"] == 2
    assert peak_bytes < 160 * 1024


def test_flax_msgpack_large_container_peak_memory_is_bounded(tmp_path: Path) -> None:
    path = tmp_path / "large_array.msgpack"
    if tracemalloc.is_tracing():
        # A fresh process keeps the caller's allocation trace and peak intact.
        script = (
            "import sys; from pathlib import Path; "
            "from tests.scanners.test_flax_msgpack_scanner import _check_flax_peak; "
            "_check_flax_peak(Path(sys.argv[1]))"
        )
        subprocess.run(
            [sys.executable, "-c", script, str(path)],
            cwd=Path(__file__).resolve().parents[2],
            env={**os.environ, "PYTHONTRACEMALLOC": "0", "PYTHONOPTIMIZE": "0"},
            timeout=60,
            check=True,
        )
    else:
        _check_flax_peak(path)


def test_flax_msgpack_large_binary_preserves_cross_chunk_findings(tmp_path: Path) -> None:
    path = tmp_path / "large_binary_pattern.msgpack"
    stream_chunk_bytes = 64 * 1024
    prefix = b"x" * (stream_chunk_bytes - 3)
    create_msgpack_file(path, {"params": {"blob": prefix + b"os.system('id')"}})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.message == r"Suspicious code pattern detected: os\.system"
        for issue in result.issues
    )


def test_flax_msgpack_large_binary_preserves_cross_chunk_findings_without_re_parser(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("modelaudit.scanners.flax_msgpack_scanner._get_regex_parser", lambda: None)
    path = tmp_path / "large_binary_pattern_without_re_parser.msgpack"
    stream_chunk_bytes = 64 * 1024
    prefix = b"x" * (stream_chunk_bytes - 3)
    create_msgpack_file(path, {"params": {"blob": prefix + b"os.system('id')"}})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.message == r"Suspicious code pattern detected: os\.system"
        for issue in result.issues
    )


def test_stream_repeat_fallback_without_re_parser(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("modelaudit.scanners.flax_msgpack_scanner._get_regex_parser", lambda: None)

    for pattern in (
        r"os\.system",
        r"eval\s*\(",
        r"import\s+os",
        r"eval\s{0,}\(",
        r"eval\s{1,}\(",
        r"[\s+]",
    ):
        assert _pattern_has_stream_unsafe_repeat(pattern) is False

    for pattern in (
        r"eval.*\(",
        r"eval\s{2,}\(",
        r"(foo)?bar",
        r"(foo)\1",
        r"(?P<name>foo)(?P=name)",
        r"BEGIN.{5000}END",
        r"\\s+",
        r"(a+)+b",
        r"(a|aa){20}b",
    ):
        assert _pattern_has_stream_unsafe_repeat(pattern) is True


def test_flax_msgpack_large_binary_does_not_join_tokens_across_invalid_utf8(tmp_path: Path) -> None:
    path = tmp_path / "large_binary_invalid_utf8.msgpack"
    payload = (b"x" * (64 * 1024 + 100)) + b"ev\xffal("
    create_msgpack_file(path, {"params": {"blob": payload}})

    result = FlaxMsgpackScanner().scan(str(path))

    assert not any(check.name == "Code Pattern Security Check" for check in result.checks)


def test_flax_msgpack_large_binary_preserves_long_whitespace_pattern(tmp_path: Path) -> None:
    path = tmp_path / "large_binary_whitespace_pattern.msgpack"
    stream_chunk_bytes = 64 * 1024
    prefix = b"x" * (stream_chunk_bytes - 5004)
    payload = prefix + b"eval" + (b" " * 6000) + b"("
    create_msgpack_file(path, {"params": {"blob": payload}})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.message == r"Suspicious code pattern detected: eval\s*\("
        for issue in result.issues
    )
    assert all(check.name != "Flax MessagePack Binary Pattern Coverage" for check in result.checks)


def test_flax_msgpack_large_binary_preserves_long_whitespace_near_match(tmp_path: Path) -> None:
    path = tmp_path / "large_binary_whitespace_near_match.msgpack"
    stream_chunk_bytes = 64 * 1024
    prefix = b"x" * (stream_chunk_bytes - 5010)
    payload = prefix + b"evaluation" + (b" " * 6000) + b"("
    create_msgpack_file(path, {"params": {"blob": payload}})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is True
    assert all(check.name != "Code Pattern Security Check" for check in result.checks)
    assert all(check.name != "Flax MessagePack Binary Pattern Coverage" for check in result.checks)


def test_flax_msgpack_large_binary_fails_closed_for_unresolved_unbounded_pattern(tmp_path: Path) -> None:
    path = tmp_path / "large_binary_unbounded_pattern.msgpack"
    gap = b"x" * (64 * 1024 + 4096 + 100)
    payload = b"getattr(object" + gap + b", '__custom_hook__')"
    create_msgpack_file(path, {"params": {"blob": payload}})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert FlaxMsgpackScanner.BINARY_PATTERN_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    coverage_check = next(check for check in result.checks if check.name == "Flax MessagePack Binary Pattern Coverage")
    assert coverage_check.details["analysis_incomplete"] is True
    assert coverage_check.details["stream_overlap_chars"] == 4096


@pytest.mark.parametrize(
    ("prefix", "decode_limit"),
    [(b"x" * 100, FlaxMsgpackScanner.DEFAULT_MAX_MSGPACK_DECODE_BYTES), (b"\x00" * 128, _STREAM_TEXT_CHUNK_BYTES)],
)
def test_flax_msgpack_large_binary_benign_getattr_prose_is_not_inconclusive(
    tmp_path: Path, prefix: bytes, decode_limit: int
) -> None:
    path = tmp_path / "large_binary_benign_getattr.msgpack"
    payload = prefix + b"x" * _STREAM_TEXT_CHUNK_BYTES + b" documentation mentions getattr helper only"
    if len(payload) > decode_limit:
        payload += b" " * (-len(payload) % 4)
    create_msgpack_file(path, {"params": {"blob": payload}})

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": decode_limit}).scan(str(path))

    assert result.success is True
    assert FlaxMsgpackScanner.BINARY_PATTERN_INCONCLUSIVE_REASON not in result.metadata.get("scan_outcome_reasons", [])
    assert all(check.name != "Flax MessagePack Binary Pattern Coverage" for check in result.checks)


@pytest.mark.parametrize(
    "decode_limit", [_STREAM_TEXT_CHUNK_BYTES, FlaxMsgpackScanner.DEFAULT_MAX_MSGPACK_DECODE_BYTES]
)
@pytest.mark.parametrize(
    ("gap", "attribute_size"),
    [
        pytest.param(65536 + 4096 + 100, 0, id="split-call"),
        pytest.param(65536, 65536, id="split-attribute"),
        pytest.param(0, 65536 + 5000, id="unclosed-first-window"),
    ],
)
def test_flax_msgpack_binary_split_getattr_fails_closed(
    tmp_path: Path, decode_limit: int, gap: int, attribute_size: int
) -> None:
    path = tmp_path / "split_getattr.msgpack"
    attribute = b"a" * attribute_size if attribute_size else b"custom_hook"
    call = b"getattr(object" + b"x" * gap + b", '__" + attribute + b"__')"
    # Align the blob so the decoder can treat it as a tensor above the byte limit.
    payload = b"\x00" * 128 + call + b" " * (-len(call) % 4)
    create_msgpack_file(path, {"params": {"blob": payload}})

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": decode_limit}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.BINARY_PATTERN_INCONCLUSIVE_REASON]
    coverage_check = next(check for check in result.checks if check.name == "Flax MessagePack Binary Pattern Coverage")
    assert coverage_check.details["pattern"] == _UNBOUNDED_GETATTR_PATTERN
    assert coverage_check.details["stream_overlap_chars"] == 4096


def test_flax_msgpack_text_stream_fails_closed_for_ordered_anchor_split_across_overlap() -> None:
    scanner = FlaxMsgpackScanner()
    result = ScanResult("flax_msgpack")
    first_chunk = "getattr(object" + ("a" * _STREAM_TEXT_OVERLAP_CHARS) + ", '_"
    second_chunk = "_custom_hook__')"

    scanner._analyze_streamed_text_chunks(
        [first_chunk, second_chunk],
        "root.params.expression",
        result,
        full_length=len(first_chunk) + len(second_chunk),
        finding_location="root.params.expression",
        coverage_details={"string_size": len(first_chunk) + len(second_chunk)},
        check_jax_transform=True,
    )

    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert FlaxMsgpackScanner.BINARY_PATTERN_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    coverage_check = next(check for check in result.checks if check.name == "Flax MessagePack Binary Pattern Coverage")
    assert coverage_check.details["pattern"] == _UNBOUNDED_GETATTR_PATTERN


def test_flax_msgpack_large_binary_fails_closed_for_split_stream_unsafe_custom_pattern(tmp_path: Path) -> None:
    path = tmp_path / "large_binary_custom_stream_unsafe_pattern.msgpack"
    payload = (b"\x00" * 128) + b"foo" + (b"x" * (64 * 1024 + 4096 + 100)) + b"bar"
    create_msgpack_file(path, {"params": {"blob": payload}})

    result = FlaxMsgpackScanner(config={"suspicious_patterns": [r"foo.*bar"]}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert FlaxMsgpackScanner.BINARY_PATTERN_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    coverage_check = next(check for check in result.checks if check.name == "Flax MessagePack Binary Pattern Coverage")
    assert coverage_check.details["pattern"] == r"foo.*bar"


def test_flax_msgpack_large_binary_does_not_fail_closed_for_reversed_custom_pattern_anchors(tmp_path: Path) -> None:
    path = tmp_path / "large_binary_reversed_custom_pattern.msgpack"
    payload = (b"\x00" * 128) + b"bar" + (b"x" * (64 * 1024 + 4096 + 100)) + b"foo"
    create_msgpack_file(path, {"params": {"blob": payload}})

    result = FlaxMsgpackScanner(config={"suspicious_patterns": [r"foo.*bar"]}).scan(str(path))

    assert result.success is True
    assert FlaxMsgpackScanner.BINARY_PATTERN_INCONCLUSIVE_REASON not in result.metadata.get("scan_outcome_reasons", [])
    assert all(check.name != "Flax MessagePack Binary Pattern Coverage" for check in result.checks)


def test_flax_msgpack_large_binary_preserves_custom_pattern_anchor_order_across_overlap(tmp_path: Path) -> None:
    path = tmp_path / "large_binary_reversed_overlap_custom_pattern.msgpack"
    reversed_overlap = b"bar" + (b"x" * (_STREAM_TEXT_OVERLAP_CHARS - len(b"bar") - len(b"foo"))) + b"foo"
    first_chunk = (b"\x00" * (_STREAM_TEXT_CHUNK_BYTES - len(reversed_overlap))) + reversed_overlap
    payload = first_chunk + (b"x" * 1024)
    create_msgpack_file(path, {"params": {"blob": payload}})

    result = FlaxMsgpackScanner(config={"suspicious_patterns": [r"foo.*bar"]}).scan(str(path))

    assert result.success is True
    assert FlaxMsgpackScanner.BINARY_PATTERN_INCONCLUSIVE_REASON not in result.metadata.get("scan_outcome_reasons", [])
    assert all(check.name != "Flax MessagePack Binary Pattern Coverage" for check in result.checks)


def test_flax_msgpack_large_binary_preserves_normalized_history_for_whitespace_pattern(tmp_path: Path) -> None:
    path = tmp_path / "large_binary_normalized_history.msgpack"
    payload = (b"\x00" * 128) + b"eval" + (b" " * (_STREAM_TEXT_OVERLAP_CHARS + 1024)) + b"("
    create_msgpack_file(path, {"params": {"blob": payload}})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert any(
        check.name == "Code Pattern Security Check" and check.details["pattern"] == r"eval\s*\("
        for check in result.checks
    )


@pytest.mark.parametrize(
    ("pattern", "payload"),
    [
        pytest.param(
            r"(?:eval|harmless_long_anchor).*\(",
            b"eval" + (b"x" * 70000) + b"(",
            id="unbounded-alternation",
        ),
        pytest.param(r"eval\s{2,}\(", b"eval" + (b" " * 70000) + b"(", id="unbounded-whitespace"),
        pytest.param(r"BEGIN.{5000}END", b"BEGIN" + (b"x" * 5000) + b"END", id="wide-bounded-repeat"),
    ],
)
def test_flax_msgpack_large_binary_fails_closed_for_stream_unsafe_custom_patterns(
    tmp_path: Path,
    pattern: str,
    payload: bytes,
) -> None:
    path = tmp_path / "large_binary_custom_pattern.msgpack"
    create_msgpack_file(path, {"params": {"blob": (b"x" * (64 * 1024)) + payload}})

    result = FlaxMsgpackScanner(config={"suspicious_patterns": [pattern]}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    coverage_check = next(check for check in result.checks if check.name == "Flax MessagePack Binary Pattern Coverage")
    assert coverage_check.details["pattern"] == pattern


@pytest.mark.parametrize(
    ("pattern", "suffix"),
    [(r"foo.*bar?END", b"baEND"), (r"foo.*(bar)?END", b"END")],
)
def test_flax_msgpack_large_binary_fails_closed_when_optional_regex_anchor_is_absent(
    tmp_path: Path,
    pattern: str,
    suffix: bytes,
) -> None:
    path = tmp_path / "large_binary_optional_anchor.msgpack"
    payload = b"foo" + (b"x" * 70000) + suffix
    create_msgpack_file(path, {"params": {"blob": payload}})

    result = FlaxMsgpackScanner(config={"suspicious_patterns": [pattern]}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    coverage_check = next(check for check in result.checks if check.name == "Flax MessagePack Binary Pattern Coverage")
    assert coverage_check.details["pattern"] == pattern


@pytest.mark.parametrize("quote", ["'", '"'])
def test_flax_msgpack_getattr_after_dense_separators(tmp_path: Path, quote: str) -> None:
    path = tmp_path / "dense_separators.msgpack"
    payload = "GETATTR \t(model" + "," * 32000 + f"{quote}__ordinary{quote}, {quote}__custom_hook__{quote})"
    create_msgpack_file(path, {"params": {"blob": payload.ljust(2 * _STREAM_TEXT_CHUNK_BYTES)}})

    result = FlaxMsgpackScanner().scan(str(path))

    assert any(
        check.name == "Code Pattern Security Check" and check.details["pattern"] == _UNBOUNDED_GETATTR_PATTERN
        for check in result.checks
    )


def test_flax_msgpack_does_not_execute_stream_unsafe_regex_on_large_values(tmp_path: Path) -> None:
    class FailIfSearched:
        def search(self, _value: str) -> None:
            if len(_value) > 64 * 1024:
                raise AssertionError("stream-unsafe regex should not run on bounded windows")

    for name, payload in (("binary", b"getattr(" * 10000), ("text", "getattr(" * 10000)):
        path = tmp_path / f"large_unsafe_regex_{name}.msgpack"
        create_msgpack_file(path, {"params": {"blob": payload}})
        scanner = FlaxMsgpackScanner()
        scanner._compiled_suspicious_patterns = cast(
            Any,
            tuple(
                (
                    pattern,
                    FailIfSearched() if pattern == _UNBOUNDED_GETATTR_PATTERN else compiled,
                    lowered,
                )
                for pattern, compiled, lowered in scanner._compiled_suspicious_patterns
            ),
        )

        result = scanner.scan(str(path))

        assert result.success is True


@pytest.mark.parametrize("payload_size", [10_000, 70_000])
def test_flax_msgpack_does_not_execute_ambiguous_custom_regex(
    tmp_path: Path,
    payload_size: int,
) -> None:
    class FailIfSearched:
        def search(self, _value: str) -> None:
            raise AssertionError("ambiguous regex must not be executed")

    pattern = r"(a|aa){20}b"
    path = tmp_path / f"ambiguous_regex_{payload_size}.msgpack"
    create_msgpack_file(path, {"params": {"blob": "a" * payload_size}})
    scanner = FlaxMsgpackScanner(config={"suspicious_patterns": [pattern]})
    scanner._compiled_suspicious_patterns = ((pattern, cast(Any, FailIfSearched()), pattern.lower()),)

    result = scanner.scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert FlaxMsgpackScanner.BINARY_PATTERN_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]


@pytest.mark.parametrize("as_binary", [False, True])
def test_flax_msgpack_unsafe_pattern_anchors_preserve_unicode_ignorecase(
    tmp_path: Path,
    as_binary: bool,
) -> None:
    pattern = r"ss.*ii"
    text = "\u017f\u017f" + ("x" * 70_000) + "\u0131\u0131"
    payload: str | bytes = text.encode() if as_binary else text
    path = tmp_path / f"unicode_anchors_{as_binary}.msgpack"
    create_msgpack_file(path, {"params": {"blob": payload}})

    result = FlaxMsgpackScanner(config={"suspicious_patterns": [pattern]}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    coverage = next(check for check in result.checks if check.name == "Flax MessagePack Binary Pattern Coverage")
    assert coverage.details["pattern"] == pattern


def test_flax_msgpack_unicode_unsafe_pattern_near_match_remains_clean(tmp_path: Path) -> None:
    pattern = r"ss.*ii"
    path = tmp_path / "unicode_anchor_near_match.msgpack"
    create_msgpack_file(path, {"params": {"blob": "\u017f\u017f" + ("x" * 70_000)}})

    result = FlaxMsgpackScanner(config={"suspicious_patterns": [pattern]}).scan(str(path))

    assert result.success is True
    assert FlaxMsgpackScanner.BINARY_PATTERN_INCONCLUSIVE_REASON not in result.metadata.get("scan_outcome_reasons", [])


def test_flax_msgpack_shape_precedence_and_marker_require_visible_evidence(tmp_path: Path) -> None:
    path = tmp_path / "mixed_shape.msgpack"
    shape = [True, 1, 10**9 + 1, -2]
    create_msgpack_file(path, {b"params": {b"__jax_array__": True, b"shape": shape}})

    complete = FlaxMsgpackScanner().scan(str(path))
    limited = FlaxMsgpackScanner(config={"max_items_per_container": 3}).scan(str(path))

    findings = [check for check in complete.checks if check.status == CheckStatus.FAILED]
    assert [check.name for check in findings] == ["Tensor Shape Validation", "JAX Array Metadata Check"]
    assert findings[0].details == {"shape": shape}
    assert limited.success is False
    assert limited.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.DECODE_LIMIT_INCONCLUSIVE_REASON]
    partial = [check for check in limited.checks if check.status == CheckStatus.FAILED]
    assert [check.name for check in partial] == ["Msgpack Decode Budget", "Tensor Dimension Check"]
    assert partial[1].details["shape"] == shape[:3]
    assert partial[1].details["dimension_index"] == 2
    assert partial[1].details["shape_evidence_truncated"] is True


def test_flax_msgpack_streams_shape_validation_beyond_evidence_limit(tmp_path: Path) -> None:
    path = tmp_path / "shapes.msgpack"
    create_msgpack_file(path, {"params": [{"shape": [1] * 64 + [d]} for d in (-1, 10**9, 10**9 + 1)]})

    result = FlaxMsgpackScanner().scan(str(path))

    findings = {
        check.location: (check.name, check.details["dimension"], check.details["dimension_index"])
        for check in result.checks
        if check.name in {"Tensor Shape Validation", "Tensor Dimension Check"}
    }
    assert findings == {
        "root/params[0]": ("Tensor Shape Validation", -1, 64),
        "root/params[2]": ("Tensor Dimension Check", 10**9 + 1, 64),
    }
    for check in result.checks:
        if check.location in findings:
            assert check.details["shape_item_count"] == 65
            assert check.details["shape_evidence_truncated"] is True


def test_flax_msgpack_file_size_cap_is_opt_in() -> None:
    assert FlaxMsgpackScanner().max_file_read_size == 0
    assert FlaxMsgpackScanner(config={"max_file_read_size": 1024}).max_file_read_size == 1024


def test_flax_msgpack_small_decode_buffer_accepts_stream_of_small_objects(tmp_path: Path) -> None:
    """A bounded decoder should stream complete small objects without buffering the whole file."""
    path = tmp_path / "small_stream_objects.msgpack"
    payload = b"".join(msgpack.packb({"params": {"n": [index]}}, use_bin_type=True) for index in range(8))
    path.write_bytes(payload)

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 32}).scan(str(path))

    assert result.success is True
    assert result.metadata.get("msgpack_object_count") == 8
    assert all(check.name != "Msgpack Decode Budget" for check in result.checks)


def test_flax_msgpack_decode_limit_is_inconclusive(tmp_path: Path) -> None:
    """Oversized non-tensor MessagePack members should fail closed before materializing content."""
    path = tmp_path / "oversized_blob.msgpack"
    create_msgpack_file(path, {"params": {"blob": b"x" * 513}})

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 128}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert FlaxMsgpackScanner.DECODE_LIMIT_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    assert any(
        check.details["analysis_incomplete"] is True for check in _failed_checks(result, "Msgpack Decode Budget")
    )


def test_flax_msgpack_large_flax_ndarray_ext_above_decode_budget_streams_tensor_body(tmp_path: Path) -> None:
    path = tmp_path / "sparse_large_ndarray_ext.msgpack"
    tensor_size = (1024 * 1024) + 4
    _write_sparse_large_flax_ndarray_ext(path, tensor_size)

    result = FlaxMsgpackScanner(
        config={
            "max_msgpack_decode_bytes": 128,
            "max_blob_bytes": 64,
        }
    ).scan(str(path))

    assert result.success is True
    assert "scan_outcome" not in result.metadata
    assert result.metadata["estimated_parameters"] == tensor_size // 4
    assert result.metadata["jax_metadata"]["tensor_count"] == 1
    assert all(check.name != "Msgpack Decode Budget" for check in result.checks)
    assert all(check.name != "Binary Blob Size Check" for check in result.checks)


def test_flax_msgpack_flax_ndarray_ext_above_reduced_decode_budget_uses_ndarray_parser(tmp_path: Path) -> None:
    path = tmp_path / "small_ndarray_ext_above_reduced_budget.msgpack"
    _write_sparse_large_flax_ndarray_ext(path, 32)

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 16}).scan(str(path))

    assert result.success is True
    assert "scan_outcome" not in result.metadata
    assert result.metadata["jax_metadata"]["tensor_count"] == 1
    assert all(check.name != "Msgpack Decode Budget" for check in result.checks)


def test_flax_msgpack_flax_scalar_ext_above_reduced_decode_budget_uses_ndarray_parser(tmp_path: Path) -> None:
    path = tmp_path / "scalar_ext_above_reduced_budget.msgpack"
    create_msgpack_file(
        path,
        {
            "params": {
                "embedding": _flax_ndarray_ext_value([1024], "float32", b"\0" * 4096),
                "scale": _flax_ndarray_ext_value([], "float64", b"\0" * 8, code=3),
            }
        },
    )

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 16}).scan(str(path))

    assert result.success is True
    assert "scan_outcome" not in result.metadata
    assert result.metadata["estimated_parameters"] == 1025
    assert all(check.name != "Msgpack Decode Budget" for check in result.checks)
    assert all(check.name != "Msgpack Parse Check" for check in result.checks)


def test_flax_msgpack_flax_native_complex_ext_above_reduced_decode_budget_is_structural(tmp_path: Path) -> None:
    path = tmp_path / "native_complex_ext_above_reduced_budget.msgpack"
    complex_body = msgpack.packb((1.0, -2.0), use_bin_type=True)
    create_msgpack_file(
        path,
        {
            "params": {
                "embedding": _flax_ndarray_ext_value([1024], "float32", b"\0" * 4096),
                "complex": msgpack.ExtType(2, complex_body),
            }
        },
    )

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 16}).scan(str(path))

    assert result.success is True
    assert "scan_outcome" not in result.metadata
    assert all(check.name != "Msgpack Decode Budget" for check in result.checks)
    assert all(check.name != "Msgpack Parse Check" for check in result.checks)


def test_flax_msgpack_malformed_native_complex_ext_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "malformed_native_complex_ext.msgpack"
    malformed_body = msgpack.packb(("eval('x')", -2.0), use_bin_type=True)
    create_msgpack_file(path, {"params": {"complex": msgpack.ExtType(2, malformed_body)}})

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 16}).scan(str(path))

    assert result.success is False
    parse_check = next(check for check in result.checks if check.name == "Msgpack Parse Check")
    assert "expected Flax complex numeric component" in parse_check.details["parse_error"]


@pytest.mark.parametrize(
    ("dtype", "shape_values", "tensor_size", "expected_parameters"),
    [
        ("int8", [64], 64, 64),
        ("float16", [32], 64, 32),
        ("float64", [8], 64, 8),
    ],
)
def test_flax_msgpack_streamed_ndarray_parameter_count_uses_dtype_item_size(
    tmp_path: Path,
    dtype: str,
    shape_values: list[int],
    tensor_size: int,
    expected_parameters: int,
) -> None:
    path = tmp_path / f"{dtype}_ndarray_parameter_count.msgpack"
    _write_sparse_large_flax_ndarray_ext(path, tensor_size, dtype=dtype, shape_values=shape_values)

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 16}).scan(str(path))

    assert result.success is True
    assert "scan_outcome" not in result.metadata
    assert result.metadata["estimated_parameters"] == expected_parameters
    assert result.metadata["jax_metadata"]["parameter_count"] == expected_parameters
    assert all(check.name != "Msgpack Decode Budget" for check in result.checks)


@pytest.mark.parametrize(
    ("dtype", "shape_values", "tensor_size", "expected_parameters"),
    [
        pytest.param("int8", [17], 17, 17, id="int8-prime-byte-count"),
        pytest.param("float16", [17], 34, 17, id="float16-odd-element-count"),
    ],
)
def test_flax_msgpack_streamed_ndarray_counts_valid_non_generic_tensor_sizes(
    tmp_path: Path,
    dtype: str,
    shape_values: list[int],
    tensor_size: int,
    expected_parameters: int,
) -> None:
    path = tmp_path / f"{dtype}_non_generic_tensor_size_ndarray.msgpack"
    _write_sparse_large_flax_ndarray_ext(path, tensor_size, dtype=dtype, shape_values=shape_values)

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 16}).scan(str(path))

    assert result.success is True
    assert "scan_outcome" not in result.metadata
    assert result.metadata["estimated_parameters"] == expected_parameters
    assert result.metadata["jax_metadata"]["parameter_count"] == expected_parameters
    assert result.metadata["jax_metadata"]["tensor_count"] == 1
    assert all(check.name != "Msgpack Decode Budget" for check in result.checks)


@pytest.mark.parametrize("dtype", ["float8_e4m3fn", "float4_e2m1fn", "float6_e3m2fn", "int4", "uint4"])
def test_flax_msgpack_flax_ndarray_ext_accepts_one_byte_ml_dtypes_metadata(
    tmp_path: Path,
    dtype: str,
) -> None:
    path = tmp_path / f"{dtype}_ndarray_ext.msgpack"
    _write_sparse_large_flax_ndarray_ext(path, 64, dtype=dtype, shape_values=[64])

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 16}).scan(str(path))

    assert result.success is True
    assert "scan_outcome" not in result.metadata
    assert result.metadata["jax_metadata"]["tensor_count"] == 1
    assert all(check.name != "Msgpack Parse Check" for check in result.checks)


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        (([1], "int8"), "field count"),
        (([1] * 33, "int8", b"x"), "rank exceeds"),
        (([True], "int8", b"x"), "integer metadata"),
        (([-256], "int8", b"x"), "dimension 0 is negative"),
        (([1], b"int8", b"x"), "string metadata"),
        (([1], "int8", "x"), "binary tensor payload"),
        (([1], "int16", b"x"), "not aligned"),
        (([0, 1], "int8", b"x"), "do not match"),
        (([1], "int8", b"xx"), "do not match"),
    ],
)
def test_flax_msgpack_rejects_invalid_ndarray_before_trusting_body(
    tmp_path: Path, fields: tuple[object, ...], reason: str
) -> None:
    path = tmp_path / "malformed.msgpack"
    create_msgpack_file(path, {"params": msgpack.ExtType(1, msgpack.packb(fields))})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert any(reason in issue.details.get("parse_error", "") for issue in result.issues)


def test_flax_msgpack_flax_ndarray_ext_accepts_zero_dimension_after_nonzero(tmp_path: Path) -> None:
    path = tmp_path / "zero_dimension_ndarray_ext.msgpack"
    _write_sparse_large_flax_ndarray_ext(path, 0, shape_values=[5, 0])

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 16}).scan(str(path))

    assert result.success is True
    assert "scan_outcome" not in result.metadata
    assert all(check.name != "Msgpack Parse Check" for check in result.checks)


def test_flax_msgpack_large_flax_ndarray_ext_treats_valid_tensor_bytes_as_data(tmp_path: Path) -> None:
    path = tmp_path / "text_like_tensor_bytes_ndarray_ext.msgpack"
    body_prefix = (b"\0" * (64 * 1024)) + b"eval('x')"
    body_prefix += b"\0" * (-len(body_prefix) % 4)
    _write_sparse_large_flax_ndarray_ext(path, len(body_prefix), body_prefix=body_prefix)

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 128}).scan(str(path))

    assert result.success is True
    assert "scan_outcome" not in result.metadata
    assert result.metadata["jax_metadata"]["tensor_count"] == 1
    assert all(issue.message != r"Suspicious code pattern detected: eval\s*\(" for issue in result.issues)
    assert all(check.name != "Msgpack Parse Check" for check in result.checks)


def test_flax_msgpack_direct_ndarray_ext_treats_valid_tensor_bytes_as_data(tmp_path: Path) -> None:
    path = tmp_path / "direct_text_like_tensor_bytes_ndarray_ext.msgpack"
    body_prefix = b"eval('x')" + (b"\0" * 24)
    body_prefix += b"\0" * (-len(body_prefix) % 4)
    _write_sparse_large_flax_ndarray_ext(path, len(body_prefix), body_prefix=body_prefix, wrap_in_params=False)

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 16}).scan(str(path))

    assert result.success is True
    assert "scan_outcome" not in result.metadata
    assert result.metadata["jax_metadata"]["tensor_count"] == 1
    assert all(issue.message != r"Suspicious code pattern detected: eval\s*\(" for issue in result.issues)
    assert all(check.name != "Msgpack Parse Check" for check in result.checks)


def test_flax_msgpack_ndarray_ext_under_decode_budget_treats_valid_tensor_bytes_as_data(tmp_path: Path) -> None:
    path = tmp_path / "small_text_like_tensor_bytes_ndarray_ext.msgpack"
    body_prefix = b"eval('x')" + (b"\0" * 24)
    body_prefix += b"\0" * (-len(body_prefix) % 4)
    _write_sparse_large_flax_ndarray_ext(path, len(body_prefix), body_prefix=body_prefix)

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is True
    assert "scan_outcome" not in result.metadata
    assert result.metadata["jax_metadata"]["tensor_count"] == 1
    assert all(issue.message != r"Suspicious code pattern detected: eval\s*\(" for issue in result.issues)
    assert all(check.name != "Msgpack Parse Check" for check in result.checks)


def test_flax_msgpack_large_flax_ndarray_ext_scans_dtype_metadata(tmp_path: Path) -> None:
    path = tmp_path / "malicious_dtype_ndarray_ext.msgpack"
    tensor_size = (64 * 1024) + 4
    _write_sparse_large_flax_ndarray_ext(path, tensor_size, dtype="eval('x')")

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 128}).scan(str(path))

    assert result.success is False
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.message == r"Suspicious code pattern detected: eval\s*\("
        for issue in result.issues
    )


def test_flax_msgpack_flax_ndarray_ext_rejects_trailing_body_bytes(tmp_path: Path) -> None:
    path = tmp_path / "trailing_body_ndarray_ext.msgpack"
    tensor_size = (64 * 1024) + 4
    _write_sparse_large_flax_ndarray_ext(path, tensor_size, trailing_body=msgpack.packb("eval('x')", use_bin_type=True))

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 128}).scan(str(path))

    assert result.success is False
    parse_check = next(check for check in result.checks if check.name == "Msgpack Parse Check")
    assert "Flax ndarray extension contains trailing bytes" in parse_check.details["parse_error"]


def test_flax_msgpack_flax_ndarray_ext_rejects_unsupported_dtype(tmp_path: Path) -> None:
    path = tmp_path / "unsupported_dtype_ndarray_ext.msgpack"
    _write_sparse_large_flax_ndarray_ext(path, (64 * 1024) + 4, dtype="object")

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 128}).scan(str(path))

    assert result.success is False
    parse_check = next(check for check in result.checks if check.name == "Msgpack Parse Check")
    assert "unsupported Flax ndarray dtype metadata" in parse_check.details["parse_error"]


def test_flax_msgpack_flax_ndarray_ext_rejects_shape_dtype_length_mismatch(tmp_path: Path) -> None:
    path = tmp_path / "shape_dtype_mismatch_ndarray_ext.msgpack"
    _write_sparse_large_flax_ndarray_ext(path, 64 * 1024, dtype="float64")

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 128}).scan(str(path))

    assert result.success is False
    parse_check = next(check for check in result.checks if check.name == "Msgpack Parse Check")
    assert "Flax ndarray shape and dtype" in parse_check.details["parse_error"]


@pytest.mark.parametrize("printable", [0, 55_705])  # Just below 85% of the first 64 KiB.
def test_flax_msgpack_non_text_tensor_like_raw_bin_with_hidden_text_tail_is_incomplete(
    tmp_path: Path, printable: int
) -> None:
    path = tmp_path / "hidden_tail_tensor_like_bin.msgpack"
    sample = (b"x" * printable).ljust(64 * 1024, b"\0")
    payload = sample + b"eval('x')" + (b"\0" * 3)
    create_msgpack_file(path, {"params": {"blob": payload}})

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 128}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.BINARY_PATTERN_INCONCLUSIVE_REASON]
    assert all(
        issue.message != r"Suspicious code pattern detected: eval\s*\("
        for issue in result.issues
        if issue.severity == IssueSeverity.CRITICAL
    )


def test_flax_msgpack_text_like_tensor_detects_getattr_beyond_the_probe(tmp_path: Path) -> None:
    path = tmp_path / "visible_tail.msgpack"
    sample = (b"x" * 55_706).ljust(64 * 1024, b"\0")  # Just above 85% printable.
    payload = sample + b"getattr(object, '__custom_hook__')".ljust(36)
    create_msgpack_file(path, {"params": {"blob": payload}})

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 128}).scan(str(path))

    assert result.success is False
    assert "scan_outcome" not in result.metadata
    finding = next(check for check in result.checks if check.name == "Code Pattern Security Check")
    assert finding.severity == IssueSeverity.CRITICAL
    assert finding.details["pattern"] == _UNBOUNDED_GETATTR_PATTERN


@pytest.mark.parametrize("payload_size", [64 * 1024 - 4, 64 * 1024])
def test_flax_msgpack_over_budget_tensor_like_raw_bin_probe_is_incomplete(
    tmp_path: Path,
    payload_size: int,
) -> None:
    path = tmp_path / "over_budget_probe_tensor_like_bin.msgpack"
    create_msgpack_file(path, {"params": {"blob": b"\0" * payload_size}})

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 128}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.BINARY_PATTERN_INCONCLUSIVE_REASON]
    coverage = next(check for check in result.checks if check.name == "Flax MessagePack Binary Pattern Coverage")
    assert coverage.details["binary_size"] == payload_size
    assert coverage.details["sampled_bytes"] == payload_size
    assert all(check.name != "Msgpack Decode Budget" for check in result.checks)


def test_flax_msgpack_large_tensor_skip_continues_to_later_security_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "sparse_large_tensor_then_reduce.msgpack"
    tensor_size = (512 * 1024 * 1024) + 4
    _write_sparse_large_flax_tensor(path, tensor_size, trailing_reduce=True)

    scanner = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 128, "max_blob_bytes": 64})
    # Avoid hashing the entire sparse file before the streaming parser visits it.
    monkeypatch.setattr(scanner, "add_file_integrity_check", lambda _path, _result: None)
    result = scanner.scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.BINARY_PATTERN_INCONCLUSIVE_REASON]
    assert result.metadata["top_level_keys"] == ["params", "__reduce__"]
    blob_check = next(check for check in result.checks if check.name == "Binary Blob Size Check")
    assert blob_check.details["size"] == tensor_size
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.message == "Suspicious object attribute detected: __reduce__"
        and issue.location == "root/__reduce__"
        for issue in result.issues
    )


def test_flax_msgpack_truncated_declared_large_tensor_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "truncated_sparse_tensor.msgpack"
    tensor_size = (512 * 1024 * 1024) + 4
    _write_sparse_large_flax_tensor(path, tensor_size, body_bytes=b"\0" * 8)

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 128}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.TRUNCATED_STREAM_INCONCLUSIVE_REASON]
    parse_check = next(check for check in result.checks if check.name == "Msgpack Parse Check")
    assert parse_check.details["parse_error"] == "incomplete trailing msgpack object"


def test_flax_msgpack_duplicate_keys_are_reported_and_values_scanned(tmp_path: Path) -> None:
    path = tmp_path / "duplicate_params.msgpack"
    path.write_bytes(b"\x82\xa6params\x80\xa6params\x81\xaa__reduce__\xa9os.system")

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    duplicate_check = next(check for check in result.checks if check.name == "MessagePack Duplicate Key Check")
    assert duplicate_check.details["key"] == "params"
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.message == "Suspicious object attribute detected: __reduce__"
        and issue.location == "root/params/__reduce__"
        for issue in result.issues
    )


def test_flax_msgpack_duplicate_key_tracking_budget_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "duplicate_key_tracking_budget.msgpack"
    create_msgpack_file(path, {"aaaa": 1, "bbbb": 2, "cccc": 3})

    result = FlaxMsgpackScanner(config={"max_msgpack_duplicate_key_tracking_bytes": 8}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.DUPLICATE_KEY_TRACKING_INCONCLUSIVE_REASON]
    budget_check = next(check for check in result.checks if check.name == "MessagePack Duplicate Key Tracking Budget")
    assert budget_check.details["tracked_key_bytes"] == 8
    assert budget_check.details["next_key_bytes"] == 4
    assert budget_check.details["seen_key_count"] == 2


@pytest.mark.parametrize(
    "oversized_value",
    [
        ["eval('x')", "safe", "extra"],
        {"payload": "eval('x')", "safe": "ok", "extra": "ok"},
    ],
)
def test_flax_msgpack_decode_limit_scans_visible_oversized_container_prefix(
    tmp_path: Path,
    oversized_value: object,
) -> None:
    """Early malicious values remain visible when a container exceeds the decode cap."""
    path = tmp_path / "oversized_container.msgpack"
    create_msgpack_file(path, {"params": oversized_value})

    result = FlaxMsgpackScanner(
        config={
            "max_items_per_container": 2,
            "max_msgpack_decode_bytes": 1024,
        }
    ).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert FlaxMsgpackScanner.DECODE_LIMIT_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.message == r"Suspicious code pattern detected: eval\s*\("
        for issue in result.issues
    )


def test_flax_msgpack_decode_limit_scans_visible_jax_transform_prefix(tmp_path: Path) -> None:
    """Dedicated JAX checks must run on the visible prefix of oversized containers."""
    path = tmp_path / "oversized_jax_transform.msgpack"
    create_msgpack_file(path, {"params": [{"jit_compile": "safe"}, "safe", "extra"]})

    result = FlaxMsgpackScanner(
        config={
            "max_items_per_container": 2,
            "max_msgpack_decode_bytes": 1024,
        }
    ).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    jax_checks = [
        check
        for check in _failed_checks(result, "JAX Transform Security Check")
        if check.severity == IssueSeverity.CRITICAL and check.details["transform"] == "jit_compile"
    ]
    assert len(jax_checks) == 1


def test_flax_msgpack_scans_byte_encoded_jax_transform_metadata(tmp_path: Path) -> None:
    """Byte-valued JAX metadata must retain the dedicated transform check."""
    path = tmp_path / "byte_jax_transform.msgpack"
    create_msgpack_file(path, {"params": {"x": b"jit_compile"}})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert any(
        check.severity == IssueSeverity.CRITICAL and check.details["transform"] == "jit_compile"
        for check in _failed_checks(result, "JAX Transform Security Check")
    )


def test_flax_msgpack_decode_limit_does_not_join_adjacent_jax_transform_parts(tmp_path: Path) -> None:
    """Separate visible keys and values must not synthesize a JAX transform."""
    path = tmp_path / "oversized_jax_transform_parts.msgpack"
    create_msgpack_file(path, {"params": [{"jit": "compile"}, "safe", "extra"]})

    result = FlaxMsgpackScanner(
        config={
            "max_items_per_container": 2,
            "max_msgpack_decode_bytes": 1024,
        }
    ).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert all(check.name != "JAX Transform Security Check" for check in result.checks)


def test_flax_msgpack_decode_limit_does_not_join_adjacent_visible_strings(tmp_path: Path) -> None:
    """Structurally separate values must not become a synthetic suspicious pattern."""
    path = tmp_path / "oversized_benign_strings.msgpack"
    create_msgpack_file(path, {"params": ["ev", "al(", "extra"]})

    result = FlaxMsgpackScanner(
        config={
            "max_items_per_container": 2,
            "max_msgpack_decode_bytes": 1024,
        }
    ).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


def test_flax_msgpack_default_container_limit_uses_declared_length(tmp_path: Path) -> None:
    path = tmp_path / "large.msgpack"
    # The map header alone exposes that the 50,000-item default is exceeded.
    path.write_bytes(b"\xdf" + struct.pack(">I", 50_001))

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert FlaxMsgpackScanner.DECODE_LIMIT_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    budget = next(check for check in result.checks if check.name == "Msgpack Decode Budget")
    assert budget.details["max_items_per_container"] == 50_000


def test_flax_msgpack_deep_nesting_is_inconclusive(tmp_path: Path) -> None:
    """Benign content beyond the recursion cap is incomplete coverage, not clean analysis."""
    path = tmp_path / "deep.msgpack"

    # Create deeply nested structure
    deep_data: dict[str, Any] = {"level": 0}
    current: dict[str, Any] = deep_data
    for i in range(1, 150):  # Deeper than default limit
        current["nested"] = {"level": i}
        current = current["nested"]

    create_msgpack_file(path, deep_data)

    scanner = FlaxMsgpackScanner()
    result = scanner.scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.RECURSION_LIMIT_INCONCLUSIVE_REASON]
    depth_checks = [check for check in result.checks if check.name == "Recursion Depth Check"]
    assert depth_checks
    assert all("Maximum recursion depth exceeded" in check.message for check in depth_checks)
    assert all(check.severity == IssueSeverity.INFO for check in depth_checks)
    assert all(check.rule_code == "S902" for check in depth_checks)
    assert all(check.details["analysis_incomplete"] is True for check in depth_checks)
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)

    _assert_inconclusive_aggregate_not_cached(
        path,
        FlaxMsgpackScanner.RECURSION_LIMIT_INCONCLUSIVE_REASON,
        tmp_path / "benign-recursion-cache",
    )


def test_flax_msgpack_depth_limit_reporting_is_bounded(tmp_path: Path) -> None:
    path = tmp_path / "wide_beyond_depth.msgpack"
    create_msgpack_file(path, [0] * 1000)

    result = FlaxMsgpackScanner(
        config={
            "max_items_per_container": 2000,
            "max_msgpack_structure_nodes": 5000,
            "max_recursion_depth": 0,
        }
    ).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert sum(check.name == "Flax MessagePack Preanalysis Depth Limit" for check in result.checks) == 1
    assert sum(check.name == "Recursion Depth Check" for check in result.checks) == 1


def test_flax_msgpack_renamed_hidden_pattern_beyond_recursion_limit_is_inconclusive(tmp_path: Path) -> None:
    """A renamed payload hidden below the traversal cap must not be reported clean."""
    path = tmp_path / "hidden_payload.jpg"
    create_msgpack_file(path, {"params": {"layer": {"deep": {"payload": 'os.system("id")'}}}})

    result = FlaxMsgpackScanner(config={"max_recursion_depth": 2}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.RECURSION_LIMIT_INCONCLUSIVE_REASON]
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)

    _assert_inconclusive_aggregate_not_cached(
        path,
        FlaxMsgpackScanner.RECURSION_LIMIT_INCONCLUSIVE_REASON,
        tmp_path / "hidden-payload-cache",
        max_recursion_depth=2,
    )


def test_flax_msgpack_preanalysis_depth_limit_skips_ml_analysis(tmp_path: Path) -> None:
    """A depth limit should stop traversal before analysis of an incomplete summary."""
    path = tmp_path / "preanalysis_deep.msgpack"
    nested: object = "benign"
    for _ in range(6):
        nested = {"nested": nested}
    create_msgpack_file(path, {"params": nested})

    scanner = FlaxMsgpackScanner(config={"max_recursion_depth": 2})

    with patch.object(scanner, "_analyze_ml_structure") as analyze:
        result = scanner.scan(str(path))

    analyze.assert_not_called()
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert FlaxMsgpackScanner.RECURSION_LIMIT_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    assert any(check.name == "Flax MessagePack Preanalysis Depth Limit" for check in result.checks)


def test_flax_msgpack_pattern_within_recursion_limit_remains_security_finding(tmp_path: Path) -> None:
    """The recursion policy must not dilute an observed suspicious code pattern."""
    path = tmp_path / "visible_payload.msgpack"
    create_msgpack_file(path, {"params": {"payload": 'os.system("id")'}})

    result = FlaxMsgpackScanner(config={"max_recursion_depth": 2}).scan(str(path))

    assert "scan_outcome" not in result.metadata
    assert result.success is False
    assert any(issue.severity == IssueSeverity.CRITICAL and "os\\.system" in issue.message for issue in result.issues)

    aggregate = scan_model_directory_or_file(
        str(path),
        max_recursion_depth=2,
        cache_enabled=False,
    )
    assert determine_exit_code(aggregate) == 1


def test_flax_msgpack_visible_finding_with_deep_sibling_remains_security_finding(tmp_path: Path) -> None:
    """Observed malicious content must win over incomplete sibling coverage."""
    path = tmp_path / "visible_and_deep.msgpack"
    create_msgpack_file(
        path,
        {
            "params": {
                "payload": 'os.system("id")',
                "opaque": {"level": {"level": "benign"}},
            }
        },
    )

    result = FlaxMsgpackScanner(config={"max_recursion_depth": 2}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert FlaxMsgpackScanner.RECURSION_LIMIT_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    assert any(issue.severity == IssueSeverity.CRITICAL and "os\\.system" in issue.message for issue in result.issues)
    assert any("Maximum recursion depth exceeded" in check.message for check in result.checks)

    with IsolatedCacheManager(reset_cache_manager):
        aggregates = [
            scan_model_directory_or_file(
                str(path),
                max_recursion_depth=2,
                cache_enabled=True,
                cache_dir=str(tmp_path / "mixed-outcome-cache"),
                min_cache_file_size=0,
            )
            for _ in range(2)
        ]
        for aggregate in aggregates:
            metadata = aggregate.file_metadata[str(path)]
            assert FlaxMsgpackScanner.RECURSION_LIMIT_INCONCLUSIVE_REASON in metadata["scan_outcome_reasons"]
            assert any(issue.severity == IssueSeverity.CRITICAL for issue in aggregate.issues)
            assert determine_exit_code(aggregate) == 1
        assert get_cache_manager(str(tmp_path / "mixed-outcome-cache"), enabled=True).get_stats()["total_entries"] == 0


@pytest.mark.parametrize(
    ("weights", "classification"),
    [
        ({"attention_layer": bytes(1024)}, "suspicious"),  # Below the substantial-matrix threshold
        ({"attention_layer": bytes(1028)}, "possible_ml_model"),  # Layer hints without a compatible shape
        ({"attention_layer": bytes(2048)}, "converted_ml_model"),  # 64 x 8 float32 weights
        ({"converted": {"encoder": bytes(32)}}, "transformer_model"),
    ],
)
def test_flax_msgpack_classifies_non_standard_weights_by_structure(
    tmp_path: Path, weights: dict[str, object], classification: str
) -> None:
    path = tmp_path / "nonstandard.msgpack"
    create_msgpack_file(path, weights)

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success
    assert any(check.details.get("model_type") == classification for check in result.checks)


def test_flax_msgpack_truncated_primary_object_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "corrupt.msgpack"
    path.write_bytes(msgpack.packb({"params": [1, 2]})[:-1])

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome_reasons"] == [FlaxMsgpackScanner.TRUNCATED_STREAM_INCONCLUSIVE_REASON]


@pytest.mark.parametrize(
    ("filename", "layer", "architecture"),
    [("checkpoint.jax", "attention", "transformer"), ("model.flax", "pooling", "cnn")],
)
def test_flax_asset_retains_architecture_and_optimizer(
    tmp_path: Path, filename: str, layer: str, architecture: str
) -> None:
    path = tmp_path / filename
    create_msgpack_file(path, {"params": {layer: bytes(128)}, "opt_state": {"step": 3}})

    result = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert result.success
    assert [asset.path for asset in result.assets] == [str(path)]
    metadata = result.file_metadata[str(path)]
    assert metadata.get("model_architecture") == architecture
    assert metadata.get("estimated_parameters") == 32
    assert metadata.get("jax_metadata", {})["has_optimizer_state"] is True


def test_flax_msgpack_orbax_format_detection(tmp_path: Path) -> None:
    path = tmp_path / "checkpoint.orbax"
    create_msgpack_file(path, {"__orbax_metadata__": {"version": "0.1.0"}, "state": {}})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success
    assert result.metadata["jax_metadata"]["orbax_format"] is True
    assert any(
        check.status == CheckStatus.PASSED and check.details.get("checkpoint_format") == "orbax"
        for check in result.checks
    )


def test_flax_msgpack_reports_code_in_nested_jax_metadata(tmp_path: Path) -> None:
    path = tmp_path / "malicious.jax"
    create_msgpack_file(
        path,
        {
            "params": {},
            "__jax_array__": {"custom_deserializer": "eval(payload)"},
            "__orbax_metadata__": {"restore_fn": "exec(payload)", "custom_serializer": "subprocess.run(payload)"},
            "__tree_flatten__": "__import__('os')",
            "model_config": {"custom_activation": "compile(payload)"},
        },
    )

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    critical_locations = {issue.location for issue in result.issues if issue.severity == IssueSeverity.CRITICAL}
    assert {
        "root/__jax_array__/custom_deserializer",
        "root/__orbax_metadata__/restore_fn",
        "root/__orbax_metadata__/custom_serializer",
        "root/__tree_flatten__",
        "root/model_config/custom_activation",
    } <= critical_locations
    assert any(
        issue.severity == IssueSeverity.WARNING and issue.details.get("suspicious_key") == "__jax_array__"
        for issue in result.issues
    )


def test_flax_msgpack_redacts_suspicious_string_evidence(tmp_path: Path) -> None:
    path = tmp_path / "leaky_code.msgpack"
    secret = "CLIENTSECRET123456789"
    url_token = "HFSECRETTOKEN123"
    data = {
        "params": {"w": [1, 2, 3]},
        "code": (
            f"eval('payload') client_secret='{secret}' https://user:pass@example.com/model?token={url_token}&ok=1"
        ),
    }
    create_msgpack_file(path, data)

    result = FlaxMsgpackScanner().scan(str(path))
    sample = next(check.details["sample"] for check in result.checks if check.name == "Code Pattern Security Check")
    serialized = result.to_json()

    assert "eval('payload')" in sample
    assert "client_secret='<redacted>'" in sample
    assert "https://<credentials-redacted>@example.com/model?token=<redacted>&ok=1" in sample
    assert secret not in serialized
    assert url_token not in serialized
    assert "user:pass" not in serialized


def test_flax_msgpack_redacts_jax_transform_context(tmp_path: Path) -> None:
    path = tmp_path / "leaky_transform.jax"
    api_key = "JAXAPIKEY123456789"
    data = {
        "params": {"w": [1, 2, 3]},
        "custom_transform": f"runtime_eval api_key={api_key}",
    }
    create_msgpack_file(path, data)

    result = FlaxMsgpackScanner().scan(str(path))
    context = next(check.details["context"] for check in result.checks if check.name == "JAX Transform Security Check")
    serialized = result.to_json()

    assert "runtime_eval" in context
    assert "api_key=<redacted>" in context
    assert api_key not in serialized


def test_flax_msgpack_redacts_model_controlled_key_locations(tmp_path: Path) -> None:
    path = tmp_path / "leaky_location.jax"
    secret = "LOCATIONSECRET123456789"
    data = {
        "params": {"w": [1, 2, 3]},
        f"runtime_eval?token={secret}": "benign transform metadata",
    }
    create_msgpack_file(path, data)

    result = FlaxMsgpackScanner().scan(str(path))
    locations = [issue.location or "" for issue in result.issues]
    serialized = result.to_json()
    sarif_results = json.dumps(_create_results(result.issues, prefiltered=True))

    assert any("runtime_eval?token=<redacted>" in location for location in locations)
    assert any(issue.message == "Suspicious JAX transform detected: runtime_eval" for issue in result.issues)
    assert secret not in serialized
    assert secret not in sarif_results


def test_flax_msgpack_redacts_bytes_keys_without_breaking_tensor_analysis(tmp_path: Path) -> None:
    path = tmp_path / "bytes_key.msgpack"
    secret = "BYTESKEYSECRET123456789"
    data = {
        f"token={secret}".encode(): b"0" * 4096,
        7: {"__jax_array__": True},
    }
    create_msgpack_file(path, data)

    result = FlaxMsgpackScanner().scan(str(path))
    serialized = result.to_json()

    assert not any(check.name == "Flax Msgpack Processing" for check in result.checks)
    assert result.metadata["top_level_keys"] == ["token=<redacted>", 7]
    assert any(check.name == "JAX Array Metadata Check" and check.location == "root/7" for check in result.checks)
    assert secret not in serialized


def test_flax_msgpack_redacts_url_path_capability_token_sample(tmp_path: Path) -> None:
    path = tmp_path / "url_capability_token.msgpack"
    token = "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    create_msgpack_file(
        path,
        {
            "params": {"w": [1, 2, 3]},
            "code": f"eval('https://example.com/path/{token}/model.bin')",
        },
    )

    result = FlaxMsgpackScanner().scan(str(path))
    serialized = result.to_json()

    assert token not in serialized
    assert "https://example.com/path/<redacted>/model.bin" in serialized


def test_flax_msgpack_redacts_standalone_secret_shaped_metadata_key(tmp_path: Path) -> None:
    _assert_flax_secret_metadata_key(tmp_path, ("standalone_secret_key.msgpack"), ("ghp_"), ("a"), (36))


def test_flax_msgpack_redacts_huggingface_token_metadata_key(tmp_path: Path) -> None:
    _assert_flax_secret_metadata_key(tmp_path, ("huggingface_token_key.msgpack"), ("hf_"), ("a"), (34))


def test_flax_msgpack_redacts_url_safe_openai_project_key(tmp_path: Path) -> None:
    _assert_flax_secret_metadata_key(tmp_path, ("openai_project_key.msgpack"), ("sk-proj-"), ("abc_def-"), (4))


def test_flax_msgpack_redacts_percent_encoded_secret_metadata_key(tmp_path: Path) -> None:
    path = tmp_path / "encoded_secret_key.msgpack"
    encoded_token = "ghp%5F" + "a" * 36
    create_msgpack_file(path, {encoded_token: b"0" * 4096})

    result = FlaxMsgpackScanner().scan(str(path))
    serialized = result.to_json()

    assert result.metadata["top_level_keys"] == ["<redacted>"]
    assert encoded_token not in serialized


def test_flax_msgpack_redacts_deeply_percent_encoded_secret_metadata_key(tmp_path: Path) -> None:
    path = tmp_path / "deeply_encoded_secret_key.msgpack"
    encoded_token = "ghp%2525255F" + "a" * 36
    create_msgpack_file(path, {encoded_token: b"0" * 4096})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.metadata["top_level_keys"] == ["<redacted>"]
    assert encoded_token not in result.to_json()


@pytest.mark.parametrize(
    ("encoded_evidence", "expected_marker"),
    [
        ("api_key%3Dhunter2", "<redacted>"),
        ("api_key%3DENCODEDSECRET123456", "<redacted>"),
        ("https%3A%2F%2Fuser%3Apass%40evil.example%2Fcb", "<credentials-redacted>"),
    ],
)
def test_flax_msgpack_redacts_percent_encoded_credential_metadata_key(
    tmp_path: Path,
    encoded_evidence: str,
    expected_marker: str,
) -> None:
    path = tmp_path / "encoded_credential_key.msgpack"
    create_msgpack_file(path, {encoded_evidence: b"0" * 4096})

    result = FlaxMsgpackScanner().scan(str(path))
    serialized = result.to_json()

    assert encoded_evidence not in serialized
    assert "ENCODEDSECRET123456" not in serialized
    assert "user:pass" not in serialized
    assert expected_marker in serialized


@pytest.mark.parametrize(
    ("metadata_key", "expected_key"),
    [
        (b"token\xff=INVALIDUTF8SECRET123456789", "<redacted>"),
        (b"api_\x00key=CONTROLBYTESECRET123456789", "api_key=<redacted>"),
        ("api_\tkey=TABSECRET123456789", "api_key=<redacted>"),
        ("api_\nkey=LINESECRET123456789", "api_key=<redacted>"),
        ("api_\rkey=RETURNSECRET123456789", "api_key=<redacted>"),
        ("api_\u2028key=SEPARATORSECRET123456789", "api_key=<redacted>"),
        ("api_\u202ekey=BIDISECRET123456789", "api_key=<redacted>"),
    ],
)
def test_flax_msgpack_fails_closed_for_unsafe_metadata_keys(
    tmp_path: Path,
    metadata_key: bytes | str,
    expected_key: str,
) -> None:
    path = tmp_path / "unsafe_binary_key.msgpack"
    create_msgpack_file(path, {metadata_key: b"0" * 4096})

    result = FlaxMsgpackScanner().scan(str(path))
    serialized = result.to_json()

    assert result.metadata["top_level_keys"] == [expected_key]
    assert "SECRET123456789" not in serialized


def test_flax_msgpack_redacts_openai_project_key_across_persisted_outputs(tmp_path: Path) -> None:
    path = tmp_path / "openai_project_key.msgpack"
    cache_dir = tmp_path / "cache"
    token = "sk-proj-" + "A" * 12 + "_" + "b" * 20 + "-" + "C" * 8
    create_msgpack_file(path, {token: b"0" * 4096})
    scanner = FlaxMsgpackScanner(config={"cache_enabled": True, "cache_dir": str(cache_dir)})

    with IsolatedCacheManager(reset_cache_manager):
        direct = scanner.scan(str(path))
        first = scanner.scan_with_cache(str(path))
        cached = scanner.scan_with_cache(str(path))
        cache_stats = get_cache_manager(str(cache_dir), enabled=True).get_stats()
        sarif_results = _create_results(direct.issues, prefiltered=True)
        cache_text = "".join(
            cache_path.read_text(errors="ignore") for cache_path in cache_dir.rglob("*") if cache_path.is_file()
        )

        assert direct.metadata["top_level_keys"] == ["<redacted>"]
        assert any(issue.details.get("found_keys") == ["<redacted>"] for issue in direct.issues)
        assert token not in direct.to_json()
        assert sarif_results
        assert "<redacted>" in json.dumps(sarif_results)
        assert token not in json.dumps(sarif_results)
        assert token not in first.to_json()
        assert token not in cached.to_json()
        assert token not in cache_text
        assert cache_stats["total_entries"] == 1
        assert cache_stats["cache_hits"] == 1


def test_flax_msgpack_unresolved_binary_pattern_aggregate_exits_with_error_and_is_not_cached(tmp_path: Path) -> None:
    path = tmp_path / "large_binary_unbounded_pattern.msgpack"
    gap = b"x" * (64 * 1024 + 4096 + 100)
    payload = b"getattr(object" + gap + b", '__custom_hook__')"
    create_msgpack_file(path, {"params": {"blob": payload}})

    _assert_inconclusive_aggregate_not_cached(
        path,
        FlaxMsgpackScanner.BINARY_PATTERN_INCONCLUSIVE_REASON,
        tmp_path / "binary-pattern-cache",
    )


def test_flax_msgpack_stringifies_extension_metadata_keys(tmp_path: Path) -> None:
    path = tmp_path / "extension_key.msgpack"
    secret = "EXTKEYSECRET123456789"
    create_msgpack_file(
        path,
        {msgpack.ExtType(1, f"token={secret}".encode()): b"0" * 4096},
    )

    result = FlaxMsgpackScanner().scan(str(path))
    serialized = result.to_json()

    assert secret not in serialized
    assert "token=<redacted>" in serialized
    assert isinstance(result.metadata["top_level_keys"][0], str)


@pytest.mark.parametrize(
    ("extension_data", "expected_key"),
    [
        (b"token\xff=INVALIDEXTSECRET123456789", "<redacted>"),
        (b"api_\x00key=CONTROLEXTSECRET123456789", "<redacted>"),
    ],
)
def test_flax_msgpack_fails_closed_for_unsafe_extension_metadata_keys(
    tmp_path: Path,
    extension_data: bytes,
    expected_key: str,
) -> None:
    path = tmp_path / "unsafe_extension_key.msgpack"
    create_msgpack_file(path, {msgpack.ExtType(1, extension_data): b"0" * 4096})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.metadata["top_level_keys"] == [expected_key]
    assert "EXTSECRET123456789" not in result.to_json()


def test_flax_msgpack_detects_suspicious_bytes_keys(tmp_path: Path) -> None:
    path = tmp_path / "bytes_reduce.msgpack"
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}, b"__reduce__": "os.system"})

    result = FlaxMsgpackScanner().scan(str(path))

    assert any(
        check.name == "Object Attribute Security Check"
        and check.message == "Suspicious object attribute detected: __reduce__"
        for check in result.checks
    )


def test_flax_msgpack_detects_short_suspicious_binary_value(tmp_path: Path) -> None:
    path = tmp_path / "short_binary_code.msgpack"
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}, "payload": b"eval('x')"})

    result = FlaxMsgpackScanner().scan(str(path))

    assert any(
        check.name == "Code Pattern Security Check" and check.details.get("sample") == "eval('x')"
        for check in result.checks
    )


def test_flax_msgpack_detects_over_budget_binary_restore_fn_identity(tmp_path: Path) -> None:
    path = tmp_path / "over_budget_binary_restore_fn.msgpack"
    restore_fn = b" \n\t eval \r" + b" " * 54
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}, "restore_fn": restore_fn})

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 16}).scan(str(path))
    restore_check = next(
        check
        for check in result.checks
        if check.name == "Object Attribute Security Check"
        and check.message == "Suspicious object attribute value detected: restore_fn"
    )

    assert result.success is False
    assert restore_check.details["value_sample"] == "eval"


def test_flax_msgpack_preserves_benign_over_budget_binary_restore_fn(tmp_path: Path) -> None:
    path = tmp_path / "benign_over_budget_binary_restore_fn.msgpack"
    restore_fn = b" custom_deserialize " + b" " * 44
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}, "restore_fn": restore_fn})

    result = FlaxMsgpackScanner(config={"max_msgpack_decode_bytes": 16}).scan(str(path))

    assert result.success is True
    assert not any(
        check.name == "Object Attribute Security Check"
        and check.message == "Suspicious object attribute value detected: restore_fn"
        for check in result.checks
    )


def test_flax_msgpack_detects_suspicious_binary_key(tmp_path: Path) -> None:
    path = tmp_path / "binary_code_key.msgpack"
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}, b"eval('x')": "safe"})

    result = FlaxMsgpackScanner().scan(str(path))

    assert any(
        check.name == "Code Pattern Security Check" and check.details.get("sample") == "eval('x')"
        for check in result.checks
    )


def test_flax_msgpack_redacts_unsafe_binary_key_finding_evidence(tmp_path: Path) -> None:
    path = tmp_path / "unsafe_binary_code_key.msgpack"
    secret = "UNSAFEKEYSECRET123456789"
    key = b"api_" + b"\xff" + f"key={secret} os.system(1)".encode()
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}, key: "safe"})

    result = FlaxMsgpackScanner().scan(str(path))
    finding = next(check for check in result.checks if check.name == "Code Pattern Security Check")

    assert finding.details["sample"] == "<redacted>"
    assert finding.location == "root[key:<redacted>]"
    assert secret not in result.to_json()


def test_flax_msgpack_preserves_benign_short_binary_near_matches(tmp_path: Path) -> None:
    path = tmp_path / "benign_binary_text.msgpack"
    create_msgpack_file(
        path,
        {
            "params": {"w": [1, 2, 3]},
            b"evaluation_metric": b"evaluation_result",
        },
    )

    result = FlaxMsgpackScanner().scan(str(path))

    assert not any(check.name == "Code Pattern Security Check" for check in result.checks)


def test_flax_msgpack_ignores_short_non_textual_binary_code_near_match(tmp_path: Path) -> None:
    path = tmp_path / "non_textual_binary_code.msgpack"
    create_msgpack_file(
        path,
        {
            "params": {"w": [1, 2, 3]},
            "payload": b"\x00\xffeval(\x80\x81",
        },
    )

    result = FlaxMsgpackScanner().scan(str(path))

    assert not any(check.name == "Code Pattern Security Check" for check in result.checks)


def test_flax_msgpack_redaction_preserves_non_secret_suspicious_evidence(tmp_path: Path) -> None:
    path = tmp_path / "non_secret_evidence.msgpack"
    data = {
        "params": {"w": [1, 2, 3]},
        "code": 'eval("https://evil.example/run?mode=test")',
    }
    create_msgpack_file(path, data)

    result = FlaxMsgpackScanner().scan(str(path))
    sample = next(check.details["sample"] for check in result.checks if check.name == "Code Pattern Security Check")

    assert "eval(" in sample
    assert "evil.example" in sample
    assert "mode=test" in sample


def test_flax_msgpack_fails_closed_for_oversized_evidence_sample(tmp_path: Path) -> None:
    path = tmp_path / "oversized_evidence.msgpack"
    secret = "OVERSIZED_EVIDENCE_SECRET"
    create_msgpack_file(
        path,
        {
            "params": {"w": [1, 2, 3]},
            "code": f"eval('{secret}')" + "x" * 5000,
        },
    )

    result = FlaxMsgpackScanner().scan(str(path))
    samples = [check.details["sample"] for check in result.checks if check.name == "Code Pattern Security Check"]

    assert samples == ["<redacted>"]
    assert secret not in result.to_json()


def test_flax_msgpack_redacts_function_metadata_value_sample(tmp_path: Path) -> None:
    path = tmp_path / "leaky_function_metadata.msgpack"
    token = "FUNCTIONTOKEN123456789"
    dangerous_value = f"custom.loader token={token}"
    data = {
        "params": {"w": [1, 2, 3]},
        "transform_fn": dangerous_value,
    }
    create_msgpack_file(path, data)

    scanner = FlaxMsgpackScanner(config={"dangerous_callable_names": {dangerous_value.lower()}})
    result = scanner.scan(str(path))
    value_sample = next(
        check.details["value_sample"] for check in result.checks if check.name == "Object Attribute Security Check"
    )
    serialized = result.to_json()

    assert "custom.loader" in value_sample
    assert "token=<redacted>" in value_sample
    assert token not in serialized


def test_flax_msgpack_redacts_model_controlled_tensor_shape_evidence(tmp_path: Path) -> None:
    path = tmp_path / "leaky_shape.msgpack"
    secret = "SHAPESECRET123456789"
    create_msgpack_file(path, {"params": {"shape": [-1, f"token={secret}"]}})

    result = FlaxMsgpackScanner().scan(str(path))
    shape_check = next(check for check in result.checks if check.name == "Tensor Shape Validation")

    assert shape_check.details["shape"] == [-1, "token=<redacted>"]
    assert secret not in result.to_json()


def test_flax_msgpack_redacts_parse_error_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "leaky_parse_error.msgpack"
    secret = "PARSEERRORSECRET123456789"
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}})

    def raise_parse_error(*_args: Any, **_kwargs: Any) -> object:
        raise ValueError(f"token={secret}")

    monkeypatch.setattr(FlaxMsgpackScanner, "_read_stream_value", raise_parse_error)

    result = FlaxMsgpackScanner().scan(str(path))
    parse_check = next(check for check in result.checks if check.name == "Msgpack Parse Check")

    assert parse_check.details["parse_error"] == "token=<redacted>"
    assert secret not in result.to_json()


def test_flax_msgpack_redacts_decode_limit_error_evidence() -> None:
    scanner = FlaxMsgpackScanner()
    result = scanner._create_result()
    secret = "DECODELIMITSECRET123456789"

    scanner._add_msgpack_decode_limit_check(result, "model.msgpack", ValueError(f"api_key={secret}"))

    decode_check = next(check for check in result.checks if check.name == "Msgpack Decode Budget")
    assert decode_check.details["error"] == "api_key=<redacted>"
    assert secret not in result.to_json()


def test_flax_msgpack_redacts_structure_budget_location(tmp_path: Path) -> None:
    path = tmp_path / "leaky_budget_location.msgpack"
    secret = "BUDGETLOCATIONSECRET123456789"
    create_msgpack_file(path, {"params": {f"token={secret}": {"nested": "value"}}})

    result = FlaxMsgpackScanner(config={"max_msgpack_structure_nodes": 2}).scan(str(path))
    budget_check = next(check for check in result.checks if check.name == "Flax MessagePack Structure Budget")

    assert "token=<redacted>" in (budget_check.location or "")
    assert secret not in result.to_json()


def test_flax_msgpack_redacts_unexpected_processing_error_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "leaky_processing_error.msgpack"
    secret = "PROCESSINGERRORSECRET123456789"
    create_msgpack_file(path, {"params": {"w": [1, 2, 3]}})

    def raise_processing_error(_summary: _FlaxStreamSummary) -> dict[str, Any]:
        raise RuntimeError(f"client_secret={secret}")

    scanner = FlaxMsgpackScanner()
    monkeypatch.setattr(scanner, "_analyze_ml_structure", raise_processing_error)

    result = scanner.scan(str(path))
    processing_check = next(check for check in result.checks if check.name == "Flax Msgpack Processing")

    assert processing_check.details["error_message"] == "client_secret=<redacted>"
    assert secret not in result.to_json()


def test_flax_msgpack_function_metadata_value_sample_requires_exact_callable(tmp_path: Path) -> None:
    exact_path = tmp_path / "exact_callable.msgpack"
    noisy_path = tmp_path / "noisy_callable.msgpack"
    secret = "NOISYFUNCTIONTOKEN123456789"
    create_msgpack_file(exact_path, {"params": {"w": [1, 2, 3]}, "eval_fn": "eval"})
    create_msgpack_file(noisy_path, {"params": {"w": [1, 2, 3]}, "eval_fn": f"eval token={secret}"})

    exact_result = FlaxMsgpackScanner().scan(str(exact_path))
    noisy_result = FlaxMsgpackScanner().scan(str(noisy_path))

    exact_value_sample = next(
        check.details["value_sample"]
        for check in exact_result.checks
        if check.name == "Object Attribute Security Check"
        and check.message == "Suspicious object attribute value detected: eval_fn"
    )

    assert exact_value_sample == "eval"
    assert not any(
        check.name == "Object Attribute Security Check"
        and check.message == "Suspicious object attribute value detected: eval_fn"
        for check in noisy_result.checks
    )
    assert secret not in noisy_result.to_json()


def test_flax_msgpack_can_handle_extensions(tmp_path: Path) -> None:
    for extension in (".msgpack", ".flax", ".orbax", ".jax"):
        path = tmp_path / f"model{extension}"
        create_msgpack_file(path, {"weight": 0})
        assert FlaxMsgpackScanner.can_handle(str(path)), extension


def test_flax_msgpack_can_handle_large_renamed_checkpoint_root_after_metadata_without_promoting_generic_map(
    tmp_path: Path,
) -> None:
    disguised_checkpoint = tmp_path / "checkpoint.jpg"
    generic_map = tmp_path / "metadata.jpg"
    large_metadata = "x" * (FLAX_MSGPACK_STRUCTURE_READ_BYTES + 100)
    create_msgpack_file(disguised_checkpoint, {"metadata": large_metadata, "params": {"w": [1, 2, 3]}})
    create_msgpack_file(
        generic_map, {"metadata": large_metadata, "state": {"selected": True}, "__reduce__": "os.system"}
    )

    assert FlaxMsgpackScanner.can_handle(str(disguised_checkpoint)) is True
    assert FlaxMsgpackScanner.can_handle(str(generic_map)) is False


def test_flax_msgpack_ambiguous_renamed_probe_limit_stops_before_decode(tmp_path: Path) -> None:
    ambiguous_map = tmp_path / "metadata.jpg"
    large_metadata: dict[str, object] = {f"field{i}": i for i in range(2100)}
    large_metadata["blob"] = "x" * (FLAX_MSGPACK_STRUCTURE_READ_BYTES + 100)
    create_msgpack_file(ambiguous_map, {"metadata": large_metadata, "state": {"selected": True}})

    result = FlaxMsgpackScanner().scan(str(ambiguous_map))

    assert result.success is False
    assert "top_level_type" not in result.metadata
    assert result.metadata["scan_outcome"] == "inconclusive"
    assert result.metadata["analysis_incomplete"] is True
    assert result.metadata["scan_outcome_message"] == (
        "Scan analysis incomplete; failed closed because full coverage was not available."
    )
    check = next(check for check in result.checks if check.name == "MessagePack Routing Analysis Incomplete")
    assert check.status == CheckStatus.FAILED
    assert check.details["scan_outcome_reason"] == "flax_msgpack_routing_incomplete"


def test_flax_msgpack_embedding_shape_establishes_ml_confidence(tmp_path: Path) -> None:
    path = tmp_path / "embedding.msgpack"
    _write_sparse_large_flax_ndarray_ext(path, 32_000 * 256, dtype="int8", shape_values=[32_000, 256])

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success
    metadata = result.metadata["jax_metadata"]
    assert metadata["confidence"] >= 0.7
    assert metadata["is_ml_model"] is True
    assert metadata["parameter_count"] == 8_192_000
    assert result.metadata["model_architecture"] == "embedding"


def test_flax_msgpack_reports_only_blobs_above_configured_limit_as_info(tmp_path: Path) -> None:
    path = tmp_path / "blobs.msgpack"
    create_msgpack_file(path, {"params": {"at_limit": bytes(16), "above_limit": bytes(17)}})

    result = FlaxMsgpackScanner(config={"max_blob_bytes": 16}).scan(str(path))

    assert result.success
    findings = [(issue.location, issue.severity) for issue in result.issues if "large binary blob" in issue.message]
    assert findings == [("root/params/above_limit", IssueSeverity.INFO)]


def test_flax_msgpack_custom_suspicious_patterns_still_match(tmp_path: Path) -> None:
    path = tmp_path / "custom_pattern.msgpack"
    create_msgpack_file(path, {"payload": "custom_threat"})

    result = FlaxMsgpackScanner(config={"suspicious_patterns": [r"custom_threat"]}).scan(str(path))

    assert any(issue.details.get("pattern") == r"custom_threat" for issue in result.issues)


def test_flax_msgpack_custom_long_suspicious_key_still_matches(tmp_path: Path) -> None:
    path = tmp_path / "custom_long_key.msgpack"
    suspicious_key = "dangerous_" + ("x" * 80)
    create_msgpack_file(path, {suspicious_key: "safe"})

    result = FlaxMsgpackScanner(config={"suspicious_keys": {suspicious_key}}).scan(str(path))

    assert any(
        check.name == "Object Attribute Security Check"
        and check.message == f"Suspicious object attribute detected: {suspicious_key}"
        for check in result.checks
    )


def test_flax_msgpack_redacts_custom_suspicious_key_evidence(tmp_path: Path) -> None:
    path = tmp_path / "custom_secret_key.msgpack"
    secret = "CUSTOMKEYSECRET123456789"
    suspicious_key = f"danger?token={secret}"
    create_msgpack_file(path, {suspicious_key: "safe"})

    result = FlaxMsgpackScanner(config={"suspicious_keys": {suspicious_key}}).scan(str(path))
    serialized = result.to_json()

    assert any(
        check.name == "Object Attribute Security Check"
        and check.message == "Suspicious object attribute detected: danger?token=<redacted>"
        and check.details["suspicious_key"] == "danger?token=<redacted>"
        for check in result.checks
    )
    assert secret not in serialized


def test_flax_msgpack_deduplicates_configured_suspicious_patterns(tmp_path: Path) -> None:
    path = tmp_path / "duplicate_pattern.msgpack"
    create_msgpack_file(path, {"params": {"note": "import subprocess"}})

    result = FlaxMsgpackScanner(config={"suspicious_patterns": [r"import\s+subprocess"] * 2}).scan(str(path))

    findings = [
        check
        for check in result.checks
        if check.name == "Code Pattern Security Check" and check.details["pattern"] == r"import\s+subprocess"
    ]
    assert len(findings) == 1


def _assert_flax_secret_metadata_key(
    tmp_path: Path, filename: str, token_prefix: str, token_char: str, token_length: int
) -> None:
    path = tmp_path / filename
    token = token_prefix + token_char * token_length
    create_msgpack_file(path, {token: b"0" * 4096})

    result = FlaxMsgpackScanner().scan(str(path))

    assert result.metadata["top_level_keys"] == ["<redacted>"]
    assert token not in result.to_json()


def _assert_flax_key(path: Path, message: str, location: str, key: str) -> None:
    result = FlaxMsgpackScanner().scan(str(path))

    assert result.success is False
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.message == message
        and issue.location == location
        and issue.details["suspicious_key"] == key
        for issue in result.issues
    )


@pytest.mark.parametrize("suffix", [b"\xe2", b"\xf0\x9f", b"\xf0\x9f\x92"])
def test_streamed_partial_utf8_preserves_the_pattern_window(tmp_path: Path, suffix: bytes) -> None:
    path = tmp_path / "flax_model.msgpack"
    sample = b"sample_marker getattr(x,'__get__') ".ljust(_STREAM_TEXT_OVERLAP_CHARS, b"a")
    # Lowercasing the first code point expands it. The match occurs in the final window.
    prefix = "\u0130".encode().ljust(_STREAM_TEXT_CHUNK_BYTES - len(sample), b"p")
    create_msgpack_file(path, {"params": {"a": prefix + sample + suffix}})

    result = FlaxMsgpackScanner({"max_msgpack_decode_bytes": _STREAM_TEXT_CHUNK_BYTES}).scan(str(path))

    (finding,) = [check for check in result.checks if check.name == "Code Pattern Security Check"]
    assert finding.severity == IssueSeverity.CRITICAL
    assert finding.details["sample"] == "<redacted>"
    assert "sample_marker" not in result.to_json()


@pytest.mark.parametrize("streamed", [True, False])
def test_partial_utf8_preserves_anchored_matches_and_final_flush(tmp_path: Path, streamed: bool) -> None:
    path = tmp_path / "flax_model.msgpack"
    data = b"x" * _STREAM_TEXT_CHUNK_BYTES + b"\xe2"
    create_msgpack_file(path, {"params": {"a": data}})
    pattern = rf"^x{{{_STREAM_TEXT_OVERLAP_CHARS}}}$"
    limit = _STREAM_TEXT_CHUNK_BYTES if streamed else len(data)
    scanner = FlaxMsgpackScanner({"max_msgpack_decode_bytes": limit, "suspicious_patterns": [pattern, "x\ufffd$"]})

    result = scanner.scan(str(path))
    patterns = [check.details["pattern"] for check in result.checks if check.name == "Code Pattern Security Check"]
    assert set(patterns) == ({"x\ufffd$"} if streamed else {pattern, "x\ufffd$"})
