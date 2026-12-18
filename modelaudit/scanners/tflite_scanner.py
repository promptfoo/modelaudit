"""Scanner for TensorFlow Lite model files (.tflite)."""

import mmap
import os
from typing import Any, ClassVar

from ..scanner_results import mark_inconclusive_scan_result
from ..utils.file.detection import (
    _TFLITE_CONTENT_ROUTE_BLOCKED_EXTENSIONS,
    _TFLITE_MAGIC_OFFSET,
    _TFLITE_MIN_HEADER_SIZE,
    _looks_like_tflite_header,
)
from .base import BaseScanner, IssueSeverity, ScanResult


def _memory_map(path: str, file_size: int) -> Any:
    """Memory-map a TFLite file read-only for zero-copy FlatBuffer parsing.

    ``GetRootAsModel`` indexes into the buffer lazily without copying it, so an
    mmap keeps resident memory bounded to the pages actually touched during
    traversal instead of loading the whole (potentially multi-GB) file into RAM.
    The caller — and the parsed model, which references the buffer — keeps the
    mapping alive for the scan's duration. Empty files return ``b""`` because
    ``mmap`` rejects a zero-length mapping.

    ``file_size`` is the size the caller already validated against the configured
    read limit. We re-``fstat`` the opened descriptor and map only
    ``min(file_size, current_size)`` rather than the whole file: if the file grew
    after the caller's check we must not map past the validated size (a TOCTOU
    bypass of the limit that the previous chunked read caught), and if it shrank
    we must not map past EOF.
    """
    if file_size <= 0:
        return b""
    with open(path, "rb") as f:
        # The mapping outlives the file descriptor (POSIX), so closing f is fine.
        length = min(file_size, os.fstat(f.fileno()).st_size)
        if length <= 0:
            return b""
        return mmap.mmap(f.fileno(), length, access=mmap.ACCESS_READ)


try:
    import tflite

    HAS_TFLITE = True
except Exception:  # pragma: no cover - optional dependency
    HAS_TFLITE = False

_MAX_COUNT = 100000  # Guardrail for excessive tensor/operator/subgraph counts
_MAX_DIM = 10_000_000  # Guardrail for pathological tensor dimensions
TFLITE_MAGIC_INCONCLUSIVE_REASON = "tflite_magic_validation_failed"
TFLITE_PARSE_INCONCLUSIVE_REASON = "tflite_parse_incomplete"
TFLITE_STRUCTURE_INCONCLUSIVE_REASON = "tflite_structure_validation_failed"
TFLITE_DEPENDENCY_INCONCLUSIVE_REASON = "tflite_dependency_unavailable"
TFLITE_READ_INCONCLUSIVE_REASON = "tflite_read_failed"


def _finish_inconclusive(
    result: ScanResult,
    path: str,
    reason: str,
    *,
    name: str,
    message: str,
    details: dict[str, Any],
    why: str | None = None,
    operational: bool = False,
) -> ScanResult:
    mark_inconclusive_scan_result(result, reason)
    if operational:
        result.metadata.update(operational_error=True, operational_error_reason=reason)
        details.update(analysis_incomplete=True, operational_error=True, scan_outcome_reason=reason)

    result.add_check(
        name=name,
        passed=False,
        message=message,
        severity=IssueSeverity.INFO,
        location=path,
        details=details,
        why=why,
        rule_code="S902" if operational else None,
    )
    result.finish(success=False)
    return result


def _tensor_info(tensor: Any, fallback_name: str) -> dict[str, Any]:
    name = tensor.Name()
    return {
        "name": name.decode("utf-8") if name else fallback_name,
        "shape": [tensor.Shape(i) for i in range(tensor.ShapeLength())],
        "type": tensor.Type(),
    }


def _operator(model: Any, subgraph: Any, index: int) -> tuple[int, str | None]:
    opcode = model.OperatorCodes(subgraph.Operators(index).OpcodeIndex())
    builtin = opcode.BuiltinCode()
    if builtin != tflite.BuiltinOperator.CUSTOM:
        return builtin, None
    custom = opcode.CustomCode()
    return builtin, custom.decode("utf-8", "ignore") if custom else "unknown"


class TFLiteScanner(BaseScanner):
    """Scanner for TensorFlow Lite model files."""

    name = "tflite"
    description = "Scans TensorFlow Lite models for integrity and safety issues"
    supported_extensions: ClassVar[list[str]] = [".tflite"]

    @classmethod
    def can_handle(cls, path: str) -> bool:
        if not os.path.isfile(path):
            return False

        ext = os.path.splitext(path)[1].lower()
        if ext in cls.supported_extensions:
            return True
        if ext in _TFLITE_CONTENT_ROUTE_BLOCKED_EXTENSIONS:
            return False

        try:
            with open(path, "rb") as f:
                header = f.read(_TFLITE_MIN_HEADER_SIZE)
        except OSError:
            return False

        return _looks_like_tflite_header(header)

    def scan(self, path: str) -> ScanResult:
        result = self._create_scan_result_after_preflight(path)
        if not result.success:
            return result

        result.metadata["file_size"] = self.get_file_size(path)

        if not HAS_TFLITE:
            return _finish_inconclusive(
                result,
                path,
                TFLITE_DEPENDENCY_INCONCLUSIVE_REASON,
                name="TFLite Library Check",
                message="tflite package not installed. Install with 'pip install modelaudit[tflite]'",
                details={"required_package": "tflite"},
                operational=True,
            )

        try:
            file_size = self.get_file_size(path)
            max_read = self.max_file_read_size
            if max_read and max_read > 0 and file_size > max_read:
                raise ValueError(f"File too large: {file_size} bytes (max: {max_read})")
            data = _memory_map(path, file_size)
        except (OSError, ValueError) as e:
            return _finish_inconclusive(
                result,
                path,
                TFLITE_READ_INCONCLUSIVE_REASON,
                name="TFLite File Read",
                message=f"Unable to read TFLite file for analysis: {e}",
                details={"exception": str(e), "exception_type": type(e).__name__},
                operational=True,
            )

        result.bytes_scanned = len(data)

        # Check for TFLite magic bytes "TFL3" at offset 4.
        if not _looks_like_tflite_header(data):
            return _finish_inconclusive(
                result,
                path,
                TFLITE_MAGIC_INCONCLUSIVE_REASON,
                name="TFLite Magic Bytes Check",
                message="File does not have valid TFLite magic bytes (expected 'TFL3' at offset 4)",
                details={
                    "magic_bytes_at_offset_4": data[_TFLITE_MAGIC_OFFSET:_TFLITE_MIN_HEADER_SIZE].hex()
                    if len(data) >= _TFLITE_MIN_HEADER_SIZE
                    else "file_too_short"
                },
                why="Valid TFLite files use FlatBuffer format with 'TFL3' identifier at bytes 4-7. "
                "Missing or incorrect identifier may indicate file corruption or spoofing.",
            )

        try:
            model = tflite.Model.GetRootAsModel(data, 0)
        except Exception as e:  # pragma: no cover - parse errors
            return _finish_inconclusive(
                result,
                path,
                TFLITE_PARSE_INCONCLUSIVE_REASON,
                name="TFLite File Parse",
                message=f"Invalid TFLite file or parse error: {e}",
                details={"exception": str(e), "exception_type": type(e).__name__},
            )

        try:
            subgraph_count = model.SubgraphsLength()
            result.metadata["subgraph_count"] = subgraph_count
            if subgraph_count > _MAX_COUNT:
                result.add_check(
                    name="Subgraph Count Validation",
                    passed=False,
                    message=f"Model declares {subgraph_count} subgraphs which exceeds the safe limit",
                    severity=IssueSeverity.CRITICAL,
                    location=path,
                    details={"subgraph_count": subgraph_count, "max_allowed": _MAX_COUNT},
                    rule_code="S902",
                )
                result.finish(success=False)
                return result

            for sg_index in range(subgraph_count):
                subgraph = model.Subgraphs(sg_index)
                tensors_len = subgraph.TensorsLength()
                operators_len = subgraph.OperatorsLength()
                result.metadata.setdefault("tensor_counts", []).append(tensors_len)
                result.metadata.setdefault("operator_counts", []).append(operators_len)

                if tensors_len > _MAX_COUNT or operators_len > _MAX_COUNT:
                    result.add_check(
                        name="Tensor/Operator Count Validation",
                        passed=False,
                        message="TFLite model has extremely large tensor or operator count",
                        severity=IssueSeverity.CRITICAL,
                        location=path,
                        details={"tensors": tensors_len, "operators": operators_len, "max_allowed": _MAX_COUNT},
                        rule_code="S902",
                    )
                    continue

                for t_index in range(tensors_len):
                    tensor = subgraph.Tensors(t_index)
                    shape = [tensor.Shape(i) for i in range(tensor.ShapeLength())]
                    if any(dim > _MAX_DIM for dim in shape):
                        result.add_check(
                            name="Tensor Dimension Validation",
                            passed=False,
                            message="Tensor dimension extremely large (possible overflow)",
                            severity=IssueSeverity.CRITICAL,
                            location=f"{path} (tensor {t_index})",
                            details={"tensor_index": t_index, "shape": shape, "max_allowed_dim": _MAX_DIM},
                            rule_code="S703",
                        )
                for o_index in range(operators_len):
                    _, name = _operator(model, subgraph, o_index)
                    if name is not None:
                        result.add_check(
                            name="Custom Operator Detection",
                            passed=False,
                            message=f"Model uses custom operator '{name}'",
                            severity=IssueSeverity.CRITICAL,
                            location=f"{path} (operator {o_index})",
                            rule_code="S302",
                            details={"operator_name": name, "operator_index": o_index},
                        )
        except Exception as e:  # pragma: no cover - malformed structure traversal
            return _finish_inconclusive(
                result,
                path,
                TFLITE_STRUCTURE_INCONCLUSIVE_REASON,
                name="TFLite Model Structure Parse",
                message=f"Invalid TFLite model structure or traversal error: {e}",
                details={"exception": str(e), "exception_type": type(e).__name__},
                why=(
                    "Malformed TFLite FlatBuffer tables can raise parser exceptions during subgraph/operator traversal."
                ),
            )

        result.finish(success=not result.has_errors)
        return result

    def extract_metadata(self, file_path: str) -> dict[str, Any]:
        """Extract TensorFlow Lite metadata."""
        metadata = super().extract_metadata(file_path)

        if not HAS_TFLITE:
            metadata["error"] = "TensorFlow Lite library not available"
            return metadata

        try:
            # Limit file read to avoid OOM on very large files
            max_size = 2 * 1024 * 1024 * 1024  # 2GB
            file_size = os.path.getsize(file_path)
            if file_size > max_size:
                metadata["error"] = f"File too large for metadata extraction ({file_size} bytes)"
                return metadata

            model = tflite.Model.GetRootAsModel(_memory_map(file_path, file_size), 0)
            version = model.Version()
            description = model.Description()
            metadata.update(
                tflite_version=version,
                model_description=description.decode("utf-8") if description else None,
                subgraph_count=model.SubgraphsLength(),
                operator_codes_count=model.OperatorCodesLength(),
            )

            if metadata["subgraph_count"] > _MAX_COUNT:
                metadata["extraction_error"] = (
                    f"Model declares {metadata['subgraph_count']} subgraphs which exceeds the safe limit"
                )
                return metadata
            if not metadata["subgraph_count"]:
                return metadata

            subgraph = model.Subgraphs(0)
            metadata.update(
                tensors_count=subgraph.TensorsLength(),
                operators_count=subgraph.OperatorsLength(),
                inputs_count=subgraph.InputsLength(),
                outputs_count=subgraph.OutputsLength(),
            )
            metadata.update(
                inputs=[
                    _tensor_info(subgraph.Tensors(subgraph.Inputs(i)), f"input_{i}")
                    for i in range(metadata["inputs_count"])
                ],
                outputs=[
                    _tensor_info(subgraph.Tensors(subgraph.Outputs(i)), f"output_{i}")
                    for i in range(metadata["outputs_count"])
                ],
            )

            operator_types = []
            custom_operators = []
            for i in range(metadata["operators_count"]):
                builtin, name = _operator(model, subgraph, i)
                if name is None:
                    operator_types.append(builtin)
                else:
                    custom_operators.append(name)
            metadata.update(
                operator_types=list(set(operator_types)),
                custom_operators=custom_operators,
                has_custom_operators=bool(custom_operators),
            )

        except Exception as e:
            metadata["extraction_error"] = str(e)

        return metadata
