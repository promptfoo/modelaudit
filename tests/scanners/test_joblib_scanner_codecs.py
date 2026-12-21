"""Stdlib-only Joblib scanner regressions for raw and compressed pickle payloads."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import pickle
import pickletools
import struct
import sys
import zipfile
import zlib
from collections.abc import Callable
from importlib.metadata import PackageNotFoundError
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

import modelaudit_picklescan.api as picklescan_api
import pytest
from modelaudit_picklescan.call_graph import _CallGraphAnalysisLimitError

from modelaudit.cache.cache_policy import should_cache_scan_result
from modelaudit.core import determine_exit_code, scan_file, scan_model_directory_or_file
from modelaudit.core_results import merge_scan_result
from modelaudit.models import create_initial_audit_result
from modelaudit.scanner_results import ACTIONABLE_FAILED_CHECKS_METADATA_KEY, INCONCLUSIVE_SCAN_OUTCOME
from modelaudit.scanners.base import Check, CheckStatus, IssueSeverity, ScanResult
from modelaudit.scanners.compressed_scanner import CompressedScanner, _MissingOptionalDependencyError
from modelaudit.scanners.joblib_scanner import (
    JoblibScanner,
    _is_safe_dtype_metadata,
    _JoblibPickleGlobal,
    _JoblibPickleObject,
    _pickle_without_joblib_numpy_array_data,
    _SafeJoblibUnpickler,
    _validated_numpy_dtype,
    np,
)
from modelaudit.utils.file.detection import _LZ4_FRAME_MAGIC, validate_file_type_with_formats
from tests.helpers.file_creators import SystemCommandPayload
from tests.helpers.file_creators import (
    joblib_numpy_raw_segment as _joblib_numpy_raw_segment,
)
from tests.helpers.file_creators import (
    joblib_numpy_wrapper_control as _joblib_numpy_wrapper_control,
)
from tests.helpers.file_creators import (
    pickle_binunicode_text as _binunicode,
)


class _FakeLz4FrameDecompressor:
    def __init__(self, payloads: dict[bytes, bytes]) -> None:
        self.payloads = payloads
        self.remaining: bytes | None = None
        self.trailing = b""
        self.eof = False
        self.needs_input = True
        self.unused_data = b""

    def decompress(self, data: bytes, max_length: int = -1) -> bytes:
        if self.remaining is None:
            if not data.startswith(_LZ4_FRAME_MAGIC):
                raise OSError("Invalid lz4 frame")
            marker_offset = len(_LZ4_FRAME_MAGIC)
            marker = data[marker_offset : marker_offset + 1]
            if marker not in self.payloads:
                raise OSError("Invalid lz4 frame")
            self.remaining = self.payloads[marker]
            self.trailing = data[marker_offset + 1 :]

        output_size = len(self.remaining) if max_length < 0 else min(len(self.remaining), max_length)
        output, self.remaining = self.remaining[:output_size], self.remaining[output_size:]
        self.needs_input = not self.remaining
        if self.needs_input:
            self.eof = True
            self.unused_data = self.trailing
        return output


def _install_fake_lz4(
    monkeypatch: pytest.MonkeyPatch,
    payloads: dict[bytes, bytes],
) -> None:
    fake_lz4_frame = SimpleNamespace(LZ4FrameDecompressor=lambda: _FakeLz4FrameDecompressor(payloads))
    monkeypatch.setattr(CompressedScanner, "_get_lz4_frame_module", staticmethod(lambda: fake_lz4_frame))


def _has_system_reduce_failure(result: ScanResult) -> bool:
    return any(
        check.status == CheckStatus.FAILED
        and check.severity == IssueSeverity.CRITICAL
        and check.name == "REDUCE Opcode Safety Check"
        and check.details.get("associated_global") in {"os.system", "posix.system", "nt.system"}
        for check in result.checks
    )


@pytest.fixture
def trusted_array_origins(monkeypatch: pytest.MonkeyPatch) -> None:
    """Model a known Joblib installation for hand-written NumPy array streams."""
    trusted = {
        ("joblib.numpy_pickle", "NumpyArrayWrapper"),
        ("numpy", "ndarray"),
        ("numpy", "matrix"),
        ("numpy", "dtype"),
    }
    monkeypatch.setattr(
        "modelaudit.scanners.pickle_scanner.import_only_reference_is_proven_trusted",
        lambda module, name: (module, name) in trusted,
    )


def _scan_payload(tmp_path: Path, payload: bytes) -> ScanResult:
    path = tmp_path / "model.joblib"
    path.write_bytes(payload)
    return JoblibScanner().scan(str(path))


def _scan_with_embedded_report(tmp_path: Path, payload: bytes, report: ScanResult) -> ScanResult:
    path = tmp_path / "model.joblib"
    path.write_bytes(payload)
    scanner = JoblibScanner()
    with patch.object(scanner.pickle_scanner, "scan_stream", return_value=report) as scan:
        result = scanner.scan(str(path))
    assert scan.call_args.args[0].closed
    return result


def _joblib_structured_object_dtype_control(itemsize: int) -> bytes:
    object_dtype = b"cnumpy\ndtype\n" + _binunicode("O8") + b"\x89\x88\x87R"
    fields = b"}" + _binunicode("x") + b"(" + object_dtype + b"K\x00ts"
    state = (
        b"(K\x03"
        + _binunicode("|")
        + b"N"
        + _binunicode("x")
        + b"\x85"
        + fields
        + b"K"
        + bytes([itemsize])
        + b"K\x01K\x1btb"
    )
    return b"cnumpy\ndtype\n" + _binunicode(f"V{itemsize}") + b"\x89\x88\x87R" + state


def _joblib_numpy_wrapper_with_dtype_control(dtype_control: bytes, *, shape: int = 1) -> bytes:
    return (
        b"cjoblib.numpy_pickle\nNumpyArrayWrapper\n)\x81}("
        + _binunicode("subclass")
        + b"cnumpy\nndarray\n"
        + _binunicode("shape")
        + b"K"
        + bytes([shape])
        + b"\x85"
        + _binunicode("order")
        + _binunicode("C")
        + _binunicode("dtype")
        + dtype_control
        + _binunicode("allow_mmap")
        + b"\x88ub"
    )


def _joblib_datetime_dtype_payload(leading_ops: bytes) -> bytes:
    # The dtype refers to _codecs.encode at memo slot 30.
    validated = b"h\x1e" + _binunicode("ns") + _binunicode("latin1") + b"\x86R"
    metadata = b"N(" + validated + b"K\x01K\x01K\x01t\x86"
    dtype_state = b"(K\x04" + _binunicode("<") + b"NNNJ\xff\xff\xff\xffJ\xff\xff\xff\xffK\x00" + metadata + b"tb"
    dtype = b"cnumpy\ndtype\n" + _binunicode("M8") + b"\x89\x88\x87R" + dtype_state

    wrapper = _joblib_numpy_wrapper_with_dtype_control(dtype)
    return b"\x80\x02](" + leading_ops + wrapper + bytes(8) + b"e."


def _shared_structured_dtype_graph() -> _JoblibPickleObject:
    child = _JoblibPickleObject(
        _JoblibPickleGlobal("numpy", "dtype"),
        ("V1", False, True),
    )
    for level in range(7):
        names = tuple(f"f{level}_{index}" for index in range(8))
        fields = dict.fromkeys(names, (child, 0))
        parent = _JoblibPickleObject(
            _JoblibPickleGlobal("numpy", "dtype"),
            ("V1", False, True),
        )
        parent.state = (3, "|", None, names, fields, 1, 1, 0)
        child = parent
    return child


def _joblib_numpy_list_payload(
    *,
    leading_ops: bytes = b"",
    resumed_ops: bytes = b"",
    subclass: tuple[str, str] = ("numpy", "ndarray"),
) -> bytes:
    prefix = b"\x80\x02](" + leading_ops + _joblib_numpy_wrapper_control(subclass=subclass)
    raw_segment = _joblib_numpy_raw_segment(len(prefix), bytes(32))
    return prefix + raw_segment + resumed_ops + b"e."


def _compression_failures(result: ScanResult) -> list[Check]:
    return [
        check
        for check in result.checks
        if check.name == "Compression Bomb Detection" and check.status == CheckStatus.FAILED
    ]


def test_protocol2_datetime_dtype_metadata_is_bounded_and_safe() -> None:
    encoded_unit = _JoblibPickleObject(
        _JoblibPickleGlobal("_codecs", "encode"),
        ("M", "latin1"),
    )

    assert _is_safe_dtype_metadata((None, (encoded_unit, 1, 1, 1)), depth=0) is True
    assert (
        _is_safe_dtype_metadata(
            _JoblibPickleObject(_JoblibPickleGlobal("_codecs", "encode"), ("M", "utf-8")),
            depth=0,
        )
        is False
    )


def test_plain_numpy_dtype_metadata_is_bounded_and_safe() -> None:
    dtype_object = _JoblibPickleObject(
        _JoblibPickleGlobal("numpy", "dtype"),
        ("i4", False, True),
        state=(3, "<", None, None, None, -1, -1, 0, {"foo": "bar"}),
    )

    assert _validated_numpy_dtype(dtype_object) == np.dtype("i4")
    assert _is_safe_dtype_metadata({"nested": {"value": [1, True, None], "flags": {"a", "b"}}}, depth=0) is True
    unsafe_metadata = {"unsafe": _JoblibPickleObject(_JoblibPickleGlobal("os", "system"), ("echo owned",))}
    assert _is_safe_dtype_metadata(unsafe_metadata, depth=0) is False

    dtype_object.state = (3, "<", None, None, None, -1, -1, 0, unsafe_metadata)
    with pytest.raises(pickle.UnpicklingError, match="dtype metadata"):
        _validated_numpy_dtype(dtype_object)


def test_dtype_validation_bounds_shared_memo_graph(monkeypatch: pytest.MonkeyPatch) -> None:
    real_dtype = np.dtype
    calls = 0

    def bounded_dtype(spec: str) -> object:
        nonlocal calls
        calls += 1
        if calls > 64:
            raise AssertionError("dtype validation exceeded its unique-node budget")
        return real_dtype(spec)

    monkeypatch.setattr(np, "dtype", bounded_dtype)

    _validated_numpy_dtype(_shared_structured_dtype_graph())

    assert calls <= 64


def test_safe_parser_bounds_control_opcode_materialization(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("modelaudit.scanners.joblib_scanner._MAX_JOBLIB_CONTROL_OPCODES", 16)
    parser = _SafeJoblibUnpickler(io.BytesIO(b"\x80\x02](" + (b"N" * 32) + b"e."))

    with pytest.raises(pickle.UnpicklingError, match="control stream is too complex"):
        parser.load()


def test_safe_parser_rejects_truncated_bytearray8_before_allocation(monkeypatch: pytest.MonkeyPatch) -> None:
    allocation_requests: list[int] = []

    def record_bytearray_allocation(size: int = 0) -> bytearray:
        allocation_requests.append(size)
        return bytearray()

    monkeypatch.setattr(pickle, "bytearray", record_bytearray_allocation, raising=False)
    payload = b"\x80\x05\x96" + struct.pack("<Q", 1 << 40) + b"NumpyArrayWrapper."

    assert _pickle_without_joblib_numpy_array_data(payload) is None
    assert allocation_requests == []


@pytest.mark.usefixtures("trusted_array_origins")
def test_joblib_accepts_bounded_bytearray8_and_numpy_matrix(tmp_path: Path) -> None:
    leading_ops = b"\x96" + struct.pack("<Q", 4) + b"data0"
    payload = _joblib_numpy_list_payload(leading_ops=leading_ops, subclass=("numpy", "matrix"))
    result = _scan_payload(tmp_path, b"\x80\x05" + payload[2:])
    assert result.success is True
    assert result.metadata["trusted_incomplete_tail"] is True
    assert result.metadata["joblib_numpy_array_payload_count"] == 1


def test_scan_detects_truncated_raw_protocol0_pickle_joblib(tmp_path: Path) -> None:
    payload = pickle.dumps(SystemCommandPayload("echo owned"), protocol=0)[:-1]

    result = _scan_payload(tmp_path, payload)

    assert result.success is False
    assert _has_system_reduce_failure(result)
    assert _compression_failures(result) == []


@pytest.mark.parametrize("payload", [b"Pattacker-controlled-id\n", b"Vattacker-controlled-id\nQ"])
def test_scan_detects_truncated_raw_persistent_id_joblib(tmp_path: Path, payload: bytes) -> None:
    result = _scan_payload(tmp_path, payload)

    assert result.success is False
    assert any(issue.rule_code == "S212" for issue in result.issues)
    assert _compression_failures(result) == []


def test_scan_detects_raw_protocol0_pickle_after_large_literal(tmp_path: Path) -> None:
    payload = pickle.dumps(["A" * 5000, SystemCommandPayload("echo owned")], protocol=0)

    result = _scan_payload(tmp_path, payload)

    assert result.success is False
    assert _has_system_reduce_failure(result)
    assert _compression_failures(result) == []


def test_raw_pickle_classifier_skips_large_unicode_operands_without_genops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = b"V" + (b"A" * (1024 * 1024)) + b"\n0cos\nsystem\n."

    def fail_genops(_payload: object) -> object:
        raise AssertionError("raw pickle classification must not decode opcode operands")

    monkeypatch.setattr(pickletools, "genops", fail_genops)

    assert JoblibScanner()._looks_like_raw_pickle_payload(payload) is True


@pytest.mark.parametrize(
    "leading_operand",
    [
        b"T" + (4).to_bytes(4, "little") + b"safe",
        b"\x8b" + (1).to_bytes(4, "little") + b"\x01",
    ],
)
def test_scan_detects_raw_protocol0_pickle_after_four_byte_length_operand(
    tmp_path: Path,
    leading_operand: bytes,
) -> None:
    payload = leading_operand + b"0cos\nsystem\n(S'echo owned'\ntR."

    result = _scan_payload(tmp_path, payload)

    assert result.success is False
    assert _has_system_reduce_failure(result)
    assert _compression_failures(result) == []


@pytest.mark.parametrize("protocol", [0, 4])
def test_joblib_accepts_raw_pickle_without_a_compression_wrapper(tmp_path: Path, protocol: int) -> None:
    payload = pickle.dumps(7, protocol=protocol)
    result = _scan_payload(tmp_path, payload)
    assert result.success is True
    assert result.bytes_scanned == len(payload)
    assert result.metadata["pickle_verdict"] == "clean"


@pytest.mark.parametrize("value", [None, 3.5, "safe", b"safe", [1, 2], {"key": "value"}])
def test_raw_protocol0_scalar_and_container_pickles_are_recognized(value: object) -> None:
    payload = pickle.dumps(value, protocol=0)

    assert JoblibScanner()._looks_like_raw_pickle_payload(payload) is True


@pytest.mark.parametrize(
    "payload",
    [
        b"Bogus BINBYTES-like text",
        b"Invalid INT-like text",
        b"Not a pickle",
        b"Routine plain text",
        b"This is not compressed data at all!",
        b"Xylophone BINUNICODE-like text",
        b".not a pickle",
        b"]not a pickle",
        b"}not a pickle",
    ],
)
def test_opcode_looking_text_is_not_recognized_as_raw_pickle(payload: bytes) -> None:
    assert JoblibScanner()._looks_like_raw_pickle_payload(payload) is False


def test_scan_reports_unavailable_joblib_read_as_inconclusive_not_security_finding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "safe.joblib"
    path.write_bytes(pickle.dumps(7, protocol=4))

    def fail_read(_self: JoblibScanner, _path: str) -> bytes:
        raise OSError("simulated joblib read failure")

    monkeypatch.setattr(JoblibScanner, "_read_file_safely", fail_read)

    result = JoblibScanner().scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["scan_outcome_reasons"] == ["joblib_read_failed"]
    assert result.metadata["operational_error_reason"] == "joblib_read_failed"
    read_checks = [check for check in result.checks if check.name == "Joblib File Read"]
    assert len(read_checks) == 1
    assert read_checks[0].severity == IssueSeverity.INFO
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)

    aggregate = scan_model_directory_or_file(str(path), cache_scan_results=False)

    assert aggregate.success is False
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in aggregate.issues)
    assert determine_exit_code(aggregate) == 2


@pytest.mark.parametrize("version_error", [PackageNotFoundError("joblib"), RuntimeError("broken metadata")])
def test_metadata_extraction_with_unavailable_joblib_version_remains_a_safe_skip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    version_error: Exception,
) -> None:
    path = tmp_path / "safe.joblib"
    path.write_bytes(pickle.dumps(7, protocol=4))

    def missing_distribution(_name: str) -> str:
        raise version_error

    monkeypatch.setattr("modelaudit.scanners.joblib_scanner.distribution_version", missing_distribution)

    metadata = JoblibScanner().extract_metadata(str(path))

    assert metadata["deserialization_skipped"] is True
    assert "joblib_version" not in metadata
    assert "extraction_error" not in metadata


def test_scan_fails_closed_when_numpy_wrapper_prefix_has_unknown_tail(tmp_path: Path) -> None:
    payload = b"\x80\x04cjoblib.numpy_pickle\nNumpyArrayWrapper\ncnumpy\nndarray\ncnumpy\ndtype\n\xff"

    result = _scan_payload(tmp_path, payload)

    assert result.success is False
    assert result.metadata["scan_outcome"] == "inconclusive"
    assert result.metadata["analysis_incomplete"] is True
    assert result.metadata["failure_reason"] == "unknown_opcode_or_format_error"
    assert "first_pickle_end_pos" not in result.metadata
    assert "trusted_incomplete_tail" not in result.metadata
    (failure,) = [issue for issue in result.issues if issue.rule_code == "S901"]
    assert failure.severity == IssueSeverity.INFO
    assert failure.details["category"] == "parse_error"
    assert "joblib_numpy_array_wrapper_validation_failed" in result.metadata["scan_outcome_reasons"]


def test_scan_fails_closed_when_adapter_trusted_tail_is_not_joblib_array_payload(tmp_path: Path) -> None:
    prefix = b"\x80\x02](" + _joblib_numpy_wrapper_control()
    payload = prefix + b"Abenign-looking-unknown-tail"

    result = _scan_payload(tmp_path, payload)

    assert result.success is False
    assert result.metadata["scan_outcome"] == "inconclusive"
    assert result.metadata["analysis_incomplete"] is True
    assert "first_pickle_end_pos" not in result.metadata
    assert "trusted_incomplete_tail" not in result.metadata


def test_scan_fails_closed_on_completed_pickle_before_array_like_tail(tmp_path: Path) -> None:
    prefix = b"\x80\x04cjoblib.numpy_pickle\nNumpyArrayWrapper\ncnumpy\nndarray\ncnumpy\ndtype\n."
    payload = prefix + b"\x02\xff\xff" + (b"\x00" * 16)

    result = _scan_payload(tmp_path, payload)

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["analysis_incomplete"] is True
    assert result.metadata["first_pickle_end_pos"] == len(prefix)
    assert "trusted_incomplete_tail" not in result.metadata


def _inconclusive_report(reason: str = "pickle_analysis_incomplete") -> ScanResult:
    report = ScanResult("pickle")
    report.metadata.update(
        analysis_incomplete=True,
        scan_outcome="inconclusive",
        scan_outcome_reasons=[reason],
        pickle_report_status="inconclusive",
        pickle_verdict="suspicious",
    )
    return report


def _record_origin_review(
    report: ScanResult,
    reference: str,
    position: int | None,
    message: str = "Origin verification required",
    *,
    source_notice: bool = False,
) -> None:
    module, _, name = reference.rpartition(".")
    details = {"import_reference": reference, "module": module, "name": name, "position": position}
    report.metadata.setdefault("import_references", []).append({**details, "requires_origin_verification": True})
    if source_notice:
        details["notice_code"] = "call_graph_source_unavailable"
    report.add_check(
        name="Standalone Pickle Notice" if source_notice else "Standalone Pickle Finding",
        passed=False,
        message=message,
        severity=IssueSeverity.INFO if source_notice else IssueSeverity.WARNING,
        details=details,
        rule_code=None if source_notice else "NON_ALLOWLISTED_GLOBAL",
    )


def test_unverifiable_loaded_joblib_wrapper_requires_origin_review(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = "joblib.numpy_pickle"
    monkeypatch.setitem(sys.modules, module, ModuleType(module))
    result = _scan_payload(tmp_path, _joblib_numpy_list_payload())
    assert result.metadata["pickle_verdict"] == "suspicious"
    assert "trusted_incomplete_tail" not in result.metadata
    assert any(
        issue.rule_code == "NON_ALLOWLISTED_GLOBAL"
        and issue.details.get("import_reference") == "joblib.numpy_pickle.NumpyArrayWrapper"
        for issue in result.issues
    )


@pytest.mark.parametrize("untrusted", ["joblib.numpy_pickle.NumpyArrayWrapper", "numpy.dtype", None])
def test_joblib_requires_trusted_origins_for_wrapper_and_dtype(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, untrusted: str | None
) -> None:
    payload = _joblib_numpy_list_payload()
    report = _inconclusive_report()
    _record_origin_review(report, "numpy.dtype", payload.index(b"cnumpy\ndtype\n"))

    def trusted(module: str, name: str) -> bool:
        if untrusted is None:
            raise OSError("Origin information unavailable")
        return f"{module}.{name}" != untrusted

    monkeypatch.setattr("modelaudit.scanners.pickle_scanner.import_only_reference_is_proven_trusted", trusted)

    result = _scan_with_embedded_report(tmp_path, payload, report)

    assert result.success is False
    assert result.metadata["pickle_verdict"] == "suspicious"
    assert "trusted_incomplete_tail" not in result.metadata
    assert [finding.details["import_reference"] for finding in result.issues] == ["numpy.dtype"]
    assert [check.details["import_reference"] for check in result.checks if check.status == CheckStatus.FAILED] == [
        "numpy.dtype"
    ]


@pytest.mark.usefixtures("trusted_array_origins")
def test_joblib_clears_only_origin_reviews_for_the_validated_control_occurrences(tmp_path: Path) -> None:
    dtype = b"cnumpy\ndtype\n"
    payload = _joblib_numpy_list_payload(leading_ops=dtype + b"0", resumed_ops=dtype + b"0")
    before, after = payload.index(dtype), payload.rindex(dtype)
    report = _inconclusive_report()
    # The backend can report findings out of order and repeat a position across issue and check records.
    for position in (after, payload.index(dtype, before + 1), before):
        _record_origin_review(report, "numpy.dtype", position)
    _record_origin_review(report, "joblib.numpy_pickle.NumpyArrayWrapper", payload.index(b"cjoblib"))
    _record_origin_review(report, "numpy.ndarray", payload.index(b"cnumpy\nndarray\n"))

    result = _scan_with_embedded_report(tmp_path, payload, report)

    assert result.success is False
    assert result.metadata["pickle_report_status"] == "inconclusive"
    assert result.metadata["pickle_verdict"] == "suspicious"
    assert "trusted_incomplete_tail" not in result.metadata
    assert sorted(finding.details["position"] for finding in result.issues) == [before, after]
    assert sorted(check.details["position"] for check in result.checks if check.status == CheckStatus.FAILED) == [
        before,
        after,
    ]
    assert len(result._private_metadata[ACTIONABLE_FAILED_CHECKS_METADATA_KEY]) == 2


@pytest.mark.usefixtures("trusted_array_origins")
def test_joblib_counts_tied_zero_positions_once_per_reference(tmp_path: Path) -> None:
    report = _inconclusive_report()
    for name, position in [("dtype", 4), ("ndarray", 0), ("dtype", 0), ("ndarray", 0), ("dtype", 4)]:
        _record_origin_review(report, f"numpy.{name}", position)

    result = _scan_with_embedded_report(tmp_path, _joblib_numpy_list_payload(), report)

    assert [issue.details["position"] for issue in result.issues] == [4, 4]
    assert [check.details["position"] for check in result.checks if check.status == CheckStatus.FAILED] == [4, 4]
    assert len(result._private_metadata[ACTIONABLE_FAILED_CHECKS_METADATA_KEY]) == 2
    assert "trusted_incomplete_tail" not in result.metadata


def test_joblib_detects_distinct_malicious_reductions_before_and_after_array(tmp_path: Path) -> None:
    payload = _joblib_numpy_list_payload(
        leading_ops=b"cbuiltins\neval\n(S'1'\ntR0",
        resumed_ops=b"cposix\nsystem\n(S'echo owned'\ntR",
    )
    result = _scan_payload(tmp_path, payload)
    assert result.success is False
    assert "trusted_incomplete_tail" not in result.metadata
    assert {
        check.details["associated_global"]
        for check in result.checks
        if check.name == "REDUCE Opcode Safety Check"
        and check.status == CheckStatus.FAILED
        and check.severity == IssueSeverity.CRITICAL
    } == {"builtins.eval", "posix.system"}


def test_scan_preserves_unvalidated_codec_encode_after_numpy_array_payload(tmp_path: Path) -> None:
    payload = _joblib_numpy_list_payload(resumed_ops=b"c_codecs\nencode\n(S'payload'\nS'utf-8'\ntR")

    result = _scan_payload(tmp_path, payload)

    assert any(issue.details.get("associated_global") == "_codecs.encode" for issue in result.issues)
    assert "trusted_incomplete_tail" not in result.metadata


@pytest.mark.parametrize(
    ("source_notice", "messages", "retained"),
    [
        (False, ["validated dtype", "ambiguous dtype"], ["ambiguous dtype"]),
        (False, ["duplicate", "duplicate"], ["duplicate", "duplicate"]),
        (False, ["duplicate", "duplicate", "unique"], ["duplicate", "duplicate"]),
        (True, ["validated dtype"], []),
        (True, ["first", "second"], ["first", "second"]),
        (True, ["duplicate", "duplicate"], ["duplicate", "duplicate"]),
    ],
)
@pytest.mark.usefixtures("trusted_array_origins")
def test_validated_joblib_wrapper_cleanup_preserves_ambiguous_no_position_dtype_occurrences(
    source_notice: bool,
    messages: list[str],
    retained: list[str],
) -> None:

    result = _inconclusive_report()
    for message in messages:
        _record_origin_review(result, "numpy.dtype", None, message, source_notice=source_notice)
    # A single metadata reference represents these independent backend notices.
    result.metadata["import_references"] = result.metadata["import_references"][:1]

    if not source_notice:
        assert len(result._private_metadata[ACTIONABLE_FAILED_CHECKS_METADATA_KEY]) == len(messages)

    JoblibScanner._remove_validated_numpy_array_wrapper_findings(result, {"numpy.dtype": frozenset({1})})

    assert [check.message for check in result.checks] == retained
    assert [issue.message for issue in result.issues] == retained
    assert len(result._private_metadata.get(ACTIONABLE_FAILED_CHECKS_METADATA_KEY, [])) == (
        0 if source_notice else len(retained)
    )
    if not retained:
        assert "scan_outcome" not in result.metadata
        assert result.metadata["pickle_report_status"] == "complete"
        assert result.metadata["pickle_verdict"] == "clean"
        return
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["pickle_report_status"] == "inconclusive"
    assert result.metadata["pickle_verdict"] == "suspicious"
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is False


@pytest.mark.parametrize("source_notice", [False, True])
@pytest.mark.usefixtures("trusted_array_origins")
def test_mixed_present_and_missing_positions_cannot_identify_validated_dtype_occurrences(
    source_notice: bool,
) -> None:
    result = _inconclusive_report()
    _record_origin_review(result, "numpy.dtype", 4, source_notice=source_notice)
    _record_origin_review(result, "numpy.dtype", None, source_notice=source_notice)
    JoblibScanner._remove_validated_numpy_array_wrapper_findings(result, {"numpy.dtype": frozenset({1, 2})})
    assert [issue.details["position"] for issue in result.issues] == [4, None]
    assert [check.details["position"] for check in result.checks] == [4, None]
    assert result.metadata["scan_outcome"] == "inconclusive"


@pytest.mark.usefixtures("trusted_array_origins")
def test_mixed_dtype_positions_block_source_notices_but_not_other_validated_globals() -> None:
    result = _inconclusive_report()
    _record_origin_review(result, "numpy.dtype", True, "unknown position")
    _record_origin_review(result, "numpy.dtype", 0, "known position")
    _record_origin_review(result, "numpy.ndarray", 0, "source notice", source_notice=True)
    _record_origin_review(result, "numpy.ndarray", 0, "validated global")
    controls = {"numpy.dtype": frozenset({1, 2}), "numpy.ndarray": frozenset({1})}
    JoblibScanner._remove_validated_numpy_array_wrapper_findings(result, controls)

    expected = ["unknown position", "known position", "source notice"]
    assert [issue.message for issue in result.issues] == expected
    assert [check.message for check in result.checks] == expected


@pytest.mark.parametrize("reason", ["pickle_analysis_incomplete", "base64_text_alignment_ambiguous"])
@pytest.mark.usefixtures("trusted_array_origins")
def test_clearing_validated_wrapper_resolves_only_origin_related_incompleteness(
    reason: str,
) -> None:
    reference = "joblib.numpy_pickle.NumpyArrayWrapper"
    result = _inconclusive_report(reason)
    result.metadata["pickle_verdict"] = "unknown"
    _record_origin_review(result, reference, 10)
    # Severity downgrades leave the original actionable failure in private metadata.
    result.issues[0].severity = result.checks[0].severity = IssueSeverity.INFO
    JoblibScanner._remove_validated_numpy_array_wrapper_findings(result, {reference: frozenset({1})})
    assert not result.issues and not result.checks
    assert ACTIONABLE_FAILED_CHECKS_METADATA_KEY not in result._private_metadata
    if reason == "pickle_analysis_incomplete":
        assert "scan_outcome" not in result.metadata
        assert result.metadata["pickle_report_status"] == "complete"
        assert result.metadata["pickle_verdict"] == "clean"
    else:
        assert result.metadata["scan_outcome_reasons"] == [reason]
        assert result.metadata["pickle_report_status"] == "inconclusive"
        assert result.metadata["pickle_verdict"] == "unknown"


@pytest.mark.parametrize("other_finding", [False, True])
def test_validated_dtype_codec_cleanup_clears_only_its_own_actionable_check(
    tmp_path: Path, other_finding: bool
) -> None:
    report = ScanResult("pickle")
    report.add_check(
        name="Codec",
        passed=False,
        message="dtype codec",
        severity=IssueSeverity.WARNING,
        details={"associated_global": "_codecs.encode"},
        rule_code="NON_ALLOWLISTED_GLOBAL",
    )
    report.issues[0].severity = report.checks[0].severity = IssueSeverity.INFO
    if other_finding:
        report.add_check(
            name="Exec",
            passed=False,
            message="dangerous global",
            severity=IssueSeverity.CRITICAL,
            details={"associated_global": "builtins.exec"},
            rule_code="S101",
        )
    payload = _joblib_datetime_dtype_payload(b"c_codecs\nencode\nq\x1e0")
    result = _scan_with_embedded_report(tmp_path, payload, report)
    expected = ["S101"] if other_finding else []
    assert [issue.rule_code for issue in result.issues] == expected
    assert [check.rule_code for check in result.checks if check.status == CheckStatus.FAILED] == expected
    assert [
        item["rule_code"] for item in result._private_metadata.get(ACTIONABLE_FAILED_CHECKS_METADATA_KEY, [])
    ] == expected
    assert result.success == (not other_finding)
    if not other_finding:
        assert result.metadata["trusted_incomplete_tail"] is True
        assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is True


def test_scan_preserves_unrelated_codec_global_before_validated_dtype_use(tmp_path: Path) -> None:
    payload = _joblib_datetime_dtype_payload(b"c_codecs\nencode\n0c_codecs\nencode\nq\x1e")
    assert _pickle_without_joblib_numpy_array_data(payload) is not None
    result = _scan_payload(tmp_path, payload)

    assert any(issue.details.get("associated_global") == "_codecs.encode" for issue in result.issues)
    assert "trusted_incomplete_tail" not in result.metadata


def test_scan_preserves_unvalidated_codec_when_python_object_ids_collide(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    unsafe = b"c_codecs\nencode\nq\x1e" + _binunicode("payload") + _binunicode("utf-8") + b"\x86R0"
    payload = _joblib_datetime_dtype_payload(unsafe)
    monkeypatch.setattr("modelaudit.scanners.joblib_scanner.id", lambda _value: 7, raising=False)
    assert _pickle_without_joblib_numpy_array_data(payload) is not None
    result = _scan_payload(tmp_path, payload)

    assert any(issue.details.get("associated_global") == "_codecs.encode" for issue in result.issues)
    assert "trusted_incomplete_tail" not in result.metadata


def test_scan_revalidates_dtype_when_python_object_ids_collide(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first_prefix = b"\x80\x02](" + _joblib_numpy_wrapper_control(shape=1, dtype="i8")
    first_raw = _joblib_numpy_raw_segment(len(first_prefix), b"\x00" * 8)
    nested_pickle = pickle.dumps(SystemCommandPayload("echo owned"), protocol=2).ljust(48, b"X")
    second_control = b"0" + _joblib_numpy_wrapper_control(shape=6, dtype="O8")
    second_prefix_length = len(first_prefix) + len(first_raw) + len(second_control)
    payload = (
        first_prefix
        + first_raw
        + second_control
        + _joblib_numpy_raw_segment(second_prefix_length, nested_pickle)
        + b"e."
    )
    monkeypatch.setattr("modelaudit.scanners.joblib_scanner.id", lambda _value: 7, raising=False)

    result = _scan_payload(tmp_path, payload)

    assert result.success is False
    assert _has_system_reduce_failure(result)
    assert "trusted_incomplete_tail" not in result.metadata


def test_scan_revalidates_memoized_dtype_after_build_mutation(tmp_path: Path) -> None:
    base_dtype = b"cnumpy\ndtype\n" + _binunicode("V8") + b"\x89\x88\x87Rq\x1e"
    first_prefix = b"\x80\x02](" + _joblib_numpy_wrapper_with_dtype_control(base_dtype)
    dtype_mutation = (
        b"h\x1e(K\x03"
        + _binunicode("|")
        + b"N"
        + _binunicode("x")
        + b"\x85}"
        + _binunicode("x")
        + b"cnumpy\ndtype\n"
        + _binunicode("O8")
        + b"\x89\x88\x87RK\x00\x86sK\x08K\x01K\x1btb0"
    )
    nested_pickle = pickle.dumps(SystemCommandPayload("echo owned"), protocol=2).ljust(48, b"X")
    second_wrapper = _joblib_numpy_wrapper_with_dtype_control(b"h\x1e", shape=6)
    payload = first_prefix + (b"\x00" * 8) + b"0" + dtype_mutation + second_wrapper + nested_pickle + b"e."

    result = _scan_payload(tmp_path, payload)

    assert result.success is False
    assert _has_system_reduce_failure(result)
    assert "trusted_incomplete_tail" not in result.metadata


@pytest.mark.parametrize(
    "constructor",
    [
        b"(ijoblib.numpy_pickle\nNumpyArrayWrapper\n",
        b"(cjoblib.numpy_pickle\nNumpyArrayWrapper\no",
        b"cjoblib.numpy_pickle\nNumpyArrayWrapper\n)}\x92",
    ],
    ids=["INST", "OBJ", "NEWOBJ_EX"],
)
def test_alternate_constructors_cannot_authorize_skipping_array_bytes(constructor: bytes) -> None:
    wrapper = _joblib_numpy_wrapper_control(shape=8, dtype="u1")
    state = wrapper.split(b")\x81", 1)[1]
    prefix = b"\x80\x04" + constructor + state
    payload = prefix + _joblib_numpy_raw_segment(len(prefix), b"12345678") + b"."
    assert _pickle_without_joblib_numpy_array_data(payload) is None


def test_scan_rejects_invalid_numpy_wrapper_constructor_hiding_nested_pickle(tmp_path: Path) -> None:
    nested_pickle = pickle.dumps(SystemCommandPayload("echo owned"), protocol=2)
    wrapper = _joblib_numpy_wrapper_control(shape=len(nested_pickle), dtype="u1").replace(
        b"NumpyArrayWrapper\n)\x81",
        b"NumpyArrayWrapper\n)R",
        1,
    )
    prefix = b"\x80\x02](" + wrapper
    payload = prefix + _joblib_numpy_raw_segment(len(prefix), nested_pickle) + b"e."

    result = _scan_payload(tmp_path, payload)

    assert result.success is False
    assert _has_system_reduce_failure(result)
    assert "trusted_incomplete_tail" not in result.metadata


def test_scan_rejects_structured_object_dtype_hiding_nested_pickle(tmp_path: Path) -> None:
    nested_pickle = pickle.dumps(SystemCommandPayload("echo owned"), protocol=2)
    dtype_control = _joblib_structured_object_dtype_control(len(nested_pickle))
    wrapper_control = _joblib_numpy_wrapper_with_dtype_control(dtype_control)
    payload = b"\x80\x02](" + wrapper_control + nested_pickle + b"e."

    result = _scan_payload(tmp_path, payload)

    assert result.success is False
    assert _has_system_reduce_failure(result)
    assert "trusted_incomplete_tail" not in result.metadata


@pytest.mark.parametrize("changed", [False, True], ids=["stable-source", "changed-source"])
@pytest.mark.usefixtures("trusted_array_origins")
def test_joblib_validates_each_raw_array_before_resuming_opcode_analysis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, changed: bool
) -> None:
    def check_source(_generation: int | None) -> None:
        if changed:
            raise _CallGraphAnalysisLimitError("source changed during shared call-graph analysis")

    monkeypatch.setattr(picklescan_api, "_ensure_shared_source_snapshot_stable", check_source)
    inert = b"builtins sklearn joblib.load eval"
    first = b"\x80\x02](" + _joblib_numpy_wrapper_control(shape=len(inert), dtype="u1")
    first += _joblib_numpy_raw_segment(len(first), inert)
    prefix = first + _joblib_numpy_wrapper_control(shape=5)
    second = b"pickle.loads os.system subprocess".ljust(40, b"\x00")
    payload = prefix + _joblib_numpy_raw_segment(len(prefix), second) + _binunicode("done") + b"e."
    result = _scan_payload(tmp_path, payload)
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)
    assert not any(
        check.status == CheckStatus.FAILED and check.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
        for check in result.checks
    )
    if not changed:
        assert result.success is True
        assert result.metadata["trusted_incomplete_tail"] is True
        assert result.metadata["trusted_incomplete_tail_reason"] == "joblib_numpy_array_payload"
        assert result.metadata["joblib_numpy_array_payload_count"] == 2
        assert result.metadata.get("operational_error") is not True
        assert result.metadata["pickle_verdict"] == "clean"
        return

    assert result.success is False
    assert result.metadata["scan_outcome"] == "inconclusive"
    assert result.metadata["operational_error_reason"] == "call_graph_analysis_error"
    assert "trusted_incomplete_tail" not in result.metadata
    assert result.metadata["pickle_report_status"] == "inconclusive"
    assert result.metadata["pickle_verdict"] == "suspicious"
    for findings in (result.issues, result.checks):
        (failure,) = [f for f in findings if f.details.get("analysis") == "python_call_graph_source_stability"]
        assert failure.details["category"] == "call_graph_analysis_error"
        assert failure.details["analysis_incomplete"] is True
        assert failure.rule_code == "S902"
        assert failure.severity == IssueSeverity.INFO
        assert "source changed during shared call-graph analysis" in failure.message
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is False
    aggregate = create_initial_audit_result()
    merge_scan_result(aggregate, result)
    assert determine_exit_code(aggregate) == 2


@pytest.mark.usefixtures("trusted_array_origins")
def test_scan_accepts_lzma_compressed_numpy_array_payload(tmp_path: Path) -> None:
    payload = lzma.compress(_joblib_numpy_list_payload(), format=lzma.FORMAT_ALONE)

    result = _scan_payload(tmp_path, payload)

    assert result.success is True
    assert result.metadata["trusted_incomplete_tail"] is True
    assert result.metadata["joblib_numpy_array_payload_count"] == 1


def test_scan_does_not_trust_joblib_tail_when_literal_coverage_is_incomplete(tmp_path: Path) -> None:
    large_literal = b"A" * 128
    payload = _joblib_numpy_list_payload(
        leading_ops=b"X" + struct.pack("<I", len(large_literal)) + large_literal + b"0",
    )
    path = tmp_path / "literal_scan_truncated.joblib"
    path.write_bytes(payload)

    result = JoblibScanner({"max_string_literal_scan_chars": 8}).scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "literal_scan_truncated" in result.metadata["scan_outcome_reasons"]
    assert "trusted_incomplete_tail" not in result.metadata


def test_scan_fails_closed_on_protocol1_pickle_in_numpy_wrapper_tail(tmp_path: Path) -> None:
    payload = _joblib_numpy_list_payload(resumed_ops=b"\x80\x01K\x01.")

    result = _scan_payload(tmp_path, payload)

    assert result.success is False
    assert result.metadata["scan_outcome"] == "inconclusive"
    assert result.metadata["analysis_incomplete"] is True
    assert result.metadata["parsing_failed"] is True
    assert result.metadata["failure_reason"] == "unknown_opcode_or_format_error"
    assert "trusted_incomplete_tail" not in result.metadata


@pytest.mark.parametrize("backend_verdict", ["clean", "trusted_tail", "origin_warning"])
def test_invalid_wrapper_overrides_successful_embedded_report(tmp_path: Path, backend_verdict: str) -> None:
    report = ScanResult("pickle")
    if backend_verdict == "clean":
        payload = _joblib_numpy_list_payload().replace(b"\xff", b"\x00", 1)  # Forged alignment padding.
    elif backend_verdict == "trusted_tail":
        # STOP is the final opcode, so only the outstanding MARK reveals the incomplete list.
        payload = _joblib_numpy_list_payload()[:-2] + b"K\x01."
        report.metadata["trusted_incomplete_tail"] = True
        report.metadata["trusted_incomplete_tail_reason"] = "joblib_numpy_array_payload"
    else:
        payload = _joblib_numpy_list_payload(resumed_ops=b"\x80\x01K\x01.")
        _record_origin_review(report, "joblib.numpy_pickle.NumpyArrayWrapper", 4)
    report.finish(success=True)
    result = _scan_with_embedded_report(tmp_path, payload, report)
    reason = "joblib_numpy_array_wrapper_validation_failed"
    assert result.success is False
    assert result.metadata["scan_outcome"] == "inconclusive"
    assert result.metadata["scan_outcome_reasons"] == [reason]
    assert result.metadata["operational_error_reason"] == reason
    assert result.metadata["parsing_failed"] is True
    assert result.metadata["failure_reason"] == "unknown_opcode_or_format_error"
    assert "trusted_incomplete_tail" not in result.metadata
    assert "trusted_incomplete_tail_reason" not in result.metadata
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is False
    aggregate = create_initial_audit_result()
    path = str(tmp_path / "model.joblib")
    result.metadata["file_path"] = path
    merge_scan_result(aggregate, result)
    assert aggregate.file_metadata[path]["scan_outcome_reasons"] == [reason]
    for findings in (aggregate.issues, aggregate.checks):
        (parse_failure,) = [f for f in findings if f.rule_code == "S901"]
        assert parse_failure.severity == IssueSeverity.INFO
        assert parse_failure.details["scan_outcome_reason"] == reason
        if backend_verdict == "origin_warning":
            (warning,) = [f for f in findings if f.rule_code == "NON_ALLOWLISTED_GLOBAL"]
            assert warning.severity == IssueSeverity.WARNING
    assert determine_exit_code(aggregate) == 2


def test_scan_file_accepts_benign_lz4_joblib_without_format_warning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_lz4(monkeypatch, {b"S": pickle.dumps({"safe": [1, 2, 3]}, protocol=4)})
    path = tmp_path / "lz4_benign.joblib"
    path.write_bytes(_LZ4_FRAME_MAGIC + b"S")

    result = scan_file(str(path), config={"cache_scan_results": False})

    assert result.scanner_name == "joblib"
    assert result.success is True
    assert not any(check.rule_code == "S901" for check in result.checks)
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)


def test_lz4_compressed_joblib_is_valid_but_renamed_pickle_is_not(tmp_path: Path) -> None:
    joblib_path = tmp_path / "model.joblib"
    pickle_path = tmp_path / "model.pkl"
    joblib_path.write_bytes(_LZ4_FRAME_MAGIC + b"S")
    pickle_path.write_bytes(_LZ4_FRAME_MAGIC + b"S")

    assert validate_file_type_with_formats(str(joblib_path), "lz4", "pickle") is True
    assert validate_file_type_with_formats(str(pickle_path), "lz4", "pickle") is False


@pytest.mark.parametrize(
    ("compress", "header_format"),
    [(zlib.compress, "zlib"), (gzip.compress, "gzip"), (bz2.compress, "bzip2"), (lzma.compress, "xz")],
)
def test_compressed_joblib_routes_to_embedded_pickle_analysis(
    tmp_path: Path, compress: Callable[[bytes], bytes], header_format: str
) -> None:
    path = tmp_path / "model.joblib"
    path.write_bytes(compress(pickle.dumps(SystemCommandPayload("echo owned"), protocol=4)))
    assert validate_file_type_with_formats(str(path), header_format, "pickle") is True
    result = scan_file(str(path), config={"cache_scan_results": False})
    assert result.scanner_name == "joblib"
    assert result.success is False
    assert not any(check.rule_code == "S901" for check in result.checks)
    assert _has_system_reduce_failure(result)
    assert any(
        issue.severity == IssueSeverity.CRITICAL and str(issue.location).startswith(f"{path} (decompressed)")
        for issue in result.issues
    )


def test_lz4_compressed_malicious_joblib_produces_security_exit_code(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_lz4(monkeypatch, {b"M": pickle.dumps(SystemCommandPayload("echo owned"), protocol=4)})
    path = tmp_path / "lz4_malicious.joblib"
    path.write_bytes(_LZ4_FRAME_MAGIC + b"M")

    result = scan_model_directory_or_file(str(path), cache_scan_results=False)

    assert determine_exit_code(result) == 1
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("associated_global") in {"posix.system", "nt.system", "os.system"}
        for issue in result.issues
    )
    assert not any(issue.rule_code == "S901" and issue.severity == IssueSeverity.WARNING for issue in result.issues)


def test_lz4_compressed_joblib_missing_dependency_fails_closed_and_is_not_cacheable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing_lz4_dependency() -> object:
        raise _MissingOptionalDependencyError("Optional dependency 'lz4' is not installed")

    monkeypatch.setattr(CompressedScanner, "_get_lz4_frame_module", staticmethod(missing_lz4_dependency))
    path = tmp_path / "missing_lz4.joblib"
    path.write_bytes(_LZ4_FRAME_MAGIC + b"M")

    result = JoblibScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_scan_results=False)

    assert result.success is False
    assert result.metadata["operational_error_reason"] == "joblib_wrapper_decode_failed"
    assert any(
        check.severity == IssueSeverity.INFO and "Optional dependency 'lz4'" in check.message for check in result.checks
    )
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is False
    assert determine_exit_code(aggregate) == 2
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in aggregate.issues)


@pytest.mark.parametrize(
    ("scanner_config", "expected_message"),
    [
        ({"max_decompressed_size": 16, "max_decompression_ratio": 1000.0}, "Decompressed size exceeded limit"),
        ({"max_decompressed_size": 1024, "max_decompression_ratio": 2.0}, "Decompression ratio exceeded limit"),
    ],
    ids=["absolute-size", "compression-ratio"],
)
def test_lz4_compressed_joblib_honors_decompression_limits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    scanner_config: dict[str, int | float],
    expected_message: str,
) -> None:
    _install_fake_lz4(monkeypatch, {b"B": pickle.dumps({"safe": "A" * 128}, protocol=4)})
    path = tmp_path / "lz4_bomb.joblib"
    path.write_bytes(_LZ4_FRAME_MAGIC + b"B")

    result = JoblibScanner(scanner_config).scan(str(path))

    assert result.success is False
    assert result.metadata["operational_error_reason"] == "joblib_wrapper_decode_failed"
    assert any(check.severity == IssueSeverity.INFO and expected_message in check.message for check in result.checks)


def test_lz4_joblib_rejects_unscanned_pickle_trailer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_lz4(monkeypatch, {b"S": pickle.dumps({"safe": True}, protocol=4)})
    path = tmp_path / "lz4_trailer.joblib"
    path.write_bytes(_LZ4_FRAME_MAGIC + b"S" + pickle.dumps(SystemCommandPayload("echo owned"), protocol=0))

    result = JoblibScanner().scan(str(path))

    assert result.success is False
    assert result.metadata["operational_error_reason"] == "joblib_wrapper_decode_failed"
    assert any("Invalid lz4 stream" in check.message for check in result.checks)
    assert not _has_system_reduce_failure(result)


def test_lz4_joblib_does_not_accept_malicious_concatenated_frame(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_lz4(
        monkeypatch,
        {
            b"S": pickle.dumps({"safe": True}, protocol=4),
            b"M": pickle.dumps(SystemCommandPayload("echo owned"), protocol=4),
        },
    )
    path = tmp_path / "lz4_concatenated.joblib"
    path.write_bytes(_LZ4_FRAME_MAGIC + b"S" + _LZ4_FRAME_MAGIC + b"M")

    result = JoblibScanner().scan(str(path))

    assert result.success is False
    assert _has_system_reduce_failure(result)


def test_zip_routes_nested_lz4_joblib_to_embedded_pickle_analysis(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_lz4(monkeypatch, {b"M": pickle.dumps(SystemCommandPayload("echo owned"), protocol=4)})
    archive_path = tmp_path / "models.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("nested/model.joblib", _LZ4_FRAME_MAGIC + b"M")

    result = scan_model_directory_or_file(str(archive_path), cache_scan_results=False)

    assert determine_exit_code(result) == 1
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("associated_global") in {"posix.system", "nt.system", "os.system"}
        for issue in result.issues
    )


def test_scan_detects_bz_prefixed_raw_pickle_joblib(tmp_path: Path) -> None:
    payload = (
        b"B" + struct.pack("<I", 90) + (b"X" * 90) + b"0" + pickle.dumps(SystemCommandPayload("echo owned"), protocol=0)
    )
    assert payload.startswith(b"BZ")

    result = _scan_payload(tmp_path, payload)

    assert result.success is False
    assert _has_system_reduce_failure(result)
    assert result.metadata.get("operational_error") is not True


def test_scan_detects_zlib_trailer_after_compressed_joblib_stream(tmp_path: Path) -> None:
    payload = zlib.compress(pickle.dumps({"safe": [1, 2, 3]}, protocol=4)) + pickle.dumps(
        SystemCommandPayload("echo owned"), protocol=0
    )

    result = _scan_payload(tmp_path, payload)

    compression_failures = _compression_failures(result)
    assert result.success is False
    assert result.metadata.get("operational_error") is True
    assert result.metadata.get("operational_error_reason") == "joblib_wrapper_decode_failed"
    assert len(compression_failures) == 1
    assert "Trailing data found after compressed joblib stream" in compression_failures[0].message
    assert not _has_system_reduce_failure(result)


def test_joblib_rejects_a_complete_pickle_in_a_stream_missing_its_checksum(tmp_path: Path) -> None:
    payload = zlib.compress(pickle.dumps({"safe": True}))[:-4]
    result = _scan_payload(tmp_path, payload)
    assert result.success is False
    assert result.metadata["operational_error_reason"] == "joblib_wrapper_decode_failed"
    (failure,) = _compression_failures(result)
    assert failure.severity == IssueSeverity.INFO
    assert "Incomplete compressed joblib stream" in failure.message


def test_scan_file_routes_plain_text_joblib_to_joblib_scanner(tmp_path: Path) -> None:
    path = tmp_path / "plain_text.joblib"
    path.write_bytes(b"This is not compressed data at all!")

    result = scan_file(str(path), config={"cache_scan_results": False})

    assert result.scanner_name == "joblib"
    compression_failures = _compression_failures(result)
    assert result.success is False
    assert result.metadata.get("operational_error") is True
    assert result.metadata.get("operational_error_reason") == "joblib_wrapper_decode_failed"
    assert len(compression_failures) == 1
    assert compression_failures[0].severity == IssueSeverity.INFO
    assert not _has_system_reduce_failure(result)
