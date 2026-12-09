"""Security limits for Joblib wrappers and NumPy arrays."""

import pickle
import zipfile
import zlib
from pathlib import Path

import numpy as np
import pytest

from modelaudit.scanner_results import CheckStatus, IssueSeverity
from modelaudit.scanners.joblib_scanner import JoblibScanner
from modelaudit.scanners.numpy_scanner import NumPyScanner


def test_joblib_file_read_limit_is_inclusive(tmp_path: Path) -> None:
    path = tmp_path / "payload.joblib"
    path.write_bytes(b"\x80\x02N.")

    complete = JoblibScanner({"max_file_read_size": 4}).scan(str(path))
    assert complete.success
    assert complete.bytes_scanned == 4

    limited = JoblibScanner({"max_file_read_size": 3}).scan(str(path))
    assert not limited.success
    assert limited.metadata["scan_outcome_reasons"] == ["max_file_read_size_exceeded"]
    assert limited.bytes_scanned == 0


def test_joblib_compression_ratio_override_rejects_otherwise_valid_payload(tmp_path: Path) -> None:
    path = tmp_path / "payload.joblib"
    payload = pickle.dumps(b"A" * 512, protocol=4)
    path.write_bytes(zlib.compress(payload))
    complete = JoblibScanner().scan(str(path))
    assert complete.success
    assert complete.bytes_scanned == len(payload)

    limited = JoblibScanner({"max_decompression_ratio": 4}).scan(str(path))
    assert not limited.success
    assert limited.metadata["operational_error_reason"] == "joblib_wrapper_decode_failed"
    assert any(
        "compression ratio" in issue.message and issue.severity == IssueSeverity.INFO for issue in limited.issues
    )


def test_joblib_undecodable_wrapper_reports_operational_failure(tmp_path: Path) -> None:
    path = tmp_path / "invalid.joblib"
    path.write_bytes(b"invalid wrapper")
    result = JoblibScanner().scan(str(path))

    assert not result.success
    assert result.metadata["operational_error_reason"] == "joblib_wrapper_decode_failed"
    assert any("Unable to decompress" in issue.message for issue in result.issues)


def test_joblib_recognizes_file_extension_only_on_files(tmp_path: Path) -> None:
    directory = tmp_path / "directory.joblib"
    directory.mkdir()
    assert not JoblibScanner.can_handle(str(directory))
    path = tmp_path / "payload.pkl"
    path.touch()
    assert not JoblibScanner.can_handle(str(path))
    assert JoblibScanner.can_handle(str(path.rename(path.with_suffix(".JOBLIB"))))


def test_joblib_reports_dangerous_pickle_inside_zip_wrapper(tmp_path: Path) -> None:
    path = tmp_path / "archive.joblib"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("payload.pkl", b"cos\nsystem\n(S'id'\ntR.")

    result = JoblibScanner().scan(str(path))

    assert any(
        issue.details.get("associated_global") == "os.system"
        and issue.severity == IssueSeverity.CRITICAL
        and issue.location == f"{path}:payload.pkl"
        for issue in result.issues
    ), result.issues


def _array_header(tmp_path: Path, shape: tuple[int, ...]) -> Path:
    path = tmp_path / "header.npy"
    with path.open("wb") as stream:
        np.lib.format.write_array_header_1_0(stream, {"descr": "<f8", "fortran_order": False, "shape": shape})
    return path


class TestNumPyScannerSecurity:
    def test_negative_dimension_rejection(self, tmp_path: Path) -> None:
        path = _array_header(tmp_path, (-10, 20))
        result = NumPyScanner().scan(str(path))

        assert not result.success
        failure = next(c for c in result.checks if c.name == "NumPy Header Read")
        assert failure.status == CheckStatus.FAILED
        assert failure.rule_code == "S902"
        assert "Negative NumPy shape dimensions" in failure.message

    def test_array_size_overflow_checked_before_reading_payload(self, tmp_path: Path) -> None:
        path = _array_header(tmp_path, (10_000_000,) * 3)
        result = NumPyScanner().scan(str(path))

        assert not result.success
        assert any("Array size would overflow" in issue.message for issue in result.issues)

    def test_object_array_exhausts_embedded_pickle_budget(self, tmp_path: Path) -> None:
        path = tmp_path / "object.npy"
        np.save(path, np.array(["item"], dtype=object))
        result = NumPyScanner({"max_opcodes": 1}).scan(str(path))

        assert not result.success
        assert result.metadata["analysis_incomplete"]
        assert result.metadata["scan_outcome"] == "inconclusive"
        assert "opcode_budget_exceeded" in result.metadata["scan_outcome_reasons"]
        assert "numpy_object_embedded_pickle_incomplete" in result.metadata["scan_outcome_reasons"]

    def test_void_array_skips_object_deserialization_checks(self, tmp_path: Path) -> None:
        path = tmp_path / "void.npy"
        np.save(path, np.zeros(1, dtype="V10"))
        result = NumPyScanner().scan(str(path))

        assert result.success
        assert result.metadata["dtype"] == "|V10"
        assert not any(c.details.get("cve_id") == "CVE-2019-6446" for c in result.checks)

    def test_unsupported_version_reports_format_error(self, tmp_path: Path) -> None:
        path = _array_header(tmp_path, (1,))
        data = path.read_bytes()
        path.write_bytes(data[:6] + b"\x04" + data[7:])
        result = NumPyScanner().scan(str(path))

        assert not result.success
        assert any("Unsupported NumPy file format version: (4, 0)" in issue.message for issue in result.issues)


@pytest.fixture
def v2_array(tmp_path: Path) -> Path:
    path = tmp_path / "model.npy"
    with path.open("wb") as stream:
        np.lib.format.write_array(stream, np.zeros((2, 3), dtype=np.float32), version=(2, 0))
    return path


def test_numpy_v2_array_at_all_limits(v2_array: Path) -> None:
    scanner = NumPyScanner({"max_dimensions": 2, "max_dimension_size": 3, "max_itemsize": 4, "max_array_bytes": 24})
    result = scanner.scan(str(v2_array))
    assert result.success
    assert result.bytes_scanned == v2_array.stat().st_size
    assert result.metadata["shape"] == (2, 3)
    assert result.metadata["dtype"] == "float32"


@pytest.mark.parametrize(
    ("option", "limit", "failure"),
    [
        ("max_dimensions", 1, "Too many dimensions"),
        ("max_dimension_size", 2, "Dimension 1 too large"),
        ("max_itemsize", 3, "Itemsize too large"),
        ("max_array_bytes", 23, "Array too large"),
    ],
)
def test_numpy_array_exceeds_one_limit(v2_array: Path, option: str, limit: int, failure: str) -> None:
    result = NumPyScanner({option: limit}).scan(str(v2_array))
    assert not result.success
    assert any(failure in issue.message for issue in result.issues)
