"""Dill/joblib suffixes do not grant trust to a reducer or an unproven raw tail."""

import pickle
from pathlib import Path

import pytest

from modelaudit.scanners.base import IssueSeverity
from modelaudit.scanners.pickle_scanner import ML_SAFE_GLOBALS, PickleScanner, _is_legitimate_serialization_file
from tests.helpers.file_creators import SystemCommandPayload, joblib_numpy_array_payload, trust_joblib_array_references


@pytest.mark.parametrize("suffix", ["joblib", "dill"])
def test_serialization_suffix_cannot_bypass_system_call_detection(tmp_path: Path, suffix: str) -> None:
    path = tmp_path / f"evil.{suffix}"
    path.write_bytes(pickle.dumps(SystemCommandPayload("id"), protocol=4))
    result = PickleScanner().scan(str(path))
    assert result.success
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("pickle_rule_code") == "DANGEROUS_CALL"
        and issue.details.get("name") == "system"
        for issue in result.issues
    )
    assert not _is_legitimate_serialization_file(str(path))


def test_joblib_policy_export_remains_narrow() -> None:
    assert "joblib" not in ML_SAFE_GLOBALS
    assert "dill" not in ML_SAFE_GLOBALS


def test_valid_joblib_raw_array_tail_is_trusted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "arrays.joblib"
    path.write_bytes(joblib_numpy_array_payload())
    trust_joblib_array_references(monkeypatch)
    assert _is_legitimate_serialization_file(str(path))
    result = PickleScanner().scan(str(path))
    assert result.success
    assert result.metadata["trusted_incomplete_tail"] is True
    assert result.metadata["trusted_incomplete_tail_reason"] == "joblib_pickle_tail"
    assert "scan_outcome" not in result.metadata
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)


def test_bare_joblib_like_pickle_requires_span_proof(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "bare.joblib"
    path.write_bytes(b"\x80\x04cjoblib.numpy_pickle\nNumpyArrayWrapper\nq\x00not-joblib-raw-tail" + bytes(16))
    trust_joblib_array_references(monkeypatch)
    assert not _is_legitimate_serialization_file(str(path))
    result = PickleScanner().scan(str(path))
    assert not result.success
    assert result.metadata["scan_outcome"] == "inconclusive"
    assert "trusted_incomplete_tail" not in result.metadata


def test_joblib_array_warnings_survive_when_origin_is_untrusted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "arrays.joblib"
    path.write_bytes(joblib_numpy_array_payload())
    trust_joblib_array_references(monkeypatch)
    monkeypatch.setattr(
        "modelaudit.scanners.pickle_scanner._joblib_numpy_array_wrapper_origin_is_trusted", lambda: False
    )
    result = PickleScanner().scan(str(path))
    assert not result.success
    assert "trusted_incomplete_tail" not in result.metadata
    assert any(
        issue.severity == IssueSeverity.WARNING
        and issue.details.get("import_reference")
        in {"joblib.numpy_pickle.NumpyArrayWrapper", "numpy.ndarray", "numpy.dtype"}
        for issue in result.issues
    )


def test_legitimate_serialization_file_rejects_empty_text_and_missing_paths(tmp_path: Path) -> None:
    path = tmp_path / "invalid.joblib"
    assert not _is_legitimate_serialization_file(str(path))
    path.touch()
    assert not _is_legitimate_serialization_file(str(path))
    path.write_text("not a pickle")
    assert not _is_legitimate_serialization_file(str(path))


def test_padded_wrapper_global_is_not_a_serialized_array(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "padded.joblib"
    path.write_bytes(b"\x80\x04cjoblib.numpy_pickle\nNumpyArrayWrapper\nq\x00." + bytes(4096))
    trust_joblib_array_references(monkeypatch)
    assert not _is_legitimate_serialization_file(str(path))
