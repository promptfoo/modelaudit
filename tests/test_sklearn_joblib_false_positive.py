"""Fitted models carry sklearn and joblib names without being CVE signatures."""

import pickle
from pathlib import Path

import pytest

from modelaudit.core import scan_file
from modelaudit.scanners.base import IssueSeverity

_JOBLIB_CVES = {"CVE-2020-13092", "CVE-2024-34997"}


def _assert_no_joblib_cve(path: Path, *markers: str) -> None:
    payload = path.read_bytes()
    for marker in markers:
        assert marker.encode() in payload

    result = scan_file(str(path))
    for issue in result.issues:
        assert issue.details.get("pattern") not in markers, issue
        assert issue.details.get("cve_id") not in _JOBLIB_CVES, issue
        assert issue.details.get("cve") not in _JOBLIB_CVES, issue
    assert result.success, result.metadata.get("scan_outcome_reasons")
    assert result.bytes_scanned == len(payload)
    assert result.metadata["opcode_count"] > 0


def test_fitted_pickle_pipeline_does_not_trigger_joblib_signatures(tmp_path: Path) -> None:
    pytest.importorskip("sklearn")
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.pipeline import Pipeline

    model = Pipeline([("forest", RandomForestClassifier(n_estimators=1, random_state=42))])
    model.fit([[0], [1]], [0, 1])
    path = tmp_path / "forest.pkl"
    path.write_bytes(pickle.dumps(model))
    _assert_no_joblib_cve(path, "sklearn", "Pipeline")


def test_fitted_joblib_arrays_do_not_trigger_joblib_signatures(tmp_path: Path) -> None:
    pytest.importorskip("sklearn")
    import joblib
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    model = Pipeline([("scale", StandardScaler()), ("classifier", LogisticRegression())])
    model.fit([[0], [1]], [0, 1])
    path = tmp_path / "regression.joblib"
    joblib.dump(model, path, compress=0)
    _assert_no_joblib_cve(path, "sklearn", "Pipeline", "NumpyArrayWrapper", "numpy_pickle")


def test_pickle_system_call_with_joblib_signatures_is_critical(tmp_path: Path) -> None:
    path = tmp_path / "attack.pkl"
    path.write_bytes(
        b"cos\nsystem\n(S'echo sklearn Pipeline joblib.load os.system NumpyArrayWrapper pickle.load read_array'\ntR."
    )
    result = scan_file(str(path))
    critical = [issue.details for issue in result.issues if issue.severity == IssueSeverity.CRITICAL]
    assert any(
        issue.get("pickle_rule_code") == "DANGEROUS_CALL" and issue.get("name") == "system" for issue in critical
    )
    assert {issue.get("cve_id") for issue in critical} >= _JOBLIB_CVES


def test_malformed_pickle_retains_joblib_cve_and_incomplete_verdict(tmp_path: Path) -> None:
    path = tmp_path / "malformed.pkl"
    path.write_bytes(b"sklearn.linear_model.LogisticRegression joblib.load os.system")
    result = scan_file(str(path))
    assert result.metadata["scan_outcome"] == "inconclusive"
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("cve_id") == "CVE-2020-13092"
        for issue in result.issues
    )
