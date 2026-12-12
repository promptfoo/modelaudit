"""Detection, false-positive and coverage checks on the committed regression corpus."""

import json
from pathlib import Path

import pytest

from tests.assets.generators.generate_safetensors_assets import generate_safetensors_assets
from tests.helpers.pickle_framework import _isolated_runtime_import_path
from tests.regression_corpus import ASSETS, CASES, EXPLOIT_TARGETS, SAMPLES, Case, observe, write_scorecard


@pytest.mark.regression
def test_exploits_have_expected_targets() -> None:
    assert {p.name for p in (ASSETS / "exploits").glob("*.pkl")} == EXPLOIT_TARGETS.keys()
    assert len({case.name for case in CASES}) == len(CASES)


@pytest.mark.regression
@pytest.mark.parametrize(
    "case", [pytest.param(case, id=case.name, marks=pytest.mark.unit if case.target else ()) for case in CASES]
)
def test_committed_scan(case: Case, tmp_path: Path) -> None:
    if case.needs_h5py:
        pytest.importorskip("h5py")
    # Other workers can change checkout directories during framework source checks.
    with _isolated_runtime_import_path(include_venv=True):
        assert observe(case, tmp_path) == case.expected


def test_committed_safetensors_assets_match_generator(tmp_path: Path) -> None:
    generate_safetensors_assets(tmp_path)

    for name in ("malicious_import.safetensors", "safe_model.safetensors"):
        assert (tmp_path / name).read_bytes() == (SAMPLES / "safetensors" / name).read_bytes()


def test_scorecard_rejects_wrong_detector_false_alarm_and_skip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("tests.regression_corpus.find_spec", lambda name: None)
    path = tmp_path / "scorecard.json"
    cases = [
        Case("pickles/malicious_system_call.pkl", "S405"),
        Case("archives/path_traversal.zip"),
        Case("keras/safe_model.h5"),
        Case("missing.safetensors", missing_shard=True),
        Case("missing-fixture.pkl", "S201"),
    ]
    assert not write_scorecard(path, cases)
    scorecard = json.loads(path.read_text())
    statuses = {"passed": 0, "failed": 2, "skipped": 1, "errors": 2}
    assert scorecard["totals"] == {**statuses, "misses": 1, "false_alarms": 1, "complete": 2, "inconclusive": 0}
    assert [row["status"] for row in scorecard["cases"]] == ["failed", "failed", "skipped", "error", "error"]
    assert "observed" not in scorecard["cases"][3]
    assert scorecard["cases"][4]["observed"]["operational_error"]
