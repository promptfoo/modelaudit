"""Scanner diagnostics and migration from the old debug command."""

import sys
from importlib.metadata import version

import pytest
from click.testing import CliRunner

from modelaudit import scanners
from modelaudit.cli import cli

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def registry(monkeypatch: pytest.MonkeyPatch) -> scanners.ScannerRegistry:
    selected = scanners.ScannerRegistry()
    selected._scanners = {"pickle": selected._scanners["pickle"]}
    monkeypatch.setattr(scanners, "_registry", selected)
    return selected


def _run(*args: str) -> str:
    result = CliRunner().invoke(cli, list(args), catch_exceptions=False)
    assert result.exit_code == 0, result.output
    return result.stdout


@pytest.mark.parametrize("args", [[], ["--json"], ["--verbose"]])
def test_retired_debug_command_does_not_start_a_scan(args: list[str]) -> None:
    result = CliRunner().invoke(cli, ["debug", *args])
    assert result.exit_code == 2
    assert "modelaudit doctor --show-failed" in result.output


def test_doctor_identifies_missing_scanner_dependency(
    registry: scanners.ScannerRegistry, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry._scanners["tf_savedmodel"] = scanners.ScannerRegistry()._scanners["tf_savedmodel"]
    monkeypatch.setitem(sys.modules, "modelaudit.scanners.tf_savedmodel_scanner", None)
    output = _run("doctor", "--show-failed")
    assert "Failed to load: 1" in output
    assert "tf_savedmodel" in output
    assert "pip install modelaudit[tensorflow]" in output


def test_doctor_summarizes_healthy_registry() -> None:
    output = _run("doctor")
    assert f"Python version: {sys.version.split()[0]}" in output
    assert f"NumPy status: NumPy {version('numpy')} detected." in output.splitlines()
    assert "Total scanners: 1" in output
    assert "Loaded successfully: 1" in output
    assert "Failed to load: 0" in output
    assert "pickle" in output
    assert "All scanners loaded successfully" in output


def test_doctor_still_reports_an_unavailable_numpy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "numpy", None)
    assert "NumPy not available" in _run("doctor")
