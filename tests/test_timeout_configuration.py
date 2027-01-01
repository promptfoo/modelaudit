"""Scan deadlines from the CLI and library entry points."""

import json
import time
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from modelaudit import core
from modelaudit.cli import cli
from modelaudit.scanner_results import ScanResult
from modelaudit.scanners.manifest_scanner import ManifestScanner


def test_cli_timeout_reaches_scanner_and_fails_as_incomplete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "config.json"
    path.write_text('{"model_type":"bert"}')

    def start_timer(scanner: ManifestScanner) -> None:
        scanner.scan_start_time = time.time() - 138

    # Consecutive ticks can be equal, and (123.1 + 137) - 123.1 rounds above 137.
    monkeypatch.setattr(time, "monotonic", lambda: 123.1)
    monkeypatch.setattr(ManifestScanner, "_start_scan_timer", start_timer)
    result = CliRunner().invoke(cli, ["scan", "--timeout", "137", "--no-cache", "--format", "json", str(path)])

    assert result.exit_code == 2, result.output
    report = json.loads(result.stdout)
    timeout = next(check for check in report["checks"] if check["name"] == "Manifest Scan Timeout")
    assert timeout["status"] == "failed"
    assert timeout["details"]["timeout_seconds"] == 137
    assert report["file_metadata"][str(path)]["operational_error_reason"] == "manifest_scan_timeout"


def test_directory_timeout_stops_between_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "a.pkl").write_bytes(b"I1\n.")
    (tmp_path / "b.pkl").write_bytes(b"I2\n.")
    now = time.monotonic()
    scan_file = core.scan_file

    def scan(path: str, config: dict[str, Any] | None = None) -> ScanResult:
        nonlocal now
        result = scan_file(path, config)
        now += 2.0
        return result

    monkeypatch.setattr(core, "scan_file", scan)
    monkeypatch.setattr(time, "monotonic", lambda: now)
    result = core.scan_model_directory_or_file(str(tmp_path), timeout=1, cache_enabled=False)

    assert core.determine_exit_code(result) == 2
    assert result.files_scanned == 1
    assert any(issue.details.get("exception_type") == "TimeoutError" for issue in result.issues)


def test_scanner_timeout_boundary_and_remaining_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 10.0
    monkeypatch.setattr(time, "time", lambda: now)
    scanner = ManifestScanner(config={"timeout": 2})
    assert scanner._get_remaining_time() == 2
    assert not scanner._check_timeout()

    now = 11.5
    assert scanner._get_remaining_time() == 0.5
    now = 12.0
    assert not scanner._check_timeout(allow_partial=True)

    now = 12.5
    assert scanner._get_remaining_time() == 0
    assert scanner._check_timeout(allow_partial=True)
    with pytest.raises(TimeoutError):
        scanner._check_timeout()


@pytest.mark.parametrize("timeout", [-1, "bad"])
def test_invalid_timeout_rejected(timeout: int | str) -> None:
    with pytest.raises(ValueError, match="timeout"):
        core.validate_scan_config({"timeout": timeout})
