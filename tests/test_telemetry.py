"""Local scans preserve findings without analytics or persistent tracking IDs."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from modelaudit.cli import cli


def test_local_scan_needs_no_analytics_opt_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    for key in ("CI", "IS_TESTING", "PROMPTFOO_DISABLE_TELEMETRY", "NO_ANALYTICS"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("MODELAUDIT_TELEMETRY_DEV", "1")
    model = tmp_path / "canary-model.pkl"
    model.write_bytes(b"cos\nsystem\n(Vecho canary-content\ntR.")
    with patch("socket.socket.connect", side_effect=AssertionError("unexpected connection")) as connect:
        result = CliRunner().invoke(cli, ["scan", "--no-cache", "--format", "json", str(model)], catch_exceptions=False)
        connect.assert_not_called()
    assert result.exit_code == 1, result.output
    report = json.loads(result.stdout)
    assert report["assets"][0]["path"] == str(model)
    assert any(issue["rule_code"] == "S201" for issue in report["issues"])
    assert not (tmp_path / ".promptfoo/promptfoo.yaml").exists()
    assert not (tmp_path / ".modelaudit/user_config.json").exists()


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["*.canary-extension"], "did not match"),
        (["canary.pkl", "--max-size", "canary-size"], "Error parsing --max-size"),
    ],
)
def test_cli_validation_failure(args: list[str], message: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "canary.pkl").touch()
    result = CliRunner().invoke(cli, ["scan", *args], catch_exceptions=False)
    assert result.exit_code == 2
    assert message in result.output


def test_cli_blacklist_preserves_local_finding(tmp_path: Path) -> None:
    model = tmp_path / "config.json"
    model.write_text('{"name": "blocked"}')
    result = CliRunner().invoke(cli, ["scan", "--format", "json", "--no-cache", "--blacklist", "blocked", str(model)])
    assert result.exit_code == 1, result.output
    assert any(issue["rule_code"] == "S1001" for issue in json.loads(result.stdout)["issues"])
