"""Built-in progress reporting must remain local."""

from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from modelaudit.cli import cli


def test_console_progress_never_contacts_external_hosts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Legacy hook configuration must not enable outbound notifications.
    for key in ("ALLOWED_HOSTS", "WEBHOOK_ALLOWED_HOSTS", "SMTP_ALLOWED_HOSTS"):
        monkeypatch.setenv(f"MODELAUDIT_PROGRESS_{key}", "notify.example.org")

    model = tmp_path / "model.pkl"
    model.write_bytes(b"\x80\x02N.")
    with patch("socket.getaddrinfo") as resolve, patch("socket.socket.connect") as connect:
        result = CliRunner().invoke(cli, ["scan", "--no-cache", "--progress", "--format", "text", str(model)])

    assert result.exit_code == 0, result.output
    assert "model.pkl" in result.stdout and "100.0%" in result.stdout
    resolve.assert_not_called()
    connect.assert_not_called()
