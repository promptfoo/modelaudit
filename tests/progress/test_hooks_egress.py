"""Built-in progress reporting must remain local."""

from unittest.mock import patch

import pytest

from modelaudit.progress import ConsoleProgressReporter, ProgressPhase, ProgressTracker, SimpleConsoleReporter


def test_console_progress_never_contacts_external_hosts(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Legacy hook configuration must not enable outbound notifications.
    for key in ("ALLOWED_HOSTS", "WEBHOOK_ALLOWED_HOSTS", "SMTP_ALLOWED_HOSTS"):
        monkeypatch.setenv(f"MODELAUDIT_PROGRESS_{key}", "notify.example.org")

    with patch("socket.getaddrinfo") as resolve, patch("socket.socket.connect") as connect:
        tracker = ProgressTracker(
            total_bytes=10,
            reporters=[ConsoleProgressReporter(), SimpleConsoleReporter()],
            update_interval=0,
        )
        tracker.set_phase(ProgressPhase.ANALYZING)
        tracker.update_bytes(5, "model.pkl")
        tracker.complete()
        tracker.report_error(ValueError("truncated"))

    output = capsys.readouterr().out
    assert "model.pkl" in output and "50.0%" in output
    assert "truncated" in output and "Scan completed" in output
    resolve.assert_not_called()
    connect.assert_not_called()
