from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from modelaudit.progress import (
    ConsoleProgressReporter,
    ProgressPhase,
    ProgressReporter,
    ProgressStats,
    ProgressTracker,
    SimpleConsoleReporter,
)
from modelaudit.scanner_results import ScanResult
from modelaudit.scanners.pickle_scanner import PickleScanner


def test_noninteractive_console_reports_both_counters(capsys: pytest.CaptureFixture[str]) -> None:
    stats = ProgressStats(total_bytes=1000, bytes_processed=500, total_items=4, items_processed=1)
    stats.current_phase = ProgressPhase.ANALYZING
    stats.current_item = "model.pkl"
    stats.status_message = "Reading"
    for reporter in (ConsoleProgressReporter(), SimpleConsoleReporter()):
        reporter.report_phase_change(ProgressPhase.LOADING, ProgressPhase.ANALYZING)
        reporter.report_progress(stats)
        reporter.report_completion(stats)
        reporter.report_error(ValueError("truncated file"), stats)
        output = capsys.readouterr().out
        assert "model.pkl" in output and "Reading" in output and "50.0%" in output
        assert "Scan completed" in output and "truncated file" in output
        if isinstance(reporter, ConsoleProgressReporter):
            assert "25.0%" in output


def test_console_bars_clamp_each_counter_and_show_distinct_rates() -> None:
    stats = ProgressStats(total_bytes=512, total_items=3, bytes_processed=600, items_processed=8)
    stats.bytes_per_second, stats.items_per_second = 2048, 4
    byte_bar, item_bar = MagicMock(), MagicMock()
    with (
        patch("modelaudit.progress.console.TQDM_AVAILABLE", True),
        patch("modelaudit.progress.console.tqdm", side_effect=[byte_bar, item_bar], create=True),
    ):
        reporter = ConsoleProgressReporter(disable_on_non_tty=False, show_eta=False)
        reporter.report_progress(stats)
        reporter.cleanup()
    assert (byte_bar.n, item_bar.n) == (512, 3)
    byte_bar.set_postfix.assert_called_once_with({"Speed": "2.0 KB/s"})
    item_bar.set_postfix.assert_called_once_with({"Speed": "4.0/s"})
    for bar in (byte_bar, item_bar):
        bar.refresh.assert_called_once()
        bar.close.assert_called_once()


def test_manual_tracker_still_accepts_observers_when_automatic_progress_is_off() -> None:
    scanner = PickleScanner(config={"enable_progress": False})
    updates: list[ProgressStats] = []
    scanner.add_progress_callback(updates.append)
    assert scanner.progress_tracker is None

    tracker = ProgressTracker(update_interval=0)
    scanner.progress_tracker = tracker
    scanner.add_progress_callback(updates.append)
    scanner._increment_progress_items()
    assert updates == [tracker.stats] and tracker.stats.items_processed == 1


@pytest.mark.integration
def test_scan_progress_delivers_completion_or_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class ReportingScanner(PickleScanner):
        def scan(self, path: str) -> ScanResult:
            self._set_progress_phase(ProgressPhase.LOADING)
            result = super().scan(path)
            self._update_progress_bytes(result.bytes_scanned)
            return result

    model = tmp_path / "model.pkl"
    model.write_bytes(b"\x80\x02N.")
    reporter = MagicMock(spec=ProgressReporter)
    scanner = ReportingScanner(config={"enable_progress": True})
    scanner.add_progress_reporter(reporter)
    assert scanner.scan_with_progress(str(model)).success

    def fail(path: str) -> ScanResult:
        raise OSError("interrupted read")

    monkeypatch.setattr(scanner, "scan", fail)
    with pytest.raises(OSError, match="interrupted read"):
        scanner.scan_with_progress(str(model))
    reporter.report_phase_change.assert_any_call(ProgressPhase.INITIALIZING, ProgressPhase.LOADING)
    assert reporter.report_progress.call_args.args[0].total_bytes == model.stat().st_size
    reporter.report_completion.assert_called_once()
    assert reporter.report_completion.call_args.args[0].bytes_processed == model.stat().st_size
    reporter.report_error.assert_called_once()
    assert str(reporter.report_error.call_args.args[0]) == "interrupted read"
