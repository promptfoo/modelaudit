import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from modelaudit.progress import (
    ConsoleProgressReporter,
    FileProgressReporter,
    ProgressPhase,
    ProgressStats,
    ProgressTracker,
    SimpleConsoleReporter,
)
from modelaudit.progress.hooks import CustomFunctionHook, ProgressHookManager
from modelaudit.progress.multi_phase import MultiPhaseProgressTracker
from modelaudit.scanner_results import ScanResult
from modelaudit.scanners.pickle_scanner import PickleScanner


def test_phase_transitions_preserve_totals_and_reset_weighted_progress() -> None:
    weights = {ProgressPhase.LOADING: 0.3, ProgressPhase.ANALYZING: 0.6, ProgressPhase.FINALIZING: 0.1}
    tracker = MultiPhaseProgressTracker(list(weights), phase_weights=weights, total_bytes=1000)
    first = tracker.get_current_phase_stats()
    assert first and first.phase == ProgressPhase.LOADING and not first.is_complete
    tracker.update_bytes(500)
    assert tracker.get_overall_progress() == pytest.approx(15)
    tracker.update_bytes(1000)
    tracker.update_items(1)

    assert tracker.next_phase("Starting analysis")
    loading = tracker.get_phase_stats()[ProgressPhase.LOADING]
    assert loading.is_complete and loading.end_time is not None
    assert (loading.bytes_processed, loading.items_processed) == (1000, 1)
    current = tracker.get_stats()
    assert (current.current_phase, current.status_message) == (ProgressPhase.ANALYZING, "Starting analysis")
    assert current.bytes_processed == current.items_processed == 0
    assert tracker.get_overall_progress() == pytest.approx(30)
    tracker.update_bytes(500)
    assert tracker.get_overall_progress() == pytest.approx(60)
    assert tracker.next_phase()
    assert tracker.get_stats().current_phase == ProgressPhase.FINALIZING
    assert not tracker.next_phase()
    assert tracker.get_overall_progress() == pytest.approx(100)


def test_phase_progress_uses_items_until_byte_total_is_known() -> None:
    tracker = MultiPhaseProgressTracker([ProgressPhase.LOADING, ProgressPhase.ANALYZING], total_items=2)
    tracker.update_items(1)
    assert tracker.get_overall_progress() == pytest.approx(25)
    tracker.set_totals(total_bytes=100)
    tracker.update_bytes(80)
    assert tracker.get_overall_progress() == pytest.approx(40)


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


def test_file_reporter_writes_structured_progress(tmp_path: Path) -> None:
    path = tmp_path / "progress.log"
    path.write_text("stale log", encoding="utf-8")
    reporter = FileProgressReporter(str(path), append_mode=False)
    stats = ProgressStats(total_bytes=1000, bytes_processed=500, current_phase=ProgressPhase.ANALYZING)
    reporter.report_progress(stats)
    reporter.report_completion(stats)
    reporter.close()
    header, progress, completion, footer = map(json.loads, path.read_text(encoding="utf-8").splitlines())
    assert [header["type"], progress["type"], completion["type"]] == ["header", "progress", "completion"]
    assert footer["type"] == "footer"
    assert progress["bytes"]["percentage"] == 50
    assert completion["bytes_processed"] == 500
    assert completion["final_phase"] == "analyzing"


def test_file_reporter_closes_after_footer_error(tmp_path: Path) -> None:
    reporter = FileProgressReporter(str(tmp_path / "progress.log"))
    handle = reporter._file
    assert handle is not None
    with (
        patch.object(reporter, "_write_json", side_effect=OSError("disk full")),
        pytest.raises(OSError, match="disk full"),
    ):
        reporter.close()
    assert handle.closed
    reporter.close()


def test_hook_manager_dispatches_to_enabled_hooks() -> None:
    manager = ProgressHookManager()
    stats = ProgressStats(bytes_processed=3)
    events = []
    hook = CustomFunctionHook(
        "scan",
        on_start_func=lambda s: events.append(("start", s.bytes_processed)),
        on_progress_func=lambda s: events.append(("progress", s.bytes_processed)),
        on_complete_func=lambda s: events.append(("complete", s.bytes_processed)),
        on_error_func=lambda error, s: events.append((str(error), s.bytes_processed)),
    )
    other: list[ProgressStats] = []
    manager.add_hook(hook)
    manager.add_hook(CustomFunctionHook("other", on_progress_func=other.append))
    assert manager.get_hook("scan") is hook
    assert not manager.disable_hook("missing") and not manager.enable_hook("missing")
    manager.trigger_start(stats)
    manager.trigger_progress(stats)
    assert manager.disable_hook("scan")
    manager.trigger_progress(stats)
    assert events == [("start", 3), ("progress", 3)]
    assert other == [stats, stats]
    assert manager.remove_hook("other")
    assert manager.get_hook("other") is None
    assert manager.enable_hook("scan")
    manager.trigger_progress(stats)
    manager.trigger_complete(stats)
    manager.trigger_error(OSError("disk"), stats)
    assert events[2:] == [("progress", 3), ("complete", 3), ("disk", 3)]
    assert len(other) == 2
    manager.clear_hooks()
    assert manager.list_hooks() == []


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
    log = tmp_path / "events.jsonl"
    reporter = FileProgressReporter(str(log), update_interval=0)
    scanner = ReportingScanner(config={"enable_progress": True})
    scanner.add_progress_reporter(reporter)
    assert scanner.scan_with_progress(str(model)).success

    def fail(path: str) -> ScanResult:
        raise OSError("interrupted read")

    monkeypatch.setattr(scanner, "scan", fail)
    with pytest.raises(OSError, match="interrupted read"):
        scanner.scan_with_progress(str(model))
    reporter.close()
    events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert any(e["type"] == "phase_change" and e["new_phase"] == "loading" for e in events)
    assert any(e["type"] == "progress" and e["bytes"]["total"] == model.stat().st_size for e in events)
    [complete, error] = [e for e in events if e["type"] in {"completion", "error"}]
    assert complete["type"] == "completion" and complete["bytes_processed"] == model.stat().st_size
    assert error["type"] == "error" and error["error_message"] == "interrupted read"
