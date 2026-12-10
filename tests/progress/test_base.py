from unittest.mock import MagicMock, patch

import pytest

from modelaudit.progress import ProgressPhase, ProgressStats, ProgressTracker, SimpleConsoleReporter


class TestProgressStats:
    @pytest.mark.parametrize("counter", ["bytes", "items"])
    @pytest.mark.parametrize(
        ("processed", "total", "expected"),
        [(0, 0, 0.0), (25, 100, 25.0), (50, 100, 50.0), (150, 100, 100.0)],
        ids=["zero-total", "quarter", "half", "capped"],
    )
    def test_percentage(self, counter: str, processed: int, total: int, expected: float) -> None:
        """Test percentages for empty, partially processed and exceeded totals."""
        stats = ProgressStats()
        setattr(stats, f"{counter}_processed", processed)
        setattr(stats, f"total_{counter}", total)
        assert getattr(stats, f"{counter}_percentage") == expected

    @pytest.mark.parametrize(
        ("size", "expected"),
        [(500, "500.0 B"), (1536, "1.5 KB"), (2048 * 1024, "2.0 MB"), (3 * 1024**3, "3.0 GB")],
        ids=["bytes", "kilobytes", "megabytes", "gigabytes"],
    )
    def test_format_bytes(self, size: int, expected: str) -> None:
        assert ProgressStats().format_bytes(size) == expected

    @pytest.mark.parametrize(
        ("seconds", "expected"),
        [(30, "30.0s"), (90, "1m 30s"), (3661, "1h 1m")],
        ids=["seconds", "minutes", "hours"],
    )
    def test_format_time(self, seconds: int, expected: str) -> None:
        assert ProgressStats().format_time(seconds) == expected

    def test_speed_and_eta_use_elapsed_time(self) -> None:
        with patch("time.time", return_value=100.0) as clock:
            stats = ProgressStats(start_time=100.0, total_bytes=2000, bytes_processed=500, items_processed=5)
            assert stats.bytes_per_second == stats.estimated_time_remaining == 0
            clock.return_value = 105.0
            stats.update_performance_metrics()
            assert stats.elapsed_time == 5
            assert stats.bytes_per_second == 100
            assert stats.items_per_second == 1
            assert stats.estimated_time_remaining == 15


def test_reporter_throttles_until_next_interval() -> None:
    with patch("time.time", return_value=100.0) as clock:
        reporter = SimpleConsoleReporter(update_interval=1)
        assert reporter.should_update()
        assert not reporter.should_update()
        clock.return_value = 101.0
        assert reporter.should_update()
        immediate = SimpleConsoleReporter(update_interval=0)
        assert immediate.should_update() and immediate.should_update()


class TestProgressTracker:
    def test_callbacks_receive_updates_and_snapshots_are_independent(self) -> None:
        tracker = ProgressTracker(total_bytes=1000, total_items=10, update_interval=0)
        initial = tracker.get_stats()
        observed = []
        tracker.add_callback(lambda stats: observed.append((stats.bytes_processed, stats.items_processed)))
        tracker.force_update()
        tracker.update_bytes(100, "file.pkl")
        tracker.increment_bytes(200)
        tracker.update_items(3, "layer")
        tracker.increment_items(2)
        assert observed == [(0, 0), (100, 0), (300, 0), (300, 3), (300, 5)]
        assert initial.bytes_processed == initial.items_processed == 0
        assert initial.current_phase is ProgressPhase.INITIALIZING

        tracker.set_totals(total_bytes=600)
        tracker.set_status("Reading")
        current = tracker.get_stats()
        assert current.bytes_percentage == current.items_percentage == 50
        assert current.current_item == "layer"
        assert current.status_message == "Reading"
        tracker.set_totals(total_items=5)
        assert tracker.get_stats().items_percentage == 100
        assert current.items_percentage == 50

    @pytest.mark.parametrize(
        ("reporter_method", "tracker_method", "args", "message"),
        [
            ("report_progress", "force_update", (), "Reporter failed"),
            ("report_phase_change", "set_phase", (ProgressPhase.ANALYZING,), "Phase change failed"),
            ("report_completion", "complete", (), "Completion failed"),
            ("report_error", "report_error", (ValueError("Original error"),), "Error reporting failed"),
        ],
        ids=["progress", "phase-change", "completion", "error-reporting"],
    )
    def test_reporter_exception_handling(
        self,
        reporter_method: str,
        tracker_method: str,
        args: tuple[object, ...],
        message: str,
        caplog: pytest.LogCaptureFixture,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Test each reporter failure is reached and logged without crashing the tracker."""
        caplog.set_level("WARNING", logger="modelaudit.progress")
        reporter = SimpleConsoleReporter(update_interval=0)
        tracker = ProgressTracker(reporters=[reporter], update_interval=0)
        healthy = SimpleConsoleReporter(update_interval=0)
        tracker.add_reporter(healthy)
        with patch.object(reporter, reporter_method, side_effect=RuntimeError(message)) as failing_method:
            getattr(tracker, tracker_method)(*args)
        failing_method.assert_called_once()
        assert message in caplog.text
        assert capsys.readouterr().out

    def test_callback_exception_handling(self, caplog: pytest.LogCaptureFixture) -> None:
        """Test that callback exceptions don't crash tracker."""
        caplog.set_level("WARNING", logger="modelaudit.progress")
        callback = MagicMock(side_effect=RuntimeError("Callback failed"))
        tracker = ProgressTracker(update_interval=0)
        tracker.add_callback(callback)
        tracker.force_update()
        callback.assert_called_once_with(tracker.stats)
        assert "Callback failed" in caplog.text
