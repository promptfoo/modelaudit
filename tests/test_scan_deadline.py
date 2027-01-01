"""The final aggregate cannot certify coverage after its deadline."""

import json
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from modelaudit.cli import cli
from modelaudit.models import create_initial_audit_result


def test_expired_deadline_is_idempotent() -> None:
    result = create_initial_audit_result()
    result.enforce_deadline(time.monotonic() + 60)
    assert not result.issues
    for _ in range(2):
        result.enforce_deadline(time.monotonic() - 1)
    assert not result.success and result.has_errors
    assert [i.details["scan_outcome_reason"] for i in result.issues] == ["scan_timeout"]


def test_directory_passes_deadline_to_file(tmp_path: Path) -> None:
    from typing import Any

    from modelaudit.core import scan_file, scan_model_directory_or_file
    from modelaudit.scanner_results import SCAN_DEADLINE, ScanResult

    (tmp_path / "model.pkl").write_bytes(b"N.")
    observed: list[float] = []

    def child(path: str, config: dict[str, Any]) -> ScanResult:
        observed.append(SCAN_DEADLINE.get())
        return scan_file(path, config=config)

    with patch("modelaudit.core.scan_file", child):
        scan_model_directory_or_file(str(tmp_path), timeout=60, cache_enabled=False)
    assert observed and max(observed) <= time.monotonic() + 60
    assert SCAN_DEADLINE.get() == float("inf")


def test_cli_deadline_covers_result_finalization(tmp_path: Path) -> None:
    path = tmp_path / "control.pkl"
    path.write_bytes(b"N.")
    # Advance only the finalizer's clock. File detection still gets its normal budget.
    with patch("modelaudit.models.time", wraps=time) as clock:
        clock.monotonic.return_value = time.monotonic() + 120
        result = CliRunner().invoke(cli, ["scan", str(path), "--format", "json", "--no-cache", "--timeout", "60"])
    assert result.exit_code == 2
    output = json.loads(result.stdout)
    assert not output["success"]
    assert any(i["details"].get("scan_outcome_reason") == "scan_timeout" for i in output["issues"])


def test_buffered_stream_deadline_survives_delegation() -> None:
    import io

    from modelaudit.scanners.pickle_scanner import PickleScanner

    scanner = PickleScanner(config={"timeout": 1})

    class Delayed(io.BytesIO):
        def seekable(self) -> bool:
            return False

        def read(self, size: int | None = -1) -> bytes:
            scanner._pickle_deadline = time.monotonic() - 1
            return super().read(size)

    result = scanner.scan_stream(Delayed(b"N."), 2, "control.pkl")
    assert not result.success
    assert "scan_timeout" in result.metadata["scan_outcome_reasons"]


def test_streaming_deadline_includes_finalization(tmp_path: Path) -> None:
    from modelaudit.core import scan_model_streaming

    path = tmp_path / "control.pkl"
    path.write_bytes(b"N.")
    with patch("modelaudit.models.time", wraps=time) as clock:
        clock.monotonic.return_value = time.monotonic() + 120
        result = scan_model_streaming(iter([(path, False)]), timeout=60, delete_after_scan=False, cache_enabled=False)
    assert not result.success and result.content_hash is None
    assert any(i.details.get("scan_outcome_reason") == "scan_timeout" for i in result.issues)


def test_expired_pickle_detector_cannot_start_another_zip_budget(tmp_path: Path) -> None:
    import zipfile

    from modelaudit.scanners.pickle_scanner import PickleScanner

    path = tmp_path / "control.pt"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("archive/version", "3")
        z.writestr("archive/data.pkl", b"}.")
    scanner = PickleScanner()
    detect = scanner._is_zip_backed_pytorch_container

    def slow_detection(path: str) -> bool:
        scanner._pickle_deadline = time.monotonic() - 1
        return detect(path)

    assert scanner.scan(str(path)).success
    with patch.object(scanner, "_is_zip_backed_pytorch_container", slow_detection):
        result = scanner.scan(str(path))
    assert not result.success
    assert "scan_timeout" in result.metadata["scan_outcome_reasons"]


def test_late_zip_finalization_preserves_findings(tmp_path: Path) -> None:
    import zipfile

    from modelaudit.scanners.pickle_scanner import PickleScanner
    from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner

    path = tmp_path / "flagged.pt"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("archive/version", "3")
        z.writestr("archive/data.pkl", b"cposix\nsystem\n)R.")
    for scanner in (PyTorchZipScanner(), PickleScanner()):
        with patch("modelaudit.scanner_results.time", wraps=time) as clock:
            clock.monotonic.return_value = time.monotonic() + 7200
            result = scanner.scan(str(path))
        assert not result.success
        assert "scan_timeout" in result.metadata["scan_outcome_reasons"]
        assert any("system" in issue.message for issue in result.issues)


def test_public_file_budget_includes_routing_and_cache(tmp_path: Path) -> None:
    from modelaudit import core
    from modelaudit.scanner_results import SCAN_DEADLINE, ScanResult

    token = SCAN_DEADLINE.set(time.monotonic() - 1)
    try:
        with patch.object(core, "_cached_scan_file", return_value=ScanResult(scanner_name="pickle")):
            result = core.scan_file(str(tmp_path / "test.pkl"))
        assert not result.success
        assert "scan_timeout" in result.metadata["scan_outcome_reasons"]
    finally:
        SCAN_DEADLINE.reset(token)


def test_member_does_not_restart_deadline() -> None:
    from modelaudit.scanner_results import SCAN_DEADLINE
    from modelaudit.scanners.pickle_scanner import PickleScanner

    scanner = PickleScanner()
    deadline = time.monotonic() + 5
    token = SCAN_DEADLINE.set(deadline)
    try:
        scanner._prepare_scan_context("data.pkl")
        assert scanner._pickle_deadline <= deadline
    finally:
        SCAN_DEADLINE.reset(token)


def test_cli_shared_deadline_keeps_prior_findings(tmp_path: Path) -> None:
    paths = [tmp_path / f"{i}.pkl" for i in range(3)]
    paths[0].write_bytes(b"cbuiltins\neval\n(V6*7\ntR.")
    for path in paths[1:]:
        path.write_bytes(b"N.")
    start = time.monotonic()
    with patch("modelaudit.cli.time", wraps=time) as clock, patch("modelaudit.models.time", clock):
        times = iter((start, start))
        clock.monotonic.side_effect = lambda: next(times, start + 61)
        result = CliRunner().invoke(
            cli, ["scan", *map(str, paths), "--format", "json", "--no-cache", "--timeout", "60"]
        )
    assert result.exit_code != 0
    output = json.loads(result.stdout)
    assert not output["success"]
    assert any("eval" in i["message"] for i in output["issues"])
    assert any(i["details"].get("skipped_inputs") == 2 for i in output["issues"])


def test_stream_provider_cannot_reset_active_deadline() -> None:
    import io

    from modelaudit.scanners.pickle_scanner import PickleScanner

    scanner = PickleScanner(config={"timeout": 1})
    start = time.monotonic()
    with (
        patch("modelaudit.scanners.pickle_scanner.time", wraps=time) as clock,
        patch("modelaudit.scanner_results.time", clock),
    ):
        clock.monotonic.return_value = start

        class Nested(io.BytesIO):
            def seekable(self) -> bool:
                clock.monotonic.return_value = start + 2
                nested = scanner.scan_stream(io.BytesIO(b"N."), 2, "nested.pkl")
                assert not nested.success
                return True

        result = scanner.scan_stream(Nested(b"N."), 2, "outer.pkl")
    assert not result.success
    assert "scan_timeout" in result.metadata["scan_outcome_reasons"]
    assert scanner.scan_stream(io.BytesIO(b"N."), 2, "control.pkl").success


def test_streaming_passes_absolute_deadline_to_child(tmp_path: Path) -> None:
    from collections.abc import Iterator
    from typing import Any

    from modelaudit.core import scan_file, scan_model_streaming
    from modelaudit.scanner_results import SCAN_DEADLINE, ScanResult

    first, second = tmp_path / "first.pkl", tmp_path / "second.pkl"
    first.write_bytes(b"I1\n.")
    second.write_bytes(b"I2\n.")
    observed: list[tuple[float, int]] = []

    def child(path: str, config: dict[str, Any]) -> ScanResult:
        observed.append((SCAN_DEADLINE.get(), config["timeout"]))
        return scan_file(path, config=config)

    def paths() -> Iterator[tuple[Path, bool]]:
        yield first, False
        clock.return_value += 1.75
        yield second, False

    with patch("time.monotonic", return_value=123.1) as clock, patch("modelaudit.core.scan_file", child):
        result = scan_model_streaming(paths(), timeout=137, delete_after_scan=False, cache_enabled=False)
    assert result.success
    assert observed == [(260.1, 137), (260.1, 136)]
    assert SCAN_DEADLINE.get() == float("inf")


def test_cli_time_spent_in_discovery_counts(tmp_path: Path) -> None:
    from modelaudit.cli import _format_scan_output

    path = tmp_path / "clean.pkl"
    path.write_bytes(b"N.")
    start = time.monotonic()
    with patch("modelaudit.cli.time", wraps=time) as clock, patch("modelaudit.models.time", clock):
        clock.monotonic.return_value = start

        def resolve(paths: tuple[str, ...]) -> list[str]:
            clock.monotonic.return_value += 61
            return list(paths)

        with (
            patch("modelaudit.cli._resolve_scan_paths", resolve),
            patch("modelaudit.cli._format_scan_output", wraps=_format_scan_output) as render,
        ):
            result = CliRunner().invoke(cli, ["scan", str(path), "--format", "json", "--timeout", "60"])
    assert result.exit_code == 2
    assert json.loads(result.stdout)["incomplete_coverage"]
    assert render.call_count == 1
    assert any(i["details"].get("skipped_inputs") == 1 for i in json.loads(result.stdout)["issues"])


def test_expiry_during_output_preparation_invalidates_the_rendered_report(tmp_path: Path) -> None:
    from typing import Any

    from modelaudit.cli import _format_scan_output

    path = tmp_path / "sample.pkl"
    for payload in (b"N.", b"cbuiltins\neval\n(V6*7\ntR."):
        path.write_bytes(payload)
        with patch("modelaudit.cli.time", wraps=time) as clock, patch("modelaudit.models.time", clock):
            clock.monotonic.return_value = time.monotonic()

            def render(*args: Any, **kwargs: Any) -> str:
                output = _format_scan_output(*args, **kwargs)
                clock.monotonic.return_value += 61
                return output

            with patch("modelaudit.cli._format_scan_output", render):
                result = CliRunner().invoke(
                    cli, ["scan", str(path), "--no-cache", "--format", "json", "--timeout", "60"]
                )
        assert result.exit_code != 0
        output = json.loads(result.stdout)
        assert output["incomplete_coverage"] and not output["success"]
        assert any("eval" in issue["message"] for issue in output["issues"]) == (b"eval" in payload)


def test_slow_stream_preserves_completed_finding_and_never_pulls_again(tmp_path: Path) -> None:
    from collections.abc import Iterator

    from modelaudit.core import scan_model_streaming
    from modelaudit.scanner_results import IssueSeverity, ScanResult

    seen = []
    child = ScanResult(scanner_name="pickle")
    child.add_issue("prior critical finding", severity=IssueSeverity.CRITICAL)
    child.bytes_scanned = 15
    child.finish(success=True)
    with patch("modelaudit.core.time", wraps=time) as clock, patch("modelaudit.models.time", clock):
        clock.monotonic.return_value = time.monotonic()
        clock.time.return_value = time.time()

        def provider() -> Iterator[tuple[Path, bool, ScanResult]]:
            clock.monotonic.return_value += 61
            clock.time.return_value += 61
            yield tmp_path / "first.pkl", False, child
            seen.append("unexpected second fetch")

        result = scan_model_streaming(provider(), timeout=60, delete_after_scan=False, cache_enabled=False)
    assert not seen
    assert not result.success and result.files_scanned == 1 and result.bytes_scanned == 15
    assert any(issue.message == "prior critical finding" for issue in result.issues)
    assert any(issue.details.get("scan_outcome_reason") == "scan_timeout" for issue in result.issues)


def test_late_cache_miss_does_not_publish_a_success(tmp_path: Path) -> None:
    from modelaudit.cache.optimized_config import CacheConfiguration
    from modelaudit.scanner_results import SCAN_DEADLINE, ScanResult
    from modelaudit.utils.helpers.cache_decorator import _lookup_or_scan

    artifact = tmp_path / "late.pkl"
    artifact.write_bytes(b"\x80\x04N.")
    config = CacheConfiguration({"cache_enabled": True, "cache_dir": str(tmp_path / "cache")})
    calls = 0

    def complete() -> ScanResult:
        nonlocal calls
        calls += 1
        r = ScanResult(scanner_name="pickle")
        r.finish(success=True)
        return r

    token = SCAN_DEADLINE.set(time.monotonic() - 1)
    try:
        _lookup_or_scan(str(artifact), config, complete)
    finally:
        SCAN_DEADLINE.reset(token)
    _lookup_or_scan(str(artifact), config, complete)
    _lookup_or_scan(str(artifact), config, complete)
    assert calls == 2


def test_zero_budget_does_not_start_stream() -> None:
    from collections.abc import Iterator

    from modelaudit.core import scan_model_streaming

    pulls = []

    def files() -> Iterator[tuple[Path, bool]]:
        pulls.append(True)
        yield Path("unexpected-input.pkl"), False

    result = scan_model_streaming(file_generator=files(), timeout=0)
    assert not pulls
    assert not result.success and result.has_errors


def test_hash_uses_monotonic_deadline(tmp_path: Path) -> None:
    import hashlib

    from modelaudit.core import _calculate_file_hash

    path = tmp_path / "model.bin"
    path.write_bytes(b"sample")
    with patch("modelaudit.core.time", wraps=time) as clock:
        clock.time.return_value = 2**32
        clock.monotonic.return_value = 11
        assert _calculate_file_hash(str(path), deadline=12) == hashlib.sha256(b"sample").hexdigest()
        with pytest.raises(TimeoutError, match="File hashing timed out"):
            _calculate_file_hash(str(path), deadline=11)
        clock.time.assert_not_called()
