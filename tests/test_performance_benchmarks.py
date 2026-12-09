import gc
import logging
import os
import statistics
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pytest

from modelaudit.core import scan_model_directory_or_file
from modelaudit.models import ModelAuditResultModel
from modelaudit.scanner_results import IssueSeverity

_ASSETS = Path(__file__).parent / "assets"
_IS_CI = bool(os.getenv("CI") or os.getenv("GITHUB_ACTIONS"))
_SHARED_RUNNER = _IS_CI or bool(os.getenv("PYTEST_XDIST_WORKER") or os.getenv("PYTEST_XDIST_WORKER_COUNT"))


def _timed_directory_scan(path: Path, cache: Path) -> tuple[float, ModelAuditResultModel]:
    started = time.perf_counter()
    result = scan_model_directory_or_file(str(path), cache_dir=str(cache))
    elapsed = time.perf_counter() - started

    assert not result.has_errors
    # Skipping an expensive family should never look like a throughput improvement.
    samples = _ASSETS / "samples"
    expected = {
        samples / "archives/path_traversal.zip",
        samples / "jinja2/standalone/benign_chat.j2",
        samples / "keras/malicious_lambda.h5",
        samples / "manifests/safe_config.json",
        samples / "pickles/safe_large_model.pkl",
        samples / "pipeline.skops",
        samples / "pytorch/malicious_eval.pt",
        samples / "safetensors/malicious_import.safetensors",
        samples / "sentencepiece/custom_unknown_disabled_specials.model",
        samples / "tensorflow/malicious_pyfunc/saved_model.pb",
    }
    if path == _ASSETS:
        expected.update(
            {
                _ASSETS / "exploits/exploit9_manual_construction.pkl",
                _ASSETS / "exploits/exploit_ultimate_50pct.pkl",
                _ASSETS / "scenarios/license_scenarios/agpl_component/agpl_model.pkl",
                _ASSETS / "scenarios/license_scenarios/unlicensed_dataset/embeddings.npy",
            }
        )
    assert expected <= {Path(asset.path) for asset in result.assets}
    assert result.files_scanned >= len(expected)
    assert any(
        issue.rule_code == "S201"
        and issue.severity == IssueSeverity.CRITICAL
        and "malicious_system_call.pkl" in (issue.location or "")
        and issue.details.get("associated_global") == "posix.system"
        for issue in result.issues
    )
    return elapsed, result


def _report(result: ModelAuditResultModel) -> dict[str, object]:
    # Sandbox deadline notices can vary under load. Security findings must be stable.
    findings = Counter(
        (issue.location, issue.rule_code, issue.severity, issue.details.get("associated_global"))
        for issue in result.issues
        if issue.severity in (IssueSeverity.WARNING, IssueSeverity.CRITICAL)
    )
    return {
        "files": result.files_scanned,
        "bytes": result.bytes_scanned,
        "success": result.success,
        "findings": findings,
    }


@pytest.mark.performance
class TestPerformanceBenchmarks:
    @pytest.fixture(autouse=True)
    def suppress_expected_scanner_findings(self, caplog: pytest.LogCaptureFixture) -> None:
        """Keep adversarial fixture findings out of benchmark timing."""
        caplog.set_level(logging.CRITICAL + 1, logger="modelaudit.scanners")

    def test_directory_scanning_performance(self, tmp_path: Path) -> None:
        """Measure file and byte throughput across models, archives, datasets and license scenarios."""
        cache = tmp_path / "cache"

        duration, first = _timed_directory_scan(_ASSETS, cache)
        durations = [duration]
        for _ in range(1 if _IS_CI else 2):
            duration, result = _timed_directory_scan(_ASSETS, cache)
            assert _report(result) == _report(first)
            durations.append(duration)

        mean = statistics.mean(durations)
        multiplier = 3.0 if _SHARED_RUNNER else 1.0
        assert mean < 30.0 * multiplier
        assert first.files_scanned / mean >= 1.0 / multiplier
        assert first.bytes_scanned / mean >= 1024 / multiplier

    def test_memory_usage_stability(self) -> None:
        """Test that memory usage remains stable after scanner initialization."""
        psutil = pytest.importorskip("psutil")
        process = psutil.Process(os.getpid())

        def scan() -> dict[str, object]:
            result = scan_model_directory_or_file(str(_ASSETS), cache_enabled=False)
            assert result.files_scanned > 0
            assert not result.has_errors
            return _report(result)

        # Release each scan result before measuring retained memory.
        expected = scan()
        gc.collect()
        initial_memory = process.memory_info().rss / 1024 / 1024

        for _ in range(5):
            assert scan() == expected

        gc.collect()
        final_memory = process.memory_info().rss / 1024 / 1024  # MB
        memory_growth = final_memory - initial_memory

        assert memory_growth < 50, f"Memory growth {memory_growth:.2f}MB too high"

    def test_concurrent_performance(self, tmp_path: Path) -> None:
        """Concurrent readers of the same models and cache should agree with a sequential scan."""
        cache = tmp_path / "cache"
        timeout = 300 if _SHARED_RUNNER else 60
        with ThreadPoolExecutor(max_workers=3) as pool:
            futures = [pool.submit(_timed_directory_scan, _ASSETS, cache) for _ in range(3)]
            concurrent = [future.result() for future in as_completed(futures, timeout=timeout)]

        sequential, expected = _timed_directory_scan(_ASSETS, cache)
        for _, result in concurrent:
            assert _report(result) == _report(expected)
        if _IS_CI:
            assert statistics.mean(duration for duration, _ in concurrent) / sequential < 15.0

    def test_large_file_handling(self, tmp_path: Path) -> None:
        """A GLOBAL beyond a one-MiB BINBYTES value must still reach the pickle scanner."""
        blob = b"A" * (1024 * 1024)
        payload = b"\x80\x03B" + len(blob).to_bytes(4, "little") + blob + b"0cos\nsystem\n."
        model = tmp_path / "late_global.pkl"
        model.write_bytes(payload)

        started = time.perf_counter()
        result = scan_model_directory_or_file(str(model), cache_enabled=False)
        duration = time.perf_counter() - started

        assert not result.has_errors
        assert result.success
        assert result.bytes_scanned == len(payload)
        assert any(
            issue.severity == IssueSeverity.CRITICAL
            and issue.rule_code == "S206"
            and issue.details.get("associated_global") == "os.system"
            and issue.details.get("opcode") == "GLOBAL"
            for issue in result.issues
        )
        assert duration < 10.0
        assert result.bytes_scanned / duration > 100 * 1024

    @pytest.mark.slow
    def test_stress_performance(self, tmp_path: Path) -> None:
        """Check verdict stability and slowdown across repeated scans of the model samples."""
        samples = _ASSETS / "samples"
        cache = tmp_path / "cache"
        _, first = _timed_directory_scan(samples, cache)
        for _ in range(2):
            _, result = _timed_directory_scan(samples, cache)
            assert _report(result) == _report(first)

        durations = []
        for _ in range(10 if _IS_CI else 20):
            elapsed, result = _timed_directory_scan(samples, cache)
            assert _report(result) == _report(first)
            durations.append(elapsed)

        q1, _, q3 = statistics.quantiles(durations, n=4)
        margin = 1.5 * (q3 - q1)
        filtered = [duration for duration in durations if q1 - margin <= duration <= q3 + margin]
        if len(filtered) >= 10:
            durations = filtered

        midpoint = len(durations) // 2
        previous = statistics.mean(durations[:midpoint])
        later = statistics.mean(durations[midpoint:])
        assert (later - previous) / previous < 0.3
        if _IS_CI:
            assert statistics.stdev(durations) / statistics.mean(durations) < 2.5
