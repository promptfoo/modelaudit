from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

_SINGLE = "tests/benchmarks/test_scan_benchmarks.py::test_scan_single_checkpoint_before_load"
_RELEASE = "tests/benchmarks/test_scan_benchmarks.py::test_scan_release_candidate_repository"
_DUPLICATE = "tests/benchmarks/test_scan_benchmarks.py::test_scan_duplicate_registry_snapshot"


def _benchmark_entry(name: str, median: float, mean: float, **metadata: object) -> dict[str, object]:
    short_name = name.split("::")[-1]
    return {
        "name": short_name,
        "fullname": name,
        "extra_info": {"workload": "single-checkpoint-preflight", "path": short_name, **metadata},
        "stats": {"mean": mean, "median": median, "rounds": 5},
    }


def _run_benchmark_report(
    tmp_path: Path,
    current: list[dict[str, object]],
    baseline: list[dict[str, object]] | None,
    *options: str,
) -> subprocess.CompletedProcess[str]:
    script = Path(__file__).resolve().parents[1] / "scripts" / "benchmark_report.py"
    args = [sys.executable, str(script)]
    for label, records in (("current", current), ("baseline", baseline)):
        if records is not None:
            path = tmp_path / f"{label}.json"
            path.write_text(json.dumps({"benchmarks": records}), encoding="utf-8")
            args.extend([f"--{label}", str(path)])
    return subprocess.run([*args, *options], capture_output=True, text=True, check=False)


def test_benchmark_report_summary_only(tmp_path: Path) -> None:
    summary_file = tmp_path / "summary.md"
    current = [
        _benchmark_entry(_SINGLE, 0.020, 0.021, path="single_checkpoint.pkl", bytes=1024, files=1),
        _benchmark_entry(
            _RELEASE, 0.045, 0.046, workload="mixed-model-repository", path="release-candidate", bytes=2048, files=7
        ),
    ]
    completed = _run_benchmark_report(tmp_path, current, None, "--summary-file", str(summary_file))

    assert completed.returncode == 0
    assert "Performance Benchmarks" in completed.stdout
    assert "across `2` workloads" in completed.stdout
    assert "Aggregate median across all benchmarks" in completed.stdout
    summary_text = summary_file.read_text(encoding="utf-8")
    assert summary_text == completed.stdout
    assert "| Workload | Benchmark | Target | Size | Files | Median | Mean | Rounds |" in summary_text
    table_rows = [line for line in summary_text.splitlines() if line.startswith("| `")]
    assert table_rows == [
        f"| `mixed-model-repository` | `{_RELEASE}` | `release-candidate` | 2.0 KiB | 7 | 45.00ms | 46.00ms | 5 |",
        f"| `single-checkpoint-preflight` | `{_SINGLE}` | "
        "`single_checkpoint.pkl` | 1.0 KiB | 1 | 20.00ms | 21.00ms | 5 |",
    ]


@pytest.mark.parametrize(("options", "exit_code"), [((), 0), (("--fail-on-regression",), 1)])
def test_benchmark_report_regression(tmp_path: Path, options: tuple[str, ...], exit_code: int) -> None:
    current = [_benchmark_entry(_DUPLICATE, 0.135, 0.136)]
    baseline = [_benchmark_entry(_DUPLICATE, 0.100, 0.101)]
    completed = _run_benchmark_report(tmp_path, current, baseline, "--threshold", "0.10", *options)

    assert completed.returncode == exit_code
    assert "Status:" in completed.stdout
    assert "Top regressions:" in completed.stdout
    assert "+35.0% | regression |" in completed.stdout


@pytest.mark.parametrize(("options", "exit_code"), [((), 0), (("--fail-on-missing",), 1)])
def test_benchmark_report_missing_benchmark(tmp_path: Path, options: tuple[str, ...], exit_code: int) -> None:
    current = [_benchmark_entry(_DUPLICATE, 0.095, 0.096)]
    baseline = [_benchmark_entry(_DUPLICATE, 0.100, 0.101), _benchmark_entry(_RELEASE, 0.200, 0.201)]
    completed = _run_benchmark_report(tmp_path, current, baseline, *options)

    assert completed.returncode == exit_code
    assert "Missing benchmarks:" in completed.stdout
    assert _RELEASE in completed.stdout


def test_benchmark_report_uses_baseline_size_when_current_metadata_partial(tmp_path: Path) -> None:
    current = [_benchmark_entry(_DUPLICATE, 0.110, 0.111, path="current_dir")]
    baseline = [
        _benchmark_entry(
            _DUPLICATE, 0.100, 0.101, workload="duplicate-heavy-registry", path="baseline_dir", bytes=2048, files=4
        )
    ]
    completed = _run_benchmark_report(tmp_path, current, baseline, "--threshold", "0.05")

    assert completed.returncode == 0
    assert f"| `single-checkpoint-preflight` | `{_DUPLICATE}` | `current_dir` | 2.0 KiB | 4 |" in completed.stdout


def test_benchmark_report_top_improvements_and_mixed_metadata_fallback(tmp_path: Path) -> None:
    baseline = [
        _benchmark_entry(
            _DUPLICATE, 0.100, 0.101, workload="duplicate-heavy-registry", path="baseline_dir", bytes=4096, files=10
        ),
        _benchmark_entry(_RELEASE, 0.200, 0.201),
    ]
    current = [
        # Boolean bytes are invalid. Fall back to baseline size while keeping the current file count.
        _benchmark_entry(_DUPLICATE, 0.080, 0.081, path="current_dir", bytes=True, files=2),
        _benchmark_entry(_SINGLE, 0.050, 0.051),
    ]
    completed = _run_benchmark_report(tmp_path, current, baseline, "--threshold", "0.10")

    assert completed.returncode == 0
    assert "Status: `0` regressions, `1` improved, `0` stable, `1` new, `1` missing." in completed.stdout
    assert "Top improvements:" in completed.stdout
    assert f"- `{_DUPLICATE}` -20.0%" in completed.stdout
    assert f"| `single-checkpoint-preflight` | `{_DUPLICATE}` | `current_dir` | 4.0 KiB | 2 |" in completed.stdout
    assert f"New benchmarks:\n- `{_SINGLE}`" in completed.stdout
    assert f"Missing benchmarks:\n- `{_RELEASE}`" in completed.stdout


def test_benchmark_report_threshold_ties_and_zero_baseline(tmp_path: Path) -> None:
    current = [
        _benchmark_entry("B", 0.75, 0.8),
        _benchmark_entry("C", 10, 11),
        _benchmark_entry("A", 1.25, 1.3, workload="-", path="-", files=0),
    ]
    baseline = [
        _benchmark_entry("B", 1, 1.1),
        _benchmark_entry("C", 0, 0),
        _benchmark_entry("A", 1, 1.1, workload="original", path="data", files=5),
    ]
    completed = _run_benchmark_report(tmp_path, current, baseline, "--threshold", "0.25", "--fail-on-regression")

    assert completed.returncode == 0
    assert "`3` stable" in completed.stdout
    rows = [line for line in completed.stdout.splitlines() if line.startswith("| `")]
    assert rows == [
        "| `original` | `A` | `data` | - | 0 | 1.000s | 1.250s | +25.0% | stable |",
        "| `single-checkpoint-preflight` | `B` | `B` | - | - | 1.000s | 750.00ms | -25.0% | stable |",
        "| `single-checkpoint-preflight` | `C` | `C` | - | - | 0.0us | 10.000s | +0.0% | stable |",
    ]
