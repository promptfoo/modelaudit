from __future__ import annotations

import gzip
import json
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest

from modelaudit.core_results import consolidate_checks
from modelaudit.models import FileMetadataModel, create_initial_audit_result
from modelaudit.scanner_results import Check, CheckStatus, Issue, IssueSeverity
from scripts.profile_scan import _evidence, _scan_once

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


def test_corpus_comparison_detects_changed_targets_even_when_counts_match(tmp_path: Path) -> None:
    fixture = Path(__file__).parent / "assets/samples/pickles/malicious_system_call.pkl"
    script = Path(__file__).resolve().parents[1] / "scripts/profile_scan.py"
    current = tmp_path / "corpus-head.json"
    subprocess.run(
        [sys.executable, "-", str(fixture), "--corpus", "--json-out", str(current)],
        input=script.read_text(encoding="utf-8"),
        text=True,
        check=True,
    )
    profile = json.loads(current.read_text(encoding="utf-8"))
    evidence = profile["evidence"]
    assert evidence["files"] == 1
    assert evidence["exit_code"] == 1
    assert not evidence["operational_error"]
    finding = next(entry for entry in evidence["findings"] if entry[1] == "S201")
    assert finding[2:4] == ["critical", "posix.system"]

    base = tmp_path / "corpus-base.json"
    profile["max_rss_bytes"] = 0
    current.write_text(json.dumps(profile), encoding="utf-8")
    base.write_bytes(current.read_bytes())
    benchmark = [_benchmark_entry(_SINGLE, 0.01, 0.01)]

    def report(expected: int = 0) -> str:
        completed = _run_benchmark_report(tmp_path, benchmark, benchmark, "--corpus-dir", str(tmp_path))
        assert completed.returncode == expected, completed.stderr
        return completed.stdout

    assert "Matching scan evidence" in report()
    finding[3] = "other.target"
    profile["max_rss_bytes"] = 8 * 1024**2
    base.write_text(json.dumps(profile), encoding="utf-8")
    summary = report()
    assert "Changed findings" in summary
    assert "8.0 MiB" in summary
    assert next(line for line in summary.splitlines() if line.startswith("| Head |")).endswith("| - |")

    # A regression fixture may expose a failure fixed by this PR.
    evidence["operational_error"] = True
    base.write_text(json.dumps(profile), encoding="utf-8")
    assert "Base scan failed" in report()
    current.write_bytes(base.read_bytes())
    assert "Head scan failed" in report(1)
    evidence.update(operational_error=False, files=0)
    current.write_text(json.dumps(profile), encoding="utf-8")
    assert "Head scan failed" in report(1)
    current.unlink()
    assert "Missing scan results for corpus-head.json" in report(1)


def _failed_check(
    details: dict[str, object], *, location: str = "model.pkl", severity: IssueSeverity = IssueSeverity.CRITICAL
) -> Check:
    return Check(
        name="Probe", message="Failed", location=location, status=CheckStatus.FAILED, severity=severity, details=details
    )


def test_corpus_evidence_keeps_reported_gaps_and_distinguishes_cves() -> None:
    result = create_initial_audit_result()
    result.issues.append(
        Issue(
            message="Missing output",
            severity=IssueSeverity.INFO,
            location="model.dvc",
            details={"scan_outcome_reason": "dvc_outputs_unresolved"},
        )
    )
    result.checks.append(_failed_check({"scan_outcome_reasons": "nested_probe_limit"}, severity=IssueSeverity.INFO))
    issue = Issue(
        message="CVE detected",
        severity=IssueSeverity.CRITICAL,
        location="model.pkl",
        rule_code="S104",
        details={"cve_id": "CVE-2022-45907"},
    )
    result.issues.append(issue)
    evidence = _evidence(result)
    assert evidence["reasons"] == [("model.dvc", "dvc_outputs_unresolved"), ("model.pkl", "nested_probe_limit")]
    issue.details["cve_id"] = "CVE-2024-5480"
    assert _evidence(result)["findings"] != evidence["findings"]


def test_corpus_evidence_preserves_check_only_findings_and_consolidated_gaps() -> None:
    result = create_initial_audit_result()
    gap = {"analysis_incomplete": True, "reason": "dvc_output_limit_exceeded"}
    check = _failed_check(
        {"associated_global": "a.target", "findings": [{"details": gap}]},
        location="model.dvc",
        severity=IssueSeverity.WARNING,
    )
    result.checks.append(check)
    before = _evidence(result)
    assert before["reasons"] == [("model.dvc", "dvc_output_limit_exceeded")]
    assert not before["findings"]
    assert len(before["failed_checks"]) == 1

    gap["reason"] = "dvc_outputs_unresolved"
    check.details["associated_global"] = "b.target"
    after = _evidence(result)
    assert before["failed_checks"] != after["failed_checks"]
    assert before["reasons"] != after["reasons"]
    check.status = CheckStatus.PASSED
    assert not _evidence(result)["failed_checks"]


def test_corpus_comparison_preserves_consolidated_targets_and_duplicates() -> None:
    def signatures(*targets: str) -> list[object]:
        result = create_initial_audit_result()
        result.checks = [_failed_check({"associated_global": target} if target else {}) for target in targets]
        consolidate_checks(result)
        assert len(result.checks) == 1
        return list(_evidence(result)["failed_checks"])

    before = signatures("a", "b")
    assert before == signatures("b", "a")
    assert before != signatures("a", "c")
    assert before != signatures("a", "b", "b")
    assert signatures("", "") != signatures("", "", "")


def test_corpus_comparison_retains_file_and_detector_failures_when_already_inconclusive() -> None:
    result = create_initial_audit_result()
    result.file_metadata["second.pkl"] = FileMetadataModel()
    check = _failed_check(
        {
            "scan_outcome_reason": "raw_detector_analysis_incomplete",
            "coverage_gap": "detector_unavailable",
            "detector": "first",
        },
        severity=IssueSeverity.INFO,
        location="first.pkl",
    )
    result.checks.append(check)
    before = _evidence(result)
    check.details["detector"] = "second"
    assert _evidence(result)["other_records"] != before["other_records"]
    check.details["coverage_gap"] = "analysis_failed"
    check.details["nested_details"] = {"nested_details": {"incomplete_reason": "max_nested_depth"}}
    check.details["nested_notices"] = [
        {"code": "buffer_opcode", "details": {"analysis_incomplete": False}},
        {"code": "parse_incomplete", "details": {"analysis_incomplete": True}},
    ]
    result.file_metadata["second.pkl"] = FileMetadataModel.model_validate({"scanner_reported_failure": True})
    after = _evidence(result)
    assert before["inconclusive"] and after["inconclusive"]
    assert ("first.pkl", "analysis_failed") in after["reasons"]
    assert ("first.pkl", "max_nested_depth") in after["reasons"]
    assert ("second.pkl", "scanner_reported_failure") in after["reasons"]
    assert ("first.pkl", "parse_incomplete") in after["reasons"]
    assert ("first.pkl", "buffer_opcode") not in after["reasons"]


def test_corpus_comparison_identifies_grouped_non_pickle_findings() -> None:
    result = create_initial_audit_result()
    issue = Issue(
        message="Requirements findings",
        location="model.mar",
        severity=IssueSeverity.CRITICAL,
        details={"findings": [{"requirements_file": "a.txt", "line": 1, "reason": "git_install"}]},
    )
    result.issues.append(issue)
    original = _evidence(result)
    issue.details["findings"][0]["requirements_file"] = "b.txt"
    changed = _evidence(result)
    assert changed["findings"] != original["findings"]
    issue.details["evidence_fingerprint"] = "other-indicator"
    assert _evidence(result)["findings"] != changed["findings"]


def _scan_evidence(path: Path) -> dict[str, Any]:
    profile: dict[str, Any] = {}
    _scan_once(path, repeat_index=0, cache_enabled=False, corpus=profile)
    return dict(profile["evidence"])


def test_corpus_ignores_extraction_names(tmp_path: Path) -> None:
    archive = tmp_path / "malformed.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("config.json", '{"broken":')
    fixture = Path(__file__).parent / "assets/samples/pickles/malicious_system_call.pkl"
    compressed = tmp_path / "weights.pkl.gz"
    compressed.write_bytes(gzip.compress(fixture.read_bytes()))
    with tarfile.open(tmp_path / "weights.tar", "w") as tar:
        tar.add(compressed, arcname="model.pkl.gz")

    first = _scan_evidence(tmp_path)
    assert first["files"] == 3 and first["findings"]
    assert first == _scan_evidence(tmp_path)


def test_corpus_keeps_temporary_looking_member_names(tmp_path: Path) -> None:
    fixture = Path(__file__).parent / "assets/samples/pickles/malicious_system_call.pkl"
    inner = tmp_path / "inner.zip"
    with zipfile.ZipFile(inner, "w") as member:
        member.write(fixture, "x.pkl")
    outer = tmp_path / "outer.zip"
    names = ("tmp12345678.zip", "tmpabcdefgh.zip")
    with zipfile.ZipFile(outer, "w") as archive:
        for name in names:
            archive.write(inner, name)
    findings = _scan_evidence(outer)["findings"]
    for name in names:
        assert any(name in location for location, *_ in findings)


def test_corpus_preserves_temporary_looking_7z_members_in_details(tmp_path: Path) -> None:
    result = create_initial_audit_result()
    check = Check(name="Member", message="Found", status=CheckStatus.PASSED)
    result.checks.append(check)

    def evidence(directory: str, *names: str) -> dict[str, Any]:
        check.details = {str(tmp_path / directory / name): "value" for name in names}
        return _evidence(result, str(tmp_path))

    first, second = "tmp12345678.pkl", "tmpabcdefgh.pkl"
    extraction = "modelaudit_7z_12345678"
    original = evidence(extraction, first)
    assert original == evidence("modelaudit_7z_abcdefgh", first)
    assert original != evidence(extraction, second)
    assert original != evidence(extraction, first, second)
    assert evidence("tmp12345678", first) != evidence("tmpabcdefgh", second)
    assert evidence("cp_12345678", first) == evidence("cp_abcdefgh", second)


def test_corpus_matches_compressed_payloads_across_extraction_layouts(tmp_path: Path) -> None:
    result = create_initial_audit_result()
    check = Check(name="Member", message="Found", status=CheckStatus.PASSED)
    result.checks.append(check)

    def evidence(path: Path) -> dict[str, Any]:
        check.details = {"path": str(path), "basename": path.name}
        return _evidence(result, str(tmp_path))

    old = evidence(tmp_path / "tmp12345678.pkl")
    new_root = tmp_path / "cp_abcdefgh"
    assert old == evidence(new_root / "tmpabcdefgh.pkl")
    assert old != evidence(new_root / "tmpabcdefgh.bin")
    assert old != evidence(tmp_path / "modelaudit_7z_abcdefgh" / "tmpabcdefgh.pkl")


def test_corpus_fingerprints_deep_manifest_metadata(tmp_path: Path) -> None:
    manifest = tmp_path / "config.json"
    manifest.write_text('{"architectures":' + "[" * 260 + '"Test"' + "]" * 260 + "}", encoding="utf-8")
    evidence = _scan_evidence(manifest)
    assert evidence["files"] == 1
    assert evidence["inconclusive"]
    assert evidence["metadata"]


def test_corpus_repeated_7z_scans_match(tmp_path: Path) -> None:
    py7zr = pytest.importorskip("py7zr")
    path = tmp_path / "model.7z"
    with py7zr.SevenZipFile(path, "w") as archive:
        archive.writestr(b'{"broken":', "config.json")
    first = _scan_evidence(path)
    assert first["files"] == 1 and first["inconclusive"]
    assert first == _scan_evidence(path)


@pytest.mark.parametrize("prefix", ["/proc/self/fd/{}", "/dev/fd/{}", "/work/.modelaudit_scan_{}"])
def test_corpus_ignores_pinned_paths_only_for_declared_shards(prefix: str) -> None:
    shard = "model-00001-of-00002.safetensors"
    result = create_initial_audit_result()
    record = Check(name="Path Exists", message="Found", status=CheckStatus.PASSED)
    result.checks.append(record)

    def evidence(token: str, suffix: str = "") -> dict[str, Any]:
        record.location = prefix.format(token) + "/" + shard + suffix
        record.details["path"] = record.location
        return _evidence(result, "/work")

    assert evidence("12345678") != evidence("87654321")
    result.checks.append(
        Check(
            name="Sharded Model Detection",
            message="Found",
            status=CheckStatus.PASSED,
            details={"shards": ["/models/" + shard]},
        )
    )
    for suffix in ("", " (offset: 3)", " (pos 65)", ":tensor"):
        assert evidence("12345678", suffix) == evidence("87654321", suffix)
    assert evidence("12345678", " (offset: 3)") != evidence("12345678", " (offset: 4)")
    assert evidence("12345678", ".bak") != evidence("87654321", ".bak")
    prefix = "archive.zip:files" + prefix
    assert evidence("12345678") != evidence("87654321")


def test_corpus_matches_pinned_blob_for_snapshot_shard(tmp_path: Path, requires_symlinks: None) -> None:
    shard = tmp_path / "model-00001-of-00001.safetensors"
    blob = tmp_path / "blob-1"
    blob.touch()
    shard.symlink_to(blob.name)
    result = create_initial_audit_result()
    result.checks.append(
        Check(
            name="Sharded Model Detection",
            message="Found",
            status=CheckStatus.PASSED,
            details={"shards": [str(shard)]},
        )
    )
    record = Check(name="Path Exists", message="Found", status=CheckStatus.PASSED, location="/proc/self/fd/5/blob-1")
    result.checks.append(record)
    original = _evidence(result)
    record.location = "/proc/self/fd/9/blob-1"
    assert original == _evidence(result)
    record.location = "/proc/self/fd/9/blob-2"
    assert original != _evidence(result)


def test_corpus_ignores_object_ids_but_preserves_hash_and_deferral_reason() -> None:
    result = create_initial_audit_result()

    def evidence(value: str) -> dict[str, Any]:
        result.file_metadata["large.h5"] = FileMetadataModel.model_validate({"content_hash": value})
        return _evidence(result)

    original = evidence("unhashable_file_backed_hdf5_123")
    assert original == evidence("unhashable_file_backed_hdf5_456")
    assert original != evidence("unhashable_timeout_123")
    assert evidence("a" * 64) != evidence("b" * 64)


@pytest.mark.skipif(sys.platform == "win32", reason="Long paths need OS-specific configuration")
def test_corpus_preserves_the_normal_zip_filename_budget(tmp_path: Path) -> None:
    fixture = Path(__file__).parent / "assets/samples/pickles/malicious_system_call.pkl"
    outer = tmp_path / "long.zip"
    with zipfile.ZipFile(outer, "w") as archive:
        archive.write(fixture, "a" * 236 + ".pkl")
    evidence = _scan_evidence(outer)
    assert not evidence["inconclusive"]
    assert evidence["findings"]
