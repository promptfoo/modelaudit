"""Tests for modelaudit.models module."""

import json
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from modelaudit.core_results import determine_exit_code
from modelaudit.models import (
    AssetModel,
    DetectorFinding,
    FileHashesModel,
    FileMetadataModel,
    JITScriptFinding,
    MLContextModel,
    ModelAuditResultModel,
    ScanConfigModel,
    ScannerPerformanceMetrics,
    convert_assets_to_models,
    convert_checks_to_models,
    convert_issues_to_models,
    create_audit_result_model,
    create_initial_audit_result,
)
from modelaudit.scanner_results import (
    MAX_MEMBER_FILE_HASH_PATH_BYTES,
    MAX_MEMBER_FILE_HASH_RECORDS,
    Check,
    CheckStatus,
    mark_inconclusive_scan_result,
)
from modelaudit.scanners.base import Issue, IssueSeverity, ScanResult


@pytest.mark.parametrize(
    "module", ["modelaudit.models", "modelaudit.core", "modelaudit.cli", "modelaudit.cache.cache_policy"]
)
def test_public_modules_import_independently(module: str) -> None:
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import importlib, pathlib, sys; module = importlib.import_module(sys.argv[1]); "
                "assert pathlib.Path(module.__file__).resolve().is_relative_to(pathlib.Path.cwd())"
            ),
            module,
        ],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 0, completed.stderr


def test_jit_finding_accepts_import_alias_and_omits_absent_details() -> None:
    finding = JITScriptFinding(message="JIT import", severity="WARNING", context="module.py", **{"import": "torch"})
    assert finding.import_ == "torch"
    assert "pattern" not in finding.to_dict()


def test_finding_confidence_rejects_percentage() -> None:
    with pytest.raises(ValidationError, match="confidence"):
        DetectorFinding(message="Finding", severity="WARNING", context="model", confidence=85)


def test_asset_supports_legacy_lookups_for_empty_and_absent_fields() -> None:
    asset = AssetModel(path="empty.pkl", type="pickle", size=0)
    assert "size" in asset
    assert asset.get("size", -1) == asset["size"] == 0
    assert "unknown" not in asset
    assert asset.get("unknown", -1) == -1
    with pytest.raises(KeyError, match="unknown"):
        _ = asset["unknown"]


def test_ml_classification_tracks_highest_current_framework_confidence() -> None:
    context = MLContextModel()
    context.add_framework("pytorch", confidence=0.9, indicators=["torch"])
    context.add_framework("keras", confidence=0.5)
    assert context.frameworks["pytorch"].indicators == ["torch"]
    assert context.overall_confidence == 0.9
    assert context.is_ml_content
    context.add_framework("pytorch", confidence=0.3)
    assert context.overall_confidence == 0.5
    assert not context.is_ml_content


def test_weight_analysis_retains_confidence() -> None:
    context = MLContextModel()
    context.set_weight_analysis({"appears_to_be_weights": True, "weight_confidence": 0.8})
    assert context.weight_analysis is not None
    assert context.weight_analysis.appears_to_be_weights
    assert context.weight_analysis.weight_confidence == 0.8


def test_metadata_keeps_license_and_copyright_evidence() -> None:
    metadata = FileMetadataModel()
    url = "https://spdx.org/licenses/GPL-2.0+.html"
    metadata.add_license_info(spdx_id="GPL-2.0+", url=url)
    metadata.add_license_info(name="local", url="invalid")
    metadata.add_copyright_notice("Author", years="2021-2024", notice_text="Copyright 2021-2024 Author")
    dated = metadata.copyright_notices[0]
    assert (dated.holder, dated.year, dated.text) == ("Author", "2021-2024", "Copyright 2021-2024 Author")
    identified, unrecognized = metadata.license_info
    assert identified.spdx_id == "GPL-2.0+"
    assert str(identified.url) == url
    assert unrecognized.name == "local"
    assert unrecognized.url is None


def test_invalid_license_metadata_is_rejected_before_append() -> None:
    metadata = FileMetadataModel()
    with pytest.raises(ValidationError, match="spdx_id"):
        metadata.add_license_info(spdx_id="Invalid@License!")
    with pytest.raises(ValidationError, match="year"):
        metadata.add_copyright_notice("Author", years="2021-24")
    assert not metadata.license_info
    assert not metadata.copyright_notices


def test_strongest_hash_prefers_full_digest_even_with_sha256_prefix() -> None:
    hashes = FileHashesModel()
    assert not hashes.has_any_hash()
    hashes.sha256_prefix = "a" * 64
    assert hashes.has_any_hash()
    assert hashes.get_strongest_hash() is None

    hashes.md5 = "1" * 32
    assert hashes.get_strongest_hash() == ("md5", "1" * 32)
    hashes.sha1 = "2" * 40
    assert hashes.get_strongest_hash() == ("sha1", "2" * 40)
    hashes.sha256 = "3" * 64
    assert hashes.get_strongest_hash() == ("sha256", "3" * 64)
    hashes.sha512 = "4" * 128
    assert hashes.get_strongest_hash() == ("sha512", "4" * 128)


def test_partial_hash_serializes_as_prefix_only() -> None:
    metadata = FileMetadataModel()
    metadata.set_file_hashes({"sha256_prefix": "c" * 64})
    assert metadata.model_dump(mode="json", exclude_none=True)["file_hashes"] == {"sha256_prefix": "c" * 64}


def test_metadata_updates_risk_score_for_licensed_file_with_suspicious_pickle() -> None:
    metadata = FileMetadataModel()
    metadata.add_license_info(spdx_id="MIT")
    assert metadata.calculate_risk_score() == 0

    metadata.suspicious_count = 100
    metadata.max_stack_depth = 100
    metadata.ml_context = MLContextModel(overall_confidence=0.9)
    assert metadata.calculate_risk_score() == pytest.approx(0.9)
    metadata.license_info.clear()
    assert metadata.calculate_risk_score() == metadata.risk_score
    assert metadata.risk_score == pytest.approx(1)


def _aggregate_scan_result(result: ModelAuditResultModel, **fields: Any) -> None:
    result.aggregate_scan_result({"issues": [], "checks": [], "assets": [], **fields})


class TestModelAuditResultModel:
    """Tests for ModelAuditResultModel."""

    def test_aggregate_keeps_first_failure_when_a_later_file_is_clean(self) -> None:
        result = create_initial_audit_result()
        _aggregate_scan_result(
            result,
            bytes_scanned=13,
            files_scanned=1,
            has_errors=True,
            issues=[{"message": "read failed", "severity": "warning", "location": "a.pkl"}],
        )
        _aggregate_scan_result(result, bytes_scanned=29, files_scanned=2, has_errors=False)

        assert (result.bytes_scanned, result.files_scanned) == (42, 3)
        assert result.has_errors and determine_exit_code(result) == 2
        (issue,) = result.issues
        assert (issue.location, issue.message) == ("a.pkl", "read failed")

    def test_aggregate_keeps_findings_from_fresh_views_of_the_same_cursor(self) -> None:
        class CursorReport(dict[str, Any]):
            def get(self, key: str, default: Any = None) -> Any:
                if key in ("issues", "checks"):
                    return (item for item in self[key])
                return super().get(key, default)

        issue = {"severity": "critical", "message": "unsafe call"}
        report = CursorReport(
            files_scanned=1,
            issues=iter([issue]),
            checks=iter([{"name": "call", "status": "failed", **issue}]),
        )
        result = create_initial_audit_result()
        result.aggregate_scan_result(report)
        result.finalize_statistics()

        assert determine_exit_code(result) == 1
        assert len(result.issues) == result.failed_checks == 1

    def test_aggregate_snapshots_legacy_records_before_advancing_a_cursor(self) -> None:
        class LegacyIssue:
            severity = "critical"

            def to_dict(self) -> dict[str, Any]:
                return {"message": "unsafe call", "severity": self.severity, "timestamp": 1.0}

        def issues() -> Iterator[LegacyIssue]:
            issue = LegacyIssue()
            yield issue
            issue.severity = "debug"

        result = create_initial_audit_result()
        result.aggregate_scan_result({"files_scanned": 1, "issues": issues()})
        assert result.issues[0].severity is IssueSeverity.CRITICAL
        assert determine_exit_code(result) == 1

    def test_aggregate_keeps_findings_materialized_when_resolving_success(self) -> None:
        class DeferredReport(dict[str, Any]):
            def get(self, key: str, default: Any = None) -> Any:
                if key == "success":
                    issue = {"message": "unsafe call", "severity": "critical", "location": "model.pkl"}
                    self["issues"] = [issue]
                    self["checks"] = [{"name": "call", "status": "failed", **issue}]
                return super().get(key, default)

        result = create_initial_audit_result()
        result.aggregate_scan_result(DeferredReport(files_scanned=1))
        result.finalize_statistics()

        assert determine_exit_code(result) == 1
        assert result.issues[0].severity is IssueSeverity.CRITICAL
        assert result.failed_checks == 1

    def test_aggregate_uses_current_lists_after_legacy_serialization(self) -> None:
        result = create_initial_audit_result()
        report: dict[str, Any] = {"files_scanned": 1}

        class LegacyCheck:
            def to_dict(self) -> dict[str, str]:
                result.checks = result.checks.copy()
                return {"name": "call", "status": "failed", "message": "unsafe call", "severity": "critical"}

        class LegacyIssue:
            def to_dict(self) -> dict[str, str]:
                result.issues = result.issues.copy()
                report["checks"] = [LegacyCheck()]
                return {"message": "unsafe call", "severity": "critical"}

        report["issues"] = [LegacyIssue()]
        result.aggregate_scan_result(report)
        result.finalize_statistics()

        assert determine_exit_code(result) == 1
        assert result.issues[0].severity is IssueSeverity.CRITICAL
        assert result.failed_checks == 1

    @pytest.mark.parametrize("source", ["direct", "saved", "child"])
    def test_metadata_snapshot_retains_incomplete_coverage(self, source: str) -> None:
        class Metadata(dict[str, Any]):
            def copy(self) -> dict[str, Any]:
                return {**self, "scan_outcome": "inconclusive", "file_path": "a.pkl"}

        metadata = Metadata(ml_context={"framework": "torch"})
        result = create_initial_audit_result()
        if source == "direct":
            scan = ScanResult(scanner_name="plugin")
            scan.metadata = metadata
            result.aggregate_scan_result_direct(scan)
        else:
            report = {"files_scanned": 1, "file_metadata": {"a.pkl": metadata}}
            if source == "saved":
                result = create_audit_result_model(report)
            else:
                result.aggregate_scan_result(report)

        assert determine_exit_code(result) == 2
        assert result.file_metadata["a.pkl"].get("scan_outcome") == "inconclusive"

    def test_direct_check_reads_severity_after_resolving_timestamp(self) -> None:
        class DeferredCheck(Check):
            def __getattribute__(self, name: str) -> Any:
                if name == "timestamp":
                    self.severity = IssueSeverity.CRITICAL
                return super().__getattribute__(name)

        scan = ScanResult(scanner_name="plugin")
        scan.checks = [
            DeferredCheck(name="call", message="unsafe", status=CheckStatus.FAILED, severity=IssueSeverity.INFO)
        ]
        result = create_initial_audit_result()
        result.aggregate_scan_result_direct(scan)
        result.finalize_statistics()

        assert determine_exit_code(result) == 1
        assert result.failed_checks == 1
        assert result.checks[0].severity is IssueSeverity.CRITICAL

    def test_aggregate_scanner_names_after_resolving_both_fields(self) -> None:
        result = create_initial_audit_result()

        class DeferredReport(dict[str, Any]):
            def get(self, key: str, default: Any = None) -> Any:
                if key == "scanner_names":
                    result.scanner_names = ["plugin"]
                return super().get(key, default)

        report = DeferredReport(files_scanned=1, scanners=["pickle", "onnx"], scanner_names="safetensors")
        result.aggregate_scan_result(report)
        assert result.scanner_names == ["plugin", "pickle", "onnx", "safetensors"]

    def test_aggregate_scanner_names(self) -> None:
        """Test scanner names are tracked."""
        result = create_initial_audit_result()
        _aggregate_scan_result(
            result,
            bytes_scanned=100,
            files_scanned=1,
            scanners=["PickleScanner", "ZipScanner"],
        )
        assert "PickleScanner" in result.scanner_names

    def test_aggregate_scanner_names_from_model_dump(self) -> None:
        """Aggregating model_dump() output should preserve scanner_names."""
        child = create_initial_audit_result()
        child.scanner_names = ["skops"]
        child.files_scanned = 1

        result = create_initial_audit_result()
        result.aggregate_scan_result(child.model_dump())

        assert result.scanner_names == ["skops"]

    def test_aggregate_scan_result_model_dump_inconclusive_failure_fails_closed(self) -> None:
        """Dict aggregation of model_dump() output should preserve inconclusive failure state."""
        child = create_initial_audit_result()
        child.files_scanned = 1
        child.success = False
        child.file_metadata["trailing.npy"] = FileMetadataModel(
            scan_outcome="inconclusive",
            scan_outcome_reasons=["scanner_reported_unsuccessful_without_outcome"],
        )

        result = create_initial_audit_result()
        result.aggregate_scan_result(child.model_dump())

        assert result.has_errors is False
        assert result.success is False
        assert result.file_metadata["trailing.npy"]["scan_outcome"] == "inconclusive"
        assert determine_exit_code(result) == 2

    def test_aggregate_scan_result_analysis_incomplete_metadata_fails_closed(self) -> None:
        """Dict aggregation should not require scan_outcome when coverage is incomplete."""
        result = create_initial_audit_result()
        _aggregate_scan_result(
            result,
            success=True,
            files_scanned=1,
            file_metadata={"model.bin": {"analysis_incomplete": True}},
        )

        assert result.has_errors is False
        assert result.success is False
        assert result.file_metadata["model.bin"]["analysis_incomplete"] is True
        assert determine_exit_code(result) == 2

    def test_aggregate_scan_result_incomplete_reason_with_finding_fails_coverage_success(self) -> None:
        """Security findings keep exit 1 while incomplete coverage makes success false."""
        result = create_initial_audit_result()
        _aggregate_scan_result(
            result,
            success=True,
            files_scanned=1,
            file_metadata={"model.bin": {"scan_outcome_reasons": ["bounded_probe_exhausted"]}},
            issues=[
                {
                    "message": "Dangerous reference found beyond bounded coverage",
                    "severity": "warning",
                    "location": "model.bin",
                    "timestamp": 0.0,
                }
            ],
        )

        assert result.has_errors is False
        assert result.success is False
        assert result.file_metadata["model.bin"]["scan_outcome_reasons"] == ["bounded_probe_exhausted"]
        assert determine_exit_code(result) == 1

    def test_aggregate_scan_result_check_only_security_failure_is_not_operational_failure(self) -> None:
        """Dict aggregation should classify check-only security findings as completed findings."""
        result = create_initial_audit_result()
        _aggregate_scan_result(
            result,
            success=False,
            files_scanned=1,
            checks=[
                {
                    "name": "Synthetic Security Check",
                    "status": "failed",
                    "message": "Synthetic check-only warning finding",
                    "severity": "warning",
                    "location": "synthetic.bin",
                    "timestamp": 0.0,
                }
            ],
        )

        assert result.success is False
        assert result.issues == []
        assert len(result.checks) == 1
        assert determine_exit_code(result) == 1

    def test_aggregate_scan_result_issue_only_incomplete_coverage_fails_closed(self) -> None:
        """Dict aggregation should honor incomplete coverage retained only in issue details."""
        result = create_initial_audit_result()
        _aggregate_scan_result(
            result,
            success=True,
            files_scanned=1,
            issues=[
                {
                    "message": "DVC output limit exceeded - not all declared outputs were scanned",
                    "severity": "info",
                    "location": "model.dvc",
                    "type": "dvc_output_limit_exceeded",
                    "details": {
                        "analysis_incomplete": True,
                        "scan_outcome": "inconclusive",
                        "reason": "dvc_output_limit_exceeded",
                    },
                    "timestamp": 0.0,
                }
            ],
        )

        assert result.has_errors is False
        assert result.success is False
        assert result.issues[0].details["reason"] == "dvc_output_limit_exceeded"
        assert determine_exit_code(result) == 2

    def test_aggregate_scan_result_runtime_version_skip_does_not_fail_coverage_success(self) -> None:
        """Expected CVE applicability skips are not scanner coverage failures."""
        result = create_initial_audit_result()
        _aggregate_scan_result(
            result,
            success=True,
            files_scanned=1,
            checks=[
                {
                    "name": "CVE PyTorch Version Check",
                    "status": "skipped",
                    "message": "PyTorch runtime version unavailable",
                    "severity": "info",
                    "location": "weights.pt",
                    "details": {
                        "analysis_incomplete": True,
                        "runtime_version_known": False,
                        "runtime_cve_applicability": "unknown",
                        "runtime_cve_version_gate": "local_environment_only",
                    },
                    "timestamp": 0.0,
                }
            ],
        )

        assert result.has_errors is False
        assert result.success is True
        assert determine_exit_code(result) == 0

    def test_aggregate_scan_result_skipped_bare_analysis_incomplete_fails_closed(self) -> None:
        """Skipped incomplete checks need runtime-version metadata to remain clean."""
        result = create_initial_audit_result()
        _aggregate_scan_result(
            result,
            success=True,
            files_scanned=1,
            checks=[
                {
                    "name": "Embedded Secret Scan",
                    "status": "skipped",
                    "message": "Embedded secret scan skipped after bounded read",
                    "severity": "info",
                    "location": "model.bin",
                    "details": {"analysis_incomplete": True},
                    "timestamp": 0.0,
                }
            ],
        )

        assert result.has_errors is False
        assert result.success is False
        assert determine_exit_code(result) == 2

    def test_aggregate_scanner_names_wraps_scalar_strings(self) -> None:
        """Scalar scanner fields should not be split into characters."""
        result = create_initial_audit_result()

        _aggregate_scan_result(
            result,
            scanner_names="skops",
            scanners="zip",
        )

        assert result.scanner_names == ["zip", "skops"]

    def test_finalize_statistics(self):
        """Test finalizing statistics."""
        result = create_initial_audit_result()
        time.sleep(0.01)  # Small delay to ensure duration > 0
        result.finalize_statistics()
        assert result.duration > 0

    def test_deduplicate_issues(self):
        """Test issue deduplication."""
        result = create_initial_audit_result()
        issue = Issue(
            message="Duplicate issue",
            severity=IssueSeverity.WARNING,
            timestamp=time.time(),
        )
        result.issues = [issue, issue, issue]
        result.deduplicate_issues()
        assert len(result.issues) == 1

    @pytest.mark.parametrize(
        ("query1", "query2", "reported", "sarif_level"),
        [
            ("", "", IssueSeverity.INFO, "note"),
            ("?api_key=fixture-one", "?api_key=fixture-two", IssueSeverity.WARNING, "warning"),
        ],
    )
    @pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
    def test_readme_preserves_command_url_and_only_credentialed_citations(
        self, tmp_path: Path, query1: str, query2: str, reported: IssueSeverity, sarif_level: str, newline: str
    ) -> None:
        from modelaudit.core import scan_file, scan_model_directory_or_file
        from modelaudit.integrations.sarif_formatter import format_sarif_output

        url = "https://github.com/example/package"
        content = (
            f"Code is available on GitHub: [project]({url}{query1})\n\nModel documentation — examples.\n\n"
            f"```sh\ncurl {url}{query2}\n```\n"
        )
        readme = tmp_path / "README.md"
        payload = content.replace("\n", newline).encode("utf-8")
        readme.write_bytes(payload)
        url_bytes = url.encode("ascii")
        command_position = payload.rindex(url_bytes)
        expected_positions = [payload.index(url_bytes), command_position] if query1 else [command_position]
        detector_severities = ["INFO", "MEDIUM"] if query1 else ["MEDIUM"]
        count = len(expected_positions)

        direct = scan_file(str(readme), config={"cache_enabled": False})
        aggregate = scan_model_directory_or_file(str(readme), cache_enabled=False)
        restored = ModelAuditResultModel.model_validate_json(aggregate.model_dump_json())
        restored.deduplicate_issues()
        for issues in (direct.issues, aggregate.issues, restored.issues):
            occurrences = [i for i in issues if i.details.get("url") == url]
            assert [i.details["position"] for i in occurrences] == expected_positions
            assert [i.severity for i in occurrences] == [reported] * count
            assert [i.details["severity"] for i in occurrences] == detector_severities
            assert len({i.details["evidence_fingerprint"] for i in occurrences}) == count

        sarif = json.loads(format_sarif_output(restored, [str(readme)]))
        rows = [row for row in sarif["runs"][0]["results"] if row["properties"].get("url") == url]
        assert [row["properties"]["position"] for row in rows] == expected_positions
        assert [row["level"] for row in rows] == [sarif_level] * count
        assert len({row["partialFingerprints"]["primaryLocationLineHash"] for row in rows}) == count

    def test_readme_advisories_without_network_fingerprints_use_offsets(self) -> None:
        from modelaudit.integrations.sarif_formatter import format_sarif_output

        aggregate = create_initial_audit_result()
        mention = Issue(message="Network library found", severity=IssueSeverity.INFO, location="README.md")
        advisories = [
            mention.model_copy(update={"details": {"readme_severity_adjusted": True, "position": offset}})
            for offset in (0, 80)
        ]
        # Exact duplicates collapse in either order. Unmarked reports keep their existing identity.
        aggregate.issues = [*advisories, *reversed(advisories), mention, mention]
        aggregate.deduplicate_issues()
        assert aggregate.issues == [*advisories, mention]
        rows = json.loads(format_sarif_output(aggregate, ["README.md"]))["runs"][0]["results"]
        assert len({row["partialFingerprints"]["primaryLocationLineHash"] for row in rows}) == 3

    def test_dict_compat(self):
        """Test dictionary-like access."""
        result = create_initial_audit_result()
        assert result["bytes_scanned"] == 0
        assert result.get("nonexistent", "default") == "default"

    def test_direct_aggregation_keeps_findings_when_plugin_refreshes_lists(self) -> None:
        result = create_initial_audit_result()

        class PluginFindings(list[Any]):
            def __iter__(self) -> Iterator[Any]:
                result.issues = result.issues.copy()
                result.checks = result.checks.copy()
                return super().__iter__()

        scan = ScanResult(scanner_name="plugin")
        scan.add_check(name="call", passed=False, message="unsafe call", severity=IssueSeverity.CRITICAL)
        scan.issues = PluginFindings(scan.issues)
        scan.checks = PluginFindings(scan.checks)
        result.aggregate_scan_result_direct(scan)
        result.finalize_statistics()

        assert determine_exit_code(result) == 1
        assert result.issues[0].severity is IssueSeverity.CRITICAL
        assert result.failed_checks == 1

    def test_aggregate_scan_result_direct_preserves_rule_code(self):
        """Direct scan-result aggregation should preserve issue/check rule codes."""
        result = create_initial_audit_result()
        scan_result = ScanResult(scanner_name="test_scanner")
        scan_result.add_check(
            name="Dangerous Import Check",
            passed=False,
            message="import os",
            severity=IssueSeverity.CRITICAL,
            rule_code="S101",
        )

        result.aggregate_scan_result_direct(scan_result)

        assert len(result.issues) == 1
        assert len(result.checks) == 1
        assert result.issues[0].rule_code == "S101"
        assert result.checks[0].rule_code == "S101"

    def test_aggregate_scan_result_direct_info_only_failure_fails_closed(self) -> None:
        """Direct aggregation should mark bare failed scans inconclusive."""
        result = create_initial_audit_result()
        scan_result = ScanResult(scanner_name="numpy")
        scan_result.add_issue(
            "Object-dtype payload contains trailing bytes after the embedded pickle stream",
            severity=IssueSeverity.INFO,
            location="trailing.npy",
        )
        scan_result.finish(success=False)

        result.aggregate_scan_result_direct(scan_result)

        assert result.has_errors is False
        assert result.success is False
        assert any(metadata["scan_outcome"] == "inconclusive" for metadata in result.file_metadata.values())
        assert scan_result.metadata["scan_outcome"] == "inconclusive"
        assert "scanner_reported_unsuccessful_without_outcome" in scan_result.metadata["scan_outcome_reasons"]
        assert determine_exit_code(result) == 2

    def test_aggregate_scan_result_direct_security_failure_is_not_marked_inconclusive(self) -> None:
        """Security findings should not be reclassified as coverage failures."""
        result = create_initial_audit_result()
        scan_result = ScanResult(scanner_name="numpy")
        scan_result.add_issue(
            "Embedded pickle executes builtins.exec",
            severity=IssueSeverity.CRITICAL,
            location="malicious.npy",
            rule_code="S104",
        )
        scan_result.finish(success=False)

        result.aggregate_scan_result_direct(scan_result)

        assert result.success is True
        assert len(result.issues) == 1
        metadata = result.file_metadata["<numpy:1>"].model_dump(exclude_none=True)
        assert "scan_outcome" not in metadata
        assert "scan_outcome_reasons" not in metadata
        assert "scan_outcome" not in scan_result.metadata
        assert "scan_outcome_reasons" not in scan_result.metadata
        assert determine_exit_code(result) == 1

    def test_aggregate_scan_result_direct_check_only_security_failure_is_not_marked_inconclusive(self) -> None:
        """Check-only security findings should not be reclassified as coverage failures."""
        result = create_initial_audit_result()
        scan_result = ScanResult(scanner_name="synthetic")
        scan_result.checks.append(
            Check(
                name="Synthetic Security Check",
                status=CheckStatus.FAILED,
                message="Synthetic check-only critical finding",
                severity=IssueSeverity.CRITICAL,
                location="synthetic.bin",
                rule_code="S999",
            )
        )
        scan_result.finish(success=False)

        result.aggregate_scan_result_direct(scan_result)

        assert result.success is False
        assert result.issues == []
        assert len(result.checks) == 1
        metadata = result.file_metadata["<synthetic:1>"].model_dump(exclude_none=True)
        assert "scan_outcome" not in metadata
        assert "scan_outcome_reasons" not in metadata
        assert "scan_outcome" not in scan_result.metadata
        assert "scan_outcome_reasons" not in scan_result.metadata
        assert determine_exit_code(result) == 1

    def test_aggregate_scan_result_direct_check_only_incomplete_coverage_fails_closed(self) -> None:
        """Direct aggregation should honor incomplete coverage retained only in check details."""
        result = create_initial_audit_result()
        scan_result = ScanResult(scanner_name="dvc")
        scan_result.add_check(
            name="DVC Output Resolution",
            passed=False,
            message="DVC output resolution incomplete",
            severity=IssueSeverity.INFO,
            location="model.dvc",
            details={"analysis_incomplete": True, "scan_outcome_reason": "dvc_analysis_incomplete"},
        )
        scan_result.finish(success=True)

        result.aggregate_scan_result_direct(scan_result)

        assert result.has_errors is False
        assert result.success is False
        assert result.checks[0].details["scan_outcome_reason"] == "dvc_analysis_incomplete"
        assert determine_exit_code(result) == 2

    def test_aggregate_scan_result_direct_runtime_version_skip_does_not_fail_coverage_success(self) -> None:
        """Direct aggregation should also exempt expected runtime-version skips."""
        result = create_initial_audit_result()
        scan_result = ScanResult(scanner_name="pytorch_zip")
        scan_result.checks.append(
            Check(
                name="CVE PyTorch Version Check",
                status=CheckStatus.SKIPPED,
                message="PyTorch runtime version unavailable",
                severity=IssueSeverity.INFO,
                location="weights.pt",
                details={
                    "analysis_incomplete": True,
                    "runtime_version_known": False,
                    "runtime_cve_applicability": "unknown",
                    "runtime_cve_version_gate": "local_environment_only",
                },
            )
        )

        result.aggregate_scan_result_direct(scan_result)

        assert result.has_errors is False
        assert result.success is True
        assert determine_exit_code(result) == 0

    def test_aggregate_scan_result_direct_operational_flag_sets_error_state(self) -> None:
        """Direct aggregation should honor explicit operational-error metadata."""
        result = create_initial_audit_result()
        scan_result = ScanResult(scanner_name="pickle")
        scan_result.add_check(
            name="Scan Timeout Check",
            passed=False,
            message="Scan timeout: simulated timeout",
            severity=IssueSeverity.INFO,
        )
        scan_result.metadata["operational_error"] = True
        scan_result.metadata["operational_error_reason"] = "scan_timeout"
        scan_result.finish(success=False)

        result.aggregate_scan_result_direct(scan_result)

        assert result.has_errors is True
        assert result.success is False


def test_scan_result_merge_preserves_unsuccessful_child_after_parent_finish() -> None:
    """Merged child failures must survive a later successful parent finish call."""
    parent = ScanResult(scanner_name="parent")
    child = ScanResult(scanner_name="child")
    child.finish(success=False)

    parent.merge(child)
    parent.finish(success=True)

    assert parent.success is False


def _scan_result_with_sha256(sha256: str, *, complete: bool = True, size: int = 7) -> ScanResult:
    result = ScanResult(scanner_name="pickle")
    hash_key = "sha256" if complete else "sha256_prefix"
    result.metadata["file_hashes"] = {hash_key: sha256}
    result.metadata["file_size"] = size
    result.metadata["file_hashes_complete"] = complete
    result.metadata["file_hashes_bytes_hashed"] = size
    result.finish(success=True)
    return result


def _member_records_for_segments(result: ScanResult, path_segments: list[str]) -> list[dict[str, Any]]:
    member_hashes = result.metadata.get("member_file_hashes")
    assert isinstance(member_hashes, dict)
    records = [
        record
        for record in member_hashes.values()
        if isinstance(record, dict) and record.get("path_segments") == path_segments
    ]
    return records


def _single_member_record(result: ScanResult, path_segments: list[str]) -> dict[str, Any]:
    records = _member_records_for_segments(result, path_segments)
    assert len(records) == 1
    return records[0]


@pytest.mark.parametrize(("reported", "expected"), [(0, 8), (4, 8), (8, 8), (12, 12)])
def test_unrecognized_archive_member_counts_extracted_or_expanded_bytes_once(reported: int, expected: int) -> None:
    parent = ScanResult(scanner_name="zip")
    child = ScanResult(scanner_name="unknown")
    child.bytes_scanned = reported
    parent.merge_member_result(child, "member", extracted_size=8)
    assert parent.bytes_scanned == expected
    assert child.bytes_scanned == reported


def test_merge_member_result_namespaces_duplicate_member_hashes() -> None:
    parent = ScanResult(scanner_name="zip")
    parent.metadata["file_hashes"] = {"sha256": "a" * 64}
    parent.metadata["file_size"] = 100

    parent.merge_member_result(_scan_result_with_sha256("b" * 64), "payload.pkl")
    parent.merge_member_result(_scan_result_with_sha256("b" * 64), "payload.pkl")
    parent.merge_member_result(_scan_result_with_sha256("c" * 64), "payload.pkl")

    assert parent.metadata["file_hashes"]["sha256"] == "a" * 64
    assert parent.metadata["file_size"] == 100
    records = sorted(_member_records_for_segments(parent, ["payload.pkl"]), key=lambda record: record["occurrence"])
    assert [record["occurrence"] for record in records] == [1, 2, 3]
    assert [record["file_hashes"]["sha256"] for record in records] == ["b" * 64, "b" * 64, "c" * 64]
    assert all(record["logical_path"] == "payload.pkl" for record in records)


def test_merge_member_result_uses_reversible_collision_free_member_identity() -> None:
    parent = ScanResult(scanner_name="zip")
    parent.metadata["file_hashes"] = {"sha256": "a" * 64}
    child = ScanResult(scanner_name="zip")
    child.merge_member_result(_scan_result_with_sha256("d" * 64), "inner.pkl")

    parent.merge_member_result(child, "../nested.zip")
    parent.merge_member_result(_scan_result_with_sha256("e" * 64), "../nested.zip:inner.pkl")
    parent.merge_member_result(_scan_result_with_sha256("f" * 64), " payload.pkl")
    parent.merge_member_result(_scan_result_with_sha256("g" * 64), "payload.pkl")
    parent.merge_member_result(_scan_result_with_sha256("h" * 64), "payload.pkl#2")
    parent.merge_member_result(_scan_result_with_sha256("i" * 64), "direct.zip", "inner.pkl")
    parent.merge_member_result(_scan_result_with_sha256("j" * 64), "direct.zip:inner.pkl")

    assert parent.metadata["file_hashes"]["sha256"] == "a" * 64
    assert _single_member_record(parent, ["../nested.zip", "inner.pkl"])["file_hashes"]["sha256"] == "d" * 64
    assert _single_member_record(parent, ["../nested.zip:inner.pkl"])["file_hashes"]["sha256"] == "e" * 64
    assert _single_member_record(parent, [" payload.pkl"])["file_hashes"]["sha256"] == "f" * 64
    assert _single_member_record(parent, ["payload.pkl"])["file_hashes"]["sha256"] == "g" * 64
    assert _single_member_record(parent, ["payload.pkl#2"])["file_hashes"]["sha256"] == "h" * 64
    assert _single_member_record(parent, ["direct.zip", "inner.pkl"])["file_hashes"]["sha256"] == "i" * 64
    assert _single_member_record(parent, ["direct.zip:inner.pkl"])["file_hashes"]["sha256"] == "j" * 64


def test_merge_member_result_preserves_occurrences_after_nested_child_private_state() -> None:
    parent = ScanResult(scanner_name="zip")
    parent.metadata["file_hashes"] = {"sha256": "a" * 64}
    first_child = ScanResult(scanner_name="zip")
    second_child = ScanResult(scanner_name="zip")
    first_child.merge_member_result(_scan_result_with_sha256("b" * 64), "inner.pkl")
    second_child.merge_member_result(_scan_result_with_sha256("c" * 64), "inner.pkl")

    parent.merge_member_result(first_child, "archive.zip")
    parent.merge_member_result(second_child, "archive.zip")

    assert parent.metadata["file_hashes"]["sha256"] == "a" * 64
    records = sorted(
        _member_records_for_segments(parent, ["archive.zip", "inner.pkl"]),
        key=lambda record: record["occurrence"],
    )
    assert [record["occurrence"] for record in records] == [1, 2]
    assert [record["file_hashes"]["sha256"] for record in records] == ["b" * 64, "c" * 64]


def test_merge_member_hash_records_tolerates_duplicate_child_occurrences() -> None:
    parent = ScanResult(scanner_name="zip")
    parent.metadata["file_hashes"] = {"sha256": "a" * 64}
    child = ScanResult(scanner_name="zip")
    child.metadata["member_file_hashes"] = {
        "legacy-first": {
            "file_hashes": {"sha256": "b" * 64},
            "path_segments": ["payload.pkl"],
            "occurrence": 1,
        },
        "legacy-second": {
            "file_hashes": {"sha256": "c" * 64},
            "path_segments": ["payload.pkl"],
            "occurrence": 1,
        },
    }

    parent.merge(child)

    records = sorted(
        _member_records_for_segments(parent, ["payload.pkl"]),
        key=lambda record: record["occurrence"],
    )
    assert [record["occurrence"] for record in records] == [1, 2]
    assert [record["file_hashes"]["sha256"] for record in records] == ["b" * 64, "c" * 64]


def test_merge_member_result_keeps_partial_and_inconclusive_hashes_child_scoped() -> None:
    parent = ScanResult(scanner_name="zip")
    parent.metadata["file_hashes"] = {"sha256": "a" * 64}
    partial = _scan_result_with_sha256("e" * 64, complete=False, size=3)
    mark_inconclusive_scan_result(partial, "zip_entry_scan_incomplete")
    partial.finish(success=False)

    skipped = ScanResult(scanner_name="pickle")
    mark_inconclusive_scan_result(skipped, "configured_archive_member_skip")
    skipped.finish(success=False)

    parent.merge_member_result(partial, "partial.pkl")
    parent.merge_member_result(skipped, "skipped.pkl")

    assert parent.metadata["file_hashes"]["sha256"] == "a" * 64
    partial_record = _single_member_record(parent, ["partial.pkl"])
    assert partial_record["hash_status"] == "partial"
    assert partial_record["hash_complete"] is False
    assert partial_record["sha256_prefix"] == "e" * 64
    assert "file_hashes" not in partial_record
    assert _member_records_for_segments(parent, ["skipped.pkl"]) == []
    assert "zip_entry_scan_incomplete" in parent.metadata["scan_outcome_reasons"]
    assert "configured_archive_member_skip" in parent.metadata["scan_outcome_reasons"]


def test_merge_member_result_bounds_retained_member_hashes_without_quadratic_copying() -> None:
    parent = ScanResult(scanner_name="zip")
    parent.metadata["file_hashes"] = {"sha256": "a" * 64}

    for index in range(MAX_MEMBER_FILE_HASH_RECORDS + 2):
        parent.merge_member_result(_scan_result_with_sha256(f"{index:064x}"[-64:]), "payload.pkl")

    assert len(parent.metadata["member_file_hashes"]) == MAX_MEMBER_FILE_HASH_RECORDS
    assert parent.metadata["member_file_hashes_total"] == MAX_MEMBER_FILE_HASH_RECORDS + 2
    assert parent.metadata["member_file_hashes_truncated"] is True
    assert parent.metadata["member_file_hashes_omitted"] == 2
    records = _member_records_for_segments(parent, ["payload.pkl"])
    assert records[0]["occurrence"] == 1
    assert records[-1]["occurrence"] == MAX_MEMBER_FILE_HASH_RECORDS


def test_merge_member_result_bounds_private_occurrence_state_for_unique_truncated_members() -> None:
    parent = ScanResult(scanner_name="zip")
    parent.metadata["file_hashes"] = {"sha256": "a" * 64}

    for index in range(MAX_MEMBER_FILE_HASH_RECORDS + 2):
        parent.merge_member_result(_scan_result_with_sha256(f"{index:064x}"[-64:]), f"payload-{index}.pkl")

    member_hashes = parent.metadata["member_file_hashes"]
    assert len(member_hashes) == MAX_MEMBER_FILE_HASH_RECORDS
    assert parent.metadata["member_file_hashes_total"] == MAX_MEMBER_FILE_HASH_RECORDS + 2
    assert parent.metadata["member_file_hashes_truncated"] is True
    assert parent.metadata["member_file_hashes_omitted"] == 2

    private_occurrences = parent._private_metadata["member_file_hash_occurrences"]
    assert isinstance(private_occurrences, dict)
    assert len(private_occurrences) == MAX_MEMBER_FILE_HASH_RECORDS
    first_omitted_key = json.dumps([f"payload-{MAX_MEMBER_FILE_HASH_RECORDS}.pkl"], separators=(",", ":"))
    assert first_omitted_key not in private_occurrences
    assert _member_records_for_segments(parent, [f"payload-{MAX_MEMBER_FILE_HASH_RECORDS}.pkl"]) == []


def test_merge_member_result_bounds_retained_member_hash_path_bytes() -> None:
    parent = ScanResult(scanner_name="zip")
    oversized_path = "a" * MAX_MEMBER_FILE_HASH_PATH_BYTES

    parent.merge_member_result(_scan_result_with_sha256("b" * 64), oversized_path)

    assert parent.metadata["member_file_hashes"] == {}
    assert parent.metadata["member_file_hashes_total"] == 1
    assert parent.metadata["member_file_hashes_truncated"] is True
    assert parent.metadata["member_file_hashes_omitted"] == 1
    assert parent._private_metadata["member_file_hash_occurrences"] == {}
    assert parent._private_metadata["member_file_hash_path_bytes"] == 0


def test_scan_config_exports_scanner_specific_options_and_unlimited_size() -> None:
    config = ScanConfigModel.from_dict({"timeout": 137, "max_file_size": 0, "verify_weights": False})
    exported = config.to_dict()
    assert exported["timeout"] == 137
    assert exported["max_file_size"] == 0
    assert exported["verify_weights"] is False
    assert "blacklist_patterns" not in exported


def test_performance_metrics_include_failed_scans() -> None:
    metrics = ScannerPerformanceMetrics()
    assert metrics.get_throughput_mbps() == metrics.get_success_rate() == 0
    metrics.record_scan_result(success=True, scan_time=1, bytes_scanned=1024**2)
    metrics.record_scan_result(success=False, scan_time=1, bytes_scanned=3 * 1024**2)
    assert metrics.failed_scans == 1
    assert metrics.get_success_rate() == 50
    assert metrics.get_throughput_mbps() == 2


def test_streaming_asset_conversion_keeps_models_and_mappings_in_order() -> None:
    existing = AssetModel(path="model.pt", type="pytorch")
    converted = convert_assets_to_models([existing, None, {"path": "config.json", "type": "manifest"}])
    assert [(asset.path, asset.type) for asset in converted] == [("model.pt", "pytorch"), ("config.json", "manifest")]


def test_legacy_report_serializes_nested_evidence_and_counts() -> None:
    issue = Issue(message="payload", severity=IssueSeverity.CRITICAL, timestamp=101.0)
    report = create_audit_result_model(
        {
            "issues": [issue],
            "checks": [
                {"name": "Load", "message": "payload", "status": "failed", "severity": "critical", "timestamp": 102.0},
                Check(name="Read", message="ok", status=CheckStatus.PASSED, timestamp=103.0),
            ],
            "assets": [{"path": "model.pkl", "type": "pickle", "size": 84}],
            "file_metadata": {"model.pkl": {"ml_context": {"overall_confidence": 0.75}, "custom": "value"}},
            "scanner_names": ["pickle"],
            "success": False,
            "has_errors": True,
            "start_time": 100.0,
            "duration": 3.0,
            "bytes_scanned": 80,
            "files_scanned": 1,
            "total_checks": 2,
            "passed_checks": 1,
            "failed_checks": 1,
        }
    )

    data = json.loads(report.model_dump_json(exclude_none=True))
    assert data["scanner_names"] == ["pickle"]
    assert data["success"] is False and data["has_errors"] is True
    assert (data["start_time"], data["duration"]) == (100.0, 3.0)
    assert (data["bytes_scanned"], data["files_scanned"]) == (80, 1)
    assert (data["total_checks"], data["passed_checks"], data["failed_checks"]) == (2, 1, 1)
    (finding,) = data["issues"]
    assert (finding["severity"], finding["message"], finding["timestamp"]) == ("critical", "payload", 101.0)
    failed, passed = data["checks"]
    assert (failed["name"], failed["status"], failed["severity"]) == ("Load", "failed", "critical")
    assert passed["status"] == "passed" and "severity" not in passed
    assert data["assets"] == [{"path": "model.pkl", "type": "pickle", "size": 84}]
    metadata = data["file_metadata"]["model.pkl"]
    assert metadata["ml_context"]["overall_confidence"] == 0.75
    assert metadata["custom"] == "value"


@pytest.mark.parametrize("override", [{"status": "invalid"}, {"timestamp": "yesterday"}])
def test_legacy_report_validates_check_fields(override: dict[str, str]) -> None:
    check = {"name": "Check", "message": "OK", "status": "passed", **override}
    with pytest.raises(ValidationError, match=next(iter(override))):
        create_audit_result_model({"checks": [check]})


def test_merging_checks_keeps_passed_checks_and_failed_evidence() -> None:
    parent = ScanResult(scanner_name="zip")
    parent.add_check(name="Read", passed=True, message="OK")
    child = ScanResult(scanner_name="pickle")
    child.add_issue(
        message="unsafe target",
        severity=IssueSeverity.WARNING,
        location="child.pkl",
        details={"associated_global": "os.system"},
    )

    parent.merge(child)
    data = parent.to_dict()

    assert [(c["message"], c["status"]) for c in data["checks"]] == [("OK", "passed"), ("unsafe target", "failed")]
    (issue,) = data["issues"]
    assert (issue["location"], issue["severity"]) == ("child.pkl", "warning")
    assert issue["details"]["associated_global"] == "os.system"
    assert (data["total_checks"], data["passed_checks"], data["failed_checks"]) == (2, 1, 1)


def test_failed_informational_checks_remain_visible_without_inflating_failure_count() -> None:
    result = ScanResult(scanner_name="test")
    for severity in (IssueSeverity.DEBUG, IssueSeverity.INFO, IssueSeverity.WARNING, IssueSeverity.CRITICAL):
        result.add_check(name=severity.value, passed=False, message="observation", severity=severity)
    data = result.to_dict()
    assert (data["total_checks"], data["passed_checks"], data["failed_checks"]) == (4, 0, 2)
    assert [i["severity"] for i in data["issues"]] == ["debug", "info", "warning", "critical"]
    assert [c["status"] for c in data["checks"]] == ["failed"] * 4


@pytest.mark.parametrize("kind", ["issue", "check"])
def test_finding_converters_copy_dicts_and_use_current_clock(kind: str, monkeypatch: pytest.MonkeyPatch) -> None:
    class TransformingDict(dict[str, object]):
        def copy(self) -> dict[str, object]:
            return {**self, "message": "copied"}

    monkeypatch.setattr(time, "time", lambda: 123.0)
    fields = {"severity": "warning"} if kind == "issue" else {"name": "test", "status": "passed"}
    record = TransformingDict(message="original", **fields)
    converter = convert_issues_to_models if kind == "issue" else convert_checks_to_models
    model = Issue if kind == "issue" else Check
    existing = model.model_validate({"message": "existing", "timestamp": 0.0, **fields})
    prior, result = converter([existing, None, record])
    assert (prior.message, prior.timestamp) == ("existing", 0.0)
    assert (result.message, result.timestamp) == ("copied", 123.0)
    assert record["message"] == "original"
    assert "timestamp" not in record


@pytest.mark.parametrize("field", ["issues", "checks"])
def test_aggregate_findings_keep_direct_construction(field: str, monkeypatch: pytest.MonkeyPatch) -> None:
    class NoCopyDict(dict[str, object]):
        def copy(self) -> dict[str, object]:
            raise AssertionError("aggregate records must be constructed directly")

    def unexpected_clock() -> float:
        raise AssertionError("aggregate records must retain the model timestamp default")

    monkeypatch.setattr(time, "time", unexpected_clock)
    fields = {"severity": "warning"} if field == "issues" else {"name": "test", "status": "passed"}
    result = create_audit_result_model({field: [NoCopyDict(message="original", **fields)]})
    record = getattr(result, field)[0]
    assert record.message == "original"
    assert record.timestamp > 0


def test_counts_inconclusive_routing_among_failed_checks() -> None:
    from modelaudit.scanners.archive_dispatch import incomplete_routing_result
    from modelaudit.utils.file.detection import TENSORFLOW_PROTOBUF_ROUTING_INCONCLUSIVE_FORMAT

    scan = incomplete_routing_result("spm.model", TENSORFLOW_PROTOBUF_ROUTING_INCONCLUSIVE_FORMAT)
    scan.add_check(name="Informational observation", passed=False, message="Metadata", severity=IssueSeverity.INFO)
    scan.add_check(name="Read", passed=True, message="File read")
    aggregate = create_initial_audit_result()
    aggregate.aggregate_scan_result_direct(scan)
    aggregate.finalize_statistics()
    assert not aggregate.success
    assert (aggregate.total_checks, aggregate.passed_checks, aggregate.failed_checks) == (2, 1, 1)


def test_deduplicate_keeps_distinct_post_budget_globals_at_the_same_nested_offset() -> None:
    def hit(module: str, name: str, proximate: bool) -> Issue:
        return Issue(
            message="Nested pickle finding: Dangerous global-like byte pattern found after analysis limit",
            severity=IssueSeverity.CRITICAL,
            location="x.pkl (nested hex pickle at pos 11) (pos 6)",
            details={
                "pickle_rule_code": "POST_BUDGET_GLOBAL",
                "module": module,
                "name": name,
                "nested_details": {"nested_details": {"reduce_proximate": proximate}},
            },
        )

    hits = [hit("copyreg.extension", "code_1", True), hit("os", "system", False), hit("os", "system", True)]
    repeated = hits[2].model_copy(update={"message": hits[2].message + " (match 2)"})
    report = create_audit_result_model({"issues": [*hits, repeated]})
    report.deduplicate_issues()
    assert report.issues == hits
