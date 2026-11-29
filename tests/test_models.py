"""Tests for modelaudit.models module."""

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from modelaudit.core_results import determine_exit_code
from modelaudit.models import (
    AssetModel,
    CopyrightNoticeModel,
    DetectorFinding,
    FileHashesModel,
    FileMetadataModel,
    JITScriptFinding,
    LicenseInfoModel,
    MLContextModel,
    MLFrameworkInfo,
    ModelAuditResultModel,
    NetworkCommFinding,
    NetworkPatternModel,
    ScanConfigModel,
    ScannerCapabilities,
    ScannerPerformanceMetrics,
    SecretsFinding,
    WeightAnalysisModel,
    convert_assets_to_models,
    convert_checks_to_models,
    convert_issues_to_models,
    create_audit_result_model,
    create_initial_audit_result,
    rebuild_models,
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


class TestDetectorFinding:
    """Tests for DetectorFinding model."""

    def test_create_minimal(self):
        """Test creating a DetectorFinding with minimal required fields."""
        finding = DetectorFinding(
            message="Test finding",
            severity="WARNING",
            context="test_context",
        )
        assert finding.message == "Test finding"
        assert finding.severity == "WARNING"
        assert finding.context == "test_context"
        assert finding.confidence == 1.0
        assert finding.details == {}

    def test_create_full(self):
        """Test creating a DetectorFinding with all fields."""
        finding = DetectorFinding(
            message="Test finding",
            severity="CRITICAL",
            context="test_context",
            pattern="test_pattern",
            recommendation="Fix this issue",
            confidence=0.85,
            details={"key": "value"},
        )
        assert finding.pattern == "test_pattern"
        assert finding.recommendation == "Fix this issue"
        assert finding.confidence == 0.85
        assert finding.details == {"key": "value"}

    def test_to_dict(self):
        """Test converting DetectorFinding to dictionary."""
        finding = DetectorFinding(
            message="Test",
            severity="INFO",
            context="ctx",
            pattern=None,
        )
        result = finding.to_dict()
        assert "message" in result
        assert "pattern" not in result  # None values excluded

    def test_confidence_validation(self):
        """Test confidence field validation."""
        with pytest.raises(ValidationError):
            DetectorFinding(
                message="Test",
                severity="WARNING",
                context="ctx",
                confidence=1.5,  # Out of range
            )


class TestJITScriptFinding:
    """Tests for JITScriptFinding model."""

    def test_create_with_all_fields(self):
        """Test creating JITScriptFinding with all fields."""
        finding = JITScriptFinding(
            message="JIT issue",
            severity="WARNING",
            context="pytorch",
            framework="pytorch",
            code_snippet="torch.jit.script",
            type="script",
            operation="compile",
            builtin="eval",
            **{"import": "torch"},  # Use alias
        )
        assert finding.framework == "pytorch"
        assert finding.code_snippet == "torch.jit.script"
        assert finding.import_ == "torch"


class TestNetworkCommFinding:
    """Tests for NetworkCommFinding model."""

    def test_create_with_network_details(self):
        """Test creating NetworkCommFinding with network details."""
        finding = NetworkCommFinding(
            message="Network communication detected",
            severity="WARNING",
            context="model_file",
            url="https://example.com",
            ip_address="192.168.1.1",
            domain="example.com",
            protocol="https",
        )
        assert finding.url == "https://example.com"
        assert finding.ip_address == "192.168.1.1"


class TestSecretsFinding:
    """Tests for SecretsFinding model."""

    def test_create_with_secret_details(self):
        """Test creating SecretsFinding with secret details."""
        finding = SecretsFinding(
            message="Secret detected",
            severity="CRITICAL",
            context="config_file",
            secret_type="api_key",
            location="line 42",
            masked_value="sk_***",
        )
        assert finding.secret_type == "api_key"
        assert finding.masked_value == "sk_***"


class TestDictCompatMixin:
    """Tests for DictCompatMixin functionality."""

    def test_get_method(self):
        """Test dict-style get() method."""
        asset = AssetModel(path="/test/file.pkl", type="pickle")
        assert asset.get("path") == "/test/file.pkl"
        assert asset.get("nonexistent", "default") == "default"

    def test_getitem(self):
        """Test dict-style bracket access."""
        asset = AssetModel(path="/test/file.pkl", type="pickle")
        assert asset["path"] == "/test/file.pkl"

    def test_getitem_keyerror(self):
        """Test KeyError for missing keys."""
        asset = AssetModel(path="/test/file.pkl", type="pickle")
        with pytest.raises(KeyError):
            _ = asset["nonexistent"]

    def test_contains(self):
        """Test 'in' operator."""
        asset = AssetModel(path="/test/file.pkl", type="pickle")
        assert "path" in asset
        assert "nonexistent" not in asset


class TestAssetModel:
    """Tests for AssetModel."""

    def test_create_minimal(self):
        """Test creating AssetModel with minimal fields."""
        asset = AssetModel(path="/test/model.pkl", type="pickle")
        assert asset.path == "/test/model.pkl"
        assert asset.type == "pickle"
        assert asset.size is None

    def test_create_full(self):
        """Test creating AssetModel with all fields."""
        asset = AssetModel(
            path="/test/model.safetensors",
            type="safetensors",
            size=1024,
            tensors=["weight", "bias"],
            keys=["key1"],
            contents=[{"name": "file.txt"}],
        )
        assert asset.tensors == ["weight", "bias"]
        assert asset.keys == ["key1"]


class TestMLFrameworkInfo:
    """Tests for MLFrameworkInfo model."""

    def test_create_framework_info(self):
        """Test creating MLFrameworkInfo."""
        info = MLFrameworkInfo(
            name="pytorch",
            version="2.0.0",
            confidence=0.95,
            indicators=["torch.nn.Module"],
            file_patterns=["*.pt"],
        )
        assert info.name == "pytorch"
        assert info.confidence == 0.95

    def test_default_values(self):
        """Test default values for MLFrameworkInfo."""
        info = MLFrameworkInfo()
        assert info.confidence == 0.0
        assert info.indicators == []


class TestWeightAnalysisModel:
    """Tests for WeightAnalysisModel."""

    def test_create_weight_analysis(self):
        """Test creating WeightAnalysisModel."""
        analysis = WeightAnalysisModel(
            appears_to_be_weights=True,
            weight_confidence=0.9,
            pattern_density=0.8,
            float_ratio=0.95,
        )
        assert analysis.appears_to_be_weights is True
        assert analysis.weight_confidence == 0.9


class TestMLContextModel:
    """Tests for MLContextModel."""

    def test_add_framework(self):
        """Test adding framework to MLContextModel."""
        context = MLContextModel()
        context.add_framework(
            name="pytorch",
            confidence=0.9,
            version="2.0",
            indicators=["torch"],
            file_patterns=["*.pt"],
        )
        assert "pytorch" in context.frameworks
        assert context.overall_confidence == 0.9
        assert context.is_ml_content is True

    def test_set_weight_analysis(self):
        """Test setting weight analysis."""
        context = MLContextModel()
        context.set_weight_analysis(
            {
                "appears_to_be_weights": True,
                "weight_confidence": 0.8,
            }
        )
        assert context.weight_analysis is not None
        assert context.weight_analysis.appears_to_be_weights is True


class TestLicenseInfoModel:
    """Tests for LicenseInfoModel."""

    def test_valid_spdx_id(self):
        """Test valid SPDX ID."""
        license_info = LicenseInfoModel(spdx_id="MIT", name="MIT License")
        assert license_info.spdx_id == "MIT"

    def test_valid_spdx_id_with_special_chars(self):
        """Test SPDX ID with allowed special characters."""
        license_info = LicenseInfoModel(spdx_id="Apache-2.0")
        assert license_info.spdx_id == "Apache-2.0"

    def test_invalid_spdx_id(self):
        """Test invalid SPDX ID raises error."""
        with pytest.raises(ValidationError):
            LicenseInfoModel(spdx_id="Invalid@License!")


class TestCopyrightNoticeModel:
    """Tests for CopyrightNoticeModel."""

    def test_valid_year(self):
        """Test valid year format."""
        notice = CopyrightNoticeModel(holder="Test Corp", year="2023")
        assert notice.year == "2023"

    def test_valid_year_range(self):
        """Test valid year range format."""
        notice = CopyrightNoticeModel(holder="Test Corp", year="2020-2023")
        assert notice.year == "2020-2023"

    def test_invalid_year(self):
        """Test invalid year format raises error."""
        with pytest.raises(ValidationError):
            CopyrightNoticeModel(holder="Test Corp", year="invalid")


class TestFileHashesModel:
    """Tests for FileHashesModel."""

    def test_valid_hashes(self):
        """Test valid hash formats."""
        hashes = FileHashesModel(
            md5="d41d8cd98f00b204e9800998ecf8427e",
            sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        assert hashes.md5 is not None
        assert hashes.sha256 is not None

    def test_has_any_hash(self):
        """Test has_any_hash method."""
        hashes = FileHashesModel(sha256="a" * 64)
        assert hashes.has_any_hash() is True

        prefix_hashes = FileHashesModel(sha256_prefix="b" * 64)
        assert prefix_hashes.has_any_hash() is True

        empty_hashes = FileHashesModel()
        assert empty_hashes.has_any_hash() is False

    def test_get_strongest_hash(self):
        """Test get_strongest_hash method."""
        hashes = FileHashesModel(
            md5="d" * 32,
            sha256="a" * 64,
        )
        result = hashes.get_strongest_hash()
        assert result == ("sha256", "a" * 64)

    def test_get_strongest_hash_priority(self):
        """Test hash priority order."""
        # SHA512 is strongest
        hashes = FileHashesModel(sha512="b" * 128)
        result = hashes.get_strongest_hash()
        assert result is not None
        assert result[0] == "sha512"

        # SHA256 next
        hashes = FileHashesModel(sha256="a" * 64, sha1="c" * 40)
        result = hashes.get_strongest_hash()
        assert result is not None
        assert result[0] == "sha256"

    def test_get_strongest_hash_none(self):
        """Test get_strongest_hash returns None when empty."""
        hashes = FileHashesModel()
        assert hashes.get_strongest_hash() is None

    def test_get_strongest_hash_ignores_partial_prefix(self):
        """Partial prefix hashes must not be returned as complete identity."""
        hashes = FileHashesModel(sha256_prefix="b" * 64)
        assert hashes.get_strongest_hash() is None

    def test_partial_hash_serializes_as_prefix_only(self):
        """JSON metadata should expose partial hashes only under the prefix key."""
        metadata = FileMetadataModel(file_hashes=FileHashesModel(sha256_prefix="c" * 64))

        dumped = metadata.model_dump(mode="json", exclude_none=True)

        assert dumped["file_hashes"] == {"sha256_prefix": "c" * 64}


class TestFileMetadataModel:
    """Tests for FileMetadataModel."""

    def test_add_license_info(self):
        """Test adding license info."""
        metadata = FileMetadataModel()
        metadata.add_license_info(
            spdx_id="MIT",
            name="MIT License",
            confidence=0.9,
        )
        assert len(metadata.license_info) == 1

    def test_add_license_info_with_url(self):
        """Test adding license info with URL."""
        metadata = FileMetadataModel()
        metadata.add_license_info(
            spdx_id="MIT",
            url="https://opensource.org/licenses/MIT",
        )
        assert metadata.license_info[0].url is not None

    def test_add_license_info_invalid_url(self):
        """Test adding license info with invalid URL."""
        metadata = FileMetadataModel()
        metadata.add_license_info(
            spdx_id="MIT",
            url="not-a-url",
        )
        assert metadata.license_info[0].url is None

    def test_add_copyright_notice(self):
        """Test adding copyright notice."""
        metadata = FileMetadataModel()
        metadata.add_copyright_notice(
            holder="Test Corp",
            years="2023",
            notice_text="Copyright 2023 Test Corp",
        )
        assert len(metadata.copyright_notices) == 1

    def test_set_file_hashes(self):
        """Test setting file hashes."""
        metadata = FileMetadataModel()
        metadata.set_file_hashes({"sha256": "a" * 64})
        assert metadata.file_hashes is not None

    def test_set_file_hashes_preserves_sha256_prefix(self) -> None:
        """Test setting bounded prefix hashes."""
        metadata = FileMetadataModel()
        metadata.set_file_hashes({"sha256_prefix": "a" * 64})
        assert metadata.file_hashes is not None
        assert metadata.file_hashes.sha256_prefix == "a" * 64
        assert metadata.file_hashes.get_strongest_hash() is None

    def test_calculate_risk_score(self):
        """Test risk score calculation."""
        metadata = FileMetadataModel(suspicious_count=5)
        score = metadata.calculate_risk_score()
        assert score > 0
        assert metadata.risk_score == score

    def test_calculate_risk_score_with_ml_context(self):
        """Test risk score with ML context."""
        ml_context = MLContextModel(overall_confidence=0.9, is_ml_content=True)
        metadata = FileMetadataModel(ml_context=ml_context)
        score = metadata.calculate_risk_score()
        assert score >= 0.1

    def test_calculate_risk_score_capped(self):
        """Test risk score is capped at 1.0."""
        metadata = FileMetadataModel(
            suspicious_count=100,
            max_stack_depth=100,
        )
        score = metadata.calculate_risk_score()
        assert score <= 1.0


def _aggregate_scan_result(result: ModelAuditResultModel, **fields: Any) -> None:
    result.aggregate_scan_result({"issues": [], "checks": [], "assets": [], **fields})


class TestModelAuditResultModel:
    """Tests for ModelAuditResultModel."""

    def test_create_initial_result(self):
        """Test creating initial audit result."""
        result = create_initial_audit_result()
        assert result.bytes_scanned == 0
        assert result.files_scanned == 0
        assert result.has_errors is False

    def test_aggregate_scan_result(self) -> None:
        """Test aggregating scan results."""
        result = create_initial_audit_result()
        _aggregate_scan_result(
            result,
            bytes_scanned=1000,
            files_scanned=1,
        )
        assert result.bytes_scanned == 1000
        assert result.files_scanned == 1

    def test_aggregate_scan_result_with_issues(self) -> None:
        """Test aggregating results with issues."""
        result = create_initial_audit_result()
        _aggregate_scan_result(
            result,
            bytes_scanned=500,
            files_scanned=1,
            issues=[
                {
                    "message": "Test issue",
                    "severity": "warning",  # lowercase for enum
                    "timestamp": time.time(),
                }
            ],
        )
        assert len(result.issues) == 1

    def test_aggregate_with_has_errors(self) -> None:
        """Test aggregating results with errors."""
        result = create_initial_audit_result()
        _aggregate_scan_result(
            result,
            bytes_scanned=100,
            files_scanned=1,
            has_errors=True,
        )
        assert result.has_errors is True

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


class TestScanConfigModel:
    """Tests for ScanConfigModel."""

    def test_default_values(self):
        """Test default configuration values."""
        config = ScanConfigModel()
        assert config.timeout == 3600
        assert config.max_file_size == 0
        assert config.enable_progress is True

    def test_custom_values(self):
        """Test custom configuration values."""
        config = ScanConfigModel(
            timeout=600,
            max_file_size=1024 * 1024,
            verbose=True,
        )
        assert config.timeout == 600
        assert config.verbose is True

    def test_to_dict(self):
        """Test converting to dictionary."""
        config = ScanConfigModel(timeout=300)
        result = config.to_dict()
        assert result["timeout"] == 300

    def test_from_dict(self):
        """Test creating from dictionary."""
        config = ScanConfigModel.from_dict({"timeout": 100, "verbose": True})
        assert config.timeout == 100
        assert config.verbose is True


class TestNetworkPatternModel:
    """Tests for NetworkPatternModel."""

    def test_create_pattern(self):
        """Test creating network pattern."""
        pattern = NetworkPatternModel(
            pattern=r"https?://.*",
            category="url",
            description="URL detection",
        )
        assert pattern.pattern == r"https?://.*"
        assert pattern.severity == "warning"

    def test_immutable(self):
        """Test pattern is immutable (frozen)."""
        pattern = NetworkPatternModel(
            pattern="test",
            category="url",
            description="test",
        )
        with pytest.raises(ValidationError):
            pattern.pattern = "new_pattern"  # type: ignore[misc]


class TestScannerCapabilities:
    """Tests for ScannerCapabilities model."""

    def test_default_capabilities(self):
        """Test default capability values."""
        caps = ScannerCapabilities()
        assert caps.can_stream is False
        assert caps.parallel_safe is True
        assert caps.detects_malicious_code is True


class TestScannerPerformanceMetrics:
    """Tests for ScannerPerformanceMetrics model."""

    def test_initial_state(self):
        """Test initial metrics state."""
        metrics = ScannerPerformanceMetrics()
        assert metrics.total_scans == 0
        assert metrics.get_success_rate() == 0.0

    def test_record_scan_result(self):
        """Test recording scan results."""
        metrics = ScannerPerformanceMetrics()
        metrics.record_scan_result(success=True, scan_time=1.0, bytes_scanned=1000)
        assert metrics.total_scans == 1
        assert metrics.successful_scans == 1
        assert metrics.total_bytes_scanned == 1000

    def test_record_failed_scan(self):
        """Test recording failed scan."""
        metrics = ScannerPerformanceMetrics()
        metrics.record_scan_result(success=False, scan_time=0.5, bytes_scanned=500)
        assert metrics.failed_scans == 1

    def test_success_rate(self):
        """Test success rate calculation."""
        metrics = ScannerPerformanceMetrics()
        metrics.record_scan_result(success=True, scan_time=1.0, bytes_scanned=1000)
        metrics.record_scan_result(success=True, scan_time=1.0, bytes_scanned=1000)
        metrics.record_scan_result(success=False, scan_time=1.0, bytes_scanned=1000)
        assert abs(metrics.get_success_rate() - 66.67) < 1

    def test_throughput(self):
        """Test throughput calculation."""
        metrics = ScannerPerformanceMetrics()
        metrics.record_scan_result(
            success=True,
            scan_time=1.0,
            bytes_scanned=1024 * 1024,  # 1 MB
        )
        throughput = metrics.get_throughput_mbps()
        assert throughput > 0


class TestConversionFunctions:
    """Tests for conversion helper functions."""

    def test_convert_issues_to_models_from_dict(self):
        """Test converting issue dicts to models."""
        issues = [
            {"message": "Test", "severity": "warning", "timestamp": time.time()},
        ]
        result = convert_issues_to_models(issues)
        assert len(result) == 1
        assert isinstance(result[0], Issue)

    def test_convert_issues_to_models_from_issue(self):
        """Test converting Issue objects."""
        issue = Issue(message="Test", severity=IssueSeverity.WARNING, timestamp=time.time())
        result = convert_issues_to_models([issue])
        assert len(result) == 1

    def test_convert_issues_to_models_adds_timestamp(self):
        """Test that timestamp is added if missing."""
        issues = [{"message": "Test", "severity": "warning"}]
        result = convert_issues_to_models(issues)
        assert result[0].timestamp is not None

    def test_convert_checks_to_models(self):
        """Test converting check dicts to models."""
        checks = [
            {
                "name": "test_check",
                "status": "passed",
                "message": "OK",
                "timestamp": time.time(),
            },
        ]
        result = convert_checks_to_models(checks)
        assert len(result) == 1

    def test_convert_assets_to_models(self):
        """Test converting asset dicts to models."""
        assets = [
            {"path": "/test/file.pkl", "type": "pickle"},
        ]
        result = convert_assets_to_models(assets)
        assert len(result) == 1
        assert isinstance(result[0], AssetModel)

    def test_convert_assets_from_model(self):
        """Test converting AssetModel objects."""
        asset = AssetModel(path="/test", type="pickle")
        result = convert_assets_to_models([asset])
        assert len(result) == 1


class TestCreateAuditResultModel:
    """Tests for create_audit_result_model function."""

    def test_create_from_aggregated_results(self):
        """Test creating model from aggregated results."""
        aggregated = {
            "bytes_scanned": 1000,
            "files_scanned": 5,
            "issues": [],
            "checks": [],
            "assets": [],
            "has_errors": False,
            "scanner_names": ["PickleScanner"],
            "file_metadata": {},
            "start_time": time.time(),
            "duration": 1.5,
            "total_checks": 10,
            "passed_checks": 9,
            "failed_checks": 1,
        }
        result = create_audit_result_model(aggregated)
        assert result.bytes_scanned == 1000
        assert result.files_scanned == 5


class TestRebuildModels:
    """Tests for rebuild_models function."""

    def test_rebuild_models(self):
        """Test that rebuild_models doesn't raise errors."""
        # Should not raise
        rebuild_models()


@pytest.mark.parametrize("kind", ["issue", "check"])
def test_finding_converters_copy_dicts_and_use_current_clock(kind: str, monkeypatch: pytest.MonkeyPatch) -> None:
    class TransformingDict(dict[str, object]):
        def copy(self) -> dict[str, object]:
            return {**self, "message": "copied"}

    monkeypatch.setattr(time, "time", lambda: 123.0)
    fields = {"severity": "warning"} if kind == "issue" else {"name": "test", "status": "passed"}
    record = TransformingDict(message="original", **fields)
    converter = convert_issues_to_models if kind == "issue" else convert_checks_to_models
    result = converter([record])[0]
    assert result.message == "copied"
    assert result.timestamp == 123.0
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
    from modelaudit.scanners.archive_dispatch import _make_incomplete_tensorflow_protobuf_routing_result

    scan = _make_incomplete_tensorflow_protobuf_routing_result("spm.model")
    scan.add_check(name="Informational observation", passed=False, message="Metadata", severity=IssueSeverity.INFO)
    scan.add_check(name="Read", passed=True, message="File read")
    aggregate = create_initial_audit_result()
    aggregate.aggregate_scan_result_direct(scan)
    aggregate.finalize_statistics()
    assert not aggregate.success
    assert (aggregate.total_checks, aggregate.passed_checks, aggregate.failed_checks) == (2, 1, 1)
