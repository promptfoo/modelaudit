import hashlib
import logging
import os
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

import pytest

from modelaudit.analysis.unified_context import UnifiedMLContext
from modelaudit.config import ModelAuditConfig, set_config
from modelaudit.detectors.network_comm import NetworkCommDetector
from modelaudit.rules import Severity
from modelaudit.scanner_results import mark_inconclusive_scan_result
from modelaudit.scanners.base import (
    FORMAT_VALIDATION_CONFIG_KEY,
    INCONCLUSIVE_SCAN_OUTCOME,
    BaseScanner,
    CheckStatus,
    Issue,
    IssueSeverity,
    ScanResult,
    make_trusted_source_provenance,
)


class PreflightScanner(BaseScanner):
    name = "test_scanner"
    supported_extensions: ClassVar[list[str]] = [".test", ".tst"]

    def scan(self, path: str) -> ScanResult:
        return self._create_scan_result_after_preflight(path)


def _create_hf_cache_model_path(tmp_path: Path, model_id: str, *, cache_root: Path | None = None) -> Path:
    """Create a model file inside a HuggingFace cache-shaped layout."""
    namespace, repo = model_id.split("/", maxsplit=1)
    root = cache_root or (tmp_path / ".cache" / "huggingface" / "hub")
    model_path = root / f"models--{namespace}--{repo}" / "snapshots" / "abc123" / "model.test"
    model_path.parent.mkdir(parents=True, exist_ok=True)
    model_path.write_bytes(b"test")
    return model_path


def _make_whitelisted_scanner(file_path: Path) -> PreflightScanner:
    from modelaudit.whitelists import POPULAR_MODELS

    scanner = PreflightScanner()
    scanner.context = UnifiedMLContext(
        file_path=file_path,
        file_size=100,
        file_type=file_path.suffix,
        model_id=next(iter(POPULAR_MODELS)),
        model_source="huggingface",
    )
    return scanner


def _assert_warning_not_downgraded(scanner: PreflightScanner) -> None:
    result = scanner._create_result()
    result._add_issue("Test warning", severity=IssueSeverity.WARNING)

    assert len(result.issues) == 1
    assert result.issues[0].severity == IssueSeverity.WARNING
    assert result.issues[0].details.get("whitelist_downgrade") is None


def test_default_routing_uses_the_final_extension_case_insensitively() -> None:
    assert PreflightScanner.can_handle("model.TEST")
    assert PreflightScanner.can_handle("model.tst")
    assert not PreflightScanner.can_handle("model.test.txt")
    assert not PreflightScanner.can_handle("model")


def test_unavailable_network_detector_removes_and_suppresses_clean_summaries() -> None:
    scanner = PreflightScanner()
    result = scanner._create_result()
    scanner.summarize_network_communication_findings([], result, "before")

    with patch.object(NetworkCommDetector, "scan", side_effect=ImportError("missing dependency")):
        with pytest.raises(ImportError, match="missing dependency"):
            scanner.collect_network_communication_findings(b"test", raise_on_error=True, result=result)
        assert len(result.checks) == 1 and result.checks[0].status == CheckStatus.PASSED
        assert scanner.collect_network_communication_findings(b"test", result=result) == []
        assert scanner.check_for_network_communication(b"test", result) == 0

    scanner.summarize_network_communication_findings([], result, "after")
    (failure,) = result.checks
    assert failure.rule_code == "S902"
    assert failure.details["coverage_gap"] == "detector_unavailable"
    assert "exception" not in failure.details


def test_detector_summaries_limit_examples_without_dropping_later_risks() -> None:
    scanner = PreflightScanner()
    result = scanner._create_result()
    findings = [
        {"message": "x" * 201, "matched_text": "raw", "severity": "INFO", "domain": "sample"} for _ in range(10)
    ]
    findings.append({"severity": "CRITICAL", "domain": "outside sample"})

    scanner.summarize_jit_script_findings(findings, result)
    scanner.summarize_network_communication_findings(findings, result)

    jit, network = result.checks
    assert (jit.severity, network.severity) == (IssueSeverity.CRITICAL, IssueSeverity.INFO)
    assert network.details["patterns"] == ["sample"]
    for check in (jit, network):
        assert check.details["findings_count"] == check.details["total_findings"] == 11
        assert (
            check.details["findings"] == [{"message": "x" * 200 + "...", "severity": "INFO", "domain": "sample"}] * 10
        )
    assert findings[0]["matched_text"] == "raw" and len(findings[0]["message"]) == 201


def test_collect_network_communication_findings_preserves_positional_result() -> None:
    scanner = PreflightScanner()
    result = scanner._create_result()
    with patch.object(NetworkCommDetector, "scan", side_effect=RuntimeError("detector failure")):
        assert scanner.collect_network_communication_findings(b"payload", "model", True, False, result) == []
    assert result.metadata["analysis_incomplete"] is True
    assert any(
        check.details.get("detector") == "network_communication"
        and check.details.get("coverage_gap") == "analysis_failed"
        for check in result.checks
    )


def test_positional_network_cap_overrides_configuration_without_losing_the_signal() -> None:
    scanner = PreflightScanner({"network_comm_config": {"max_findings": 3}})
    data = b"https://docs.example.com/reference\n" * 3 + b"callback_url=https://evil.example/exfil\n"
    findings = scanner.collect_network_communication_findings(data, "model", True, False, 1)
    assert [f["type"] for f in findings] == ["cc_pattern", "detector_finding_limit"]
    assert findings[-1]["max_findings"] == 1 and findings[-1]["analysis_incomplete"] is True


def test_network_failure_with_a_positional_cap_marks_the_keyword_result() -> None:
    scanner = PreflightScanner()
    result = scanner._create_result()
    with patch.object(NetworkCommDetector, "scan", side_effect=RuntimeError("detector failure")):
        assert scanner.collect_network_communication_findings(b"payload", "model", True, False, 3, result=result) == []
    assert result.metadata["analysis_incomplete"] is True
    assert any(c.details.get("coverage_gap") == "analysis_failed" for c in result.checks)


@pytest.mark.parametrize("exists", [False, True], ids=["missing", "unreadable"])
def test_preflight_stops_at_the_first_path_failure(tmp_path: Path, exists: bool) -> None:
    path = tmp_path / "model.test"
    if exists:
        path.touch()
    with patch.object(os, "access", return_value=False):
        result = PreflightScanner().scan(str(path))
    assert not result.success
    (failure,) = result.issues
    assert failure.severity == IssueSeverity.CRITICAL and failure.location == str(path)
    expected = (
        [("Path Exists", CheckStatus.PASSED), ("Path Readable", CheckStatus.FAILED)]
        if exists
        else [("Path Exists", CheckStatus.FAILED)]
    )
    assert [(c.name, c.status) for c in result.checks] == expected


def test_preflight_accepts_directories_without_file_type_validation(tmp_path: Path) -> None:
    result = PreflightScanner().scan(str(tmp_path))
    assert result.success and not result.issues
    assert not any(c.name == "File Type Validation" for c in result.checks)


@pytest.mark.parametrize("critical", [False, True])
def test_preflight_does_not_reuse_another_files_validated_format(tmp_path: Path, critical: bool) -> None:
    if critical:
        set_config(ModelAuditConfig(severity={"S901": Severity.HIGH}))
    archive = tmp_path / "model.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("payload", "data")
    disguised = tmp_path / "model.h5"
    disguised.write_bytes(b"\x80\x02N.")
    scanner = PreflightScanner({FORMAT_VALIDATION_CONFIG_KEY: {"path": str(archive), "file_type_valid": True}})

    mismatch = scanner.scan(str(disguised))
    assert mismatch.success
    severity = IssueSeverity.CRITICAL if critical else IssueSeverity.INFO
    assert [(i.rule_code, i.severity) for i in mismatch.issues] == [("S901", severity)]
    if critical:
        assert mismatch.end_time is None and "file_size" not in mismatch.metadata
        assert scanner.current_file_path == ""
    else:
        assert mismatch.metadata["file_size"] == disguised.stat().st_size
        assert scanner.current_file_path == str(disguised)
    issue = mismatch.issues[0]
    assert (issue.details["extension_format"], issue.details["header_format"]) == ("hdf5", "pickle")

    result = scanner.scan(str(archive))
    assert scanner.current_file_path == str(archive)
    assert result.scanner_name == "test_scanner" and result.success and not result.issues
    assert result.metadata["file_size"] == archive.stat().st_size
    assert [c.name for c in result.checks] == [
        "Path Exists",
        "Path Readable",
        "File Type Validation",
        "File Size Limit",
    ]
    assert all(c.status == CheckStatus.PASSED for c in result.checks)


def test_tiny_header_does_not_prevent_preflight(tmp_path: Path) -> None:
    path = tmp_path / "tiny.h5"
    path.write_bytes(b"hi")
    result = PreflightScanner().scan(str(path))
    assert result.success and not result.issues


def test_scanner_hashes_include_the_final_partial_chunk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("modelaudit.scanners.base.DEFAULT_READ_CHUNK_SIZE", 4)
    path = tmp_path / "model.test"
    path.write_bytes(b"hello")
    assert PreflightScanner().calculate_file_hashes(str(path)) == {
        "md5": "5d41402abc4b2a76b9719d911017c592",
        "sha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        "sha512": (
            "9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72"
            "323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043"
        ),
    }


@pytest.mark.parametrize("failure", ["constructor", "update", "hexdigest"])
def test_disabled_md5_preserves_strong_integrity_hashes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    monkeypatch.setattr("modelaudit.scanners.base.DEFAULT_READ_CHUNK_SIZE", 4)
    path = tmp_path / "model.test"
    content = b"model data"
    path.write_bytes(content)
    scanner = PreflightScanner()
    result = scanner._create_result()

    error = ValueError("MD5 disabled by system policy")
    with patch.object(hashlib, "md5") as md5:
        if failure == "constructor":
            md5.side_effect = error
        elif failure == "update":
            md5.return_value.update.side_effect = [None, error]
        else:
            md5.return_value.hexdigest.side_effect = error
        scanner.add_file_integrity_check(str(path), result)

    md5.assert_called_once_with(usedforsecurity=False)
    if failure == "update":
        assert md5.return_value.update.call_count == 2
        md5.return_value.hexdigest.assert_not_called()
    hashes = {"md5": None, "sha256": hashlib.sha256(content).hexdigest(), "sha512": hashlib.sha512(content).hexdigest()}
    assert result.metadata["file_hashes"] == hashes
    assert result.checks[0].details == {**hashes, "file_size": len(content)}


def test_issue_serialization_preserves_location_and_structured_details() -> None:
    issue = Issue(message="Review", location="model.pkl", details={"offset": 4})
    output = issue.to_dict()
    assert output["severity"] == "warning"
    assert output["location"] == "model.pkl" and output["details"] == {"offset": 4}
    assert output["message"] == "Review" and output["timestamp"] > 0
    assert str(issue) == "[WARNING] (model.pkl): Review"


@pytest.mark.parametrize(
    ("config", "limit"),
    [
        ({}, 8),
        ({"max_file_size": 0}, 8),
        ({"max_file_size": 4}, 8),
        ({"max_file_size": 0, "max_file_read_size": 4}, 4),
        ({"max_file_read_size": False}, 8),
        ({"max_file_read_size": -1}, 8),
        ({"max_file_read_size": "0"}, 8),
    ],
)
def test_preflight_and_reads_share_the_inclusive_scanner_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, config: dict[str, object], limit: int
) -> None:
    monkeypatch.setattr(PreflightScanner, "default_max_file_read_size", 8)
    scanner = PreflightScanner({"chunk_size": 3, **config})
    path = tmp_path / "model.test"
    data = b"abcdefgh"[:limit]
    path.write_bytes(data)
    assert scanner.scan(str(path)).success
    assert scanner._read_file_safely(str(path)) == data

    path.write_bytes(data + b"!")
    result = scanner.scan(str(path))
    assert not result.success and result.bytes_scanned == 0
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["analysis_incomplete"] is True
    assert result.metadata["scan_outcome_reasons"] == ["max_file_read_size_exceeded"]
    (check,) = [c for c in result.checks if c.name == "File Size Limit"]
    assert check.status == CheckStatus.FAILED and check.details["max_file_read_size"] == limit
    with pytest.raises(ValueError, match="File too large"):
        scanner._read_file_safely(str(path))


def test_zero_scanner_limit_allows_reading_past_the_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(PreflightScanner, "default_max_file_read_size", 8)
    scanner = PreflightScanner({"max_file_read_size": 0})
    path = tmp_path / "model.test"
    path.write_bytes(b"123456789")
    assert scanner.scan(str(path)).success
    assert scanner._read_file_safely(str(path)) == b"123456789"


def test_skipping_preflight_size_check_does_not_unlimit_file_reads(tmp_path: Path) -> None:
    scanner = PreflightScanner({"max_file_read_size": 1})
    path = tmp_path / "model.test"
    path.write_bytes(b"12")
    result = scanner._create_scan_result_after_preflight(str(path), check_size_limit=False)
    names = {c.name for c in result.checks}
    assert result.success and {"Path Exists", "Path Readable"} <= names
    assert "File Size Limit" not in names
    with pytest.raises(ValueError, match="File too large"):
        scanner._read_file_safely(str(path))


def test_read_limit_still_applies_when_file_size_is_unavailable(tmp_path: Path) -> None:
    scanner = PreflightScanner({"max_file_read_size": 8, "chunk_size": 3})
    path = tmp_path / "model.test"
    path.write_bytes(b"123456789")
    with patch.object(os.path, "getsize", side_effect=OSError("stat unavailable")):
        assert scanner.get_file_size(str(path)) == 0
        with pytest.raises(ValueError, match="File read exceeds limit"):
            scanner._read_file_safely(str(path))


def test_interrupt_between_chunks_blocks_partial_reads(tmp_path: Path) -> None:
    path = tmp_path / "model.test"
    path.write_bytes(b"123456789")
    scanner = PreflightScanner({"chunk_size": 3})
    with (
        patch("modelaudit.scanners.base.check_interrupted", side_effect=[None, KeyboardInterrupt]),
        pytest.raises(KeyboardInterrupt),
    ):
        scanner._read_file_safely(str(path))


@pytest.mark.parametrize(
    "name", ["Command/Network Correlation Check", "RKNN Command and Network Indicator Correlation"]
)
def test_whitelist_requires_confirmation_to_exempt_command_network_correlation(name: str, tmp_path: Path) -> None:
    result = _make_whitelisted_scanner(tmp_path / "test.pkl")._create_result()
    for confirmed in (False, True):
        result.add_check(
            name=name,
            passed=False,
            message="Correlated command and process/network indicators detected",
            severity=IssueSeverity.CRITICAL,
            details={"same_fragment_correlation": confirmed},
        )
    for findings in (result.checks, result.issues):
        unconfirmed, active = findings
        assert unconfirmed.severity == IssueSeverity.INFO
        assert unconfirmed.details["whitelist_downgrade"] is True
        assert active.severity == IssueSeverity.CRITICAL
        assert active.details["same_fragment_correlation"] is True
        assert "whitelist_downgrade" not in active.details


@pytest.mark.parametrize(
    "check_name",
    [
        "Blacklist Pattern Check",
        "Command Indicator Check",
        "CoreML Custom Layer Check",
        "CoreML Custom Model Class Check",
        "Embedded PE Detection",
        "External Library Reference Check",
        "Protobuf String Injection Check",
        "Python Operator Detection",
        "Serialized Expression Payload Detection",
        "Suspicious Layer Type Detection",
        "TorchServe Handler Static Analysis",
        "Torch7 Lua Execution Primitive Analysis",
    ],
)
def test_whitelist_does_not_downgrade_active_critical_checks(check_name: str, tmp_path: Path) -> None:
    """Concrete active-payload criticals must still fail whitelisted HF scans."""
    scanner = _make_whitelisted_scanner(tmp_path / "test.pkl")

    result = scanner._create_result()
    result.add_check(
        name=check_name,
        passed=False,
        message="Concrete active execution or runtime-extension evidence detected",
        severity=IssueSeverity.CRITICAL,
    )

    assert result.issues[0].severity == IssueSeverity.CRITICAL
    assert result.issues[0].details.get("whitelist_downgrade") is None
    assert result.checks[0].severity == IssueSeverity.CRITICAL


@pytest.mark.parametrize(
    "check_name",
    [
        "Blacklist Pattern Check",
        "Command Indicator Check",
        "Protobuf String Injection Check",
        "Serialized Expression Payload Detection",
        "Torch7 Lua Execution Primitive Analysis",
    ],
)
def test_whitelist_still_downgrades_warning_variants_of_active_check_names(check_name: str, tmp_path: Path) -> None:
    """Documentation, operational, or uncorrelated warning variants stay whitelist eligible."""
    scanner = _make_whitelisted_scanner(tmp_path / "test.pkl")

    result = scanner._create_result()
    result.add_check(
        name=check_name,
        passed=False,
        message="Uncorrelated or documentation-context indicator detected",
        severity=IssueSeverity.WARNING,
    )

    assert result.issues[0].severity == IssueSeverity.INFO
    assert result.issues[0].details.get("whitelist_downgrade") is True
    assert result.checks[0].severity == IssueSeverity.INFO


def test_whitelist_still_downgrades_rknn_command_only_near_match(tmp_path: Path) -> None:
    """The RKNN correlation exemption must not cover command-only indicators."""
    scanner = _make_whitelisted_scanner(tmp_path / "test.rknn")

    result = scanner._create_result()
    result.add_check(
        name="RKNN Command Indicator Detection",
        passed=False,
        message="Command execution indicators detected in RKNN metadata text",
        severity=IssueSeverity.WARNING,
    )

    assert result.issues[0].severity == IssueSeverity.INFO
    assert result.issues[0].details.get("whitelist_downgrade") is True
    assert result.checks[0].severity == IssueSeverity.INFO


def test_whitelist_still_downgrades_policy_grade_high_severity_url(tmp_path: Path) -> None:
    """Trusted HF provenance may still suppress policy-grade URL findings."""
    scanner = _make_whitelisted_scanner(tmp_path / "test.pkl")

    result = scanner._create_result()
    scanner.add_network_communication_findings(
        [
            {
                "type": "url",
                "message": "Suspicious URL detected: https://example.com/model",
                "severity": "HIGH",
            }
        ],
        result,
    )

    assert result.issues[0].rule_code == "S309"
    assert result.issues[0].severity == IssueSeverity.INFO
    assert result.issues[0].details.get("original_severity") == "CRITICAL"


def test_whitelist_annotations_do_not_leak_through_reused_details(tmp_path: Path) -> None:
    """Internal whitelist markers must not mutate caller-owned evidence."""
    scanner = _make_whitelisted_scanner(tmp_path / "test.pkl")
    shared_details = {"source": "shared detector evidence"}

    result = scanner._create_result()
    result.add_check(
        name="Policy Finding",
        passed=False,
        message="Policy-grade anomaly detected",
        severity=IssueSeverity.WARNING,
        details=shared_details,
    )
    result.add_check(
        name="Command/Network Correlation Check",
        passed=False,
        message="Correlated command and process/network indicators detected",
        severity=IssueSeverity.CRITICAL,
        details=shared_details | {"same_fragment_correlation": True},
    )

    assert shared_details == {"source": "shared detector evidence"}
    result.metadata["analysis_incomplete"] = True
    result.finish(success=False)

    assert result.issues[0].severity == IssueSeverity.WARNING
    assert result.issues[1].severity == IssueSeverity.CRITICAL
    assert result.checks[1].severity == IssueSeverity.CRITICAL
    assert result.issues[1].details.get("whitelist_downgrade_restored") is None


def test_relayed_whitelist_downgrade_can_be_restored_by_parent_metadata(tmp_path: Path) -> None:
    """Composition must retain the provenance needed for fail-closed restoration."""
    scanner = _make_whitelisted_scanner(tmp_path / "test.pkl")

    child = scanner._create_result()
    child.add_check(
        name="Policy Finding",
        passed=False,
        message="Policy-grade anomaly detected",
        severity=IssueSeverity.CRITICAL,
    )
    assert child.issues[0].severity == IssueSeverity.INFO

    parent = scanner._create_result()
    child_issue = child.issues[0]
    parent.add_check(
        name=child_issue.type or "Relayed Security Finding",
        passed=False,
        message=child_issue.message,
        severity=child_issue.severity,
        location=child_issue.location,
        details=child_issue.details,
        why=child_issue.why,
    )

    assert parent.issues[0].details.get("whitelist_downgrade") is True
    assert parent.issues[0].details.get("original_severity") == "CRITICAL"

    parent.metadata["analysis_incomplete"] = True
    parent.finish(success=False)

    assert parent.checks[0].severity == IssueSeverity.CRITICAL
    assert parent.issues[0].severity == IssueSeverity.CRITICAL
    assert parent.issues[0].details.get("whitelist_downgrade_restored") is True


def test_whitelist_disabled() -> None:
    """Test that whitelist can be disabled via config."""
    from modelaudit.whitelists import POPULAR_MODELS

    # Get a model from the whitelist
    whitelisted_model = next(iter(POPULAR_MODELS))

    scanner = PreflightScanner(config={"use_hf_whitelist": False})
    # Create a context with a whitelisted model
    scanner.context = UnifiedMLContext(
        file_path=Path("/tmp/test.pkl"),
        file_size=100,
        file_type=".pkl",
        model_id=whitelisted_model,
        model_source="huggingface",
    )

    _assert_warning_not_downgraded(scanner)


def test_whitelist_staleness_warns_once_only_when_used_after_day_90(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from modelaudit.scanners.base import _warn_if_whitelist_is_stale

    _warn_if_whitelist_is_stale.cache_clear()
    today = datetime(2025, 6, 30, tzinfo=UTC)
    caplog.set_level(logging.WARNING, logger="modelaudit.scanners")
    with patch("modelaudit.scanners.base.datetime", wraps=datetime) as clock:
        clock.now.return_value = today
        generated = "modelaudit.whitelists.WHITELIST_GENERATED_AT"
        monkeypatch.setattr(generated, (today.date() - timedelta(days=90)).isoformat())
        _make_whitelisted_scanner(tmp_path / "recent.pkl")._create_result().add_issue("Anomaly")

        monkeypatch.setattr(generated, (today.date() - timedelta(days=91)).isoformat())
        unknown = _make_whitelisted_scanner(tmp_path / "unknown.pkl")
        assert unknown.context is not None
        unknown.context.model_id = "unknown-author/unknown-model-12345"
        _assert_warning_not_downgraded(unknown)
        assert "HuggingFace whitelist is" not in caplog.text

        for path in ("first.pkl", "second.pkl"):
            result = _make_whitelisted_scanner(tmp_path / path)._create_result()
            result.add_issue("Anomaly")
            assert result.issues[0].severity == IssueSeverity.INFO
    assert caplog.text.count("HuggingFace whitelist is 91 days old") == 1


def test_whitelist_invalid_snapshot_date_does_not_abort_a_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("modelaudit.whitelists.WHITELIST_GENERATED_AT", "unknown")
    result = _make_whitelisted_scanner(tmp_path / "model.pkl")._create_result()
    result.add_issue("Anomaly")
    assert result.issues[0].details["whitelist_downgrade"] is True


def test_whitelist_no_model_id() -> None:
    """Test that files without model ID are not whitelisted."""
    scanner = PreflightScanner()
    # Create a context without a model ID
    scanner.context = UnifiedMLContext(
        file_path=Path("/tmp/test.pkl"),
        file_size=100,
        file_type=".pkl",
        model_id=None,
        model_source=None,
    )

    _assert_warning_not_downgraded(scanner)


def test_whitelist_no_downgrade_local_spoofed_config(tmp_path: Path) -> None:
    """Local config metadata should not make files eligible for whitelist downgrades."""
    whitelisted_model = "Qwen/Qwen2.5-0.5B"
    model_dir = tmp_path / "spoofed-model"
    model_dir.mkdir()
    model_path = model_dir / "model.test"
    model_path.write_bytes(b"test")
    (model_dir / "config.json").write_text(f'{{"_name_or_path": "{whitelisted_model}"}}')

    scanner = PreflightScanner()
    scanner._initialize_context(str(model_path))

    assert scanner.context is not None
    assert scanner.context.model_id == whitelisted_model
    assert scanner.context.model_source == "local"
    assert scanner.context.file_path == model_path
    assert scanner.context.file_size == len(b"test")
    assert scanner.context.file_type == ".test"

    _assert_warning_not_downgraded(scanner)


def test_whitelist_no_downgrade_hf_cache_path_without_explicit_provenance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cache-shaped local paths alone should not qualify for whitelist downgrades."""
    whitelisted_model = "Qwen/Qwen2.5-0.5B"
    monkeypatch.setenv("HF_HOME", str(tmp_path / ".cache" / "huggingface"))
    model_path = _create_hf_cache_model_path(tmp_path, whitelisted_model)

    scanner = PreflightScanner()
    scanner._initialize_context(str(model_path))

    assert scanner.context is not None
    assert scanner.context.model_id == whitelisted_model
    assert scanner.context.model_source == "huggingface_cache"

    _assert_warning_not_downgraded(scanner)


def test_whitelist_downgrade_explicit_hf_provenance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Explicit upstream HuggingFace provenance should still permit downgrades."""
    whitelisted_model = "Qwen/Qwen2.5-0.5B"
    monkeypatch.setenv("HF_HOME", str(tmp_path / ".cache" / "huggingface"))
    model_path = _create_hf_cache_model_path(tmp_path, whitelisted_model)

    scanner = PreflightScanner(
        config={
            "_trusted_source_provenance": make_trusted_source_provenance(
                whitelisted_model,
                "huggingface",
            ),
        }
    )
    scanner._initialize_context(str(model_path))

    assert scanner.context is not None
    assert scanner.context.model_id == whitelisted_model
    assert scanner.context.model_source == "huggingface"

    result = scanner._create_result()
    result._add_issue("Test warning", severity=IssueSeverity.WARNING)

    assert len(result.issues) == 1
    assert result.issues[0].severity == IssueSeverity.INFO
    assert result.issues[0].details.get("whitelist_downgrade") is True
    assert result.issues[0].details.get("original_severity") == "WARNING"


@pytest.mark.parametrize(
    "config",
    [
        {"_source_model_id": "Qwen/Qwen2.5-0.5B", "_source_model_source": "huggingface"},
        {"_trusted_source_provenance": {"model_id": "Qwen/Qwen2.5-0.5B", "model_source": "huggingface"}},
    ],
)
def test_whitelist_ignores_raw_config_provenance_override(tmp_path: Path, config: dict[str, object]) -> None:
    model_path = tmp_path / "plain-model.test"
    model_path.write_bytes(b"test")
    scanner = PreflightScanner(config=config)
    scanner._initialize_context(str(model_path))

    assert scanner.context is not None
    assert scanner.context.model_id is None
    assert scanner.context.model_source is None

    _assert_warning_not_downgraded(scanner)


def test_whitelist_no_downgrade_spoofed_hf_cache_layout(tmp_path: Path) -> None:
    """HF lookalike paths outside the real cache root must not qualify for downgrades."""
    whitelisted_model = "Qwen/Qwen2.5-0.5B"
    model_path = _create_hf_cache_model_path(
        tmp_path,
        whitelisted_model,
        cache_root=tmp_path / "project" / "huggingface" / "hub",
    )

    scanner = PreflightScanner()
    scanner._initialize_context(str(model_path))

    assert scanner.context is not None
    assert scanner.context.model_id is None
    assert scanner.context.model_source is None

    _assert_warning_not_downgraded(scanner)


def test_whitelist_no_downgrade_non_whitelisted_hf_cache_model(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real HF cache paths should not downgrade findings for non-whitelisted models."""
    monkeypatch.setenv("HF_HOME", str(tmp_path / ".cache" / "huggingface"))
    model_path = _create_hf_cache_model_path(tmp_path, "unknown-author/unknown-model-12345")

    scanner = PreflightScanner()
    scanner._initialize_context(str(model_path))

    assert scanner.context is not None
    assert scanner.context.model_id == "unknown-author/unknown-model-12345"
    assert scanner.context.model_source == "huggingface_cache"

    _assert_warning_not_downgraded(scanner)


def test_whitelist_marks_only_failed_policy_checks_and_preserves_detector_details(tmp_path: Path) -> None:
    result = _make_whitelisted_scanner(tmp_path / "model.pkl")._create_result()
    evidence = {"scope": "weights"}
    result.add_issue("Advisory", severity=IssueSeverity.INFO)
    result.add_check(name="Validation", message="Valid", passed=True)
    result.add_check(
        name="Policy", message="Unusual pattern", passed=False, severity=IssueSeverity.WARNING, details=evidence
    )
    result.add_issue("Model anomaly", severity=IssueSeverity.CRITICAL)

    advisory, valid, warning, critical = result.checks
    assert advisory.status == valid.status == CheckStatus.PASSED
    assert advisory.severity == IssueSeverity.INFO
    assert "whitelist_downgrade" not in advisory.details and "whitelist_downgrade" not in valid.details
    assert warning.status == critical.status == CheckStatus.FAILED
    assert warning.name == "Policy"
    lower, higher = result.issues
    for finding in (lower, warning):
        assert finding.severity == IssueSeverity.INFO
        assert finding.details["original_severity"] == "WARNING"
        assert finding.details["whitelist_downgrade"] is True
        assert finding.details["scope"] == "weights"
    for finding in (higher, critical):
        assert finding.severity == IssueSeverity.INFO
        assert finding.details["original_severity"] == "CRITICAL"
        assert finding.details["whitelist_downgrade"] is True
    assert evidence == {"scope": "weights"}


@pytest.mark.parametrize(
    ("name", "message", "rule_code", "details", "severity"),
    [
        ("Active Reducer", "Dangerous reducer invokes posix.system", "S201", {}, IssueSeverity.CRITICAL),
        (
            "RCE CVE",
            "Known vulnerable deserialization construct",
            None,
            {"cve_id": "CVE-2026-1234"},
            IssueSeverity.CRITICAL,
        ),
        (
            "Legacy CVE",
            "Detected CVE-2024-34997 pattern",
            None,
            {"cve": "CVE-2024-34997"},
            IssueSeverity.CRITICAL,
        ),
        ("Traversal", "Path traversal attempt detected", None, {}, IssueSeverity.CRITICAL),
        ("System Path", "Symlink target points to critical system path", "S408", {}, IssueSeverity.CRITICAL),
        ("Incomplete", "Archive scan inconclusive", None, {"analysis_incomplete": True}, IssueSeverity.WARNING),
        # S1xx active code-execution primitives. Messages are deliberately neutral
        # ("Suspicious code pattern detected: ...") so the rule code itself carries
        # the exemption rather than the keyword fallback. Mirrors the emission shape
        # used by `flax_msgpack_scanner._check_suspicious_strings`.
        ("os import", r"Suspicious code pattern detected: import\s+os", "S101", {}, IssueSeverity.CRITICAL),
        ("sys import", r"Suspicious code pattern detected: import\s+sys", "S102", {}, IssueSeverity.CRITICAL),
        (
            "subprocess import",
            r"Suspicious code pattern detected: subprocess\.",
            "S103",
            {},
            IssueSeverity.CRITICAL,
        ),
        ("eval pattern", r"Suspicious code pattern detected: \beval\s*\(", "S104", {}, IssueSeverity.CRITICAL),
        ("compile pattern", r"Suspicious code pattern detected: \bcompile\s*\(", "S105", {}, IssueSeverity.CRITICAL),
        ("__import__ pattern", "Suspicious code pattern detected: __import__", "S106", {}, IssueSeverity.CRITICAL),
        ("importlib", "Suspicious code pattern detected: importlib.import_module", "S107", {}, IssueSeverity.WARNING),
        ("runpy", "Suspicious code pattern detected: runpy.run_module", "S108", {}, IssueSeverity.CRITICAL),
        ("webbrowser", "Suspicious code pattern detected: webbrowser.open", "S109", {}, IssueSeverity.CRITICAL),
        ("ctypes", "Suspicious code pattern detected: ctypes.CDLL", "S110", {}, IssueSeverity.WARNING),
        ("pty", "Suspicious code pattern detected: pty.spawn", "S111", {}, IssueSeverity.CRITICAL),
        ("code", "Suspicious code pattern detected: code.InteractiveConsole", "S112", {}, IssueSeverity.CRITICAL),
        ("types", "Suspicious code pattern detected: types.FunctionType", "S113", {}, IssueSeverity.WARNING),
        ("ast", "Suspicious code pattern detected: ast.parse", "S114", {}, IssueSeverity.WARNING),
        ("builtins access", "Suspicious code pattern detected: __builtins__", "S115", {}, IssueSeverity.WARNING),
        # S3xx active network primitives at HIGH severity. Lower-severity HTTP/SMTP/DNS
        # codes are intentionally omitted so policy-grade findings remain downgradeable.
        ("socket usage", "Network primitive detected: socket call", "S301", {}, IssueSeverity.WARNING),
        ("ftplib usage", "Network primitive detected: ftplib session", "S304", {}, IssueSeverity.WARNING),
        ("telnetlib usage", "Network primitive detected: telnetlib session", "S305", {}, IssueSeverity.WARNING),
        ("exfiltration", "Potential outbound data transfer detected", "S310", {}, IssueSeverity.WARNING),
        # S5xx embedded executable / interpreter content (regression coverage so future
        # refactors of the exempt set do not silently drop them).
        ("Executable", "Executable file detected in archive", "S501", {}, IssueSeverity.WARNING),
        (
            "Executable Fragments",
            "Executable script fragments detected in CatBoost text-bearing sections",
            None,
            {},
            IssueSeverity.WARNING,
        ),
        ("PowerShell", "PowerShell content found in pickle tail", "S506", {}, IssueSeverity.WARNING),
        ("Embedded Python", "Python script embedded in tensor payload", "S507", {}, IssueSeverity.WARNING),
        ("WebAssembly", "WASM module found in model payload", "S509", {}, IssueSeverity.WARNING),
    ],
)
def test_whitelist_does_not_downgrade_active_or_incomplete_findings(
    name: str, message: str, rule_code: str | None, details: dict[str, object], severity: IssueSeverity, tmp_path: Path
) -> None:
    """Trusted provenance must not hide active payloads or incomplete coverage."""
    scanner = _make_whitelisted_scanner(tmp_path / "test.pkl")

    result = scanner._create_result()
    result.add_check(
        name=name,
        passed=False,
        message=message,
        severity=severity,
        details=dict(details),
        rule_code=rule_code,
    )

    assert len(result.issues) == 1
    assert result.issues[0].severity == severity
    assert result.issues[0].details.get("whitelist_downgrade") is None
    assert len(result.checks) == 1
    assert result.checks[0].severity == severity
    assert result.checks[0].details.get("whitelist_downgrade") is None


@pytest.mark.parametrize(
    ("name", "message"),
    [
        # "executable" inside "ExecuTorch" must not exempt an unrelated informational note.
        ("ExecuTorch substring", "ExecuTorch tensor metadata observed"),
        # "rce" inside "enforce"/"source" must not exempt unrelated findings either.
        ("enforce substring", "Tensor enforce_layout flag observed"),
        ("source substring", "Source-tracked metadata observed"),
    ],
)
def test_whitelist_keyword_fallback_uses_word_boundaries(name: str, message: str, tmp_path: Path) -> None:
    """Substring-only matches in unrelated words must not block whitelist downgrades."""
    scanner = _make_whitelisted_scanner(tmp_path / "test.pkl")

    result = scanner._create_result()
    result.add_check(
        name=name,
        passed=False,
        message=message,
        severity=IssueSeverity.WARNING,
    )

    assert result.issues[0].severity == IssueSeverity.INFO
    assert result.issues[0].details.get("whitelist_downgrade") is True
    assert result.issues[0].details.get("original_severity") == "WARNING"


def test_whitelist_does_not_downgrade_result_metadata_operational_errors(tmp_path: Path) -> None:
    """Operational error metadata must preserve fail-closed severities."""
    scanner = _make_whitelisted_scanner(tmp_path / "test.joblib")

    result = scanner._create_result()
    result.metadata["operational_error"] = True
    result.metadata["operational_error_reason"] = "joblib_decompression_failed"
    result.add_check(
        name="Joblib Decompression",
        passed=False,
        message="Error decompressing joblib file",
        severity=IssueSeverity.CRITICAL,
    )

    assert result.issues[0].severity.value == "critical"
    assert result.issues[0].details.get("whitelist_downgrade") is None
    assert result.checks[0].severity == IssueSeverity.CRITICAL
    assert result.checks[0].details.get("whitelist_downgrade") is None


def test_whitelist_restores_downgrade_when_operational_metadata_set_after_check(tmp_path: Path) -> None:
    """Late operational metadata should restore already-downgraded checks."""
    scanner = _make_whitelisted_scanner(tmp_path / "test.joblib")

    result = scanner._create_result()
    result.add_check(
        name="Joblib Decompression",
        passed=False,
        message="Error decompressing joblib file",
        severity=IssueSeverity.CRITICAL,
    )
    assert result.issues[0].severity.value == "info"
    assert result.issues[0].details.get("whitelist_downgrade") is True

    result.metadata["operational_error"] = True
    result.metadata["operational_error_reason"] = "joblib_decompression_failed"
    result.finish(success=False)

    assert result.issues[0].severity.value == "critical"
    assert result.issues[0].details.get("whitelist_downgrade") is None
    assert result.issues[0].details.get("whitelist_downgrade_restored") is True
    assert result.checks[0].severity == IssueSeverity.CRITICAL
    assert result.checks[0].details.get("whitelist_downgrade") is None
    assert result.checks[0].details.get("whitelist_downgrade_restored") is True


def test_finish_recomputes_success_after_restoring_metadata_exempt_severity(tmp_path: Path) -> None:
    """Restored CRITICAL findings must make finished results unsuccessful."""
    scanner = _make_whitelisted_scanner(tmp_path / "test.joblib")

    result = scanner._create_result()
    result.add_check(
        name="Joblib Decompression",
        passed=False,
        message="Error decompressing joblib file",
        severity=IssueSeverity.CRITICAL,
    )
    assert result.issues[0].severity == IssueSeverity.INFO

    result.metadata["operational_error"] = True
    result.metadata["operational_error_reason"] = "joblib_decompression_failed"
    result.finish(success=True)

    assert result.issues[0].severity.value == "critical"
    assert result.checks[0].severity == IssueSeverity.CRITICAL
    assert result.success is False


def test_finished_result_refreshes_whitelist_restore_after_late_inconclusive_metadata(tmp_path: Path) -> None:
    """Post-finish inconclusive metadata should restore downgraded severities."""
    scanner = _make_whitelisted_scanner(tmp_path / "test.pkl")

    result = scanner._create_result()
    result.add_check(
        name="Late Coverage Check",
        passed=False,
        message="High confidence model anomaly detected",
        severity=IssueSeverity.CRITICAL,
    )
    result.finish(success=True)
    assert result.issues[0].severity.value == "info"
    assert result.success is True

    mark_inconclusive_scan_result(result, "streaming_analysis_incomplete")

    assert result.issues[0].severity.value == "critical"
    assert result.issues[0].details.get("whitelist_downgrade") is None
    assert result.issues[0].details.get("whitelist_downgrade_restored") is True
    assert result.checks[0].severity == IssueSeverity.CRITICAL
    assert result.success is False


def test_finish_remembers_pre_finish_metadata_restored_critical(tmp_path: Path) -> None:
    """Pre-finish metadata refreshes must still affect final success."""
    scanner = _make_whitelisted_scanner(tmp_path / "test.pkl")

    result = scanner._create_result()
    result.add_check(
        name="Pre-Finish Coverage Check",
        passed=False,
        message="High confidence model anomaly detected",
        severity=IssueSeverity.CRITICAL,
    )
    assert result.issues[0].severity.value == "info"

    mark_inconclusive_scan_result(result, "streaming_analysis_incomplete")
    assert result.end_time is None
    assert result.issues[0].severity.value == "critical"

    result.finish(success=True)

    assert result.checks[0].severity == IssueSeverity.CRITICAL
    assert result.success is False


def test_whitelist_helper_preserves_detector_original_severity_evidence() -> None:
    """Generic detector evidence must not be treated as internal whitelist state."""
    scanner = PreflightScanner()
    original_details = {"original_severity": "upstream-high", "source": "nested scanner"}

    new_severity, new_details = scanner._apply_whitelist_downgrade(
        IssueSeverity.WARNING,
        original_details,
    )

    assert new_severity == IssueSeverity.WARNING
    assert new_details == original_details
