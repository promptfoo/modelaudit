"""Cache compatibility and preservation of security findings."""

from typing import cast

import pytest

from modelaudit.scanners.base import Check, CheckStatus, Issue, IssueSeverity, ScanResult
from modelaudit.utils.helpers.result_conversion import scan_result_from_dict, scan_result_to_dict


def test_missing_serializer_cannot_produce_a_successful_empty_scan() -> None:
    with pytest.raises(AttributeError, match="to_dict"):
        scan_result_to_dict(scan_result=cast(ScanResult, object()))


def test_cache_preserves_failed_checks_and_rule_identity() -> None:
    result = ScanResult(scanner_name="pickle")
    result.bytes_scanned = 400
    result.success = False
    result.metadata["format"] = "pickle"
    result.issues.append(
        Issue(
            message="Unsafe global",
            location="model.pkl (pos 42)",
            severity=IssueSeverity.CRITICAL,
            details={"global": "os.system"},
            type="dangerous_global",
            why="Runs user code",
            rule_code="S104",
            timestamp=1_700_000_000,
        )
    )
    result.checks.append(
        Check(
            name="REDUCE opcode",
            status=CheckStatus.FAILED,
            message="Invokes os.system",
            severity=IssueSeverity.CRITICAL,
            rule_code="S201",
            timestamp=1_700_000_001,
        )
    )

    cached = scan_result_to_dict(result)

    assert cached["scanner"] == "pickle"
    assert cached["bytes_scanned"] == 400
    assert cached["success"] is False
    assert cached["metadata"]["format"] == "pickle"
    assert cached["issues"][0]["message"] == "Unsafe global"
    assert cached["issues"][0]["rule_code"] == "S104"
    assert cached["issues"][0]["severity"] == "critical"
    assert cached["checks"][0]["name"] == "REDUCE opcode"
    assert cached["checks"][0]["status"] == "failed"
    assert cached["checks"][0]["rule_code"] == "S201"

    # Cached extras cannot establish a producer's authority to override the rule or location.
    for entry in (cached["issues"][0], cached["checks"][0]):
        entry["finding_identity"] = {
            "producer": "directory_owner",
            "fields": {"location": "elsewhere", "rule_code": "S101"},
        }
    restored = scan_result_from_dict(cached)
    assert restored.scanner_name == "pickle"
    assert restored.bytes_scanned == 400
    assert not restored.success
    assert restored.metadata["format"] == "pickle"
    assert restored.issues == result.issues
    assert restored.checks == result.checks


def test_reading_legacy_cache_records_preserves_status_and_severity() -> None:
    restored = scan_result_from_dict(
        {
            "issues": [
                {"severity": "warn"},
                {"severity": "ERROR", "details": "legacy detail"},
                {"severity": "err"},
                {"severity": "unrecognized"},
                {},
            ],
            "checks": [
                {"status": "ok"},
                {"status": "fail", "severity": "warn"},
                {"status": "error"},
                {"status": "skipped"},
                {"status": "unrecognized"},
            ],
        }
    )

    assert restored.scanner_name == "cached"
    assert restored.bytes_scanned == 0
    assert restored.success
    assert [issue.severity for issue in restored.issues] == [
        IssueSeverity.WARNING,
        IssueSeverity.CRITICAL,
        IssueSeverity.CRITICAL,
        IssueSeverity.INFO,
        IssueSeverity.INFO,
    ]
    assert restored.issues[1].details == {"value": "legacy detail"}
    assert [check.status for check in restored.checks] == [
        CheckStatus.PASSED,
        CheckStatus.FAILED,
        CheckStatus.FAILED,
        CheckStatus.SKIPPED,
        CheckStatus.PASSED,
    ]
    assert restored.checks[0].severity is None
    assert restored.checks[1].severity == IssueSeverity.WARNING


def test_explicit_end_time_takes_precedence_over_duration() -> None:
    assert scan_result_from_dict({"duration": 2.5}).duration == 2.5
    assert scan_result_from_dict({"duration": 2.5, "end_time": None}).end_time is None
    assert scan_result_from_dict({"duration": 2.5, "end_time": 1_700_000_100}).end_time == 1_700_000_100


def test_editing_restored_fingerprints_preserves_the_cached_snapshot() -> None:
    fingerprints = {"module.py": {"sha256": "a" * 64}}
    restored = scan_result_from_dict({"_private_metadata": {"call_graph_source_fingerprints": fingerprints}})
    restored._private_metadata["call_graph_source_fingerprints"]["module.py"]["sha256"] = "b" * 64

    assert fingerprints["module.py"]["sha256"] == "a" * 64
    assert "_private_metadata" not in scan_result_to_dict(restored)


def test_cache_preserves_legacy_details_and_distinct_missing_severities() -> None:
    class LegacyDetails:
        def model_dump(self) -> None:
            raise ValueError("unsupported")

        def dict(self) -> dict[str, str]:
            return {"global": "os.system"}

    record = {"details": LegacyDetails(), "status": "fail", "rule_code": "S201"}
    restored = scan_result_from_dict({"checks": [record], "issues": [record]})
    issue, check = restored.issues[0], restored.checks[0]
    assert issue.details == check.details == {"global": "os.system"}
    assert issue.rule_code == check.rule_code == "S201"
    assert issue.severity == IssueSeverity.INFO
    assert check.severity is None
    assert check.status == CheckStatus.FAILED


def test_cache_restores_findings_with_unhashable_text_labels() -> None:
    class Label(str):
        def __eq__(self, other: object) -> bool:
            return {"danger": "critical", "stop": "failed"}.get(super().__str__(), super().__str__()) == other

        def __str__(self) -> str:
            return self

        def lower(self) -> str:
            return Label(super().lower())

    record = {"severity": Label("CRITICAL"), "status": Label("FAILED"), "rule_code": "S201"}
    result = scan_result_from_dict({"issues": [record], "checks": [record]})
    assert result.issues[0].severity is IssueSeverity.CRITICAL
    assert result.checks[0].status is CheckStatus.FAILED
    assert result.checks[0].severity is IssueSeverity.CRITICAL

    wrapped = {"severity": Label("DANGER"), "status": Label("STOP")}
    restored = scan_result_from_dict({"issues": [wrapped], "checks": [wrapped]})
    assert restored.issues[0].severity is IssueSeverity.CRITICAL
    assert restored.checks[0].status is CheckStatus.FAILED


def test_cache_keeps_text_wrapped_by_a_legacy_label() -> None:
    from collections import UserString
    from typing import Any

    class Wrapped(str):
        def __str__(self) -> str:
            return self

        def lower(self) -> Any:
            return UserString(super().lower())

    record = {"severity": Wrapped("CRITICAL"), "status": Wrapped("FAILED"), "rule_code": "S201"}
    result = scan_result_from_dict({"issues": [record], "checks": [record]})
    assert result.issues[0].severity is IssueSeverity.CRITICAL
    assert result.checks[0].status is CheckStatus.FAILED


def test_lazy_record_labels_are_resolved_before_reading_severity_and_status() -> None:
    from typing import Any

    class LazyRecord(dict[str, str]):
        def get(self, key: str, default: Any = None) -> Any:
            if key == "message":
                self["severity"] = "critical"
            if key == "name":
                self["status"] = "failed"
            return super().get(key, default)

    result = scan_result_from_dict(
        {"issues": [LazyRecord(message="unsafe")], "checks": [LazyRecord(name="unsafe", message="unsafe")]}
    )
    assert result.has_errors
    assert result.checks[0].status is CheckStatus.FAILED
    assert result.checks[0].severity is IssueSeverity.CRITICAL


def test_lazy_issue_type_populates_rule_and_timestamp_before_validation() -> None:
    from typing import Any

    class LazyIssue(dict[str, Any]):
        def get(self, key: str, default: Any = None) -> Any:
            if key == "type":
                self.update(rule_code="S201", timestamp=1_700_000_000)
            return super().get(key, default)

    issue = LazyIssue(message="Unsafe global", severity="critical", type="unsafe_global", timestamp=None)
    result = scan_result_from_dict({"issues": [issue]})
    assert result.has_errors
    assert result.issues[0].rule_code == "S201"
    assert result.issues[0].timestamp == 1_700_000_000


def test_lazy_check_can_resolve_severity_during_presence_check() -> None:
    from typing import Any

    class LazyCheck(dict[str, str]):
        def get(self, key: str, default: Any = None) -> Any:
            value = super().get(key, default)
            if key == "severity":
                self["severity"] = "critical"
            return value

    check = LazyCheck(status="failed", message="Unsafe global", severity="pending")
    result = scan_result_from_dict({"checks": [check]})
    assert result.checks[0].severity is IssueSeverity.CRITICAL
