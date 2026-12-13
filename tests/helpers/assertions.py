"""Shared selectors and substring assertions for scanner evidence."""

from modelaudit.models import ModelAuditResultModel
from modelaudit.scanner_results import Check, CheckStatus, ScanResult


def _failed_checks(result: ScanResult | ModelAuditResultModel, check_name: str) -> list[Check]:
    """Keep every matching failure in report order, including repeated findings."""
    return [check for check in result.checks if check.name == check_name and check.status == CheckStatus.FAILED]


def _assert_absent(value: str, *substrings: str) -> None:
    for substring in substrings:
        assert substring not in value


def _assert_present(value: str, *substrings: str) -> None:
    for substring in substrings:
        assert substring in value
