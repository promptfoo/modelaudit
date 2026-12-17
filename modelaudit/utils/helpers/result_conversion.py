"""Restore cached findings without importing scanner implementations."""

import logging
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ...scanner_results import ScanResult

logger = logging.getLogger(__name__)


def _label_key(value: object) -> str:
    """Preserve legacy lowercasing, then use plain text even for an unhashable str subclass."""
    return str.__str__(str(value).lower())


def scan_result_from_dict(result_dict: dict[str, Any]) -> "ScanResult":
    """Rebuild current and legacy scan records, preserving explicit null end times."""
    from ...scanner_results import Check, CheckStatus, Issue, IssueSeverity, ScanResult, _deep_mutable_copy

    scanner_name = result_dict.get("scanner", "cached")
    result = ScanResult(scanner_name=scanner_name)

    if "end_time" in result_dict:
        result.end_time = result_dict["end_time"]
    elif "duration" in result_dict:
        result.end_time = result.start_time + result_dict["duration"]
    else:
        result.end_time = time.time()
    result.metadata.update(result_dict.get("metadata", {}))
    private_metadata = result_dict.get("_private_metadata")
    if isinstance(private_metadata, dict):
        result._private_metadata.update(_deep_mutable_copy(private_metadata))

    result.bytes_scanned = result_dict.get("bytes_scanned", 0)
    result.success = result_dict.get("success", True)

    severities = {level.value: level for level in IssueSeverity}
    severities.update(warn=IssueSeverity.WARNING, error=IssueSeverity.CRITICAL, err=IssueSeverity.CRITICAL)
    statuses = {status.value: status for status in CheckStatus}
    statuses.update(error=CheckStatus.FAILED, fail=CheckStatus.FAILED)

    def fields(record: dict[str, Any], *, check: bool) -> dict[str, Any]:
        severity = record.get("severity")
        if check and not severity:
            severity = None
        elif not isinstance(severity, IssueSeverity):
            severity = severities.get(_label_key(severity), IssueSeverity.INFO)
        return {
            "message": record.get("message", ""),
            "severity": severity,
            "location": record.get("location"),
            "details": _coerce_details(record.get("details", {})),
            "why": record.get("why"),
            "rule_code": record.get("rule_code"),
            "timestamp": record.get("timestamp", time.time()),
        }

    for issue in result_dict.get("issues", []):
        try:
            result.issues.append(Issue(**fields(issue, check=False), type=issue.get("type", f"{scanner_name}_cached")))
        except Exception as exc:
            logger.debug("Could not reconstruct issue from cache: %s", exc)

    for check in result_dict.get("checks", []):
        try:
            status = check.get("status")
            if not isinstance(status, CheckStatus):
                # Missing, legacy "ok"/"success" and unknown values default to passed.
                status = statuses.get(_label_key(status), CheckStatus.PASSED)
            result.checks.append(Check(name=check.get("name", ""), status=status, **fields(check, check=True)))
        except Exception as exc:
            logger.debug("Could not reconstruct check from cache (name=%s): %s", check.get("name", ""), exc)
    return result


def _coerce_details(value: Any) -> dict[str, Any]:
    """Support both Pydantic serializer names and older scalar details."""
    if isinstance(value, dict):
        return value
    for method in ("model_dump", "dict"):
        if hasattr(value, method):
            try:
                value = getattr(value, method)()
                break
            except Exception:
                continue
    return value if isinstance(value, dict) else {"value": value}


def scan_result_to_dict(scan_result: "ScanResult") -> dict[str, Any]:
    """Use the ScanResult serializer without including private cache metadata."""
    return scan_result.to_dict()
