"""Restore cached findings without importing scanner implementations."""

import logging
import time
from typing import Any

from ...scanner_results import Check, CheckStatus, Issue, IssueSeverity, ScanResult, _deep_mutable_copy

logger = logging.getLogger(__name__)


_SEVERITIES = {level.value: level for level in IssueSeverity}
_SEVERITIES.update(warn=IssueSeverity.WARNING, error=IssueSeverity.CRITICAL, err=IssueSeverity.CRITICAL)
_STATUSES = {status.value: status for status in CheckStatus}
_STATUSES.update(error=CheckStatus.FAILED, fail=CheckStatus.FAILED)


def _label_key(value: object, labels: dict[str, Any]) -> str:
    """Use legacy equality for string wrappers without relying on their hash."""
    text = str(value).lower()
    if type(text) is str:
        return text
    for key in labels:
        if key == text:
            return key
    return ""


def scan_result_from_dict(result_dict: dict[str, Any]) -> ScanResult:
    """Rebuild current and legacy scan records, preserving explicit null end times."""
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

    for issue in result_dict.get("issues", []):
        try:
            result.issues.append(Issue(**_fields(issue, check=False, scanner_name=scanner_name)))
        except Exception as exc:
            logger.debug("Could not reconstruct issue from cache: %s", exc)

    for check in result_dict.get("checks", []):
        try:
            name = check.get("name", "")
            status = check.get("status", "passed")
            if not isinstance(status, CheckStatus):
                # Missing, legacy "ok"/"success" and unknown values default to passed.
                status = _STATUSES.get(_label_key(status, _STATUSES), CheckStatus.PASSED)
            result.checks.append(Check(name=name, status=status, **_fields(check, check=True)))
        except Exception as exc:
            logger.debug("Could not reconstruct check from cache (name=%s): %s", check.get("name", ""), exc)
    return result


def _fields(record: dict[str, Any], *, check: bool, scanner_name: str = "cached") -> dict[str, Any]:
    # Preserve lazy providers' field order, including the separate check for a missing severity.
    message = record.get("message", "")
    severity = None
    if not check or record.get("severity"):
        severity = record.get("severity")
        if not isinstance(severity, IssueSeverity):
            severity = _SEVERITIES.get(_label_key(severity, _SEVERITIES), IssueSeverity.INFO)
    fields = {
        "message": message,
        "severity": severity,
        "location": record.get("location"),
        "details": _coerce_details(record.get("details", {})),
        "why": record.get("why"),
    }
    if not check:
        fields["type"] = record.get("type", f"{scanner_name}_cached")
    fields["rule_code"] = record.get("rule_code")
    fields["timestamp"] = record.get("timestamp", time.time())
    return fields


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


def scan_result_to_dict(scan_result: ScanResult) -> dict[str, Any]:
    """Use the ScanResult serializer without including private cache metadata."""
    return scan_result.to_dict()
