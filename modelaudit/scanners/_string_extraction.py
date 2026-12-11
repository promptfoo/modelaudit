"""Shared bounded printable-string extraction helpers."""

from __future__ import annotations

import re

from ..scanner_results import IssueSeverity, ScanResult, mark_inconclusive_scan_result


def read_binary_prefix(result: ScanResult, path: str, label: str, limit: int) -> bytes | None:
    """Read at most one byte past the scan window to distinguish truncation from an exact fit."""
    result.metadata["max_scan_bytes"] = limit
    try:
        with open(path, "rb") as file:
            data = file.read(limit + 1)
    except OSError as exc:
        reason = f"{label.lower()}_read_failed"
        mark_inconclusive_scan_result(result, reason)
        result.add_check(
            name=f"{label} File Read",
            passed=False,
            message=f"Failed to read {label} file: {exc!s}",
            severity=IssueSeverity.INFO,
            location=path,
            details={
                "exception": str(exc),
                "exception_type": type(exc).__name__,
                "analysis_incomplete": True,
                "scan_outcome_reason": reason,
            },
        )
        return None

    truncated = len(data) > limit
    payload = data[:limit]
    result.bytes_scanned = len(payload)
    result.metadata["scan_truncated"] = truncated
    if truncated:
        mark_inconclusive_scan_result(result, f"{label.lower()}_bounded_read_incomplete")
    result.add_check(
        name=f"{label} Bounded Read",
        passed=not truncated,
        message=(
            f"{label} scan truncated after {limit} bytes (bounded read limit)"
            if truncated
            else f"{label} file read within bounded scan budget"
        ),
        severity=IssueSeverity.INFO if truncated else None,
        location=path,
        details={"max_scan_bytes": limit} if truncated else {"bytes_scanned": len(payload)},
    )
    return payload


def record_string_budget(result: ScanResult, path: str, label: str, count: int, truncated: bool, limit: int) -> None:
    """Record coverage while allowing checks on the extracted strings to continue."""
    result.metadata["extracted_string_count"] = count
    result.metadata["string_extraction_truncated"] = truncated
    if truncated:
        mark_inconclusive_scan_result(result, f"{label.lower()}_string_extraction_limit_exceeded")
    result.add_check(
        name=f"{label} Text Fragment Budget",
        passed=not truncated,
        message=(
            f"{label} text fragment analysis stopped at the configured extraction limit"
            if truncated
            else f"{label} text fragment analysis completed within the configured extraction limit"
        ),
        severity=IssueSeverity.INFO if truncated else None,
        location=path,
        details={"max_extracted_strings": limit, "analysis_incomplete": truncated},
    )


def extract_bounded_printable_strings(
    payload: bytes,
    pattern: re.Pattern[bytes],
    max_strings: int,
    *,
    overlap_chars: int = 0,
) -> tuple[list[str], bool]:
    """Extract candidates and report whether qualifying strings remain uninspected."""
    strings: list[str] = []
    previous_end: int | None = None
    previous_tail = b""
    for match in pattern.finditer(payload):
        raw_text = match.group(0)
        if overlap_chars > 0 and previous_end == match.start():
            raw_text = previous_tail + raw_text
        text = raw_text.decode("utf-8", errors="ignore").strip()
        previous_end = match.end()
        previous_tail = match.group(0)[-overlap_chars:] if overlap_chars > 0 else b""
        if not text:
            continue

        if len(strings) >= max_strings:
            return strings, True
        strings.append(text)

    return strings, False
