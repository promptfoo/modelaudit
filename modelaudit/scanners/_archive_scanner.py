"""Shared recursion, byte limits and member reporting for TAR and ZIP."""

from collections.abc import Iterator
from itertools import chain
from typing import Any, ClassVar

from ._archive_locations import rewrite_extracted_member_location
from ._archive_outcomes import mark_archive_scan_incomplete
from .archive_dispatch import NESTED_SCAN_CALLBACK_CONFIG_KEY, scan_nested_file
from .base import BaseScanner, Check, Issue, IssueSeverity, ScanResult

ARCHIVE_MEMBER_COPY_CHUNK_BYTES = 64 * 1024
CRITICAL_SYSTEM_PATHS = [
    "/etc",
    "/bin",
    "/usr",
    "/var",
    "/lib",
    "/boot",
    "/sys",
    "/proc",
    "/dev",
    "/sbin",
    "C:\\Windows",
]


class BaseArchiveScanner(BaseScanner):
    """Keep container-specific preflight, extraction and routing in each scanner."""

    UNLIMITED_ARCHIVE_SIZE: ClassVar[int] = 1024**4
    max_depth: int

    def _archive_limit(self, key: str, default: int, *public_keys: str) -> int:
        """Use the bounded default unless explicitly disabled, then apply any tighter public caps."""
        configured = self.config.get(key)
        limits = [] if configured == 0 else [self._normalize_positive_int_config(configured, default)]
        for public_key in public_keys:
            value = self.config.get(public_key)
            if value is not None and value != 0:
                limits.append(self._normalize_positive_int_config(value, default))
        return min(limits, default=self.UNLIMITED_ARCHIVE_SIZE)

    def _depth_allowed(self, result: ScanResult, path: str, depth: int, *, rule_code: str) -> bool:
        kind = self.name.upper()
        exceeded = depth >= self.max_depth
        details: dict[str, Any] = {"depth": depth, "max_depth": self.max_depth}
        if exceeded:
            reason = f"{self.name}_depth_limit"
            mark_archive_scan_incomplete(result, reason)
            details.update(analysis_incomplete=True, scan_outcome_reason=reason)
        result.add_check(
            name=f"{kind} Depth Bomb Protection",
            passed=not exceeded,
            message=(
                f"Maximum {kind} nesting depth ({self.max_depth}) exceeded"
                if exceeded
                else f"{kind} nesting depth is within safe limits"
            ),
            severity=IssueSeverity.WARNING if exceeded else None,
            rule_code=rule_code if exceeded else None,
            location=path,
            details=details,
        )
        return not exceeded

    def _scan_nested_archive_entry(self, path: str, nested_config: dict[str, Any]) -> ScanResult:
        """Use the core callback in production and registry fallback for standalone scanners."""
        callback = self.config.get(NESTED_SCAN_CALLBACK_CONFIG_KEY)
        if callable(callback):
            return callback(path, nested_config)
        return scan_nested_file(path, nested_config)

    def _rewrite_nested_result_context(
        self, scan_result: ScanResult, tmp_path: str, archive_path: str, entry_name: str
    ) -> None:
        """Replace temporary paths and retain the full chain of nested member names."""
        archive_location = f"{archive_path}:{entry_name}"
        key = f"{self.name}_entry"
        findings: Iterator[Issue | Check] = chain(scan_result.issues, scan_result.checks)
        for finding in findings:
            finding.location = rewrite_extracted_member_location(
                finding.location, tmp_path, archive_location, preserve_non_delimited_suffix=False
            )
            child = finding.details.get(key)
            finding.details[key] = f"{entry_name}:{child}" if isinstance(child, str) and child else entry_name

    def _record_entry_error(
        self, result: ScanResult, path: str, name: str, exc: Exception, *, reason: str | None = None
    ) -> None:
        kind = self.name.upper()
        message = f"Unable to fully inspect {kind} entry" if reason else f"Error scanning {kind} entry"
        reason = reason or f"{self.name}_entry_scan_incomplete"
        mark_archive_scan_incomplete(result, reason)
        result.add_check(
            name=f"{kind} Entry Scan",
            passed=False,
            message=f"{message} {name}: {exc!s}",
            severity=IssueSeverity.INFO,
            rule_code="S902",
            location=f"{path}:{name}",
            details={
                "entry": name,
                "exception": str(exc),
                "exception_type": type(exc).__name__,
                "analysis_incomplete": True,
                "scan_outcome_reason": reason,
            },
        )
