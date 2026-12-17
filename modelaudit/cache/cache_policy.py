"""Helpers for deciding which scan results are safe to persist in cache."""

import sys
from typing import Any

from modelaudit.models import _metadata_has_incomplete_coverage, _record_is_clean_runtime_version_skip
from modelaudit.scanner_results import (
    ACTIONABLE_FAILED_CHECKS_METADATA_KEY,
    SCANNER_DEPENDENCY_IDS_METADATA_KEY,
    SUPPRESSED_FAILED_CHECKS_METADATA_KEY,
)

_OPERATIONAL_ERROR_INDICATORS = (
    "error during scan",
    "error checking file size",
    "error scanning file",
    "scanning error",
    "memory-mapped scan error",
    "error scanning shard",
    "scanner crashed",
    "scan timeout",
    "scan timed out",
    "scanning timed out",
    "path does not exist",
    "path is not readable",
    "permission denied",
    "no such file or directory",
    "not a directory",
    "is a directory",
    "directory not empty",
    "not installed, cannot scan",
    "package not installed",
    "missing dependency",
    "import error",
    "module not found",
    "out of memory",
    "disk space",
    "too many open files",
    "associated .bin weights file not found",
)
_PRIVATE_EVIDENCE_METADATA_KEYS = (
    ACTIONABLE_FAILED_CHECKS_METADATA_KEY,
    SUPPRESSED_FAILED_CHECKS_METADATA_KEY,
)


def should_cache_scan_result(scan_result: dict[str, Any]) -> bool:
    """Return True when a scan result is stable enough to cache safely."""
    if scan_result.get("success") is False:
        return False

    if _metadata_disqualifies_cache(scan_result.get("metadata")):
        return False

    private_metadata = scan_result.get("_private_metadata")
    if isinstance(private_metadata, dict) and any(key in private_metadata for key in _PRIVATE_EVIDENCE_METADATA_KEYS):
        return False

    from modelaudit.utils.tokenizer_audit import TOKENIZER_AUDIT_CHECK

    for collection_name in ("issues", "checks"):
        collection = scan_result.get(collection_name)
        if not isinstance(collection, list):
            continue

        for entry in collection:
            if not isinstance(entry, dict):
                continue

            # A reference can change without changing the tokenizer or its enclosing archive.
            if entry.get("name") == TOKENIZER_AUDIT_CHECK:
                return False

            if not (
                collection_name == "checks" and _record_is_clean_runtime_version_skip(entry)
            ) and _metadata_disqualifies_cache(entry.get("details")):
                return False

            message = entry.get("message")
            if isinstance(message, str) and any(
                indicator in message.lower() for indicator in _OPERATIONAL_ERROR_INDICATORS
            ):
                return False

    return True


def _metadata_disqualifies_cache(metadata: Any) -> bool:
    """Check all result details, even when a finding also has children."""
    pending = [(metadata, 0)]
    depth_limit = sys.getrecursionlimit()
    # Keep temporary details alive so later copies cannot reuse their IDs.
    seen: dict[int, dict[str, Any]] = {}
    while pending:
        item, depth = pending.pop()
        if not isinstance(item, dict) or id(item) in seen:
            continue
        # A custom getter can return fresh copies of a cycle. Bail out before JSON serialization.
        if depth >= depth_limit:
            return True
        seen[id(item)] = item
        if (
            _metadata_has_incomplete_coverage(item)
            or item.get("operational_error")
            # A verified import depends on the local PyTorch wheel and must be rechecked.
            or item.get("legacy_tensor_rebuild_verified") is True
            or item.get("hidden_pickle_coverage") == "inconclusive"
            or item.get("relaxed_crc") is True
        ):
            return True
        pending.append((item.get("details"), depth + 1))
        findings = item.get("findings")
        if isinstance(findings, (list, tuple, set, frozenset)):
            pending.extend((finding, depth + 1) for finding in findings)
        else:
            pending.append((findings, depth + 1))
    return False


def cached_scan_result_dependencies_available(scan_result: dict[str, Any]) -> bool:
    """Return whether every registered scanner required by a cached result still loads."""
    scanner_ids: set[str] = set()
    scanner_name = scan_result.get("scanner")
    if isinstance(scanner_name, str):
        scanner_ids.add(scanner_name)

    metadata = scan_result.get("metadata")
    if isinstance(metadata, dict):
        dependency_ids = metadata.get(SCANNER_DEPENDENCY_IDS_METADATA_KEY)
        if isinstance(dependency_ids, list):
            scanner_ids.update(scanner_id for scanner_id in dependency_ids if isinstance(scanner_id, str))

    try:
        from modelaudit.scanners import _registry

        for scanner_id in scanner_ids:
            if _registry.get_scanner_info(scanner_id) is None:
                continue
            if _registry.load_scanner_by_id(scanner_id) is None:
                return False
    except Exception:
        return False

    return True
