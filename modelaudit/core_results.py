"""Result aggregation helpers for core scanning flows."""

from __future__ import annotations

# These modules used to load here through telemetry. Their position relative
# to PickleScan's trust snapshot affects warnings in both CLI and API scans.
import argparse  # noqa: F401
import asyncio  # noqa: F401
import logging
import os
import queue  # noqa: F401
import time
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any

from modelaudit.finding_identity import finding_identity, preserve_finding_identity
from modelaudit.models import (
    ModelAuditResultModel,
    _details_have_incomplete_coverage,
    _file_metadata_reports_scanner_failure,
    _metadata_has_coverage_only_operational_error,
    _metadata_has_incomplete_coverage,
    _metadata_value,
    _normalized_enum_value,
    _record_has_incomplete_coverage,
    _record_has_security_severity,
)
from modelaudit.scanner_results import (
    SUPPRESSED_FAILED_CHECKS_METADATA_KEY,
    Check,
    CheckStatus,
    Issue,
    IssueSeverity,
    ScanResult,
    mark_inconclusive_scan_result,
    normalize_unclassified_scan_failure,
)
from modelaudit.telemetry import record_issue_found
from modelaudit.utils.helpers.assets import asset_from_scan_result
from modelaudit.utils.tokenizer_audit import TOKENIZER_AUDIT_CHECK

logger = logging.getLogger("modelaudit.core.results")

OPERATIONAL_ERROR_METADATA_KEY = "operational_error"
OPERATIONAL_ERROR_REASON_METADATA_KEY = "operational_error_reason"
ANALYSIS_INCOMPLETE_METADATA_KEY = "analysis_incomplete"
SCAN_OUTCOME_METADATA_KEY = "scan_outcome"
SCAN_OUTCOME_REASON_METADATA_KEY = "scan_outcome_reason"
SCAN_OUTCOME_REASONS_METADATA_KEY = "scan_outcome_reasons"
UNCHECKED_WEIGHTS = "required_weights_not_analyzed"
_SHARD_FAMILY_PATH_DETAIL_KEYS = frozenset(
    {
        "duplicate_shards",
        "location",
        "missing_shards",
        "out_of_scope_shards",
        "path",
        "paths",
        "shard",
        "shard_path",
        "shard_paths",
        "shards",
        "unreadable_shards",
        "unvalidated_shards",
    }
)
_SHARD_FAMILY_NESTED_DETAIL_KEYS = frozenset({"details", "findings"})

# Keep the core entry points bound to the same result and coverage rules used by the models.
metadata_has_coverage_only_operational_error = _metadata_has_coverage_only_operational_error
mark_inconclusive_scan_outcome = mark_inconclusive_scan_result
metadata_has_incomplete_coverage = _metadata_has_incomplete_coverage
details_have_incomplete_coverage = _details_have_incomplete_coverage
record_details_have_incomplete_coverage = _record_has_incomplete_coverage


def mark_operational_scan_error(scan_result: ScanResult, reason: str) -> None:
    """Mark a scan result as an operational failure for exit-code aggregation."""
    scan_result.metadata[OPERATIONAL_ERROR_METADATA_KEY] = True
    scan_result.metadata[OPERATIONAL_ERROR_REASON_METADATA_KEY] = reason
    scan_result._refresh_metadata_dependent_state()


def scan_result_has_operational_error(scan_result: ScanResult) -> bool:
    """Return True when a scan result represents an operational failure."""
    metadata = scan_result.metadata or {}
    explicit_flag = metadata.get(OPERATIONAL_ERROR_METADATA_KEY)
    return bool(explicit_flag) and not metadata_has_coverage_only_operational_error(metadata)


def results_have_operational_error(results: ModelAuditResultModel) -> bool:
    """Return True when aggregated results include an operational failure."""
    if getattr(results, "has_errors", False):
        return True

    return any(
        bool(metadata.get(OPERATIONAL_ERROR_METADATA_KEY))
        and not metadata_has_coverage_only_operational_error(metadata)
        for metadata in (results.file_metadata or {}).values()
    )


def details_match_shard_family_paths(
    details: Any,
    path_matches: Callable[[str], bool],
    *,
    _depth: int = 0,
) -> bool:
    """Return True when shard/path detail fields match a shard family."""
    if details is None or _depth >= 4:
        return False
    if isinstance(details, str):
        return path_matches(details)
    if isinstance(details, (list, tuple, set, frozenset)):
        return any(details_match_shard_family_paths(item, path_matches, _depth=_depth + 1) for item in details)
    if not isinstance(details, dict):
        return False

    for key, value in details.items():
        if (
            key in _SHARD_FAMILY_PATH_DETAIL_KEYS or key in _SHARD_FAMILY_NESTED_DETAIL_KEYS
        ) and details_match_shard_family_paths(value, path_matches, _depth=_depth + 1):
            return True
    return False


def _location_matches_file_path(location: str, file_path: str) -> bool:
    if location == file_path:
        return True
    if not location.startswith(file_path):
        return False

    suffix = location[len(file_path) :]
    if not suffix:
        return True

    separators = {":", " ", "#", "(", "[", os.sep}
    if os.altsep:
        separators.add(os.altsep)
    return suffix[:1] in separators


def records_have_incomplete_coverage(
    records: Iterable[Any] | None,
    *,
    allow_skipped_check_exemption: bool = False,
) -> bool:
    """Return True when any retained issue/check carries incomplete coverage details."""
    if records is None:
        return False
    try:
        return any(
            record_details_have_incomplete_coverage(
                record,
                allow_skipped_check_exemption=allow_skipped_check_exemption,
            )
            for record in records
        )
    except TypeError:
        return False


def record_has_incomplete_coverage_for_path(
    record: Any,
    file_path: str,
    *,
    allow_skipped_check_exemption: bool = False,
) -> bool:
    """Return True when a retained issue/check marks a specific file's coverage incomplete."""
    if not record_details_have_incomplete_coverage(
        record,
        allow_skipped_check_exemption=allow_skipped_check_exemption,
    ):
        return False

    location = _metadata_value(record, "location")
    if not isinstance(location, str) or not location:
        return True

    file_path_str = str(file_path)
    if _location_matches_file_path(location, file_path_str):
        return True
    file_name = Path(file_path_str).name
    if file_name and _location_matches_file_path(location, file_name):
        return True

    try:
        resolved_file_path = str(Path(file_path_str).resolve(strict=False))
        if _location_matches_file_path(location, resolved_file_path):
            return True
        if Path(location).resolve(strict=False) == Path(file_path_str).resolve(strict=False):
            return True
    except (OSError, RuntimeError, ValueError):
        # Malformed or unresolvable locations still use the lexical fallback below.
        pass

    return False


def records_have_incomplete_coverage_for_path(
    records: Iterable[Any] | None,
    file_path: str,
    *,
    allow_skipped_check_exemption: bool = False,
) -> bool:
    """Return True when retained issue/check details make a file unsafe to treat as covered."""
    if records is None:
        return False
    try:
        return any(
            record_has_incomplete_coverage_for_path(
                record,
                file_path,
                allow_skipped_check_exemption=allow_skipped_check_exemption,
            )
            for record in records
        )
    except TypeError:
        return False


def _location_is_within_directory(location: str, directory_path: str) -> bool:
    if _location_matches_file_path(location, directory_path):
        return True

    try:
        resolved_directory = Path(directory_path).resolve(strict=False)
        resolved_location = Path(location).resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return False

    try:
        return resolved_location == resolved_directory or resolved_location.is_relative_to(resolved_directory)
    except ValueError:
        return False


def record_has_incomplete_coverage_under_directory(
    record: Any,
    directory_path: str,
    *,
    allow_skipped_check_exemption: bool = False,
) -> bool:
    """Return True when a retained issue/check makes a directory unsafe to blanket-cover."""
    if not record_details_have_incomplete_coverage(
        record,
        allow_skipped_check_exemption=allow_skipped_check_exemption,
    ):
        return False

    location = _metadata_value(record, "location")
    if not isinstance(location, str) or not location:
        return True

    return _location_is_within_directory(location, str(directory_path))


def records_have_incomplete_coverage_under_directory(
    records: Iterable[Any] | None,
    directory_path: str,
    *,
    allow_skipped_check_exemption: bool = False,
) -> bool:
    """Return True when retained issue/check details make a directory unsafe to blanket-cover."""
    if records is None:
        return False
    try:
        return any(
            record_has_incomplete_coverage_under_directory(
                record,
                directory_path,
                allow_skipped_check_exemption=allow_skipped_check_exemption,
            )
            for record in records
        )
    except TypeError:
        return False


def results_have_incomplete_coverage_under_directory(
    results: ModelAuditResultModel,
    directory_path: str,
) -> bool:
    """Return True when a directory subtree has incomplete or failed scan coverage."""
    for asset in results.assets or []:
        asset_path = getattr(asset, "path", None)
        if not isinstance(asset_path, str) or not _location_is_within_directory(asset_path, directory_path):
            continue
        if getattr(asset, "type", None) == "error":
            return True

    for metadata_path, metadata in (results.file_metadata or {}).items():
        if not _location_is_within_directory(metadata_path, directory_path):
            continue
        if _metadata_value(metadata, OPERATIONAL_ERROR_METADATA_KEY) is True or metadata_has_incomplete_coverage(
            metadata
        ):
            return True

    if records_have_incomplete_coverage_under_directory(results.issues, directory_path):
        return True
    return records_have_incomplete_coverage_under_directory(
        results.checks,
        directory_path,
        allow_skipped_check_exemption=True,
    )


def results_have_inconclusive_outcome(results: ModelAuditResultModel) -> bool:
    """Return True when any scanned file has incomplete coverage."""
    if any(metadata_has_incomplete_coverage(metadata) for metadata in (results.file_metadata or {}).values()):
        return True
    if records_have_incomplete_coverage(results.issues):
        return True
    return records_have_incomplete_coverage(results.checks, allow_skipped_check_exemption=True)


def _record_is_failed_security_check(record: Any) -> bool:
    status = _normalized_enum_value(_metadata_value(record, "status"))
    return status == "failed" and _record_has_security_severity(record)


def results_have_security_findings(results: ModelAuditResultModel) -> bool:
    """Return True when WARNING/CRITICAL issues or failed checks were reported."""
    return any(_record_has_security_severity(issue) for issue in (results.issues or [])) or any(
        _record_is_failed_security_check(check) for check in (results.checks or [])
    )


def results_should_be_unsuccessful(results: ModelAuditResultModel) -> bool:
    """Report incomplete or failed scans independently of security findings."""
    return (
        results_have_operational_error(results)
        or results_have_inconclusive_outcome(results)
        or _file_metadata_reports_scanner_failure(results.file_metadata)
    )


def to_telemetry_severity(severity: Any) -> str:
    """Normalize severity values to stable telemetry strings."""
    if hasattr(severity, "value"):
        return str(severity.value).lower()
    if hasattr(severity, "name"):
        return str(severity.name).lower()

    severity_str = str(severity).lower()
    if severity_str.startswith("issueseverity."):
        severity_str = severity_str.split(".", 1)[1]
    return severity_str


def add_asset_to_results(
    results: ModelAuditResultModel,
    file_path: str,
    file_result: ScanResult,
    *,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Add an asset entry to the aggregate results."""
    from .models import AssetModel

    if metadata is None and file_result._private_metadata.get("shard_metadata"):
        metadata = file_metadata_for_path(file_result, file_path)
    asset_dict = asset_from_scan_result(file_path, file_result, metadata=metadata)
    asset = AssetModel(**asset_dict)
    results.assets.append(asset)


def add_error_asset_to_results(results: ModelAuditResultModel, file_path: str) -> None:
    """Add an error asset entry to the aggregate results."""
    from .models import AssetModel

    asset = AssetModel(path=file_path, type="error", size=None, tensors=None, keys=None, contents=None)
    results.assets.append(asset)


def append_scan_records(
    results: ModelAuditResultModel,
    file_result: ScanResult,
    file_path: str,
    *,
    fill_directory_defaults: bool = False,
) -> None:
    """Append findings, supplying the representative file and missing timestamps for directory entries."""

    def apply_defaults(record: dict[str, Any]) -> None:
        if not record.get("location"):
            record["location"] = file_path
        if "timestamp" not in record:
            record["timestamp"] = time.time()

    for issue in file_result.issues:
        issue_dict = issue.to_dict() if hasattr(issue, "to_dict") else issue
        if isinstance(issue_dict, dict):
            issue_details = issue_dict.get("details")
            issue_details = issue_details if isinstance(issue_details, dict) else {}
            record_issue_found(
                issue_type=str(issue_dict.get("type") or "unknown_issue"),
                severity=to_telemetry_severity(issue_dict.get("severity", "unknown")),
                scanner=file_result.scanner_name,
                file_path=file_path,
                rule_code=issue_dict.get("rule_code") if isinstance(issue_dict.get("rule_code"), str) else None,
                cve_id=issue_details.get("cve_id") if isinstance(issue_details.get("cve_id"), str) else None,
                issue_message=issue_dict.get("message") if isinstance(issue_dict.get("message"), str) else None,
            )
            if fill_directory_defaults:
                apply_defaults(issue_dict)
            results.issues.append(Issue(**issue_dict))

    if fill_directory_defaults and not hasattr(file_result, "checks"):
        return
    for check in file_result.checks:
        check_dict = check.to_dict() if hasattr(check, "to_dict") else check
        if isinstance(check_dict, dict):
            if fill_directory_defaults:
                apply_defaults(check_dict)
            results.checks.append(Check(**check_dict))


def record_file_type_skip(results: ModelAuditResultModel, path: str) -> None:
    """Keep license metadata and never replace a scan with a skip for the same path."""
    from .models import FileMetadataModel

    metadata = results.file_metadata.get(path)
    analysis = {"status": "none", "scanner": "skipped", "reason": "file_type_filter", "failed_checks": []}
    if metadata is None:
        results.file_metadata[path] = FileMetadataModel(analysis=analysis)
    elif "analysis" not in metadata:
        results.file_metadata[path] = metadata.model_copy(update={"analysis": analysis})


def check_weight_file_coverage(results: ModelAuditResultModel) -> None:
    """Match an index to the completed scan inventory without opening any paths from the model."""
    for index, metadata in results.file_metadata.items():
        weights = metadata.get("weight_files")
        if not weights or metadata.get("analysis", {}).get("scanner") != "manifest":
            continue
        parent = Path(index).parent
        unchecked = []
        for name in weights:
            path = Path(name)
            entry = None if path.anchor or ".." in path.parts else results.file_metadata.get(str(parent / path))
            analysis = entry.get("analysis", {}) if entry else {}
            if analysis.get("status") not in {"full", "unverified"} or analysis.get("scanner") in {
                None,
                "unknown",
                "manifest",
            }:
                unchecked.append(name)
        if unchecked:
            results.success = False
            count = len(unchecked)
            names = ", ".join(unchecked[:5])
            if count > 5:
                names += f" and {count - 5} more"
            add_issue_to_model(
                results,
                f"Could not analyze {count} required weight file{'s' if count != 1 else ''}: {names}",
                location=index,
                issue_type=UNCHECKED_WEIGHTS,
                details={"analysis_incomplete": True, "scan_outcome_reason": UNCHECKED_WEIGHTS},
            )


def file_analysis(result: ScanResult) -> dict[str, Any]:
    """Report format coverage separately from the security verdict and byte accounting."""
    metadata = result.metadata
    failed = [
        {"name": check.name, "location": check.location, "scanner": check.details.get("scanner", result.scanner_name)}
        for check in result.checks
        if check.status == CheckStatus.FAILED
    ]
    if result.scanner_name in {"skipped", "scanner_selection", "size_check", "error"}:
        status = "none"
    elif (
        metadata_has_incomplete_coverage(metadata)
        or metadata.get("operational_error")
        or metadata.get("scanner_reported_failure")
        or records_have_incomplete_coverage(result.checks)
        or records_have_incomplete_coverage(result.issues)
    ):
        status = "partial"
    elif result.scanner_name == "unknown" and not result.checks and not result.issues:
        status = "none"
    elif (
        result.scanner_name == "safetensors"
        and result._private_metadata.get("safetensors_structure_validated") is True
        and metadata.get("scanner_dependency_ids") == ["safetensors"]
        and not metadata.get("skipped_scanner_ids")
        and not metadata.get("supplemental_scanners")
        and result.success
        and not result.issues
        and not result._private_metadata.get(SUPPRESSED_FAILED_CHECKS_METADATA_KEY)
        and result.checks
        and all(check.status == CheckStatus.PASSED for check in result.checks)
    ):
        status = "full"
    else:
        # A successful scanner may have run only preflight or a bounded subset.
        status = "unverified"
    return {
        "status": status,
        "scanner": result.scanner_name,
        "failed_checks": failed,
    }


def file_metadata_for_path(result: ScanResult, path: str, *, grouped: bool = False) -> dict[str, Any]:
    """Select physical file evidence without changing the aggregate checks or verdict."""
    shards = result._private_metadata.get("shard_metadata", {})
    if result.scanner_name != "safetensors" or not (shards or grouped):
        return {**result.metadata, "analysis": file_analysis(result)}

    # Scanning a single named shard also expands its siblings.
    # Match discovery's lexical Path spelling without resolving symlinks or "..".
    key = path if path in shards else str(Path(path))
    if key not in shards:
        key = os.path.abspath(path)
    physical = shards.get(key)
    if physical is None:
        # A missing worker result cannot inherit a sibling's hash or validation.
        return {
            "analysis": {"status": "unverified", "scanner": result.scanner_name, "failed_checks": []},
            "analysis_incomplete": True,
            "scan_outcome_reasons": ["shard_result_unavailable"],
            "shard_family_incomplete": True,
        }

    metadata = dict(physical)
    if metadata_has_incomplete_coverage(result.metadata) or result.metadata.get("scanner_reported_failure"):
        metadata["shard_family_incomplete"] = True
        # Only a missing-peer gap can be disproved by explicit cross-directory reconciliation.
        if (
            result.metadata.get("scan_outcome_reasons") == ["missing_model_shards"]
            and not result.metadata.get("scanner_reported_failure")
            and not result.metadata.get("operational_error")
            and not metadata_has_incomplete_coverage(physical)
        ):
            metadata["scan_outcome_reasons"] = ["missing_model_shards"]
    # Only findings attributed to a known, different shard can safely be set aside.
    if metadata["analysis"]["status"] == "full" and (
        result.metadata.get("operational_error")
        or result.metadata.get("supplemental_scanners")
        or result.metadata.get("skipped_scanner_ids")
        or any(
            issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
            and (issue.location == key or issue.location not in shards)
            for issue in result.issues
        )
    ):
        metadata["analysis"] = {**metadata["analysis"], "status": "unverified"}
    return metadata


def add_scan_result_to_model(
    results: ModelAuditResultModel, scan_metadata: dict[str, Any], file_result: ScanResult, file_path: str
) -> None:
    """Add a single scan result to the aggregate results model."""
    from .models import FileMetadataModel

    results.bytes_scanned += file_result.bytes_scanned
    normalize_unclassified_scan_failure(file_result)

    if (
        file_result.scanner_name
        and file_result.scanner_name not in results.scanner_names
        and file_result.scanner_name != "unknown"
    ):
        results.scanner_names.append(file_result.scanner_name)
    if scan_result_has_operational_error(file_result):
        scan_metadata["has_operational_errors"] = True

    append_scan_records(results, file_result, file_path)

    if hasattr(file_result, "metadata") and file_result.metadata:
        metadata_dict = file_metadata_for_path(file_result, file_path)
        if "ml_context" in metadata_dict and isinstance(metadata_dict["ml_context"], dict):
            from .models import MLContextModel

            metadata_dict["ml_context"] = MLContextModel(**metadata_dict["ml_context"])
        results.file_metadata[file_path] = FileMetadataModel(**metadata_dict)


def add_issue_to_model(
    results: ModelAuditResultModel,
    message: str,
    severity: str | IssueSeverity | None = "info",
    location: str | None = None,
    details: dict | None = None,
    issue_type: str | None = None,
) -> None:
    """Add an issue directly to the aggregate results model."""
    if isinstance(severity, IssueSeverity):
        severity_enum = severity
    else:
        severity_str = str(severity).lower() if severity is not None else "info"
        if severity_str == "warn":
            severity_str = "warning"
        if severity_str in {"error", "err"}:
            severity_str = "critical"
        severity_enum = {
            "debug": IssueSeverity.DEBUG,
            "info": IssueSeverity.INFO,
            "warning": IssueSeverity.WARNING,
            "critical": IssueSeverity.CRITICAL,
        }.get(severity_str, IssueSeverity.INFO)

    issue = Issue(
        message=message,
        severity=severity_enum,
        location=location,
        details=details or {},
        timestamp=time.time(),
        why=None,
        type=issue_type,
    )
    results.issues.append(issue)


def normalize_streamed_location(location: str | None, report_path: str, resolved_path: str) -> str | None:
    """Rewrite streamed result locations to the original source path when needed."""
    if not location or report_path == resolved_path:
        return location

    if location == resolved_path:
        return report_path

    if not location.startswith(resolved_path):
        return location

    suffix = location[len(resolved_path) :]
    if suffix and suffix[0] not in {":", " ", "(", "[", "/", "\\"}:
        return location

    return f"{report_path}{suffix}"


def serialize_streamed_records(records: list[Any], report_path: str, resolved_path: str) -> list[dict[str, Any]]:
    """Convert streamed issues/checks into dicts with source-path locations."""
    serialized: list[dict[str, Any]] = []
    for record in records:
        record_dict = record.to_dict() if hasattr(record, "to_dict") else record
        if not isinstance(record_dict, dict):
            continue

        normalized_record = dict(record_dict)
        location = normalized_record.get("location")
        if isinstance(location, str):
            normalized_record["location"] = normalize_streamed_location(location, report_path, resolved_path)

        serialized.append(normalized_record)

    return serialized


def _extract_primary_asset_from_location(location: str) -> str:
    """Extract primary asset path from location string."""
    if not location or not isinstance(location, str):
        return "unknown"

    primary_location = location.strip()

    if not primary_location:
        return "unknown"

    drive, tail = os.path.splitdrive(primary_location)
    if ":" in tail:
        tail = tail.split(":", 1)[0]
    primary_asset = f"{drive}{tail}"

    return primary_asset.strip() if primary_asset.strip() else "unknown"


def _group_checks_by_asset(checks_list: list[Any]) -> dict[tuple[str, str], list[dict[str, Any]]]:
    """Group checks by check name and primary asset path."""
    check_groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for i, check in enumerate(checks_list):
        if not isinstance(check, dict):
            logger.warning(f"Invalid check format at index {i}, skipping: {type(check)}")
            continue

        identity = finding_identity(check)
        check_name = identity.get("name", "Unknown Check")
        location = identity.get("location", "")
        primary_asset = _extract_primary_asset_from_location(location)
        details = identity.get("details")
        zip_entry_id = details.get("zip_entry_id") if isinstance(details, dict) else None
        zip_entry = details.get("zip_entry") if isinstance(details, dict) else None

        if check_name == TOKENIZER_AUDIT_CHECK:
            # Consolidating passed checks discards each tokenizer's score.
            asset_group = str(i)
        elif isinstance(zip_entry_id, str) and zip_entry_id:
            asset_group = f"{primary_asset}:{zip_entry_id}"
        elif isinstance(zip_entry, str) and zip_entry:
            asset_group = f"{primary_asset}:{zip_entry}"
        else:
            asset_group = primary_asset

        check_consolidation_key = details.get("check_consolidation_key") if isinstance(details, dict) else None
        if isinstance(check_consolidation_key, str) and check_consolidation_key:
            asset_group = f"{asset_group}#{check_consolidation_key}"

        group_key = (check_name, asset_group)
        check_groups[group_key].append(check)

    return check_groups


def _create_consolidated_message(
    check_name: str, group_checks: list[dict[str, Any]], consolidated_status: str, failed_count: int
) -> str:
    """Create an appropriate consolidated check message."""
    if consolidated_status == "passed":
        messages = {c.get("message", "") for c in group_checks if c.get("status") == "passed"}

        if len(messages) == 1:
            return str(next(iter(messages)))
        return f"{check_name} completed successfully"

    failed = [check for check in group_checks if check.get("status") == "failed"]
    failed_messages = {check.get("message", "") for check in failed}
    if len(failed_messages) == 1:
        return str(next(iter(failed_messages)))

    if any(check.get("severity") in ("info", "debug") for check in failed):
        return f"{check_name} reported {failed_count} findings"
    return f"{check_name} found {failed_count} issues"


def _collect_consolidated_details(group_checks: list[dict[str, Any]]) -> dict[str, Any]:
    """Collect details from failed checks in a consolidation group."""
    consolidated_details: dict[str, Any] = {"component_count": len(group_checks)}
    failed_details: list[Any] = []

    for check in group_checks:
        if check.get("status") == "failed" and check.get("details"):
            failed_details.append(check["details"])

    if failed_details:
        consolidated_details["findings"] = failed_details

    return consolidated_details


def _get_consolidated_timestamp(group_checks: list[dict[str, Any]]) -> float:
    """Get the most recent timestamp from a consolidation group."""
    timestamps = [c.get("timestamp", 0) for c in group_checks if isinstance(c.get("timestamp"), int | float)]
    return max(timestamps) if timestamps else time.time()


def _update_result_counts(results: ModelAuditResultModel, original_count: int) -> None:
    """Update aggregate check counts after consolidation."""
    results._finalize_checks()
    total_checks = results.total_checks
    passed_checks = results.passed_checks
    failed_checks = results.failed_checks
    skipped_checks = total_checks - passed_checks - failed_checks
    info_debug_excluded = len(results.checks) - total_checks
    logger.debug(
        f"Check statistics: {total_checks} total ({info_debug_excluded} INFO/DEBUG excluded), "
        f"{passed_checks} passed, {failed_checks} failed"
    )

    reduction_count = original_count - total_checks
    logger.debug(f"Check consolidation: {original_count} -> {total_checks} ({reduction_count} duplicates removed)")

    if skipped_checks > 0:
        logger.debug(f"Check status distribution: {passed_checks}P, {failed_checks}F, {skipped_checks}S")


def consolidate_checks(results: ModelAuditResultModel) -> None:
    """Consolidate duplicate checks by name and asset for cleaner reporting."""
    checks_list = [check.model_dump() if hasattr(check, "model_dump") else check for check in results.checks]
    if not checks_list:
        logger.debug("No checks to consolidate")
        return

    logger.debug(f"Starting consolidation of {len(checks_list)} checks")
    check_groups = _group_checks_by_asset(checks_list)
    consolidated_checks: list[dict[str, Any]] = []

    for (check_name, primary_asset), group_checks in check_groups.items():
        if len(group_checks) == 1 or any(
            (c.get("details") or {}).get("analysis_incomplete") or record_details_have_incomplete_coverage(c)
            for c in group_checks
        ):
            # Coverage notices carry member-specific evidence even when the check passed.
            consolidated_checks.extend(group_checks)
            continue

        statuses = [c.get("status") for c in group_checks]
        failed_count = sum(s == "failed" for s in statuses)
        passed_count = sum(s == "passed" for s in statuses)
        if failed_count:
            consolidated_status = "failed"
        elif passed_count:
            consolidated_status = "passed"
        else:
            consolidated_status = "skipped"

        same_status = [check for check in group_checks if check.get("status") == consolidated_status]
        representative = same_status[0]
        if failed_count:
            # Failed checks without a severity still count toward failure statistics.
            severity_rank = {"debug": 0, "info": 1, "warning": 3, "critical": 4}
            representative = max(
                same_status,
                key=lambda check: (severity_rank.get(check.get("severity", ""), 2), bool(check.get("why"))),
            )
        identity_checks = [finding_identity(check) for check in group_checks]
        identity_message = _create_consolidated_message(check_name, identity_checks, consolidated_status, failed_count)
        raw_check_name = representative.get("name", check_name)
        representative_identity = finding_identity(representative)
        if representative_identity.get("message") == identity_message:
            message = representative["message"]
        else:
            message = _create_consolidated_message(raw_check_name, identity_checks, consolidated_status, failed_count)
        consolidated_check = {
            "name": raw_check_name,
            "status": consolidated_status,
            "message": message,
            "location": representative.get("location", primary_asset),
            "details": _collect_consolidated_details(group_checks),
            "timestamp": _get_consolidated_timestamp(group_checks),
        }

        preserve_finding_identity(
            consolidated_check,
            "check_consolidation",
            name=check_name,
            message=identity_message,
            location=representative_identity.get("location", primary_asset),
        )
        if failed_count:
            for field in ("severity", "why"):
                if representative.get(field):
                    consolidated_check[field] = representative[field]

        consolidated_checks.append(consolidated_check)

        logger.debug(
            f"Consolidated {len(group_checks)} '{check_name}' checks for {primary_asset} "
            f"({passed_count} passed, {failed_count} failed)"
        )

    from .models import Check

    results.checks = [Check(**check) if isinstance(check, dict) else check for check in consolidated_checks]
    _update_result_counts(results, len(checks_list))


def determine_exit_code(results: ModelAuditResultModel) -> int:
    """
    Determine the appropriate exit code based on scan results.

    Exit codes:
    - 0: Success, no security issues found
    - 1: Security issues found (scan completed successfully)
    - 2: Operational errors occurred during scanning, the scan outcome was
         inconclusive without any WARNING/CRITICAL findings, or no files were
         scanned and no security issues were found
    """
    if results_have_operational_error(results):
        return 2

    if results_have_security_findings(results):
        return 1

    if results_have_inconclusive_outcome(results):
        return 2

    if results.success is False:
        return 2

    if getattr(results, "dry_run", False):
        return 0

    if results.files_scanned == 0:
        return 2

    return 0


def merge_scan_result(
    results: ModelAuditResultModel,
    scan_result: ScanResult | dict[str, Any],
) -> None:
    """Merge a ScanResult object or dict into the aggregate results model."""
    if isinstance(scan_result, ScanResult):
        file_path = scan_result.file_path if hasattr(scan_result, "file_path") else None
        issues = scan_result.issues
        # Leave one-shot iterators intact for the aggregator's evidence snapshot.
        for issue in () if isinstance(issues, Iterator) else issues:
            issue_details = issue.details if isinstance(issue.details, dict) else {}
            record_issue_found(
                issue.type or "unknown_issue",
                issue.severity.name if hasattr(issue.severity, "name") else str(issue.severity),
                scan_result.scanner_name,
                file_path=file_path,
                rule_code=issue.rule_code,
                cve_id=issue_details.get("cve_id") if isinstance(issue_details.get("cve_id"), str) else None,
                issue_message=issue.message,
            )
        results.aggregate_scan_result_direct(scan_result)
    else:
        file_path = scan_result.get("file_path")
        legacy_issues = scan_result.get("issues", [])
        # Leave one-shot iterators intact for the aggregator's evidence snapshot.
        for issue in () if isinstance(legacy_issues, Iterator) else legacy_issues:
            raw_issue_details = issue.get("details") if isinstance(issue, dict) else None
            issue_details = raw_issue_details if isinstance(raw_issue_details, dict) else {}
            record_issue_found(
                issue.get("type") or "unknown_issue",
                issue.get("severity", "unknown"),
                scan_result.get("scanner_name", "unknown"),
                file_path=file_path,
                rule_code=issue.get("rule_code") if isinstance(issue.get("rule_code"), str) else None,
                cve_id=issue_details.get("cve_id") if isinstance(issue_details.get("cve_id"), str) else None,
                issue_message=issue.get("message") if isinstance(issue.get("message"), str) else None,
            )
        results.aggregate_scan_result(scan_result)


def _merge_inconclusive_owner_result(result: ScanResult, owner_result: ScanResult) -> None:
    """Merge owner findings while preserving both lists of coverage reasons."""
    existing_reasons = list(result.metadata.get("scan_outcome_reasons", []))
    owner_reasons = list(owner_result.metadata.get("scan_outcome_reasons", []))
    result.merge(owner_result)
    result.metadata["scan_outcome_reasons"] = list(dict.fromkeys([*owner_reasons, *existing_reasons]))
