"""SARIF (Static Analysis Results Interchange Format) formatter for ModelAudit.

This module converts ModelAudit scan results to SARIF 2.1.0 format for
integration with security tools and CI/CD pipelines.
"""

import contextlib
import hashlib
import json
from collections import Counter
from collections.abc import Callable, Collection, Iterable
from pathlib import Path
from typing import Any
from urllib.parse import quote

from pydantic import TypeAdapter

from modelaudit import __version__
from modelaudit.core_results import (
    determine_exit_code,
    results_have_inconclusive_outcome,
    results_have_operational_error,
)
from modelaudit.finding_identity import finding_identity, post_budget_global_key, readme_adjusted_occurrence
from modelaudit.integrations._sarif_baseline import SarifBaseline, result_key
from modelaudit.integrations._sarif_identity import (
    redact_source_identifier as _identity_location,
)
from modelaudit.integrations._sarif_identity import (
    redact_source_text as _identity_text,
)
from modelaudit.integrations.sbom_generator import _is_location_in_file
from modelaudit.integrations.source_serialization import (
    serialize_source_identifier,
    serialize_source_text,
    serialize_source_value,
    serialize_source_values,
)
from modelaudit.models import ModelAuditResultModel
from modelaudit.scanner_results import CheckStatus, Issue, IssueSeverity
from modelaudit.utils.tokenizer_audit import TOKENIZER_AUDIT_CHECK

_JSON_VALUE_ADAPTER: TypeAdapter[Any] = TypeAdapter(Any)


def format_sarif_output(
    audit_result: ModelAuditResultModel,
    scan_paths: list[str],
    verbose: bool = False,
    *,
    baseline: SarifBaseline | None = None,
) -> str:
    """Format ModelAudit scan results as SARIF 2.1.0 JSON.

    Args:
        audit_result: The ModelAudit scan results
        scan_paths: List of paths that were scanned
        verbose: Whether to include debug-level findings
        baseline: Comparison keys from a previous local report

    Returns:
        JSON string in SARIF 2.1.0 format
    """
    sarif_output = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [_create_run(audit_result, scan_paths, verbose, baseline=baseline)],
    }

    return json.dumps(_JSON_VALUE_ADAPTER.dump_python(sarif_output, mode="json"), indent=2)


def _create_run(
    audit_result: ModelAuditResultModel,
    scan_paths: list[str],
    verbose: bool,
    *,
    baseline: SarifBaseline | None = None,
) -> dict[str, Any]:
    """Create a SARIF run object from ModelAudit results."""
    # Filter issues based on verbosity
    issues = audit_result.issues
    if not verbose:
        issues = [i for i in issues if i.severity != IssueSeverity.DEBUG]
    issues = _primary_sarif_issues(issues)
    audits = [
        check
        for check in audit_result.checks
        if check.name == TOKENIZER_AUDIT_CHECK and check.status == CheckStatus.PASSED
    ]
    source_identifiers, serialized_properties = _serialize_sarif_sources(
        [
            *scan_paths,
            *(asset.path for asset in audit_result.assets),
            *(issue.location for issue in issues if issue.location),
            *(check.location for check in audits if check.location),
        ],
        [*issues, *audits],
    )
    safe_scan_paths = [source_identifiers[path] for path in scan_paths]
    # Create rules from unique issue types
    rules = _create_rules(issues, prefiltered=True)
    rule_indices = {rule["id"]: idx for idx, rule in enumerate(rules)}

    # Create results from issues
    results = _create_results(
        issues,
        rule_indices,
        prefiltered=True,
        source_identifiers=source_identifiers,
        serialized_properties=serialized_properties[: len(issues)],
        source_paths={asset.path for asset in audit_result.assets},
    )

    if baseline:
        _annotate_baseline(results, issues, baseline)

    # Create artifacts from scanned files
    artifacts = _create_artifacts(audit_result, source_identifiers=source_identifiers)
    exit_code = determine_exit_code(audit_result)
    has_operational_errors = results_have_operational_error(audit_result)
    has_incomplete_coverage = results_have_inconclusive_outcome(audit_result)
    is_dry_run = bool(getattr(audit_result, "dry_run", False))
    process_completed = not has_operational_errors
    security_coverage_complete = (
        process_completed
        and not has_incomplete_coverage
        and audit_result.success is not False
        and (is_dry_run or audit_result.files_scanned > 0)
    )

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "ModelAudit",
                "version": __version__,
                "informationUri": "https://github.com/protectai/modelaudit",
                "rules": rules,
                "notifications": [],
                "taxa": [],
                "semanticVersion": __version__,
                "language": "en-US",
                "contents": ["localizedData", "nonLocalizedData"],
                "isComprehensive": False,
            }
        },
        "invocations": [
            {
                "executionSuccessful": security_coverage_complete,
                "commandLine": f"modelaudit {' '.join(safe_scan_paths)}",
                "arguments": safe_scan_paths,
                "workingDirectory": {"uri": Path.cwd().as_uri()},
                "exitCode": exit_code,
                "exitCodeDescription": _exit_code_description(audit_result, exit_code),
                "properties": {
                    "filesScanned": audit_result.files_scanned,
                    "bytesScanned": audit_result.bytes_scanned,
                    "duration": audit_result.duration,
                    "scanners": audit_result.scanner_names,
                    "processCompleted": process_completed,
                    "securityCoverageComplete": security_coverage_complete,
                    "incompleteCoverage": has_incomplete_coverage,
                    "operationalErrors": has_operational_errors,
                },
            }
        ],
        "results": results,
        "artifacts": artifacts,
        "automationDetails": {
            "description": {"text": "ModelAudit security scan for ML model files"},
            "id": f"modelaudit-scan-{int(audit_result.start_time)}",
        },
        "threadFlowLocations": [],
        "taxonomies": [],
        "addresses": [],
        "translations": [],
        "policies": [],
        "webRequests": [],
        "webResponses": [],
        "properties": {
            "totalChecks": audit_result.total_checks,
            "passedChecks": audit_result.passed_checks,
            "failedChecks": audit_result.failed_checks,
        },
    }

    if audits:
        run["properties"]["tokenizerAudits"] = [
            {**details, "location": source_identifiers.get(check.location or "")}
            for check, details in zip(audits, serialized_properties[len(issues) :], strict=True)
        ]
    return run


def _exit_code_description(audit_result: ModelAuditResultModel, exit_code: int) -> str:
    """Return a user-facing description for ModelAudit CLI exit semantics."""
    if exit_code == 0:
        return "No security issues found"
    if exit_code == 1:
        if results_have_inconclusive_outcome(audit_result):
            return "Security issues detected; scan coverage incomplete"
        return "Security issues detected"
    if results_have_operational_error(audit_result):
        return "Errors occurred during scanning"
    if results_have_inconclusive_outcome(audit_result):
        return "Scan outcome was inconclusive"
    if audit_result.files_scanned == 0:
        return "No files were scanned"
    return "Errors occurred during scanning"


def _create_rules(issues: list, *, prefiltered: bool = False) -> list[dict[str, Any]]:
    """Create SARIF rules from unique issue types."""
    if not prefiltered:
        issues = _primary_sarif_issues(issues)
    rules: dict[str, dict[str, Any]] = {}
    for issue in issues:
        identity = finding_identity(issue)
        rule_id = _get_rule_id(identity)
        if rule_id in rules:
            continue

        name = _get_rule_name(identity)
        short = _get_rule_short_description(issue)
        why = serialize_source_text(issue.why) if hasattr(issue, "why") and issue.why else None
        level, rank = _sarif_severity(issue.severity)
        rule: dict[str, Any] = {
            "id": rule_id,
            "name": name,
            "shortDescription": {"text": short},
            "fullDescription": {"text": f"{short} {why}" if why is not None else short},
            "defaultConfiguration": {"enabled": True, "level": level, "rank": rank},
            "properties": {
                "tags": _get_tags_for_issue(identity.message.lower()),
                "precision": "high",
                "problem.severity": level,
            },
        }
        rules[rule_id] = rule
        if rule_code := _get_issue_rule_code(identity):
            rule["properties"]["rule_code"] = rule_code
        if why is not None:
            rule["help"] = {"text": why, "markdown": why}

    return list(rules.values())


def _sarif_source_identifier_key(paths: Iterable[str]) -> Callable[[str], str] | None:
    """Reserve URI equivalences only when a source needs an artificial identifier."""
    return (
        _source_identifier_comparison_key if any(serialize_source_identifier(path) != path for path in paths) else None
    )


def _source_identifier_comparison_key(path: str) -> str:
    """Reserve URI-equivalent names independently of the working directory."""
    return quote(Path(path).name, safe="/", errors="backslashreplace")


def _serialize_sarif_sources(paths: list[str], issues: list) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """Allocate source references together with the evidence that refers to them."""
    serialized = serialize_source_values(
        [paths, *(dict(issue.details or {}) for issue in issues)], identifier_key=_sarif_source_identifier_key(paths)
    )
    return dict(zip(paths, serialized[0], strict=True)), serialized[1:]


def _create_results(
    issues: list,
    rule_indices: dict[str, int] | None = None,
    *,
    prefiltered: bool = False,
    source_identifiers: dict[str, str] | None = None,
    serialized_properties: list[dict[str, Any]] | None = None,
    source_paths: Collection[str] = (),
) -> list[dict[str, Any]]:
    """Create SARIF results from issues."""
    if not prefiltered:
        issues = _primary_sarif_issues(issues)
    if source_identifiers is None or serialized_properties is None:
        source_identifiers, serialized_properties = _serialize_sarif_sources(
            [issue.location for issue in issues if issue.location], issues
        )
    results = []
    path_lengths = sorted({len(path) for path in source_paths}, reverse=True)
    if rule_indices is None:
        rule_indices = {rule["id"]: idx for idx, rule in enumerate(_create_rules(issues, prefiltered=prefiltered))}

    for issue, properties in zip(issues, serialized_properties, strict=True):
        identity_issue = finding_identity(issue)
        rule_id = _get_rule_id(identity_issue)
        level, rank = _sarif_severity(issue.severity)
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": rule_indices[rule_id],
            "level": level,
            "message": {"text": serialize_source_text(issue.message)},
            "locations": [],
            "partialFingerprints": {"primaryLocationLineHash": _fingerprint(issue, identity_issue, issue.severity)},
            "relatedLocations": [],
            "suppressions": [],
            "baselineState": "new",
            "rank": rank,
            "kind": "fail" if issue.severity in [IssueSeverity.CRITICAL, IssueSeverity.WARNING] else "informational",
        }

        if issue.location:
            source_path = _containing_source(issue.location, source_paths, path_lengths)
            physical = {
                "artifactLocation": {
                    "uri": _normalize_path_to_uri(source_path, source_identifiers),
                    "uriBaseId": "%SRCROOT%",
                }
            }
            # The line of an archive member is not a line of the archive.
            in_member = issue.location.startswith(f"{source_path}:")
            if issue.details and "line" in issue.details and not in_member:
                physical["region"] = {
                    "startLine": issue.details.get("line", 1),
                    "startColumn": issue.details.get("column", 1),
                }
            location: dict[str, Any] = {"physicalLocation": physical}
            if source_path != issue.location:
                name = _relative_identifier(issue.location, source_identifiers)
                location["logicalLocations"] = [{"fullyQualifiedName": name}]
            result["locations"].append(location)

        properties.pop("rule_code", None)
        properties.pop("issue_type", None)
        rule_code = _get_issue_rule_code(identity_issue)
        if rule_code:
            properties["rule_code"] = rule_code
        if hasattr(issue, "type") and issue.type:
            properties["issue_type"] = serialize_source_text(issue.type)
        if properties:
            result["properties"] = properties

        if hasattr(issue, "recommendation") and issue.recommendation:
            result["fixes"] = [{"description": {"text": serialize_source_text(issue.recommendation)}}]

        results.append(result)

    return results


def _containing_source(location: str, source_paths: Collection[str], path_lengths: list[int]) -> str:
    """Return the scanned file of a location such as "model.pkl (pos 42)" or "archive.zip:member"."""
    if location in source_paths:
        return location
    for length in path_lengths:
        path = location[:length]
        if path in source_paths and _is_location_in_file(location, path):
            return path
    return location


def _symbol_label(value: str) -> str:
    """Exclude arbitrary paths and credentials from SARIF identity, retaining raw evidence in the report."""
    # PickleScan limits post-budget symbol evidence to 256 KiB per severity.
    if len(value) > 256 * 1024 or not all(part.isidentifier() for part in value.split(".")):
        return "<unclassified>"
    if len(value) <= 256:
        return value
    return f"<sha256:{hashlib.sha256(value.encode()).hexdigest()}>"


def _fingerprint(issue: Issue, identity: Issue, severity: IssueSeverity) -> str:
    location = _identity_location(identity.location or "")
    evidence = _identity_text(str(identity.details.get("evidence_fingerprint", ""))) if issue.details else ""
    if evidence:
        material = "\x1f".join((evidence, location, str(severity)))
    elif symbol := post_budget_global_key(identity.details):
        module, name, proximate, depth = symbol
        material = json.dumps((_symbol_label(module), _symbol_label(name), proximate, depth, location, str(severity)))
    else:
        material = f"{_identity_text(identity.message)}{location}{severity}"
        occurrence = readme_adjusted_occurrence(identity.details)
        if isinstance(occurrence, int):
            material += f"\x1f{occurrence}"
    return hashlib.sha256(material.encode()).hexdigest()[:16]


def _with_combined_locations(result: dict[str, Any]) -> dict[str, Any]:
    """Restore the locations of older reports, which had the place inside the file in the artifact URI."""
    locations = []
    for location in result["locations"]:
        if "logicalLocations" in location:
            (name,) = location["logicalLocations"]
            physical = dict(location["physicalLocation"])
            uri = _quote_identifier(name["fullyQualifiedName"])
            physical["artifactLocation"] = {**physical["artifactLocation"], "uri": uri}
            properties = result.get("properties", {})
            if "line" in properties:
                physical["region"] = {"startLine": properties["line"], "startColumn": properties.get("column", 1)}
            location = {"physicalLocation": physical}
        locations.append(location)
    return {**result, "locations": locations}


def _annotate_baseline(results: list[dict[str, Any]], issues: list[Issue], baseline: SarifBaseline) -> None:
    """Reserve identical occurrences before pairing remaining results as updates."""
    exact = Counter(baseline)
    pending = []
    for result, issue in zip(results, issues, strict=True):
        content = _JSON_VALUE_ADAPTER.dump_python(result, mode="json")
        keys = [result_key(content), result_key(_with_combined_locations(content))]
        for key in keys:
            if exact[key]:
                result["baselineState"] = "unchanged"
                exact[key] -= 1
                break
        else:
            pending.append((result, issue, [identity for _, identity in keys]))

    remaining = Counter(identity for _, identity in exact.elements())
    prior_levels = {key[:3] for key in remaining}
    for result, issue, identities in pending:
        for identity in identities:
            rule, locations, level, _ = identity
            if not remaining[identity]:
                # Existing reports hash severity into the fingerprint. Check the prior
                # level using only the current issue's producer-derived identity.
                for severity in IssueSeverity:
                    prior, _ = _sarif_severity(severity)
                    if prior != level and (rule, locations, prior) in prior_levels:
                        identity = (rule, locations, prior, _fingerprint(issue, finding_identity(issue), severity))
                        if remaining[identity]:
                            break
            if remaining[identity]:
                result["baselineState"] = "updated"
                remaining[identity] -= 1
                break


def _create_artifacts(
    audit_result: ModelAuditResultModel, *, source_identifiers: dict[str, str] | None = None
) -> list[dict[str, Any]]:
    """Create SARIF artifacts from scanned files."""
    artifacts: list[dict[str, Any]] = []
    if source_identifiers is None:
        source_identifiers, _ = _serialize_sarif_sources([asset.path for asset in audit_result.assets], [])

    for asset in audit_result.assets:
        artifact: dict[str, Any] = {
            "location": {"uri": _normalize_path_to_uri(asset.path, source_identifiers), "uriBaseId": "%SRCROOT%"},
            "mimeType": _get_mime_type(asset.type),
            "properties": {"type": asset.type},
        }

        if hasattr(asset, "size") and asset.size:
            artifact["length"] = asset.size

        # Lazy producers may finish collecting coverage and hashes on indexed access.
        if asset.path in audit_result.file_metadata:
            metadata = audit_result.file_metadata[asset.path]
            # Providers can materialize each hash and finalize coverage on access.
            if hasattr(metadata, "file_hashes") and metadata.file_hashes:
                hashes = {}
                for field, algorithm in (("sha256", "sha-256"), ("sha1", "sha-1"), ("md5", "md5")):
                    if getattr(metadata.file_hashes, field):
                        hashes[algorithm] = getattr(metadata.file_hashes, field)
                if hashes:
                    artifact["hashes"] = hashes
            member_file_hashes = getattr(metadata, "member_file_hashes", None)
            if member_file_hashes:
                artifact["properties"]["memberFileHashes"] = serialize_source_value(
                    {
                        member_path: (
                            record.model_dump(mode="json", exclude_none=True)
                            if hasattr(record, "model_dump")
                            else record
                        )
                        for member_path, record in member_file_hashes.items()
                    }
                )
            for suffix in ("total", "truncated", "omitted"):
                value = getattr(metadata, f"member_file_hashes_{suffix}", None)
                if value is not None:
                    artifact["properties"][f"memberFileHashes{suffix.title()}"] = value

        artifacts.append(artifact)

    return artifacts


def _primary_sarif_issues(issues: list) -> list:
    """Return issues that should be emitted as primary SARIF results."""
    return [issue for issue in issues if not _is_supporting_rule_code_issue(issue)]


def _is_supporting_rule_code_issue(issue: Any) -> bool:
    details = getattr(issue, "details", None)
    return isinstance(details, dict) and details.get("supporting_rule_code") is True


def _get_rule_id(issue: Any) -> str:
    """Generate a rule ID from an issue."""
    rule_code = _get_issue_rule_code(issue)
    if rule_code:
        return rule_code

    if hasattr(issue, "type") and issue.type:
        redacted_type = _identity_text(str(issue.type))
        return f"MA{redacted_type.replace(' ', '-').upper()}"

    # Generate from message if no type
    redacted_message = _identity_text(issue.message)
    base = redacted_message[:30].replace(" ", "-").replace(":", "").upper()
    # Remove special characters
    base = "".join(c if c.isalnum() or c == "-" else "" for c in base)
    return f"MA-{base}"


def _get_issue_rule_code(issue: Any) -> str | None:
    """Return the stable ModelAudit rule code for an issue when available."""
    rule_code = getattr(issue, "rule_code", None)
    if isinstance(rule_code, str) and rule_code:
        return _identity_text(rule_code)
    return None


def _get_rule_name(issue: Any) -> str:
    """Get a human-readable rule name from an issue."""
    if hasattr(issue, "type") and issue.type:
        return _identity_text(str(issue.type)).replace("_", " ").title()

    # Extract from message
    redacted_message = _identity_text(issue.message)
    return str(redacted_message.split(":")[0] if ":" in redacted_message else redacted_message[:50])


def _get_rule_short_description(issue: Any) -> str:
    """Get a short description for a rule."""
    lowered_message = finding_identity(issue).message.lower()
    if "pickle" in lowered_message:
        return "Potentially unsafe pickle operation detected"
    elif "import" in lowered_message:
        return "Dangerous import statement found"
    elif "exec" in lowered_message or "eval" in lowered_message:
        return "Code execution vulnerability"
    elif "network" in lowered_message:
        return "Network communication detected"
    elif "secret" in lowered_message or "key" in lowered_message:
        return "Potential secrets or keys exposed"
    elif "license" in lowered_message:
        return "License compliance issue"
    elif "blacklist" in lowered_message:
        return "Blacklisted model name detected"
    else:
        return str(serialize_source_text(issue.message)[:100])


_SEVERITIES = {
    IssueSeverity.CRITICAL: ("error", 90.0),
    IssueSeverity.WARNING: ("warning", 60.0),
    IssueSeverity.INFO: ("note", 30.0),
    IssueSeverity.DEBUG: ("none", 10.0),
}


def _sarif_severity(severity: IssueSeverity) -> tuple[str, float]:
    """Use the same level and rank in results, rule defaults and baseline matching."""
    return _SEVERITIES.get(severity, ("warning", 50.0))


def _get_tags_for_issue(message_lower: str) -> list[str]:
    tags = ["security", "ml-model"]
    if "pickle" in message_lower:
        tags.append("pickle")
        tags.append("deserialization")
    if "import" in message_lower or "exec" in message_lower or "eval" in message_lower:
        tags.append("code-execution")
    if "network" in message_lower:
        tags.append("network")
    if "secret" in message_lower or "key" in message_lower:
        tags.append("secrets")
    if "license" in message_lower:
        tags.append("license")
    if "cve" in message_lower:
        tags.append("vulnerability")

    return tags


def _relative_identifier(path: str, source_identifiers: dict[str, str] | None = None) -> str:
    """Return the source identifier of a path, relative to the working directory if possible."""
    path = source_identifiers[path] if source_identifiers is not None else serialize_source_identifier(path)
    p = Path(path)
    with contextlib.suppress(ValueError):
        p = p.relative_to(Path.cwd())
    return p.as_posix()


def _quote_identifier(identifier: str) -> str:
    return quote(identifier, safe="/", errors="backslashreplace")


def _normalize_path_to_uri(path: str, source_identifiers: dict[str, str] | None = None) -> str:
    """Normalize a file path to a URI format."""
    return _quote_identifier(_relative_identifier(path, source_identifiers))


def _get_mime_type(file_type: str) -> str:
    """Get MIME type for a file type."""
    mime_types = {
        "tensorflow": "application/x-tensorflow",
        "onnx": "application/x-onnx",
        "keras": "application/x-keras",
        "safetensors": "application/x-safetensors",
        "numpy": "application/x-numpy",
        "zip": "application/zip",
        "tar": "application/x-tar",
        "json": "application/json",
        "yaml": "application/x-yaml",
        "text": "text/plain",
    }
    return mime_types.get(file_type.lower(), "application/octet-stream")
