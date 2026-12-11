"""Directory-level checks on the committed security scenarios."""

import json
import os
import sys
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

from modelaudit.cli import cli
from modelaudit.core import determine_exit_code, scan_model_directory_or_file
from modelaudit.core_results import (
    metadata_has_coverage_only_operational_error,
    results_have_inconclusive_outcome,
    results_have_operational_error,
)
from modelaudit.models import ModelAuditResultModel
from modelaudit.scanner_results import Check, CheckStatus, Issue, IssueSeverity

ASSETS = Path(__file__).parent / "assets"
SCENARIOS = ASSETS / "scenarios"


def assert_no_unexpected_asset_scan_errors(results: ModelAuditResultModel, scan_description: str) -> None:
    failure = f"{scan_description}: unexpected operational errors"
    coverage = metadata_has_coverage_only_operational_error

    def has_operational_marker(value: object, source: bool = False, diagnostic: bool = False) -> bool:
        if isinstance(value, dict):
            reason = value.get("operational_error_reason") or value.get("scan_outcome_reason")
            coverage_only = coverage({"operational_error": True, "operational_error_reason": reason})
            bare_incomplete = value.get("analysis_incomplete") is True or value.get("scan_outcome") == "inconclusive"
            context_keys = ("notice_code", "pickle_rule_code", "required_package", "runtime_cve_version_gate")
            nested_keys = "operational_error_reason scan_outcome_reason scan_outcome_reasons details findings".split()  # noqa: SIM905
            source_candidate = results_have_operational_error(results) and source and "source_stability_reason" in value
            unexpected = not value.keys().isdisjoint(("error", "exception", "exception_type"))
            unexpected |= value.get("category") == "scanner_error"
            unexpected |= diagnostic and bare_incomplete and not coverage_only and value.keys().isdisjoint(context_keys)
            return (
                (value.get("operational_error") is True and not coverage_only)
                or (bool(value.get("operational_error_reason")) and not coverage_only)
                or value.get("interrupted") is True
                or (unexpected and not source_candidate)
                or any(has_operational_marker(value.get(key), diagnostic=diagnostic) for key in nested_keys)
            )
        if isinstance(value, (list, tuple, set, frozenset)):
            return any(has_operational_marker(item, diagnostic=diagnostic) for item in value)
        return isinstance(value, str) and value.endswith(("_error", "_failed", "_timeout", "_interrupted", "_exceeded"))

    assert not any(asset.type == "error" for asset in results.assets) and not any(
        has_operational_marker(diagnostic.details, source=True, diagnostic=True)  # type: ignore[attr-defined]
        for diagnostic in (*results.issues, *results.checks)
    ), failure

    def norm(path: object) -> str:
        return os.path.normcase(os.path.abspath(path)) if isinstance(path, (str, Path)) else ""

    expected_path = norm(Path(__file__).parent / "assets/scenarios/license_scenarios/agpl_component/agpl_model.pkl")
    for path, file_metadata in results.file_metadata.items():
        payload = file_metadata.model_dump(exclude_none=True)
        if norm(path) == expected_path and results_have_operational_error(results):
            for key in ("operational_error", "operational_error_reason", "scan_outcome_reason", "scan_outcome_reasons"):
                payload.pop(key, None)
        assert not has_operational_marker(payload), (
            f"{failure}: {path}: {payload!r}; issue details: "
            f"{[issue.details for issue in results.issues if norm(issue.details.get('pickle_source')) == norm(path)]!r}"
        )

    def is_agpl_candidate(diagnostic: Issue | Check) -> bool:
        return diagnostic.rule_code == "S204" and (
            diagnostic.details.get("associated_global") == "__main__.AGPLNeuralNetwork"
            or norm(diagnostic.details.get("pickle_source")) == expected_path
            or norm(str(diagnostic.location).split(" (pos ")[0]) == expected_path
        )

    def is_agpl_s204(diagnostic: Issue | Check) -> bool:
        raw = str(diagnostic.location)
        location, marker, position = raw.rpartition(" (pos ")
        location = location if marker == " (pos " and position.endswith(")") and position[:-1].isdigit() else raw
        return (
            is_agpl_candidate(diagnostic)
            and diagnostic.severity == IssueSeverity.CRITICAL
            and diagnostic.details.get("associated_global") == "__main__.AGPLNeuralNetwork"
            and norm(diagnostic.details.get("pickle_source")) == expected_path
            and norm(location) == expected_path
        )

    s204_issues = [issue for issue in results.issues if is_agpl_candidate(issue)]
    s204_checks = [check for check in results.checks if is_agpl_candidate(check)]
    assert len(s204_issues) == 1 and is_agpl_s204(s204_issues[0]), failure
    assert len(s204_checks) == 1 and s204_checks[0].status == CheckStatus.FAILED, failure
    assert is_agpl_s204(s204_checks[0]), failure
    source_message = "Python call-graph analysis could not complete: source changed during shared call-graph analysis"

    def is_source_candidate(diagnostic: Issue | Check) -> bool:
        reason = diagnostic.details.get("operational_error_reason") or diagnostic.details.get("scan_outcome_reason")
        coverage_only = coverage({"operational_error": True, "operational_error_reason": reason})
        return (
            diagnostic.message == source_message
            or "source_stability_reason" in diagnostic.details
            or diagnostic.details.get("analysis") == "python_call_graph_source_stability"
            or diagnostic.details.get("category") == "call_graph_analysis_error"
            or (diagnostic.rule_code == "S902" and norm(diagnostic.location) == expected_path and not coverage_only)
        )

    source_issues = [issue for issue in results.issues if is_source_candidate(issue)]
    source_checks = [check for check in results.checks if is_source_candidate(check)]
    if not results_have_operational_error(results):
        assert not source_issues and not source_checks, failure
        return
    owners = [
        (path, metadata.model_dump(exclude_none=True))
        for path, metadata in results.file_metadata.items()
        if metadata.get("operational_error") is True and not metadata_has_coverage_only_operational_error(metadata)
    ]
    assert len(owners) == 1, failure
    owner_path, metadata = owners[0]
    get = metadata.get
    reasons = get("scan_outcome_reasons")
    assert (
        norm(owner_path) == expected_path
        and get("operational_error") is True
        and get("analysis_incomplete") is True
        and get("operational_error_reason") == "call_graph_analysis_error"
        and get("scan_outcome") == "inconclusive"
        and get("scan_outcome_reason") is None
        and get("pickle_report_status") == "inconclusive"
        and get("pickle_verdict") == "malicious"
        and norm(get("pickle_source")) == expected_path
    ), failure
    expected_reasons = [
        "call_graph_analysis_error",
        "flax_msgpack_routing_incomplete",
        "nested_pickle_incomplete",
        "nested_probe_limit",
    ]
    assert isinstance(reasons, list) and len(reasons) == 4 and set(reasons) == set(expected_reasons), failure
    assert results.has_errors is True and results.success is False, failure
    assert results_have_inconclusive_outcome(results) and determine_exit_code(results) == 2, failure

    def is_exact_source_diagnostic(diagnostic: Issue | Check) -> bool:
        details = diagnostic.details
        get = details.get
        return (
            norm(diagnostic.location) == expected_path
            and diagnostic.message == source_message
            and diagnostic.rule_code == "S902"
            and diagnostic.severity == IssueSeverity.INFO
            and set(details)
            == set("analysis analysis_incomplete category exception_type pickle_source source_stability_reason".split())  # noqa: SIM905
            and get("analysis") == "python_call_graph_source_stability"
            and get("analysis_incomplete") is True
            and get("category") == "call_graph_analysis_error"
            and get("exception_type") == "_CallGraphAnalysisLimitError"
            and norm(get("pickle_source")) == expected_path
            and get("source_stability_reason") == "source_search_context_changed"
        )

    assert len(source_issues) == 1 and is_exact_source_diagnostic(source_issues[0]), failure
    assert source_issues[0].type == "pickle_check", failure
    assert len(source_checks) == 1 and is_exact_source_diagnostic(source_checks[0]), failure
    assert source_checks[0].name == "Standalone Pickle Error" and source_checks[0].status == CheckStatus.FAILED, failure


def test_each_license_scenario_scans_without_operational_errors() -> None:
    scenarios = [p for p in (SCENARIOS / "license_scenarios").iterdir() if p.is_dir()]
    assert scenarios
    for directory in scenarios:
        result = scan_model_directory_or_file(str(directory), cache_enabled=False)
        assert result.files_scanned > 0, directory
        assert not result.has_errors, directory


def test_cli_identifies_the_payload_in_the_mixed_security_scenario() -> None:
    directory = SCENARIOS / "security_scenarios" / "mixed_malicious_model"
    result = CliRunner().invoke(cli, ["scan", "--format", "json", "--no-cache", str(directory)])

    assert result.exit_code == 1, result.output
    report = json.loads(result.stdout)
    assert report["success"]
    assert {Path(asset["path"]).name for asset in report["assets"]} == {"config.json", "model.pkl"}
    assert any(
        issue["details"].get("associated_global") == "builtins.eval"
        and issue["severity"] == "critical"
        and str(directory / "model.pkl") in issue["location"]
        for issue in report["issues"]
    )


def test_asset_tree_discovery_within_time_budget() -> None:
    start = time.perf_counter()
    # Retain installed frameworks without observing other workers' mutable import directories.
    runtime_paths = [
        entry for entry in sys.path if any(Path(entry).is_relative_to(root) for root in (sys.prefix, sys.base_prefix))
    ]
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sys, "path", runtime_paths)
        result = scan_model_directory_or_file(str(ASSETS), cache_enabled=False)
    elapsed = time.perf_counter() - start

    assert_no_unexpected_asset_scan_errors(result, "Assets directory scan")
    samples = ASSETS / "samples"
    expected = {
        samples / "archives" / "path_traversal.zip",
        samples / "pickles" / "evil.pickle",
        samples / "pytorch" / "malicious_eval.pt",
        samples / "safetensors" / "safe_model.safetensors",
    }
    assert result.files_scanned >= len(expected)
    assert expected <= {Path(asset.path) for asset in result.assets}

    threshold = 120 if os.getenv("CI") or os.getenv("GITHUB_ACTIONS") else 60
    assert result.duration > 0
    assert elapsed < threshold, f"Scan took too long: {elapsed:.2f}s"
