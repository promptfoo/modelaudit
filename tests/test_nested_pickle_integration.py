"""Security decisions for the committed pickle corpus, including nested payloads."""

import json
import os
import pickle
from pathlib import Path
from time import perf_counter

import pytest
from click.testing import CliRunner

from modelaudit.cli import cli
from modelaudit.core import determine_exit_code, scan_model_directory_or_file
from modelaudit.scanners.base import IssueSeverity
from modelaudit.scanners.pickle_scanner import PickleScanner

_SAMPLES = Path(__file__).parent / "assets" / "samples" / "pickles"
_NESTED_RULES = {"S213", "S601", "S602"}


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("nested_pickle_raw.pkl", {("S213", "raw")}),
        ("nested_pickle_base64.pkl", {("S601", "base64")}),
        ("nested_pickle_hex.pkl", {("S602", "hex")}),
        ("malicious_model_realistic.pkl", {("S213", "raw"), ("S601", "base64")}),
        ("decode_exec_chain.pkl", {("S601", "base64")}),
    ],
)
def test_stored_nested_payload_blocks_loading(filename: str, expected: set[tuple[str, str]]) -> None:
    result = scan_model_directory_or_file(str(_SAMPLES / filename))
    assert result.success
    assert determine_exit_code(result) == 1
    issues = [i for i in result.issues if i.rule_code in _NESTED_RULES]
    assert {(i.rule_code, i.details.get("encoding")) for i in issues} == expected
    assert all(i.severity == IssueSeverity.CRITICAL and i.details["nested_has_execution_opcode"] for i in issues)
    assert all(i.why and len(i.why) > 10 for i in issues)


def test_multistage_pickle_preserves_inner_findings_in_both_envelopes() -> None:
    result = scan_model_directory_or_file(str(_SAMPLES / "nested_pickle_multistage.pkl"))
    assert result.success
    assert determine_exit_code(result) == 1
    issues = [i for i in result.issues if i.severity == IssueSeverity.CRITICAL]
    assert {(i.rule_code, i.details["encoding"]) for i in issues if "encoding" in i.details} >= {
        ("S213", "raw"),
        ("S601", "base64"),
    }
    assert {
        i.details.get("nested_encoding")
        for i in issues
        if i.rule_code == "S213" and i.details.get("nested_details", {}).get("nested_has_execution_opcode") is True
    } == {"raw", "base64"}


@pytest.mark.parametrize(
    "filename",
    [
        "safe_data.pkl",
        "safe_large_model.pkl",
        "safe_model_with_binary.pkl",
        "safe_model_with_encoding.pkl",
        "safe_model_with_tokens.pkl",
        "safe_nested_structure.pkl",
    ],
)
def test_safe_pickle_lookalikes_exit_cleanly(filename: str) -> None:
    path = _SAMPLES / filename
    result = scan_model_directory_or_file(str(path))
    assert result.success
    assert result.files_scanned == 1
    assert result.bytes_scanned == path.stat().st_size
    assert determine_exit_code(result) == 0
    assert not any(
        i.rule_code in _NESTED_RULES or i.severity in {IssueSeverity.CRITICAL, IssueSeverity.WARNING}
        for i in result.issues
    )


def test_data_only_nested_notice_reaches_aggregate_result() -> None:
    result = scan_model_directory_or_file(str(_SAMPLES / "simple_nested.pkl"))
    assert result.success
    assert determine_exit_code(result) == 1
    assert any(
        i.severity == IssueSeverity.CRITICAL
        and i.rule_code == "S213"
        and i.details.get("pickle_notice_code") == "nested_payload_detected"
        and i.details.get("nested_has_execution_opcode") is False
        for i in result.issues
    )


def test_inert_literals_produce_no_nested_checks(tmp_path: Path) -> None:
    path = tmp_path / "inert.pkl"
    path.write_bytes(
        pickle.dumps(
            {"large_data": b"A" * 10000, "empty_b64": "", "short_b64": "ABC", "invalid_b64": "This is not base64!!!"}
        )
    )
    result = PickleScanner().scan(str(path))
    assert result.success
    assert result.bytes_scanned == path.stat().st_size
    assert not any(check.rule_code in _NESTED_RULES for check in result.checks)
    assert not any(i.rule_code in _NESTED_RULES for i in result.issues)


def test_directory_scan_attributes_nested_issues_to_both_malicious_files(tmp_path: Path) -> None:
    for name in (
        "safe_model_with_tokens.pkl",
        "nested_pickle_raw.pkl",
        "safe_model_with_encoding.pkl",
        "malicious_model_realistic.pkl",
    ):
        (tmp_path / name).write_bytes((_SAMPLES / name).read_bytes())

    result = scan_model_directory_or_file(str(tmp_path))
    assert result.success
    assert result.files_scanned == 4
    assert determine_exit_code(result) == 1
    assert {
        (Path(i.details["pickle_source"]).name, i.rule_code)
        for i in result.issues
        if i.rule_code in _NESTED_RULES and i.severity == IssueSeverity.CRITICAL
    } == {
        ("nested_pickle_raw.pkl", "S213"),
        ("malicious_model_realistic.pkl", "S213"),
        ("malicious_model_realistic.pkl", "S601"),
    }


def test_cli_reports_nested_pickle_in_json_and_text() -> None:
    runner = CliRunner()
    args = ["scan", str(_SAMPLES / "nested_pickle_raw.pkl")]
    result = runner.invoke(cli, [*args, "--format", "json"])
    assert result.exit_code == 1, result.output
    assert any(
        i["rule_code"] == "S213" and i["severity"] == "critical" and i["details"]["encoding"] == "raw" and i["why"]
        for i in json.loads(result.stdout)["issues"]
    )
    text = runner.invoke(cli, args)
    assert text.exit_code == 1, text.output
    assert "nested pickle" in text.output.lower()


@pytest.mark.parametrize("filename", ["evil.pickle", "malicious_system_call.pkl"])
def test_stored_system_reducers_remain_critical(filename: str) -> None:
    result = PickleScanner().scan(str(_SAMPLES / filename))
    assert result.success
    assert "call_graph_analysis_error" not in result.metadata.get("scan_outcome_reasons", ())
    assert any(
        i.severity == IssueSeverity.CRITICAL
        and i.details.get("pickle_rule_code") == "DANGEROUS_CALL"
        and i.details.get("import_reference") == "posix.system"
        for i in result.issues
    )


def test_stored_dill_function_retains_critical_call_when_nested_scan_is_incomplete() -> None:
    result = PickleScanner().scan(str(_SAMPLES / "dill_func.pkl"))
    assert not result.success
    assert result.metadata["scan_outcome_reasons"] == ["nested_pickle_incomplete"]
    assert any(
        i.severity == IssueSeverity.CRITICAL
        and i.details.get("pickle_rule_code") == "DANGEROUS_CALL"
        and i.details.get("import_reference") == "dill._dill._create_function"
        for i in result.issues
    )


def test_separate_pickle_scans_stay_within_the_corpus_time_budget(tmp_path: Path) -> None:
    paths = list(_SAMPLES.glob("*.pkl"))
    assert len(paths) >= 15
    start = perf_counter()
    for path in paths:
        result = scan_model_directory_or_file(str(path), cache_dir=str(tmp_path))
        assert result.files_scanned == 1, path
    assert perf_counter() - start < (20 if os.getenv("CI") or os.getenv("GITHUB_ACTIONS") else 10)
