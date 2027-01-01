"""CVE evidence, risk summaries, and scanner findings for hostile and benign payloads."""

import pickle
import re
import zlib
from pathlib import Path

import pytest

from modelaudit.core import scan_file
from modelaudit.detectors.cve_patterns import (
    analyze_cve_patterns,
    enhance_scan_result_with_cve,
    format_cve_report,
    get_cve_attribution,
)
from modelaudit.detectors.suspicious_symbols import CVE_COMBINED_PATTERNS
from modelaudit.scanner_results import CheckStatus, IssueSeverity, ScanResult
from modelaudit.scanners.joblib_scanner import JoblibScanner
from modelaudit.scanners.pickle_scanner import PickleScanner

_SKLEARN_CVE = "CVE-2020-13092"
_WRAPPER_CVE = "CVE-2024-34997"
_REJECTED_RPC_CVE = "CVE-2024-5480"


def _indicators(*lines: str) -> bytes:
    """Reproduce the original newline-delimited inputs, including their indentation."""
    return "\n        ".join(("", *lines, "")).encode()


def _critical_cves(result: ScanResult) -> set[tuple[str, str | None]]:
    attributed = [issue for issue in result.issues if "cve_id" in issue.details]
    evidence = {"S101": "os.system", "S103": "subprocess", "S115": "read_array", "S209": "SETITEM"}
    for issue in attributed:
        assert issue.severity == IssueSeverity.CRITICAL
        assert issue.rule_code is not None and issue.rule_code in evidence
        assert evidence[issue.rule_code] in issue.details["patterns_matched"]
    return {(issue.details["cve_id"], issue.rule_code) for issue in attributed}


@pytest.mark.parametrize(
    ("name", "payload", "expected"),
    [
        (
            "malicious_sklearn",
            _indicators("joblib.load", "sklearn.ensemble.RandomForestClassifier", "__reduce__", "os.system"),
            {(_SKLEARN_CVE, "S101")},
        ),
        (
            "joblib_system",
            pickle.dumps(
                {
                    "code": _indicators(
                        "import joblib", "import os", "model = joblib.load('model.pkl')", "os.system('echo pwned')"
                    ).decode()
                }
            ),
            {(_SKLEARN_CVE, "S101")},
        ),
        (
            "malicious_pipeline",
            _indicators("sklearn.pipeline.Pipeline", "__reduce__", "os.system", "subprocess.call"),
            {(_SKLEARN_CVE, "S103")},
        ),
        (
            "numpy_wrapper_attack",
            _indicators("NumpyArrayWrapper", "read_array", "pickle.load", "numpy_pickle"),
            {(_WRAPPER_CVE, "S115")},
        ),
        (
            "cache_exploit",
            _indicators("joblib.cache", "NumpyArrayWrapper", "read_array", "pickle.load", "os.system"),
            {(_SKLEARN_CVE, "S101"), (_WRAPPER_CVE, "S101")},
        ),
        (
            "numpy_pickle_exploit",
            _indicators("numpy_pickle.read_array", "pickle.load", "__reduce__", "subprocess.Popen"),
            {(_WRAPPER_CVE, "S115")},
        ),
        (
            "multi_cve",
            _indicators(
                "sklearn.ensemble.RandomForestClassifier",
                "joblib.load",
                "NumpyArrayWrapper",
                "read_array",
                "__reduce__",
                "os.system",
                "pickle.load",
            ),
            {(_SKLEARN_CVE, "S101"), (_WRAPPER_CVE, "S101")},
        ),
        (
            "setitem_attack",
            _indicators("torch._utils._rebuild_tensor_v2", "SETITEM", "storage_offset"),
            {("CVE-2026-24747", "S209")},
        ),
        (
            "rebuild_setitems",
            _indicators("torch._utils._rebuild_tensor_v2", "torch.FloatStorage", "SETITEMS"),
            {("CVE-2026-24747", "S209")},
        ),
        (
            "legitimate_model",
            _indicators(
                "sklearn.ensemble.RandomForestClassifier",
                "sklearn.metrics.accuracy_score",
                "numpy.ndarray",
                "fit",
                "predict",
                "score",
            ),
            set(),
        ),
        (
            "legitimate_joblib",
            _indicators("joblib.dump", "joblib.load", "sklearn.linear_model.LogisticRegression", "numpy.ndarray"),
            set(),
        ),
    ],
)
def test_pickle_cve_attribution(tmp_path: Path, name: str, payload: bytes, expected: set[tuple[str, str]]) -> None:
    path = tmp_path / f"{name}.pkl"
    path.write_bytes(payload)
    assert _critical_cves(scan_file(str(path))) == expected


def test_pickle_scanner_reports_distinct_rules_for_coexisting_cves(tmp_path: Path) -> None:
    path = tmp_path / "malicious.pkl"
    path.write_bytes(
        _indicators(
            "sklearn RandomForestClassifier",
            "__reduce__ os.system",
            "joblib.load subprocess",
            "NumpyArrayWrapper pickle.load",
        )
    )
    result = PickleScanner().scan(str(path))
    assert _critical_cves(result) == {(_SKLEARN_CVE, "S103"), (_WRAPPER_CVE, "S101")}


def test_joblib_reports_cves_and_embedded_pickle_rules(tmp_path: Path) -> None:
    path = tmp_path / "malicious.joblib"
    # The original raw text reaches only the decompression error path.
    path.write_bytes(
        _indicators(
            "sklearn.ensemble.RandomForestClassifier",
            "joblib.load os.system",
            "__reduce__ subprocess",
            "NumpyArrayWrapper pickle.load",
        )
    )
    invalid = JoblibScanner().scan(str(path))
    assert not invalid.success
    assert any(issue.rule_code == "S902" for issue in invalid.issues)

    code = (
        b"import joblib, os, pickle, sklearn.pipeline\n"
        b"from joblib.numpy_pickle import NumpyArrayWrapper\n"
        b"os.system('id')\njoblib.load('model.pkl')\npickle.load(fp)"
    )
    payload = b"\x80\x02cbuiltins\nexec\nX" + len(code).to_bytes(4, "little") + code + b"\x85R."
    path.write_bytes(zlib.compress(payload))
    result = JoblibScanner().scan(str(path))
    assert result.metadata.get("cve_count") == 2
    assert result.metadata["primary_cve"] == _SKLEARN_CVE
    assert result.metadata["cve_risk_score"] == pytest.approx(0.98)
    attributions = result.metadata["cve_attributions"]
    assert [(a["cve_id"], a["cvss"]) for a in attributions] == [(_SKLEARN_CVE, 9.8), (_WRAPPER_CVE, 7.5)]
    detected = {c.details["cve_id"]: c.severity for c in result.checks if c.name.startswith("CVE Detection:")}
    assert detected == {_SKLEARN_CVE: IssueSeverity.CRITICAL, _WRAPPER_CVE: IssueSeverity.WARNING}
    assert {
        i.details.get("cve_id") for i in result.issues if i.rule_code == "S101" and i.severity == IssueSeverity.CRITICAL
    } >= {_SKLEARN_CVE, _WRAPPER_CVE}

    # The embedded pickle scan only sees the lower-risk wrapper in the prefix.
    path.write_bytes(zlib.compress(pickle.dumps("read_array pickle.load" + " " * 64 + "sklearn os.system")))
    bounded = JoblibScanner(config={"pickle_root_raw_scan_limit_bytes": 64}).scan(str(path))
    assert any(c.rule_code == "S115" and c.details["cve_id"] == _WRAPPER_CVE for c in bounded.checks)
    assert bounded.metadata["cve_risk_score"] == pytest.approx(0.98)


@pytest.mark.parametrize(
    ("content", "cve_id", "severity", "cvss", "description", "evidence"),
    [
        ("joblib.load sklearn __reduce__ os.system", _SKLEARN_CVE, "CRITICAL", 9.8, "scikit-learn", "os.system"),
        ("NumpyArrayWrapper read_array pickle.load", _WRAPPER_CVE, "HIGH", 7.5, "joblib", "read_array"),
    ],
)
def test_cve_pattern_evidence(
    content: str, cve_id: str, severity: str, cvss: float, description: str, evidence: str
) -> None:
    [attribution] = analyze_cve_patterns(content, content.encode())
    assert (attribution.cve_id, attribution.severity, attribution.cvss) == (cve_id, severity, cvss)
    assert description in attribution.description.lower()
    assert evidence in attribution.patterns_matched


def test_no_cve_patterns_in_benign_content() -> None:
    content = "import numpy as np\nfrom sklearn import datasets\ndata = datasets.load_iris()"
    assert analyze_cve_patterns(content, b"import numpy from sklearn datasets load_iris") == []
    assert analyze_cve_patterns("joblib.load sklearn.pipeline.Pipeline __reduce__", b"__reduce__") == []


def test_cve_registry() -> None:
    for cve_id, info in CVE_COMBINED_PATTERNS.items():
        assert cve_id.startswith("CVE-")
        assert all(info[field] for field in ("description", "cwe", "remediation"))
        assert info["severity"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
        if cve_id == _REJECTED_RPC_CVE:
            assert info["cve_status"] == "REJECTED"
            assert info["cvss"] is None and info["affected_versions"] is None
        else:
            assert info["affected_versions"]
            score = info["cvss"]
            assert isinstance(score, int | float) and 0 < score <= 10
        patterns = info["patterns"]
        assert isinstance(patterns, list) and patterns
        for pattern in patterns:
            re.compile(pattern)


def test_normal_dict_setitem_is_not_attributed_to_pytorch(tmp_path: Path) -> None:
    path = tmp_path / "normal_dict.pkl"
    path.write_bytes(pickle.dumps({"key1": "value1", "key2": "value2", "key3": [1, 2, 3]}))
    result = scan_file(str(path))
    assert result.success
    assert all(
        "CVE-2026-24747" not in issue.message and "CVE-2026-24747" not in str(issue.details) for issue in result.issues
    )


@pytest.mark.parametrize(
    ("text", "expected", "evidence"),
    [
        (
            "torch._utils._rebuild_tensor_v2 SETITEM storage_offset nbytes",
            ("CVE-2026-24747", "HIGH", 8.8, "CWE-502"),
            [
                "PyTorch tensor reconstruction with SETITEM operations",
                "tensor storage metadata present",
                "_rebuild_tensor",
                "SETITEM",
                "storage_offset",
                "torch._utils",
            ],
        ),
        (
            "torch.jit.annotations parse_type_line eval malicious_code",
            ("CVE-2022-45907", "CRITICAL", 9.8, "CWE-94"),
            [
                "torch.jit.annotations context with eval/exec operations",
                "parse_type_line",
                "torch.jit.annotations",
                "eval",
                "parse_type_line with eval (high risk)",
            ],
        ),
        (
            "torch.distributed.rpc rpc_sync eval payload",
            (_REJECTED_RPC_CVE, "CRITICAL", None, "CWE-94"),
            ["torch.distributed.rpc context with eval operations", "torch.distributed.rpc", "rpc_sync"],
        ),
        (
            "RemoteModule __reduce__ pickle deserialization",
            ("CVE-2024-48063", "CRITICAL", 9.8, "CWE-502"),
            [
                "RemoteModule context with deserialization operations",
                "RemoteModule",
                "RemoteModule with __reduce__ (high risk)",
            ],
        ),
    ],
)
def test_pytorch_attribution(text: str, expected: tuple[str, str, float | None, str], evidence: list[str]) -> None:
    [attr] = analyze_cve_patterns(text, text.encode())
    assert (attr.cve_id, attr.severity, attr.cvss, attr.cwe) == expected
    assert attr.patterns_matched == evidence
    assert analyze_cve_patterns(f'"""CVE notes: {text}"""', text.encode()) == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("jit.annotations exec code_injection", "CVE-2022-45907"),
        ("PythonUDF exec arbitrary_code", "CVE-2024-5480"),
        ("remote_module_pickled unpickle", "CVE-2024-48063"),
        ("RemoteModule __reduce__ pickle torch.distributed.rpc\n# harmless comment", "CVE-2024-48063"),
        ("torch.distributed.rpc.rpc_sync('node', fn)\n# harmless comment\neval(payload)", "CVE-2024-5480"),
        ("# note 1\n# note 2\n# note 3\ntorch.distributed.rpc.rpc_sync('node', fn)\neval(payload)", "CVE-2024-5480"),
    ],
)
def test_pytorch_text_only_attribution(text: str, expected: str) -> None:
    assert [attr.cve_id for attr in analyze_cve_patterns(text)] == [expected]


def test_documentation_with_unrelated_live_code_stays_clean() -> None:
    assert analyze_cve_patterns('# notes\n# torch.distributed.rpc.rpc_sync can invoke eval\nprint("ready")') == []


def test_tensor_metadata_without_setitem() -> None:
    assert analyze_cve_patterns("torch.storage nbytes nbytes") == []
    [storage] = analyze_cve_patterns("torch.storage storage_offset")
    assert storage.patterns_matched == ["PyTorch tensor reconstruction with suspicious storage metadata context"]
    [mismatch] = analyze_cve_patterns("torch.storage storage_offset nbytes", b"storage_offset")
    assert mismatch.patterns_matched == ["PyTorch tensor metadata mismatch indicators", "storage_offset"]


def test_equal_cvss_keeps_first_primary_and_case_sensitive_evidence() -> None:
    result = ScanResult(scanner_name="test")
    enhance_scan_result_with_cve(result, ["SKLEARN OS.SYSTEM", "parse_type_line eval"], b"OS.SYSTEM")
    # A later empty batch must not erase the prior findings.
    enhance_scan_result_with_cve(result, [])
    assert result.metadata["cve_count"] == 2
    sklearn, jit = result.metadata["cve_attributions"]
    assert result.metadata["primary_cve"] == sklearn["cve_id"] == _SKLEARN_CVE
    assert sklearn["confidence"] == pytest.approx(0.8)
    assert jit["confidence"] == pytest.approx(0.9)
    assert result.metadata["cve_risk_score"] == pytest.approx(0.882)


def test_pattern_list_report_includes_binary_evidence_once() -> None:
    assert get_cve_attribution(["torch.jit.annotations", "RemoteModule"]) == []
    attrs = get_cve_attribution(["rpc_async", "__import__"], [b"rpc_async", b"rpc_async"])
    [attr] = attrs
    assert attr.patterns_matched == ["torch.distributed.rpc context with __import__ operations", "rpc_async"]
    report = format_cve_report(attrs)
    assert "CVE-2024-5480 (REJECTED)" in report
    assert "CVSS" not in report and "Affected Versions" not in report and "2.2.3" not in report
    assert "Confidence: 0.90" in report and "Patterns Matched: 2" in report


@pytest.mark.parametrize("suffix", [".pkl", ".joblib"])
def test_rpc_finding_keeps_evidence_without_rejected_cve_claims(tmp_path: Path, suffix: str) -> None:
    path = tmp_path / f"rpc_strings{suffix}"
    payload = pickle.dumps(
        {"cmd": "torch.distributed.rpc.rpc_sync('node', fn)", "payload": "eval(payload)"}, protocol=4
    )
    path.write_bytes(zlib.compress(payload) if suffix == ".joblib" else payload)
    scanner = JoblibScanner() if suffix == ".joblib" else PickleScanner()
    result = scanner.scan(str(path))
    checks = [check for check in result.checks if check.details.get("cve_id") == _REJECTED_RPC_CVE]
    assert checks
    if suffix == ".joblib":
        assert any(check.name.startswith("Joblib Pattern Detection:") for check in checks)
    for check in checks:
        assert check.rule_code == "S104"
        assert check.status == CheckStatus.FAILED and check.severity == IssueSeverity.CRITICAL
        assert "CVE-2024-5480 (REJECTED)" in check.message
        assert check.details["cve_status"] == "REJECTED"
        assert "rpc_sync" in check.details["patterns_matched"]
        assert not {"cvss", "affected_versions", "fixed_in", "cve_risk_score"} & check.details.keys()
        assert "trusted nodes" in check.details["remediation"]
    assert "2.2.3" not in result.to_json()
    assert result.metadata["cve_count"] == 0
    assert "primary_cve" not in result.metadata and "cve_risk_score" not in result.metadata
    [reference] = result.metadata["cve_attributions"]
    assert reference["cve_status"] == "REJECTED"
    assert "cvss" not in reference and "affected_versions" not in reference


@pytest.mark.parametrize("operation,rule", [("__import__", "S106"), ("subprocess", "S103"), ("os.system", "S101")])
def test_joblib_rpc_rule_without_embedded_pickle(tmp_path: Path, operation: str, rule: str) -> None:
    path = tmp_path / "rpc.joblib"
    path.write_bytes(zlib.compress(pickle.dumps(f"rpc_async {operation}")))
    result = JoblibScanner({"exclude_scanners": ["pickle"]}).scan(str(path))
    [check] = [c for c in result.checks if c.details.get("cve_id") == _REJECTED_RPC_CVE]
    assert check.rule_code == rule


def test_bounded_joblib_pickle_preserves_full_payload_cves(tmp_path: Path) -> None:
    path = tmp_path / "mixed.joblib"
    payload = ["read_array pickle.load", "x" * 128, "rpc_async eval(payload) sklearn os.system"]
    path.write_bytes(zlib.compress(pickle.dumps(payload)))
    result = JoblibScanner({"pickle_root_raw_scan_limit_bytes": 64}).scan(str(path))
    records = result.metadata["cve_attributions"]
    assert [a["cve_id"] for a in records] == [_SKLEARN_CVE, _WRAPPER_CVE, _REJECTED_RPC_CVE]
    assert records[1]["confidence"] == 1.0
    assert result.metadata["cve_count"] == 2
    assert result.metadata["primary_cve"] == _SKLEARN_CVE
    assert result.metadata["cve_risk_score"] == pytest.approx(0.98)


def test_rejected_rpc_reference_does_not_outrank_published_cve() -> None:
    result = ScanResult(scanner_name="test")
    enhance_scan_result_with_cve(result, ["sklearn eval(payload)"])
    for batch in (["rpc_async eval(payload)"], ["rpc_async eval(payload)", "sklearn"]):
        enhance_scan_result_with_cve(result, batch)
        assert result.metadata["cve_count"] == 1
        assert result.metadata["primary_cve"] == _SKLEARN_CVE
        assert result.metadata["cve_risk_score"] == pytest.approx(0.98 * 0.8)
        assert [a["cve_id"] for a in result.metadata["cve_attributions"]] == [_SKLEARN_CVE, _REJECTED_RPC_CVE]


# NONE + POP pushes the target beyond the former lookback window without changing the stack.
_PADDING = b"N0" * 40
_REBUILD = b"\x80\x02ctorch._utils\n_rebuild_tensor_v2\n"
_SETITEM = b"X\x03\x00\x00\x00keyX\x05\x00\x00\x00values."
# Protocol 4 STACK_GLOBAL, EMPTY_TUPLE, REDUCE, then a padded SETITEM.
_GLOBAL_UPDATE = b"\x93)R" + _PADDING + b"\x8c\x03key\x8c\x05values."


def test_cve_count_preserves_distinct_rules_for_one_active_id(tmp_path: Path) -> None:
    path = tmp_path / "mixed.pkl"
    path.write_bytes(_REBUILD + b")\x81S'key'\nS'rpc_async eval(payload) storage_offset nbytes'\ns.")
    result = PickleScanner().scan(str(path))
    assert {c.rule_code for c in result.checks if c.details.get("cve_id") == "CVE-2026-24747"} == {"S207", "S209"}
    assert result.metadata["cve_count"] == 1
    [active] = [a for a in result.metadata["cve_attributions"] if a["cve_id"] == "CVE-2026-24747"]
    assert result.metadata["cve_risk_score"] == pytest.approx(active["cvss"] / 10)


@pytest.mark.parametrize(
    "payload",
    [
        _REBUILD + b"q\x00)\x81q\x01" + _SETITEM,  # Memoize the global and NEWOBJ result.
        _REBUILD + b")\x81" + _PADDING + _SETITEM,
    ],
    ids=["memoized", "padded"],
)
def test_setitem_on_rebuilt_tensor(tmp_path: Path, payload: bytes) -> None:
    path = tmp_path / "setitem.pkl"
    path.write_bytes(payload)
    result = PickleScanner().scan(str(path))
    [issue] = [issue for issue in result.issues if issue.rule_code == "S209"]
    assert issue.severity == IssueSeverity.CRITICAL
    assert issue.details["cve_id"] == "CVE-2026-24747"
    assert issue.details["severity"] == "HIGH"
    assert issue.details["cvss"] == issue.details["cve_risk_score"] == 8.8
    [attribution] = result.metadata["cve_attributions"]
    assert (attribution["severity"], attribution["cvss"]) == ("HIGH", 8.8)
    assert "SETITEM opcode" in issue.details["patterns_matched"]


@pytest.mark.parametrize("compressed", [False, True], ids=["pickle", "joblib"])
@pytest.mark.parametrize("mixed", [False, True], ids=["alone", "wrapper"])
def test_setitem_on_dangerous_global(tmp_path: Path, compressed: bool, mixed: bool) -> None:
    path = tmp_path / ("setitem.joblib" if compressed else "setitem.pkl")
    payload = b"\x80\x04\x8c\x02os\x8c\x06system" + _GLOBAL_UPDATE
    if mixed:
        payload += pickle.dumps("NumpyArrayWrapper read_array pickle.load")
    path.write_bytes(zlib.compress(payload) if compressed else payload)
    result = (JoblibScanner() if compressed else PickleScanner()).scan(str(path))
    [check] = [c for c in result.checks if c.rule_code == "S209"]
    assert check.name == "CVE-2026-24747 SETITEM Abuse Detection"
    assert check.status == CheckStatus.FAILED and check.severity == IssueSeverity.CRITICAL
    assert "os.system" in check.message
    assert check.details["pattern_type"] == "setitem_near_dangerous_global"
    *other, match = result.metadata["cve_attributions"]
    assert [a["cve_id"] for a in other] == ([_WRAPPER_CVE] if mixed else [])
    assert match["cve_id"] == check.details["cve_id"] == "CVE-2026-24747"
    assert match["cvss"] == check.details["cvss"] == check.details["cve_risk_score"] == 8.8
    assert match["severity"] == check.details["severity"] == "HIGH"
    assert match["patterns_matched"] == ["os.system", "SETITEM opcode"]
    assert result.metadata["cve_count"] == len(other) + 1
    assert result.metadata["primary_cve"] == match["cve_id"]
    assert result.metadata["cve_risk_score"] == pytest.approx(0.88)


@pytest.mark.parametrize(
    "payload",
    [
        pickle.dumps({"a": 1, "b": 2, "c": 3, "d": 4, "e": 5}),
        b"\x80\x02}" + _PADDING + _SETITEM,
        b"\x80\x04\x8c\x0bcollections\x8c\x0bOrderedDict" + _GLOBAL_UPDATE,
    ],
    ids=["dict", "padded-dict", "ordered-dict"],
)
def test_setitem_on_safe_target(tmp_path: Path, payload: bytes) -> None:
    path = tmp_path / "setitem.pkl"
    path.write_bytes(payload)
    result = PickleScanner().scan(str(path))
    assert result.success
    assert all(check.name != "CVE-2026-24747 SETITEM Abuse Detection" for check in result.checks)
    assert all(
        "CVE-2026-24747" not in issue.message and "CVE-2026-24747" not in str(issue.details) for issue in result.issues
    )
