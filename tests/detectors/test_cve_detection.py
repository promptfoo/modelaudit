"""
Comprehensive test suite for CVE-specific detection in ModelAudit.

This module tests detection of:
- CVE-2020-13092: scikit-learn joblib.load deserialization vulnerability
- CVE-2024-34997: joblib NumpyArrayWrapper deserialization vulnerability
- CVE-2022-45907: PyTorch torch.jit.annotations.parse_type_line eval injection
- CVE-2024-5480: PyTorch torch.distributed.rpc arbitrary function execution
- CVE-2024-48063: PyTorch RemoteModule deserialization RCE

Test categories:
1. Positive detection tests (should detect vulnerabilities)
2. False positive prevention (should not flag legitimate models)
3. Integration tests (end-to-end CVE detection)
4. Pattern validation tests
"""

import pickle
import zlib
from pathlib import Path

import pytest

from modelaudit.core import scan_file
from modelaudit.detectors.cve_patterns import analyze_cve_patterns
from modelaudit.scanner_results import IssueSeverity, ScanResult
from modelaudit.scanners.joblib_scanner import JoblibScanner
from modelaudit.scanners.pickle_scanner import PickleScanner

_SKLEARN_CVE = "CVE-2020-13092"
_WRAPPER_CVE = "CVE-2024-34997"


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
    assert {a["cve_id"] for a in result.metadata["cve_attributions"]} == {_SKLEARN_CVE, _WRAPPER_CVE}
    detected = {c.details["cve_id"]: c.severity for c in result.checks if c.name.startswith("CVE Detection:")}
    assert detected == {_SKLEARN_CVE: IssueSeverity.CRITICAL, _WRAPPER_CVE: IssueSeverity.WARNING}
    assert {
        i.details.get("cve_id") for i in result.issues if i.rule_code == "S101" and i.severity == IssueSeverity.CRITICAL
    } >= {_SKLEARN_CVE, _WRAPPER_CVE}


@pytest.mark.parametrize(
    ("content", "cve_id", "severity", "cvss", "description", "evidence"),
    [
        ("joblib.load sklearn __reduce__ os.system", _SKLEARN_CVE, "CRITICAL", 9.8, "scikit-learn", "os.system"),
        ("NumpyArrayWrapper read_array pickle.load", _WRAPPER_CVE, "HIGH", 8.1, "joblib", "read_array"),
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


class TestCVEPatternValidation:
    """Test validation of CVE patterns themselves."""

    def test_cve_patterns_are_valid_regex(self):
        """Test that all CVE patterns are valid regex expressions."""
        import re

        from modelaudit.detectors.suspicious_symbols import (
            CVE_2020_13092_PATTERNS,
            CVE_2022_45907_PATTERNS,
            CVE_2024_5480_PATTERNS,
            CVE_2024_34997_PATTERNS,
            CVE_2024_48063_PATTERNS,
            CVE_2026_24747_PATTERNS,
        )

        all_patterns = (
            CVE_2020_13092_PATTERNS
            + CVE_2024_34997_PATTERNS
            + CVE_2026_24747_PATTERNS
            + CVE_2022_45907_PATTERNS
            + CVE_2024_5480_PATTERNS
            + CVE_2024_48063_PATTERNS
        )

        for pattern in all_patterns:
            try:
                re.compile(pattern)
            except re.error as e:
                pytest.fail(f"Invalid regex pattern '{pattern}': {e}")

    def test_cve_attribution_data_completeness(self):
        """Test that CVE attribution data is complete."""
        from modelaudit.detectors.suspicious_symbols import CVE_COMBINED_PATTERNS

        required_fields = ["patterns", "description", "severity", "cwe", "cvss", "affected_versions", "remediation"]

        for cve_id, cve_info in CVE_COMBINED_PATTERNS.items():
            assert cve_id.startswith("CVE-"), f"CVE ID should start with 'CVE-': {cve_id}"

            for field in required_fields:
                assert field in cve_info, f"Missing required field '{field}' in {cve_id}"
                assert cve_info[field], f"Field '{field}' should not be empty in {cve_id}"

            # Validate CVSS score range
            cvss_score = cve_info["cvss"]
            assert isinstance(cvss_score, int | float) and 0.0 <= cvss_score <= 10.0, (
                f"CVSS score should be 0-10 for {cve_id}"
            )

            # Validate severity values
            assert cve_info["severity"] in ["LOW", "MEDIUM", "HIGH", "CRITICAL"], (
                f"Invalid severity '{cve_info['severity']}' for {cve_id}"
            )


class TestCVE202624747Detection:
    """Test detection of CVE-2026-24747 (PyTorch weights_only SETITEM bypass)."""

    def test_detect_cve_2026_24747_basic_pattern(self, tmp_path: Path) -> None:
        """Test basic detection of CVE-2026-24747 patterns."""
        # Content with PyTorch tensor reconstruction + SETITEM indicators
        malicious_content = b"""
        torch._utils._rebuild_tensor_v2
        SETITEM
        storage_offset
        """

        test_file = tmp_path / "setitem_attack.pkl"
        test_file.write_bytes(malicious_content)

        # Should detect CVE-2026-24747 patterns via CVE attribution system
        assert _critical_cves(scan_file(str(test_file))) == {("CVE-2026-24747", "S209")}

    def test_detect_cve_2026_24747_setitem_after_rebuild(self, tmp_path: Path) -> None:
        """Test detection of SETITEMS applied after tensor reconstruction."""
        malicious_content = b"""
        torch._utils._rebuild_tensor_v2
        torch.FloatStorage
        SETITEMS
        """

        test_file = tmp_path / "rebuild_setitems.pkl"
        test_file.write_bytes(malicious_content)

        result = scan_file(str(test_file))

        # Should detect patterns related to tensor rebuild + SETITEMS
        assert any(issue.severity in [IssueSeverity.CRITICAL, IssueSeverity.WARNING] for issue in result.issues), (
            f"Should flag tensor rebuild + SETITEMS. Issues: {[i.message for i in result.issues]}"
        )

    def test_no_false_positive_on_normal_setitem(self, tmp_path: Path) -> None:
        """Test that normal dict SETITEM usage does not trigger CVE-2026-24747."""
        # Normal dict pickle — should NOT be flagged
        normal_data = pickle.dumps({"key1": "value1", "key2": "value2", "key3": [1, 2, 3]})

        test_file = tmp_path / "normal_dict.pkl"
        test_file.write_bytes(normal_data)

        result = scan_file(str(test_file))

        cve_2026_detections = [
            issue
            for issue in result.issues
            if "CVE-2026-24747" in issue.message or "CVE-2026-24747" in str(issue.details)
        ]

        assert len(cve_2026_detections) == 0, (
            f"Normal dict should NOT trigger CVE-2026-24747. "
            f"False positives: {[i.message for i in cve_2026_detections]}"
        )

    def test_cve_pattern_analysis_cve_2026_24747(self) -> None:
        """Test CVE pattern analysis for CVE-2026-24747."""
        content = "torch._utils._rebuild_tensor_v2 SETITEM storage_offset"
        binary_content = b"torch._utils._rebuild_tensor_v2 SETITEM storage_offset"

        attributions = analyze_cve_patterns(content, binary_content)

        cve_2026_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2026-24747"]
        assert len(cve_2026_attrs) > 0, "Should detect CVE-2026-24747 in pattern analysis"

        attr = cve_2026_attrs[0]
        assert attr.severity == "HIGH"
        assert attr.cvss == 8.8
        assert attr.cwe == "CWE-502"
        assert len(attr.patterns_matched) > 0

    def test_no_cve_2026_24747_in_documentation_content(self) -> None:
        """Test that documentation mentioning CVE patterns is not flagged."""
        doc_content = '"""CVE-2026-24747 vulnerability: _rebuild_tensor SETITEM storage_offset"""'

        attributions = analyze_cve_patterns(doc_content, b"")

        cve_2026_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2026-24747"]
        assert len(cve_2026_attrs) == 0, "Documentation content should not trigger CVE detection"


class TestCVE202245907Detection:
    """Test detection of CVE-2022-45907 (PyTorch parse_type_line eval injection)."""

    def test_detect_cve_2022_45907_basic_pattern(self) -> None:
        """Test basic detection of CVE-2022-45907 patterns."""
        content = "torch.jit.annotations parse_type_line eval malicious_code"
        binary_content = b"torch.jit.annotations parse_type_line eval"

        attributions = analyze_cve_patterns(content, binary_content)

        cve_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2022-45907"]
        assert len(cve_attrs) > 0, "Should detect CVE-2022-45907 patterns"

        attr = cve_attrs[0]
        assert attr.severity == "CRITICAL"
        assert attr.cvss == 9.8
        assert attr.cwe == "CWE-94"
        assert len(attr.patterns_matched) > 0

    def test_no_false_positive_on_docs(self) -> None:
        """Test that documentation mentioning parse_type_line is not flagged."""
        doc_content = '"""CVE-2022-45907 vulnerability: parse_type_line eval injection"""'

        attributions = analyze_cve_patterns(doc_content, b"")

        cve_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2022-45907"]
        assert len(cve_attrs) == 0, "Documentation content should not trigger CVE detection"

    def test_pattern_analysis_jit_annotations(self) -> None:
        """Test detection of jit.annotations + eval combination."""
        content = "jit.annotations exec code_injection"

        attributions = analyze_cve_patterns(content, b"")

        cve_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2022-45907"]
        assert len(cve_attrs) > 0, "Should detect jit.annotations with exec"


class TestCVE20245480Detection:
    """Test detection of CVE-2024-5480 (PyTorch RPC arbitrary function execution)."""

    def test_detect_rpc_eval_pattern(self) -> None:
        """Test detection of torch.distributed.rpc + eval."""
        content = "torch.distributed.rpc rpc_sync eval payload"
        binary_content = b"torch.distributed.rpc rpc_sync eval"

        attributions = analyze_cve_patterns(content, binary_content)

        cve_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2024-5480"]
        assert len(cve_attrs) > 0, "Should detect CVE-2024-5480 patterns"

        attr = cve_attrs[0]
        assert attr.severity == "CRITICAL"
        assert attr.cvss == 10.0
        assert attr.cwe == "CWE-94"

    def test_detect_pythonudf_exec_pattern(self) -> None:
        """Test detection of PythonUDF + exec combination."""
        content = "PythonUDF exec arbitrary_code"

        attributions = analyze_cve_patterns(content, b"")

        cve_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2024-5480"]
        assert len(cve_attrs) > 0, "Should detect PythonUDF with exec"

    def test_no_false_positive_on_rpc_docs(self) -> None:
        """Test that RPC documentation is not flagged."""
        doc_content = '"""CVE-2024-5480 vulnerability: torch.distributed.rpc eval injection"""'

        attributions = analyze_cve_patterns(doc_content, b"")

        cve_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2024-5480"]
        assert len(cve_attrs) == 0, "Documentation should not trigger CVE-2024-5480"

    def test_embedded_comment_token_does_not_bypass(self) -> None:
        """A comment token embedded in exploit content should not bypass detection."""
        content = "torch.distributed.rpc.rpc_sync('node', fn)\n# harmless comment\neval(payload)"
        attributions = analyze_cve_patterns(content, b"")
        cve_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2024-5480"]
        assert len(cve_attrs) > 0, "Embedded '#' should not bypass detection"
        assert cve_attrs[0].severity == "CRITICAL"
        assert cve_attrs[0].cvss == 10.0
        assert cve_attrs[0].cwe == "CWE-94"

    def test_comment_padding_does_not_bypass(self) -> None:
        """Padding exploit content with comments should not suppress detection."""
        content = "\n".join(
            [
                "# note 1",
                "# note 2",
                "# note 3",
                "torch.distributed.rpc.rpc_sync('node', fn)",
                "eval(payload)",
            ]
        )

        attributions = analyze_cve_patterns(content, b"")

        cve_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2024-5480"]
        assert len(cve_attrs) > 0, "Comment padding should not bypass CVE detection"

    def test_mostly_documentation_with_unrelated_code_stays_clean(self) -> None:
        """Docs should stay clean when the only live line is unrelated code."""
        content = "\n".join(
            [
                "# CVE-2024-5480 notes",
                "# torch.distributed.rpc.rpc_sync can invoke eval",
                "# upgrade guidance",
                'print("ready")',
            ]
        )

        attributions = analyze_cve_patterns(content, b"")

        cve_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2024-5480"]
        assert cve_attrs == []


class TestCVE202448063Detection:
    """Test detection of CVE-2024-48063 (PyTorch RemoteModule deserialization RCE)."""

    def test_detect_remote_module_deserialization(self) -> None:
        """Test detection of RemoteModule + deserialization indicators."""
        content = "RemoteModule __reduce__ pickle deserialization"
        binary_content = b"RemoteModule __reduce__ pickle"

        attributions = analyze_cve_patterns(content, binary_content)

        cve_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2024-48063"]
        assert len(cve_attrs) > 0, "Should detect CVE-2024-48063 patterns"

        attr = cve_attrs[0]
        assert attr.severity == "CRITICAL"
        assert attr.cvss == 9.8
        assert attr.cwe == "CWE-502"

    def test_no_false_positive_on_remote_module_docs(self) -> None:
        """Test that RemoteModule documentation is not flagged."""
        doc_content = '"""CVE-2024-48063: RemoteModule pickle deserialization RCE"""'

        attributions = analyze_cve_patterns(doc_content, b"")

        cve_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2024-48063"]
        assert len(cve_attrs) == 0, "Documentation should not trigger CVE-2024-48063"

    def test_embedded_comment_token_does_not_bypass(self) -> None:
        """A comment token embedded in exploit content should not bypass detection."""
        content = "RemoteModule __reduce__ pickle torch.distributed.rpc\n# harmless comment"
        attributions = analyze_cve_patterns(content, b"")
        cve_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2024-48063"]
        assert len(cve_attrs) > 0, "Embedded '#' should not bypass detection"
        assert cve_attrs[0].severity == "CRITICAL"
        assert cve_attrs[0].cvss == 9.8
        assert cve_attrs[0].cwe == "CWE-502"

    def test_detect_remote_module_pickled_pattern(self) -> None:
        """Test detection of remote_module_pickled internal representation."""
        content = "RemoteModule remote_module_pickled unpickle"

        attributions = analyze_cve_patterns(content, b"")

        cve_attrs = [attr for attr in attributions if attr.cve_id == "CVE-2024-48063"]
        assert len(cve_attrs) > 0, "Should detect remote_module_pickled with unpickle"


class TestCVE202624747PickleScanner:
    """Test SETITEM abuse detection in PickleScanner for CVE-2026-24747."""

    def test_pickle_scanner_detects_setitem_after_rebuild_tensor(self, tmp_path: Path) -> None:
        """Test that SETITEM after _rebuild_tensor is detected."""
        # Craft a pickle-like byte sequence with GLOBAL _rebuild_tensor + NEWOBJ + SETITEM
        # Protocol 2, GLOBAL referencing torch._utils._rebuild_tensor_v2,
        # then EMPTY_TUPLE + NEWOBJ (creates object), then BINUNICODE key + value + SETITEM
        pickle_bytes = (
            b"\x80\x02"  # PROTO 2
            b"ctorch._utils\n_rebuild_tensor_v2\n"  # GLOBAL
            b"q\x00"  # BINPUT 0
            b")\x81"  # EMPTY_TUPLE + NEWOBJ
            b"q\x01"  # BINPUT 1
            b"X\x03\x00\x00\x00key"  # BINUNICODE "key"
            b"X\x05\x00\x00\x00value"  # BINUNICODE "value"
            b"s"  # SETITEM
            b"."  # STOP
        )

        test_file = tmp_path / "setitem_abuse.pkl"
        test_file.write_bytes(pickle_bytes)

        scanner = PickleScanner()
        result = scanner.scan(str(test_file))

        # Should detect suspicious SETITEM usage or _rebuild_tensor reference
        setitem_issues = [
            issue for issue in result.issues if "SETITEM" in issue.message or "CVE-2026-24747" in str(issue.details)
        ]
        rebuild_issues = [
            issue
            for issue in result.issues
            if "_rebuild_tensor" in issue.message or "torch._utils" in str(issue.details)
        ]

        # Must detect either SETITEM abuse or _rebuild_tensor as dangerous
        assert len(setitem_issues) > 0 or len(rebuild_issues) > 0, (
            f"Should detect _rebuild_tensor + SETITEM abuse. Issues: {[i.message for i in result.issues]}"
        )
        # Ensure SETITEM/CVE-2026-24747 signal is actually surfaced (prevents false-pass)
        assert len(setitem_issues) > 0, (
            f"Expected SETITEM/CVE-2026-24747 signal. Issues: {[i.message for i in result.issues]}"
        )

    def test_pickle_scanner_detects_setitem_after_rebuild_tensor_with_padding(self, tmp_path: Path) -> None:
        """Stack-neutral padding beyond the old lookback window should not hide SETITEM abuse."""
        pickle_bytes = (
            b"\x80\x02"  # PROTO 2
            b"ctorch._utils\n_rebuild_tensor_v2\n"  # GLOBAL
            b")\x81"  # EMPTY_TUPLE + NEWOBJ
            + (b"N0" * 40)  # NONE + POP padding
            + b"X\x03\x00\x00\x00key"  # BINUNICODE "key"
            + b"X\x05\x00\x00\x00value"  # BINUNICODE "value"
            + b"s"  # SETITEM
            + b"."  # STOP
        )

        test_file = tmp_path / "setitem_abuse_padded.pkl"
        test_file.write_bytes(pickle_bytes)

        result = PickleScanner().scan(str(test_file))

        cve_2026_issues = [
            issue
            for issue in result.issues
            if "CVE-2026-24747" in issue.message or "CVE-2026-24747" in str(issue.details)
        ]
        assert cve_2026_issues, (
            f"Expected CVE-2026-24747 detection after stack-neutral padding. "
            f"Issues: {[i.message for i in result.issues]}"
        )

    def test_pickle_scanner_detects_setitem_near_dangerous_global(self, tmp_path: Path) -> None:
        """Dangerous globals feeding SETITEM should trigger the live dangerous-global branch."""
        pickle_bytes = (
            b"\x80\x04"  # PROTO 4
            b"\x8c\x02os"  # SHORT_BINUNICODE "os"
            b"\x8c\x06system"  # SHORT_BINUNICODE "system"
            b"\x93"  # STACK_GLOBAL
            b")R"  # EMPTY_TUPLE + REDUCE
            + (b"N0" * 40)  # Stack-neutral padding beyond the lookback window
            + b"\x8c\x03key"  # SHORT_BINUNICODE "key"
            + b"\x8c\x05value"  # SHORT_BINUNICODE "value"
            + b"s"  # SETITEM
            + b"."  # STOP
        )

        test_file = tmp_path / "setitem_dangerous_global.pkl"
        test_file.write_bytes(pickle_bytes)

        result = PickleScanner().scan(str(test_file))

        matching_checks = []
        for check in result.checks:
            details = check.details or {}
            if (
                check.name == "CVE-2026-24747 SETITEM Abuse Detection"
                and details.get("pattern_type") == "setitem_near_dangerous_global"
            ):
                matching_checks.append(check)

        assert matching_checks, (
            "Expected live setitem_near_dangerous_global detection. "
            f"Checks: {[(c.name, c.message, c.details) for c in result.checks]}"
        )
        assert any("os.system" in check.message for check in matching_checks), (
            f"Expected os.system context in SETITEM detection. Checks: {[c.message for c in matching_checks]}"
        )
        assert all((check.details or {}).get("cve_id") == "CVE-2026-24747" for check in matching_checks)

    def test_pickle_scanner_does_not_flag_setitem_near_safe_global(self, tmp_path: Path) -> None:
        """Safe globals in the same shape should not trigger the dangerous-global SETITEM branch."""
        pickle_bytes = (
            b"\x80\x04"  # PROTO 4
            b"\x8c\x0bcollections"  # SHORT_BINUNICODE "collections"
            b"\x8c\x0bOrderedDict"  # SHORT_BINUNICODE "OrderedDict"
            b"\x93"  # STACK_GLOBAL
            b")R"  # EMPTY_TUPLE + REDUCE
            + (b"N0" * 40)  # Stack-neutral padding beyond the lookback window
            + b"\x8c\x03key"  # SHORT_BINUNICODE "key"
            + b"\x8c\x05value"  # SHORT_BINUNICODE "value"
            + b"s"  # SETITEM
            + b"."  # STOP
        )

        test_file = tmp_path / "setitem_safe_global.pkl"
        test_file.write_bytes(pickle_bytes)

        result = PickleScanner().scan(str(test_file))

        matching_checks = []
        for check in result.checks:
            details = check.details or {}
            if (
                check.name == "CVE-2026-24747 SETITEM Abuse Detection"
                and details.get("pattern_type") == "setitem_near_dangerous_global"
            ):
                matching_checks.append(check)

        assert not matching_checks, (
            "Safe globals should not trigger setitem_near_dangerous_global. "
            f"Checks: {[(c.name, c.message, c.details) for c in result.checks]}"
        )

    def test_pickle_scanner_no_setitem_false_positive(self, tmp_path: Path) -> None:
        """Test that normal dict SETITEM is not flagged by CVE-2026-24747 detection."""
        # Standard pickle with dict + SETITEM (the normal case)
        normal_data = pickle.dumps({"a": 1, "b": 2, "c": 3, "d": 4, "e": 5})

        test_file = tmp_path / "normal_dict_setitem.pkl"
        test_file.write_bytes(normal_data)

        scanner = PickleScanner()
        result = scanner.scan(str(test_file))

        cve_2026_issues = [
            issue
            for issue in result.issues
            if "CVE-2026-24747" in issue.message or "CVE-2026-24747" in str(issue.details)
        ]

        assert len(cve_2026_issues) == 0, (
            f"Normal dict pickle should not trigger CVE-2026-24747. Issues: {[i.message for i in cve_2026_issues]}"
        )

    def test_pickle_scanner_no_setitem_false_positive_with_padding(self, tmp_path: Path) -> None:
        """Stack-neutral padding before dict SETITEM should remain benign."""
        pickle_bytes = (
            b"\x80\x02"  # PROTO 2
            b"}"  # EMPTY_DICT
            + (b"N0" * 40)  # NONE + POP padding
            + b"X\x03\x00\x00\x00key"  # BINUNICODE "key"
            + b"X\x05\x00\x00\x00value"  # BINUNICODE "value"
            + b"s"  # SETITEM
            + b"."  # STOP
        )

        test_file = tmp_path / "normal_dict_setitem_padded.pkl"
        test_file.write_bytes(pickle_bytes)

        result = PickleScanner().scan(str(test_file))

        cve_2026_issues = [
            issue
            for issue in result.issues
            if "CVE-2026-24747" in issue.message or "CVE-2026-24747" in str(issue.details)
        ]
        assert len(cve_2026_issues) == 0, (
            f"Normal dict pickle with padding should not trigger CVE-2026-24747. "
            f"Issues: {[i.message for i in cve_2026_issues]}"
        )


# Integration with existing test infrastructure
