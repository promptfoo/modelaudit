"""
CVE Pattern Attribution System for ModelAudit

This module provides CVE-specific attribution and analysis for detected security patterns.
It integrates with the main scanning system to provide detailed CVE information when
specific vulnerability patterns are detected.

Key Features:
- CVE attribution for detected patterns
- Severity and risk scoring
- Remediation guidance
- CVSS scoring integration
- Integration with existing scanners

Usage:
    from modelaudit.detectors.cve_patterns import get_cve_attribution, analyze_cve_risk

    # Get CVE information for detected patterns
    cve_info = get_cve_attribution(detected_patterns)

    # Calculate CVE-specific risk score
    risk_score = analyze_cve_risk(patterns, context)
"""

from __future__ import annotations

import re
from typing import Any

from .suspicious_symbols import CVE_COMBINED_PATTERNS


class CVEAttribution:
    """CVE attribution information for detected patterns."""

    def __init__(
        self,
        cve_id: str,
        description: str,
        severity: str,
        cvss: float,
        cwe: str,
        affected_versions: str,
        remediation: str,
        confidence: float = 1.0,
        patterns_matched: list[str] | None = None,
    ):
        self.cve_id = cve_id
        self.description = description
        self.severity = severity
        self.cvss = cvss
        self.cwe = cwe
        self.affected_versions = affected_versions
        self.remediation = remediation
        self.confidence = confidence
        self.patterns_matched = patterns_matched or []

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            "cve_id": self.cve_id,
            "description": self.description,
            "severity": self.severity,
            "cvss": self.cvss,
            "cwe": self.cwe,
            "affected_versions": self.affected_versions,
            "remediation": self.remediation,
            "confidence": self.confidence,
            "patterns_matched": self.patterns_matched,
        }


def analyze_cve_patterns(content: str, binary_content: bytes = b"") -> list[CVEAttribution]:
    """Match CVEs across lines, keeping binary evidence in its original case."""
    text = _content_for_cve_analysis(content).lower()
    if not text:
        return []

    attributions = []
    for cve_id, check in (
        ("CVE-2020-13092", _check_cve_2020_13092_multiline),
        ("CVE-2024-34997", _check_cve_2024_34997_multiline),
        ("CVE-2026-24747", _check_cve_2026_24747_multiline),
        ("CVE-2022-45907", _check_cve_2022_45907_multiline),
        ("CVE-2024-5480", _check_cve_2024_5480_multiline),
        ("CVE-2024-48063", _check_cve_2024_48063_multiline),
    ):
        matches = check(text, binary_content)
        if matches:
            attributions.append(_create_cve_attribution(cve_id, matches))
    return attributions


def _analyze_cve_patterns_basic(content: str, binary_content: bytes = b"") -> list[CVEAttribution]:
    """
    Basic CVE analysis fallback (original implementation).
    """
    # This function is kept for compatibility but uses the multiline versions
    return analyze_cve_patterns(content, binary_content)


_DOCUMENTATION_LINE_PREFIXES = ("#", '"""', "'''", "warning:", "note:")


def _is_documentation_line(line: str) -> bool:
    return line.startswith(_DOCUMENTATION_LINE_PREFIXES)


def _is_primarily_documentation(content: str) -> bool:
    """Check if content is primarily documentation/comments rather than executable code.

    Documentation-heavy content is common in model metadata. Use the majority
    rule so one unrelated executable line does not make those docs suspicious.
    """
    lines = [line.strip() for line in content.splitlines() if line.strip()]
    if not lines:
        return False
    doc_line_count = sum(1 for line in lines if _is_documentation_line(line))
    return doc_line_count > len(lines) / 2


def _content_for_cve_analysis(content: str) -> str:
    """Strip documentation lines before CVE matching in documentation-heavy text."""
    if not _is_primarily_documentation(content):
        return content

    executable_lines = [
        line for line in content.splitlines() if line.strip() and not _is_documentation_line(line.strip())
    ]
    return "\n".join(executable_lines)


def _binary_matches(data: bytes, *indicators: bytes) -> list[str]:
    return [indicator.decode() for indicator in indicators if indicator in data]


# __reduce__ alone is normal in legitimate ML pickles.
_DANGEROUS_OPERATIONS = ("os.system", "subprocess", "eval(", "exec(")


def _check_cve_2020_13092_multiline(text: str, data: bytes) -> list[str]:
    """Check sklearn/joblib deserialization for dangerous operations."""
    if "sklearn" not in text and "joblib" not in text:
        return []
    if not any(op in text for op in _DANGEROUS_OPERATIONS):
        return []

    matches = ["sklearn/joblib context with dangerous operations"]
    if any(op in text for op in ("joblib.load", "joblib.dump", "pickle.load")):
        matches.append("loading operations present")
    matches.extend(_binary_matches(data, b"os.system", b"subprocess"))
    if "os.system" in text and "subprocess" in text:
        matches.append("os.system with subprocess (high risk)")
    return matches


def _check_cve_2024_34997_multiline(text: str, data: bytes) -> list[str]:
    """Check joblib NumpyArrayWrapper deserialization."""
    if not any(marker in text for marker in ("numpyarraywrapper", "read_array", "numpy_pickle")):
        return []
    if "pickle.load" not in text and not any(op in text for op in _DANGEROUS_OPERATIONS):
        return []

    matches = ["NumpyArrayWrapper context with dangerous operations"]
    if "joblib" in text:
        matches.append("joblib context present")
    matches.extend(_binary_matches(data, b"NumpyArrayWrapper", b"read_array", b"os.system"))
    if "pickle.load" in text and "numpyarraywrapper" in text:
        matches.append("NumpyArrayWrapper with pickle.load (high risk)")
    return matches


def _check_cve_2026_24747_multiline(text: str, data: bytes) -> list[str]:
    """Check PyTorch weights_only bypass via SETITEM(S) or tensor metadata."""
    pytorch_indicators = (
        "_rebuild_tensor",
        "torch._utils",
        "torch.storage",
        "floatstorage",
        "longstorage",
        "halfstorage",
        "bfloat16storage",
    )
    if not any(marker in text for marker in pytorch_indicators):
        return []

    has_storage = any(marker in text for marker in ("storage_offset", "element_size", "numel"))
    mismatch_indicators = ("storage_size", "nbytes", "untyped_storage", "storage_offset")
    if "setitem" in text:
        matches = ["PyTorch tensor reconstruction with SETITEM operations"]
        if has_storage:
            matches.append("tensor storage metadata present")
    elif sum(marker in text for marker in mismatch_indicators) >= 2:
        matches = ["PyTorch tensor metadata mismatch indicators"]
    elif has_storage:
        matches = ["PyTorch tensor reconstruction with suspicious storage metadata context"]
    else:
        return []
    matches.extend(_binary_matches(data, b"_rebuild_tensor", b"SETITEM", b"storage_offset", b"torch._utils"))
    return matches


def _check_cve_2022_45907_multiline(text: str, data: bytes) -> list[str]:
    """Check torch.jit.annotations for execution of crafted type annotations."""
    if "parse_type_line" not in text and "jit.annotations" not in text:
        return []
    if not any(op in text for op in ("eval", "exec", "compile")):
        return []

    matches = ["torch.jit.annotations context with eval/exec operations"]
    matches.extend(_binary_matches(data, b"parse_type_line", b"torch.jit.annotations", b"eval"))
    if "parse_type_line" in text and "eval" in text:
        matches.append("parse_type_line with eval (high risk)")
    return matches


def _check_cve_2024_5480_multiline(text: str, data: bytes) -> list[str]:
    """Check torch.distributed.rpc for arbitrary callable execution."""
    if not any(marker in text for marker in ("torch.distributed.rpc", "rpc_sync", "rpc_async", "pythonudf")):
        return []
    if not any(op in text for op in ("eval", "exec", "__import__", "os.system", "subprocess")):
        return []

    matches = ["torch.distributed.rpc context with eval/exec operations"]
    matches.extend(_binary_matches(data, b"torch.distributed.rpc", b"rpc_sync", b"PythonUDF", b"rpc_async"))
    if "pythonudf" in text and ("eval" in text or "exec" in text):
        matches.append("PythonUDF with eval/exec (high risk)")
    return matches


def _check_cve_2024_48063_multiline(text: str, data: bytes) -> list[str]:
    """Check RemoteModule deserialization (disputed as intended behavior)."""
    if "remotemodule" not in text and "remote_module_pickled" not in text:
        return []
    if not any(op in text for op in ("__reduce__", "pickle", "deserializ", "unpickl")):
        return []

    matches = ["RemoteModule context with deserialization operations"]
    matches.extend(_binary_matches(data, b"RemoteModule", b"remote_module_pickled", b"torch.distributed.rpc"))
    if "remotemodule" in text and "__reduce__" in text:
        matches.append("RemoteModule with __reduce__ (high risk)")
    return matches


def _create_cve_attribution(cve_id: str, matches: list[str]) -> CVEAttribution:
    """Create CVE attribution from registry metadata and matched patterns."""
    cve_info = CVE_COMBINED_PATTERNS[cve_id]
    confidence = min(1.0, 0.7 + (len(matches) * 0.1))

    return CVEAttribution(
        cve_id=cve_id,
        description=str(cve_info["description"]),
        severity=str(cve_info["severity"]),
        cvss=float(cve_info.get("cvss", 0.0)),  # type: ignore[arg-type]
        cwe=str(cve_info["cwe"]),
        affected_versions=str(cve_info["affected_versions"]),
        remediation=str(cve_info["remediation"]),
        confidence=confidence,
        patterns_matched=matches,
    )


def get_cve_attribution(patterns: list[str], binary_patterns: list[bytes] | None = None) -> list[CVEAttribution]:
    """
    Get CVE attribution for a list of detected patterns.

    Args:
        patterns: List of detected string patterns
        binary_patterns: List of detected binary patterns

    Returns:
        List of CVE attributions
    """
    if binary_patterns is None:
        binary_patterns = []

    # Combine patterns for analysis
    content = " ".join(patterns)
    binary_content = b" ".join(binary_patterns)

    return analyze_cve_patterns(content, binary_content)


def calculate_cve_risk_score(attributions: list[CVEAttribution]) -> float:
    """
    Calculate overall risk score based on CVE attributions.

    Args:
        attributions: List of CVE attributions

    Returns:
        Risk score from 0.0 to 1.0
    """
    if not attributions:
        return 0.0

    # Use highest CVSS score, weighted by confidence
    max_risk = 0.0
    for attribution in attributions:
        # Normalize CVSS (0-10) to risk score (0-1)
        normalized_cvss = attribution.cvss / 10.0
        weighted_risk = normalized_cvss * attribution.confidence
        max_risk = max(max_risk, weighted_risk)

    return min(1.0, max_risk)


def get_cve_remediation_guidance(cve_id: str) -> str:
    """
    Get specific remediation guidance for a CVE.

    Args:
        cve_id: CVE identifier (e.g., 'CVE-2020-13092')

    Returns:
        Detailed remediation guidance
    """
    if cve_id in CVE_COMBINED_PATTERNS:
        return str(CVE_COMBINED_PATTERNS[cve_id]["remediation"])

    return "No specific remediation guidance available"


def is_cve_pattern_match(pattern: str, cve_id: str) -> bool:
    """
    Check if a pattern matches a specific CVE.

    Args:
        pattern: Pattern to check
        cve_id: CVE identifier

    Returns:
        True if pattern matches the CVE
    """
    if cve_id not in CVE_COMBINED_PATTERNS:
        return False

    cve_info = CVE_COMBINED_PATTERNS[cve_id]
    if "patterns" not in cve_info:
        return False

    cve_patterns = cve_info["patterns"]
    if not isinstance(cve_patterns, list):
        return False

    return any(re.search(cve_pattern, pattern, re.IGNORECASE) for cve_pattern in cve_patterns)


def get_all_cve_ids() -> list[str]:
    """Get all supported CVE identifiers."""
    return list(CVE_COMBINED_PATTERNS.keys())


def get_cve_info(cve_id: str) -> dict[str, Any] | None:
    """
    Get complete information for a specific CVE.

    Args:
        cve_id: CVE identifier

    Returns:
        CVE information dictionary or None if not found
    """
    return CVE_COMBINED_PATTERNS.get(cve_id)


# Utility functions for scanner integration


def enhance_scan_result_with_cve(scan_result: Any, detected_patterns: list[str], binary_content: bytes = b"") -> None:
    """
    Enhance a scan result with CVE attribution information.

    Args:
        scan_result: ScanResult object to enhance
        detected_patterns: List of detected pattern strings
        binary_content: Binary content that was scanned
    """
    _record_cve_attributions(scan_result, analyze_cve_patterns(" ".join(detected_patterns), binary_content))


def _record_cve_attributions(scan_result: Any, attributions: list[CVEAttribution]) -> None:
    if not attributions:
        return
    scan_result.metadata["cve_attributions"] = [attr.to_dict() for attr in attributions]
    scan_result.metadata["cve_risk_score"] = calculate_cve_risk_score(attributions)
    scan_result.metadata["cve_count"] = len(attributions)
    scan_result.metadata["primary_cve"] = max(attributions, key=lambda attr: attr.cvss).cve_id


def format_cve_report(attributions: list[CVEAttribution]) -> str:
    """
    Format CVE attributions into a human-readable report.

    Args:
        attributions: List of CVE attributions

    Returns:
        Formatted report string
    """
    if not attributions:
        return "No CVE-specific patterns detected."

    report = "CVE Detection Report:\n"
    report += "=" * 50 + "\n\n"

    for i, attr in enumerate(attributions, 1):
        report += f"{i}. {attr.cve_id}\n"
        report += f"   Description: {attr.description}\n"
        report += f"   Severity: {attr.severity} (CVSS: {attr.cvss})\n"
        report += f"   CWE: {attr.cwe}\n"
        report += f"   Affected Versions: {attr.affected_versions}\n"
        report += f"   Confidence: {attr.confidence:.2f}\n"
        report += f"   Patterns Matched: {len(attr.patterns_matched)}\n"
        report += f"   Remediation: {attr.remediation}\n\n"

    return report
