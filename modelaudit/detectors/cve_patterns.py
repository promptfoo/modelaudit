"""Attribute suspicious content to CVEs and record evidence and risk scores."""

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
        cvss: float | None,
        cwe: str,
        affected_versions: str | None,
        remediation: str,
        confidence: float = 1.0,
        patterns_matched: list[str] | None = None,
        cve_status: str | None = None,
    ):
        self.cve_id = cve_id
        self.cve_status = cve_status
        self.description = description
        self.severity = severity
        self.cvss = cvss
        self.cwe = cwe
        self.affected_versions = affected_versions
        self.remediation = remediation
        self.confidence = confidence
        self.patterns_matched = patterns_matched or []

    @property
    def label(self) -> str:
        return f"{self.cve_id} ({self.cve_status})" if self.cve_status else self.cve_id

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for serialization."""
        details = {
            "cve_id": self.cve_id,
            "cve_status": self.cve_status,
            "description": self.description,
            "severity": self.severity,
            "cvss": self.cvss,
            "cwe": self.cwe,
            "affected_versions": self.affected_versions,
            "remediation": self.remediation,
            "confidence": self.confidence,
            "patterns_matched": self.patterns_matched,
        }
        return {key: value for key, value in details.items() if value is not None}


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


_DOCUMENTATION_LINE_PREFIXES = ("#", '"""', "'''", "warning:", "note:")


def _content_for_cve_analysis(content: str) -> str:
    """Ignore documentation only when it accounts for most non-empty lines."""
    executable_lines = []
    documentation_count = 0
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith(_DOCUMENTATION_LINE_PREFIXES):
            documentation_count += 1
        elif stripped:
            executable_lines.append(line)
    if documentation_count > len(executable_lines):
        return "\n".join(executable_lines)
    return content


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
        cve_status=cve_info.get("cve_status"),
        description=str(cve_info["description"]),
        severity=str(cve_info["severity"]),
        cvss=cve_info["cvss"],
        cwe=str(cve_info["cwe"]),
        affected_versions=cve_info["affected_versions"],
        remediation=str(cve_info["remediation"]),
        confidence=confidence,
        patterns_matched=matches,
    )


def get_cve_attribution(patterns: list[str], binary_patterns: list[bytes] | None = None) -> list[CVEAttribution]:
    """Match the combined text and binary evidence."""
    return analyze_cve_patterns(" ".join(patterns), b" ".join(binary_patterns or []))


def calculate_cve_risk_score(attributions: list[CVEAttribution]) -> float:
    """Highest confidence-weighted CVSS score, normalized to [0, 1]."""
    risk = 0.0
    for attr in attributions:
        if attr.cvss is not None:
            risk = max(risk, attr.cvss / 10.0 * attr.confidence)
    return min(1.0, risk)


def get_cve_remediation_guidance(cve_id: str) -> str:
    """Return the registered remediation or a fallback for unknown CVEs."""
    info = get_cve_info(cve_id)
    return str(info["remediation"]) if info is not None else "No specific remediation guidance available"


def is_cve_pattern_match(pattern: str, cve_id: str) -> bool:
    """Check one string against the registered regexes for a CVE."""
    patterns = CVE_COMBINED_PATTERNS.get(cve_id, {}).get("patterns")
    return isinstance(patterns, list) and any(re.search(regex, pattern, re.IGNORECASE) for regex in patterns)


def get_all_cve_ids() -> list[str]:
    """Get all supported CVE identifiers."""
    return list(CVE_COMBINED_PATTERNS)


def get_cve_info(cve_id: str) -> dict[str, Any] | None:
    """Look up a CVE by ID, returning None for unknown IDs."""
    return CVE_COMBINED_PATTERNS.get(cve_id)


def enhance_scan_result_with_cve(scan_result: Any, detected_patterns: list[str], binary_content: bytes = b"") -> None:
    """Attach CVE evidence, scores, and the primary CVE to a scan result."""
    _record_cve_attributions(scan_result, analyze_cve_patterns(" ".join(detected_patterns), binary_content))


def _record_cve_attributions(
    scan_result: Any, attributions: list[CVEAttribution], *, include_risk_score: bool = True
) -> None:
    if not attributions:
        return
    scan_result.metadata["cve_attributions"] = [attr.to_dict() for attr in attributions]
    # Keep historical references in the evidence, but count and rank only active CVEs.
    active = [attr for attr in attributions if attr.cve_status != "REJECTED"]
    scan_result.metadata["cve_count"] = len(active)
    if not active:
        scan_result.metadata.pop("primary_cve", None)
        scan_result.metadata.pop("cve_risk_score", None)
        return
    scan_result.metadata["primary_cve"] = max(active, key=lambda attr: attr.cvss or 0.0).cve_id
    if include_risk_score:
        scan_result.metadata["cve_risk_score"] = calculate_cve_risk_score(active)


def format_cve_report(attributions: list[CVEAttribution]) -> str:
    """Format a human-readable report, preserving the order of attributions."""
    if not attributions:
        return "No CVE-specific patterns detected."

    report = "CVE Detection Report:\n"
    report += "=" * 50 + "\n\n"

    for i, attr in enumerate(attributions, 1):
        report += f"{i}. {attr.label}\n"
        report += f"   Description: {attr.description}\n"
        score = f" (CVSS: {attr.cvss})" if attr.cvss is not None else ""
        report += f"   Severity: {attr.severity}{score}\n"
        report += f"   CWE: {attr.cwe}\n"
        if attr.affected_versions is not None:
            report += f"   Affected Versions: {attr.affected_versions}\n"
        report += f"   Confidence: {attr.confidence:.2f}\n"
        report += f"   Patterns Matched: {len(attr.patterns_matched)}\n"
        report += f"   Remediation: {attr.remediation}\n\n"

    return report
