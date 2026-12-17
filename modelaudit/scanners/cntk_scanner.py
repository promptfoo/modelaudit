"""Scanner for CNTK model artifacts with strict signature-based identification."""

from __future__ import annotations

import os
import re
from typing import ClassVar

from ..scanner_results import INCONCLUSIVE_SCAN_OUTCOME, mark_inconclusive_scan_result
from ._read_errors import ReadFailure
from ._string_extraction import record_string_budget
from .base import BaseScanner, IssueSeverity, ScanResult

# Discovery assumptions captured from upstream CNTK sources:
# 1) Legacy CNTK models begin with UTF-16LE "BCN" marker bytes and contain
#    a UTF-16LE "BVersion" section marker.
# 2) CNTKv2 protobuf artifacts include protobuf key markers for "version" and
#    "uid", typically alongside structure keys like "CompositeFunction" and
#    "primitive_functions".
# 3) ".model" is intentionally excluded from v1 scanner ownership because it
#    overlaps with XGBoost's ".model" extension in this codebase.
DISCOVERY_ASSUMPTIONS = [
    "Legacy CNTK marker uses UTF-16LE BCN/BVersion section headers.",
    "CNTKv2 artifacts expose protobuf key markers for version/uid and graph structure fields.",
    "The .model extension is excluded in v1 to avoid ambiguity with XGBoost .model files.",
]

_CNTK_SUPPORTED_EXTENSIONS = frozenset({".dnn", ".cmf"})
_CNTK_EXCLUDED_EXTENSIONS = frozenset({".model"})

_MAX_SIGNATURE_BYTES = 4096
_MAX_SCAN_BYTES = 10 * 1024 * 1024  # 10MB parser budget per file
_MAX_EVIDENCE_PER_CATEGORY = 5
_MAX_EXTRACTED_STRINGS = 2000

_CNTK_LEGACY_MAGIC = b"B\x00C\x00N\x00\x00\x00"
_CNTK_LEGACY_VERSION_MARKER = b"B\x00V\x00e\x00r\x00s\x00i\x00o\x00n\x00\x00\x00"
_CNTK_V2_REQUIRED_MARKERS = (b"\x0a\x07version", b"\x0a\x03uid")
_CNTK_V2_STRUCTURE_MARKERS = (b"CompositeFunction", b"primitive_functions", b"PrimitiveFunction")

_ASCII_STRING_RE = re.compile(rb"[ -~]{6,512}")
_UTF16LE_STRING_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,256}")

_PATH_OR_LIBRARY_RE = re.compile(
    r"(?:\b[a-z]:\\(?:[^\s\"'\\]+\\)*[^\s\"'\\]+|"
    r"\.{2}[/\\](?:[^\s\"'/\\]+[/\\])*[^\s\"'/\\]+|"
    r"/(?:[^\s\"'/]+/)+[^\s\"'/]+|"
    r"(?:[^\s\"'/\\]+[/\\])*[^\s\"'/\\]+\.(?:dll|so|dylib)\b|"
    r"https?://[^\s\"']+)",
    re.IGNORECASE,
)
_LOAD_CONTEXT_RE = re.compile(
    r"(?:loadlibrary|dlopen|native_user_function|plugin|importlib|__import__|module|library)",
    re.IGNORECASE,
)
_STRONG_LOAD_CONTEXT_RE = re.compile(
    r"(?:loadlibrary|dlopen|native_user_function|register_native_user_function|plugin|importlib|__import__)",
    re.IGNORECASE,
)
_NATIVE_LIBRARY_REFERENCE_RE = re.compile(
    r"(?:\b[a-z]:\\(?:[^\s\"'\\]+\\)*[^\s\"'\\]+\.(?:dll|so|dylib)\b|"
    r"\.{2}[/\\](?:[^\s\"'/\\]+[/\\])*[^\s\"'/\\]+\.(?:dll|so|dylib)\b|"
    r"/(?:[^\s\"'/]+/)*[^\s\"'/]+\.(?:dll|so|dylib)\b|"
    r"(?:[^\s\"'/\\]+[/\\])*[^\s\"'/\\]+\.(?:dll|so|dylib)\b)",
    re.IGNORECASE,
)
_COMMAND_CONTEXT_RE = re.compile(
    r"(?:os\.system|subprocess\.(?:run|popen|call)|powershell(?:\.exe)?|cmd\.exe|/bin/sh|bash\s+-c|curl\s+|wget\s+|netcat|nc\s+)",
    re.IGNORECASE,
)
_NETWORK_REFERENCE_RE = re.compile(
    r"(?:https?://|ftp://|tcp://|udp://|socket\b|\b(?:\d{1,3}\.){3}\d{1,3}\b)",
    re.IGNORECASE,
)
_EVAL_EXEC_RE = re.compile(r"(?:eval\(|exec\(|os\.system|subprocess\.)", re.IGNORECASE)
_BASE64_BLOB_RE = re.compile(r"\b[A-Za-z0-9+/]{80,}={0,2}\b")
_DECODE_CONTEXT_RE = re.compile(r"(?:base64|b64decode|frombase64string|decode\(|atob\()", re.IGNORECASE)

_KNOWN_SAFE_METADATA_KEYS = frozenset(
    {
        "version",
        "uid",
        "name",
        "type",
        "inputs",
        "outputs",
        "attributes",
        "shape",
        "parameter",
        "constant",
        "placeholder",
        "primitive_functions",
        "compositefunction",
        "times",
        "plus",
        "relu",
        "convolution",
        "batchnormalization",
        "labelnodes",
        "featurenodes",
        "outputnodes",
        "criterionnodes",
    }
)


def _read_prefix(path: str, limit: int = _MAX_SIGNATURE_BYTES) -> bytes:
    with open(path, "rb") as f:
        return f.read(limit)


def _read_bounded(path: str, limit: int) -> tuple[bytes, bool]:
    with open(path, "rb") as f:
        data = f.read(limit + 1)
    return (data[:limit], len(data) > limit)


def _detect_cntk_variant(prefix: bytes, extension: str) -> tuple[str, str]:
    if extension in _CNTK_EXCLUDED_EXTENSIONS:
        return "unsupported_cntk_variant", "model_extension_excluded_for_xgboost_overlap"

    if prefix.startswith(_CNTK_LEGACY_MAGIC):
        if _CNTK_LEGACY_VERSION_MARKER in prefix:
            return "legacy_v1", "legacy_bcn_and_bversion_markers"
        return "unsupported_cntk_variant", "legacy_marker_without_bversion_marker"

    if all(marker in prefix for marker in _CNTK_V2_REQUIRED_MARKERS):
        if any(marker in prefix for marker in _CNTK_V2_STRUCTURE_MARKERS):
            return "cntk_v2", "protobuf_core_and_structure_markers"
        return "unsupported_cntk_variant", "protobuf_core_markers_without_structure_markers"

    return "not_cntk", "no_cntk_markers_detected"


def _extract_candidate_strings(data: bytes) -> tuple[list[str], bool]:
    # Preserve the first occurrence and scan ASCII before UTF-16LE. A full
    # budget only counts as truncated if another distinct candidate exists.
    candidates: dict[str, None] = {}
    for pattern, encoding in ((_ASCII_STRING_RE, "ascii"), (_UTF16LE_STRING_RE, "utf-16le")):
        for match in pattern.finditer(data):
            text = match.group().decode(encoding).strip()
            if text and text not in candidates:
                if len(candidates) >= _MAX_EXTRACTED_STRINGS:
                    return list(candidates), True
                candidates[text] = None
    return list(candidates), False


def _snippet(text: str, max_length: int = 180) -> str:
    normalized = re.sub(r"\s+", " ", text).strip()
    if len(normalized) <= max_length:
        return normalized
    return normalized[: max_length - 3] + "..."


def _is_known_safe_metadata_entry(text: str) -> bool:
    lowered = text.lower().strip()
    if lowered in _KNOWN_SAFE_METADATA_KEYS:
        return True
    return bool(re.fullmatch(r"(?:parameter|placeholder|times|plus|compositefunction)\d+", lowered))


def _collect_security_evidence(strings: list[str]) -> dict[str, list[str]]:
    loads: list[str] = []
    commands: list[str] = []
    encoded: list[str] = []
    contexts: list[str] = []
    libraries: list[str] = []
    limit = _MAX_EVIDENCE_PER_CATEGORY
    for text in strings:
        if _is_known_safe_metadata_entry(text):
            continue
        if len(loads) < limit and _LOAD_CONTEXT_RE.search(text) and _PATH_OR_LIBRARY_RE.search(text):
            loads.append(_snippet(text))

        # A directly correlated load takes precedence over split fields.
        if not loads and (len(contexts) < limit or len(libraries) < limit):
            context = bool(_STRONG_LOAD_CONTEXT_RE.search(text))
            library = bool(_NATIVE_LIBRARY_REFERENCE_RE.search(text))
            if context != library:
                examples = contexts if context else libraries
                if len(examples) < limit:
                    examples.append(_snippet(text))

        command = _COMMAND_CONTEXT_RE.search(text)
        execution = _EVAL_EXEC_RE.search(text)
        if len(commands) < limit and command and (execution or _NETWORK_REFERENCE_RE.search(text)):
            commands.append(_snippet(text))
        if (
            len(encoded) < limit
            and _BASE64_BLOB_RE.search(text)
            and (command or execution or _DECODE_CONTEXT_RE.search(text))
        ):
            encoded.append(_snippet(text))

    if not loads:
        loads = [f"context={ctx}; library_reference={ref}" for ctx, ref in zip(contexts, libraries, strict=False)]
    return {
        "external_load_reference": loads,
        "command_network_execution": commands,
        "obfuscated_payload_indicator": encoded,
    }


class CntkScanner(BaseScanner):
    """Scanner for CNTK model files with strict format detection."""

    name = "cntk"
    description = "Scans signature-validated CNTK model artifacts for load-time execution indicators"
    supported_extensions: ClassVar[list[str]] = [".dnn", ".cmf"]
    _finish_read_failure = ReadFailure("cntk_read_failed", "CNTK File Read", "Error reading CNTK file: {error}")

    @classmethod
    def can_handle(cls, path: str) -> bool:
        if not os.path.isfile(path):
            return False

        extension = os.path.splitext(path)[1].lower()
        if extension in _CNTK_EXCLUDED_EXTENSIONS:
            return False

        try:
            prefix = _read_prefix(path)
        except OSError:
            return extension in _CNTK_SUPPORTED_EXTENSIONS
        variant, _reason = _detect_cntk_variant(prefix, extension)
        return variant in {"legacy_v1", "cntk_v2"}

    def scan(self, path: str) -> ScanResult:
        result = self._run_preflight_checks(path, on_unreadable=self._finish_read_failure)
        if not result.success or result.has_errors:
            return result

        result.metadata["file_size"] = self.get_file_size(path)
        result.metadata["scan_byte_limit"] = _MAX_SCAN_BYTES
        result.metadata["discovery_assumptions"] = DISCOVERY_ASSUMPTIONS

        extension = os.path.splitext(path)[1].lower()
        try:
            signature_prefix = _read_prefix(path)
        except OSError as e:
            return self._finish_read_failure(result, path, e)
        variant, variant_reason = _detect_cntk_variant(signature_prefix, extension)
        result.metadata["cntk_variant"] = variant
        result.metadata["variant_reason"] = variant_reason
        result.metadata["signature_prefix_bytes"] = min(len(signature_prefix), _MAX_SIGNATURE_BYTES)

        if variant not in {"legacy_v1", "cntk_v2"}:
            result.add_check(
                name="CNTK Variant Support",
                passed=False,
                message=(
                    "Unsupported or out-of-scope CNTK variant detected. "
                    "The scanner supports signature-backed CNTK artifacts but excludes .model "
                    "because that extension overlaps with XGBoost."
                ),
                severity=IssueSeverity.INFO,
                location=path,
                details={
                    "variant": variant,
                    "reason": variant_reason,
                    "supported_extensions": sorted(_CNTK_SUPPORTED_EXTENSIONS),
                    "excluded_extensions": sorted(_CNTK_EXCLUDED_EXTENSIONS),
                },
            )
            result.finish(success=False)
            return result

        try:
            data, truncated = _read_bounded(path, _MAX_SCAN_BYTES)
        except OSError as e:
            return self._finish_read_failure(result, path, e)

        result.bytes_scanned = len(data)
        result.metadata["scan_truncated"] = truncated
        if truncated:
            mark_inconclusive_scan_result(result, "cntk_bounded_read_incomplete")

        if (variant == "legacy_v1" and len(data) < 32) or (variant == "cntk_v2" and len(data) < 24):
            result.add_check(
                name="CNTK Structural Integrity",
                passed=False,
                message="CNTK file appears truncated or structurally incomplete",
                severity=IssueSeverity.INFO,
                location=path,
                details={"variant": variant, "bytes_scanned": len(data)},
            )
            result.finish(success=False)
            return result

        extracted_strings, strings_truncated = _extract_candidate_strings(data)
        record_string_budget(result, path, "CNTK", len(extracted_strings), strings_truncated, _MAX_EXTRACTED_STRINGS)
        evidence = _collect_security_evidence(extracted_strings)

        signals = [name for name, examples in evidence.items() if examples]
        if not signals:
            result.add_check(
                name="CNTK Static Security Analysis",
                passed=True,
                message="No suspicious load-time execution indicators found in CNTK strings",
                location=path,
                details={"variant": variant},
            )
            result.finish(success=result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME)
            return result

        category_messages = {
            "external_load_reference": "External library/path reference in executable load context",
            "command_network_execution": "Command/network execution string found in metadata content",
            "obfuscated_payload_indicator": "Encoded payload indicator with decode/exec context found",
        }

        for category in signals:
            result.add_check(
                name="CNTK Suspicious Content Detection",
                passed=False,
                message=category_messages[category],
                severity=IssueSeverity.WARNING,
                location=path,
                details={
                    "category": category,
                    "variant": variant,
                    "examples": evidence[category],
                },
            )

        if len(signals) >= 2:
            result.add_check(
                name="CNTK Multi-Signal Correlation",
                passed=False,
                message="Multiple independent suspicious signals detected in CNTK executable-capable fields",
                severity=IssueSeverity.CRITICAL,
                location=path,
                details={
                    "variant": variant,
                    "signals": sorted(signals),
                },
            )

        result.finish(
            success=not result.has_errors and result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME
        )
        return result
