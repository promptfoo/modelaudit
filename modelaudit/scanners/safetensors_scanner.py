"""SafeTensors model scanner."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import struct
from collections.abc import Iterator
from typing import Any, ClassVar, NamedTuple, TypeGuard

from modelaudit.detectors.network_comm import METADATA_NETWORK_CALL_PATTERN, iter_credential_urls
from modelaudit.detectors.suspicious_symbols import SUSPICIOUS_METADATA_PATTERNS

from ..core_results import mark_operational_scan_error
from ..utils.helpers.json_limits import JSONTokenLimitError
from ..utils.helpers.json_limits import validate_json_structural_limits as _validate_json_structural_token_limit
from .base import INCONCLUSIVE_SCAN_OUTCOME, BaseScanner, IssueSeverity, ScanResult

# Map SafeTensors dtypes to bit sizes for integrity checking. Sub-byte
# dtypes are valid only when the complete tensor occupies whole bytes.
_DTYPE_BITS = {
    "BOOL": 8,
    "BF16": 16,
    "C64": 64,
    "F4": 4,
    "F6_E2M3": 6,
    "F6_E3M2": 6,
    "F16": 16,
    "F32": 32,
    "F64": 64,
    "F8_E4M3": 8,
    "F8_E4M3FNUZ": 8,
    "F8_E5M2": 8,
    "F8_E5M2FNUZ": 8,
    "F8_E8M0": 8,
    "I8": 8,
    "I16": 16,
    "I32": 32,
    "I64": 64,
    "U8": 8,
    "U16": 16,
    "U32": 32,
    "U64": 64,
}
MAX_HEADER_BYTES = 16 * 1024 * 1024
_MAX_PLATFORM_USIZE = (1 << (8 * struct.calcsize("P"))) - 1
SAFETENSORS_HEADER_INCONCLUSIVE_REASON = "safetensors_header_validation_failed"
SAFETENSORS_STRUCTURE_INCONCLUSIVE_REASON = "safetensors_structure_validation_failed"
SAFETENSORS_HEADER_LIMIT_INCONCLUSIVE_REASON = "safetensors_header_size_limit_exceeded"
SAFETENSORS_READ_INCONCLUSIVE_REASON = "safetensors_read_failed"
_REMOTE_HEADER_ONLY_CONFIG_KEY = "_safetensors_header_only_remote"
_REMOTE_HEADER_BYTES_SCANNED_CONFIG_KEY = "_safetensors_remote_header_bytes_scanned"
_REMOTE_HEADER_INTEGRITY_CONFIG_KEY = "_safetensors_remote_header_integrity"
_MAX_SAFETENSORS_TENSORS = 4096
_MAX_SAFETENSORS_TENSORS_CEILING = 250_000
_MAX_REPORTED_TENSOR_NAMES = 1024
_MAX_REPORTED_TENSOR_FINDINGS = 20
_MAX_REPORTED_METADATA_FINDINGS = 20
_MAX_SAFETENSORS_JSON_TOKENS = 100_000
# A tensor entry has 6 tokens plus one per dimension.
_MAX_SAFETENSORS_JSON_TOKENS_CEILING = 8 * _MAX_SAFETENSORS_TENSORS_CEILING
_SAFETENSORS_NAME_PREVIEW_MAX_UTF8_BYTES = 256
_SAFETENSORS_NAME_PREVIEW_DIGEST_HEX_CHARS = 12
_SAFETENSORS_NAME_UTF8_CHUNK_CHARS = 64 * 1024

_HTML_METADATA_PATTERNS = (
    r"javascript:",
    r"vbscript:",
    r"data:text/html",
)
_RISKY_HTML_TAGS = frozenset({"script", "iframe", "object", "embed", "form"})
_HTML_TAG_NAME_PATTERN = re.compile(r"[a-z][\w:-]*", re.IGNORECASE)
_HTML_EVENT_HANDLER_PATTERN = re.compile(r"\b(on[a-z][\w:-]*)\s*=", re.IGNORECASE)
_HTML_EVENT_NAMES = frozenset(
    {
        "abort",
        "afterprint",
        "animationcancel",
        "animationend",
        "animationiteration",
        "animationstart",
        "auxclick",
        "beforeinput",
        "beforematch",
        "beforeprint",
        "beforetoggle",
        "beforeunload",
        "begin",
        "blur",
        "cancel",
        "canplay",
        "canplaythrough",
        "change",
        "click",
        "close",
        "contextlost",
        "contextmenu",
        "contextrestored",
        "copy",
        "cuechange",
        "cut",
        "dblclick",
        "drag",
        "dragend",
        "dragenter",
        "dragleave",
        "dragover",
        "dragstart",
        "drop",
        "durationchange",
        "emptied",
        "end",
        "ended",
        "error",
        "focus",
        "focusin",
        "focusout",
        "formdata",
        "fullscreenchange",
        "fullscreenerror",
        "gotpointercapture",
        "hashchange",
        "input",
        "invalid",
        "keydown",
        "keypress",
        "keyup",
        "languagechange",
        "load",
        "loadeddata",
        "loadedmetadata",
        "loadstart",
        "lostpointercapture",
        "message",
        "messageerror",
        "mousedown",
        "mouseenter",
        "mouseleave",
        "mousemove",
        "mouseout",
        "mouseover",
        "mouseup",
        "offline",
        "online",
        "pagehide",
        "pageshow",
        "paste",
        "pause",
        "play",
        "playing",
        "pointercancel",
        "pointerdown",
        "pointerenter",
        "pointerleave",
        "pointermove",
        "pointerout",
        "pointerover",
        "pointerrawupdate",
        "pointerup",
        "popstate",
        "progress",
        "ratechange",
        "rejectionhandled",
        "repeat",
        "reset",
        "resize",
        "scroll",
        "scrollend",
        "securitypolicyviolation",
        "seeked",
        "seeking",
        "select",
        "selectionchange",
        "selectstart",
        "slotchange",
        "stalled",
        "storage",
        "submit",
        "suspend",
        "timeupdate",
        "toggle",
        "touchcancel",
        "touchend",
        "touchmove",
        "touchstart",
        "transitioncancel",
        "transitionend",
        "transitionrun",
        "transitionstart",
        "unhandledrejection",
        "unload",
        "volumechange",
        "waiting",
        "wheel",
    }
)


def _iter_safetensors_name_utf8_chunks(name: str) -> Iterator[bytes]:
    """Yield bounded UTF-8 chunks without materializing the full encoded name."""
    for offset in range(0, len(name), _SAFETENSORS_NAME_UTF8_CHUNK_CHARS):
        yield name[offset : offset + _SAFETENSORS_NAME_UTF8_CHUNK_CHARS].encode("utf-8")


def _safetensors_name_utf8_bytes(name: str) -> int:
    """Return the UTF-8 byte length without materializing the full encoded name."""
    return sum(len(chunk) for chunk in _iter_safetensors_name_utf8_chunks(name))


def _update_safetensors_tensor_name_digest(
    digest: Any,
    name: str,
    *,
    name_utf8_bytes: int | None = None,
) -> None:
    """Update the canonical tensor-name digest using bounded UTF-8 chunks."""
    encoded_size = name_utf8_bytes if name_utf8_bytes is not None else _safetensors_name_utf8_bytes(name)
    digest.update(encoded_size.to_bytes(8, "little"))
    for chunk in _iter_safetensors_name_utf8_chunks(name):
        digest.update(chunk)


def _safetensors_name_preview(name: str) -> tuple[str, int, bool]:
    """Return a stable UTF-8-byte-bounded preview plus the original byte length."""
    encoded_size = 0
    prefix = bytearray()
    digest: Any | None = None
    for chunk in _iter_safetensors_name_utf8_chunks(name):
        if digest is None and encoded_size + len(chunk) > _SAFETENSORS_NAME_PREVIEW_MAX_UTF8_BYTES:
            digest = hashlib.sha256()
            digest.update(prefix)
        if digest is not None:
            digest.update(chunk)
        if len(prefix) < _SAFETENSORS_NAME_PREVIEW_MAX_UTF8_BYTES:
            prefix.extend(chunk[: _SAFETENSORS_NAME_PREVIEW_MAX_UTF8_BYTES - len(prefix)])
        encoded_size += len(chunk)
    if digest is None:
        return name, encoded_size, False

    digest_suffix = digest.hexdigest()[:_SAFETENSORS_NAME_PREVIEW_DIGEST_HEX_CHARS]
    suffix = f"...#{digest_suffix}"
    prefix_budget = _SAFETENSORS_NAME_PREVIEW_MAX_UTF8_BYTES - len(suffix.encode("utf-8"))
    prefix_text = prefix[:prefix_budget].decode("utf-8", errors="ignore")
    return f"{prefix_text}{suffix}", encoded_size, True


_CODE_METADATA_PATTERNS = (
    METADATA_NETWORK_CALL_PATTERN.pattern,
    r"eval\s*\(",
    r"exec\s*\(",
    r"__import__\s*\(",
    r"compile\s*\(",
    r"subprocess\.",
    r"os\.system",
    r"os\.popen",
    r"\\x[0-9a-fA-F]{2}",
    r"\\u[0-9a-fA-F]{4}",
    r"base64\.(?:[a-z0-9_]*decode|decodebytes)\s*\(",
    r"pickle\.(?:load|loads|unpickler)\s*\(",
    r"marshal\.(?:load|loads)\s*\(",
)
_PATH_TRAVERSAL_METADATA_PATTERNS = (
    r"\.\./+",
    r"\.\.\\+",
    r"%2e%2e(?:%2f|/|%5c|\\)",
)
_CREDENTIAL_METADATA_PATTERNS = (
    r'password["\'\s]*[:=]["\'\s]*\w+',
    r'api[_-]?key["\'\s]*[:=]["\'\s]*[\w-]+',
    r'secret["\'\s]*[:=]["\'\s]*[\w-]+',
    r'token["\'\s]*[:=]["\'\s]*[\w.-]+',
    r"-----BEGIN [A-Z ]+-----",
    r"sk-[a-zA-Z0-9]{32,}",
    r"xox[boaprs]-[0-9]{12}-[0-9]{12}-[0-9a-zA-Z]{24}",
    r"ghp_[a-zA-Z0-9]{36}",
)


def _nonnegative_int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


class _InjectionRule(NamedTuple):
    flag: str
    title: str
    patterns: tuple[str, ...]
    severity: IssueSeverity
    include_matches: bool = True


_HTML_INJECTION = _InjectionRule(
    "xss_html_injection", "XSS/HTML Injection", _HTML_METADATA_PATTERNS, IssueSeverity.CRITICAL
)
_INJECTION_RULES = (
    _HTML_INJECTION,
    _InjectionRule("code_injection", "Code Injection", _CODE_METADATA_PATTERNS, IssueSeverity.CRITICAL),
    _InjectionRule("path_traversal", "Path Traversal", _PATH_TRAVERSAL_METADATA_PATTERNS, IssueSeverity.WARNING),
    _InjectionRule(
        "credential_exposure",
        "Embedded Credentials",
        _CREDENTIAL_METADATA_PATTERNS,
        IssueSeverity.CRITICAL,
        include_matches=False,
    ),
)
_WRAPPED_OPAQUE_TOKEN_METADATA_PATTERN = "wrapped-opaque-token"
_LICENSE_METADATA_KEYS = frozenset({"license"})
_LICENSE_DOCUMENT_MARKERS = (
    "license agreement",
    "terms and conditions",
    "permission is hereby granted",
    "grant of license",
    "apache license",
    "mit license",
    "gnu general public license",
    "creative commons",
    "bsd license",
    "mozilla public license",
)
_LICENSE_DOCUMENT_MIN_CHARS = 500
_LICENSE_DOCUMENT_MAX_CHARS = 128 * 1024
_LICENSE_DOCUMENT_MAX_LINE_CHARS = 2000
_LICENSE_DOCUMENT_LINE_MARKERS = (
    "agreement",
    "arbitration",
    "copyright",
    "derivative",
    "distribute",
    "entity",
    "grant",
    "law",
    "liability",
    "license",
    "licensor",
    "may",
    "must",
    "output",
    "patent",
    "permission",
    "reproduce",
    "restriction",
    "shall",
    "terms",
    "trademark",
    "use",
)
_LICENSE_DOCUMENT_BASE64_WORD_TOKENS = frozenset(
    {
        *_LICENSE_DOCUMENT_LINE_MARKERS,
        "a",
        "additional",
        "apache",
        "applicable",
        "and",
        "any",
        "are",
        "as",
        "at",
        "be",
        "by",
        "charge",
        "com",
        "conditions",
        "contributor",
        "defined",
        "definitions",
        "distribution",
        "display",
        "dmca",
        "document",
        "each",
        "exclusive",
        "free",
        "github",
        "grants",
        "hereby",
        "http",
        "https",
        "i",
        "irrevocable",
        "january",
        "legal",
        "licence",
        "licenses",
        "licensing",
        "lightricks",
        "mean",
        "model",
        "not",
        "notice",
        "of",
        "ordinary",
        "or",
        "perform",
        "policies",
        "policy",
        "prepare",
        "publicly",
        "reference",
        "royalty",
        "royalty-free",
        "sections",
        "source",
        "spdx",
        "subject",
        "sublicense",
        "the",
        "this",
        "to",
        "through",
        "under",
        "version",
        "video",
        "whereas",
        "work",
        "works",
        "worldwide",
    }
)
_DUPLICATE_JSON_KEY_DETAIL_LIMIT = 20
_URL_METADATA_PATTERN = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_OPAQUE_LICENSE_TOKEN_MIN_CHARS = 128
_OPAQUE_LICENSE_TOKEN_PATTERN = re.compile(rf"\b[A-Za-z0-9+/=_-]{{{_OPAQUE_LICENSE_TOKEN_MIN_CHARS},}}\b")
_BASE64_LICENSE_WRAP_LINE_MIN_CHARS = 4
_BASE64_LICENSE_WRAP_TOKEN_MIN_CHARS = 4
_BASE64_LICENSE_WRAP_MIN_DECODE_CHARS = 24
_BASE64_LICENSE_WRAP_MAX_LINES = 128
_BASE64_LICENSE_WRAP_MAX_CHARS = 8192
_BASE64_LICENSE_WRAP_MAX_DECODED_BYTES = 6144
_BASE64_LICENSE_WRAP_MAX_SEPARATOR_LINES = 4
_BASE64_LICENSE_WRAP_SEPARATOR_OVERFLOW_MIN_CHARS = 4
_BASE64_LICENSE_WRAP_MIN_FRAGMENT_RATIO = 0.15
_BASE64_LICENSE_WRAP_ANNOTATED_OPAQUE_MIN_CHARS = 64
_BASE64_LICENSE_WRAP_TRAILING_DOCUMENTARY_TOKENS = frozenset({"and", "or"})
_BASE64_LICENSE_WRAP_LINE_PATTERN = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_BASE64_LICENSE_WRAP_TOKEN_PATTERN = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:"
    rf"[A-Za-z0-9+/_-]{{{_BASE64_LICENSE_WRAP_TOKEN_MIN_CHARS},}}"
    r"|[A-Za-z0-9+/_-]{3}="
    r"|[A-Za-z0-9+/_-]{2}=="
    r")(?![A-Za-z0-9+/_-])"
)
_BASE64_LICENSE_WRAP_SHORT_TOKEN_PATTERN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{1,3}(?![A-Za-z0-9+/_-])")
_BASE64_LICENSE_WRAP_SEPARATOR_PATTERN = re.compile(
    r"^(?:[#>;]|//|--|\*)\s*(?:continued|continuation|wrapped|base64|license(?:\s+terms?)?)?\s*$",
    re.IGNORECASE,
)
_BASE64_LICENSE_DECODED_ACTIVE_MARKERS = (
    "#!",
    "chmod +x",
    "curl ",
    "eval(",
    "exec(",
    "http://",
    "https://",
    "import ",
    "os.system",
    "rm -rf",
    "subprocess",
    "wget ",
)


class SafeTensorsScanner(BaseScanner):
    """Scanner for SafeTensors model files."""

    name = "safetensors"
    description = "Scans SafeTensors model files for integrity issues"
    supported_extensions: ClassVar[list[str]] = [".safetensors"]
    default_max_file_read_size: ClassVar[int] = 0

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config)
        self.max_tensors = self._validation_limit(
            "max_safetensors_tensors", _MAX_SAFETENSORS_TENSORS, _MAX_SAFETENSORS_TENSORS_CEILING
        )
        self.max_json_tokens = self._validation_limit(
            "max_safetensors_json_tokens", _MAX_SAFETENSORS_JSON_TOKENS, _MAX_SAFETENSORS_JSON_TOKENS_CEILING
        )

    @staticmethod
    def _mark_inconclusive(result: ScanResult, reason: str) -> None:
        """Mark malformed safetensors framing as an explicit inconclusive scan."""
        BaseScanner._mark_inconclusive_metadata_first(result, reason, INCONCLUSIVE_SCAN_OUTCOME)

    @classmethod
    def _finish_read_failure(cls, result: ScanResult, path: str, error: OSError) -> ScanResult:
        cls._mark_inconclusive(result, SAFETENSORS_READ_INCONCLUSIVE_REASON)
        mark_operational_scan_error(result, SAFETENSORS_READ_INCONCLUSIVE_REASON)
        result.add_check(
            name="SafeTensors File Read",
            passed=False,
            message=f"Unable to read SafeTensors file: {error!s}",
            severity=IssueSeverity.INFO,
            location=path,
            details={
                "exception": str(error),
                "exception_type": type(error).__name__,
                "analysis_incomplete": True,
                "scan_outcome_reason": SAFETENSORS_READ_INCONCLUSIVE_REASON,
            },
        )
        result.finish(success=False)
        return result

    @staticmethod
    def _is_valid_shape(shape: Any) -> bool:
        """Return True when shape is a safetensors-compatible list of non-negative ints."""
        return isinstance(shape, list) and all(_nonnegative_int(dim) for dim in shape)

    @staticmethod
    def _summarize_custom_metadata_structure(custom_metadata: Any) -> dict[str, Any]:
        """Return a privacy-safe structural summary for custom metadata."""
        summary: dict[str, Any] = {
            "has_custom_metadata": True,
            "custom_metadata_valid": False,
        }
        if not isinstance(custom_metadata, dict):
            summary["custom_metadata_type"] = type(custom_metadata).__name__
            return summary

        summary["custom_metadata_entry_count"] = len(custom_metadata)
        invalid_value_count = sum(not isinstance(value, str) for value in custom_metadata.values())
        if invalid_value_count:
            summary["custom_metadata_invalid_value_count"] = invalid_value_count
            return summary

        summary["custom_metadata_valid"] = True
        return summary

    @staticmethod
    def _iter_custom_metadata_strings(custom_metadata: Any) -> Iterator[tuple[str, str]]:
        """Yield string values from nested JSON metadata without recursion."""
        if isinstance(custom_metadata, dict):
            stack = [(str(key), value) for key, value in reversed(list(custom_metadata.items()))]
        else:
            stack = [("<metadata>", custom_metadata)]

        while stack:
            key, value = stack.pop()
            if isinstance(value, str):
                yield key, value
            elif isinstance(value, dict):
                stack.extend((key, nested) for nested in reversed(list(value.values())))
            elif isinstance(value, list):
                stack.extend((key, nested) for nested in reversed(value))

    @staticmethod
    def _find_html_tag_matches(metadata_str: str) -> tuple[list[str], int]:
        """Find risky opening tags in non-overlapping tags in linear time."""
        first_matches: list[str] = []
        total_matches = 0
        cursor = 0
        while True:
            tag_start = metadata_str.find("<", cursor)
            if tag_start < 0:
                break
            tag_end = metadata_str.find(">", tag_start + 1)
            if tag_end < 0:
                break
            tag_body = metadata_str[tag_start + 1 : tag_end].lstrip()
            if tag_body and tag_body[0] not in "/!?":
                tag_name_match = _HTML_TAG_NAME_PATTERN.match(tag_body)
                if tag_name_match and tag_name_match.group(0).lower() in _RISKY_HTML_TAGS:
                    total_matches += 1
                    if len(first_matches) < 5:
                        first_matches.append(f"<{tag_name_match.group(0)}")
            cursor = tag_end + 1
        return first_matches, total_matches

    @staticmethod
    def _find_html_event_handler_matches(metadata_str: str) -> tuple[list[str], int]:
        """Find recognized inline event-handler assignments without broad on-prefix matches."""
        first_matches: list[str] = []
        total_matches = 0
        for match in _HTML_EVENT_HANDLER_PATTERN.finditer(metadata_str):
            if match.group(1)[2:].lower() not in _HTML_EVENT_NAMES:
                continue
            total_matches += 1
            if len(first_matches) < 5:
                first_matches.append(match.group(0))
        return first_matches, total_matches

    @staticmethod
    def _find_bounded_matches(pattern: str, content: str, flags: int = 0) -> tuple[list[str], int]:
        """Return at most five regex matches plus the total match count."""
        first_matches: list[str] = []
        total_matches = 0
        for match in re.finditer(pattern, content, flags):
            total_matches += 1
            if len(first_matches) < 5:
                first_matches.append(match.group(0))
        return first_matches, total_matches

    def _validation_limit(self, key: str, default: int, ceiling: int) -> int:
        if key not in self.config:
            return default
        value = self.config[key]
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= ceiling:
            raise ValueError(f"{key} must be an integer between 1 and {ceiling}")
        return value

    def _load_json_header(self, header_bytes: bytes) -> tuple[Any, list[str], int, int, int]:
        """Parse a SafeTensors header while tracking duplicate object keys."""
        duplicate_keys: list[str] = []
        duplicate_key_count = 0
        duplicate_key_utf8_bytes = 0
        duplicate_key_preview_truncated_count = 0
        _validate_json_structural_token_limit(
            header_bytes,
            self.max_json_tokens,
            "SafeTensors header",
        )

        def track_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            nonlocal duplicate_key_count, duplicate_key_preview_truncated_count, duplicate_key_utf8_bytes
            parsed: dict[str, Any] = {}
            for key, value in pairs:
                if key in parsed:
                    preview, key_utf8_bytes, preview_truncated = _safetensors_name_preview(key)
                    duplicate_key_count += 1
                    duplicate_key_utf8_bytes += key_utf8_bytes
                    duplicate_key_preview_truncated_count += int(preview_truncated)
                    if len(duplicate_keys) < _DUPLICATE_JSON_KEY_DETAIL_LIMIT:
                        duplicate_keys.append(preview)
                parsed[key] = value
            return parsed

        parsed = json.loads(header_bytes.decode("utf-8"), object_pairs_hook=track_duplicate_keys)
        return (
            parsed,
            duplicate_keys,
            duplicate_key_count,
            duplicate_key_utf8_bytes,
            duplicate_key_preview_truncated_count,
        )

    @classmethod
    def _looks_like_ordinary_license_document(cls, value: str) -> bool:
        lower_value = value.lower()
        if len(value) < _LICENSE_DOCUMENT_MIN_CHARS:
            return False
        return (
            "license" in lower_value
            and any(marker in lower_value for marker in _LICENSE_DOCUMENT_MARKERS)
            and cls._license_document_body_is_bounded_and_coherent(value)
        )

    @staticmethod
    def _license_document_line_looks_documentary(line: str) -> bool:
        return any(marker in line for marker in _LICENSE_DOCUMENT_LINE_MARKERS)

    @staticmethod
    def _license_document_line_looks_opaque(line: str) -> bool:
        return _OPAQUE_LICENSE_TOKEN_PATTERN.search(line) is not None

    @staticmethod
    def _license_document_line_is_wrapped_base64_fragment(line: str) -> bool:
        stripped = line.strip()
        return (
            len(stripped) >= _BASE64_LICENSE_WRAP_LINE_MIN_CHARS
            and not any(char.isspace() for char in stripped)
            and _BASE64_LICENSE_WRAP_LINE_PATTERN.fullmatch(stripped) is not None
            and not SafeTensorsScanner._license_document_token_looks_documentary(stripped)
        )

    @staticmethod
    def _license_document_annotation_looks_documentary(text: str) -> bool:
        stripped = text.strip()
        if not stripped:
            return True
        lower_text = stripped.lower()
        return (
            lower_text.startswith(("#", ">", ";", "//", "--", "*"))
            or SafeTensorsScanner._license_document_line_looks_documentary(lower_text)
            or _BASE64_LICENSE_WRAP_SEPARATOR_PATTERN.fullmatch(stripped) is not None
        )

    @staticmethod
    def _license_document_line_base64_fragments(line: str) -> tuple[list[str], bool]:
        stripped = line.strip()
        if SafeTensorsScanner._license_document_line_is_wrapped_base64_fragment(stripped):
            return [stripped], False

        nonspace_len = sum(1 for char in stripped if not char.isspace())
        if nonspace_len == 0:
            return [], False

        fragments: list[str] = []
        has_documentary_annotation = False
        token_matches = list(_BASE64_LICENSE_WRAP_TOKEN_PATTERN.finditer(stripped))
        for match in token_matches:
            token = match.group(0)
            if SafeTensorsScanner._license_document_span_is_inside_url(stripped, match.start(), match.end()):
                continue
            before = stripped[: match.start()]
            after = stripped[match.end() :]
            token_decodes = SafeTensorsScanner._base64_candidate_decodes(token)
            if (
                len(token) / nonspace_len < _BASE64_LICENSE_WRAP_MIN_FRAGMENT_RATIO
                and not token_decodes
                and SafeTensorsScanner._license_document_token_looks_documentary(token)
            ):
                continue
            annotations = [annotation for annotation in (before, after) if annotation.strip()]
            if not all(
                SafeTensorsScanner._license_document_annotation_looks_documentary(annotation)
                for annotation in annotations
            ):
                continue
            has_documentary_annotation = has_documentary_annotation or bool(annotations)
            if not token_decodes and SafeTensorsScanner._license_document_token_looks_documentary(token):
                continue
            fragments.append(token)
        return fragments, has_documentary_annotation

    @staticmethod
    def _license_document_span_is_inside_url(line: str, start: int, end: int) -> bool:
        return any(match.start() <= start and end <= match.end() for match in _URL_METADATA_PATTERN.finditer(line))

    @staticmethod
    def _license_document_line_short_base64_fragments(line: str) -> list[str]:
        stripped = line.strip()
        if SafeTensorsScanner._license_document_line_is_wrapped_base64_fragment(stripped):
            return []

        token_matches = list(_BASE64_LICENSE_WRAP_SHORT_TOKEN_PATTERN.finditer(stripped))
        fragments: list[str] = []
        documentary_fragments: list[str] = []
        for match in token_matches:
            token = match.group(0)
            if SafeTensorsScanner._license_document_span_is_inside_url(stripped, match.start(), match.end()):
                continue
            before = stripped[: match.start()]
            after = stripped[match.end() :]
            annotations = [annotation for annotation in (before, after) if annotation.strip()]
            if not all(
                SafeTensorsScanner._license_document_annotation_looks_documentary(annotation)
                for annotation in annotations
            ):
                continue
            if SafeTensorsScanner._license_document_token_looks_documentary(token):
                documentary_fragments.append(token)
                continue
            fragments.append(token)
        if fragments:
            return fragments
        if documentary_fragments:
            if (
                len(documentary_fragments) > 1
                and documentary_fragments[-1].strip("=").lower() in _BASE64_LICENSE_WRAP_TRAILING_DOCUMENTARY_TOKENS
            ):
                return [documentary_fragments[-2]]
            return [documentary_fragments[-1]]
        return fragments

    @staticmethod
    def _license_document_token_looks_documentary(token: str) -> bool:
        normalized = token.strip("=").lower()
        if not normalized:
            return True
        if normalized.isdecimal():
            return True
        return normalized in _LICENSE_DOCUMENT_BASE64_WORD_TOKENS

    @staticmethod
    def _license_document_line_is_bounded_documentary_separator(line: str) -> bool:
        if len(line) > _LICENSE_DOCUMENT_MAX_LINE_CHARS:
            return False
        return SafeTensorsScanner._license_document_line_looks_documentary(line.lower())

    @staticmethod
    def _license_document_line_is_wrapped_base64_separator(line: str) -> bool:
        return len(line) <= _LICENSE_DOCUMENT_MAX_LINE_CHARS and (
            _BASE64_LICENSE_WRAP_SEPARATOR_PATTERN.fullmatch(line) is not None
            or SafeTensorsScanner._license_document_line_is_bounded_documentary_separator(line)
        )

    @staticmethod
    def _decoded_license_blob_has_active_pattern(decoded_text: str) -> bool:
        return any(marker in decoded_text for marker in _BASE64_LICENSE_DECODED_ACTIVE_MARKERS) or any(
            re.search(pattern, decoded_text, re.IGNORECASE) for pattern in _CODE_METADATA_PATTERNS
        )

    @staticmethod
    def _base64_candidate_decodes(
        candidate: str,
        *,
        require_active_pattern: bool = False,
        fail_on_invalid_padding: bool = True,
    ) -> bool:
        if len(candidate) < _BASE64_LICENSE_WRAP_MIN_DECODE_CHARS:
            return False
        if len(candidate) > _BASE64_LICENSE_WRAP_MAX_CHARS:
            return True

        normalized = candidate.replace("-", "+").replace("_", "/")
        if "=" in normalized.rstrip("="):
            return True
        if len(normalized) % 4 == 1:
            return fail_on_invalid_padding
        padding = "=" * ((4 - len(normalized) % 4) % 4)
        padded = f"{normalized}{padding}"
        estimated_decoded_bytes = (len(padded) // 4) * 3
        if estimated_decoded_bytes > _BASE64_LICENSE_WRAP_MAX_DECODED_BYTES:
            return True
        try:
            decoded = base64.b64decode(padded, validate=True)
        except binascii.Error:
            return False
        if require_active_pattern or len(candidate) < _OPAQUE_LICENSE_TOKEN_MIN_CHARS:
            decoded_text = decoded.decode("utf-8", errors="ignore").lower()
            return SafeTensorsScanner._decoded_license_blob_has_active_pattern(decoded_text)
        return len(decoded) >= (_OPAQUE_LICENSE_TOKEN_MIN_CHARS * 3) // 4

    @classmethod
    def _license_document_has_wrapped_opaque_token(cls, lines: list[str]) -> bool:
        chunks: list[str] = []
        total_chars = 0
        total_lines = 0
        separator_lines = 0
        has_short_fragments = False
        has_non_documentary_short_fragment = False
        has_low_ratio_documentary_annotations = False
        high_ratio_documentary_fragment_chars = 0
        high_ratio_documentary_fragment_lines = 0

        def requires_active_pattern() -> bool:
            has_annotated_wrapped_payload = (
                high_ratio_documentary_fragment_lines >= 2
                and high_ratio_documentary_fragment_chars >= _OPAQUE_LICENSE_TOKEN_MIN_CHARS
            )
            return has_short_fragments or (has_low_ratio_documentary_annotations and not has_annotated_wrapped_payload)

        def flush() -> bool:
            return total_chars >= _BASE64_LICENSE_WRAP_MIN_DECODE_CHARS and cls._base64_candidate_decodes(
                "".join(chunks),
                require_active_pattern=requires_active_pattern(),
                fail_on_invalid_padding=not requires_active_pattern() or has_non_documentary_short_fragment,
            )

        def reset() -> None:
            nonlocal chunks, total_chars, total_lines, separator_lines, has_short_fragments
            nonlocal has_non_documentary_short_fragment, has_low_ratio_documentary_annotations
            nonlocal high_ratio_documentary_fragment_chars, high_ratio_documentary_fragment_lines
            chunks = []
            total_chars = 0
            total_lines = 0
            separator_lines = 0
            has_short_fragments = False
            has_non_documentary_short_fragment = False
            has_low_ratio_documentary_annotations = False
            high_ratio_documentary_fragment_chars = 0
            high_ratio_documentary_fragment_lines = 0

        for line in [*lines, ""]:
            fragments, line_has_documentary_annotation = cls._license_document_line_base64_fragments(line)
            short_fragments = False
            if not fragments:
                fragments = cls._license_document_line_short_base64_fragments(line)
                short_fragments = bool(fragments)
            if fragments:
                current_line_has_annotated_opaque_fragment = line_has_documentary_annotation and any(
                    len(fragment) >= _BASE64_LICENSE_WRAP_ANNOTATED_OPAQUE_MIN_CHARS for fragment in fragments
                )
                if chunks and current_line_has_annotated_opaque_fragment and requires_active_pattern():
                    if flush():
                        return True
                    reset()
                current_line_decodes_active = not short_fragments and cls._base64_candidate_decodes(
                    "".join(fragments),
                    require_active_pattern=True,
                    fail_on_invalid_padding=False,
                )
                starts_distinct_payload = not line_has_documentary_annotation or current_line_decodes_active
                if chunks and not short_fragments and starts_distinct_payload and requires_active_pattern():
                    if flush():
                        return True
                    reset()
                total_lines += 1
                separator_lines = 0
                has_short_fragments = has_short_fragments or short_fragments
                fragment_chars = sum(len(fragment) for fragment in fragments)
                nonspace_chars = sum(1 for char in line if not char.isspace())
                if line_has_documentary_annotation and nonspace_chars > 0:
                    if any(len(fragment) >= _BASE64_LICENSE_WRAP_ANNOTATED_OPAQUE_MIN_CHARS for fragment in fragments):
                        high_ratio_documentary_fragment_chars += fragment_chars
                        high_ratio_documentary_fragment_lines += 1
                    elif fragment_chars / nonspace_chars < _BASE64_LICENSE_WRAP_MIN_FRAGMENT_RATIO:
                        has_low_ratio_documentary_annotations = True
                    elif any(len(fragment) >= _BASE64_LICENSE_WRAP_MIN_DECODE_CHARS for fragment in fragments):
                        high_ratio_documentary_fragment_chars += fragment_chars
                        high_ratio_documentary_fragment_lines += 1
                    else:
                        has_low_ratio_documentary_annotations = True
                if short_fragments:
                    has_non_documentary_short_fragment = has_non_documentary_short_fragment or any(
                        not cls._license_document_token_looks_documentary(fragment) for fragment in fragments
                    )
                total_chars += fragment_chars
                if total_lines > _BASE64_LICENSE_WRAP_MAX_LINES or total_chars > _BASE64_LICENSE_WRAP_MAX_CHARS:
                    if flush():
                        return True
                    reset()
                    continue
                chunks.extend(fragments)
                continue

            if chunks and cls._license_document_line_is_wrapped_base64_separator(line):
                total_lines += 1
                separator_lines += 1
                if total_lines > _BASE64_LICENSE_WRAP_MAX_LINES:
                    if flush() or (chunks and not requires_active_pattern()):
                        return True
                    reset()
                    continue
                if separator_lines > _BASE64_LICENSE_WRAP_MAX_SEPARATOR_LINES:
                    if flush():
                        return True
                    if requires_active_pattern():
                        continue
                    if total_chars >= _BASE64_LICENSE_WRAP_SEPARATOR_OVERFLOW_MIN_CHARS:
                        return True
                    reset()
                    continue
                continue

            if flush():
                return True
            reset()

        return False

    @classmethod
    def _metadata_value_has_wrapped_opaque_token(cls, value: str) -> bool:
        lines = [line.strip() for line in value.splitlines() if line.strip()]
        return len(lines) > 1 and cls._license_document_has_wrapped_opaque_token(lines)

    @classmethod
    def _license_document_body_is_bounded_and_coherent(cls, value: str) -> bool:
        if len(value) > _LICENSE_DOCUMENT_MAX_CHARS:
            return False

        lines = [line.strip() for line in value.splitlines() if line.strip()]
        if not lines or any(len(line) > _LICENSE_DOCUMENT_MAX_LINE_CHARS for line in lines):
            return False
        if any(cls._license_document_line_looks_opaque(line) for line in lines):
            return False
        if cls._license_document_has_wrapped_opaque_token(lines):
            return False

        documentary_lines = sum(cls._license_document_line_looks_documentary(line.lower()) for line in lines)
        return documentary_lines / len(lines) > 0.5

    @classmethod
    def _metadata_value_has_active_risk(cls, value: str) -> bool:
        lower_value = value.lower()
        if any(marker in lower_value for marker in ("import ", "#!/")):
            return True
        if cls._find_html_tag_matches(value)[1] or cls._find_html_event_handler_matches(value)[1]:
            return True
        if next(iter_credential_urls(value), None) is not None:
            return True

        if any(re.search(pattern, value, re.IGNORECASE) for rule in _INJECTION_RULES for pattern in rule.patterns):
            return True

        return any(re.search(pattern, value, re.IGNORECASE) for pattern in SUSPICIOUS_METADATA_PATTERNS)

    @staticmethod
    def _add_metadata_pattern_check(result: ScanResult, path: str, key: str, pattern: str) -> None:
        result.add_check(
            name="Metadata Pattern Check",
            passed=False,
            message=f"Suspicious metadata value for {key}",
            severity=IssueSeverity.INFO,
            location=path,
            details={"key": key, "pattern": pattern},
            why="Metadata matched known suspicious pattern",
        )

    @classmethod
    def _is_ordinary_license_metadata_value(
        cls,
        key: str,
        value: str,
        *,
        metadata_is_valid: bool,
    ) -> bool:
        if not metadata_is_valid:
            return False
        if key.strip().lower() not in _LICENSE_METADATA_KEYS:
            return False
        if cls._metadata_value_has_active_risk(value):
            return False
        return cls._looks_like_ordinary_license_document(value)

    @classmethod
    def _summarize_custom_metadata(cls, custom_metadata: Any) -> dict[str, Any]:
        """Return a privacy-safe structural and security summary for custom metadata."""
        summary = cls._summarize_custom_metadata_structure(custom_metadata)
        flags: set[str] = set()
        metadata_is_valid = summary["custom_metadata_valid"] is True
        serialized = json.dumps(custom_metadata, ensure_ascii=False)
        if cls._find_html_tag_matches(serialized)[1] or cls._find_html_event_handler_matches(serialized)[1]:
            flags.add(_HTML_INJECTION.flag)
        for rule in _INJECTION_RULES:
            if any(re.search(pattern, serialized, re.IGNORECASE) for pattern in rule.patterns):
                flags.add(rule.flag)

        for key, value in cls._iter_custom_metadata_strings(custom_metadata):
            if next(iter_credential_urls(value), None) is not None:
                flags.add("credential_exposure")
            is_ordinary_license = cls._is_ordinary_license_metadata_value(
                key,
                value,
                metadata_is_valid=metadata_is_valid,
            )
            if len(value) > 1000 and not is_ordinary_license:
                flags.add("unusually_long_value")
            if any(marker in value.lower() for marker in ("import ", "#!/")):
                flags.add("code_like_value")
            if any(
                re.search(pattern, value, re.IGNORECASE) for pattern in SUSPICIOUS_METADATA_PATTERNS
            ) or cls._metadata_value_has_wrapped_opaque_token(value):
                flags.add("suspicious_pattern")

        summary["custom_metadata_security_flags"] = sorted(flags)
        return summary

    @classmethod
    def can_handle(cls, path: str) -> bool:
        """Check if this scanner can handle the given path."""
        if not os.path.isfile(path):
            return False

        ext = os.path.splitext(path)[1].lower()
        if ext in cls.supported_extensions:
            return True

        try:
            from modelaudit.utils.file.detection import detect_file_format

            return detect_file_format(path) == "safetensors"
        except Exception:
            return False

    def scan(self, path: str) -> ScanResult:
        """Scan a SafeTensors file."""
        remote_header_only = bool(self.config.get(_REMOTE_HEADER_ONLY_CONFIG_KEY))
        result = self._run_preflight_checks(
            path, check_size_limit=not remote_header_only, on_unreadable=self._finish_read_failure
        )
        if not result.success or result.has_errors:
            return result

        integrity = self.config.get(_REMOTE_HEADER_INTEGRITY_CONFIG_KEY) if remote_header_only else None
        integrity_details = integrity if isinstance(integrity, dict) else {}
        declared_size = integrity_details.get("remote_declared_size")
        file_size = declared_size if _nonnegative_int(declared_size) else self.get_file_size(path)
        remote_bytes = self.config.get(_REMOTE_HEADER_BYTES_SCANNED_CONFIG_KEY)
        result.bytes_scanned = remote_bytes if remote_header_only and _nonnegative_int(remote_bytes) else file_size
        result.metadata["file_size"] = file_size
        metadata_valid = True

        def add_integrity_evidence() -> None:
            if remote_header_only:
                result.add_check(
                    name="Remote SafeTensors Header Integrity",
                    passed=True,
                    message="SafeTensors header was fetched with bounded remote range validation",
                    location=path,
                    details=integrity_details,
                )
                result.metadata["remote_header_only"] = True
                result.metadata["content_hash_unavailable_reason"] = "remote_safetensors_header_only"
            else:
                self.add_file_integrity_check(path, result)

        def invalid_header(
            name: str,
            message: str,
            details: dict[str, Any] | None = None,
            *,
            why: str | None = None,
            reason: str = SAFETENSORS_HEADER_INCONCLUSIVE_REASON,
        ) -> ScanResult:
            result.add_check(
                name=name,
                passed=False,
                message=message,
                severity=IssueSeverity.INFO,
                location=path,
                details=details,
                why=why,
            )
            self._mark_inconclusive(result, reason)
            result.finish(success=False)
            return result

        try:
            self.current_file_path = path
            with open(path, "rb") as f:
                header_len_bytes = f.read(8)
                if len(header_len_bytes) != 8:
                    add_integrity_evidence()
                    return invalid_header(
                        "SafeTensors Header Size Check",
                        "File too small to contain SafeTensors header length",
                        details={"bytes_read": len(header_len_bytes), "required": 8},
                    )

                header_len = struct.unpack("<Q", header_len_bytes)[0]
                max_header_bytes = int(self.config.get("max_safetensors_header_bytes", MAX_HEADER_BYTES))
                if header_len <= 0 or header_len > file_size - 8:
                    add_integrity_evidence()
                    return invalid_header(
                        "Header Length Validation",
                        "Invalid SafeTensors header length",
                        details={"header_len": header_len, "max_allowed": file_size - 8},
                    )
                result.add_check(
                    name="Header Length Validation",
                    passed=True,
                    message="SafeTensors header length is valid",
                    location=path,
                    details={"header_len": header_len},
                )

                if header_len > max_header_bytes:
                    return invalid_header(
                        "Header Size Limit",
                        f"SafeTensors header exceeds maximum allowed size ({header_len} > {max_header_bytes})",
                        details={"header_len": header_len, "max_allowed": max_header_bytes},
                        why=(
                            "Large metadata headers can trigger expensive regular-expression processing and increase "
                            "denial-of-service risk."
                        ),
                        reason=SAFETENSORS_HEADER_LIMIT_INCONCLUSIVE_REASON,
                    )

                result.add_check(
                    name="Header Size Limit",
                    passed=True,
                    message="SafeTensors header is within configured size limit",
                    location=path,
                    details={"header_len": header_len, "max_allowed": max_header_bytes},
                )

                # Do not hash an artifact that has already failed the bounded header gate.
                add_integrity_evidence()

                header_bytes = f.read(header_len)
                if len(header_bytes) != header_len:
                    return invalid_header(
                        "SafeTensors Header Read",
                        "Failed to read SafeTensors header",
                        details={"bytes_read": len(header_bytes), "expected": header_len},
                    )

                if not header_bytes.strip().startswith(b"{"):
                    return invalid_header(
                        "Header Format Validation",
                        "SafeTensors header does not start with '{'",
                    )
                result.add_check(
                    name="Header Format Validation",
                    passed=True,
                    message="First non-whitespace SafeTensors header byte is '{'",
                    location=path,
                )

                try:
                    (
                        header,
                        duplicate_keys,
                        duplicate_key_count,
                        duplicate_key_utf8_bytes,
                        duplicate_key_preview_truncated_count,
                    ) = self._load_json_header(header_bytes)
                except (ValueError, RecursionError) as e:
                    invalid_json = isinstance(e, (UnicodeDecodeError, json.JSONDecodeError))
                    parse_details: dict[str, Any] = {
                        "exception": str(e),
                        "exception_type": type(e).__name__,
                        "analysis_incomplete": True,
                        "scan_outcome_reason": SAFETENSORS_HEADER_INCONCLUSIVE_REASON,
                    }
                    if isinstance(e, JSONTokenLimitError):
                        parse_details.update(json_tokens_observed=e.observed, max_json_tokens=e.limit)
                    return invalid_header(
                        "SafeTensors JSON Parse",
                        f"Invalid JSON header: {e}" if invalid_json else f"JSON header validation incomplete: {e}",
                        details=parse_details,
                        why=(
                            "SafeTensors header contained invalid JSON."
                            if invalid_json
                            else "The scanner stopped parsing before it could validate the SafeTensors header."
                        ),
                    )

                if duplicate_keys:
                    return invalid_header(
                        "SafeTensors Duplicate Key Detection",
                        "SafeTensors header contains duplicate JSON keys",
                        details={
                            "duplicate_keys": duplicate_keys,
                            "duplicate_key_count": duplicate_key_count,
                            "duplicate_key_utf8_bytes": duplicate_key_utf8_bytes,
                            "duplicate_key_preview_truncated_count": duplicate_key_preview_truncated_count,
                            "duplicate_keys_truncated": duplicate_key_count > len(duplicate_keys)
                            or duplicate_key_preview_truncated_count > 0,
                        },
                    )

                if "__metadata__" in header:
                    custom_metadata_summary = self._summarize_custom_metadata_structure(header["__metadata__"])
                    result.metadata.update(custom_metadata_summary)
                    if custom_metadata_summary["custom_metadata_valid"]:
                        result.add_check(
                            name="SafeTensors Metadata Structure Validation",
                            passed=True,
                            message="SafeTensors custom metadata is a string-to-string map",
                            location=path,
                            details={"entry_count": custom_metadata_summary["custom_metadata_entry_count"]},
                        )
                    else:
                        result.add_check(
                            name="SafeTensors Metadata Structure Validation",
                            passed=False,
                            message="SafeTensors custom metadata must be a string-to-string map",
                            severity=IssueSeverity.INFO,
                            location=path,
                            details={
                                key: custom_metadata_summary[key]
                                for key in ("custom_metadata_type", "custom_metadata_invalid_value_count")
                                if key in custom_metadata_summary
                            },
                        )
                        self._mark_inconclusive(result, SAFETENSORS_STRUCTURE_INCONCLUSIVE_REASON)
                        metadata_valid = False

                tensor_count = max(len(header) - (1 if "__metadata__" in header else 0), 0)
                tensor_names: list[str] = []
                tensor_name_previews: dict[str, str] = {}
                tensor_name_sizes: dict[str, int] = {}
                tensor_name_utf8_bytes = 0
                max_tensor_name_utf8_bytes = 0
                tensor_name_preview_truncated_count = 0
                tensor_cardinality_exceeded = tensor_count > self.max_tensors
                for name in header:
                    if name == "__metadata__":
                        continue
                    retain_preview = not tensor_cardinality_exceeded or len(tensor_names) < _MAX_REPORTED_TENSOR_NAMES
                    if retain_preview:
                        preview, name_utf8_bytes, preview_truncated = _safetensors_name_preview(name)
                        if len(tensor_names) < _MAX_REPORTED_TENSOR_NAMES:
                            tensor_names.append(preview)
                        if not tensor_cardinality_exceeded:
                            tensor_name_previews[name] = preview
                            tensor_name_sizes[name] = name_utf8_bytes
                    else:
                        name_utf8_bytes = _safetensors_name_utf8_bytes(name)
                        preview_truncated = name_utf8_bytes > _SAFETENSORS_NAME_PREVIEW_MAX_UTF8_BYTES
                    tensor_name_utf8_bytes += name_utf8_bytes
                    max_tensor_name_utf8_bytes = max(max_tensor_name_utf8_bytes, name_utf8_bytes)
                    tensor_name_preview_truncated_count += int(preview_truncated)
                result.metadata["tensor_count"] = tensor_count
                result.metadata["tensors"] = tensor_names
                result.metadata["tensor_count_reported"] = len(tensor_names)
                result.metadata["tensor_metadata_truncated"] = (
                    tensor_count > len(tensor_names) or tensor_name_preview_truncated_count > 0
                )
                result.metadata["max_reported_tensors"] = _MAX_REPORTED_TENSOR_NAMES
                result.metadata["tensor_name_utf8_bytes"] = tensor_name_utf8_bytes
                result.metadata["max_tensor_name_utf8_bytes"] = max_tensor_name_utf8_bytes
                result.metadata["tensor_name_preview_truncated_count"] = tensor_name_preview_truncated_count

                if not tensor_cardinality_exceeded:
                    tensor_name_digest = hashlib.sha256()
                    for name in sorted(tensor_name_previews):
                        _update_safetensors_tensor_name_digest(
                            tensor_name_digest,
                            name,
                            name_utf8_bytes=tensor_name_sizes[name],
                        )
                    result.metadata["tensor_names_digest"] = tensor_name_digest.hexdigest()

                if "__metadata__" in header:
                    flags = self._analyze_metadata_content(header["__metadata__"], result, path)
                    result.metadata["custom_metadata_security_flags"] = sorted(flags)

                if tensor_cardinality_exceeded:
                    return invalid_header(
                        "SafeTensors Tensor Cardinality Limit",
                        "SafeTensors header exceeds the bounded tensor validation limit",
                        details={
                            "tensor_count": tensor_count,
                            "max_tensors": self.max_tensors,
                            "scan_outcome_reason": SAFETENSORS_STRUCTURE_INCONCLUSIVE_REASON,
                            "analysis_incomplete": True,
                        },
                        reason=SAFETENSORS_STRUCTURE_INCONCLUSIVE_REASON,
                    )

                self._check_tensor_injections(header, result, path)

                tensors_valid, tensor_validation_counts = self._validate_tensors(
                    header, tensor_name_previews, file_size - (8 + header_len), result, path
                )

        except OSError as e:
            return self._finish_read_failure(result, path, e)
        except Exception as e:
            result.add_check(
                name="SafeTensors File Scan",
                passed=False,
                message=f"Error scanning SafeTensors file: {e!s}",
                severity=IssueSeverity.CRITICAL,
                location=path,
                details={"exception": str(e), "exception_type": type(e).__name__},
            )
            result.finish(success=False)
            return result

        result.finish(success=not result.has_errors and metadata_valid and tensors_valid)
        if (
            result.success
            and not remote_header_only
            and tensor_count > 0
            and all(
                tensor_validation_counts.get(name, {}).get("passed") == tensor_count
                for name in ("Tensor Offset Validation", "Tensor Size Consistency Check")
            )
        ):
            result._private_metadata["safetensors_structure_validated"] = True
        return result

    def _validate_tensors(
        self,
        header: dict[str, Any],
        tensor_name_previews: dict[str, str],
        data_size: int,
        result: ScanResult,
        path: str,
    ) -> tuple[bool, dict[str, dict[str, int]]]:
        """Validate tensor layout, counting all checks even when the report is capped."""
        structurally_valid = True
        offsets = []
        tensor_validation_counts: dict[str, dict[str, int]] = {}

        def add_tensor_check(
            *,
            name: str,
            passed: bool,
            message: str,
            severity: IssueSeverity | None = None,
            details: dict[str, Any],
        ) -> None:
            counts = tensor_validation_counts.setdefault(name, {"passed": 0, "failed": 0, "reported": 0})
            outcome = "passed" if passed else "failed"
            counts[outcome] += 1
            report_limit = 1 if passed else _MAX_REPORTED_TENSOR_FINDINGS
            if counts["reported"] >= report_limit:
                return
            counts["reported"] += 1
            result.add_check(
                name=name,
                passed=passed,
                message=message,
                severity=severity,
                location=path,
                details=details,
            )

        def invalid_tensor(tensor: str, name: str, message: str, **details: Any) -> None:
            nonlocal structurally_valid
            add_tensor_check(
                name=name,
                passed=False,
                message=message,
                severity=IssueSeverity.INFO,
                details={"tensor": tensor, **details},
            )
            self._mark_inconclusive(result, SAFETENSORS_STRUCTURE_INCONCLUSIVE_REASON)
            structurally_valid = False

        for name, info in header.items():
            if name == "__metadata__":
                continue
            reported_name = tensor_name_previews[name]
            if not isinstance(info, dict):
                invalid_tensor(
                    reported_name,
                    "Tensor Entry Type Validation",
                    f"Invalid tensor entry for {reported_name}",
                    actual_type=type(info).__name__,
                    expected_type="dict",
                )
                continue

            raw_offsets = info.get("data_offsets")
            dtype = info.get("dtype")
            shape = info.get("shape")

            if not isinstance(raw_offsets, list) or len(raw_offsets) != 2:
                invalid_tensor(
                    reported_name,
                    "Tensor Offset Structure Validation",
                    f"Invalid data_offsets structure for {reported_name}",
                    actual_type=type(raw_offsets).__name__,
                    expected_type="list",
                    expected_length=2,
                )
                continue

            begin, end = raw_offsets

            if not all(isinstance(value, int) and not isinstance(value, bool) for value in raw_offsets):
                invalid_tensor(
                    reported_name,
                    "Tensor Offset Type Validation",
                    f"Invalid data_offsets for {reported_name}",
                    begin_type=type(begin).__name__,
                    end_type=type(end).__name__,
                )
                continue

            if not 0 <= begin <= end <= min(data_size, _MAX_PLATFORM_USIZE):
                add_tensor_check(
                    name="Tensor Offset Validation",
                    passed=False,
                    message=f"Tensor {reported_name} offsets out of bounds",
                    severity=IssueSeverity.CRITICAL,
                    details={
                        "tensor": reported_name,
                        "begin": begin,
                        "end": end,
                        "data_size": data_size,
                        "max_platform_offset": _MAX_PLATFORM_USIZE,
                    },
                )
                continue
            add_tensor_check(
                name="Tensor Offset Validation",
                passed=True,
                message=f"Tensor {reported_name} offsets are valid",
                details={"tensor": reported_name, "begin": begin, "end": end},
            )

            offsets.append((begin, end))

            # Validate dtype/shape size
            if not isinstance(dtype, str) or dtype not in _DTYPE_BITS:
                invalid_tensor(
                    reported_name,
                    "Tensor Dtype Validation",
                    f"Invalid dtype for tensor {reported_name}",
                    dtype=dtype,
                    actual_type=type(dtype).__name__,
                )
                continue

            if not self._is_valid_shape(shape):
                invalid_tensor(
                    reported_name,
                    "Tensor Shape Validation",
                    f"Invalid shape for tensor {reported_name}",
                    shape=shape,
                    actual_type=type(shape).__name__,
                )
                continue

            expected_size = self._expected_size(dtype, shape)
            if expected_size is None:
                invalid_tensor(
                    reported_name,
                    "Tensor Size Computation Check",
                    f"Unable to compute expected size for tensor {reported_name}",
                    dtype=dtype,
                    shape=shape,
                )
                continue

            if expected_size != end - begin:
                add_tensor_check(
                    name="Tensor Size Consistency Check",
                    passed=False,
                    message=f"Size mismatch for tensor {reported_name}",
                    severity=IssueSeverity.CRITICAL,
                    details={
                        "tensor": reported_name,
                        "expected_size": expected_size,
                        "actual_size": end - begin,
                    },
                )
            else:
                add_tensor_check(
                    name="Tensor Size Consistency Check",
                    passed=True,
                    message=f"Tensor {reported_name} size matches dtype/shape",
                    details={
                        "tensor": reported_name,
                        "size": expected_size,
                    },
                )

        result.metadata["tensor_validation_record_counts"] = tensor_validation_counts

        # Check offset continuity
        offsets.sort()
        last_end = 0
        for begin, end in offsets:
            if begin != last_end:
                result.add_check(
                    name="Offset Continuity Check",
                    passed=False,
                    message="Tensor data offsets have gaps or overlap",
                    severity=IssueSeverity.INFO,
                    location=path,
                    details={"gap_at": begin, "expected": last_end},
                )
                self._mark_inconclusive(result, SAFETENSORS_STRUCTURE_INCONCLUSIVE_REASON)
                structurally_valid = False
                break
            last_end = end

        else:
            if offsets:
                result.add_check(
                    name="Offset Continuity Check",
                    passed=True,
                    message="Tensor offsets are continuous without gaps",
                    location=path,
                    details={"total_offsets": len(offsets)},
                )

        if last_end != data_size:
            result.add_check(
                name="Tensor Data Coverage Check",
                passed=False,
                message="Tensor data does not cover entire file",
                severity=IssueSeverity.INFO,
                location=path,
                details={"last_offset": last_end, "data_size": data_size},
            )
            self._mark_inconclusive(result, SAFETENSORS_STRUCTURE_INCONCLUSIVE_REASON)
            structurally_valid = False

        return structurally_valid, tensor_validation_counts

    @staticmethod
    def _expected_size(dtype: str | None, shape: Any) -> int | None:
        """Return expected tensor byte size from dtype and shape."""
        if dtype not in _DTYPE_BITS:
            return None
        if not isinstance(shape, list):
            return None
        bits = _DTYPE_BITS[dtype]
        total = 1
        for dim in shape:
            if not _nonnegative_int(dim):
                return None
            if dim > _MAX_PLATFORM_USIZE or (dim and total > _MAX_PLATFORM_USIZE // dim):
                return None
            total *= dim
        total_bits = total * bits
        if total_bits % 8:
            return None
        total_bytes = total_bits // 8
        if total_bytes > _MAX_PLATFORM_USIZE:
            return None
        return total_bytes

    def _check_tensor_injections(self, header: dict[str, Any], result: ScanResult, path: str) -> None:
        # Keep findings in header order, reporting name checks before metadata checks.
        suspicious_tensor_name_count = 0
        for name in header:
            if name == "__metadata__" or not self._is_suspicious_tensor_name(name):
                continue
            suspicious_tensor_name_count += 1
            if suspicious_tensor_name_count > _MAX_REPORTED_TENSOR_FINDINGS:
                continue
            preview, size, truncated = _safetensors_name_preview(name)
            result.add_check(
                name="SafeTensors Tensor Name Injection Check",
                passed=False,
                message=f"Suspicious tensor name detected: {preview}",
                severity=IssueSeverity.WARNING,
                location=path,
                details={
                    "tensor_name": preview,
                    "tensor_name_utf8_bytes": size,
                    "tensor_name_preview_truncated": truncated,
                    "attack_type": "tensor_name_injection",
                    "reason": "Contains path traversal or dangerous characters",
                },
            )

        unexpected_tensor_metadata_count = 0
        for name, info in header.items():
            if name == "__metadata__" or not isinstance(info, dict):
                continue
            unexpected = info.keys() - {"dtype", "shape", "data_offsets"}
            if not unexpected:
                continue
            unexpected_tensor_metadata_count += 1
            if unexpected_tensor_metadata_count > _MAX_REPORTED_TENSOR_FINDINGS:
                continue
            previews: list[str] = []
            key_bytes = truncated_keys = 0
            for key in sorted(unexpected):
                preview, size, truncated = _safetensors_name_preview(key)
                key_bytes += size
                truncated_keys += int(truncated)
                if len(previews) < _MAX_REPORTED_TENSOR_FINDINGS:
                    previews.append(preview)
            preview, size, truncated = _safetensors_name_preview(name)
            result.add_check(
                name="SafeTensors Tensor Metadata Injection Check",
                passed=False,
                message=f"Tensor {preview} contains unexpected metadata keys: {previews}",
                severity=IssueSeverity.INFO,
                location=path,
                details={
                    "tensor_name": preview,
                    "tensor_name_utf8_bytes": size,
                    "tensor_name_preview_truncated": truncated,
                    "unexpected_key_count": len(unexpected),
                    "unexpected_key_utf8_bytes": key_bytes,
                    "unexpected_key_preview_truncated_count": truncated_keys,
                    "unexpected_keys": previews,
                    "unexpected_keys_truncated": len(unexpected) > len(previews) or truncated_keys > 0,
                    "attack_type": "tensor_metadata_injection",
                },
            )

        result.metadata["tensor_name_injection_count"] = suspicious_tensor_name_count
        result.metadata["tensor_name_injection_findings_truncated"] = (
            suspicious_tensor_name_count > _MAX_REPORTED_TENSOR_FINDINGS
        )
        result.metadata["tensor_metadata_injection_count"] = unexpected_tensor_metadata_count
        result.metadata["tensor_metadata_injection_findings_truncated"] = (
            unexpected_tensor_metadata_count > _MAX_REPORTED_TENSOR_FINDINGS
        )

    def _analyze_metadata_content(self, metadata: Any, result: ScanResult, path: str) -> set[str]:
        """Analyze SafeTensors metadata content for injection attacks"""
        security_flags: set[str] = set()

        # Convert metadata to string for pattern analysis
        metadata_str = json.dumps(metadata, indent=2, ensure_ascii=False)

        def report(rule: _InjectionRule, pattern: str, matches: list[str], count: int) -> None:
            if not count:
                return
            security_flags.add(rule.flag)
            details: dict[str, Any] = {"pattern_matched": pattern}
            if rule.include_matches:
                details["matches"] = matches
            details.update(attack_type=rule.flag, total_matches=count)
            description = "XSS/HTML injection" if rule is _HTML_INJECTION else rule.title.lower()
            result.add_check(
                name=f"SafeTensors {rule.title} Detection",
                passed=False,
                message=f"Potential {description} detected in metadata",
                severity=rule.severity,
                location=path,
                details=details,
            )

        for rule in _INJECTION_RULES:
            for pattern in rule.patterns:
                report(rule, pattern, *self._find_bounded_matches(pattern, metadata_str, re.IGNORECASE))
            if rule is _HTML_INJECTION:
                tags, tag_count = self._find_html_tag_matches(metadata_str)
                handlers, handler_count = self._find_html_event_handler_matches(metadata_str)
                report(rule, "HTML tag or event handler attribute", (tags + handlers)[:5], tag_count + handler_count)

        metadata_is_valid = result.metadata.get("custom_metadata_valid") is True
        finding_counts = {
            "length": {"count": 0, "reported_values": 0, "reported_checks": 0},
            "code_pattern": {"count": 0, "reported_values": 0, "reported_checks": 0},
            "pattern": {"count": 0, "reported_values": 0, "reported_checks": 0},
        }

        def should_report(category: str) -> bool:
            counts = finding_counts[category]
            counts["count"] += 1
            if counts["reported_checks"] >= _MAX_REPORTED_METADATA_FINDINGS:
                return False
            counts["reported_values"] += 1
            counts["reported_checks"] += 1
            return True

        def reserve_extra_report(category: str) -> bool:
            counts = finding_counts[category]
            if counts["reported_checks"] >= _MAX_REPORTED_METADATA_FINDINGS:
                return False
            counts["reported_checks"] += 1
            return True

        for key, value in self._iter_custom_metadata_strings(metadata):
            credential_url = next(iter_credential_urls(value), None)
            if credential_url is not None:
                security_flags.add("credential_exposure")
                result.add_check(
                    name="SafeTensors Metadata URL Credential Check",
                    passed=False,
                    message="Credential material found in a SafeTensors metadata URL",
                    severity=IssueSeverity.WARNING,
                    location=path,
                    details={"key": key, "url": credential_url},
                )
            is_ordinary_license = self._is_ordinary_license_metadata_value(
                key,
                value,
                metadata_is_valid=metadata_is_valid,
            )
            if len(value) > 1000 and not is_ordinary_license:
                security_flags.add("unusually_long_value")
                if should_report("length"):
                    result.add_check(
                        name="Metadata Length Check",
                        passed=False,
                        message=f"Metadata value for {key} is very long",
                        severity=IssueSeverity.INFO,
                        location=path,
                        details={"key": key, "length": len(value), "threshold": 1000},
                        why=(
                            "Metadata fields over 1000 characters are unusual in model files. Long strings "
                            "in metadata could contain encoded payloads, scripts, or data exfiltration attempts."
                        ),
                    )

            lower_val = value.lower()
            if any(token in lower_val for token in ["import ", "#!/"]):
                security_flags.add("code_like_value")
                if should_report("code_pattern"):
                    result.add_check(
                        name="Metadata Code Pattern Check",
                        passed=False,
                        message=f"Suspicious metadata value for {key}",
                        severity=IssueSeverity.INFO,
                        location=path,
                        details={"key": key, "pattern": "code-like"},
                        why=(
                            "Metadata containing code-like patterns (import statements, shebangs, escape sequences) "
                            "is atypical for model files and may indicate embedded scripts or injection attempts."
                        ),
                    )

            suspicious_pattern: str | None = None
            for pattern in SUSPICIOUS_METADATA_PATTERNS:
                if re.search(pattern, value, re.IGNORECASE):
                    suspicious_pattern = pattern
                    break
            has_wrapped_opaque_token = self._metadata_value_has_wrapped_opaque_token(value)
            if suspicious_pattern is None and has_wrapped_opaque_token:
                suspicious_pattern = _WRAPPED_OPAQUE_TOKEN_METADATA_PATTERN
            if suspicious_pattern is not None:
                security_flags.add("suspicious_pattern")
                if should_report("pattern"):
                    self._add_metadata_pattern_check(result, path, key, suspicious_pattern)
                    if (
                        has_wrapped_opaque_token
                        and suspicious_pattern != _WRAPPED_OPAQUE_TOKEN_METADATA_PATTERN
                        and reserve_extra_report("pattern")
                    ):
                        self._add_metadata_pattern_check(
                            result,
                            path,
                            key,
                            _WRAPPED_OPAQUE_TOKEN_METADATA_PATTERN,
                        )

        check_names = {
            "length": "Metadata Length Check",
            "code_pattern": "Metadata Code Pattern Check",
            "pattern": "Metadata Pattern Check",
        }
        result.metadata["custom_metadata_security_record_counts"] = {
            check_names[category]: {"failed": counts["count"], "reported": counts["reported_checks"]}
            for category, counts in finding_counts.items()
        }
        for category, counts in finding_counts.items():
            result.metadata[f"custom_metadata_{category}_finding_count"] = counts["count"]
            result.metadata[f"custom_metadata_{category}_findings_truncated"] = (
                counts["reported_values"] < counts["count"]
            )

        return security_flags

    def _is_suspicious_tensor_name(self, name: str) -> bool:
        """Check if a tensor name contains suspicious patterns"""
        suspicious_patterns = [
            "../",  # Path traversal
            "..\\",  # Windows path traversal
            "/etc/",  # System directories
            "/proc/",
            "/root/",
            "\\x",  # Hex encoding
            "\\u",  # Unicode escapes
            "<script",  # HTML/XSS
            "javascript:",
            "eval(",
            "exec(",
        ]

        name_lower = name.lower()
        return any(pattern in name_lower for pattern in suspicious_patterns)

    def extract_metadata(self, file_path: str) -> dict[str, Any]:
        """Extract SafeTensors metadata."""
        metadata = super().extract_metadata(file_path)

        try:
            with open(file_path, "rb") as f:
                # Read header length
                header_len_bytes = f.read(8)
                if len(header_len_bytes) != 8:
                    metadata["extraction_error"] = "Invalid SafeTensors header"
                    return metadata

                header_len = struct.unpack("<Q", header_len_bytes)[0]
                file_size = self.get_file_size(file_path)
                MAX_HEADER_BYTES = int(self.config.get("max_safetensors_header_bytes", 16 * 1024 * 1024))
                max_allowed = max(0, min(MAX_HEADER_BYTES, file_size - 8))
                if header_len <= 0 or header_len > max_allowed:
                    metadata["extraction_error"] = f"Invalid SafeTensors header length: {header_len}"
                    return metadata
                header_bytes = f.read(header_len)
                if len(header_bytes) != header_len:
                    metadata["extraction_error"] = "Truncated SafeTensors header"
                    return metadata
                (
                    header,
                    duplicate_keys,
                    duplicate_key_count,
                    duplicate_key_utf8_bytes,
                    duplicate_key_preview_truncated_count,
                ) = self._load_json_header(header_bytes)
                if duplicate_keys:
                    metadata["extraction_error"] = "Duplicate SafeTensors header keys"
                    metadata["duplicate_header_keys"] = duplicate_keys
                    metadata["duplicate_header_key_count"] = duplicate_key_count
                    metadata["duplicate_header_key_utf8_bytes"] = duplicate_key_utf8_bytes
                    metadata["duplicate_header_key_preview_truncated_count"] = duplicate_key_preview_truncated_count
                    return metadata

                # Extract tensor info
                tensors: dict[str, dict[str, Any]] = {}
                total_params = 0
                invalid_tensor_entries: list[str] = []
                tensor_name_digest = hashlib.sha256()
                tensor_name_utf8_bytes = 0
                max_tensor_name_utf8_bytes = 0
                tensor_name_preview_truncated_count = 0

                for name in sorted(name for name in header if name != "__metadata__"):
                    _update_safetensors_tensor_name_digest(tensor_name_digest, name)

                for name, info in header.items():
                    if name != "__metadata__":  # Skip metadata entry
                        name_preview, name_utf8_bytes, preview_truncated = _safetensors_name_preview(name)
                        tensor_name_utf8_bytes += name_utf8_bytes
                        max_tensor_name_utf8_bytes = max(max_tensor_name_utf8_bytes, name_utf8_bytes)
                        tensor_name_preview_truncated_count += int(preview_truncated)
                        if not isinstance(info, dict):
                            invalid_tensor_entries.append(name_preview)
                            continue

                        dtype = info.get("dtype")
                        shape = info.get("shape")
                        if not isinstance(dtype, str) or not isinstance(shape, list):
                            invalid_tensor_entries.append(name_preview)
                            continue
                        if not all(isinstance(dim, int) and dim >= 0 for dim in shape):
                            invalid_tensor_entries.append(name_preview)
                            continue

                        tensors[name_preview] = {"dtype": dtype, "shape": shape}
                        # Calculate parameter count
                        param_count = 1
                        for dim in shape:
                            param_count *= dim
                        total_params += param_count

                metadata.update(
                    {
                        "tensor_count": len(tensors),
                        "total_parameters": total_params,
                        "tensors": tensors,
                        "dtypes": sorted({info["dtype"] for info in tensors.values()}),
                        "tensor_names_digest": tensor_name_digest.hexdigest(),
                        "tensor_name_utf8_bytes": tensor_name_utf8_bytes,
                        "max_tensor_name_utf8_bytes": max_tensor_name_utf8_bytes,
                        "tensor_name_preview_truncated_count": tensor_name_preview_truncated_count,
                    }
                )
                if invalid_tensor_entries:
                    metadata["invalid_tensor_entries"] = invalid_tensor_entries[:20]

                # Extract custom metadata if present
                if "__metadata__" in header:
                    custom_metadata = header["__metadata__"]
                    metadata["custom_metadata"] = custom_metadata

        except Exception as e:
            metadata["extraction_error"] = str(e)

        return metadata
