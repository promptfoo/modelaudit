"""Scanner for Rockchip RKNN model artifacts."""

from __future__ import annotations

import os
import re
from typing import Any, ClassVar

from ..scanner_results import INCONCLUSIVE_SCAN_OUTCOME
from ._evidence_redaction import redact_evidence_string
from ._network_indicators import _is_public_ip
from ._string_extraction import extract_bounded_printable_strings, read_binary_prefix, record_string_budget
from .base import BaseScanner, IssueSeverity, ScanResult

RKNN_MAGIC = b"RKNN"
MIN_RKNN_SIZE = 16
MAX_SIGNATURE_BYTES = 64
MAX_SCAN_BYTES = 12 * 1024 * 1024
MAX_EXTRACTED_STRINGS = 4000
CONTENT_ROUTE_BLOCKED_EXTENSIONS = frozenset({".bin", ".meta", ".pb"})
PRINTABLE_TEXT_PATTERN = re.compile(rb"[ -~]{6,512}")

ABSOLUTE_PATH_PATTERN = re.compile(r"^(?:[a-zA-Z]:[\\/]|/|~)")
TRAVERSAL_PATH_PATTERN = re.compile(r"(^|[\\/])\.\.([\\/]|$)")
URL_PATTERN = re.compile(r"(?i)\b(?:https?|ftp|s3|gs|file)://[^\s\"'<>]+")
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b")

COMMAND_PATTERN = re.compile(
    r"(?i)\b("
    r"os\.system|subprocess\.(?:popen|run|call|check_output|check_call)|"
    r"powershell(?:\.exe)?|cmd(?:\.exe)?\s+/c|/bin/sh|/bin/bash|bash\s+-c|sh\s+-c|curl\s+|wget\s+|netcat|nc\s+"
    r")"
)
NETWORK_CONTEXT_PATTERN = re.compile(r"(?i)\b(socket|http|https|ftp|tcp|udp|dns|webhook|callback|exfil)\b")
EXEC_CONTEXT_PATTERN = re.compile(r"(?i)\b(eval\(|exec\(|__import__|loadlibrary|dlopen\(|ctypes\.)")
BASE64_BLOB_PATTERN = re.compile(r"\b[A-Za-z0-9+/]{96,}={0,2}\b")
DECODE_CONTEXT_PATTERN = re.compile(r"(?i)\b(base64|b64decode|decode\(|frombase64string|atob\()")

KNOWN_SAFE_KEYS = frozenset(
    {
        "model_name",
        "model_version",
        "platform",
        "target",
        "device",
        "author",
        "description",
        "framework",
        "input",
        "output",
        "quantization",
        "runtime",
        "dtype",
    }
)

# Paths starting with known system/user directory prefixes are more likely
# to be genuine filesystem references rather than ONNX-style tensor names.
REAL_FS_PREFIX_PATTERN = re.compile(
    r"^(?:"
    r"/(?:bin|dev|etc|home|lib|mnt|opt|proc|root|run|sbin|srv|sys|tmp|usr|var)/"
    r"|/(?:Users|Windows|Program Files|AppData)/"
    r"|[a-zA-Z]:[\\/]"
    r"|~/"
    r")"
)


class RknnScanner(BaseScanner):
    """Static scanner for RKNN models."""

    name = "rknn"
    description = "Scans RKNN model files for suspicious metadata references and command/network indicators"
    supported_extensions: ClassVar[list[str]] = [".rknn"]

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config=config)
        self.max_scan_bytes = int(self.config.get("rknn_max_scan_bytes", MAX_SCAN_BYTES))
        self.max_extracted_strings = int(self.config.get("rknn_max_extracted_strings", MAX_EXTRACTED_STRINGS))

    @classmethod
    def can_handle(cls, path: str) -> bool:
        if not os.path.isfile(path):
            return False
        if os.path.splitext(path)[1].lower() in CONTENT_ROUTE_BLOCKED_EXTENSIONS:
            return False

        try:
            file_size = os.path.getsize(path)
            if file_size < MIN_RKNN_SIZE:
                return False
            with open(path, "rb") as file_obj:
                prefix = file_obj.read(MAX_SIGNATURE_BYTES)
        except OSError:
            return False

        return prefix.startswith(RKNN_MAGIC)

    def scan(self, path: str) -> ScanResult:
        result = self._run_preflight_checks(path)
        if not result.success or result.has_errors:
            return result

        self.current_file_path = path
        self.add_file_integrity_check(path, result)
        result.metadata["file_size"] = self.get_file_size(path)

        payload = read_binary_prefix(result, path, "RKNN", self.max_scan_bytes)
        if payload is None:
            result.finish(success=False)
            return result

        if not payload.startswith(RKNN_MAGIC):
            result.add_check(
                name="RKNN Header Signature",
                passed=False,
                message="File does not start with RKNN signature bytes",
                severity=IssueSeverity.INFO,
                location=path,
                details={"expected_magic": RKNN_MAGIC.decode("ascii"), "actual_magic_hex": payload[:4].hex()},
            )
            result.finish(success=False)
            return result

        result.add_check(
            name="RKNN Header Signature",
            passed=True,
            message="RKNN signature bytes validated",
            location=path,
        )

        if len(payload) < MIN_RKNN_SIZE:
            result.add_check(
                name="RKNN Structural Integrity",
                passed=False,
                message="RKNN file is truncated or structurally incomplete",
                severity=IssueSeverity.INFO,
                location=path,
                details={"bytes_scanned": len(payload), "minimum_expected_bytes": MIN_RKNN_SIZE},
            )
            result.finish(success=False)
            return result

        # Byte regex word boundaries use exactly ASCII letters, digits and
        # underscore. An identifier such as RKNN_OP_NNBG is not a header.
        headers = payload.count(RKNN_MAGIC)
        if headers > 2:
            headers = sum(1 for _ in re.finditer(rb"\bRKNN\b", payload))
        result.add_check(
            name="RKNN Structural Integrity",
            passed=headers <= 2,
            message=(
                "Unexpectedly many RKNN structural magic headers found; possible tampering"
                if headers > 2
                else "RKNN container header layout appears consistent"
            ),
            severity=IssueSeverity.WARNING if headers > 2 else None,
            location=path,
            details={"structural_magic_count": headers} if headers > 2 else None,
        )

        extracted_strings, strings_truncated = extract_bounded_printable_strings(
            payload, PRINTABLE_TEXT_PATTERN, self.max_extracted_strings
        )
        record_string_budget(
            result, path, "RKNN", len(extracted_strings), strings_truncated, self.max_extracted_strings
        )

        self._check_metadata(path, extracted_strings, result)
        result.finish(
            success=result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME and not result.has_errors,
        )
        return result

    _is_public_ip = staticmethod(_is_public_ip)

    @staticmethod
    def _metadata_value_for_scanning(text: str) -> str:
        if "=" not in text:
            return text
        key, value = text.split("=", 1)
        if key.strip().lower() in KNOWN_SAFE_KEYS:
            return value.strip()
        return text

    @staticmethod
    def _snippet(text: str, max_chars: int = 180) -> str:
        return redact_evidence_string(text, max_chars=max_chars)

    def _check_metadata(self, path: str, strings: list[str], result: ScanResult) -> None:
        references: list[dict[str, str]] = []
        command_hits: list[str] = []
        command_network_hits: list[str] = []
        obfuscated_hits: list[str] = []

        for raw in strings:
            text = self._metadata_value_for_scanning(raw)
            if not text:
                continue
            url = URL_PATTERN.search(text)
            if len(references) < 10:
                # Traversal always wins. Ignore short ~/ prefixes common in binary noise.
                traversal = TRAVERSAL_PATH_PATTERN.search(text)
                if traversal or REAL_FS_PREFIX_PATTERN.search(text):
                    if traversal or not text.startswith("~/") or len(text) >= 8:
                        references.append({"reference": self._snippet(text), "type": "filesystem_path"})
                elif url:
                    references.append({"reference": self._snippet(text), "type": "url_reference"})

            # A command only correlates with network evidence in the same fragment.
            command = COMMAND_PATTERN.search(text)
            if command and len(command_network_hits) < 5:
                network = (
                    url
                    or NETWORK_CONTEXT_PATTERN.search(text)
                    or any(self._is_public_ip(candidate) for candidate in IP_PATTERN.findall(text))
                )
                examples = command_network_hits if network else command_hits
                if len(examples) < 5:
                    examples.append(self._snippet(text))

            if (
                len(obfuscated_hits) < 5
                and BASE64_BLOB_PATTERN.search(text)
                and DECODE_CONTEXT_PATTERN.search(text)
                and (command or EXEC_CONTEXT_PATTERN.search(text))
            ):
                obfuscated_hits.append(self._snippet(text))

        result.add_check(
            name="RKNN Path Reference Validation",
            passed=not references,
            message=(
                "Suspicious file/URL references detected in RKNN metadata text"
                if references
                else "No suspicious path or URL references detected in extracted metadata text"
            ),
            severity=IssueSeverity.WARNING if references else None,
            location=path,
            details={"references": references} if references else None,
        )
        if command_network_hits:
            result.add_check(
                name="RKNN Command and Network Indicator Correlation",
                passed=False,
                message="Correlated command execution and network indicators detected in RKNN metadata text",
                severity=IssueSeverity.CRITICAL,
                location=path,
                details={
                    "examples": command_network_hits,
                    "signal_type": "command_and_network",
                    "same_fragment_correlation": True,
                },
            )
        elif command_hits:
            result.add_check(
                name="RKNN Command Indicator Detection",
                passed=False,
                message="Command execution indicators detected in RKNN metadata text",
                severity=IssueSeverity.WARNING,
                location=path,
                details={"examples": command_hits, "signal_type": "command_only"},
            )
        else:
            result.add_check(
                name="RKNN Command Indicator Detection",
                passed=True,
                message="No command execution indicators detected in extracted metadata text",
                location=path,
            )

        result.add_check(
            name="RKNN Obfuscated Payload Indicators",
            passed=not obfuscated_hits,
            message=(
                "Possible encoded payload markers found with decode/exec context"
                if obfuscated_hits
                else "No encoded payload markers found in executable context"
            ),
            severity=IssueSeverity.WARNING if obfuscated_hits else None,
            location=path,
            details={"examples": obfuscated_hits} if obfuscated_hits else None,
        )
