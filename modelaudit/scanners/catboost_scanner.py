"""Scanner for CatBoost native model files (.cbm)."""

from __future__ import annotations

import base64
import os
import re
import struct
from typing import Any, ClassVar

from ..detectors.network_comm import METADATA_NETWORK_CALL_PATTERN
from ..utils.helpers.evidence import format_evidence_string
from ._tree_model_indicators import BASE64_PATTERN, HEX_ESCAPE_PATTERN, IndicatorHits, command_reason
from .base import INCONCLUSIVE_SCAN_OUTCOME, BaseScanner, IssueSeverity, ScanResult

CATBOOST_MAGIC = b"CBM1"
_SIZE_SENTINEL = 0xFFFFFFFF

_PRINTABLE_TEXT_PATTERN = re.compile(rb"[\x20-\x7E]{6,}")
_PROCESS_CONTEXT_PATTERN = re.compile(
    r"\b(?:cmd\.exe|powershell(?:\.exe)?|/bin/sh|/bin/bash|bash\s+-c|sh\s+-c|curl\s+|wget\s+|nc\s+|netcat\s+)\b",
    re.IGNORECASE,
)
_NETWORK_COMMAND_PATTERN = re.compile(r"(?i)\b(?:curl|wget)\s+(?:[^\r\n]*?\s)?(?:https?|ftp)://")
_SCRIPT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^#!\s*/", re.MULTILINE), "shebang marker"),
    (re.compile(r"<script\b", re.IGNORECASE), "embedded HTML script"),
    (re.compile(r"\b(?:import\s+os|import\s+subprocess|from\s+os\s+import)\b", re.IGNORECASE), "python import block"),
]
_EXAMPLE_LIMIT = 5

_BENIGN_METADATA_KEYS = {
    "feature_names",
    "class_names",
    "params",
    "loss_function",
    "eval_metric",
    "metadata",
    "model_guid",
    "cat_features_hash_to_string",
    "cat_feature_hash_to_string",
}


def _has_network_call(text: str) -> bool:
    return bool(_NETWORK_COMMAND_PATTERN.search(text) or METADATA_NETWORK_CALL_PATTERN.search(text))


class _CatBoostParseError(ValueError):
    """Raised when CatBoost structure parsing fails."""


def _format_evidence_for_display(text: str, max_chars: int = 160) -> str:
    """Escape terminal controls within the bounded CatBoost excerpt."""
    escaped = "".join(
        character.encode("unicode_escape").decode("ascii")
        if character in "\r\n\t"
        else (f"\\u{ord(character):04x}" if ord(character) <= 0xFFFF else f"\\U{ord(character):08x}")
        if not character.isprintable()
        else character
        for character in text[: max(0, max_chars) + 1]
    )
    return format_evidence_string(escaped, max_chars=max_chars)


class CatBoostScanner(BaseScanner):
    """Scanner for CatBoost .cbm model files with bounded static inspection."""

    name: ClassVar[str] = "catboost"
    description: ClassVar[str] = "Scans CatBoost native .cbm files for suspicious metadata and string indicators"
    supported_extensions: ClassVar[list[str]] = [".cbm"]

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(config)
        self.core_scan_budget = int(self.config.get("catboost_core_scan_budget", 10 * 1024 * 1024))
        self.trailing_scan_budget = int(self.config.get("catboost_trailing_scan_budget", 4 * 1024 * 1024))
        self.max_extracted_strings = int(self.config.get("catboost_max_extracted_strings", 10_000))

    @classmethod
    def can_handle(cls, path: str) -> bool:
        if not os.path.isfile(path):
            return False

        if os.path.splitext(path)[1].lower() not in cls.supported_extensions:
            return False

        try:
            file_size = os.path.getsize(path)
            if file_size < 4:
                return False

            with open(path, "rb") as f:
                if f.read(4) != CATBOOST_MAGIC:
                    return False

            return True
        except OSError:
            return False

    @staticmethod
    def _read_core_size(file_obj: Any) -> tuple[int, int]:
        size32_raw = file_obj.read(4)
        if len(size32_raw) != 4:
            raise _CatBoostParseError("Missing CatBoost core-size field")

        size32 = struct.unpack("<I", size32_raw)[0]
        if size32 != _SIZE_SENTINEL:
            return int(size32), 8

        size64_raw = file_obj.read(8)
        if len(size64_raw) != 8:
            raise _CatBoostParseError("Missing CatBoost extended core-size field")

        size64 = struct.unpack("<Q", size64_raw)[0]
        return int(size64), 16

    def scan(self, path: str) -> ScanResult:
        result = self._run_preflight_checks(path)
        if not result.success or result.has_errors:
            return result

        self.current_file_path = path
        file_size = self.get_file_size(path)
        result.metadata["file_size"] = file_size
        self.add_file_integrity_check(path, result)

        try:
            core_blob, trailing_blob, header_size, declared_core_size = self._parse_sections(path, file_size, result)
        except _CatBoostParseError as error:
            result.add_check(
                name="CatBoost Structure Parsing",
                passed=False,
                message=f"Failed to parse CatBoost structure: {error}",
                severity=IssueSeverity.INFO,
                location=path,
                details={"error_type": type(error).__name__},
                why="Corrupted or truncated model files should be treated as suspicious input.",
            )
            self._mark_inconclusive_scan_result(result, "catboost_structure_parse_failed")
            result.finish(success=False)
            return result
        except OSError as error:
            result.add_check(
                name="CatBoost File Read",
                passed=False,
                message=f"Unable to read CatBoost file: {error}",
                severity=IssueSeverity.INFO,
                location=path,
                details={
                    "error": str(error),
                    "error_type": type(error).__name__,
                    "analysis_incomplete": True,
                    "scan_outcome_reason": "catboost_read_failed",
                },
            )
            self._mark_inconclusive_scan_result(result, "catboost_read_failed")
            result.finish(success=False)
            return result

        result.metadata.update(
            {
                "header_size": header_size,
                "declared_core_size": declared_core_size,
                "inspected_core_bytes": len(core_blob),
                "inspected_trailing_bytes": len(trailing_blob),
            },
        )
        result.bytes_scanned = header_size + len(core_blob) + len(trailing_blob)

        core_strings, core_strings_truncated = self._extract_text_fragments(core_blob, "core")
        trailing_strings, trailing_strings_truncated = self._extract_text_fragments(trailing_blob, "trailing")
        extracted_strings = core_strings + trailing_strings
        result.metadata["extracted_string_count"] = len(extracted_strings)

        truncated_sections = [
            section
            for section, truncated in (("core", core_strings_truncated), ("trailing", trailing_strings_truncated))
            if truncated
        ]
        string_analysis_incomplete = bool(truncated_sections)
        if string_analysis_incomplete:
            self._mark_inconclusive_scan_result(result, "catboost_string_extraction_limit_exceeded")
        result.add_check(
            name="CatBoost Text Fragment Budget",
            passed=not string_analysis_incomplete,
            message=(
                "CatBoost text fragment analysis stopped at the configured extraction limit"
                if string_analysis_incomplete
                else "CatBoost text fragment analysis completed within the configured extraction limit"
            ),
            severity=IssueSeverity.INFO if string_analysis_incomplete else None,
            location=path,
            details={
                "max_extracted_strings_per_section": self.max_extracted_strings,
                "truncated_sections": truncated_sections,
                "analysis_incomplete": string_analysis_incomplete,
            },
        )

        self._analyze_text_fragments(extracted_strings, result, path)

        result.finish(
            success=result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME and not result.has_errors,
        )
        return result

    def _mark_inconclusive_scan_result(self, result: ScanResult, reason: str) -> None:
        """Mark CatBoost analysis as incomplete for aggregate exit-code handling."""
        BaseScanner._mark_inconclusive_reason_first(result, reason, INCONCLUSIVE_SCAN_OUTCOME)

    def _parse_sections(
        self,
        path: str,
        file_size: int,
        result: ScanResult,
    ) -> tuple[bytes, bytes, int, int]:
        with open(path, "rb") as f:
            magic = f.read(4)
            if magic != CATBOOST_MAGIC:
                result.add_check(
                    name="CatBoost Header Signature Check",
                    passed=False,
                    message="File does not start with CatBoost CBM1 signature",
                    severity=IssueSeverity.INFO,
                    location=path,
                    details={"expected_magic": CATBOOST_MAGIC.decode("ascii"), "actual_magic_hex": magic.hex()},
                )
                raise _CatBoostParseError("invalid CatBoost header signature")

            result.add_check(
                name="CatBoost Header Signature Check",
                passed=True,
                message="CatBoost header signature (CBM1) validated",
                location=path,
            )

            declared_core_size, header_size = self._read_core_size(f)
            if declared_core_size <= 0:
                raise _CatBoostParseError("declared core section size must be positive")
            if header_size + declared_core_size > file_size:
                result.add_check(
                    name="CatBoost Core Section Bounds Check",
                    passed=False,
                    message="Declared CatBoost core section size exceeds file bounds",
                    severity=IssueSeverity.INFO,
                    location=path,
                    details={
                        "header_size": header_size,
                        "declared_core_size": declared_core_size,
                        "file_size": file_size,
                    },
                )
                raise _CatBoostParseError("declared core section size exceeds file bounds")

            result.add_check(
                name="CatBoost Core Section Bounds Check",
                passed=True,
                message="CatBoost core section bounds are valid",
                location=path,
                details={"header_size": header_size, "declared_core_size": declared_core_size},
            )

            core_bytes_to_read = min(declared_core_size, self.core_scan_budget)
            core_blob = f.read(core_bytes_to_read)
            if len(core_blob) != core_bytes_to_read:
                raise _CatBoostParseError("failed to read bounded CatBoost core section")

            core_remaining = declared_core_size - core_bytes_to_read
            if core_remaining > 0:
                f.seek(core_remaining, os.SEEK_CUR)

            trailing_total = file_size - (header_size + declared_core_size)
            trailing_bytes_to_read = min(trailing_total, self.trailing_scan_budget)
            trailing_blob = f.read(trailing_bytes_to_read)

            analysis_incomplete = core_remaining > 0 or trailing_total > trailing_bytes_to_read
            if analysis_incomplete:
                self._mark_inconclusive_scan_result(result, "catboost_bounded_parse_incomplete")

            result.add_check(
                name="CatBoost Bounded Parse Check",
                passed=not analysis_incomplete,
                message=(
                    "CatBoost parsing stopped at configured byte budgets"
                    if analysis_incomplete
                    else "CatBoost parsing completed within configured byte budgets"
                ),
                severity=IssueSeverity.INFO if analysis_incomplete else None,
                location=path,
                details={
                    "core_scan_budget": self.core_scan_budget,
                    "trailing_scan_budget": self.trailing_scan_budget,
                    "core_bytes_scanned": core_bytes_to_read,
                    "core_bytes_skipped": core_remaining,
                    "trailing_bytes_scanned": trailing_bytes_to_read,
                    "trailing_bytes_skipped": max(0, trailing_total - trailing_bytes_to_read),
                    "analysis_incomplete": analysis_incomplete,
                },
            )

            return core_blob, trailing_blob, header_size, declared_core_size

    def _extract_text_fragments(self, blob: bytes, section: str) -> tuple[list[dict[str, str]], bool]:
        fragments: list[dict[str, str]] = []
        if not blob:
            return fragments, False

        for match in _PRINTABLE_TEXT_PATTERN.finditer(blob):
            value = match.group(0).decode("utf-8", errors="ignore").strip()
            if not value:
                continue
            if len(fragments) >= self.max_extracted_strings:
                return fragments, True
            fragments.append({"text": value, "section": section})

        return fragments, False

    @staticmethod
    def _summarize_matches(matches: list[dict[str, str]]) -> list[dict[str, str]]:
        return [
            {
                "section": item["section"],
                "pattern": item["pattern"],
                "excerpt": _format_evidence_for_display(item["text"]),
            }
            for item in matches[:_EXAMPLE_LIMIT]
        ]

    def _analyze_text_fragments(self, fragments: list[dict[str, str]], result: ScanResult, path: str) -> None:
        commands = IndicatorHits(_EXAMPLE_LIMIT)
        processes = IndicatorHits(_EXAMPLE_LIMIT)
        network = IndicatorHits(_EXAMPLE_LIMIT)
        scripts = IndicatorHits(_EXAMPLE_LIMIT)
        encoded = IndicatorHits(_EXAMPLE_LIMIT)
        same_fragment = False

        for fragment in fragments:
            text = fragment["text"]
            if text.lower().strip() in _BENIGN_METADATA_KEYS:
                continue

            section = fragment["section"]
            command = command_reason(text)
            if command:
                commands.add(text=text, section=section, pattern=command)

            process = _PROCESS_CONTEXT_PATTERN.search(text)
            if process:
                processes.add(text=text, section=section, pattern="shell/process context")

            invocation = _has_network_call(text)
            if invocation:
                network.add(text=text, section=section, pattern="network invocation")
            if command and (process or invocation):
                same_fragment = True

            for pattern, reason in _SCRIPT_PATTERNS:
                if pattern.search(text):
                    scripts.add(text=text, section=section, pattern=reason)
                    break

            if hex_match := HEX_ESCAPE_PATTERN.search(text):
                decoded_hex = bytes.fromhex(hex_match[0].replace(r"\x", "")).decode("utf-8", errors="ignore")
                encoded.add(text=decoded_hex or text, section=section, pattern="hex-escaped payload pattern")
                continue

            for match in BASE64_PATTERN.finditer(text):
                payload = match.group(0)
                if len(payload) < 120:
                    continue
                padded_payload = payload + "=" * ((4 - (len(payload) % 4)) % 4)
                try:
                    decoded_text = base64.b64decode(padded_payload, validate=False).decode("utf-8", errors="ignore")
                except Exception:
                    continue

                decoded_lower = decoded_text.lower()
                if any(token in decoded_lower for token in ["os.system", "subprocess", "bash -c"]) or _has_network_call(
                    decoded_text
                ):
                    encoded.add(
                        text=decoded_text,
                        section=section,
                        pattern="base64 payload with executable/network indicators",
                    )
                    break

        def report(hits: IndicatorHits, name: str, warning: str, clean: str, why: str) -> None:
            if hits.count:
                result.add_check(
                    name=name,
                    passed=False,
                    message=warning,
                    severity=IssueSeverity.WARNING,
                    location=path,
                    details={"matches": self._summarize_matches(hits.examples), "total_matches": hits.count},
                    why=why,
                )
            else:
                result.add_check(name=name, passed=True, message=clean, location=path)

        report(
            commands,
            "Command Primitive Check",
            "Suspicious command execution primitives detected in CatBoost text-bearing sections",
            "No command execution primitives detected",
            "Model artifacts should not embed command-execution primitives.",
        )
        report(
            network,
            "Network Indicator Check",
            "Suspicious network indicators detected in CatBoost text-bearing sections",
            "No suspicious network indicators detected",
            "Hardcoded exfiltration endpoints in model metadata can indicate malicious intent.",
        )
        report(
            encoded,
            "Encoded Payload Indicator Check",
            "Encoded payload indicators detected in CatBoost text-bearing sections",
            "No encoded payload indicators detected",
            "Encoded payloads can be used to conceal executable instructions in model metadata.",
        )
        report(
            scripts,
            "Script Fragment Check",
            "Executable script fragments detected in CatBoost text-bearing sections",
            "No executable script fragments detected",
            "Embedded scripts are atypical in CatBoost model files and should be treated as suspicious.",
        )

        context_count = processes.count + network.count
        if commands.count and context_count:
            result.add_check(
                name="Command/Network Correlation Check",
                passed=False,
                message="Correlated command and process/network indicators detected",
                severity=IssueSeverity.CRITICAL,
                location=path,
                details={
                    "command_examples": self._summarize_matches(commands.examples),
                    "context_examples": self._summarize_matches(processes.examples + network.examples),
                    "command_match_count": commands.count,
                    "context_match_count": context_count,
                    "same_fragment_correlation": same_fragment,
                },
                why="Correlated command primitives plus process/network context strongly indicate exploit intent.",
            )
        else:
            result.add_check(
                name="Command/Network Correlation Check",
                passed=True,
                message="No high-confidence command/network correlation detected",
                location=path,
            )
