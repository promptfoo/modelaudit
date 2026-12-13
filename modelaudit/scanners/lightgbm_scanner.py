"""Scanner for native LightGBM model artifacts."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from typing import Any, ClassVar
from urllib.parse import urlparse

from ..scanner_results import INCONCLUSIVE_SCAN_OUTCOME, mark_inconclusive_scan_result
from ..utils.file.detection import _LIGHTGBM_HEADER_MARKERS, _LIGHTGBM_TREE_MARKERS, _LIGHTGBM_XGBOOST_JSON_MARKERS
from ._network_indicators import _is_public_ip
from ._read_errors import ReadFailure
from ._tree_model_indicators import BASE64_PATTERN, HEX_ESCAPE_PATTERN, IndicatorHits, command_reason
from .base import BaseScanner, IssueSeverity, ScanResult

_SAFE_LINE_PREFIXES: tuple[str, ...] = (
    "tree",
    "tree=",
    "version=",
    "num_class=",
    "num_tree_per_iteration=",
    "max_feature_idx=",
    "feature_names=",
    "feature_infos=",
    "tree_sizes=",
    "num_leaves=",
    "split_feature=",
    "split_gain=",
    "threshold=",
    "decision_type=",
    "left_child=",
    "right_child=",
    "leaf_value=",
    "leaf_weight=",
    "leaf_count=",
    "internal_value=",
    "internal_weight=",
    "internal_count=",
    "shrinkage=",
    "parameters:",
    "[",
)
_TRUSTED_URL_DOMAINS: set[str] = {
    "lightgbm.readthedocs.io",
    "github.com",
    "raw.githubusercontent.com",
    "microsoft.com",
}

_EXECUTION_CONTEXT_PATTERN = re.compile(
    r"\b(?:system|exec|eval|subprocess|powershell|cmd(?:\.exe)?|bash|sh|curl|wget|rscript\s+-e|python\s+-c)\b",
    re.IGNORECASE,
)
_URL_PATTERN = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>]{4,}", re.IGNORECASE)
_IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_ABSOLUTE_PATH_PATTERN = re.compile(r"(?:\b[A-Za-z]:\\|^/|^~[/\\])")
_TRAVERSAL_PATTERN = re.compile(r"(?:\.\./|\.\.\\)")
_DEDICATED_LIGHTGBM_EXTENSIONS = {".lgb", ".lightgbm"}
_EXCERPT_OMITTED_REASON = "model_text_may_contain_sensitive_literals"


class LightGBMScanner(BaseScanner):
    """Security-focused static scanner for native LightGBM models."""

    name: ClassVar[str] = "lightgbm"
    description: ClassVar[str] = "Scans native LightGBM model files for suspicious metadata and payload indicators"
    supported_extensions: ClassVar[list[str]] = [".model", ".txt", ".lgb", ".lightgbm"]
    _finish_read_failure = ReadFailure(
        "lightgbm_read_failed", "LightGBM File Read", "Unable to read LightGBM file: {error}", error_key="error"
    )

    _SIGNATURE_READ_BYTES: ClassVar[int] = 64 * 1024

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(config)
        self.scan_budget = int(self.config.get("lightgbm_scan_budget", 8 * 1024 * 1024))
        self.max_line_count = int(self.config.get("lightgbm_max_line_count", 50_000))

    @classmethod
    def _normalize_preview(cls, data: bytes) -> str:
        return data.decode("utf-8", errors="ignore").replace("\x00", "\n").lower()

    @classmethod
    def _evaluate_signature(cls, preview: str) -> dict[str, int | bool]:
        stripped_preview = preview.lstrip()
        starts_with_tree = stripped_preview.startswith("tree")
        header_hits = sum(1 for marker in _LIGHTGBM_HEADER_MARKERS if marker in preview)
        tree_hits = sum(1 for marker in _LIGHTGBM_TREE_MARKERS if marker in preview)
        xgboost_like = all(marker in preview for marker in _LIGHTGBM_XGBOOST_JSON_MARKERS)
        looks_like = (
            (starts_with_tree or "tree=" in preview) and header_hits >= 3 and tree_hits >= 2 and not xgboost_like
        )
        return {
            "looks_like": looks_like,
            "starts_with_tree": starts_with_tree,
            "header_hits": header_hits,
            "tree_hits": tree_hits,
            "xgboost_like": xgboost_like,
        }

    @classmethod
    def can_handle(cls, path: str) -> bool:
        if not os.path.isfile(path):
            return False

        try:
            with open(path, "rb") as file_obj:
                preview = file_obj.read(cls._SIGNATURE_READ_BYTES)
        except OSError:
            return os.path.splitext(path)[1].lower() in _DEDICATED_LIGHTGBM_EXTENSIONS

        signature = cls._evaluate_signature(cls._normalize_preview(preview))
        return bool(signature["looks_like"])

    @staticmethod
    def _is_trusted_url(url: str) -> bool:
        try:
            host = urlparse(url).hostname or ""
        except ValueError:
            return False
        host = host.lower()
        if not host:
            return False
        if host in _TRUSTED_URL_DOMAINS:
            return True
        return any(host.endswith(f".{domain}") for domain in _TRUSTED_URL_DOMAINS)

    _is_public_ip = staticmethod(_is_public_ip)

    @staticmethod
    def _is_binary_like(data: bytes) -> bool:
        if not data:
            return False
        sample = data[: min(len(data), 2048)]
        non_printable = sum(1 for byte in sample if byte == 0 or byte < 9 or (13 < byte < 32))
        return (non_printable / len(sample)) > 0.15

    @staticmethod
    def _looks_like_external_reference(line: str) -> bool:
        return "://" in line or bool(_TRAVERSAL_PATTERN.search(line) or _ABSOLUTE_PATH_PATTERN.search(line))

    def _network_indicators(self, line: str, has_command: bool) -> Iterator[str]:
        for url in _URL_PATTERN.finditer(line):
            if not self._is_trusted_url(url[0]) or has_command:
                yield "url"

        # Preserve URL-first reporting. Even a trusted URL contains its IP literals.
        # Match spans are ordered, so a URL ending too early can be discarded.
        urls = _URL_PATTERN.finditer(line)
        current = None
        for ip in _IP_PATTERN.finditer(line):
            while current is None or current.end() < ip.end():
                current = next(urls, None)
                if current is None:
                    break
            if current is not None and current.start() <= ip.start():
                continue
            if self._is_public_ip(ip[0]):
                yield "public_ip"

    def _analyze_lines(self, lines: list[str], result: ScanResult, path: str) -> None:
        commands = IndicatorHits(5)
        comments = IndicatorHits(5)
        network = IndicatorHits(10)
        paths = IndicatorHits(10)
        encoded = IndicatorHits(5)
        same_line = False

        for line_number, raw_line in enumerate(lines, start=1):
            line = raw_line.strip()
            if not line:
                continue

            number = str(line_number)
            is_comment = line.startswith("#")
            reason = command_reason(line)
            if reason:
                hits = comments if is_comment else commands
                hits.add(line=number, reason=reason, excerpt_omitted=_EXCERPT_OMITTED_REASON)

            for kind in self._network_indicators(line, reason is not None):
                network.add(line=number, type=kind, value_omitted=_EXCERPT_OMITTED_REASON)
                if reason and not is_comment:
                    same_line = True

            if not line.lower().startswith(_SAFE_LINE_PREFIXES) and self._looks_like_external_reference(line):
                paths.add(line=number, excerpt_omitted=_EXCERPT_OMITTED_REASON)

            if (BASE64_PATTERN.search(line) or HEX_ESCAPE_PATTERN.search(line)) and _EXECUTION_CONTEXT_PATTERN.search(
                line
            ):
                encoded.add(line=number, excerpt_omitted=_EXCERPT_OMITTED_REASON)

        if commands.count:
            result.add_check(
                name="Command Indicator Check",
                passed=False,
                message="Suspicious command execution indicator(s) detected in LightGBM model text",
                severity=IssueSeverity.CRITICAL,
                location=path,
                details={"hit_count": commands.count, "examples": commands.examples},
                why=(
                    "Native LightGBM model files should not contain command execution snippets. "
                    "Treat this as high-risk untrusted content."
                ),
            )
        elif comments.count:
            result.add_check(
                name="Command Indicator Check",
                passed=False,
                message="Command-like indicator(s) detected in comment/documentation context",
                severity=IssueSeverity.WARNING,
                location=path,
                details={"hit_count": comments.count, "examples": comments.examples},
            )
        else:
            result.add_check(
                name="Command Indicator Check",
                passed=True,
                message="No suspicious command execution indicators detected",
                location=path,
            )

        def report(hits: IndicatorHits, name: str, warning: str, clean: str, why: str) -> None:
            if hits.count:
                result.add_check(
                    name=name,
                    passed=False,
                    message=warning,
                    severity=IssueSeverity.WARNING,
                    location=path,
                    details={"examples": hits.examples},
                    why=why,
                )
            else:
                result.add_check(name=name, passed=True, message=clean, location=path)

        report(
            network,
            "Network Indicator Check",
            f"Detected {network.count} suspicious network indicator(s)",
            "No suspicious network indicators detected",
            "Unexpected external endpoints in model text may support staged payload retrieval or exfiltration.",
        )
        report(
            paths,
            "External Reference Check",
            f"Detected {paths.count} suspicious path/reference indicator(s)",
            "No suspicious external path/reference indicators detected",
            "External path references can indicate unsafe file loading behavior in downstream workflows.",
        )
        report(
            encoded,
            "Encoded Payload Context Check",
            f"Detected {encoded.count} encoded payload hint(s) in executable context",
            "No encoded payload hints detected in executable context",
            "Encoded payload fragments with execution context can indicate obfuscated malicious content.",
        )

        if commands.count and network.count:
            result.add_check(
                name="Command/Network Correlation Check",
                passed=False,
                message="Command and network indicators co-occur in LightGBM model text",
                severity=IssueSeverity.CRITICAL,
                location=path,
                details={
                    "command_examples": commands.examples[:3],
                    "network_examples": network.examples[:3],
                    "same_fragment_correlation": same_line,
                },
                why="Combined command execution and external endpoint indicators raise exploitation confidence.",
            )
        else:
            result.add_check(
                name="Command/Network Correlation Check",
                passed=True,
                message="No high-risk command/network correlation detected",
                location=path,
            )

    def scan(self, path: str) -> ScanResult:
        result = self._run_preflight_checks(path, on_unreadable=self._finish_read_failure)
        if not result.success or result.has_errors:
            return result

        self.current_file_path = path
        file_size = self.get_file_size(path)
        result.metadata["file_size"] = file_size
        self.add_file_integrity_check(path, result)

        try:
            with open(path, "rb") as file_obj:
                payload = file_obj.read(self.scan_budget + 1)
        except OSError as error:
            return self._finish_read_failure(result, path, error)

        truncated = len(payload) > self.scan_budget
        inspected_payload = payload[: self.scan_budget]
        preview = self._normalize_preview(inspected_payload)
        signature = self._evaluate_signature(preview)

        if not bool(signature["looks_like"]):
            result.add_check(
                name="LightGBM Signature Validation",
                passed=False,
                message="File does not match strict LightGBM native model signature heuristics",
                severity=IssueSeverity.INFO,
                location=path,
                details=signature,
                why=("Strict signature checks reduce `.model` extension collisions and prevent scanner misrouting."),
            )
            result.finish(success=False)
            return result

        format_mode = "binary-like" if self._is_binary_like(inspected_payload) else "text"
        result.metadata["format_mode"] = format_mode
        result.add_check(
            name="LightGBM Signature Validation",
            passed=True,
            message="Strict LightGBM native model signature heuristics matched",
            location=path,
            details={**signature, "format_mode": format_mode},
        )

        if truncated:
            mark_inconclusive_scan_result(result, "lightgbm_bounded_read_incomplete")
            result.add_check(
                name="LightGBM Bounded Read",
                passed=False,
                message=f"Model analysis truncated at scan budget ({self.scan_budget} bytes)",
                severity=IssueSeverity.INFO,
                location=path,
                details={"scan_budget": self.scan_budget, "inspected_bytes": self.scan_budget},
            )
        else:
            result.add_check(
                name="LightGBM Bounded Read",
                passed=True,
                message="Model read completed within configured scan budget",
                location=path,
                details={"scan_budget": self.scan_budget, "inspected_bytes": len(inspected_payload)},
            )

        lines = [line for line in preview.splitlines() if line.strip()]
        if len(lines) > self.max_line_count:
            lines = lines[: self.max_line_count]
            mark_inconclusive_scan_result(result, "lightgbm_line_budget_incomplete")
            result.add_check(
                name="LightGBM Line Budget",
                passed=False,
                message=f"Line analysis truncated at configured limit ({self.max_line_count} lines)",
                severity=IssueSeverity.INFO,
                location=path,
                details={"max_line_count": self.max_line_count},
            )
        else:
            result.add_check(
                name="LightGBM Line Budget",
                passed=True,
                message="Line analysis completed within configured limit",
                location=path,
                details={"line_count": len(lines), "max_line_count": self.max_line_count},
            )

        result.bytes_scanned = len(inspected_payload)
        result.metadata["line_count"] = len(lines)
        self._analyze_lines(lines, result, path)

        result.finish(
            success=result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME and not result.has_errors,
        )
        return result
