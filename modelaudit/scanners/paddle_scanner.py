"""Scanner for PaddlePaddle model files (.pdparams, .pdiparams, .pdmodel)."""

import os
import re
from typing import ClassVar

from modelaudit.detectors.suspicious_symbols import BINARY_CODE_PATTERNS, SUSPICIOUS_STRING_PATTERNS

from ..scanner_results import INCONCLUSIVE_SCAN_OUTCOME, mark_inconclusive_scan_result
from ._read_errors import ReadFailure
from .base import BaseScanner, IssueSeverity, ScanResult

HAS_PADDLE = True

# Lossy UTF-8 decoding of binary weights can produce incidental hex escapes.
_BINARY_WEIGHT_SKIP_PATTERNS = frozenset({r"\\x[0-9a-fA-F]{2}", r"__[\w]+__"})
_BOUNDARY_UNBOUNDED_REGEX_PREFIXES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (r"os\.spawn[a-z]*", re.compile(r"os\.spawn[a-z]*$")),
    (r"\bimport\s+[\w\.]+", re.compile(r"\bimport(?:\s+[\w\.]*)?$")),
    *(
        (
            rf"getattr\s*\(\s*\w+\s*,\s*['\"]{method}['\"]\s*\)",
            re.compile(rf"getattr\s*\(\s*\w*(?:\s*,\s*['\"]{method}['\"]\s*)?$"),
        )
        for method in ("system", "exec", "eval", "popen", "spawn", "call", "run", "Popen")
    ),
    (r"getattr\s*\(\s*getattr\s*\(", re.compile(r"getattr\s*\(\s*getattr\s*\($")),
)


class PaddleScanner(BaseScanner):
    """Scanner for PaddlePaddle model files (.pdmodel/.pdiparams)."""

    name = "paddle"
    description = "Scans PaddlePaddle models for embedded code patterns"
    supported_extensions: ClassVar[list[str]] = [".pdmodel", ".pdiparams"]
    _finish_read_failure = ReadFailure("paddle_read_failed", "Paddle File Read", "Error reading file: {error}")

    @classmethod
    def can_handle(cls, path: str) -> bool:
        if not HAS_PADDLE:
            return False
        if not os.path.isfile(path):
            return False
        return os.path.splitext(path)[1].lower() in cls.supported_extensions

    def scan(self, path: str) -> ScanResult:
        result = self._run_preflight_checks(path, on_unreadable=self._finish_read_failure)
        if not result.success or result.has_errors:
            return result

        result.metadata["file_size"] = self.get_file_size(path)

        if not HAS_PADDLE:
            result.add_check(
                name="PaddlePaddle Library Check",
                passed=False,
                message="paddlepaddle package not installed. Install with 'pip install paddlepaddle'",
                severity=IssueSeverity.WARNING,
                location=path,
                details={"required_package": "paddlepaddle"},
                rule_code="S902",
            )
            result.finish(success=False)
            return result

        stem, ext = os.path.splitext(path)
        counterpart = ".pdiparams" if ext.lower() == ".pdmodel" else ".pdmodel"
        result.metadata["has_counterpart"] = os.path.exists(stem + counterpart)

        # Skip each string pattern once reported, or throughout a raw weights scan
        # if the pattern commonly matches tensor data.
        skip = set(_BINARY_WEIGHT_SKIP_PATTERNS) if ext.lower() == ".pdiparams" else set()
        chunk_size = 1024 * 1024
        overlap = self._get_chunk_overlap_size(chunk_size)
        bytes_scanned = 0
        tail = b""
        try:
            with open(path, "rb") as f:
                while chunk := f.read(chunk_size):
                    self._check_chunk(tail, chunk, result, bytes_scanned, path, skip)
                    if len(chunk) == chunk_size:
                        self._mark_unbounded_boundary_risk(chunk, result, path, skip)
                    bytes_scanned += len(chunk)
                    tail = chunk[-overlap:] if overlap else b""
            result.bytes_scanned = bytes_scanned
        except OSError as e:
            return self._finish_read_failure(result, path, e)
        except Exception as e:  # pragma: no cover - unexpected I/O errors
            result.add_check(
                name="Paddle File Read",
                passed=False,
                message=f"Error reading file: {e}",
                severity=IssueSeverity.CRITICAL,
                location=path,
                details={"exception": str(e), "exception_type": type(e).__name__},
            )
            result.finish(success=False)
            return result

        result.finish(
            success=result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME and not result.has_errors,
        )
        return result

    @staticmethod
    def _get_chunk_overlap_size(chunk_size: int) -> int:
        """Return the trailing bytes to carry into the next Paddle scan window."""
        longest_pattern = max(
            [
                *(len(pattern) for pattern in BINARY_CODE_PATTERNS),
                *(len(pattern.encode("utf-8")) for pattern in SUSPICIOUS_STRING_PATTERNS if pattern),
            ]
        )
        return max(0, min(chunk_size - 1, longest_pattern - 1))

    def _check_chunk(
        self, tail: bytes, chunk: bytes, result: ScanResult, offset: int, path: str, skip: set[str]
    ) -> None:
        window = tail + chunk
        for pattern in BINARY_CODE_PATTERNS:
            # Report only the first hit extending into this chunk.
            pos = window.find(pattern, max(0, len(tail) - len(pattern) + 1))
            if pos == -1:
                continue
            absolute = offset - len(tail) + pos
            label = pattern.decode("ascii", "ignore")
            result.add_check(
                name="Binary Pattern Detection",
                passed=False,
                message=f"Suspicious binary pattern found: {label}",
                severity=IssueSeverity.WARNING,
                location=f"{path} (offset: {absolute})",
                details={"pattern": label, "offset": absolute},
                rule_code="S902",
            )

        text = window.decode("utf-8", errors="ignore")
        # Regex positions count characters. The overlap can contain invalid or
        # multibyte sequences and therefore be much shorter than its byte count.
        overlap_chars = len(tail.decode("utf-8", errors="ignore"))
        for regex in SUSPICIOUS_STRING_PATTERNS:
            if regex in skip:
                continue
            if any(match.end() > overlap_chars for match in re.finditer(regex, text)):
                result.add_check(
                    name="String Pattern Detection",
                    passed=False,
                    message=f"Suspicious string pattern found: {regex}",
                    severity=IssueSeverity.WARNING,
                    location=path,
                    details={"pattern": regex},
                    rule_code="S902",
                )
                skip.add(regex)

    def _mark_unbounded_boundary_risk(self, chunk: bytes, result: ScanResult, path: str, skip: set[str]) -> None:
        """Fail closed when an unbounded regex prefix is still live at a chunk edge."""
        text = chunk.decode("utf-8", errors="ignore")
        for regex, boundary_prefix in _BOUNDARY_UNBOUNDED_REGEX_PREFIXES:
            if regex in skip or not boundary_prefix.search(text):
                continue

            mark_inconclusive_scan_result(result, "paddle_unbounded_regex_boundary")
            result.add_check(
                name="Paddle Boundary Coverage",
                passed=False,
                message="Paddle scan could not prove full coverage for a variable-width regex across a chunk boundary",
                severity=IssueSeverity.INFO,
                location=path,
                details={"pattern": regex, "analysis_incomplete": True},
                rule_code="S902",
            )
            return
