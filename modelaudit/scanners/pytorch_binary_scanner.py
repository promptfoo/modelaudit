"""Scanner for raw PyTorch binary model files (.bin, .pt)."""

import os
import re
import struct
from typing import Any, ClassVar, Literal

from modelaudit.detectors.suspicious_symbols import (
    BINARY_CODE_PATTERNS,
    EXECUTABLE_SIGNATURES,
)

from ._binary_window import BinaryWindow
from ._read_errors import ReadFailure
from .base import BaseScanner, IssueSeverity, ScanResult, logger


def _call_pattern(label: bytes, name: bytes) -> tuple[bytes, re.Pattern[bytes]]:
    """Match a call with bounded whitespace around dots and before the opening parenthesis."""
    whitespace = rb"[ \t\r\n]{0,8}"
    separator = whitespace + rb"\." + whitespace
    qualified_name = separator.join(re.escape(part) for part in name.split(b"."))
    return label, re.compile(rb"(?<![\w.])" + qualified_name + whitespace + rb"\(")


class PyTorchBinaryScanner(BaseScanner):
    """Scanner for raw PyTorch binary tensor files (.bin)"""

    name = "pytorch_binary"
    description = "Scans PyTorch binary tensor files for suspicious patterns"
    supported_extensions: ClassVar[list[str]] = [".bin"]
    _finish_read_failure = ReadFailure(
        "pytorch_binary_read_failed", "Binary File Read", "Unable to read binary file: {error!s}"
    )
    MAX_EXECUTABLE_SIGNATURE_FINDINGS: ClassVar[int] = 10
    SHEBANG_CONTEXT_BYTES: ClassVar[int] = 50
    MACHO_HEADER_LAYOUTS: ClassVar[dict[bytes, tuple[Literal["big", "little"], int]]] = {
        b"\xfe\xed\xfa\xce": ("big", 28),
        b"\xce\xfa\xed\xfe": ("little", 28),
        b"\xfe\xed\xfa\xcf": ("big", 32),
        b"\xcf\xfa\xed\xfe": ("little", 32),
    }
    SECURITY_CODE_REGEX_MAX_MATCH_BYTES: ClassVar[int] = len(b"ctypes.windll.LoadLibrary(") + 5 * 8
    SECURITY_CODE_REGEX_PATTERNS: ClassVar[tuple[tuple[bytes, re.Pattern[bytes]], ...]] = (
        _call_pattern(b"eval(", b"eval"),
        _call_pattern(b"exec(", b"exec"),
        _call_pattern(b"__import__", b"__import__"),
        _call_pattern(b"execfile(", b"execfile"),
        _call_pattern(b"os.system", b"os.system"),
        _call_pattern(b"subprocess.call", b"subprocess.call"),
        _call_pattern(b"subprocess.Popen", b"subprocess.Popen"),
        _call_pattern(b"socket.socket", b"socket.socket"),
        _call_pattern(b"ctypes.CDLL", b"ctypes.CDLL"),
        _call_pattern(b"ctypes.cdll", b"ctypes.cdll.LoadLibrary"),
        _call_pattern(b"ctypes.windll", b"ctypes.windll.LoadLibrary"),
        _call_pattern(b"ctypes.WinDLL", b"ctypes.WinDLL"),
        _call_pattern(b"ffi.dlopen", b"ffi.dlopen"),
        _call_pattern(b"dlopen(", b"dlopen"),
        _call_pattern(b"LoadLibrary", b"LoadLibrary"),
    )
    SECURITY_CODE_REGEX_PATTERN_LABELS: ClassVar[frozenset[bytes]] = frozenset(
        pattern for pattern, _ in SECURITY_CODE_REGEX_PATTERNS
    )
    SECURITY_CODE_PATTERNS: ClassVar[frozenset[bytes]] = SECURITY_CODE_REGEX_PATTERN_LABELS | {
        b"posix\nsystem",
        b"posix\npopen",
        b"nt\nsystem",
        b"nt\npopen",
    }

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(config)
        # Get blacklist patterns from config
        self.blacklist_patterns = self.config.get("blacklist_patterns") or []

    def _is_nested_archive_member(self) -> bool:
        """Return True when this scan is running on an extracted archive member."""
        try:
            return int(self.config.get("_archive_depth", 0)) > 0
        except (TypeError, ValueError):
            return False

    @classmethod
    def can_handle(cls, path: str) -> bool:
        """Check if this scanner can handle the given path"""
        if not os.path.isfile(path):
            return False

        if os.path.splitext(path)[1].lower() not in cls.supported_extensions:
            return False

        try:
            from modelaudit.utils.file.detection import detect_file_format, validate_file_type

            file_format = detect_file_format(path)

            # A .bin file can contain arbitrary tensor data. Validation is advisory.
            if not validate_file_type(path):
                logger.warning(f"File type validation failed for .bin file: {path}")
            return file_format == "pytorch_binary"
        except OSError:
            return True
        except Exception:
            return False

    def scan(self, path: str) -> ScanResult:
        """Scan a PyTorch binary file for suspicious patterns"""
        result = self._run_preflight_checks(path, on_unreadable=self._finish_read_failure)
        if not result.success or result.has_errors:
            return result

        file_size = self.get_file_size(path)
        result.metadata["file_size"] = file_size

        # Add file integrity check for compliance
        self.add_file_integrity_check(path, result)

        try:
            self.current_file_path = path

            # Check for suspiciously small files
            if file_size < 100 and not self._is_nested_archive_member():
                result.add_check(
                    name="File Size Validation",
                    passed=False,
                    message=f"Suspiciously small binary file: {file_size} bytes",
                    severity=IssueSeverity.INFO,
                    location=path,
                    details={"file_size": file_size},
                    rule_code="S902",
                )
            else:
                result.add_check(
                    name="File Size Validation",
                    passed=True,
                    message=("Nested binary member size is accepted" if file_size < 100 else "File size is reasonable"),
                    location=path,
                    details={
                        "file_size": file_size,
                        "archive_depth": self.config.get("_archive_depth", 0),
                    },
                    rule_code=None,  # Passing check
                )
            chunk_size = 1024 * 1024
            overlap = self._get_chunk_overlap_size(chunk_size)
            tail = b""
            reported: set[tuple[bytes, int]] = set()
            bytes_scanned = 0
            with open(path, "rb") as file:
                while chunk := file.read(chunk_size):
                    start = bytes_scanned - len(tail)
                    window = BinaryWindow(tail + chunk, file_size, start, path, overlap=len(tail))
                    self._check_for_code_patterns(window, result)
                    if self.blacklist_patterns:
                        self._check_for_blacklist_patterns(window, result)
                    if len(reported) < self.MAX_EXECUTABLE_SIGNATURE_FINDINGS:
                        self._check_for_executable_signatures(window, result, reported)
                    bytes_scanned += len(chunk)
                    tail = chunk[-overlap:] if overlap else b""

            result.bytes_scanned = bytes_scanned

            # Check if file appears to be a valid tensor file
            self._validate_tensor_structure(path, result)

        except OSError as e:
            return self._finish_read_failure(result, path, e)
        except Exception as e:
            result.add_check(
                name="Binary File Scan",
                passed=False,
                message=f"Error scanning binary file: {e!s}",
                severity=IssueSeverity.CRITICAL,
                location=path,
                details={"exception": str(e), "exception_type": type(e).__name__},
            )
            result.finish(success=False)
            return result

        result.finish(success=not result.has_errors)
        return result

    def _get_chunk_overlap_size(self, chunk_size: int) -> int:
        """Return the number of trailing bytes to carry into the next chunk scan."""
        longest_pattern = max(
            [
                self.SHEBANG_CONTEXT_BYTES,
                self.SECURITY_CODE_REGEX_MAX_MATCH_BYTES + 1,
                *(len(pattern) for pattern in BINARY_CODE_PATTERNS),
                *(len(pattern.encode("utf-8")) for pattern in (self.blacklist_patterns or []) if pattern),
                *(len(signature) for signature in EXECUTABLE_SIGNATURES),
            ]
        )
        return max(0, min(chunk_size - 1, longest_pattern - 1))

    def _check_for_code_patterns(self, window: BinaryWindow, result: ScanResult) -> None:
        # Keep the first call and first literal per pattern. A confirmed call
        # takes precedence over a literal at the same offset.
        matches: dict[tuple[bytes, int], IssueSeverity] = {}
        for pattern, regex in self.SECURITY_CODE_REGEX_PATTERNS:
            for match in regex.finditer(window.data):
                if match.end() > window.overlap:
                    matches[pattern, match.start()] = IssueSeverity.WARNING
                    break

        for pattern in BINARY_CODE_PATTERNS:
            call_label = pattern in self.SECURITY_CODE_REGEX_PATTERN_LABELS
            start = window.fresh_start(pattern)
            while (pos := window.data.find(pattern, start)) != -1:
                start = pos + 1
                if call_label and pos:
                    previous = window.data[pos - 1 : pos]
                    if previous.isalnum() or previous == b"_":
                        continue
                high = not call_label and pattern in self.SECURITY_CODE_PATTERNS
                matches.setdefault((pattern, pos), IssueSeverity.WARNING if high else IssueSeverity.INFO)
                break

        for (pattern, pos), severity in matches.items():
            label = pattern.decode("ascii", errors="ignore")
            offset = window.offset + pos
            result.add_check(
                name="Embedded Code Pattern Detection",
                passed=False,
                message=f"Suspicious code pattern found: {label}",
                rule_code="S902",
                severity=severity,
                location=f"{self.current_file_path} (offset: {offset})",
                details={
                    "pattern": label,
                    "offset": offset,
                    "pattern_confidence": "high" if severity == IssueSeverity.WARNING else "context_dependent",
                },
            )

        if not matches and window.offset == 0:
            result.add_check(
                name="Embedded Code Pattern Detection",
                passed=True,
                message="No suspicious code patterns detected",
                location=self.current_file_path,
                rule_code=None,  # Passing check
            )

    def _check_for_blacklist_patterns(self, window: BinaryWindow, result: ScanResult) -> None:
        found_blacklisted = False
        for pattern in self.blacklist_patterns or []:
            pattern_bytes = pattern.encode("utf-8")
            if not pattern_bytes:
                continue

            pos = window.data.find(pattern_bytes, window.fresh_start(pattern_bytes))
            if pos == -1:
                continue
            result.add_check(
                name="Blacklist Pattern Check",
                passed=False,
                message=f"Blacklisted pattern found: {pattern}",
                severity=IssueSeverity.CRITICAL,
                location=f"{self.current_file_path} (offset: {window.offset + pos})",
                rule_code="S1001",
                details={"pattern": pattern, "offset": window.offset + pos},
            )
            found_blacklisted = True

        if not found_blacklisted and window.offset == 0:  # Only record success on first chunk
            result.add_check(
                name="Blacklist Pattern Check",
                passed=True,
                message="No blacklisted patterns found",
                location=self.current_file_path,
                rule_code=None,  # Passing check
            )

    _SHEBANG = re.compile(rb"#!/(?:bin/(?:bash|sh|zsh|dash)|usr/bin/(?:python3?|env|perl|ruby))[\n\r \t]")

    def _valid_executable_signature(self, sig: bytes, window: BinaryWindow, index: int) -> bool:
        if sig == b"#!/":
            return self._SHEBANG.match(window.data, index, index + self.SHEBANG_CONTEXT_BYTES) is not None
        # Only magic bytes inside weights need structural confirmation.
        if window.offset + index == 0:
            return True
        if sig == b"MZ":
            return window.has_pe(index)
        if sig == b"\x7fELF":
            return window.elf_machine(index) is not None

        layout = self.MACHO_HEADER_LAYOUTS.get(sig)
        if layout is None:
            return True
        byte_order, header_size = layout
        header = window.read(index, header_size)
        if len(header) != header_size or not header.startswith(sig):
            return False
        # Skip the CPU subtype between cputype and filetype.
        cpu, kind, count, size = struct.unpack_from("<I4xIII" if byte_order == "little" else ">I4xIII", header, 4)
        remaining = window.file_size - window.offset - index - header_size
        return bool(cpu != 0 and 1 <= kind <= 12 and 1 <= count <= 65_535 and count * 8 <= size <= remaining)

    def _check_for_executable_signatures(
        self,
        window: BinaryWindow,
        result: ScanResult,
        reported: set[tuple[bytes, int]],
    ) -> None:
        from modelaudit.utils.helpers.ml_context import (
            analyze_binary_for_ml_context,
            should_ignore_executable_signature,
        )

        ml_context = None
        effective_size_mb = max(window.file_size / (1024 * 1024), 1.0)
        for sig, description in EXECUTABLE_SIGNATURES.items():
            if sig.startswith(b"#!/") and sig != b"#!/":
                continue

            # Count raw hits for density, including invalid headers. Reconsider
            # carried shebangs when the next chunk provides interpreter context.
            start = 0 if sig == b"#!/" else window.fresh_start(sig)
            total = window.data.count(sig, start)
            if not total:
                continue
            if ml_context is None:
                ml_context = analyze_binary_for_ml_context(window.data, window.file_size)
            pattern_density = total / effective_size_mb
            ignored_count = 0
            for index in window.offsets(sig, start):
                pos = window.offset + index
                if not self._valid_executable_signature(sig, window, index) or should_ignore_executable_signature(
                    sig, pos, ml_context, pattern_density, total
                ):
                    ignored_count += 1
                    continue
                if (sig, pos) in reported:
                    continue
                result.add_check(
                    name="Executable Signature Detection",
                    passed=False,
                    message=f"Executable signature found: {description}",
                    severity=IssueSeverity.CRITICAL,
                    location=f"{self.current_file_path} (offset: {pos})",
                    rule_code="S501",
                    details={
                        "signature": sig.hex(),
                        "description": description,
                        "offset": pos,
                        "total_found": total,
                        "pattern_density_per_mb": round(pattern_density, 1),
                        "ml_context_confidence": ml_context.get("weight_confidence", 0),
                    },
                )
                reported.add((sig, pos))
                if len(reported) >= self.MAX_EXECUTABLE_SIGNATURE_FINDINGS:
                    return

            if ignored_count > 0 and total > 5:
                from modelaudit.utils.helpers.ml_context import get_ml_context_explanation

                explanation = get_ml_context_explanation(ml_context, total)
                result.add_check(
                    name="False Positive Filter",
                    passed=True,
                    message=f"Ignored {ignored_count} likely false positive {description} patterns",
                    severity=IssueSeverity.DEBUG,
                    location=f"{self.current_file_path}",
                    details={
                        "signature": sig.hex(),
                        "ignored_count": ignored_count,
                        "total_found": total,
                        "pattern_density_per_mb": round(pattern_density, 1),
                        "ml_context_explanation": explanation,
                    },
                    why=f"These patterns were likely false positives in ML weight data. {explanation}",
                    rule_code=None,  # Passing check
                )

    def _validate_tensor_structure(self, path: str, result: ScanResult) -> None:
        """Check the leading native double for unusual values, including NaN."""
        try:
            with open(path, "rb") as file:
                header = file.read(32)
            if len(header) < 8:
                result.add_check(
                    name="Tensor File Size Validation",
                    passed=False,
                    message="File too small to be a valid tensor file",
                    severity=IssueSeverity.INFO,
                    location=path,
                    details={"header_size": len(header)},
                    rule_code="S703",
                )
            elif not -1e100 < struct.unpack_from("d", header)[0] < 1e100:
                result.metadata["tensor_validation"] = "unusual_float_values"
        except struct.error as e:
            result.add_check(
                name="Tensor Header Interpretation",
                passed=False,
                message="Error interpreting tensor header",
                severity=IssueSeverity.DEBUG,
                location=path,
                details={"exception": str(e), "exception_type": type(e).__name__},
                rule_code="S703",
            )
        except OSError:
            raise
        except Exception as e:
            result.add_check(
                name="Tensor Structure Validation",
                passed=False,
                message=f"Error validating tensor structure: {e!s}",
                severity=IssueSeverity.DEBUG,
                location=self.current_file_path,
                details={"exception": str(e)},
                rule_code="S703",
            )

    def extract_metadata(self, file_path: str) -> dict[str, Any]:
        """Extract PyTorch binary metadata."""
        metadata = super().extract_metadata(file_path)

        try:
            file_size = self.get_file_size(file_path)
            with open(file_path, "rb") as file:
                header = file.read(min(8192, file_size))

            metadata["detected_format"] = "pytorch_binary"
            if b"PK\x03\x04" in header:
                metadata["detected_format"] = "pytorch_zip"
            elif b"\x93NUMPY" in header:
                metadata["detected_format"] = "numpy_compatible"

            metadata["header_size"] = len(header)
            metadata["has_pytorch_signature"] = metadata["detected_format"] != "pytorch_binary" or b"torch" in header
            count = header.count(b"tensor") + header.count(b"Tensor")
            if count:
                metadata["estimated_tensors"] = count
        except Exception as e:
            metadata["extraction_error"] = str(e)

        return metadata
