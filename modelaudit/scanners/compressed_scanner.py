"""Scanner for standalone compressed wrapper artifacts (.gz, .bz2, .xz, .lz4, .zlib)."""

from __future__ import annotations

import bz2
import importlib
import lzma
import os
import tempfile
import zlib
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from functools import partial
from itertools import chain
from pathlib import Path
from typing import IO, Any, ClassVar, Literal

from .. import core
from .._package_budget import package_work_scope
from ..scanner_registry_metadata import TEKKEN_V7_FILENAMES
from ..scanner_results import INCONCLUSIVE_SCAN_OUTCOME, mark_inconclusive_scan_result
from ..utils.file._compression import COMPRESSED_WRAPPER_NAME_CONFIG_KEY, compressed_wrapper_name, is_zlib_header
from ..utils.file.detection import (
    _is_malformed_sentencepiece_model_proto_candidate_file,
    is_sentencepiece_model_proto_file,
)
from ..utils.file.handlers import private_scan_directory
from ..utils.tokenizer_audit import tokenizer_audit_scope
from ._archive_config import archive_member_config, get_archive_depth
from ._archive_locations import rewrite_extracted_member
from ._archive_outcomes import member_scan_incomplete
from .archive_dispatch import _merge_composed_scan_result
from .archive_member_security import scan_archive_member_for_known_risks
from .base import BaseScanner, Check, Issue, IssueSeverity, ScanResult

ALLOW_SAFETENSORS_NONMEMBER_TRAILING_CONFIG_KEY = "_compressed_allow_safetensors_nonmember_trailing"
COMPRESSED_SOURCE_SIZE_LIMIT_CONFIG_KEY = "_compressed_source_size_limit"
ALLOW_ZERO_PADDING_TRAILING_CONFIG_KEY = "_compressed_allow_zero_padding_trailing"
COMPRESSED_PREFIX_OWNERSHIP_CONFIG_KEY = "_compressed_prefix_ownership"
PRESERVE_LIMITED_PREFIX_PAYLOAD_CONFIG_KEY = "_compressed_preserve_limited_prefix_payload"
DEFAULT_MAX_ZERO_PADDING_BYTES = 10 * 1024 * 1024
CompressedPrefixOwnership = Literal["complete", "scan_limit", "incomplete", "inconclusive"]


class _DecompressionLimitExceeded(ValueError):
    """Raised when decompression policies are exceeded."""


class _CompressedMemberLimitExceeded(_DecompressionLimitExceeded):
    """Raised when concatenated-member fan-out exceeds the scan budget."""


class _CompressedPaddingLimitExceeded(_DecompressionLimitExceeded):
    """Raised when accepted wrapper padding exceeds the bounded scan budget."""


class _CorruptStreamError(ValueError):
    """Raised when compressed streams cannot be decoded safely."""


class _MissingOptionalDependencyError(ImportError):
    """Raised when an optional dependency is unavailable."""


class _BoundedCompressedSource:
    """Expose at most one trusted compressed prefix from a larger artifact."""

    def __init__(self, source: Any, size_limit: int, max_zero_padding_bytes: int = DEFAULT_MAX_ZERO_PADDING_BYTES):
        self._source = source
        self._remaining = size_limit
        self.max_zero_padding_bytes = max_zero_padding_bytes
        self.accepted_zero_padding_bytes = 0

    def read(self, size: int = -1) -> bytes:
        if self._remaining <= 0:
            return b""
        bounded_size = self._remaining if size < 0 else min(size, self._remaining)
        data = self._source.read(bounded_size)
        self._remaining -= len(data)
        return data


_DecoderErrors = tuple[type[BaseException], ...]


class _Lz4ChunkDecoder:
    """Adapt the legacy LZ4 chunk API to the same bounded member reader as other codecs."""

    def __init__(self, create: Callable[[], Any], decode: Callable[..., Any]):
        self._decode = decode
        self._context = create()
        self._partial = b""
        self.eof = False
        self.needs_input = True
        self.unconsumed_tail = b""

    def decompress(self, data: bytes, *, max_length: int) -> bytes:
        data = self._partial + data
        output, consumed, self.eof = self._decode(self._context, data, max_length=max_length)
        if not isinstance(consumed, int) or not 0 <= consumed <= len(data):
            raise _CorruptStreamError("Invalid lz4 stream: decompressor reported invalid consumed byte count")

        # An incomplete frame header needs more input before retrying the same bytes.
        stalled = not (self.eof or consumed or output)
        self._partial = data if stalled else b""
        self.unconsumed_tail = b"" if stalled else data[consumed:]
        self.needs_input = len(output) < max_length
        return output


@dataclass
class _Payload:
    paths: list[str]
    decompressed_bytes: int
    compressed_size: int
    failure: _DecompressionLimitExceeded | _CorruptStreamError | None = None


class _DecompressedOutputSink:
    """Write the aggregate and current member inside a private scan directory."""

    def __init__(self, files: ExitStack, directory: str, suffix: str, max_members: int):
        self.directory = directory
        self.suffix = suffix
        self.max_members = max_members
        self.aggregate_file = files.enter_context(self._new_file())
        self.paths = [self.aggregate_file.name]
        self.current_member_file = self._open_member()
        files.callback(lambda: self.current_member_file.close())

    def _new_file(self) -> IO[bytes]:
        return tempfile.NamedTemporaryFile(dir=self.directory, suffix=self.suffix, delete=False)

    def write(self, output: bytes) -> int:
        self.aggregate_file.write(output)
        return self.current_member_file.write(output)

    def _open_member(self) -> IO[bytes]:
        # The first path is the aggregate, so the next member number equals len(paths).
        if len(self.paths) > self.max_members:
            raise _CompressedMemberLimitExceeded(
                f"Compressed member count exceeded limit ({len(self.paths)} > {self.max_members})",
            )
        member = self._new_file()
        self.paths.append(member.name)
        return member

    def start_new_member(self) -> None:
        self.current_member_file.close()
        self.current_member_file = self._open_member()


class CompressedScanner(BaseScanner):
    """Safely decompress standalone wrappers and scan the resulting payload."""

    name = "compressed"
    description = "Scans standalone compressed wrappers and routes inner payloads to existing scanners"
    supported_extensions: ClassVar[list[str]] = [".gz", ".bz2", ".xz", ".lz4", ".zlib"]

    _EXTENSION_TO_CODEC: ClassVar[dict[str, str]] = {
        ".gz": "gzip",
        ".bz2": "bzip2",
        ".xz": "xz",
        ".lz4": "lz4",
        ".zlib": "zlib",
    }

    _CODEC_MAGIC_PREFIXES: ClassVar[dict[str, bytes]] = {
        "gzip": b"\x1f\x8b",
        "bzip2": b"BZh",
        "xz": b"\xfd7zXZ\x00",
        "lz4": b"\x04\x22\x4d\x18",
    }

    DEFAULT_MAX_DECOMPRESSED_BYTES: ClassVar[int] = 512 * 1024 * 1024
    DEFAULT_MAX_DECOMPRESSION_RATIO: ClassVar[float] = 250.0
    DEFAULT_MAX_DEPTH: ClassVar[int] = 3
    DEFAULT_MAX_MEMBERS: ClassVar[int] = 1000
    DEFAULT_CHUNK_SIZE: ClassVar[int] = 64 * 1024
    _MAX_CODEC_TRAILER_BYTES: ClassVar[int] = 16
    MAX_PYTHON_PAYLOAD_ANALYSIS_BYTES: ClassVar[int] = 10 * 1024 * 1024
    _DEPTH_LIMIT_INCONCLUSIVE_REASON: ClassVar[str] = "compressed_depth_limit_exceeded"
    _MEMBER_LIMIT_INCONCLUSIVE_REASON: ClassVar[str] = "compressed_member_limit_exceeded"
    _DECOMPRESSION_LIMIT_INCONCLUSIVE_REASON: ClassVar[str] = "compressed_decompression_limit_exceeded"
    _PADDING_LIMIT_INCONCLUSIVE_REASON: ClassVar[str] = "compressed_padding_limit_exceeded"
    _OPTIONAL_DEPENDENCY_INCONCLUSIVE_REASON: ClassVar[str] = "compressed_optional_dependency_unavailable"
    _STREAM_DECODE_INCONCLUSIVE_REASON: ClassVar[str] = "compressed_stream_decode_failed"
    _PYTHON_PAYLOAD_INCONCLUSIVE_REASON: ClassVar[str] = "compressed_python_payload_analysis_incomplete"
    _EXECUTABLE_PAYLOAD_INCONCLUSIVE_REASON: ClassVar[str] = "compressed_executable_payload_analysis_incomplete"

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(config)
        self.max_decompressed_bytes = int(
            self.config.get("compressed_max_decompressed_bytes", self.DEFAULT_MAX_DECOMPRESSED_BYTES),
        )
        self.max_decompression_ratio = float(
            self.config.get("compressed_max_decompression_ratio", self.DEFAULT_MAX_DECOMPRESSION_RATIO),
        )
        self.max_depth = int(self.config.get("compressed_max_depth", self.DEFAULT_MAX_DEPTH))
        self.max_members = self._normalize_positive_int_config(
            self.config.get("compressed_max_members"),
            self.DEFAULT_MAX_MEMBERS,
        )
        self.chunk_size = int(self.config.get("compressed_chunk_size", self.DEFAULT_CHUNK_SIZE))
        self.max_zero_padding_bytes = self._normalize_positive_int_config(
            self.config.get("compressed_max_zero_padding_bytes"),
            DEFAULT_MAX_ZERO_PADDING_BYTES,
        )
        self.source_size_limit = self._normalize_optional_positive_int(
            self.config.get(COMPRESSED_SOURCE_SIZE_LIMIT_CONFIG_KEY),
        )

    @staticmethod
    def _normalize_optional_positive_int(value: Any) -> int | None:
        if value is None:
            return None
        try:
            normalized = int(value)
        except (TypeError, ValueError):
            return None
        return normalized if normalized > 0 else None

    def _source_size(self, path: str) -> int:
        file_size = self.get_file_size(path)
        return min(file_size, self.source_size_limit) if self.source_size_limit is not None else file_size

    def _projected_compressed_payload_size(self, path: str, source_size: int) -> int:
        """Exclude proven user-block padding without trimming a valid codec trailer."""
        if not self.config.get(ALLOW_ZERO_PADDING_TRAILING_CONFIG_KEY):
            return source_size
        trailing_zeros = 0
        remaining = source_size
        with open(path, "rb") as handle:
            while remaining > 0:
                padding_probe_remaining = (
                    self.max_zero_padding_bytes + self._MAX_CODEC_TRAILER_BYTES - trailing_zeros + 1
                )
                read_size = min(self.chunk_size, remaining, padding_probe_remaining)
                remaining -= read_size
                handle.seek(remaining)
                chunk = handle.read(read_size)
                stripped = chunk.rstrip(b"\x00")
                trailing_zeros += len(chunk) - len(stripped)
                if max(trailing_zeros - self._MAX_CODEC_TRAILER_BYTES, 0) > self.max_zero_padding_bytes:
                    if self.config.get(PRESERVE_LIMITED_PREFIX_PAYLOAD_CONFIG_KEY):
                        return source_size
                    raise _CompressedPaddingLimitExceeded(
                        "Compressed zero padding exceeded limit "
                        f"({max(trailing_zeros - self._MAX_CODEC_TRAILER_BYTES, 0)} > "
                        f"{self.max_zero_padding_bytes})",
                    )
                if stripped:
                    break
        removable_padding = max(trailing_zeros - self._MAX_CODEC_TRAILER_BYTES, 0)
        return max(source_size - removable_padding, 1)

    def _source_size_limit_exceeded(self, source_size: int) -> bool:
        return bool(self.max_file_read_size and self.max_file_read_size > 0 and source_size > self.max_file_read_size)

    def _record_source_size_limit_failure(self, result: ScanResult, path: str, source_size: int) -> None:
        mark_inconclusive_scan_result(result, "max_file_read_size_exceeded")
        result.metadata["file_size"] = self.get_file_size(path)
        if self.source_size_limit is not None:
            result.metadata["compressed_source_size_limit"] = source_size
        result.add_check(
            name="File Size Limit",
            passed=False,
            message=f"Compressed source too large: {source_size} bytes (max: {self.max_file_read_size})",
            severity=IssueSeverity.INFO,
            location=path,
            details={
                "file_size": source_size,
                "max_file_read_size": self.max_file_read_size,
                "analysis_incomplete": True,
                "scan_outcome_reason": "max_file_read_size_exceeded",
            },
        )

    @staticmethod
    def _accept_zero_padding(pending: bytes, source: Any, chunk_size: int) -> bool:
        """Consume a bounded all-zero trailer after a complete compressed stream."""
        if not pending or any(pending):
            return False
        padding_bytes = len(pending)
        max_padding_bytes = int(getattr(source, "max_zero_padding_bytes", DEFAULT_MAX_ZERO_PADDING_BYTES))
        if padding_bytes > max_padding_bytes:
            raise _CompressedPaddingLimitExceeded(
                f"Compressed zero padding exceeded limit ({padding_bytes} > {max_padding_bytes})",
            )
        while True:
            chunk = source.read(min(chunk_size, max_padding_bytes - padding_bytes + 1))
            if not chunk:
                break
            if any(chunk):
                raise _CorruptStreamError("Invalid compressed stream: nonzero bytes follow zero padding")
            padding_bytes += len(chunk)
            if padding_bytes > max_padding_bytes:
                raise _CompressedPaddingLimitExceeded(
                    f"Compressed zero padding exceeded limit ({padding_bytes} > {max_padding_bytes})",
                )
        if hasattr(source, "accepted_zero_padding_bytes"):
            source.accepted_zero_padding_bytes += padding_bytes
        return True

    @classmethod
    def _expected_codec_for_path(cls, path: str) -> str | None:
        extension = Path(path).suffix.lower()
        return cls._EXTENSION_TO_CODEC.get(extension)

    @classmethod
    def _detect_codec_from_header(cls, header: bytes) -> str | None:
        for codec, magic in cls._CODEC_MAGIC_PREFIXES.items():
            if header.startswith(magic):
                return codec
        return "zlib" if is_zlib_header(header[:2]) else None

    @classmethod
    def can_handle(cls, path: str) -> bool:
        if not os.path.isfile(path):
            return False

        try:
            with open(path, "rb") as handle:
                header = handle.read(8)
        except OSError:
            return False

        detected_codec = cls._detect_codec_from_header(header)
        expected_codec = cls._expected_codec_for_path(path)
        if expected_codec is None:
            return detected_codec is not None
        return detected_codec == expected_codec

    @classmethod
    def _derive_inner_suffix(cls, path: str) -> str:
        wrapper = Path(path)
        if cls._expected_codec_for_path(path) is None:
            return wrapper.suffix or ".bin"
        if wrapper.stem.lower() in {"tokenizer", "spiece", "sentencepiece"}:
            return ""
        return Path(wrapper.stem).suffix or ".bin"

    @staticmethod
    def _is_sentencepiece_candidate(path: str) -> bool:
        return is_sentencepiece_model_proto_file(path) or _is_malformed_sentencepiece_model_proto_candidate_file(path)

    @classmethod
    def _route_tokenizer_extensionless_or_bin(cls, wrapper_path: str, temp_paths: list[str]) -> list[str]:
        if cls._derive_inner_suffix(wrapper_path):
            return temp_paths
        # These extensionless files are in our own private directory.
        for i, path in enumerate(temp_paths):
            if not cls._is_sentencepiece_candidate(path):
                os.replace(path, path + ".bin")
                temp_paths[i] = path + ".bin"
        return temp_paths

    @staticmethod
    def _write_decompressed_output_with_limits(
        output: bytes,
        destination: Any,
        total_out: int,
        max_decompressed_bytes: int,
        max_ratio: float,
        compressed_size: int,
    ) -> int:
        if not output:
            return total_out

        total_out += len(output)
        if total_out > max_decompressed_bytes:
            raise _DecompressionLimitExceeded(
                f"Decompressed size exceeded limit ({total_out} > {max_decompressed_bytes})",
            )
        if compressed_size > 0 and (total_out / compressed_size) > max_ratio:
            raise _DecompressionLimitExceeded(
                f"Decompression ratio exceeded limit ({total_out / compressed_size:.1f}x > {max_ratio:.1f}x)",
            )

        destination.write(output)
        return total_out

    @staticmethod
    def _probe_limit(total_out: int, max_decompressed_bytes: int, chunk_size: int) -> int:
        return max(1, min(max_decompressed_bytes - total_out + 1, chunk_size))

    @staticmethod
    def _read_concatenated_stream_with_limits(
        source: Any,
        destination: Any,
        decompressor_factory: Callable[[], Any],
        error_types: _DecoderErrors | Callable[[], _DecoderErrors],
        codec: str,
        max_decompressed_bytes: int,
        max_ratio: float,
        compressed_size: int,
        chunk_size: int,
        on_new_member: Callable[[], None] | None = None,
        allow_nonmember_trailing: bool = False,
        allow_zero_padding_trailing: bool = False,
    ) -> int:
        """Drain bounded output, starting a fresh decoder at each member boundary."""
        decompressor = decompressor_factory()
        if callable(error_types):
            error_types = error_types()
        total_out = 0
        pending = b""
        accepted_zero_padding = False

        def write(output: bytes) -> None:
            nonlocal total_out
            total_out = CompressedScanner._write_decompressed_output_with_limits(
                output, destination, total_out, max_decompressed_bytes, max_ratio, compressed_size
            )

        while True:
            # BZ2, XZ and LZ4 can keep output buffered after consuming all input.
            at_eof = getattr(decompressor, "eof", False)
            if not pending and (at_eof or getattr(decompressor, "needs_input", True)):
                pending = source.read(chunk_size)
                if not pending:
                    break

            if at_eof:
                if allow_zero_padding_trailing and CompressedScanner._accept_zero_padding(pending, source, chunk_size):
                    accepted_zero_padding = True
                    break
                if allow_nonmember_trailing and codec == "gzip":
                    break
                if on_new_member is not None:
                    on_new_member()
                decompressor = decompressor_factory()

            limit = CompressedScanner._probe_limit(total_out, max_decompressed_bytes, chunk_size)
            try:
                output = decompressor.decompress(pending, max_length=limit)
            except error_types as exc:
                raise _CorruptStreamError(f"Invalid {codec} stream: {exc}") from exc
            write(output)
            # At EOF zlib can return the same bytes in both tails. Feeding these
            # back to the exhausted decoder would never advance to the next member.
            pending = getattr(decompressor, "unconsumed_tail", b"") or getattr(decompressor, "unused_data", None) or b""

        if codec == "zlib":
            try:
                final = decompressor.flush(
                    CompressedScanner._probe_limit(total_out, max_decompressed_bytes, chunk_size)
                )
            except zlib.error as exc:
                raise _CorruptStreamError(f"Invalid zlib stream flush: {exc}") from exc
            write(final)
            if decompressor.unused_data and not accepted_zero_padding:
                raise _CorruptStreamError("Invalid zlib stream: unexpected trailing bytes after compressed payload")

        if not getattr(decompressor, "eof", False):
            raise _CorruptStreamError(f"Invalid {codec} stream: missing end-of-stream marker")
        return total_out

    def _stream_reader(self, codec: str, *, allow_nonmember_trailing: bool = False) -> Callable[..., int]:
        """Bind codec-specific decoding to the common bounded reader."""
        factory: Callable[[], Any]
        errors: _DecoderErrors
        if codec == "gzip":
            factory, errors = partial(zlib.decompressobj, 16 + zlib.MAX_WBITS), (zlib.error,)
        elif codec == "zlib":
            factory, errors = zlib.decompressobj, (zlib.error,)
        elif codec == "xz":
            factory, errors = lzma.LZMADecompressor, (lzma.LZMAError, EOFError)
        elif codec == "bzip2":
            factory, errors = bz2.BZ2Decompressor, (OSError, EOFError)
        elif codec == "lz4":
            lz4_frame = self._get_lz4_frame_module()
            return partial(self._read_lz4_stream_with_limits, lz4_frame=lz4_frame)
        else:
            raise _CorruptStreamError(f"Unsupported compression codec: {codec}")
        return partial(
            CompressedScanner._read_concatenated_stream_with_limits,
            codec=codec,
            decompressor_factory=factory,
            error_types=errors,
            allow_nonmember_trailing=allow_nonmember_trailing,
        )

    @staticmethod
    def _get_lz4_frame_module() -> Any:
        try:
            return importlib.import_module("lz4.frame")
        except Exception as exc:
            raise _MissingOptionalDependencyError("Optional dependency 'lz4' is not installed") from exc

    @staticmethod
    def _lz4_error_types(lz4_frame: Any) -> _DecoderErrors:
        error_types: list[type[BaseException]] = [OSError, EOFError, RuntimeError]
        frame_error = getattr(lz4_frame, "LZ4FrameError", None)
        if isinstance(frame_error, type) and issubclass(frame_error, BaseException):
            error_types.append(frame_error)
        return tuple(error_types)

    @staticmethod
    def _read_lz4_stream_with_limits(
        source: Any,
        destination: Any,
        lz4_frame: Any,
        max_decompressed_bytes: int,
        max_ratio: float,
        compressed_size: int,
        chunk_size: int,
        on_new_member: Callable[[], None] | None = None,
        allow_zero_padding_trailing: bool = False,
    ) -> int:
        errors: _DecoderErrors | Callable[[], _DecoderErrors]
        try:
            decompressor_factory = lz4_frame.LZ4FrameDecompressor
        except AttributeError:
            create = getattr(lz4_frame, "create_decompression_context", None)
            decode = getattr(lz4_frame, "decompress_chunk", None)
            if not callable(create) or not callable(decode):
                raise _CorruptStreamError(
                    "Invalid lz4 stream: lz4.frame lacks supported incremental decompression APIs"
                ) from None
            decompressor_factory = partial(_Lz4ChunkDecoder, create, decode)
            # Legacy modules can register their error type when creating the first context.
            errors = partial(CompressedScanner._lz4_error_types, lz4_frame)
        else:
            errors = CompressedScanner._lz4_error_types(lz4_frame)
        return CompressedScanner._read_concatenated_stream_with_limits(
            source=source,
            destination=destination,
            decompressor_factory=decompressor_factory,
            error_types=errors,
            codec="lz4",
            max_decompressed_bytes=max_decompressed_bytes,
            max_ratio=max_ratio,
            compressed_size=compressed_size,
            chunk_size=chunk_size,
            on_new_member=on_new_member,
            allow_zero_padding_trailing=allow_zero_padding_trailing,
        )

    @contextmanager
    def _decompressed_payload(
        self,
        path: str,
        codec: str,
        *,
        source_size_override: int | None = None,
    ) -> Iterator[_Payload]:
        """Close writers before scanning, then discard all outputs, even partial or renamed files."""
        source_size = source_size_override if source_size_override is not None else self._source_size(path)
        projected_size = self._projected_compressed_payload_size(path, source_size)
        suffix = self._derive_inner_suffix(path)
        with private_scan_directory() as directory:
            outputs = None
            try:
                with ExitStack() as files:
                    outputs = _DecompressedOutputSink(files, directory, suffix, self.max_members)
                    allow_zero_padding = bool(self.config.get(ALLOW_ZERO_PADDING_TRAILING_CONFIG_KEY))
                    with open(path, "rb") as raw_source:
                        source = _BoundedCompressedSource(raw_source, source_size, self.max_zero_padding_bytes)
                        # Pin the source before resolving a deferred policy or loading a codec.
                        reader = self._stream_reader(
                            codec,
                            allow_nonmember_trailing=codec == "gzip"
                            and bool(self.config.get(ALLOW_SAFETENSORS_NONMEMBER_TRAILING_CONFIG_KEY)),
                        )
                        total_out = reader(
                            source=source,
                            destination=outputs,
                            max_decompressed_bytes=self.max_decompressed_bytes,
                            max_ratio=self.max_decompression_ratio,
                            compressed_size=projected_size,
                            chunk_size=self.chunk_size,
                            on_new_member=outputs.start_new_member,
                            allow_zero_padding_trailing=allow_zero_padding,
                        )
            except (_DecompressionLimitExceeded, _CorruptStreamError) as exc:
                if outputs is None or not self.config.get(PRESERVE_LIMITED_PREFIX_PAYLOAD_CONFIG_KEY):
                    raise
                retained = os.path.getsize(outputs.paths[0])
                if not retained:
                    raise
                payload = _Payload(outputs.paths, retained, max(projected_size, 1), exc.with_traceback(None))
            else:
                compressed_size = source_size - source.accepted_zero_padding_bytes
                if compressed_size <= 0:
                    raise _CorruptStreamError("Invalid compressed stream: payload contains only zero padding")
                ratio = total_out / compressed_size
                if ratio > self.max_decompression_ratio:
                    raise _DecompressionLimitExceeded(
                        f"Decompression ratio exceeded limit ({ratio:.1f}x > {self.max_decompression_ratio:.1f}x)",
                    )
                payload = _Payload(outputs.paths, total_out, compressed_size)
            yield payload

    @staticmethod
    def _rewrite_inner_locations(inner_result: ScanResult, temp_path: str, provenance: str) -> None:
        findings: Iterator[Issue | Check] = chain(inner_result.issues, inner_result.checks)
        for finding in findings:
            rewrite_extracted_member(finding, temp_path, provenance, preserve_non_delimited_suffix=False)
            if finding.details:
                finding.details["compressed_wrapper"] = provenance
            else:
                finding.details = {"compressed_wrapper": provenance}

    @staticmethod
    def _is_transport_fragment_member(inner_result: ScanResult, member_result: ScanResult) -> bool:
        """Return whether a member rescan only proves transport fragmentation."""
        return (
            inner_result.success is True
            and member_result.success is False
            and member_result.scanner_name == inner_result.scanner_name
            and member_result.metadata.get("scan_outcome") == INCONCLUSIVE_SCAN_OUTCOME
            and not any(issue.severity == IssueSeverity.CRITICAL for issue in member_result.issues)
        )

    def _scan_decompressed_payload_security(
        self,
        *,
        path: str,
        security_name: str,
        display_name: str,
        provenance: str,
        temp_path: str,
        member_temp_paths: list[str],
        decompressed_bytes: int,
        inner_owns_executable_content: bool,
        sniff_python_source: bool,
        result: ScanResult,
    ) -> None:
        # Inspect the complete payload first. Only retry Python analysis per
        # member when the aggregate could not be analyzed within its budget.
        analyze_python = True
        for index, current in enumerate(chain((temp_path,), member_temp_paths)):
            aggregate = index == 0
            first_issue, first_check = len(result.issues), len(result.checks)
            scan_archive_member_for_known_risks(
                archive_kind="compressed",
                archive_path=path,
                member_name=display_name,
                analysis_name=security_name,
                tmp_path=current,
                total_size=decompressed_bytes if aggregate else self.get_file_size(current),
                result=result,
                max_python_analysis_bytes=self.MAX_PYTHON_PAYLOAD_ANALYSIS_BYTES,
                python_analysis_incomplete_reason=self._PYTHON_PAYLOAD_INCONCLUSIVE_REASON,
                executable_analysis_incomplete_reason=self._EXECUTABLE_PAYLOAD_INCONCLUSIVE_REASON,
                analyze_python_source=analyze_python,
                analyze_executable_content=not (aggregate and inner_owns_executable_content),
                sniff_python_source=sniff_python_source,
            )
            location = provenance if aggregate else f"{provenance}#member-{index}"
            # Reading the new issues can finish populating the matching checks.
            for issue in result.issues[first_issue:]:
                issue.location = location
                issue.details["compressed_wrapper"] = location
            checks = result.checks[first_check:]
            for check in checks:
                check.location = location
                check.details["compressed_wrapper"] = location

            if aggregate:
                if len(member_temp_paths) <= 1:
                    return
                reasons = result.metadata.get("scan_outcome_reasons")
                analyze_python = isinstance(reasons, list) and self._PYTHON_PAYLOAD_INCONCLUSIVE_REASON in reasons
            if not analyze_python and any(check.name == "Executable Archive Member Detection" for check in checks):
                return

    @classmethod
    def _tokenizer_filename(cls, path: str, name: str, binary_format: str | None) -> str | None:
        if name == "tokenizer.json" or name in TEKKEN_V7_FILENAMES:
            if binary_format is not None:
                # A protocol-0 pickle can look like plain text. Reserve canonical
                # JSON routing (including mixed model formats) for object candidates.
                with open(path, "rb") as source:
                    prefix = source.read(1024).removeprefix(b"\xef\xbb\xbf").lstrip()
                if prefix and not prefix.startswith(b"{"):
                    return None
            return name
        if name.endswith(".vocab") and binary_format in {"unknown", "pytorch_binary"}:
            return "spiece.vocab"
        if (
            name.endswith((".model", ".proto")) or name in {"tokenizer", "sentencepiece", "spiece"}
        ) and cls._is_sentencepiece_candidate(path):
            return "tokenizer" + Path(name).suffix
        return None

    @classmethod
    def _scan_decompressed_file(cls, path: str, name: str, config: dict[str, Any]) -> ScanResult:
        binary = path.endswith(".bin")
        if not binary and name.lower() != "tokenizer.json" and name.lower() not in TEKKEN_V7_FILENAMES:
            return core.scan_file(path, {**config, COMPRESSED_WRAPPER_NAME_CONFIG_KEY: {path: name}})

        # Keep companion lookup private and avoid a predictable self-reference.
        with tempfile.TemporaryDirectory(dir=os.path.dirname(path)) as directory:
            local = os.path.join(directory, os.path.basename(path))
            os.replace(path, local)
            try:
                binary_format = core.detect_file_format(local) if binary else None
                filename = cls._tokenizer_filename(local, name.lower(), binary_format)
                primary = None
                if filename is None or binary_format == "pytorch_binary":
                    primary = core.scan_file(local, {**config, COMPRESSED_WRAPPER_NAME_CONFIG_KEY: {local: name}})
                    cls._rewrite_inner_locations(primary, local, path)
                    if filename is None:
                        return primary

                named_path = os.path.join(directory, filename)
                os.replace(local, named_path)
                local = named_path
                result = core.scan_file(local, config)
                cls._rewrite_inner_locations(result, local, path)
                if primary is not None:
                    _merge_composed_scan_result(result, primary)
                return result
            finally:
                os.replace(local, path)

    def _merge_decompressed_payload_results(
        self,
        *,
        path: str,
        temp_path: str,
        member_temp_paths: list[str],
        decompressed_bytes: int,
        depth: int,
        result: ScanResult,
    ) -> None:
        """Route bounded decompressed output and merge every reachable finding."""
        # Keep the staged name for routing and security checks, even if extraction changed the suffix.
        wrapper_name = compressed_wrapper_name(path, self.config)
        wrapper = Path(wrapper_name)
        logical = Path(self.config.get("_archive_member_names", {}).get(wrapper_name, wrapper_name))
        if self._expected_codec_for_path(wrapper_name):
            security_name = wrapper.stem
            display_name = inner_display = logical.stem
        else:
            security_name = wrapper.name
            display_name = logical.name
            inner_display = f"{display_name}.inner"

        nested_config = archive_member_config(self.config, security_name, display_name, depth)
        nested_config.pop(COMPRESSED_WRAPPER_NAME_CONFIG_KEY, None)
        nested_config.pop(ALLOW_SAFETENSORS_NONMEMBER_TRAILING_CONFIG_KEY, None)
        nested_config.pop(ALLOW_ZERO_PADDING_TRAILING_CONFIG_KEY, None)
        nested_config.pop(COMPRESSED_SOURCE_SIZE_LIMIT_CONFIG_KEY, None)
        nested_config.pop(COMPRESSED_PREFIX_OWNERSHIP_CONFIG_KEY, None)
        nested_config.pop(PRESERVE_LIMITED_PREFIX_PAYLOAD_CONFIG_KEY, None)
        nested_config["_compressed_depth"] = depth + 1
        inner_result = self._scan_decompressed_file(temp_path, security_name, nested_config)

        provenance = f"{path} -> {inner_display}"
        self._rewrite_inner_locations(inner_result, temp_path, provenance)
        self._scan_decompressed_payload_security(
            path=path,
            security_name=security_name,
            display_name=display_name,
            provenance=provenance,
            temp_path=temp_path,
            member_temp_paths=member_temp_paths,
            decompressed_bytes=decompressed_bytes,
            inner_owns_executable_content=(
                len(member_temp_paths) == 1 and inner_result.scanner_name == "llamafile" and inner_result.success
            ),
            sniff_python_source=bool(self.config.get(ALLOW_SAFETENSORS_NONMEMBER_TRAILING_CONFIG_KEY))
            or (wrapper_name != path and Path(path).suffix in {"", ".bin"}),
            result=result,
        )

        result.add_check(
            name="Compressed Wrapper Inner Scanner Routing",
            passed=True,
            message=f"Routed decompressed payload to scanner: {inner_result.scanner_name}",
            location=path,
            details={"inner_scanner": inner_result.scanner_name, "provenance": provenance},
        )

        result.merge_member_result(inner_result, inner_display)
        if len(member_temp_paths) > 1:
            for member_index, member_temp_path in enumerate(member_temp_paths, start=1):
                member_result = self._scan_decompressed_file(member_temp_path, security_name, nested_config)
                if self._is_transport_fragment_member(inner_result, member_result):
                    continue
                member_provenance = f"{provenance}#member-{member_index}"
                member_identity = f"{inner_display}#member-{member_index}"
                self._rewrite_inner_locations(member_result, member_temp_path, member_provenance)
                result.add_check(
                    name="Compressed Wrapper Member Scanner Routing",
                    passed=True,
                    message=f"Routed decompressed member {member_index} to scanner: {member_result.scanner_name}",
                    location=path,
                    details={
                        "inner_scanner": member_result.scanner_name,
                        "member_index": member_index,
                        "provenance": member_provenance,
                    },
                )
                result.merge_member_result(member_result, member_identity)

    def _record_decode_failure(
        self,
        result: ScanResult,
        path: str,
        codec: str,
        exc: _DecompressionLimitExceeded | _CorruptStreamError | _MissingOptionalDependencyError,
    ) -> None:
        """Keep decoding failures distinct while marking partial results inconclusive."""
        severity = IssueSeverity.INFO
        details: dict[str, Any] = {"codec": codec}
        if isinstance(exc, _MissingOptionalDependencyError):
            name, reason = "Optional Dependency", self._OPTIONAL_DEPENDENCY_INCONCLUSIVE_REASON
            details["missing_dependency"] = "lz4"
        elif isinstance(exc, _CorruptStreamError):
            name, reason = "Stream Decode", self._STREAM_DECODE_INCONCLUSIVE_REASON
            if not self.config.get(COMPRESSED_PREFIX_OWNERSHIP_CONFIG_KEY):
                severity = IssueSeverity.WARNING
        elif isinstance(exc, _CompressedPaddingLimitExceeded):
            name, reason = "Padding Limit", self._PADDING_LIMIT_INCONCLUSIVE_REASON
            details["max_zero_padding_bytes"] = self.max_zero_padding_bytes
        else:
            name = "Decompression Limits"
            details.update(
                max_decompressed_bytes=self.max_decompressed_bytes,
                max_decompression_ratio=self.max_decompression_ratio,
                max_compressed_members=self.max_members,
            )
            if isinstance(exc, _CompressedMemberLimitExceeded):
                reason = self._MEMBER_LIMIT_INCONCLUSIVE_REASON
            else:
                reason = self._DECOMPRESSION_LIMIT_INCONCLUSIVE_REASON
                severity = IssueSeverity.WARNING
        mark_inconclusive_scan_result(result, reason)
        result.add_check(
            name=f"Compressed Wrapper {name}",
            passed=False,
            message=f"{exc}; analysis incomplete",
            severity=severity,
            location=path,
            details={**details, "analysis_incomplete": True, "scan_outcome_reason": reason},
        )

    @tokenizer_audit_scope()
    @package_work_scope()
    def scan(self, path: str) -> ScanResult:
        result = self._check_path(path)
        if not result.success or result.has_errors:
            return result

        source_size = self._source_size(path)
        source_size_limited = self._source_size_limit_exceeded(source_size)
        preserve_limited_prefix = bool(self.config.get(PRESERVE_LIMITED_PREFIX_PAYLOAD_CONFIG_KEY))
        if source_size_limited and not preserve_limited_prefix:
            self._record_source_size_limit_failure(result, path, source_size)
            result.finish(success=False)
            return result
        scan_source_size = min(source_size, int(self.max_file_read_size)) if source_size_limited else source_size

        result.metadata["file_size"] = self.get_file_size(path)
        if self.source_size_limit is None:
            self.add_file_integrity_check(path, result)
        else:
            result.metadata["compressed_source_size_limit"] = source_size

        archive_depth = get_archive_depth(self.config)
        depth = max(int(self.config.get("_compressed_depth", 0)), archive_depth)
        if depth >= self.max_depth:
            mark_inconclusive_scan_result(result, self._DEPTH_LIMIT_INCONCLUSIVE_REASON)
            result.add_check(
                name="Compressed Wrapper Depth Limit",
                passed=False,
                message=f"Maximum compressed-wrapper nesting depth ({self.max_depth}) exceeded; analysis incomplete",
                severity=IssueSeverity.WARNING,
                location=path,
                details={
                    "depth": depth,
                    "max_depth": self.max_depth,
                    "analysis_incomplete": True,
                    "scan_outcome_reason": self._DEPTH_LIMIT_INCONCLUSIVE_REASON,
                },
            )
            result.finish(success=False)
            return result

        result.add_check(
            name="Compressed Wrapper Depth Limit",
            passed=True,
            message="Compressed-wrapper nesting depth is within safe limits",
            location=path,
            details={"depth": depth, "max_depth": self.max_depth},
        )

        try:
            with open(path, "rb") as raw_handle:
                handle = _BoundedCompressedSource(raw_handle, scan_source_size)
                header = handle.read(8)
        except OSError as exc:
            result.add_check(
                name="Compressed Wrapper Signature Validation",
                passed=False,
                message=f"Unable to read compressed wrapper header: {exc}",
                severity=IssueSeverity.WARNING,
                location=path,
                details={"exception_type": type(exc).__name__},
            )
            result.finish(success=False)
            return result

        expected_codec = self._expected_codec_for_path(path)
        detected_codec = self._detect_codec_from_header(header)
        if expected_codec is None:
            if detected_codec is None:
                result.add_check(
                    name="Compressed Wrapper Signature Validation",
                    passed=False,
                    message="Unsupported compressed wrapper extension and no compressed magic bytes detected",
                    severity=IssueSeverity.INFO,
                    location=path,
                )
                result.finish(success=False)
                return result
            expected_codec = detected_codec
        elif detected_codec != expected_codec:
            result.add_check(
                name="Compressed Wrapper Signature Validation",
                passed=False,
                message=(
                    "Compressed wrapper signature mismatch: "
                    f"extension expects {expected_codec}, detected {detected_codec or 'unknown'}"
                ),
                severity=IssueSeverity.WARNING,
                location=path,
                details={"expected_codec": expected_codec, "detected_codec": detected_codec},
            )
            result.finish(success=False)
            return result

        result.metadata["compression_codec"] = expected_codec
        result.add_check(
            name="Compressed Wrapper Signature Validation",
            passed=True,
            message=f"Compressed wrapper signature validated for codec: {expected_codec}",
            location=path,
            details={"codec": expected_codec},
        )

        try:
            with self._decompressed_payload(path, expected_codec, source_size_override=scan_source_size) as payload:
                result.metadata["decompressed_bytes"] = payload.decompressed_bytes
                result.metadata["compressed_member_count"] = len(payload.paths) - 1
                if payload.failure is not None:
                    result.metadata["compressed_bytes_before_limit"] = payload.compressed_size
                else:
                    result.add_check(
                        name="Compressed Wrapper Decompression Limits",
                        passed=True,
                        message="Compressed payload decompressed within configured limits",
                        location=path,
                        details={
                            "compressed_bytes": payload.compressed_size,
                            "decompressed_bytes": payload.decompressed_bytes,
                            "decompression_ratio": payload.decompressed_bytes / payload.compressed_size,
                            "max_decompressed_bytes": self.max_decompressed_bytes,
                            "max_decompression_ratio": self.max_decompression_ratio,
                        },
                    )
                try:
                    temp_path, *member_paths = self._route_tokenizer_extensionless_or_bin(path, payload.paths)
                    self._merge_decompressed_payload_results(
                        path=path,
                        temp_path=temp_path,
                        member_temp_paths=member_paths,
                        decompressed_bytes=payload.decompressed_bytes,
                        depth=depth,
                        result=result,
                    )
                except Exception as payload_exc:
                    if payload.failure is None:
                        raise
                    result.add_check(
                        name="Compressed Wrapper Limited Payload Scan",
                        passed=False,
                        message=f"Error scanning bounded payload retained before wrapper limit: {payload_exc}",
                        severity=IssueSeverity.INFO,
                        location=path,
                        details={"exception_type": type(payload_exc).__name__, "analysis_incomplete": True},
                    )
                failure = payload.failure
        except _MissingOptionalDependencyError as exc:
            self._record_decode_failure(result, path, expected_codec, exc)
            result.finish(success=False)
            return result
        except (_DecompressionLimitExceeded, _CorruptStreamError) as exc:
            failure = exc.with_traceback(None)
        except Exception as exc:
            result.add_check(
                name="Compressed Wrapper Scan",
                passed=False,
                message=f"Error scanning compressed wrapper: {exc}",
                severity=IssueSeverity.WARNING,
                location=path,
                details={"codec": expected_codec, "exception_type": type(exc).__name__},
            )
            result.finish(success=False)
            return result

        # A prefix deliberately cut at the read budget can look corrupt.
        if failure is not None and not (source_size_limited and isinstance(failure, _CorruptStreamError)):
            self._record_decode_failure(result, path, expected_codec, failure)
        result.bytes_scanned += scan_source_size
        if source_size_limited:
            self._record_source_size_limit_failure(result, path, source_size)
        result.finish(success=not member_scan_incomplete(result) and not result.has_errors)
        return result


def classify_compressed_prefix_ownership(
    path: str,
    boundary: int,
    *,
    config: dict[str, Any] | None = None,
) -> CompressedPrefixOwnership:
    """Classify whether a bounded source prefix owns a complete compressed stream."""
    if boundary <= 0:
        return "incomplete"

    scanner_config = dict(config or {})
    scanner_config[COMPRESSED_SOURCE_SIZE_LIMIT_CONFIG_KEY] = boundary
    scanner_config[ALLOW_ZERO_PADDING_TRAILING_CONFIG_KEY] = True
    scanner_config[COMPRESSED_PREFIX_OWNERSHIP_CONFIG_KEY] = True
    # Ownership is structural. The supplemental scan applies the caller's
    # decompression-ratio policy after the physical boundary is established.
    scanner_config["compressed_max_decompression_ratio"] = float("inf")
    scanner = CompressedScanner(scanner_config)
    source_size = scanner._source_size(path)
    if scanner._source_size_limit_exceeded(source_size):
        return "scan_limit"

    try:
        with open(path, "rb") as source:
            codec = scanner._detect_codec_from_header(source.read(8))
        if codec is None:
            return "incomplete"
        with scanner._decompressed_payload(path, codec) as payload:
            return "complete" if payload.failure is None else "scan_limit"
    except _DecompressionLimitExceeded:
        return "scan_limit"
    except _CorruptStreamError:
        return "incomplete"
    except (_MissingOptionalDependencyError, OSError, ValueError):
        return "inconclusive"
