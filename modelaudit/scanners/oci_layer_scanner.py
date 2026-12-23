"""Scanner for OCI container image layers containing model artifacts."""

import json
import math
import os
import posixpath
import shutil
import tarfile
import tempfile
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlparse

from .._package_budget import package_work_scope
from ..scanner_results import _add_inconclusive_format_check, mark_inconclusive_scan_result
from ..utils import is_absolute_archive_path, is_critical_system_path, is_within_directory, sanitize_archive_path
from ..utils.file.detection import (
    detect_file_format,
)
from ..utils.model_extensions import get_model_extensions
from ._archive_config import get_archive_depth
from ._archive_locations import DEFAULT_CRITICAL_SYSTEM_PATHS, rewrite_extracted_member_location
from .base import BaseScanner, IssueSeverity, ScanResult

# Try to import yaml for YAML manifests
try:
    import yaml

    HAS_YAML = True
except Exception:
    HAS_YAML = False

CRITICAL_SYSTEM_PATHS = list(DEFAULT_CRITICAL_SYSTEM_PATHS)
_DECOMPRESSION_CHECK = "Layer Decompression Budget Check"
_EXTRACTION_CHECK = "Layer Extraction Budget Check"
_TAR_STRUCTURE_CHECK = "Layer TAR Structure Check"


@dataclass
class _TarStreamMetrics:
    """Bounded structural metrics collected without materializing TAR metadata bodies."""

    max_metadata_bytes: int
    max_entries: int
    raw_entries: int = 0
    hidden_entries: int = 0
    metadata_bytes: int = 0
    metadata_limit_exceeded: bool = False
    visible_entries_completed: int = 0
    visible_entries_within_limit: int = 0
    _header: bytearray = field(default_factory=bytearray)
    _payload_bytes_remaining: int = 0
    _payload_is_visible: bool = False
    _sparse_extension_pending: bool = False
    _pax_payload: bytearray | None = None
    _ended: bool = False
    _invalid: bool = False
    pax_size_override_seen: bool = False

    _HIDDEN_TYPES: ClassVar[frozenset[bytes]] = frozenset(
        {
            tarfile.XHDTYPE,
            tarfile.XGLTYPE,
            tarfile.GNUTYPE_LONGNAME,
            tarfile.GNUTYPE_LONGLINK,
            tarfile.SOLARIS_XHDTYPE,
        }
    )
    _PAX_SIZE_FIELDS: ClassVar[frozenset[bytes]] = frozenset({b"size", b"GNU.sparse.size", b"GNU.sparse.realsize"})

    @staticmethod
    def _pax_payload_has_size_override(payload: bytes) -> bool | None:
        offset = 0
        size_override_seen = False
        while offset < len(payload):
            if payload[offset] == 0:
                return size_override_seen
            separator = payload.find(b" ", offset)
            if separator <= offset:
                return None
            length_bytes = payload[offset:separator]
            if not length_bytes.isdigit() or len(length_bytes) > 20:
                return None
            try:
                record_size = int(length_bytes)
            except ValueError:
                return None
            record_end = offset + record_size
            if record_end > len(payload) or record_size <= separator - offset + 2:
                return None
            record = payload[separator + 1 : record_end]
            if not record.endswith(b"\n"):
                return None
            field = record[:-1]
            equals = field.find(b"=")
            if equals <= 0:
                return None
            if field[:equals] in _TarStreamMetrics._PAX_SIZE_FIELDS:
                size_override_seen = True
            offset = record_end
        return size_override_seen

    def _record_entry(self) -> None:
        if self._pax_payload is not None:
            size_override = self._pax_payload_has_size_override(bytes(self._pax_payload))
            if size_override is None:
                self._invalid = True
            elif size_override:
                self.pax_size_override_seen = True
            self._pax_payload = None
        elif self._payload_is_visible:
            self.visible_entries_completed += 1
            if self.raw_entries <= self.max_entries:
                self.visible_entries_within_limit += 1
            self._payload_is_visible = False

    @property
    def is_complete(self) -> bool:
        """Return whether the bounded parser reached a consistent TAR terminator."""
        return (
            self._ended
            and not self._invalid
            and not self._header
            and self._payload_bytes_remaining == 0
            and not self._sparse_extension_pending
            and self._pax_payload is None
        )

    def feed(self, data: bytes) -> None:
        offset = 0
        while (
            offset < len(data)
            and not self._ended
            and not self._invalid
            and not self.metadata_limit_exceeded
            and not self.pax_size_override_seen
        ):
            if self._sparse_extension_pending:
                needed = tarfile.BLOCKSIZE - len(self._header)
                consumed = min(needed, len(data) - offset)
                self._header.extend(data[offset : offset + consumed])
                offset += consumed
                if len(self._header) < tarfile.BLOCKSIZE:
                    continue

                extension = bytes(self._header)
                self._header.clear()
                self.metadata_bytes += tarfile.BLOCKSIZE
                if self.metadata_bytes > self.max_metadata_bytes:
                    self.metadata_limit_exceeded = True
                self._sparse_extension_pending = bool(extension[504])
                if (
                    not self._sparse_extension_pending
                    and not self._payload_bytes_remaining
                    and not self.metadata_limit_exceeded
                ):
                    self._record_entry()
                continue

            if self._payload_bytes_remaining:
                consumed = min(self._payload_bytes_remaining, len(data) - offset)
                if self._pax_payload is not None:
                    # tarfile may read PAX records in the padding too.
                    self._pax_payload.extend(data[offset : offset + consumed])
                self._payload_bytes_remaining -= consumed
                offset += consumed
                if self._payload_bytes_remaining == 0:
                    self._record_entry()
                continue

            needed = tarfile.BLOCKSIZE - len(self._header)
            consumed = min(needed, len(data) - offset)
            self._header.extend(data[offset : offset + consumed])
            offset += consumed
            if len(self._header) < tarfile.BLOCKSIZE:
                continue

            header = bytes(self._header)
            self._header.clear()
            if header == b"\x00" * tarfile.BLOCKSIZE:
                self._ended = True
                continue

            try:
                info = tarfile.TarInfo.frombuf(header, "utf-8", "surrogateescape")
            except tarfile.HeaderError:
                self._invalid = True
                continue

            self.raw_entries += 1
            is_hidden = info.type in self._HIDDEN_TYPES
            payload_size = max(0, info.size)
            padded_payload_size = ((payload_size + tarfile.BLOCKSIZE - 1) // tarfile.BLOCKSIZE) * tarfile.BLOCKSIZE
            if is_hidden:
                self.hidden_entries += 1
                self.metadata_bytes += padded_payload_size
                if self.metadata_bytes > self.max_metadata_bytes:
                    self.metadata_limit_exceeded = True

            if (
                info.type in {tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE}
                and not self.metadata_limit_exceeded
                and payload_size <= self.max_metadata_bytes
            ):
                self._pax_payload = bytearray()
            self._payload_is_visible = not is_hidden
            self._payload_bytes_remaining = padded_payload_size
            sparse_structs: Any = getattr(info, "_sparse_structs", ())
            if (
                info.type == tarfile.GNUTYPE_SPARSE
                and isinstance(sparse_structs, tuple)
                and len(sparse_structs) > 1
                and bool(sparse_structs[1])
            ):
                self._sparse_extension_pending = True
            # Only fully consumed members may reach tarfile after a preflight limit.
            if not self._sparse_extension_pending and not self._payload_bytes_remaining:
                self._record_entry()


class _GzipFailure(Exception):
    """Malformed or over-budget gzip framing."""


@dataclass
class _GzipStreamMetrics:
    """Security-relevant metrics for a validated gzip stream."""

    tar: _TarStreamMetrics
    compressed_size: int = 0
    decompressed_size: int = 0
    size_exceeded: bool = False
    ratio_exceeded: bool = False
    member_count: int = 0
    failure: str | None = None


@dataclass
class _LayerMetadataState:
    """Bounded per-layer state for metadata ambiguity checks."""

    seen_paths: set[str] = field(default_factory=set)
    duplicate_reported: bool = False
    invalid_whiteout_reported: bool = False
    complete: bool = True


@dataclass(frozen=True)
class _LayerPayloadScanOutcome:
    """Result of extracting and scanning one layer payload."""

    success: bool
    extracted_bytes: int = 0
    layer_budget_exhausted: bool = False
    total_budget_exhausted: bool = False


@dataclass
class _LayerLinkResolutionState:
    """Bound aggregate path-resolution work across all links in one layer."""

    max_steps: int
    steps: int = 0
    exhausted: bool = False

    def consume_step(self) -> bool:
        if self.steps >= self.max_steps:
            self.exhausted = True
            return False
        self.steps += 1
        return True


def _member_extension_matcher(extensions: set[str]) -> Callable[[str], str | None]:
    """Match the widest registered extension, then the leftmost, even before a trailing suffix."""
    widths = sorted({ext.count(".") for ext in extensions}, reverse=True)

    def match(member_name: str) -> str | None:
        suffixes = [suffix.lower() for suffix in Path(member_name.rstrip(" .")).suffixes]
        if not suffixes:
            return None

        for width in widths:
            for start in range(len(suffixes) - width + 1):
                candidate = "".join(suffixes[start : start + width])
                if candidate in extensions:
                    return candidate
        return None

    return match


def _member_extraction_failed(
    result: ScanResult, manifest_path: str, layer_ref: str, name: str
) -> _LayerPayloadScanOutcome:
    _add_inconclusive_format_check(
        result,
        f"{manifest_path}:{layer_ref}:{name}",
        name="Layer Member Extraction",
        reason="oci_member_extraction_failed",
        message=f"Layer member {name} was not extracted from {layer_ref}",
        context={"layer": layer_ref, "member": name},
    )
    return _LayerPayloadScanOutcome(success=False)


class OciLayerScanner(BaseScanner):
    """Scanner for OCI/Artifactory manifest files with .tar.gz layers."""

    name = "oci_layer"
    description = "Scans container manifests and embedded layers for model files"
    supported_extensions: ClassVar[list[str]] = [".manifest"]
    _DETECTED_FORMAT_SUFFIXES: ClassVar[dict[str, str]] = {
        "pickle": ".pkl",
        "onnx": ".onnx",
        "hdf5": ".h5",
        "safetensors": ".safetensors",
        "numpy": ".npy",
        "protobuf": ".pb",
        "zip": ".zip",
        "gguf": ".gguf",
        "ggml": ".gguf",
    }
    _LAYER_ARCHIVE_SUFFIX: ClassVar[str] = ".tar.gz"
    _MANIFEST_PROBE_CHUNK_BYTES: ClassVar[int] = 8192
    _MEMBER_HEADER_PROBE_BYTES: ClassVar[int] = 64
    _GZIP_CHUNK_BYTES: ClassVar[int] = 1024 * 1024
    _GZIP_OUTPUT_CHUNK_BYTES: ClassVar[int] = 64 * 1024
    _GZIP_TRAILER_BYTES: ClassVar[int] = 8
    _GZIP_HEADER_BYTES: ClassVar[int] = 10
    _MAX_GZIP_HEADER_BYTES: ClassVar[int] = 64 * 1024
    _MAX_GZIP_METADATA_BYTES: ClassVar[int] = 1024 * 1024
    _MAX_GZIP_MEMBERS: ClassVar[int] = 1024
    _MAX_GZIP_PADDING_BYTES: ClassVar[int] = 1024 * 1024
    _MAX_TAR_METADATA_BYTES: ClassVar[int] = 8 * 1024 * 1024
    _MIN_MAX_HIDDEN_TAR_ENTRIES: ClassVar[int] = 1024
    _MIN_PREFIX_RATIO_BYTES: ClassVar[int] = 64 * 1024
    _DEFAULT_MAX_LAYER_FILE_SIZE: ClassVar[int] = 10 * 1024 * 1024 * 1024
    _DEFAULT_MAX_LAYER_ENTRIES: ClassVar[int] = 10000
    _DEFAULT_MAX_DECOMPRESSED_BYTES: ClassVar[int] = 512 * 1024 * 1024
    _DEFAULT_MAX_EXTRACTED_BYTES: ClassVar[int] = 512 * 1024 * 1024
    _DEFAULT_MAX_DECOMPRESSION_RATIO: ClassVar[float] = 250.0
    _LINK_RESOLUTION_STEPS_PER_ENTRY: ClassVar[int] = 4
    _REMOTE_LAYER_REF_SCHEMES: ClassVar[frozenset[str]] = frozenset({"http", "https", "s3", "gs", "oci"})

    @staticmethod
    def _merge_nested_result(result: ScanResult, nested_result: ScanResult, *member_path_segments: str) -> None:
        """Merge embedded analysis without replacing manifest identity or incomplete coverage."""
        existing_reasons = list(result.metadata.get("scan_outcome_reasons", []))
        result.merge_member_result(nested_result, *member_path_segments)
        for reason in existing_reasons:
            mark_inconclusive_scan_result(result, reason)

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(config)
        configured_max_file_size = self.config.get("max_file_size")
        if configured_max_file_size == 0:
            self.max_layer_file_size = 0
        else:
            self.max_layer_file_size = self._normalize_positive_int_config(
                configured_max_file_size,
                self._DEFAULT_MAX_LAYER_FILE_SIZE,
            )
        self.max_layer_entries = self._normalize_positive_int_config(
            self.config.get("max_oci_layer_entries", self.config.get("max_tar_entries")),
            self._DEFAULT_MAX_LAYER_ENTRIES,
        )
        self.max_decompressed_bytes = self._normalize_positive_int_config(
            self.config.get("compressed_max_decompressed_bytes"),
            self._DEFAULT_MAX_DECOMPRESSED_BYTES,
        )
        self.max_layer_extracted_bytes = self._resolve_max_layer_extracted_bytes()
        self.max_total_extracted_bytes = self._resolve_max_total_extracted_bytes()
        self.max_decompression_ratio = self._normalize_positive_float_config(
            self.config.get("compressed_max_decompression_ratio"),
            self._DEFAULT_MAX_DECOMPRESSION_RATIO,
        )

    def _resolve_max_layer_extracted_bytes(self) -> int:
        """Return the aggregate copied-member budget for one OCI layer."""
        configured_limit = self.config.get("max_oci_layer_extracted_bytes")
        if configured_limit is None:
            return self._DEFAULT_MAX_EXTRACTED_BYTES
        if configured_limit != 0:
            return self._normalize_positive_int_config(configured_limit, self._DEFAULT_MAX_EXTRACTED_BYTES)
        return 0

    def _resolve_max_total_extracted_bytes(self) -> int:
        """Return the copied-member budget shared by every layer in one manifest."""
        configured_limit = self.config.get("max_total_size")
        if configured_limit in (None, 0):
            return 0
        return self._normalize_positive_int_config(configured_limit, self._DEFAULT_MAX_EXTRACTED_BYTES)

    @staticmethod
    def _normalize_positive_float_config(value: Any, default: float) -> float:
        """Return a positive float config value, or default for invalid input."""
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            return default
        try:
            normalized_value = float(value)
        except (OverflowError, TypeError, ValueError):
            return default
        return normalized_value if math.isfinite(normalized_value) else default

    def _gzip_stream_metrics(self, layer_path: str) -> _GzipStreamMetrics:
        """Count only consumed deflate bytes and inspect TAR headers within the decoded budget."""
        metrics = _GzipStreamMetrics(_TarStreamMetrics(self._MAX_TAR_METADATA_BYTES, self.max_layer_entries))
        pending = bytearray()
        metadata_bytes = padding_bytes = 0

        with open(layer_path, "rb") as layer_file:

            def fill(size: int) -> bool:
                while len(pending) < size:
                    chunk = layer_file.read(max(self._GZIP_CHUNK_BYTES, size - len(pending)))
                    if not chunk:
                        return False
                    pending.extend(chunk)
                return True

            def take(size: int, failure: str = "truncated_header") -> bytes:
                if not fill(size):
                    raise _GzipFailure(failure)
                value = bytes(pending[:size])
                del pending[:size]
                return value

            def header_size() -> int:
                header = bytearray(take(self._GZIP_HEADER_BYTES))
                flags = header[3]
                if header[:3] != b"\x1f\x8b\x08" or flags & 0xE0:
                    raise _GzipFailure("invalid_header")
                if flags & 0x04:  # FEXTRA
                    header.extend(take(2))
                    length = int.from_bytes(header[-2:], "little")
                    if len(header) + length > self._MAX_GZIP_HEADER_BYTES:
                        raise _GzipFailure("header_limit_exceeded")
                    header.extend(take(length))
                for flag in (0x08, 0x10):  # FNAME and FCOMMENT are NUL-terminated.
                    if not flags & flag:
                        continue
                    while len(header) < self._MAX_GZIP_HEADER_BYTES:
                        if not fill(1):
                            raise _GzipFailure("truncated_header")
                        remaining = self._MAX_GZIP_HEADER_BYTES - len(header)
                        end = pending.find(0, 0, remaining)
                        header.extend(take(end + 1 if end >= 0 else min(len(pending), remaining)))
                        if end >= 0:
                            break
                    else:
                        raise _GzipFailure("header_limit_exceeded")
                if flags & 0x02:  # FHCRC
                    checksum = take(2)
                    if int.from_bytes(checksum, "little") != zlib.crc32(header) & 0xFFFF:
                        raise _GzipFailure("header_checksum_mismatch")
                    header.extend(checksum)
                return len(header)

            try:
                while True:
                    if metrics.member_count:
                        while fill(1):
                            zeros = next((i for i, byte in enumerate(pending) if byte), len(pending))
                            padding_bytes += zeros
                            del pending[:zeros]
                            if padding_bytes > self._MAX_GZIP_PADDING_BYTES:
                                raise _GzipFailure("padding_limit_exceeded")
                            if pending:
                                break
                        else:
                            return metrics
                        if not fill(2) or pending[:2] != b"\x1f\x8b":
                            raise _GzipFailure("trailing_data")

                    metrics.member_count += 1
                    if metrics.member_count > self._MAX_GZIP_MEMBERS:
                        raise _GzipFailure("member_count_exceeded")
                    metadata_bytes += header_size() + self._GZIP_TRAILER_BYTES
                    if metadata_bytes > self._MAX_GZIP_METADATA_BYTES:
                        raise _GzipFailure("metadata_limit_exceeded")

                    stream = zlib.decompressobj(-zlib.MAX_WBITS)
                    compressed = metrics.compressed_size
                    member_start = metrics.decompressed_size
                    crc = 0
                    data = bytes(pending)
                    pending.clear()
                    while not stream.eof:
                        data = data or layer_file.read(self._GZIP_CHUNK_BYTES)
                        if not data:
                            raise _GzipFailure("truncated_deflate_stream")
                        try:
                            output = stream.decompress(data, self._GZIP_OUTPUT_CHUNK_BYTES)
                        except zlib.error as exc:
                            raise _GzipFailure("invalid_deflate_stream") from exc
                        consumed = len(data) - max(len(stream.unconsumed_tail), len(stream.unused_data))
                        compressed += consumed
                        remaining = max(0, self.max_decompressed_bytes - metrics.decompressed_size)
                        metrics.decompressed_size += len(output)
                        crc = zlib.crc32(output, crc)
                        metrics.tar.feed(output[:remaining])

                        # Include the consumed prefix on failure. Subsequent padding, empty
                        # members and incompressible tails cannot dilute the ratio.
                        if len(output) > remaining:
                            metrics.size_exceeded = True
                        elif (
                            compressed > 0
                            and metrics.decompressed_size >= self._MIN_PREFIX_RATIO_BYTES
                            and metrics.decompressed_size / compressed > self.max_decompression_ratio
                        ):
                            metrics.ratio_exceeded = True
                        if metrics.size_exceeded or metrics.ratio_exceeded:
                            metrics.compressed_size = compressed
                            return metrics
                        if not stream.eof and not consumed and not output:
                            raise _GzipFailure("stalled_deflate_stream")
                        data = stream.unconsumed_tail

                    pending.extend(stream.unused_data)
                    trailer = take(self._GZIP_TRAILER_BYTES, "truncated_trailer")
                    member_size = metrics.decompressed_size - member_start
                    if int.from_bytes(trailer[:4], "little") != crc & 0xFFFFFFFF:
                        raise _GzipFailure("checksum_mismatch")
                    if int.from_bytes(trailer[4:], "little") != member_size & 0xFFFFFFFF:
                        raise _GzipFailure("size_mismatch")
                    if member_size:
                        metrics.compressed_size = compressed
                        if metrics.decompressed_size / compressed > self.max_decompression_ratio:
                            metrics.ratio_exceeded = True
                            return metrics
            except _GzipFailure as exc:
                metrics.failure = str(exc)
                return metrics

    def _preflight_member_limit(
        self,
        result: ScanResult,
        location: str,
        layer_ref: str,
        layer_name: str,
        layer_size: int,
        gzip: _GzipStreamMetrics,
    ) -> int | None:
        """Return None for a complete layer, or the number of safe prefix members (possibly zero)."""
        tar = gzip.tar
        limit: int | None = None

        def report(reason: str, message: str, *, name: str = _DECOMPRESSION_CHECK, **details: Any) -> int:
            _add_inconclusive_format_check(
                result,
                location,
                name=name,
                context={"layer": layer_ref},
                reason=reason,
                message=f"Layer {layer_name} {message}",
                details=details,
            )
            return tar.visible_entries_completed

        if gzip.failure is not None:
            failure = gzip.failure.replace("_", " ")
            if gzip.failure not in {
                "header_limit_exceeded",
                "member_count_exceeded",
                "metadata_limit_exceeded",
                "padding_limit_exceeded",
            }:
                raise tarfile.ReadError(f"gzip preflight failed: {failure}")
            report(
                "oci_layer_gzip_structure_limit_exceeded",
                f"gzip structure exceeded safety limits: {failure}",
                gzip_members=gzip.member_count,
                failure=gzip.failure,
            )
            return 0

        # Report successive violations only while a completed prefix remains scannable.
        if tar.pax_size_override_seen:
            limit = report(
                "oci_layer_tar_size_override_unsupported",
                "uses a PAX size override that cannot be reconciled safely with bounded TAR preflight",
                name=_TAR_STRUCTURE_CHECK,
                raw_entries=tar.raw_entries,
                hidden_entries=tar.hidden_entries,
            )
        if limit != 0 and tar.metadata_limit_exceeded:
            limit = report(
                "oci_layer_tar_metadata_limit_exceeded",
                f"TAR metadata exceeded limit ({tar.metadata_bytes} > {tar.max_metadata_bytes})",
                metadata_bytes=tar.metadata_bytes,
                max_metadata_bytes=tar.max_metadata_bytes,
                raw_entries=tar.raw_entries,
                hidden_entries=tar.hidden_entries,
            )
        if limit != 0 and gzip.size_exceeded:
            limit = report(
                "oci_layer_decompressed_size_exceeded",
                f"decompressed size exceeded limit ({gzip.decompressed_size} > {self.max_decompressed_bytes})",
                decompressed_size=gzip.decompressed_size,
                compressed_size=gzip.compressed_size or layer_size,
                max_decompressed_size=self.max_decompressed_bytes,
            )
        if limit != 0 and gzip.ratio_exceeded:
            ratio = gzip.decompressed_size / gzip.compressed_size
            limit = report(
                "oci_layer_decompression_ratio_exceeded",
                f"decompression ratio exceeded limit ({ratio:.1f}x > {self.max_decompression_ratio:.1f}x)",
                decompressed_size=gzip.decompressed_size,
                compressed_size=gzip.compressed_size,
                max_ratio=self.max_decompression_ratio,
                actual_ratio=ratio,
            )
        if limit is None and not tar.is_complete:
            limit = report(
                "oci_layer_tar_structure_incomplete",
                "bounded TAR preflight ended with incomplete or inconsistent structure",
                name=_TAR_STRUCTURE_CHECK,
                raw_entries=tar.raw_entries,
                hidden_entries=tar.hidden_entries,
            )
        if limit != 0 and tar.raw_entries > self.max_layer_entries:
            report(
                "oci_layer_entry_count_exceeded",
                f"contains too many entries/raw TAR entries ({tar.raw_entries} > {self.max_layer_entries})",
                entries=tar.raw_entries,
                hidden_entries=tar.hidden_entries,
                max_entries=self.max_layer_entries,
            )
            if tar.hidden_entries > max(self.max_layer_entries, self._MIN_MAX_HIDDEN_TAR_ENTRIES):
                return 0
            return tar.visible_entries_within_limit
        return limit

    def _validate_layer_member_metadata(
        self,
        result: ScanResult,
        *,
        manifest_path: str,
        layer_ref: str,
        member: tarfile.TarInfo,
        state: _LayerMetadataState,
    ) -> tuple[bool, bool]:
        """Return whether metadata is valid and whether to consider the member for scanning."""
        name = member.name

        def violation(check: str, rule: str, message: str, **details: Any) -> None:
            result.add_check(
                name=check,
                passed=False,
                message=message,
                severity=IssueSeverity.CRITICAL,
                location=f"{manifest_path}:{layer_ref}:{name}",
                details={"layer": layer_ref, "member": name, **details},
                rule_code=rule,
            )

        temp_base = os.path.join(tempfile.gettempdir(), "extract_oci_layer")
        resolved_name, is_safe = sanitize_archive_path(name, temp_base)
        if not is_safe:
            violation(
                "Path Traversal Protection", "S405", f"Layer member {name} attempted path traversal outside the layer"
            )
            return False, member.isfile()

        normalized_name = posixpath.normpath(name.replace("\\", "/"))
        metadata_valid = normalized_name not in state.seen_paths
        state.seen_paths.add(normalized_name)
        if not metadata_valid and not state.duplicate_reported:
            violation(
                "OCI Layer Metadata Validation",
                "S902",
                f"Layer member {name} duplicates normalized path {normalized_name}",
                normalized_path=normalized_name,
            )
            state.duplicate_reported = True

        # A parent whiteout is reserved even when a later '..' hides it in the normalized path.
        parts = [part for part in name.replace("\\", "/").split("/") if part]
        reserved = next((part for part in parts[:-1] if part.startswith(".wh.")), None)
        basename = posixpath.basename(normalized_name)
        whiteout = basename.startswith(".wh.")
        if whiteout or reserved is not None:
            target = basename.removeprefix(".wh.")
            valid_target = basename == ".wh..wh..opq" or (
                target not in {"", ".", ".."} and not target.startswith(".wh.")
            )
            valid_whiteout = valid_target and member.isfile() and member.size == 0
            if reserved is not None or not valid_whiteout:
                metadata_valid = False
                if not state.invalid_whiteout_reported:
                    if reserved is not None:
                        violation(
                            "OCI Layer Metadata Validation",
                            "S902",
                            f"Layer member {name} uses reserved OCI whiteout path component {reserved}",
                            reserved_component=reserved,
                        )
                    else:
                        violation(
                            "OCI Layer Metadata Validation",
                            "S902",
                            f"Layer member {name} is not a valid empty OCI whiteout file",
                            member_type=member.type.decode("ascii", errors="replace"),
                            size=member.size,
                        )
                    state.invalid_whiteout_reported = True
            if whiteout:
                return metadata_valid, member.isfile() and member.size > 0

        if not (member.issym() or member.islnk()):
            return metadata_valid, member.isfile()

        target = member.linkname
        if not target:
            message = f"Layer link {name} has an empty target"
        else:
            _, safe = self._resolve_link_target(
                target,
                resolved_member_name=resolved_name,
                extraction_root=temp_base,
                is_symlink=member.issym(),
            )
            if safe:
                return metadata_valid, True
            if is_absolute_archive_path(target) and is_critical_system_path(target, CRITICAL_SYSTEM_PATHS):
                message = f"Layer link {name} points to critical system path: {target}"
            else:
                message = f"Layer link {name} resolves outside extraction directory"
        violation("Symlink Safety Validation", "S406", message, target=target)
        return False, False

    @staticmethod
    def _resolve_link_target(
        target: str,
        *,
        resolved_member_name: str,
        extraction_root: str,
        is_symlink: bool,
    ) -> tuple[str, bool]:
        if not is_symlink:
            return sanitize_archive_path(target, extraction_root)
        normalized_archive_target = target.replace("\\", "/")
        if target.startswith("/") and not normalized_archive_target.startswith("//"):
            # OCI layers describe a container root filesystem. A POSIX-absolute
            # symlink therefore targets that root, not the extraction host.
            container_relative_target = posixpath.normpath(normalized_archive_target).lstrip("/")
            return posixpath.join(extraction_root.replace("\\", "/"), container_relative_target), True
        if is_absolute_archive_path(normalized_archive_target):
            return target, False

        normalized_target = target.replace("\\", os.sep).replace("/", os.sep)
        target_base = os.path.dirname(resolved_member_name)
        target_resolved = os.path.normpath(os.path.join(target_base, normalized_target))
        try:
            target_from_root = os.path.relpath(target_resolved, extraction_root)
        except ValueError:
            return target_resolved, False
        return sanitize_archive_path(target_from_root, extraction_root)

    @classmethod
    def _resolve_link_payload_member(
        cls,
        member: tarfile.TarInfo,
        members_by_name: dict[str, tarfile.TarInfo],
        resolved_payload_cache: dict[tarfile.TarInfo, tarfile.TarInfo | None],
        resolved_member_path_cache: dict[str, tarfile.TarInfo | None],
        resolution_state: _LayerLinkResolutionState | None = None,
    ) -> tarfile.TarInfo | None:
        """Resolve a link chain using only members admitted by the layer preflight."""
        extraction_root = os.path.join(tempfile.gettempdir(), "extract_oci_layer")
        if resolution_state is None:
            resolution_state = _LayerLinkResolutionState(max_steps=max(1, len(members_by_name) * 4))
        current = member
        visited: set[str] = set()
        traversed: list[tarfile.TarInfo] = []

        def resolve_member_path(target_name: str) -> tarfile.TarInfo | None:
            original_target_name = target_name
            if original_target_name in resolved_member_path_cache:
                return resolved_member_path_cache[original_target_name]

            while True:
                target_member = members_by_name.get(target_name)
                if target_member is not None:
                    resolved_member_path_cache[original_target_name] = target_member
                    return target_member
                if not resolution_state.consume_step():
                    return None

                parts = target_name.split("/")
                component_link: tarfile.TarInfo | None = None
                component_count = 0
                for index in range(1, len(parts)):
                    candidate_name = "/".join(parts[:index])
                    candidate = members_by_name.get(candidate_name)
                    if candidate is not None and candidate.issym():
                        component_link = candidate
                        component_count = index
                        break
                if component_link is None:
                    resolved_member_path_cache[original_target_name] = None
                    return None

                suffix_parts = tuple(parts[component_count:])
                component_name = posixpath.normpath(component_link.name.replace("\\", "/"))
                if component_name in visited:
                    resolved_member_path_cache[original_target_name] = None
                    return None
                visited.add(component_name)
                resolved_component, component_safe = cls._resolve_link_target(
                    component_link.linkname,
                    resolved_member_name=os.path.join(
                        extraction_root,
                        component_name.replace("/", os.sep),
                    ),
                    extraction_root=extraction_root,
                    is_symlink=True,
                )
                if not component_safe:
                    resolved_member_path_cache[original_target_name] = None
                    return None

                try:
                    combined_from_root = os.path.relpath(
                        os.path.join(resolved_component, *suffix_parts),
                        extraction_root,
                    )
                    resolved_target, target_safe = sanitize_archive_path(combined_from_root, extraction_root)
                    if not target_safe:
                        resolved_member_path_cache[original_target_name] = None
                        return None
                    target_name = posixpath.normpath(
                        os.path.relpath(resolved_target, extraction_root).replace("\\", "/")
                    )
                except ValueError:
                    resolved_member_path_cache[original_target_name] = None
                    return None

        resolved_payload: tarfile.TarInfo | None
        while current.issym() or current.islnk():
            current_name = posixpath.normpath(current.name.replace("\\", "/"))
            if current in resolved_payload_cache:
                resolved_payload = resolved_payload_cache[current]
                break
            if current_name in visited:
                resolved_payload = None
                break
            if not resolution_state.consume_step():
                resolved_payload = None
                break
            visited.add(current_name)
            traversed.append(current)

            resolved_target, target_safe = cls._resolve_link_target(
                current.linkname,
                resolved_member_name=os.path.join(extraction_root, current_name.replace("/", os.sep)),
                extraction_root=extraction_root,
                is_symlink=current.issym(),
            )
            if not target_safe:
                resolved_payload = None
                break
            try:
                target_from_root = os.path.relpath(resolved_target, extraction_root)
            except ValueError:
                resolved_payload = None
                break
            target_name = posixpath.normpath(target_from_root.replace("\\", "/"))
            target_member = resolve_member_path(target_name)
            if target_member is None:
                resolved_payload = None
                break
            current = target_member
        else:
            resolved_payload = current if current.isfile() else None

        for traversed_member in traversed:
            resolved_payload_cache[traversed_member] = resolved_payload
        return resolved_payload

    def _scan_layer_payload_member(
        self,
        tar: tarfile.TarFile,
        result: ScanResult,
        *,
        manifest_path: str,
        layer_ref: str,
        display_member: tarfile.TarInfo,
        payload_member: tarfile.TarInfo | None,
        matched_ext: str | None,
        extracted_member_bytes: int,
        total_extracted_member_bytes: int,
    ) -> _LayerPayloadScanOutcome:
        """Extract and scan one validated member payload under the display member's identity."""
        name = display_member.name
        if payload_member is None:
            return _member_extraction_failed(result, manifest_path, layer_ref, name)

        payload_size = max(0, payload_member.size)
        if self.max_layer_file_size > 0 and payload_size > self.max_layer_file_size:
            _add_inconclusive_format_check(
                result,
                f"{manifest_path}:{layer_ref}:{name}",
                name="Layer Member Size Check",
                reason="oci_member_size_limit_exceeded",
                message=(
                    f"Layer member {name} resolves to a payload that is too large to scan: "
                    f"{payload_size} bytes (max: {self.max_layer_file_size})"
                ),
                context={
                    "layer": layer_ref,
                    "member": name,
                    "size": payload_size,
                    "max_file_size": self.max_layer_file_size,
                },
                details={"target_member": payload_member.name} if payload_member is not display_member else None,
            )
            return _LayerPayloadScanOutcome(success=False)

        projected_extracted_bytes = extracted_member_bytes + payload_size
        if self.max_layer_extracted_bytes > 0 and projected_extracted_bytes > self.max_layer_extracted_bytes:
            details: dict[str, Any] = {
                "member": name,
                "member_size": payload_size,
                "extracted_bytes": projected_extracted_bytes,
                "previous_extracted_bytes": extracted_member_bytes,
                "max_extracted_bytes": self.max_layer_extracted_bytes,
            }
            if payload_member is not display_member:
                details["target_member"] = payload_member.name
            _add_inconclusive_format_check(
                result,
                f"{manifest_path}:{layer_ref}",
                name=_EXTRACTION_CHECK,
                context={"layer": layer_ref},
                reason="oci_layer_extracted_size_exceeded",
                message=(
                    f"Layer {self._normalize_layer_ref(layer_ref)} extracted member bytes exceed limit "
                    f"({projected_extracted_bytes} > {self.max_layer_extracted_bytes})"
                ),
                details=details,
            )
            return _LayerPayloadScanOutcome(success=False, layer_budget_exhausted=True)

        projected_total_extracted_bytes = total_extracted_member_bytes + payload_size
        if self.max_total_extracted_bytes > 0 and projected_total_extracted_bytes > self.max_total_extracted_bytes:
            details = {
                "member": name,
                "member_size": payload_size,
                "total_extracted_bytes": projected_total_extracted_bytes,
                "previous_total_extracted_bytes": total_extracted_member_bytes,
                "max_total_extracted_bytes": self.max_total_extracted_bytes,
            }
            if payload_member is not display_member:
                details["target_member"] = payload_member.name
            _add_inconclusive_format_check(
                result,
                f"{manifest_path}:{layer_ref}",
                name=_EXTRACTION_CHECK,
                context={"layer": layer_ref},
                reason="oci_total_extracted_size_exceeded",
                message=(
                    "OCI manifest extracted member bytes exceed total limit "
                    f"({projected_total_extracted_bytes} > {self.max_total_extracted_bytes})"
                ),
                details=details,
            )
            return _LayerPayloadScanOutcome(success=False, total_budget_exhausted=True)

        try:
            fileobj = tar.extractfile(payload_member)
        except (KeyError, OSError, tarfile.TarError):
            fileobj = None
        if fileobj is None:
            return _member_extraction_failed(result, manifest_path, layer_ref, name)

        header_prefix = b""
        tmp_path: str | None = None
        try:
            if matched_ext is None:
                header_prefix = fileobj.read(self._MEMBER_HEADER_PROBE_BYTES)

            with tempfile.NamedTemporaryFile(suffix=matched_ext or "", delete=False) as tmp:
                tmp_path = tmp.name
                if header_prefix:
                    tmp.write(header_prefix)
                shutil.copyfileobj(fileobj, tmp)

            from .. import core

            nested_config = dict(self.config)
            nested_config["cache_enabled"] = False
            nested_config["_archive_depth"] = get_archive_depth(nested_config) + 1

            file_result = core.scan_file(tmp_path, nested_config)
            detected_suffix = self._get_detected_format_suffix(tmp_path)
            if file_result.scanner_name == "unknown" and detected_suffix and not tmp_path.endswith(detected_suffix):
                retargeted_path = f"{tmp_path}{detected_suffix}"
                os.replace(tmp_path, retargeted_path)
                tmp_path = retargeted_path
                file_result = core.scan_file(tmp_path, nested_config)
            member_location = f"{manifest_path}:{layer_ref}:{name}"
            # A provider may resolve issues while iterating its checks.
            for check in file_result.checks:
                check.location = rewrite_extracted_member_location(check.location, tmp_path, member_location)
            for issue in file_result.issues:
                issue.location = rewrite_extracted_member_location(issue.location, tmp_path, member_location)
                if issue.details is None:
                    issue.details = {}
                issue.details["layer"] = layer_ref
            self._merge_nested_result(result, file_result, layer_ref, name)
            return _LayerPayloadScanOutcome(
                success=file_result.success and not file_result.has_errors,
                extracted_bytes=payload_size,
            )
        finally:
            fileobj.close()
            if tmp_path and os.path.exists(tmp_path):
                os.unlink(tmp_path)

    @classmethod
    def can_handle(cls, path: str) -> bool:
        if not os.path.isfile(path):
            return False
        ext = os.path.splitext(path)[1].lower()
        if ext not in cls.supported_extensions:
            return False

        # Check for .tar.gz references case-insensitively without reading the
        # whole file into memory at once.
        try:
            probe_tail = ""
            with open(path, encoding="utf-8", errors="ignore") as f:
                while chunk := f.read(cls._MANIFEST_PROBE_CHUNK_BYTES):
                    haystack = f"{probe_tail}{chunk}".lower()
                    if cls._LAYER_ARCHIVE_SUFFIX in haystack:
                        return True
                    probe_tail = haystack[-(len(cls._LAYER_ARCHIVE_SUFFIX) - 1) :]
            return False
        except Exception:
            return False

    @staticmethod
    def _normalize_layer_ref(layer_ref: str) -> str:
        """Trim manifest layer refs so cosmetic suffix whitespace cannot hide .tar.gz layers."""
        return layer_ref.strip().rstrip(" .")

    @staticmethod
    def _is_remote_layer_ref(layer_ref: str) -> bool:
        """Return True when a layer reference points to a remote URL-like location."""
        parsed = urlparse(layer_ref.strip())
        return parsed.scheme.lower() in OciLayerScanner._REMOTE_LAYER_REF_SCHEMES and bool(parsed.netloc)

    @classmethod
    def _collect_layer_paths(cls, manifest_data: Any) -> list[str]:
        """Collect layer refs from manifest layer fields without treating arbitrary strings as layers."""
        layer_paths: list[str] = []

        def _append_layer_ref(value: Any) -> None:
            if isinstance(value, str) and cls._normalize_layer_ref(value).lower().endswith(cls._LAYER_ARCHIVE_SUFFIX):
                layer_paths.append(value)

        def _collect_layer_value(value: Any) -> None:
            if isinstance(value, str):
                _append_layer_ref(value)
            elif isinstance(value, list):
                for item in value:
                    _collect_layer_value(item)
            elif isinstance(value, dict):
                for key, item in value.items():
                    if str(key).lower() in {"layers", "urls"}:
                        _collect_layer_value(item)

        def _walk_manifest(obj: Any) -> None:
            if isinstance(obj, dict):
                for key, value in obj.items():
                    if str(key).lower() == "layers":
                        _collect_layer_value(value)
                    elif isinstance(value, (dict, list)):
                        _walk_manifest(value)
            elif isinstance(obj, list):
                for item in obj:
                    _walk_manifest(item)

        _walk_manifest(manifest_data)
        return layer_paths

    @classmethod
    def _get_detected_format_suffix(cls, extracted_path: str) -> str | None:
        """Return a canonical suffix for detected content-based formats."""
        detected_format = detect_file_format(extracted_path)
        return cls._DETECTED_FORMAT_SUFFIXES.get(detected_format)

    def _layer_payloads(
        self,
        tar: tarfile.TarFile,
        result: ScanResult,
        path: str,
        layer_ref: str,
        state: _LayerMetadataState,
        limit: int | None,
        match_extension: Callable[[str], str | None],
    ) -> Iterator[tuple[tarfile.TarInfo, tarfile.TarInfo | None, str | None]]:
        """Yield regular members immediately, then resolve links against the admitted prefix only."""
        layer_location = f"{path}:{layer_ref}"
        normalized_layer_ref = self._normalize_layer_ref(layer_ref)
        members_by_name: dict[str, tarfile.TarInfo] = {}
        ambiguous_member_names: set[str] = set()
        deferred_links: list[tuple[tarfile.TarInfo, str]] = []
        scanned_payloads: set[tuple[int, str | None]] = set()
        layer_entry_count = 0
        while limit is None or layer_entry_count < limit:
            member = tar.next()
            if member is None:
                break
            layer_entry_count += 1
            if layer_entry_count > self.max_layer_entries:
                state.complete = False
                _add_inconclusive_format_check(
                    result,
                    layer_location,
                    name=_DECOMPRESSION_CHECK,
                    context={"layer": layer_ref},
                    reason="oci_layer_entry_count_exceeded",
                    message=(
                        f"Layer {normalized_layer_ref} contains too many entries "
                        f"({layer_entry_count} > {self.max_layer_entries})"
                    ),
                    details={"entries": layer_entry_count, "max_entries": self.max_layer_entries},
                )
                break

            metadata_valid, should_scan_member = self._validate_layer_member_metadata(
                result,
                manifest_path=path,
                layer_ref=layer_ref,
                member=member,
                state=state,
            )
            if not metadata_valid:
                state.complete = False
            normalized_member_name = posixpath.normpath(member.name.replace("\\", "/"))
            if normalized_member_name in ambiguous_member_names:
                pass
            elif normalized_member_name in members_by_name:
                # Duplicate archive paths are ambiguous: do not let a link
                # silently select one payload after metadata validation failed.
                members_by_name.pop(normalized_member_name)
                ambiguous_member_names.add(normalized_member_name)
            elif metadata_valid:
                members_by_name[normalized_member_name] = member
            if not should_scan_member:
                continue
            matched_ext = match_extension(member.name)
            if member.issym() or member.islnk():
                if matched_ext is not None:
                    deferred_links.append((member, matched_ext))
                continue
            yield member, member, matched_ext
            scanned_payloads.add((member.offset_data, matched_ext))

        resolved_payload_cache: dict[tarfile.TarInfo, tarfile.TarInfo | None] = {}
        resolved_member_path_cache: dict[str, tarfile.TarInfo | None] = {}
        link_resolution_state = _LayerLinkResolutionState(
            max_steps=max(1, self.max_layer_entries * self._LINK_RESOLUTION_STEPS_PER_ENTRY)
        )
        for link_member, matched_ext in deferred_links:
            payload_member = self._resolve_link_payload_member(
                link_member,
                members_by_name,
                resolved_payload_cache,
                resolved_member_path_cache,
                link_resolution_state,
            )
            if link_resolution_state.exhausted:
                state.complete = False
                _add_inconclusive_format_check(
                    result,
                    f"{layer_location}:{link_member.name}",
                    name="Layer Link Resolution Budget Check",
                    reason="oci_link_resolution_limit_exceeded",
                    message=(
                        f"Layer {normalized_layer_ref} link resolution exceeded "
                        f"the bounded work limit ({link_resolution_state.max_steps} steps)"
                    ),
                    context={
                        "layer": layer_ref,
                        "member": link_member.name,
                        "resolution_steps": link_resolution_state.steps,
                        "max_resolution_steps": link_resolution_state.max_steps,
                    },
                )
                break
            if payload_member is not None:
                key = (payload_member.offset_data, matched_ext)
                if key in scanned_payloads:
                    continue
                scanned_payloads.add(key)
            yield link_member, payload_member, matched_ext

    @package_work_scope()
    def scan(self, path: str) -> ScanResult:
        result = self._run_preflight_checks(path)
        if not result.success or result.has_errors:
            return result

        manifest_data: Any = None

        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                text = f.read()
            try:
                manifest_data = json.loads(text)
            except Exception:
                if HAS_YAML:
                    manifest_data = yaml.safe_load(text)
                else:
                    raise
        except Exception as e:
            _add_inconclusive_format_check(
                result,
                path,
                name="OCI Manifest Parse",
                reason="oci_manifest_parse_failed",
                message=f"Error parsing manifest: {e}",
                context={"exception_type": type(e).__name__},
            )
            result.finish(success=False)
            return result

        layer_paths = self._collect_layer_paths(manifest_data)

        manifest_dir = os.path.dirname(path)
        match_extension = _member_extension_matcher(get_model_extensions())
        scan_complete = True
        total_extracted_member_bytes = 0
        total_extraction_budget_exhausted = False

        for layer_ref in layer_paths:
            layer_location = f"{path}:{layer_ref}"
            normalized_layer_ref = self._normalize_layer_ref(layer_ref)
            layer_path, is_safe = sanitize_archive_path(layer_ref, manifest_dir)

            if not is_safe or not is_within_directory(manifest_dir, layer_path):
                scan_complete = False
                result.add_check(
                    name="Layer Path Traversal Protection",
                    passed=False,
                    message=f"Layer reference {layer_ref} attempted path traversal outside manifest directory",
                    severity=IssueSeverity.CRITICAL,
                    location=layer_location,
                    details={"layer": layer_ref, "resolved_path": layer_path},
                    rule_code="S405",
                )
                continue

            if not os.path.exists(layer_path):
                if self._is_remote_layer_ref(layer_ref):
                    scan_complete = False
                    _add_inconclusive_format_check(
                        result,
                        layer_location,
                        name="Remote Layer Resolution Check",
                        reason="oci_remote_layer_unavailable",
                        message=f"Remote layer was not scanned because it is not available locally: {layer_ref}",
                        context={"layer": layer_ref, "resolved_path": layer_path},
                    )
                    continue
                scan_complete = False
                _add_inconclusive_format_check(
                    result,
                    layer_location,
                    name="Layer File Existence Check",
                    reason="oci_layer_missing",
                    message=f"Layer not found: {layer_ref}",
                    context={"layer": layer_ref},
                )
                continue
            try:
                if not os.path.isfile(layer_path):
                    raise OSError("layer path is not a regular file")
                layer_size = os.path.getsize(layer_path)
                if self.max_layer_file_size > 0 and layer_size > self.max_layer_file_size:
                    scan_complete = False
                    _add_inconclusive_format_check(
                        result,
                        layer_location,
                        name="Layer File Size Check",
                        reason="oci_layer_size_limit_exceeded",
                        message=(
                            f"Layer {normalized_layer_ref} is too large to scan: "
                            f"{layer_size} bytes (max: {self.max_layer_file_size})"
                        ),
                        context={
                            "layer": layer_ref,
                            "normalized_layer": normalized_layer_ref,
                            "size": layer_size,
                            "max_file_size": self.max_layer_file_size,
                        },
                    )
                    continue

                preflight_member_limit = self._preflight_member_limit(
                    result,
                    layer_location,
                    layer_ref,
                    normalized_layer_ref,
                    layer_size,
                    self._gzip_stream_metrics(layer_path),
                )
                if preflight_member_limit is not None:
                    scan_complete = False
                    if preflight_member_limit == 0:
                        continue

                extracted_member_bytes = 0
                metadata_state = _LayerMetadataState()
                with tarfile.open(layer_path, "r:gz") as tar:
                    for member, payload, matched_ext in self._layer_payloads(
                        tar,
                        result,
                        path,
                        layer_ref,
                        metadata_state,
                        preflight_member_limit,
                        match_extension,
                    ):
                        outcome = self._scan_layer_payload_member(
                            tar,
                            result,
                            manifest_path=path,
                            layer_ref=layer_ref,
                            display_member=member,
                            payload_member=payload,
                            matched_ext=matched_ext,
                            extracted_member_bytes=extracted_member_bytes,
                            total_extracted_member_bytes=total_extracted_member_bytes,
                        )
                        if not outcome.success:
                            scan_complete = False
                        extracted_member_bytes += outcome.extracted_bytes
                        total_extracted_member_bytes += outcome.extracted_bytes
                        if outcome.layer_budget_exhausted or outcome.total_budget_exhausted:
                            total_extraction_budget_exhausted = outcome.total_budget_exhausted
                            break
                if not metadata_state.complete:
                    scan_complete = False
            except Exception as e:
                scan_complete = False
                _add_inconclusive_format_check(
                    result,
                    layer_location,
                    name="Layer Processing",
                    reason="oci_layer_processing_failed",
                    message=f"Error processing layer {layer_ref}: {e}",
                    context={"exception_type": type(e).__name__},
                )
            if total_extraction_budget_exhausted:
                break

        result.finish(success=scan_complete and not result.has_errors)
        return result
