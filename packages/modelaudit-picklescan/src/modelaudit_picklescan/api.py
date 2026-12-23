"""Public scanner entrypoints for standalone pickle analysis."""

from __future__ import annotations

import ast
import base64
import binascii
import codecs
import hashlib
import io
import math
import os
import pickletools
import re
import stat
import struct
import tempfile
import time
import zipfile
from _collections import OrderedDict as _CANONICAL_COLLECTIONS_ORDERED_DICT
from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from enum import Enum, auto
from importlib import import_module
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any, BinaryIO, Literal, cast

from . import _source_parser
from ._storage_literals import _STANDARD_BASE64, StorageLiteralMatcher, base64_token_segments
from .call_graph import (
    _BUILTIN_SINK_NAMES,
    _PYTORCH_FIXED_STORAGE_ITEM_SIZES,
    _SOURCE_BACKED_FRAMEWORK_IDENTITY_REFERENCES,
    CallGraphFinding,
    UnanalyzedCallGraphReference,
    _begin_shared_source_report,
    _CallGraphAnalysisLimitError,
    _ensure_shared_source_snapshot_stable,
    _find_module_spec_without_imports,
    _interpreter_reference_is_trusted,
    _is_skippable_pytorch_storage_persistent_id_reference,
    _isolated_source_analysis,
    _module_spec_fields_without_hooks,
    _read_bounded_regular_file,
    _resolve_class_target,
    _runtime_module_attribute_without_hooks,
    _source_class_context,
    _source_has_importable_untrusted_cache,
    class_static_attribute_lookup_is_proven_source_backed,
    find_analyzed_callable_call_graph_global_positions,
    find_dangerous_call_graphs,
    find_startup_hook_write_call_graphs,
    find_unanalyzed_callable_call_graph_references,
    has_unanalyzed_call_graph_import_references,
    import_only_module_load_is_proven_safe_for_invocation,
    import_only_module_requires_origin_review,
    import_only_reference_is_proven_trusted,
    import_only_reference_is_proven_trusted_for_pickle_invocation,
    module_annotation_lookup_is_inert,
    module_initialization_is_proven_inert,
    module_is_loaded_without_import_hooks,
    shared_source_fingerprint_metadata,
    shared_source_sensitive_caches,
)
from .call_graph import _PYTORCH_STORAGE_REFERENCES as _PYTORCH_STORAGE_GLOBALS
from .options import ScanOptions
from .report import CoverageSummary, Finding, Notice, PickleReport, SafetyVerdict, ScanError, ScanStatus, Severity
from .zip_reader import at_deflate_end, open_member, valid_empty_deflate
from .zip_reader import equivalent_name as _equivalent_zip_name

_CANONICAL_DISTRIBUTION_LOOKUP = importlib_metadata.distribution
_RUST_STREAM_READ_CHUNK_SIZE = 1024 * 1024
_CALL_GRAPH_SOURCE_FINGERPRINTS_KEY = "call_graph_source_fingerprints"
_SOURCE_INDEPENDENT_BUILTIN_MODULES = frozenset({"builtins"})
_NESTED_EXECUTION_FINDING_RULE_CODES = frozenset({"S213", "S601", "S602"})
_PYTORCH_ZIP_METADATA_BASENAMES = frozenset({"version", "byteorder"})
_PYTORCH_CHECKPOINT_SUFFIXES = frozenset({".pt", ".pth", ".ckpt"})
_PICKLE_MEMBER_SUFFIXES = (".pkl", ".pickle")
_PICKLE_BINARY_PROTOCOL_PREFIXES = (b"\x80\x01", b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")
# Complete two-byte prefixes cannot overlap. Stop before a partial prefix at the probe boundary.
_PICKLE_PROTOCOL_RE = re.compile(b"|".join(map(re.escape, _PICKLE_BINARY_PROTOCOL_PREFIXES)))
_PICKLE_OPCODE_BYTES = frozenset(ord(opcode.code) for opcode in pickletools.opcodes)
_PICKLE_SECURITY_RELEVANT_OPCODES = frozenset(
    {
        "BINPERSID",
        "BUILD",
        "EXT1",
        "EXT2",
        "EXT4",
        "GLOBAL",
        "INST",
        "NEWOBJ",
        "NEWOBJ_EX",
        "OBJ",
        "PERSID",
        "REDUCE",
        "STACK_GLOBAL",
    }
)
_PICKLE_EXTENSION_OPCODES = frozenset({"EXT1", "EXT2", "EXT4"})
_PICKLE_MARK_OPCODE_BYTE = ord("(")
_PICKLE_DISCOVERY_SHORT_PROBE_BYTES = 16
_PICKLE_DISCOVERY_LONG_PROBE_BYTES = 64 * 1024
_TRUSTED_STORAGE_PICKLE_PROBE_BYTES = 4 * 1024
_PICKLE_FRAME_OPCODE = b"\x95"
_PROTO0_1_START_BYTES = b"()]}cilp0FGIJKLMNPSTUVX"
_PROTO0_1_MAX_PROBE_OPCODES = _PICKLE_DISCOVERY_LONG_PROBE_BYTES
_PROTO0_1_IGNORABLE_TRAILING_BYTES = b" \t\r\n\x00"
_PROTO0_1_TEXT_WHITESPACE_BYTES = b" \t\r\n"
_PROTO0_GLOBAL_OR_INST_PREFIX_WITHOUT_NEWLINE_RE = re.compile(rb"[ci][A-Za-z_][A-Za-z0-9_.]*")
# Bound each match's repetition stack; callers continue from the exact end.
_REPEATED_TRIVIAL_STREAM_RE = re.compile(rb"(?:(?:N|I[+-]?\d+\n)\.[ \t\r\n\x00]*){1,4096}")
_PROTO0_GLOBAL_NAME_START_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")
_PROTO0_GLOBAL_NAME_BYTES = _PROTO0_GLOBAL_NAME_START_BYTES | frozenset(b"0123456789.")
_PICKLE_DISCOVERY_PADDING_PROBE_BYTES = 256 * 1024
_PICKLE_DISCOVERY_NUL_PADDING_VERIFY_CHUNK_BYTES = 64 * 1024
_PICKLE_DISCOVERY_NUL_PADDING_VERIFY_BUDGET_BYTES = 64 * 1024 * 1024
_PROTO0_1_PREFIX_TRUNCATION_ERROR_PREFIXES = (
    "pickle exhausted before seeing STOP",
    "no newline found when trying to read ",
    "not enough data in stream to read ",
)
_PICKLE_FRAME_OPCODE_BYTES = 9
_PICKLE_INCOMPLETE_FRAME_MIN_PAYLOAD_OPCODES = 4
_PICKLE_NUMBER_OPCODES = frozenset(
    {"BININT", "BININT1", "BININT2", "INT", "LONG", "LONG1", "LONG4", "FLOAT", "BINFLOAT"}
)
_PROTO0_1_TRIVIAL_LEADING_OPCODES = frozenset(
    {
        "MARK",
        "POP",
        "PUT",
        "EMPTY_TUPLE",
        "EMPTY_LIST",
        "EMPTY_DICT",
        "LIST",
        *_PICKLE_NUMBER_OPCODES,
        "NONE",
        "NEWTRUE",
        "NEWFALSE",
        "STRING",
        "BINSTRING",
        "SHORT_BINSTRING",
        "UNICODE",
        "BINUNICODE",
        "SHORT_BINUNICODE",
    }
)
_PROTO0_1_LITERAL_OPCODES = frozenset(
    {
        "STRING",
        "BINSTRING",
        "SHORT_BINSTRING",
        "UNICODE",
        "BINUNICODE",
        "BINUNICODE8",
        "SHORT_BINUNICODE",
    }
)
_PICKLE_BINARY_BYTE_LITERAL_OPCODES = frozenset({"BINBYTES", "SHORT_BINBYTES", "BINBYTES8", "BYTEARRAY8"})
_PICKLE_BINARY_BYTE_LITERAL_START_BYTES = b"BC\x8e\x96"
_PICKLE_LITERAL_OPCODES = _PROTO0_1_LITERAL_OPCODES | _PICKLE_BINARY_BYTE_LITERAL_OPCODES
_BASE64_NESTED_LITERAL_TOKEN_RE = re.compile(
    rb"[A-Za-z0-9+/_-][A-Za-z0-9+/_=\-\s\r\n\t!\"#$%&'()*.,:;<>?@\[\]\\^`{|}~]{7,}"
)
# Drop separators and normalize URL-safe tokens without allocating a fragment per match.
_BASE64_SEPARATORS = re.sub(rb"[A-Za-z0-9+/_=-]", b"", bytes(range(256)))
_HEX_NESTED_LITERAL_TOKEN_RE = re.compile(rb"[0-9A-Fa-f][0-9A-Fa-f\s\r\n\t]{15,}")
_RAW_NESTED_TEXT_SECURITY_PICKLE_START_BYTES = b"\x80(cioRbP\x82\x83\x84"
_RAW_NESTED_BINARY_SECURITY_PICKLE_START_BYTES = b"\x8c\x8d\x95"
_HEADERLESS_BINARY_PICKLE_START_BYTES = (
    _RAW_NESTED_BINARY_SECURITY_PICKLE_START_BYTES + _PICKLE_BINARY_BYTE_LITERAL_START_BYTES
)
_RAW_NESTED_SECURITY_PICKLE_START_BYTES = (
    _RAW_NESTED_TEXT_SECURITY_PICKLE_START_BYTES + _RAW_NESTED_BINARY_SECURITY_PICKLE_START_BYTES
)
_BINARY_EXTENSION_SECURITY_OPCODE_BYTES = b"\x82\x83\x84"
_BINARY_EXTENSION_OPCODE_OPERAND_LENGTHS = {0x82: 1, 0x83: 2, 0x84: 4}
# Byte widths after the opcode: a payload length field or a fixed operand.
_BINARY_LENGTH_WIDTHS = {
    **dict.fromkeys(b"CU\x8a\x8c", 1),
    **dict.fromkeys(b"BTX\x8b", 4),
    **dict.fromkeys(b"\x8d\x8e\x96", 8),
}
_FIXED_OPERAND_WIDTHS = {
    **_BINARY_EXTENSION_OPCODE_OPERAND_LENGTHS,
    **dict.fromkeys(b"Khq", 1),
    ord("M"): 2,
    **dict.fromkeys(b"Jjr", 4),
    ord("G"): 8,
}
_BINARY_SECURITY_OPCODE_REQUIRING_EXISTING_STACK_BYTES = b"\x81\x92\x93"
_MAX_RAW_NESTED_PICKLE_CANDIDATES = 64
_MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES = 8 * 1024
_MAX_NESTED_LITERAL_SCAN_DEPTH = 8
_MAX_NESTED_PROBE_WORK = 4096
_RAW_NESTED_SECURITY_PICKLE_TEXT_MARKERS = (
    b"builtins\neval\n",
    b"builtins\nexec\n",
    b"__builtin__\neval\n",
    b"__builtin__\nexec\n",
    b"os\npopen\n",
    b"os\nsystem\n",
    b"nt\npopen\n",
    b"nt\nsystem\n",
    b"posix\npopen\n",
    b"posix\nsystem\n",
    b"subprocess\nPopen\n",
    b"subprocess\ncall\n",
    b"subprocess\ncheck_call\n",
    b"subprocess\ncheck_output\n",
    b"subprocess\ngetoutput\n",
    b"subprocess\ngetstatusoutput\n",
    b"subprocess\nrun\n",
    b"commands\ngetoutput\n",
    b"commands\ngetstatusoutput\n",
)
_LITERAL_MATCHER = StorageLiteralMatcher()
_ZIP_MEMBER_FLAGS = (
    "analysis_incomplete",
    "import_references_truncated",
    "callable_invocations_truncated",
    "non_allowlisted_global_imports_truncated",
)
_MAX_PYTORCH_ZIP_ENTRIES = 10_000
_MAX_ZIP_DIRECTORY_BYTES = 64 * 1024 * 1024
_MAX_PYTORCH_ZIP_PICKLE_DISCOVERY_PROBE_BYTES = 4 * 1024 * 1024
_MAX_PYTORCH_ZIP_PICKLE_MEMBERS = 256
_MAX_PYTORCH_ZIP_PICKLE_MEMBER_BYTES = 512 * 1024 * 1024
_MAX_PYTORCH_ZIP_PICKLE_TOTAL_MEMBER_BYTES = 512 * 1024 * 1024
_MAX_PYTORCH_ZIP_STORAGE_REFERENCE_DATA_PICKLE_BYTES = 10 * 1024 * 1024
_MAX_PYTORCH_ZIP_STORAGE_REFERENCE_TOTAL_DATA_PICKLE_BYTES = 64 * 1024 * 1024
_PYTORCH_STORAGE_TRUST_MAX_OPCODES = 100_000
_PYTORCH_LARGE_STORAGE_PID_MAX_OPCODES = 256_000
_PYTORCH_LARGE_STORAGE_PID_MAX_PROVENANCE_NODES = 2_000_000
_PYTORCH_STORAGE_TRUST_MAX_PROVENANCE_NODES = 100_000
_PYTORCH_STORAGE_TRUST_MAX_STACK_DEPTH = 1024
_PYTORCH_STORAGE_TRUST_MAX_MEMO_ENTRIES = 100_000
_PYTORCH_STORAGE_TRUST_MAX_TUPLE_WIDTH = 64
_PYTORCH_STORAGE_TRUST_MAX_REFERENCED_KEYS = 10_000
_PYTORCH_STORAGE_TRUST_MAX_TENSOR_INDEX = 2**63 - 1
_RUST_EXTENSION_MODULE = "modelaudit_picklescan._rust"
_MAX_INERT_INITIALIZATION_MODULES = 32
_SAFE_NUMPY_RECONSTRUCT_MAX_PAYLOAD_BYTES = 10 * 1024 * 1024
_SAFE_NUMPY_RECONSTRUCT_MAX_OPCODES = 100_000
_PROOF_MAX_KEY_LENGTH = 4096
_TRUSTED_REFERENCE_RECONSTRUCTION_OPCODES = frozenset({"BUILD", "NEWOBJ", "NEWOBJ_EX"})
_PYTORCH_STORAGE_TRUST_MAX_TENSOR_INDEX_TEXT = str(_PYTORCH_STORAGE_TRUST_MAX_TENSOR_INDEX)
_PYTORCH_STORAGE_ITEM_SIZES = _PYTORCH_FIXED_STORAGE_ITEM_SIZES.copy()
_TRUSTED_REDUCE_WITHOUT_SOURCE_ANALYSIS_REFERENCES = frozenset(
    {
        ("string", "Formatter"),
        ("weakref", "proxy"),
        ("weakref", "ref"),
    }
)
_TRUSTED_RECONSTRUCTION_WITHOUT_SOURCE_ANALYSIS_REFERENCES = frozenset(
    {
        ("_frozen_importlib", "ModuleSpec"),
        ("string", "Formatter"),
        ("weakref", "proxy"),
        ("weakref", "ref"),
    }
)
_NUMPY_RECONSTRUCT_REFERENCES = frozenset(
    {
        ("numpy._core.multiarray", "_reconstruct"),
        ("numpy.core.multiarray", "_reconstruct"),
    }
)
_NUMPY_NDARRAY_REFERENCES = frozenset({("numpy", "ndarray")})
_NUMPY_DTYPE_REFERENCES = frozenset({("numpy", "dtype")})
_NUMPY_SAFE_OBJECT_RECONSTRUCTION_REFERENCES = (
    _NUMPY_RECONSTRUCT_REFERENCES | _NUMPY_NDARRAY_REFERENCES | _NUMPY_DTYPE_REFERENCES
)
_CODECS_ENCODE_REFERENCES = frozenset({("_codecs", "encode")})
_TRUSTED_STATIC_GETATTR_RECONSTRUCTIONS = frozenset(
    {
        ("ultralytics.nn.modules.head", "Detect", "forward"),
    }
)
_GETATTR_RESOLVED_SOURCE_PROOF_POSITION = -10_002
_ZIP_EOCD_SIGNATURE = b"PK\x05\x06"
_ZIP_EOCD_MIN_SIZE = 22
_ZIP_MAX_COMMENT_SIZE = 0xFFFF
_ZIP64_EOCD_LOCATOR_SIGNATURE = b"PK\x06\x07"
_ZIP64_EOCD_LOCATOR_SIZE = 20
_ZIP64_EOCD_SIGNATURE = b"PK\x06\x06"
_ZIP64_EOCD_MIN_SIZE = 56
_ZIP64_SENTINEL_ENTRY_COUNT = 0xFFFF


def _source_backed_import_requires_initialization_proof(
    reference: tuple[str, str],
    *,
    suppress_safe_numpy_reconstruct: bool = False,
) -> bool:
    if suppress_safe_numpy_reconstruct and reference in _NUMPY_SAFE_OBJECT_RECONSTRUCTION_REFERENCES:
        return False
    return reference in _SOURCE_BACKED_FRAMEWORK_IDENTITY_REFERENCES


class _StreamShortReadError(ValueError):
    def __init__(self) -> None:
        super().__init__("Stream ended before the declared size was read")


class _PickleDiscoveryProbeBudgetExceeded(ValueError):
    """Raised when another hidden ZIP-member probe would exceed the byte budget."""


class _PytorchZipNulPaddingVerificationBudgetExceeded(_PickleDiscoveryProbeBudgetExceeded):
    """Raised when validating one all-NUL storage member exceeds its allowance."""


class _PytorchZipDeadlineExceeded(TimeoutError):
    """Raised when Python-side PyTorch ZIP analysis exceeds ScanOptions.timeout_s."""


@dataclass(frozen=True)
class _PickleGlobalRef:
    module: str
    name: str
    position: int = field(compare=False)


@dataclass(frozen=True)
class _PytorchStorageRef:
    key: str
    module: str
    name: str
    location: str
    element_count: int
    item_size: int | None


@dataclass
class _PytorchOrderedDictState:
    mutated: bool = False
    used_as_hooks: bool = False
    contains_untrusted_storage: bool = False
    keys_with_tracked_provenance: set[object] = field(default_factory=set)
    key_hashes: dict[int, set[object]] = field(default_factory=dict)


class _ProofDictionary(dict[Any, Any]):
    __slots__ = ("key_hashes",)

    def __init__(self) -> None:
        super().__init__()
        self.key_hashes: dict[int, set[object]] = {}


class _PytorchDictionaryState(_ProofDictionary):
    __slots__ = ("contains_untrusted_storage",)

    def __init__(self) -> None:
        super().__init__()
        self.contains_untrusted_storage = False


@dataclass(frozen=True)
class _AbstractGlobal:
    module: str
    name: str


class _AbstractValue(Enum):
    BYTES = auto()
    NUMPY_DTYPE = auto()
    NUMPY_ARRAY_SEED = auto()
    NUMPY_ARRAY = auto()


@dataclass(frozen=True)
class _AbstractCallResult:
    function: object
    args: object


@dataclass(frozen=True)
class _PytorchStorageReferenceParse:
    """An incomplete parse supplies no trust evidence. Keep each result's collections independent."""

    referenced_keys: set[str] = field(default_factory=set)
    storage_refs_by_key: dict[str, _PytorchStorageRef] = field(default_factory=dict)
    storage_global_positions: set[int] = field(default_factory=set)
    canonical_tensor_rebuild_invocations: set[tuple[int, int]] = field(default_factory=set)
    parse_complete: bool = False
    all_persistent_ids_are_pytorch_storage: bool = False
    discarded_tracked_storage_references: bool = False
    used_streaming_batch_compaction: bool = False
    accepted_oversized_state_batch: bool = False
    first_legacy_pid_position: int | None = None
    unverified_keys: set[str] = field(default_factory=set)
    rejected_at_stop: bool = False


@dataclass(frozen=True)
class _PytorchZipDataPickleTrust:
    storage_keys: set[str]
    canonical_tensor_rebuild_invocations: frozenset[tuple[int, int]]
    first_legacy_pid_position: int | None = None


@dataclass(frozen=True)
class _PytorchZipStorageEntries:
    # For incomplete proofs, True means a PID was observed. Both values
    # require independent probing and neither grants a safety exemption.
    fallback_entries: dict[int, bool] = field(default_factory=dict)
    initial_probe_bytes: dict[int, int] = field(default_factory=dict)
    expanded_trust_entry_ids: set[int] = field(default_factory=set)
    trusted_data_pkl_by_name: dict[str, _PytorchZipDataPickleTrust] = field(default_factory=dict)


_ABSTRACT_MARK = object()
_ABSTRACT_UNKNOWN = object()


def _open_scan_file(path: Path) -> BinaryIO:
    # Reject devices before opening. O_NONBLOCK also closes the race where
    # a regular file is replaced by a FIFO after stat. Follow legitimate
    # symlinks and use only the descriptor for subsequent size and reads.
    if not stat.S_ISREG(path.stat().st_mode):
        raise OSError("Expected a regular model file")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("Expected a regular model file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


class PickleScanner:
    """State-light scanner facade configured only by scan options.

    The standalone package uses the Rust scanner directly; there is no Python
    engine selector or runtime fallback behind this facade.
    """

    def __init__(self, options: ScanOptions | None = None) -> None:
        self.options = ScanOptions() if options is None else options

    def scan_bytes(
        self,
        data: bytes | bytearray | memoryview,
        *,
        source: str = "<bytes>",
        enrich_call_graph: bool = True,
    ) -> PickleReport:
        """Scan a raw pickle byte payload."""
        deadline = time.monotonic() + self.options.timeout_s
        payload = bytes(data)
        with _source_parser.scan_budget(deadline):
            report = _scan_pickle_payload_native(
                payload,
                source=source,
                options=self.options,
                deadline=deadline,
                bytes_total=len(payload),
                enrich_call_graph=enrich_call_graph,
            )
        return self._check_report_deadline(report, deadline)

    def _check_report_deadline(self, report: PickleReport, deadline: float) -> PickleReport:
        if time.monotonic() < deadline:
            return report
        fingerprints = dict(report.private_metadata.get(_CALL_GRAPH_SOURCE_FINGERPRINTS_KEY, {}))
        fingerprints["reusable"] = False
        report = _with_call_graph_source_fingerprint_metadata(report, fingerprints)
        is_zip = report.metadata.get("container_type") == "pytorch_zip"
        code = "pytorch_zip_scan_timeout" if is_zip else "timeout"
        # Native scans receive only the remaining budget. Keep their opcode
        # evidence but report the caller's timeout, not the internal remainder.
        details = {"timeout_s": self.options.timeout_s, "analysis_incomplete": True}
        if any(notice.code == code for notice in report.notices):
            notices = tuple(
                replace(n, details={**n.details, **details}) if n.code == code else n for n in report.notices
            )
        else:
            notice = Notice(
                message="Pickle analysis stopped at the configured timeout",
                location=report.source,
                code=code,
                details=details,
            )
            notices = (*report.notices, notice)
        return replace(
            _with_incomplete_analysis(report),
            notices=notices,
            coverage=replace(report.coverage, raw_scan_complete=False, opcode_scan_complete=False),
        )

    def scan_stream(
        self,
        stream: BinaryIO,
        *,
        source: str = "<stream>",
        size: int | None = None,
        enrich_call_graph: bool = True,
        _pytorch_zip_storage_member_sizes: Mapping[str, int] | None = None,
        _deadline: float | None = None,
    ) -> PickleReport:
        """Scan pickle bytes from the current position of a binary stream."""
        deadline = time.monotonic() + self.options.timeout_s
        if _deadline is not None:
            deadline = min(deadline, _deadline)
        size = _normalize_stream_size(size)
        try:
            position_offset = stream.tell()
        except (AttributeError, OSError, ValueError):
            position_offset = 0

        try:
            # Resolve a provider's policy in order, once, before consuming the stream.
            known_limit = self.options.max_known_stream_read_bytes
            spool_limit = self.options.max_unbounded_stream_read_bytes
            limit = spool_limit if size is None else known_limit
            payload, read_status = _read_stream_payload(
                stream, size, limit=limit, spool_limit=spool_limit, deadline=deadline
            )
            if read_status == ScanStatus.ERROR and not payload:
                raise _StreamShortReadError()
        except Exception as error:
            return _scan_error_report(
                source=source,
                message=f"Could not read pickle stream: {error!s}",
                category="short_read" if isinstance(error, _StreamShortReadError) else "io_error",
                exception=error,
                bytes_total=size,
            )

        # Scan even a partial payload. Only Python knows whether coverage stopped at
        # a configured limit, a premature EOF or an unverified stream boundary.
        with _source_parser.scan_budget(deadline):
            report = _scan_pickle_payload_native(
                payload,
                source=source,
                options=self.options,
                deadline=deadline,
                bytes_total=len(payload) if read_status != ScanStatus.COMPLETE and size is not None else size,
                position_offset=position_offset,
                enrich_call_graph=enrich_call_graph,
            )
            if read_status is None:
                # The native engine saw only the buffered prefix.
                report = replace(report, coverage=replace(report.coverage, bytes_total=size))
                return self._check_report_deadline(report, deadline)
            if read_status != ScanStatus.COMPLETE:
                report = _with_incomplete_stream(
                    report,
                    source=source,
                    bytes_read=len(payload),
                    bytes_total=size,
                    limit=limit,
                    stream_start_offset=0 if size is None else position_offset,
                    status=read_status,
                )
            elif _pytorch_zip_storage_member_sizes is not None:
                trusted_data_pkl = _trusted_pytorch_data_pkl_from_storage_member_sizes(
                    payload, _pytorch_zip_storage_member_sizes
                )
                if trusted_data_pkl is not None:
                    report = _without_trusted_pytorch_data_pkl_findings(
                        report, trusted_data_pkl, remove_persistent_ids=False
                    )
        return self._check_report_deadline(report, deadline)

    def scan_file(self, path: str | Path, *, enrich_call_graph: bool = True) -> PickleReport:
        """Scan a pickle file path, including pickle members in PyTorch ZIP containers."""
        deadline = time.monotonic() + self.options.timeout_s
        source = str(path)
        path_obj = Path(path)
        size: int | None = None
        try:
            with _source_parser.scan_budget(deadline), _open_scan_file(path_obj) as handle:
                size = os.fstat(handle.fileno()).st_size
                report = None
                if handle.read(4) == b"PK\x03\x04" or zipfile.is_zipfile(handle):
                    handle.seek(0)
                    report = self._scan_pytorch_zip_file(
                        handle,
                        deadline=deadline,
                        source=source,
                        size=size,
                        enrich_call_graph=enrich_call_graph,
                    )
                    if report is None and _has_pytorch_checkpoint_suffix(path_obj):
                        return _scan_error_report(
                            source=source,
                            category="unsupported_zip_container",
                            exception=ValueError(
                                "ZIP archive is not a PyTorch checkpoint and cannot be scanned as a pickle stream"
                            ),
                            bytes_total=size,
                            details={"analysis_incomplete": True},
                            metadata={"container_type": "zip", "analysis_incomplete": True},
                        )
                if report is None:
                    handle.seek(0)
                    report = self.scan_stream(
                        handle,
                        source=source,
                        size=size,
                        enrich_call_graph=enrich_call_graph,
                        _deadline=deadline,
                    )
            return self._check_report_deadline(report, deadline)
        except OSError as error:
            return _scan_error_report(
                source=source,
                message=f"Could not read pickle file: {error!s}",
                category="io_error",
                exception=error,
                bytes_total=None,
            )
        except zipfile.BadZipFile as error:
            return _scan_error_report(
                source=source,
                message=f"Could not read PyTorch ZIP file: {error!s}",
                category="zip_error",
                exception=error,
                bytes_total=size,
            )

    def _scan_pytorch_zip_file(
        self,
        path_or_stream: Path | BinaryIO,
        *,
        source: str,
        size: int,
        enrich_call_graph: bool = True,
        deadline: float | None = None,
    ) -> PickleReport | None:
        if deadline is None:
            deadline = time.monotonic() + self.options.timeout_s
        try:
            if isinstance(path_or_stream, Path):
                with _open_scan_file(path_or_stream) as handle:
                    return self._scan_pytorch_zip_file(
                        handle, source=source, size=size, enrich_call_graph=enrich_call_graph, deadline=deadline
                    )
            directory = _read_zip_directory(path_or_stream, size)
            if directory is None:
                path_or_stream.seek(0)
                return self.scan_stream(
                    path_or_stream, source=source, size=size, enrich_call_graph=enrich_call_graph, _deadline=deadline
                )
            preflight_entry_count, directory_start, directory_end, literal_start, containment = directory
            _check_pytorch_zip_deadline(deadline)
            if preflight_entry_count > _MAX_PYTORCH_ZIP_ENTRIES:
                return _pytorch_zip_entry_limit_report(
                    source=source,
                    size=size,
                    entry_count=preflight_entry_count,
                )

            wide_records = _preflight_zip_records(
                path_or_stream, preflight_entry_count, directory_start, directory_end, deadline
            )
            try:
                container = zipfile.ZipFile(path_or_stream, "r")
            except (UnicodeDecodeError, NotImplementedError) as error:
                raise zipfile.BadZipFile("Invalid or unsupported ZIP central directory metadata") from error
            with container as archive:
                entries = _bounded_zip_entries(archive, source=source, size=size)
                _check_pytorch_zip_deadline(deadline)
                if isinstance(entries, PickleReport):
                    return entries
                if archive.start_dir != directory_start:
                    raise zipfile.BadZipFile("Conflicting ZIP directory offsets")
                _validate_zip_layout(
                    path_or_stream,
                    entries,
                    preflight_entry_count,
                    directory_start,
                    deadline,
                    literal_start,
                    {id(info) for n, info in enumerate(archive.infolist()) if n in wide_records},
                )
                if literal_start:
                    if _has_pytorch_zip_metadata(entries) or any(Path(e.filename).name == "data.pkl" for e in entries):
                        raise zipfile.BadZipFile("Conflicting checkpoint ZIP offsets")
                    path_or_stream.seek(0)
                    outer = self.scan_stream(
                        path_or_stream,
                        source=source,
                        size=size,
                        enrich_call_graph=enrich_call_graph,
                        _deadline=deadline,
                    )
                    if containment in ("control_limit", "text_limit"):
                        limit = "control" if containment == "control_limit" else "text"
                        notice = Notice(
                            code=f"zip_literal_{limit}_limit",
                            message=f"ZIP-bearing pickle exceeded the {limit} validation budget",
                            location=source,
                            details={"analysis_incomplete": True},
                        )
                        return _with_incomplete_analysis(outer, notices=(notice,))
                    return outer
                if not _has_pytorch_zip_metadata(entries):
                    return None

                pickle_entries, discovery_notices, trusted_data_pkl_by_name = _discover_pytorch_zip_pickle_entries(
                    archive,
                    entries,
                    source=source,
                    options=self.options,
                    deadline=deadline,
                )
                discovery_blocked = any(
                    notice.code in {"pytorch_zip_pickle_discovery_probe_budget", "pytorch_zip_unsupported_compression"}
                    for notice in discovery_notices
                )
                if not pickle_entries and not discovery_blocked:
                    return None

                reports: list[PickleReport] = []
                skipped_notices: list[Notice] = list(discovery_notices)
                scanned_pickle_member_bytes = 0
                budget_skipped_entries: list[zipfile.ZipInfo] = []
                for entry in pickle_entries:
                    if time.monotonic() >= deadline:
                        break  # Combine findings from completed members before reporting the timeout.
                    member_name = entry.filename
                    member_source = f"{source}:{member_name}"
                    # Native locations repeat this label for each finding. Keep
                    # the full name once in pickle_files, not on every opcode.
                    if len(member_source) > 512:
                        digest = hashlib.sha256(member_source.encode("utf-8", "surrogatepass")).hexdigest()
                        member_source = f"{member_source[:200]}...[sha256={digest}]...{member_source[-200:]}"
                    if entry.file_size > _MAX_PYTORCH_ZIP_PICKLE_MEMBER_BYTES:
                        skipped_notices.append(
                            _zip_coverage_notice(
                                member_source,
                                "pytorch_zip_member_size_limit",
                                "PyTorch ZIP pickle member skipped because it exceeds the standalone member scan limit",
                                member_name=member_name,
                                member_size=entry.file_size,
                                max_member_size=_MAX_PYTORCH_ZIP_PICKLE_MEMBER_BYTES,
                            )
                        )
                        continue
                    if (
                        len(reports) >= _MAX_PYTORCH_ZIP_PICKLE_MEMBERS
                        or scanned_pickle_member_bytes + entry.file_size > _MAX_PYTORCH_ZIP_PICKLE_TOTAL_MEMBER_BYTES
                    ):
                        budget_skipped_entries.append(entry)
                        continue
                    scanned_pickle_member_bytes += entry.file_size
                    try:
                        with open_member(archive, entry, self.options.max_known_stream_read_bytes) as member_stream:
                            member_report = self.scan_stream(
                                cast(BinaryIO, member_stream),
                                source=member_source,
                                size=entry.file_size,
                                enrich_call_graph=enrich_call_graph,
                                _deadline=deadline,
                            )
                        trusted_data_pkl = trusted_data_pkl_by_name.get(member_name)
                        if trusted_data_pkl is not None:
                            member_report = _without_trusted_pytorch_data_pkl_findings(
                                member_report,
                                trusted_data_pkl,
                            )
                        # Enrichment and storage proofs have consumed the invocation
                        # and import lists. Release them before reading another member.
                        member_report = replace(
                            member_report,
                            metadata={
                                flag: True for flag in _ZIP_MEMBER_FLAGS if member_report.metadata.get(flag) is True
                            },
                        )
                        reports.append(member_report)
                    except Exception as error:
                        reports.append(
                            _scan_error_report(
                                source=member_source,
                                message=f"Could not read PyTorch ZIP pickle member: {error!s}",
                                category="zip_error",
                                exception=error,
                                bytes_total=entry.file_size,
                            )
                        )

                if budget_skipped_entries:
                    pickle_member_count = len(pickle_entries)
                    total_pickle_member_bytes = sum(entry.file_size for entry in pickle_entries)
                    skipped_notices.append(
                        _zip_coverage_notice(
                            source,
                            "pytorch_zip_pickle_member_budget",
                            "PyTorch ZIP analysis stopped scanning pickle members because the archive "
                            "exceeds the standalone aggregate pickle-member budget",
                            pickle_member_count=pickle_member_count,
                            scanned_pickle_member_count=len(reports),
                            skipped_pickle_member_count=len(budget_skipped_entries),
                            max_pickle_members=_MAX_PYTORCH_ZIP_PICKLE_MEMBERS,
                            total_pickle_member_bytes=total_pickle_member_bytes,
                            scanned_pickle_member_bytes=scanned_pickle_member_bytes,
                            max_total_pickle_member_bytes=_MAX_PYTORCH_ZIP_PICKLE_TOTAL_MEMBER_BYTES,
                            skipped_pickle_members=[entry.filename for entry in budget_skipped_entries[:10]],
                        )
                    )

                report = _combine_pytorch_zip_reports(
                    source=source,
                    size=size,
                    entry_count=len(entries),
                    pickle_entries=pickle_entries,
                    member_reports=reports,
                    extra_notices=tuple(skipped_notices),
                )
            return self._check_report_deadline(report, deadline)
        except _PytorchZipDeadlineExceeded:
            return _pytorch_zip_notice_report(
                source=source,
                size=size,
                message="PyTorch ZIP analysis stopped at the configured timeout",
                code="pytorch_zip_scan_timeout",
                details={"timeout_s": self.options.timeout_s},
            )


def scan_bytes(
    data: bytes | bytearray | memoryview,
    *,
    source: str = "<bytes>",
    options: ScanOptions | None = None,
    enrich_call_graph: bool = True,
) -> PickleReport:
    """Convenience wrapper around :meth:`PickleScanner.scan_bytes`."""
    return PickleScanner(options=options).scan_bytes(data, source=source, enrich_call_graph=enrich_call_graph)


def scan_stream(
    stream: BinaryIO,
    *,
    source: str = "<stream>",
    size: int | None = None,
    options: ScanOptions | None = None,
    enrich_call_graph: bool = True,
) -> PickleReport:
    """Convenience wrapper around :meth:`PickleScanner.scan_stream`."""
    return PickleScanner(options=options).scan_stream(
        stream,
        source=source,
        size=size,
        enrich_call_graph=enrich_call_graph,
    )


def scan_file(
    path: str | Path,
    *,
    options: ScanOptions | None = None,
    enrich_call_graph: bool = True,
) -> PickleReport:
    """Convenience wrapper around :meth:`PickleScanner.scan_file`."""
    return PickleScanner(options=options).scan_file(path, enrich_call_graph=enrich_call_graph)


_ZipContainment = Literal["validated", "text_limit", "control_limit"]


def _zip_inside_pickle_literal(handle: BinaryIO, start: int, end: int) -> _ZipContainment | None:
    """Check containment and default Python 3 encodings (legacy ASCII and Unicode UTF-8)."""
    text_limit = False
    # Advance only over complete preceding opcodes. Stop before the
    # containing literal, which may extend beyond the ZIP at both ends.
    if start <= 0:
        return None
    # Seek over previous length-delimited byte operands, retaining a
    # bounded read budget for control opcodes. Validate text separately,
    # since a decoding error also invalidates the containing pickle view.
    text_budget = 256 * 1024
    pos = frame_end = 0
    budget = 256 * 1024
    window_start = 0
    prefix = b""
    stream = io.BytesIO()
    ops = pickletools.genops(stream)
    while pos < start:
        if pos >= window_start + len(prefix):
            # Start small at jumps. Read the next length header before
            # spending a full control window on a skipped literal.
            size = min(start - pos, 256, budget)
            if size <= 0:
                return "control_limit"
            handle.seek(pos)
            prefix = handle.read(size)
            if len(prefix) != size:
                return None
            budget -= size
            window_start = pos
            stream = io.BytesIO(prefix)
            ops = pickletools.genops(stream)
        local = pos - window_start
        op = prefix[local]
        text = op in b"UTX\x8c\x8d"
        if text or op in _PICKLE_BINARY_BYTE_LITERAL_START_BYTES:
            width = _BINARY_LENGTH_WIDTHS[op]
            content = pos + 1 + width
            if content > start:
                return None
            handle.seek(pos + 1)
            length = handle.read(width)
            if len(length) != width:
                return None
            limit = content + int.from_bytes(length, "little")
            if (op == ord("T") and length[-1] >= 128) or pos < frame_end < limit:
                return None
            # Legacy BINSTRINGs may load as bytes. If entirely before
            # this ZIP, their spelling cannot affect containment. Let the
            # native scanner interpret them as it would for scan_bytes.
            if op in b"UT" and limit <= start:
                text = False
            length_bytes = limit - content
            if text and length_bytes > text_budget:
                # Still require physical containment and validate the ZIP
                # records. Outer analysis may find calls but cannot prove safety.
                text_limit = True
            elif text:
                text_budget -= length_bytes
                data = handle.read(length_bytes)
                if len(data) != length_bytes:
                    return None
                if op in b"UT":
                    # Default Python 3 decoding of legacy BINSTRING operands.
                    if not data.isascii():
                        return None
                else:
                    try:
                        data.decode("utf-8", "surrogatepass")
                    except UnicodeDecodeError:
                        return None
            if content <= start and end <= limit:
                handle.seek(0, os.SEEK_END)
                if limit >= handle.tell() or frame_end > handle.tell():
                    return None
                return "text_limit" if text_limit else "validated"
            pos = limit
            if pos < window_start + len(prefix):
                stream.seek(pos - window_start)
                ops = pickletools.genops(stream)
            continue
        # A shorter unterminated line cannot be converted by genops.
        # Check the decimal width again after each refill.
        if op in b"ILgp" and len(prefix) - local >= 4096 and prefix.find(b"\n", local + 1, local + 4096) < 0:
            return "control_limit"
        try:
            code, arg, _offset = next(ops)
        except (StopIteration, ValueError, OverflowError, EOFError, struct.error):
            # Variable-width operands may need the remaining inspection
            # allowance. A retry is bounded and starts at the same opcode.
            old_end = window_start + len(prefix)
            size = min(start - old_end, budget, max(256, len(prefix) - local))
            if size <= 0:
                return "control_limit" if old_end < start else None
            handle.seek(old_end)
            more = handle.read(size)
            if len(more) != size:
                return None
            budget -= size
            prefix = prefix[local:] + more
            window_start = pos
            stream = io.BytesIO(prefix)
            ops = pickletools.genops(stream)
            continue
        after = window_start + stream.tell()
        if pos < frame_end < after:
            return None
        if code.name == "STOP":
            # Later streams may contain literals too. Keep a single
            # inspection budget and refuse ambiguous stops inside frames.
            if after < frame_end:
                return None
            frame_end = 0
            ops = pickletools.genops(stream)
        if code.name == "PROTO" and (not isinstance(arg, int) or arg > 5):
            return None
        if code.name == "FRAME":
            if pos < frame_end or not isinstance(arg, int):
                return None
            frame_end = after + arg
        pos = after
    return None


def _read_zip_directory(handle: BinaryIO, file_size: int) -> tuple[int, int, int, int, _ZipContainment | None] | None:
    # ZipFile rebases offsets for concatenated archives. Check the on-disk
    # offsets before accepting its adjusted view of a checkpoint.
    tail_size = min(file_size, _ZIP_EOCD_MIN_SIZE + _ZIP_MAX_COMMENT_SIZE)
    handle.seek(file_size - tail_size)
    tail = handle.read(tail_size)
    index = tail.rfind(_ZIP_EOCD_SIGNATURE, 0, len(tail) - _ZIP_EOCD_MIN_SIZE + 4)
    if index < 0 or index + _ZIP_EOCD_MIN_SIZE > len(tail):
        raise zipfile.BadZipFile("Missing ZIP end record")
    disk, start_disk, disk_count, count, size, start, comment = struct.unpack_from("<4H2IH", tail, index + 4)
    if disk or start_disk or disk_count != count:
        raise zipfile.BadZipFile("Conflicting ZIP end record")
    end = file_size - tail_size + index
    if end >= _ZIP64_EOCD_LOCATOR_SIZE:
        handle.seek(end - _ZIP64_EOCD_LOCATOR_SIZE)
        locator = handle.read(_ZIP64_EOCD_LOCATOR_SIZE)
        if locator.startswith(_ZIP64_EOCD_LOCATOR_SIGNATURE):
            end -= _ZIP64_EOCD_LOCATOR_SIZE + _ZIP64_EOCD_MIN_SIZE
            if end < 0:
                raise zipfile.BadZipFile("Conflicting ZIP64 end record offset")
            handle.seek(end)
            record = handle.read(_ZIP64_EOCD_MIN_SIZE)
            if len(record) != _ZIP64_EOCD_MIN_SIZE or not record.startswith(_ZIP64_EOCD_SIGNATURE):
                raise zipfile.BadZipFile("Missing ZIP64 end record")
            length, _, _, disk, start_disk, disk_count, count64, size64, start64 = struct.unpack_from(
                "<Q2H2I4Q", record, 4
            )
            if (
                length != _ZIP64_EOCD_MIN_SIZE - 12
                or disk
                or start_disk
                or disk_count != count64
                or count not in (count64, _ZIP64_SENTINEL_ENTRY_COUNT)
                or size not in (size64, 0xFFFFFFFF)
                or start not in (start64, 0xFFFFFFFF)
            ):
                raise zipfile.BadZipFile("Conflicting ZIP64 directory")
            count, size, start = count64, size64, start64
            # Offsets in an embedded ZIP64 are relative to its first record.
            # A nonzero prefix still requires a containing pickle operand and
            # matching physical records. A rebased checkpoint remains invalid.
            if size + start > end or locator[4:] != struct.pack("<IQI", 0, size + start, 1):
                raise zipfile.BadZipFile("Conflicting ZIP64 end record offset")
    # An empty end record inside a pickle literal has no competing members.
    # Never let it mask a checkpoint starting with a local header.
    if end and not (count or size):
        handle.seek(0)
        if handle.read(4) != b"PK\x03\x04":
            return None
    archive_end = file_size - tail_size + index + _ZIP_EOCD_MIN_SIZE + comment
    prefix = end - size - start
    if count and archive_end < file_size:
        literal = _zip_inside_pickle_literal(handle, prefix, archive_end)
        if literal is not None:
            # A budget stop permits only incomplete outer analysis. All
            # physical records and checkpoint checks still apply first.
            return count, start + prefix, end, prefix, literal
    if archive_end != file_size:
        raise zipfile.BadZipFile("Conflicting ZIP end record")
    if prefix:
        raise zipfile.BadZipFile("Conflicting ZIP directory offsets")
    return count, start, end, 0, None


def _preflight_zip_records(handle: BinaryIO, count: int, start: int, end: int, deadline: float) -> set[int]:
    # ZipFile allocates the entire directory and iterates by size, ignoring
    # the end record's count. Verify both bounds before constructing it.
    if end - start > _MAX_ZIP_DIRECTORY_BYTES:
        raise zipfile.BadZipFile("ZIP central directory exceeds byte limit")
    cursor = start
    wide_records = set()
    for num in range(count):
        _check_pytorch_zip_deadline(deadline)
        if cursor + 46 > end:
            raise zipfile.BadZipFile("Truncated ZIP central directory")
        handle.seek(cursor)
        record = handle.read(46)
        if len(record) != 46 or record[:4] != b"PK\x01\x02":
            raise zipfile.BadZipFile("Invalid ZIP central directory record")
        if 0xFFFFFFFF in struct.unpack_from("<II", record, 20):
            wide_records.add(num)
        # Fixed header followed by the filename, extra fields and comment.
        cursor += 46 + sum(struct.unpack_from("<3H", record, 28))
    if cursor != end:
        raise zipfile.BadZipFile("ZIP directory omits or miscounts records")
    _check_pytorch_zip_deadline(deadline)
    return wide_records


def _validate_zip_layout(
    handle: BinaryIO,
    entries: list[zipfile.ZipInfo],
    count: int,
    directory_start: int,
    deadline: float,
    literal_start: int,
    wide: set[int],
) -> None:
    records = sorted({id(entry): entry for entry in entries}.values(), key=lambda entry: entry.header_offset)
    if len(records) != count or (records[0].header_offset if records else directory_start) != literal_start:
        raise zipfile.BadZipFile("ZIP directory omits or miscounts local records")
    aliases = {
        name for item in records if item.orig_filename != item.filename for name in (item.orig_filename, item.filename)
    }
    if aliases:
        used: set[str] = set()
        for item in records:
            touched = {item.orig_filename, item.filename} & aliases
            if used & touched:
                raise zipfile.BadZipFile("Conflicting ZIP member names")
            used.update(touched)
    for index, entry in enumerate(records):
        _check_pytorch_zip_deadline(deadline)
        if (
            not entry.filename
            or not _equivalent_zip_name(entry.orig_filename, entry.filename)
            or (entry.filename.endswith("/") and entry.file_size)
        ):
            raise zipfile.BadZipFile("Conflicting ZIP member name or nonempty directory")
        boundary = records[index + 1].header_offset if index + 1 < count else directory_start
        if not entry.header_offset + 30 <= boundary <= directory_start:
            raise zipfile.BadZipFile("Conflicting ZIP local record offsets")
        handle.seek(entry.header_offset)
        header = handle.read(30)
        if len(header) != 30 or not header.startswith(b"PK\x03\x04"):
            raise zipfile.BadZipFile("Missing ZIP local header")
        flags, method = struct.unpack_from("<HH", header, 6)
        name_size, extra_size = struct.unpack_from("<HH", header, 26)
        name = entry.orig_filename.encode("utf-8" if entry.flag_bits & 0x800 else "cp437")
        if flags != entry.flag_bits or method != entry.compress_type or handle.read(name_size) != name:
            raise zipfile.BadZipFile("Conflicting ZIP local header")
        crc, compressed, expanded = struct.unpack_from("<III", header, 14)
        local_wide = compressed == 0xFFFFFFFF or expanded == 0xFFFFFFFF
        extra = handle.read(extra_size) if local_wide or flags & 8 else b""
        if local_wide:
            pos = 0
            while pos + 4 <= len(extra):
                field_id, length = struct.unpack_from("<HH", extra, pos)
                pos += 4
                if field_id == 1:
                    required = 8 * ((expanded == 0xFFFFFFFF) + (compressed == 0xFFFFFFFF))
                    if length < required or pos + length > len(extra):
                        raise zipfile.BadZipFile("Incomplete ZIP64 local sizes")
                    if expanded == 0xFFFFFFFF:
                        expanded = struct.unpack_from("<Q", extra, pos)[0]
                        pos += 8
                    if compressed == 0xFFFFFFFF:
                        compressed = struct.unpack_from("<Q", extra, pos)[0]
                    break
                pos += length
            else:
                raise zipfile.BadZipFile("Missing ZIP64 local sizes")
        expected = (entry.CRC, entry.compress_size, entry.file_size)
        if any(
            local != central and not (flags & 8 and local == 0)
            for local, central in zip((crc, compressed, expanded), expected, strict=True)
        ) or (method == zipfile.ZIP_STORED and entry.compress_size != entry.file_size):
            raise zipfile.BadZipFile("Conflicting ZIP local sizes or CRC")
        end = entry.header_offset + 30 + name_size + extra_size + entry.compress_size
        if end > boundary:
            raise zipfile.BadZipFile("Conflicting ZIP local record offsets")
        if method == zipfile.ZIP_DEFLATED and not entry.file_size:
            handle.seek(end - entry.compress_size)
            if entry.CRC or not valid_empty_deflate(handle, entry.compress_size):
                raise zipfile.BadZipFile("Conflicting empty ZIP member")
        if flags & 8:
            # Streamed descriptors allow either width and an optional signature.
            # Match their bytes before considering any archive extra data.
            handle.seek(end)
            descriptor = handle.read(min(24, boundary - end))
            is_wide = local_wide or id(entry) in wide
            packed = [struct.pack("<IQQ" if is_wide else "<III", *expected)]
            # PyTorch may use zero local sizes with a partial ZIP64
            # extra field. Only that marker admits both descriptor widths.
            pos = 0
            while not is_wide and pos + 4 <= len(extra):
                field, length = struct.unpack_from("<HH", extra, pos)
                pos += 4 + length
                if pos > len(extra):
                    raise zipfile.BadZipFile("Invalid ZIP descriptor metadata")
                if field == 1:
                    packed.append(struct.pack("<IQQ", *expected))
                    break
            ends = [
                end + len(prefix) + len(values)
                for prefix in (b"", b"PK\x07\x08")
                for values in packed
                if descriptor.startswith(prefix + values)
            ]
        else:
            ends = [end]
        if boundary not in ends and not (
            index == count - 1 and any(_zip_extra_records_cover(handle, pos, boundary, deadline) for pos in ends)
        ):
            raise zipfile.BadZipFile("Conflicting ZIP local record offsets or data descriptor")


def _zip_extra_records_cover(handle: BinaryIO, start: int, end: int, deadline: float) -> bool:
    # Archive extra data records are legal immediately before the directory.
    # Walk only their fixed-size headers, with the same record cap as the CLI.
    for _ in range(1024):
        _check_pytorch_zip_deadline(deadline)
        if end - start < 8:
            return False
        handle.seek(start)
        header = handle.read(8)
        if len(header) != 8 or header[:4] != b"PK\x06\x08":
            return False
        start += 8 + int.from_bytes(header[4:], "little")
        if start == end:
            return True
    return False


def _bounded_zip_entries(
    archive: zipfile.ZipFile,
    *,
    source: str,
    size: int,
) -> list[zipfile.ZipInfo] | PickleReport:
    filelist = getattr(archive, "filelist", None)
    entries = cast(list[zipfile.ZipInfo], filelist) if isinstance(filelist, list) else archive.infolist()
    entry_count = len(entries)
    if entry_count > _MAX_PYTORCH_ZIP_ENTRIES:
        return _pytorch_zip_entry_limit_report(source=source, size=size, entry_count=entry_count)
    return entries


def _has_pytorch_zip_metadata(entries: list[zipfile.ZipInfo]) -> bool:
    names = [entry.filename for entry in entries if not entry.is_dir()]
    return any(Path(name).name in _PYTORCH_ZIP_METADATA_BASENAMES for name in names)


def _check_pytorch_zip_deadline(deadline: float) -> None:
    if time.monotonic() > deadline:
        raise _PytorchZipDeadlineExceeded


@dataclass
class _NestedProbe:
    """Nested branches share work and time limits, but have independent depths."""

    deadline: float | None = None
    depth: int = 0
    remaining: list[int] = field(default_factory=lambda: [_MAX_NESTED_PROBE_WORK])

    def child(self) -> _NestedProbe:
        return _NestedProbe(self.deadline, self.depth + 1, self.remaining)

    def exhausted(self) -> bool:
        if self.deadline is not None:
            _check_pytorch_zip_deadline(self.deadline)
        self.remaining[0] -= 1
        return self.depth > _MAX_NESTED_LITERAL_SCAN_DEPTH or self.remaining[0] < 0


# Shared leaf predicates also run outside ZIP discovery. Charge their
# opcode walks to the active member without giving retries fresh budgets.
_member_probe: ContextVar[_NestedProbe | None] = ContextVar("member_probe", default=None)


def _storage_ops(sample: bytes | io.BytesIO) -> Iterator[tuple[pickletools.OpcodeInfo, Any, int | None]]:
    probe = _member_probe.get()
    if probe is not None and probe.exhausted():
        return
    for count, item in enumerate(pickletools.genops(sample), start=1):
        if probe is not None and count % 256 == 0 and probe.exhausted():
            return
        yield item


class _ReplayLimitReached(Exception):
    pass


class _ValidationSink(io.StringIO):
    """Keep pickletools' stack checks without retaining disassembly output."""

    def __init__(self, probe: _NestedProbe) -> None:
        super().__init__()
        self._probe = probe
        self._writes = 0

    def write(self, text: str) -> int:
        if self._writes % 256 == 0 and self._probe.exhausted():
            raise _ReplayLimitReached
        self._writes += 1
        return len(text)


class _ProbeRetry(Enum):
    EXPAND = auto()
    VERIFY_PADDING = auto()


def _discover_pytorch_zip_pickle_entries(
    archive: zipfile.ZipFile,
    entries: list[zipfile.ZipInfo],
    *,
    source: str,
    options: ScanOptions,
    deadline: float,
) -> tuple[list[zipfile.ZipInfo], tuple[Notice, ...], dict[str, _PytorchZipDataPickleTrust]]:
    def remaining_probe_entries(*entry_groups: list[zipfile.ZipInfo]) -> list[zipfile.ZipInfo]:
        return list({id(entry): entry for group in entry_groups for entry in group}.values())

    def is_explicit(name: str) -> bool:
        # Some ZIP providers implement single suffix checks only. Preserve the
        # separate data.pkl test before applying the general suffix policy.
        lowered = name.lower()
        normalized = lowered.replace("\\", "/").lstrip("/").lower()
        return normalized == "data.pkl" or normalized.endswith("/data.pkl") or lowered.endswith(_PICKLE_MEMBER_SUFFIXES)

    # ZipExtFile truncates BZIP2/LZMA output only after inflation. Filter
    # before discovery probes and open by ZipInfo, never by ambiguous names.
    readable = []
    for entry in entries:
        _check_pytorch_zip_deadline(deadline)
        if entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            readable.append(entry)
    skipped = len(entries) - len(readable)
    explicit = [entry for entry in readable if not entry.is_dir() and is_explicit(entry.filename)]
    if skipped:
        # A partial directory cannot establish uniqueness or storage trust.
        storage_entries = _PytorchZipStorageEntries()
        notices = [
            _zip_coverage_notice(
                source,
                "pytorch_zip_unsupported_compression",
                f"Skipped {skipped} ZIP members with unsupported compression methods",
                skipped_member_count=skipped,
            )
        ]
    else:
        storage_entries, storage_notices = _validated_pytorch_storage_entry_ids(
            archive,
            entries,
            source=source,
            options=options,
            deadline=deadline,
        )
        notices = list(storage_notices)
    # Deduplicate only aliases of the same explicit record. Recheck directory
    # status after storage validation, when custom providers may have resolved it.
    explicit_by_id = {id(entry): entry for entry in explicit}
    candidates = [entry for entry in readable if not entry.is_dir() and id(entry) not in explicit_by_id]
    discovered_entry_ids: set[int] = set()

    probe_bytes_remaining = [_MAX_PYTORCH_ZIP_PICKLE_DISCOVERY_PROBE_BYTES]
    nul_padding_verify_bytes_remaining = [_PICKLE_DISCOVERY_NUL_PADDING_VERIFY_BUDGET_BYTES]
    deferred_expanded_probe_entries: list[zipfile.ZipInfo] = []
    deferred_padding_probe_entries: list[zipfile.ZipInfo] = []
    probed_member_count = 0
    fallback = storage_entries.fallback_entries
    # An incomplete proof broadens fallback to the entire storage group.
    # Reserve a prefix pass before any of those expanded reads. Prefer
    # observed PIDs for later reads without granting them trust.
    prefix_entries = sorted(candidates, key=lambda e: not fallback.get(id(e))) if fallback else []
    initial_entries = [] if fallback else candidates
    entry_groups = (prefix_entries, initial_entries, deferred_expanded_probe_entries, deferred_padding_probe_entries)
    # Early expansion must leave room for every other member. Each phase may read
    # a prefix and a sample. Padding verification can charge one more full read.
    max_reads = 2 * (len(entry_groups) - 1) + 1 + bool(prefix_entries)
    can_expand_all = max_reads * sum(entry.file_size for entry in candidates) <= probe_bytes_remaining[0]
    budget_exhausted = False
    deferred_probes: dict[int, _NestedProbe] = {}
    for phase, probe_entries in enumerate(entry_groups, start=-1):
        if phase == 0 and fallback:
            # Complete small candidates before speculative expanded reads
            # can consume the remaining shared byte allowance.
            probe_entries.sort(key=lambda entry: (not fallback.get(id(entry)), entry.file_size))
        for entry_index, entry in enumerate(probe_entries):
            _check_pytorch_zip_deadline(deadline)
            try:
                entry_id = id(entry)
                # Complete each member's initial probe before charging expansion to the shared budget.
                probe_size = (
                    storage_entries.initial_probe_bytes.get(entry_id)
                    if phase <= 0
                    else _PICKLE_DISCOVERY_LONG_PROBE_BYTES
                )
                probe = deferred_probes.pop(entry_id, None) or _NestedProbe(deadline)
                token = _member_probe.set(probe)
                try:
                    decision = _probe_zip_entry(
                        archive,
                        entry,
                        probe_bytes_remaining,
                        deadline,
                        nul_padding_verify_bytes_remaining=nul_padding_verify_bytes_remaining,
                        max_probe_bytes=probe_size,
                        can_expand_all=can_expand_all,
                        allow_retry=phase < 2,
                        prefix_only=phase == -1,
                        probe=probe,
                    )
                finally:
                    _member_probe.reset(token)
                if decision is True or probe.remaining[0] < 0:
                    discovered_entry_ids.add(entry_id)
                elif phase == -1 and decision is _ProbeRetry.EXPAND:
                    deferred_probes[entry_id] = probe
                    initial_entries.append(entry)
                    continue
                elif phase <= 0 and (
                    entry_id in storage_entries.expanded_trust_entry_ids or decision is _ProbeRetry.EXPAND
                ):
                    deferred_probes[entry_id] = probe
                    deferred_expanded_probe_entries.append(entry)
                elif decision is _ProbeRetry.VERIFY_PADDING:
                    deferred_probes[entry_id] = probe
                    deferred_padding_probe_entries.append(entry)
                if phase <= 0:
                    probed_member_count += 1
            except _PytorchZipDeadlineExceeded:
                raise
            except _PytorchZipNulPaddingVerificationBudgetExceeded as error:
                notices.append(_pytorch_zip_member_probe_notice(source=source, entry=entry, error=error))
            except _PickleDiscoveryProbeBudgetExceeded:
                notices.append(
                    _pytorch_zip_pickle_discovery_probe_budget_notice(
                        source=source,
                        probe_bytes_read=(_MAX_PYTORCH_ZIP_PICKLE_DISCOVERY_PROBE_BYTES - probe_bytes_remaining[0]),
                        probed_member_count=probed_member_count,
                        skipped_entries=(
                            probe_entries[entry_index:]
                            if phase == 2
                            else remaining_probe_entries(probe_entries[entry_index:], *entry_groups[phase + 2 :])
                        ),
                    )
                )
                budget_exhausted = True
                break
            except Exception as error:
                notices.append(_pytorch_zip_member_probe_notice(source=source, entry=entry, error=error))
        if budget_exhausted:
            break

    pickle_entries = [
        *explicit_by_id.values(),
        *(entry for entry in candidates if id(entry) in discovered_entry_ids),
    ]
    return pickle_entries, tuple(notices), storage_entries.trusted_data_pkl_by_name


def _validated_pytorch_storage_entry_ids(
    archive: zipfile.ZipFile,
    entries: list[zipfile.ZipInfo],
    *,
    source: str,
    options: ScanOptions,
    deadline: float,
) -> tuple[_PytorchZipStorageEntries, tuple[Notice, ...]]:
    entries_by_name: dict[str, list[zipfile.ZipInfo]] = {}
    for entry in entries:
        if not entry.is_dir() and _is_canonical_pytorch_zip_member_name(entry.filename):
            entries_by_name.setdefault(entry.filename, []).append(entry)

    # Preserve every indexed checkpoint in order. Distinct provider keys
    # can name the same exact path, so share only their storage listing.
    checkpoints: list[tuple[str, list[str]]] = []
    storage_by_checkpoint: dict[str, list[str]] = {}
    for name, members in entries_by_name.items():
        if len(members) == 1 and name.rsplit("/", 1)[-1] == "data.pkl":
            path = name if type(name) is str else f"{name[: -len('data.pkl')]}data.pkl"
            checkpoints.append((name, storage_by_checkpoint.setdefault(path, [])))
    for name, members in entries_by_name.items():
        _check_pytorch_zip_deadline(deadline)
        prefix, separator, key = name.rpartition("data/")
        if len(members) == 1 and separator and _is_ascii_decimal_digits(key):
            group = storage_by_checkpoint.get(f"{prefix}data.pkl")
            if group is not None:
                group.append(name)

    result = _PytorchZipStorageEntries()
    notices: list[Notice] = []

    def warn(
        member: str, message: str, *, code: str = "pytorch_zip_storage_reference_validation_failed", **details: Any
    ) -> None:
        notices.append(_zip_coverage_notice(f"{source}:{member}", code, message, data_pkl_member=member, **details))

    bytes_read = 0
    max_member_bytes = _MAX_PYTORCH_ZIP_STORAGE_REFERENCE_DATA_PICKLE_BYTES
    max_total_bytes = _MAX_PYTORCH_ZIP_STORAGE_REFERENCE_TOTAL_DATA_PICKLE_BYTES
    opcodes_remaining = [min(_PYTORCH_STORAGE_TRUST_MAX_OPCODES, options.max_opcodes)]
    pid_validator = _PytorchZipStoragePidValidator(options.max_opcodes)
    for name, storage_entries in checkpoints:
        _check_pytorch_zip_deadline(deadline)
        prefix = name[: -len("data.pkl")]
        if not storage_entries or f"{prefix}version" not in entries_by_name:
            continue
        storage = {item.rsplit("/", 1)[-1]: entries_by_name[item][0] for item in storage_entries}
        entry = entries_by_name[name][0]
        if entry.file_size > max_member_bytes:
            warn(
                name,
                f"PyTorch ZIP storage reference validation skipped oversized data.pkl member {name}",
                code="pytorch_zip_storage_reference_validation_size_limit",
                member_size=entry.file_size,
                max_member_size=max_member_bytes,
            )
            continue
        if bytes_read + entry.file_size > max_total_bytes:
            warn(
                name,
                f"PyTorch ZIP storage reference validation skipped data.pkl members after {max_total_bytes} bytes",
                member_size=entry.file_size,
                bytes_read=bytes_read,
                max_total_bytes=max_total_bytes,
            )
            continue
        bytes_read += entry.file_size
        try:
            with open_member(archive, entry) as member:
                pickle_data = member.read(entry.file_size)
        except Exception as error:
            warn(
                name,
                f"Could not inspect PyTorch ZIP data.pkl storage references: {error!s}",
                exception_type=type(error).__name__,
            )
            continue

        parsed = _pytorch_storage_keys_from_pickle_bytes(
            pickle_data, opcode_budget_remaining=opcodes_remaining, deadline=deadline
        )
        pid_trust = pid_validator.validate(
            pickle_data,
            archive,
            entries_by_name,
            prefix,
            storage,
            discovery_complete=parsed.parse_complete,
            deadline=deadline,
        )
        if pid_trust is not None:
            # Only the PID finding receives this proof. Preserve storage probing and its coverage diagnostics.
            result.trusted_data_pkl_by_name[name] = pid_trust
        if not parsed.parse_complete:
            # References may occur on either side of an unsupported key.
            # Probe the whole storage group without granting a safety exemption.
            for key, storage_member in storage.items():
                result.initial_probe_bytes[id(storage_member)] = _PICKLE_DISCOVERY_LONG_PROBE_BYTES
                result.fallback_entries[id(storage_member)] = key in parsed.unverified_keys
            warn(name, f"Could not parse PyTorch ZIP data.pkl storage references in {name}")
            continue

        present = parsed.referenced_keys & storage.keys()
        missing = parsed.referenced_keys - present
        mismatches = {
            key
            for key in present
            if _pytorch_storage_size_mismatches(storage[key].file_size, parsed.storage_refs_by_key.get(key))
        }
        if missing:
            warn(
                name,
                f"PyTorch ZIP data.pkl references missing tensor storage members in {name}",
                code="pytorch_zip_storage_reference_missing_members",
                missing_storage_keys=sorted(missing)[:10],
                missing_storage_key_count=len(missing),
            )
        if mismatches and parsed.canonical_tensor_rebuild_invocations:
            warn(
                name,
                f"PyTorch ZIP data.pkl references tensor storage members with unexpected sizes in {name}",
                code="pytorch_zip_storage_reference_size_mismatch",
                storage_size_mismatch_keys=sorted(mismatches)[:10],
                storage_size_mismatch_key_count=len(mismatches),
            )

        trusted = set[str]()
        if parsed.all_persistent_ids_are_pytorch_storage and not parsed.discarded_tracked_storage_references:
            trusted = present - mismatches
        if trusted and not missing:
            result.trusted_data_pkl_by_name[name] = _PytorchZipDataPickleTrust(
                storage_keys=trusted,
                canonical_tensor_rebuild_invocations=(
                    frozenset() if mismatches else frozenset(parsed.canonical_tensor_rebuild_invocations)
                ),
            )
        for key in present:
            entry_id = id(storage[key])
            if key in trusted:
                result.initial_probe_bytes[entry_id] = _TRUSTED_STORAGE_PICKLE_PROBE_BYTES
                if parsed.used_streaming_batch_compaction or parsed.accepted_oversized_state_batch:
                    result.expanded_trust_entry_ids.add(entry_id)
            else:
                result.initial_probe_bytes.setdefault(entry_id, _PICKLE_DISCOVERY_LONG_PROBE_BYTES)

    return result, tuple(notices)


def _pytorch_storage_size_mismatches(
    storage_size_bytes: int,
    storage_ref: _PytorchStorageRef | None,
) -> bool:
    if storage_ref is None or storage_ref.item_size is None:
        return True
    return storage_size_bytes != storage_ref.element_count * storage_ref.item_size


def _trusted_pytorch_data_pkl_from_storage_member_sizes(
    pickle_data: bytes,
    storage_member_sizes: Mapping[str, int],
) -> _PytorchZipDataPickleTrust | None:
    try:
        reference_parse = _pytorch_storage_keys_from_pickle_bytes(pickle_data, deadline=_source_parser._DEADLINE.get())
    except _PytorchZipDeadlineExceeded:
        # Retain the report without granting trust. scan_stream records the timeout.
        return None
    return _trusted_pytorch_storage_member_sizes(reference_parse, storage_member_sizes)


class _PytorchZipStoragePidValidator:
    """Validate aggregate PID findings with one work allowance per archive."""

    def __init__(self, max_opcodes: int) -> None:
        available = max(0, max_opcodes - _PYTORCH_STORAGE_TRUST_MAX_OPCODES)
        self._opcodes_remaining = [min(available, _PYTORCH_LARGE_STORAGE_PID_MAX_OPCODES)]
        self._provenance_remaining = [_PYTORCH_LARGE_STORAGE_PID_MAX_PROVENANCE_NODES]

    @staticmethod
    def _is_legacy_module(
        pickle_data: bytes, archive: zipfile.ZipFile, entries_by_name: Mapping[str, list[zipfile.ZipInfo]], prefix: str
    ) -> bool:
        if (
            not pickle_data.startswith(b"\x80\x02c__torch__\nModule\n")
            or len(entries_by_name.get(f"{prefix}code/__torch__.py", [])) != 1
        ):
            return False
        versions = entries_by_name.get(f"{prefix}version", [])
        if (
            len(versions) != 1
            or versions[0].file_size != 2
            or versions[0].compress_type != zipfile.ZIP_STORED
            or versions[0].compress_size != 2
        ):
            return False
        try:
            with open_member(archive, versions[0]) as member:
                return member.read(2) == b"1\n"
        except Exception:
            return False

    def validate(
        self,
        pickle_data: bytes,
        archive: zipfile.ZipFile,
        entries_by_name: Mapping[str, list[zipfile.ZipInfo]],
        prefix: str,
        storage_entries_by_key: Mapping[str, zipfile.ZipInfo],
        *,
        discovery_complete: bool,
        deadline: float,
    ) -> _PytorchZipDataPickleTrust | None:
        if self._opcodes_remaining[0] <= 0 or self._provenance_remaining[0] <= 0:
            return None
        legacy_module = self._is_legacy_module(pickle_data, archive, entries_by_name, prefix)
        if discovery_complete and not legacy_module:
            return None
        parsed = _parse_single_pytorch_storage_stream(
            pickle_data,
            opcode_budget_remaining=self._opcodes_remaining,
            max_opcodes=_PYTORCH_LARGE_STORAGE_PID_MAX_OPCODES,
            provenance_remaining=self._provenance_remaining,
            legacy_module=legacy_module,
            deadline=deadline,
            position_offset=0,
        )
        if not parsed.canonical_tensor_rebuild_invocations or not all(
            _pytorch_storage_ref_has_zip_size_proof(ref) for ref in parsed.storage_refs_by_key.values()
        ):
            return None
        trust = _trusted_pytorch_storage_member_sizes(
            parsed, {key: entry.file_size for key, entry in storage_entries_by_key.items()}
        )
        if trust is None:
            return None
        return _PytorchZipDataPickleTrust(trust.storage_keys, frozenset(), parsed.first_legacy_pid_position)


def _trusted_pytorch_storage_member_sizes(
    reference_parse: _PytorchStorageReferenceParse,
    storage_member_sizes: Mapping[str, int],
) -> _PytorchZipDataPickleTrust | None:
    if (
        not reference_parse.parse_complete
        or not reference_parse.referenced_keys
        or not reference_parse.all_persistent_ids_are_pytorch_storage
        or reference_parse.discarded_tracked_storage_references
    ):
        return None
    if not reference_parse.referenced_keys <= storage_member_sizes.keys():
        return None
    if any(
        not isinstance(storage_member_sizes[key], int)
        or isinstance(storage_member_sizes[key], bool)
        or _pytorch_storage_size_mismatches(
            int(storage_member_sizes[key]),
            reference_parse.storage_refs_by_key.get(key),
        )
        for key in reference_parse.referenced_keys
    ):
        return None
    return _PytorchZipDataPickleTrust(
        storage_keys=set(reference_parse.referenced_keys),
        canonical_tensor_rebuild_invocations=frozenset(reference_parse.canonical_tensor_rebuild_invocations),
    )


def _read_zip_entry_probe(
    archive: zipfile.ZipFile,
    entry: zipfile.ZipInfo,
    max_bytes: int,
    probe_bytes_remaining: list[int],
    deadline: float,
) -> bytes:
    _check_pytorch_zip_deadline(deadline)
    expected_bytes = min(max(entry.file_size, 0), max_bytes)
    if expected_bytes == 0:
        return b""
    if expected_bytes > probe_bytes_remaining[0]:
        raise _PickleDiscoveryProbeBudgetExceeded

    # A failed CRC or corrupt length may already have consumed this budget.
    probe_bytes_remaining[0] -= expected_bytes
    with open_member(archive, entry, expected_bytes) as member:
        sample = member.read(expected_bytes)
    _check_pytorch_zip_deadline(deadline)
    return sample


def _may_start_binary_operand(prefix: bytes) -> bool:
    return bool(prefix) and (prefix[0] in _HEADERLESS_BINARY_PICKLE_START_BYTES or 0x85 <= prefix[0] <= 0x96)


def _extra_member_needs_scan(sample: bytes, entry_size: int, probe: _NestedProbe) -> bool:
    """Supplement format discovery for unreferenced members in either scanner."""
    binary = sample.startswith(_PICKLE_BINARY_PROTOCOL_PREFIXES)
    headerless = _may_start_binary_operand(sample)
    # A plausible oversized first operand can hide executable opcodes
    # beyond the prefix. Route it through ordinary, budgeted member scans.
    offset = 2 if binary else 0
    if len(sample) > offset and sample[offset] == 0x95:
        offset += 9
    width = _BINARY_LENGTH_WIDTHS.get(sample[offset], 0) if offset < len(sample) else 0
    start = offset + 1 + width
    if width and start <= len(sample):
        end = start + int.from_bytes(sample[offset + 1 : start], "little")
        if len(sample) <= end < entry_size:
            return True
    return (
        headerless
        and not binary
        and _has_security_relevant_pickle_opcode(sample, probe)
        and _has_complete_pickle_stream_without_frame_stop_overrun(sample, probe)
    )


def _probe_zip_entry(
    archive: zipfile.ZipFile,
    entry: zipfile.ZipInfo,
    probe_bytes_remaining: list[int],
    deadline: float,
    *,
    nul_padding_verify_bytes_remaining: list[int] | None = None,
    max_probe_bytes: int | None = _TRUSTED_STORAGE_PICKLE_PROBE_BYTES,
    can_expand_all: bool = False,
    allow_retry: bool = False,
    prefix_only: bool = False,
    probe: _NestedProbe | None = None,
) -> bool | _ProbeRetry:
    """Return a verdict or request a later pass. Only referenced storage has an explicit probe size."""
    if probe is None:
        probe = _NestedProbe(deadline=deadline)
    size = entry.file_size if max_probe_bytes is not None else 0
    prefix = _read_zip_entry_probe(archive, entry, _PICKLE_DISCOVERY_SHORT_PROBE_BYTES, probe_bytes_remaining, deadline)
    if not prefix:
        return False
    if max_probe_bytes is None:
        binary = bool(prefix.startswith(_PICKLE_BINARY_PROTOCOL_PREFIXES))
        # Binary scalar and container opcodes may appear without PROTO.
        # Require opcode evidence before treating such prefixes as pickles.
        headerless = _may_start_binary_operand(prefix)
        if not binary and not headerless and prefix[0] not in _PROTO0_1_START_BYTES:
            return False
        sample = prefix
        if prefix_only and entry.file_size > len(prefix):
            return _ProbeRetry.EXPAND
        if not prefix_only and (binary or entry.file_size > len(prefix)):
            sample = _read_zip_entry_probe(
                archive, entry, _PICKLE_DISCOVERY_LONG_PROBE_BYTES, probe_bytes_remaining, deadline
            )
        if _extra_member_needs_scan(sample, entry.file_size, probe):
            return True
        prefix_probe = _looks_like_binary_pickle_prefix if binary else _looks_like_proto0_or_1_pickle
        return prefix_probe(sample, probe=probe, sample_is_prefix=entry.file_size > len(sample))

    expanded = max_probe_bytes > _TRUSTED_STORAGE_PICKLE_PROBE_BYTES
    frame_first = prefix.startswith(_PICKLE_FRAME_OPCODE)
    binary = prefix.startswith(_PICKLE_BINARY_PROTOCOL_PREFIXES)
    headerless = (
        not binary
        and not frame_first
        and prefix[0] in _HEADERLESS_BINARY_PICKLE_START_BYTES
        and _headerless_binary_byte_literal_has_possible_size(prefix, entry_size=size)
    )
    if not binary and not headerless and not frame_first and prefix[0] not in _PROTO0_1_START_BYTES:
        return False
    if expanded:
        if _has_complete_pickle_stream_without_frame_stop_overrun(prefix, probe) and not (
            headerless and size > len(prefix) and _complete_headerless_byte_literal_prefix_has_only_padding(prefix)
        ):
            return True
        try:
            for _opcode, _arg, _position in _storage_ops(prefix):
                pass
        except ValueError as error:
            message = str(error).lower()
            if "opcode" in message and "unknown" in message:
                sample_is_prefix = size > len(prefix)
                if binary:
                    return _binary_pickle_probe_should_scan(
                        prefix, probe=probe, sample_is_prefix=sample_is_prefix
                    ) or _looks_like_binary_pickle_prefix(prefix, probe=probe, sample_is_prefix=sample_is_prefix)
                if headerless:
                    return _raw_nested_binary_candidate_should_scan(
                        prefix, candidate_is_prefix=sample_is_prefix, probe=probe
                    )
                if not frame_first:
                    return _proto0_or_1_trusted_storage_probe_should_scan(
                        prefix, sample_is_prefix=sample_is_prefix, probe=probe
                    ) or _looks_like_proto0_or_1_pickle(prefix, probe=probe, sample_is_prefix=sample_is_prefix)
                return _frame_first_trusted_storage_probe_should_scan(prefix, probe=probe)
        except _PytorchZipDeadlineExceeded:
            raise
        except Exception:
            # Unexpected parser failures are not evidence that the member is safe.
            pass

    sample = prefix
    if size > len(prefix):
        if prefix_only:
            return _ProbeRetry.EXPAND
        probe_bytes = max_probe_bytes
        if (
            expanded
            and size > max_probe_bytes
            and (
                _trivial_complete_pickle_prefix_has_only_padding(prefix)
                or _complete_headerless_byte_literal_prefix_has_only_padding(prefix)
            )
            and not allow_retry
        ):
            padding_probe_bytes = min(size, _PICKLE_DISCOVERY_PADDING_PROBE_BYTES)
            if padding_probe_bytes <= probe_bytes_remaining[0]:
                probe_bytes = padding_probe_bytes
        sample = _read_zip_entry_probe(archive, entry, probe_bytes, probe_bytes_remaining, deadline)
    # Widening a probe can flip sample_is_prefix. Recheck the short view under the same limits.
    short_sample = sample[:_TRUSTED_STORAGE_PICKLE_PROBE_BYTES]
    partial = size > len(sample)
    short_partial = size > len(short_sample)
    if binary:
        return (
            _binary_pickle_probe_should_scan(sample, probe=probe, sample_is_prefix=partial)
            or (
                expanded and _binary_pickle_probe_should_scan(short_sample, probe=probe, sample_is_prefix=short_partial)
            )
            or (expanded and _looks_like_binary_pickle_prefix(sample, probe=probe, sample_is_prefix=partial))
        )
    if headerless:
        if (
            _raw_nested_binary_candidate_should_scan(sample, candidate_is_prefix=partial, probe=probe)
            or _raw_nested_binary_candidate_should_scan(short_sample, candidate_is_prefix=short_partial, probe=probe)
            or _headerless_extension_candidate_should_scan_trusted_storage_sample(sample, probe=probe)
            or _headerless_extension_candidate_should_scan_trusted_storage_sample(short_sample, probe=probe)
        ):
            return True
        can_defer = max_probe_bytes == _TRUSTED_STORAGE_PICKLE_PROBE_BYTES and allow_retry
        if (expanded or can_defer) and partial and _complete_headerless_byte_literal_prefix_has_only_padding(sample):
            if expanded:
                raise ValueError("trusted PyTorch storage padding probe limit reached")
            return _ProbeRetry.VERIFY_PADDING
        return False
    # Defer a full scalar window only if competing members cannot consume
    # the budget needed to check its unread tail.
    if (
        allow_retry
        and max_probe_bytes == len(sample) == _TRUSTED_STORAGE_PICKLE_PROBE_BYTES
        and len(sample) < size <= _PICKLE_DISCOVERY_LONG_PROBE_BYTES
        and _repeated_trivial_stream_offset(sample, 0) == len(sample)
        and not _trivial_complete_pickle_prefix_has_only_padding(sample)
    ):
        return _ProbeRetry.EXPAND if can_expand_all else True
    if frame_first:
        if _frame_first_trusted_storage_probe_should_scan(sample, probe=probe) or (
            expanded and _frame_first_trusted_storage_probe_should_scan(short_sample, probe=probe)
        ):
            return True
    elif (
        _proto0_or_1_trusted_storage_probe_should_scan(sample, sample_is_prefix=partial, probe=probe)
        or (
            expanded
            and _proto0_or_1_trusted_storage_probe_should_scan(
                short_sample, sample_is_prefix=short_partial, probe=probe
            )
        )
        or (
            expanded
            and _has_security_relevant_pickle_opcode(sample, probe)
            and _looks_like_proto0_or_1_pickle(sample, probe=probe, sample_is_prefix=partial)
        )
    ):
        return True
    if (
        allow_retry
        and max_probe_bytes == _TRUSTED_STORAGE_PICKLE_PROBE_BYTES
        and size > len(sample)
        and _proto0_or_1_trusted_storage_probe_needs_expanded_sample(sample, probe=probe, entry_size=size)
    ):
        return (
            _ProbeRetry.VERIFY_PADDING
            if _trivial_complete_pickle_prefix_has_only_padding(sample)
            else _ProbeRetry.EXPAND
        )
    if not partial or len(sample) < _PICKLE_DISCOVERY_LONG_PROBE_BYTES:
        return False

    # Widen a padded prefix before verifying the remaining NUL padding.
    # Other incomplete probes must fail closed if they still need more data.
    padded = _trivial_complete_pickle_prefix_has_only_padding(sample)
    if padded:
        if allow_retry:
            return _ProbeRetry.VERIFY_PADDING
        padding_bytes = min(size, _PICKLE_DISCOVERY_PADDING_PROBE_BYTES)
        if padding_bytes > len(sample):
            sample = _read_zip_entry_probe(archive, entry, padding_bytes, probe_bytes_remaining, deadline)
            if frame_first:
                if _frame_first_trusted_storage_probe_should_scan(sample, probe=probe):
                    return True
            elif _proto0_or_1_trusted_storage_probe_should_scan(
                sample, sample_is_prefix=size > len(sample), probe=probe
            ):
                return True
            if size <= len(sample):
                return False
            padded = _trivial_complete_pickle_prefix_has_only_padding(sample)

    if not padded:
        if len(sample) < _PICKLE_DISCOVERY_LONG_PROBE_BYTES:
            return False
        if _proto0_or_1_trusted_storage_probe_needs_expanded_sample(sample, probe=probe, entry_size=size):
            if probe.remaining[0] < 0:
                return True
            raise ValueError("trusted PyTorch storage prefix exceeds pickle discovery probe")
        return False
    return _nul_padding_requires_scan(
        archive,
        entry,
        sample,
        probe_bytes_remaining,
        nul_padding_verify_bytes_remaining,
        deadline,
        frame_first,
        probe=probe,
    )


def _nul_padding_requires_scan(
    archive: zipfile.ZipFile,
    entry: zipfile.ZipInfo,
    sample: bytes,
    probe_bytes_remaining: list[int],
    nul_padding_verify_bytes_remaining: list[int] | None,
    deadline: float,
    frame_first: bool,
    *,
    probe: _NestedProbe,
) -> bool:
    """Verify skipped padding in bounded reads. Retain the tail only on the first nonzero byte."""
    if not _trivial_complete_pickle_prefix_has_only_nul_padding(sample):
        raise ValueError("trusted PyTorch storage padding probe limit reached")
    if nul_padding_verify_bytes_remaining is None:
        nul_padding_verify_bytes_remaining = [_PICKLE_DISCOVERY_NUL_PADDING_VERIFY_BUDGET_BYTES]
    remaining_bytes = entry.file_size - len(sample)
    compressed = entry.compress_type == zipfile.ZIP_DEFLATED
    verification_bytes = entry.file_size if compressed else remaining_bytes
    if verification_bytes > nul_padding_verify_bytes_remaining[0]:
        raise _PytorchZipNulPaddingVerificationBudgetExceeded(
            "trusted PyTorch storage NUL padding verification budget exceeded"
        )
    nul_padding_verify_bytes_remaining[0] -= verification_bytes
    retained: list[bytes] = []
    with open_member(archive, entry) as member:
        if compressed:
            if member.read(len(sample)) != sample:
                raise zipfile.BadZipFile("ZIP storage prefix changed")
        else:
            member.seek(len(sample))
        left = remaining_bytes
        while left > 0:
            _check_pytorch_zip_deadline(deadline)
            chunk = member.read(min(_PICKLE_DISCOVERY_NUL_PADDING_VERIFY_CHUNK_BYTES, left))
            _check_pytorch_zip_deadline(deadline)
            if not chunk:
                raise ValueError("trusted PyTorch storage padding probe limit reached")
            if not retained and chunk.rstrip(b"\x00"):
                if remaining_bytes > probe_bytes_remaining[0]:
                    raise _PickleDiscoveryProbeBudgetExceeded
                probe_bytes_remaining[0] -= remaining_bytes
                retained = [sample, bytes(remaining_bytes - left)]
            if retained:
                retained.append(chunk)
            left -= len(chunk)

    if retained:
        sample = b"".join(retained)
        retained.clear()
    if frame_first:
        if _frame_first_trusted_storage_probe_should_scan(sample, probe=probe):
            return True
    elif _proto0_or_1_trusted_storage_probe_should_scan(sample, sample_is_prefix=False, probe=probe):
        return True
    if _trivial_complete_pickle_prefix_has_only_padding(sample):
        return False
    raise ValueError("trusted PyTorch storage padding probe limit reached")


def _binary_pickle_probe_should_scan(
    sample: bytes, probe: _NestedProbe | None = None, *, sample_is_prefix: bool
) -> bool:
    # ModelAudit also binds these shared entry points as static methods.
    # Start a budget only at the boundary, never during recursive descent.
    probe = _NestedProbe() if probe is None else probe
    opcode_count = 0
    try:
        for opcode, _arg, _pos in pickletools.genops(sample):
            opcode_count += 1
            if opcode_count % 256 == 0 and probe.exhausted():
                return True
            if opcode.name == "STOP":
                return opcode_count >= 2
    except _PytorchZipDeadlineExceeded:
        raise
    except Exception:
        return sample_is_prefix and (opcode_count >= 2 or _has_known_binary_pickle_second_opcode(sample))
    return sample_is_prefix and opcode_count >= 2


def _has_known_binary_pickle_second_opcode(sample: bytes) -> bool:
    return len(sample) >= 3 and sample[0] == 0x80 and sample[2] in _PICKLE_OPCODE_BYTES


def _proto0_or_1_trusted_storage_probe_should_scan(
    sample: bytes, *, sample_is_prefix: bool, probe: _NestedProbe | None = None
) -> bool:
    if probe is None:
        probe = _NestedProbe()
    if _has_complete_pickle_stream_without_frame_stop_overrun(sample, probe):
        return True
    if _has_security_relevant_opcode_in_incomplete_frame(sample):
        return True
    # Keep the padding check and expansion for unbroken NONE streams.
    # Integer and separated streams are evidence even with an unread tail.
    if sample_is_prefix and _repeated_trivial_stream_offset(sample, 0) == len(sample):
        return sample.count(b"N.") * 2 != len(sample) and not _trivial_complete_pickle_prefix_has_only_padding(sample)
    trivial_trailing = _trivial_complete_pickle_prefix_trailing(sample)
    if sample_is_prefix and trivial_trailing is not None:
        candidate = trivial_trailing.lstrip(_PROTO0_1_IGNORABLE_TRAILING_BYTES)
        if _looks_like_malformed_separator_run_prefix(candidate):
            return True
    if _trivial_complete_pickle_prefix_trailing_should_scan(sample, sample_is_prefix=sample_is_prefix, probe=probe):
        return True
    if _complete_trivial_literal_pickle_has_nested_security_pickle(sample, probe=probe):
        return True
    if _trivial_complete_pickle_prefix_has_only_padding(sample):
        return False
    if not sample_is_prefix:
        return False
    if _contains_pickle_frame_opcode(sample):
        return False
    return _looks_like_proto0_or_1_pickle(sample, probe=probe, sample_is_prefix=True)


def _headerless_extension_candidate_should_scan_trusted_storage_sample(sample: bytes, *, probe: _NestedProbe) -> bool:
    candidate = sample.lstrip(_PROTO0_1_IGNORABLE_TRAILING_BYTES)
    if not candidate:
        return False
    if (
        candidate[0] not in _BINARY_EXTENSION_SECURITY_OPCODE_BYTES
        and candidate[0] != _PICKLE_MARK_OPCODE_BYTE
        and _complete_headerless_byte_literal_prefix_trailing(sample) is None
    ):
        return False
    return _raw_nested_extension_opcode_candidate_has_structural_signal(
        sample, [_MAX_RAW_NESTED_PICKLE_CANDIDATES], fail_closed_on_unknown_after_extension=True, probe=probe
    )


def _proto0_or_1_trusted_storage_probe_needs_expanded_sample(
    sample: bytes, probe: _NestedProbe | None = None, *, entry_size: int | None = None
) -> bool:
    if probe is None:
        probe = _NestedProbe()
    if (entry_size is None or entry_size > len(sample)) and _trailing_pickle_candidate_needs_more_bytes(
        sample.lstrip(_PROTO0_1_IGNORABLE_TRAILING_BYTES), probe=probe
    ):
        return True
    if _trivial_complete_pickle_prefix_needs_more_bytes(sample, probe=probe):
        return entry_size is None or entry_size > len(sample)
    if _trivial_complete_pickle_prefix_has_only_text_padding(sample):
        return True
    if _trivial_complete_pickle_prefix_has_only_padding(sample):
        return entry_size is not None and entry_size > len(sample)
    if (
        entry_size is not None
        and entry_size > len(sample)
        and _trivial_complete_pickle_prefix_has_mixed_nonpickle_trailing(sample)
    ):
        return True
    return _trivial_complete_pickle_prefix_has_ambiguous_trivial_trailing(sample, probe=probe)


def _frame_first_trusted_storage_probe_should_scan(sample: bytes, *, probe: _NestedProbe | None = None) -> bool:
    if probe is None:
        probe = _NestedProbe()
    if not sample.startswith(_PICKLE_FRAME_OPCODE):
        return False
    if _complete_trivial_literal_pickle_has_nested_security_pickle(sample, probe=probe):
        return True
    return _has_complete_pickle_stream_without_frame_stop_overrun(
        sample, probe
    ) or _has_structural_pickle_evidence_in_incomplete_frame(sample)


def _has_structural_pickle_evidence_in_incomplete_frame(sample: bytes) -> bool:
    frame_end: int | None = None
    payload_opcode_count = 0
    try:
        for opcode, arg, pos in _storage_ops(sample):
            if pos is None:
                continue
            if opcode.name == "FRAME":
                if frame_end is not None or not isinstance(arg, int):
                    return False
                frame_end = pos + _PICKLE_FRAME_OPCODE_BYTES + arg
                if frame_end <= len(sample):
                    return False
                continue
            if frame_end is None or pos >= frame_end:
                return False
            payload_opcode_count += 1
    except _PytorchZipDeadlineExceeded:
        raise
    except Exception as exc:
        message = str(exc).lower()
        return (
            frame_end is not None
            and frame_end > len(sample)
            and payload_opcode_count >= _PICKLE_INCOMPLETE_FRAME_MIN_PAYLOAD_OPCODES
            and (
                "exhausted before seeing stop" in message
                or "no newline found when trying to read" in message
                or "not enough data" in message
                or "expected" in message
            )
        )
    return frame_end is not None and payload_opcode_count >= _PICKLE_INCOMPLETE_FRAME_MIN_PAYLOAD_OPCODES


def _has_security_relevant_opcode_in_incomplete_frame(sample: bytes) -> bool:
    incomplete_frame_seen = False
    security_relevant_opcode_seen = False
    try:
        for opcode, arg, pos in _storage_ops(sample):
            if opcode.name == "FRAME" and isinstance(arg, int) and pos is not None:
                incomplete_frame_seen = pos + _PICKLE_FRAME_OPCODE_BYTES + arg > len(sample)
            elif opcode.name in _PICKLE_SECURITY_RELEVANT_OPCODES:
                security_relevant_opcode_seen = True
            if incomplete_frame_seen and security_relevant_opcode_seen:
                return True
    except _PytorchZipDeadlineExceeded:
        raise
    except Exception:
        return incomplete_frame_seen and security_relevant_opcode_seen
    return False


def _trailing_pickle_probe_should_scan(
    trailing: bytes,
    *,
    sample_is_prefix: bool,
    probe: _NestedProbe,
) -> bool:
    if probe.exhausted():
        return True
    candidate = trailing.lstrip(_PROTO0_1_IGNORABLE_TRAILING_BYTES)
    if not candidate:
        return False
    candidate = _strip_optional_proto0_comment_prefix(candidate)
    if (
        not _candidate_starts_with_binary_security_opcode_requiring_existing_stack(candidate)
        and _has_security_relevant_pickle_opcode(candidate, probe)
        and (
            _has_complete_pickle_stream_without_frame_stop_overrun(candidate, probe)
            or _looks_like_proto0_or_1_pickle(
                candidate,
                probe=probe,
                sample_is_prefix=False,
            )
            or _looks_like_binary_pickle_prefix(candidate, probe=probe, sample_is_prefix=False)
            or _frame_first_trusted_storage_probe_should_scan(candidate, probe=probe)
        )
    ):
        return True
    if _literal_value_has_raw_nested_security_pickle(
        candidate, trailing_sample_is_prefix=sample_is_prefix, probe=probe
    ):
        return True
    if _malformed_separator_proto0_literal_has_nested_security_pickle(candidate, probe=probe):
        return True
    if not sample_is_prefix:
        return False
    if candidate.startswith(_PICKLE_BINARY_PROTOCOL_PREFIXES):
        return _binary_pickle_probe_should_scan(
            candidate, probe=probe, sample_is_prefix=True
        ) or _looks_like_binary_pickle_prefix(
            candidate,
            probe=probe,
            sample_is_prefix=True,
        )
    if candidate.startswith(_PICKLE_FRAME_OPCODE):
        return _frame_first_trusted_storage_probe_should_scan(candidate, probe=probe)
    return candidate[0] in _PROTO0_1_START_BYTES and (
        _looks_like_proto0_or_1_pickle(candidate, probe=probe, sample_is_prefix=True)
    )


def _looks_like_truncated_proto0_or_1_operand_prefix(candidate: bytes) -> bool:
    if candidate.startswith(b"S"):
        if len(candidate) == 1:
            return True
        if candidate.startswith((b"S'", b'S"')):
            return b"\n" not in candidate[2:]
        return False
    if candidate.startswith((b"P", b"F", b"I", b"L", b"V")):
        return b"\n" not in candidate[1:]
    if candidate.startswith((b"c", b"i")):
        if len(candidate) == 1:
            return True
        if b"\n" in candidate:
            return candidate.count(b"\n") < 2
        return (
            len(candidate) <= _TRUSTED_STORAGE_PICKLE_PROBE_BYTES
            and _PROTO0_GLOBAL_OR_INST_PREFIX_WITHOUT_NEWLINE_RE.fullmatch(candidate) is not None
        )
    return candidate.startswith((b"T", b"X", b"U")) and _looks_like_truncated_binary_pickle_operand_prefix(candidate)


def _candidate_starts_with_binary_security_opcode_requiring_existing_stack(candidate: bytes) -> bool:
    return bool(candidate) and candidate[0] in _BINARY_SECURITY_OPCODE_REQUIRING_EXISTING_STACK_BYTES


def _looks_like_truncated_binary_pickle_operand_prefix(candidate: bytes) -> bool:
    if not candidate or candidate[0] not in _BINARY_LENGTH_WIDTHS:
        return False
    header = 1 + _BINARY_LENGTH_WIDTHS[candidate[0]]
    return len(candidate) < header or len(candidate) - header < int.from_bytes(candidate[1:header], "little")


def _looks_like_truncated_fixed_width_pickle_operand_prefix(candidate: bytes) -> bool:
    return bool(candidate) and len(candidate) <= _FIXED_OPERAND_WIDTHS.get(candidate[0], 0)


def _looks_like_truncated_security_opcode_prefix(candidate: bytes) -> bool:
    # Released ModelAudit scanners still bind this EXT-only predicate at import.
    return bool(candidate) and len(candidate) <= _BINARY_EXTENSION_OPCODE_OPERAND_LENGTHS.get(candidate[0], 0)


def _candidate_truncates_extension_operand(
    *,
    candidate_start: int,
    candidate: bytes,
    offset: int,
    marker: int,
) -> bool:
    operand_len = _BINARY_EXTENSION_OPCODE_OPERAND_LENGTHS.get(marker)
    if operand_len is None:
        return False
    candidate_end = candidate_start + len(candidate)
    return candidate_start <= offset < candidate_end < offset + 1 + operand_len


def _has_executable_extension_opcode_before_stop(
    candidate: bytes,
    *,
    fail_closed_on_truncated_extension: bool = True,
    fail_closed_on_unknown_after_extension: bool = False,
) -> bool:
    # Keep one byte per entry. A consumed MARK and its suffix are never
    # searched again, even when many empty batches follow a deep stack.
    other, mark, extension = 0, 1, 2
    stack = bytearray()
    memo: dict[str, int] = {}
    saw_extension_opcode = False
    parsed_after_extension = False
    try:
        for opcode, arg, _pos in _storage_ops(candidate):
            name = opcode.name
            if name in _PICKLE_EXTENSION_OPCODES:
                saw_extension_opcode = True
                stack.append(extension)
                continue
            if saw_extension_opcode:
                parsed_after_extension = True
            if name == "STOP":
                return False
            if name == "MARK":
                stack.append(mark)
            elif name in {"BINPUT", "LONG_BINPUT", "PUT", "MEMOIZE"}:
                if stack:
                    memo[str(len(memo) if name == "MEMOIZE" else arg)] = stack[-1]
            elif name in {"BINGET", "LONG_BINGET", "GET"}:
                stack.append(memo.get(str(arg), other))
            elif name == "DUP":
                stack.append(stack[-1] if stack else other)
            elif name in {"POP_MARK", "TUPLE", "LIST", "DICT", "FROZENSET", "OBJ", "APPENDS", "SETITEMS", "ADDITEMS"}:
                index = stack.rfind(mark)
                batch = name in {"APPENDS", "SETITEMS", "ADDITEMS"}
                if batch and index > 0 and stack[index - 1] == extension:
                    return True
                if name == "OBJ" and 0 <= index < len(stack) - 1 and stack[index + 1] == extension:
                    return True
                del stack[max(index, 0) :]
                if not batch and name != "POP_MARK":
                    stack.append(other)
            else:
                count = len(opcode.stack_before)
                if name in {"APPEND", "SETITEM", "REDUCE", "NEWOBJ", "NEWOBJ_EX", "BUILD"} and (
                    len(stack) >= count and stack[-count] == extension
                ):
                    return True
                if name in {"APPEND", "SETITEM"}:
                    # Mutations leave their receiver on the stack.
                    del stack[1 - count :]
                    continue
                if count:
                    del stack[-count:]
                for _ in opcode.stack_after:
                    stack.append(other)
    except _PytorchZipDeadlineExceeded:
        raise
    except Exception as error:
        if not saw_extension_opcode:
            return False
        message = str(error)
        if "opcode" in message and "unknown" in message:
            return parsed_after_extension or fail_closed_on_unknown_after_extension
        if "pickle exhausted before seeing STOP" in message:
            return fail_closed_on_truncated_extension
        return True
    return False


def _trivial_complete_pickle_prefix_trailing_should_scan(
    sample: bytes,
    *,
    sample_is_prefix: bool,
    probe: _NestedProbe,
) -> bool:
    trailing = _trivial_complete_pickle_prefix_trailing(sample)
    return trailing is not None and _trailing_pickle_probe_should_scan(
        trailing, sample_is_prefix=sample_is_prefix, probe=probe
    )


def _trivial_complete_pickle_prefix_has_ambiguous_trivial_trailing(
    sample: bytes, probe: _NestedProbe | None = None
) -> bool:
    probe = _NestedProbe() if probe is None else probe
    trailing = _trivial_complete_pickle_prefix_trailing(sample)
    if trailing is None:
        return False
    candidate = trailing.lstrip(_PROTO0_1_IGNORABLE_TRAILING_BYTES)
    if not candidate:
        return True
    if _looks_like_truncated_proto0_or_1_operand_prefix(candidate):
        return True
    while candidate:
        if probe.exhausted():
            return True
        scalar_end = _repeated_trivial_stream_offset(candidate, 0)
        if scalar_end:
            candidate = candidate[scalar_end:]
            continue
        active_frame_end = 0
        opcode_count = 0
        saw_opcode = False
        try:
            for opcode, arg, pos in pickletools.genops(candidate):
                saw_opcode = True
                opcode_count += 1
                if opcode_count % 256 == 0 and probe.exhausted():
                    return True
                if pos is None:
                    continue
                if opcode.name == "FRAME":
                    if not isinstance(arg, int):
                        return False
                    active_frame_end = max(active_frame_end, pos + _PICKLE_FRAME_OPCODE_BYTES + arg)
                elif opcode.name == "STOP":
                    if opcode_count < 2 or active_frame_end > len(candidate):
                        return False
                    candidate = candidate[pos + 1 :].lstrip(_PROTO0_1_IGNORABLE_TRAILING_BYTES)
                    break
                elif opcode.name not in _PROTO0_1_TRIVIAL_LEADING_OPCODES:
                    return False
            else:
                return saw_opcode
        except ValueError as exc:
            exc_message = str(exc)
            return saw_opcode and exc_message.startswith(_PROTO0_1_PREFIX_TRUNCATION_ERROR_PREFIXES)
        except _PytorchZipDeadlineExceeded:
            raise
        except Exception:
            return False
    return True


def _trivial_complete_pickle_prefix_needs_more_bytes(sample: bytes, probe: _NestedProbe) -> bool:
    trailing = _trivial_complete_pickle_prefix_trailing(sample)
    if trailing is None:
        return False
    candidate = trailing.lstrip(_PROTO0_1_IGNORABLE_TRAILING_BYTES)
    return _trailing_pickle_candidate_needs_more_bytes(candidate, probe=probe)


def _trailing_pickle_candidate_needs_more_bytes(candidate: bytes, probe: _NestedProbe | None = None) -> bool:
    if probe is None:
        probe = _NestedProbe()
    while candidate:
        if probe.exhausted():
            return True
        if candidate == b"#":
            return True
        if len(candidate) == 1 and candidate[0] not in _PROTO0_1_START_BYTES:
            return True
        stripped_comment_candidate = _strip_optional_proto0_comment_prefix(candidate)
        if stripped_comment_candidate != candidate:
            candidate = stripped_comment_candidate
            continue
        repeated_none_trailing = _repeated_none_stream_trailing(candidate)
        if repeated_none_trailing is not None and len(repeated_none_trailing) < len(candidate):
            candidate = repeated_none_trailing.lstrip(_PROTO0_1_IGNORABLE_TRAILING_BYTES)
            continue
        trivial_trailing = _trivial_complete_pickle_prefix_trailing(candidate)
        if trivial_trailing is not None and len(trivial_trailing) < len(candidate):
            candidate = trivial_trailing.lstrip(_PROTO0_1_IGNORABLE_TRAILING_BYTES)
            continue
        if _looks_like_malformed_separator_run_prefix(candidate):
            return True
        if candidate.startswith(_PICKLE_FRAME_OPCODE):
            if len(candidate) < _PICKLE_FRAME_OPCODE_BYTES:
                return True
            frame_payload_size = int.from_bytes(candidate[1:_PICKLE_FRAME_OPCODE_BYTES], "little")
            frame_end = _PICKLE_FRAME_OPCODE_BYTES + frame_payload_size
            if len(candidate) <= frame_end:
                return True
            candidate = candidate[frame_end:].lstrip(_PROTO0_1_IGNORABLE_TRAILING_BYTES)
            continue
        if _looks_like_truncated_proto0_or_1_operand_prefix(candidate):
            return True
        if _looks_like_truncated_binary_pickle_operand_prefix(candidate):
            return True
        if _looks_like_truncated_fixed_width_pickle_operand_prefix(candidate):
            return True
        if _has_security_relevant_pickle_opcode(candidate, probe):
            return not _has_complete_pickle_stream_without_frame_stop_overrun(candidate, probe)
        return any(
            magic.startswith(candidate) or (candidate.startswith(magic) and len(candidate) < 3)
            for magic in _PICKLE_BINARY_PROTOCOL_PREFIXES
        )
    return False


def _strip_optional_proto0_comment_prefix(candidate: bytes) -> bytes:
    if len(candidate) >= 2 and candidate[0:1] == b"#" and candidate[1] in _PROTO0_1_START_BYTES:
        return candidate[1:]
    return candidate


def _trivial_complete_pickle_prefix_has_only_padding(sample: bytes) -> bool:
    trailing = _trivial_complete_pickle_prefix_trailing(sample)
    return trailing is not None and not trailing.strip(_PROTO0_1_IGNORABLE_TRAILING_BYTES)


def _complete_headerless_byte_literal_prefix_has_only_padding(sample: bytes) -> bool:
    trailing = _complete_headerless_byte_literal_prefix_trailing(sample)
    return trailing is not None and not trailing.strip(_PROTO0_1_IGNORABLE_TRAILING_BYTES)


def _trivial_complete_pickle_prefix_has_only_nul_padding(sample: bytes) -> bool:
    trailing = _trivial_complete_pickle_prefix_trailing(sample)
    return trailing is not None and bool(trailing) and not trailing.strip(b"\x00")


def _trivial_complete_pickle_prefix_has_only_text_padding(sample: bytes) -> bool:
    trailing = _trivial_complete_pickle_prefix_trailing(sample)
    return trailing is not None and bool(trailing) and not trailing.strip(_PROTO0_1_TEXT_WHITESPACE_BYTES)


def _trivial_complete_pickle_prefix_has_mixed_nonpickle_trailing(sample: bytes) -> bool:
    trailing = _trivial_complete_pickle_prefix_trailing(sample)
    if trailing is None:
        return False
    candidate = trailing.lstrip(_PROTO0_1_IGNORABLE_TRAILING_BYTES)
    if len(candidate) < 2 or candidate[0] in _PROTO0_1_START_BYTES:
        return False
    first_byte = candidate[0]
    return any(byte != first_byte and byte not in _PROTO0_1_IGNORABLE_TRAILING_BYTES for byte in candidate[1:])


def _malformed_separator_proto0_literal_has_nested_security_pickle(candidate: bytes, *, probe: _NestedProbe) -> bool:
    if not candidate or candidate[0] in _PROTO0_1_START_BYTES:
        return False
    offset = 0
    limit = len(candidate)
    while offset < limit and candidate[offset] not in _PROTO0_1_START_BYTES:
        offset += 1
    if offset >= limit:
        return False
    return _complete_trivial_literal_pickle_has_nested_security_pickle(
        candidate[offset:].lstrip(_PROTO0_1_IGNORABLE_TRAILING_BYTES), probe=probe
    )


def _looks_like_malformed_separator_run_prefix(candidate: bytes) -> bool:
    if not candidate or candidate[0] in _PROTO0_1_START_BYTES or candidate[0] in _PROTO0_1_IGNORABLE_TRAILING_BYTES:
        return False
    return not candidate.strip(bytes([candidate[0]]))


def _trivial_complete_pickle_prefix_trailing(sample: bytes) -> bytes | None:
    active_frame_end = 0
    opcode_count = 0
    has_non_trivial_opcode = False
    try:
        for opcode, arg, pos in _storage_ops(sample):
            opcode_count += 1
            if pos is None:
                continue
            if opcode.name == "FRAME":
                if not isinstance(arg, int):
                    return None
                active_frame_end = max(active_frame_end, pos + _PICKLE_FRAME_OPCODE_BYTES + arg)
            elif opcode.name == "STOP":
                if opcode_count < 2 or active_frame_end > len(sample) or has_non_trivial_opcode:
                    return None
                return sample[pos + 1 :]
            elif opcode.name not in _PROTO0_1_TRIVIAL_LEADING_OPCODES:
                has_non_trivial_opcode = True
    except _PytorchZipDeadlineExceeded:
        raise
    except Exception:
        return None
    return None


def _complete_headerless_byte_literal_prefix_trailing(sample: bytes) -> bytes | None:
    if not sample or sample[0] not in _PICKLE_BINARY_BYTE_LITERAL_START_BYTES:
        return None
    opcode_count = 0
    try:
        for opcode, _arg, pos in _storage_ops(sample):
            opcode_count += 1
            if pos is None:
                continue
            if opcode_count == 1:
                if opcode.name not in _PICKLE_BINARY_BYTE_LITERAL_OPCODES:
                    return None
            elif opcode.name == "STOP":
                if opcode_count != 2:
                    return None
                return sample[pos + 1 :]
            else:
                return None
    except _PytorchZipDeadlineExceeded:
        raise
    except Exception:
        return None
    return None


def _complete_trivial_literal_pickle_has_nested_security_pickle(
    sample: bytes,
    *,
    probe: _NestedProbe | None = None,
) -> bool:
    if probe is None:
        probe = _NestedProbe()
    if probe.exhausted():
        return True
    cursor = 0
    stream = io.BytesIO(sample)
    while cursor < len(sample):
        if probe.exhausted():
            return True
        # Scalar-only streams cannot contain nested byte or string literals.
        scalar_end = _repeated_trivial_stream_offset(sample, cursor)
        if scalar_end != cursor:
            cursor = scalar_end
            continue
        if (
            cursor + 1 < len(sample)
            and sample[cursor : cursor + 1] == b"#"
            and sample[cursor + 1] in _PROTO0_1_START_BYTES
        ):
            cursor += 1
            continue
        active_frame_end = 0
        opcode_count = 0
        literal_values: list[bytes] = []
        try:
            stream.seek(cursor)
            for opcode, arg, pos in pickletools.genops(stream):
                opcode_count += 1
                if opcode_count % 256 == 0 and probe.exhausted():
                    return True
                if pos is None:
                    continue
                if opcode.name == "FRAME":
                    if not isinstance(arg, int):
                        return False
                    active_frame_end = max(active_frame_end, pos + _PICKLE_FRAME_OPCODE_BYTES + arg)
                elif opcode.name == "STOP":
                    if opcode_count < 2 or active_frame_end > len(sample):
                        return False
                    if any(
                        _literal_value_has_storage_scan_signal(value, probe=probe.child()) for value in literal_values
                    ):
                        return True
                    cursor = pos + 1
                    while cursor < len(sample) and sample[cursor] in _PROTO0_1_IGNORABLE_TRAILING_BYTES:
                        cursor += 1
                    if cursor >= len(sample):
                        return False
                    break
                elif opcode.name in _PICKLE_LITERAL_OPCODES:
                    literal_value = _literal_arg_bytes(opcode.name, arg)
                    if literal_value is not None:
                        literal_values.append(literal_value)
            else:
                return False
        except _PytorchZipDeadlineExceeded:
            raise
        except Exception:
            return _complete_proto0_string_literal_has_nested_security_pickle(sample[cursor:], probe=probe)
    return False


def _complete_proto0_string_literal_has_nested_security_pickle(
    sample: bytes,
    *,
    probe: _NestedProbe,
) -> bool:
    if probe.exhausted():
        return True
    if not sample.startswith(b"S"):
        return False
    line_end = sample.find(b"\n", 1)
    if line_end < 0:
        return False
    literal = sample[1:line_end]
    if len(literal) < 2 or literal[:1] not in {b"'", b'"'} or literal[-1:] != literal[:1]:
        return False
    trailing = sample[line_end + 1 :]
    if not trailing.startswith(b".") or trailing[1:].strip(_PROTO0_1_IGNORABLE_TRAILING_BYTES):
        return False
    try:
        escape_decode: Any = codecs.escape_decode
        decoded_literal = escape_decode(literal[1:-1])[0]
    except Exception:
        return False
    literal_value = (
        decoded_literal if isinstance(decoded_literal, bytes) else _literal_str_to_scan_bytes(decoded_literal)
    )
    return _literal_value_has_storage_scan_signal(literal_value, probe=probe.child())


def _literal_arg_bytes(opcode_name: str, value: Any) -> bytes | None:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str) and opcode_name in _PROTO0_1_LITERAL_OPCODES:
        return _literal_str_to_scan_bytes(value)
    return None


def _literal_str_to_scan_bytes(value: str) -> bytes:
    output = bytearray()
    text_segment: list[str] = []
    for char in value:
        code_point = ord(char)
        if code_point <= 0xFF:
            if text_segment:
                output.extend("".join(text_segment).encode("utf-8", errors="surrogatepass"))
                text_segment.clear()
            output.append(code_point)
        else:
            text_segment.append(char)
    if text_segment:
        output.extend("".join(text_segment).encode("utf-8", errors="surrogatepass"))
    return bytes(output)


def _literal_value_has_nested_security_pickle(value: bytes, *, probe: _NestedProbe) -> bool:
    if probe.exhausted():
        return True
    return _literal_value_has_raw_nested_security_pickle(
        value, probe=probe
    ) or _literal_value_has_encoded_nested_security_pickle(value, probe=probe)


def _literal_value_has_storage_scan_signal(value: bytes, *, probe: _NestedProbe | None = None) -> bool:
    if probe is None:
        probe = _NestedProbe()
    return _literal_value_has_nested_security_pickle(value, probe=probe) or _LITERAL_MATCHER.matches(value)


def _literal_value_has_raw_nested_security_pickle(
    value: bytes,
    *,
    fail_closed_on_candidate_budget: bool = True,
    probe: _NestedProbe | None = None,
    trailing_sample_is_prefix: bool | None = None,
) -> bool:
    """Scan a literal or a trailing sample without expanding either parse budget.

    Only standalone literals need EXT context recovery. A trailing sample
    inherits truncation from the outer member probe, even at its final byte.
    """
    if probe is None:
        probe = _NestedProbe()
    if probe.exhausted():
        return True
    candidate_count = 0
    extension_parse_budget_remaining = [_MAX_RAW_NESTED_PICKLE_CANDIDATES]
    for offset, marker in enumerate(value):
        if marker not in _RAW_NESTED_SECURITY_PICKLE_START_BYTES:
            continue
        if probe.exhausted():
            return True
        candidate_count += 1
        if candidate_count > _MAX_RAW_NESTED_PICKLE_CANDIDATES:
            if not fail_closed_on_candidate_budget:
                return _raw_nested_security_pickle_candidate_has_structural_signal(
                    value[offset:], decoded=True, probe=probe
                )
            return _raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(value[offset:], probe=probe)
        candidate_start = offset
        extension = trailing_sample_is_prefix is None and marker in _BINARY_EXTENSION_SECURITY_OPCODE_BYTES
        window_start = max(0, offset - _MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES + 1)
        recovered_extension_context = extension and value.rfind(b"(", window_start, offset) >= 0
        if recovered_extension_context:
            candidate_start, exhausted_budget = _raw_nested_extension_candidate_start(
                value, offset, extension_parse_budget_remaining, probe=probe
            )
            if exhausted_budget:
                return True
        candidate = value[candidate_start : candidate_start + _MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES]
        candidate_is_prefix = candidate_start + len(candidate) < len(value) or bool(trailing_sample_is_prefix)
        if recovered_extension_context and _candidate_truncates_extension_operand(
            candidate_start=candidate_start,
            candidate=candidate,
            offset=offset,
            marker=marker,
        ):
            return True
        if marker == 0x80 and _looks_like_binary_pickle_prefix(
            candidate, probe=probe, sample_is_prefix=candidate_is_prefix
        ):
            if _has_security_relevant_pickle_opcode(candidate, probe) or candidate_is_prefix:
                return True
            continue
        if marker in _RAW_NESTED_BINARY_SECURITY_PICKLE_START_BYTES and _raw_nested_binary_candidate_should_scan(
            candidate, candidate_is_prefix=candidate_is_prefix, probe=probe.child()
        ):
            return True
        if extension:
            if recovered_extension_context:
                if _has_executable_extension_opcode_before_stop(
                    candidate,
                    fail_closed_on_unknown_after_extension=fail_closed_on_candidate_budget,
                ) or _raw_nested_binary_candidate_should_scan(
                    candidate, candidate_is_prefix=candidate_is_prefix, probe=probe.child()
                ):
                    return True
            elif _raw_nested_extension_opcode_candidate_has_structural_signal(
                candidate,
                extension_parse_budget_remaining,
                fail_closed_on_unknown_after_extension=fail_closed_on_candidate_budget,
                probe=probe,
            ):
                return True
        if (
            marker in _PROTO0_1_START_BYTES
            and _has_security_relevant_pickle_opcode(candidate, probe)
            and (
                _has_complete_pickle_stream_without_frame_stop_overrun(candidate, probe)
                or _looks_like_proto0_or_1_pickle(candidate, probe=probe, sample_is_prefix=candidate_is_prefix)
            )
        ):
            return True
    return False


def _raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(value: bytes, *, probe: _NestedProbe) -> bool:
    if any(marker in value for marker in _RAW_NESTED_SECURITY_PICKLE_TEXT_MARKERS):
        return True
    if _budget_exhausted_suffix_is_only_incomplete_extension_after_text_noise(value):
        return False
    return _raw_nested_security_pickle_candidate_has_structural_signal(value, probe=probe)


def _budget_exhausted_suffix_is_only_incomplete_extension_after_text_noise(value: bytes) -> bool:
    if _raw_nested_proto0_global_ref_seen(value):
        return False
    extension_offsets = [
        offset
        for offset, byte in enumerate(value[:_MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES])
        if byte in _BINARY_EXTENSION_SECURITY_OPCODE_BYTES
    ]
    if len(extension_offsets) != 1:
        return False
    offset = extension_offsets[0]
    prefix = value[:offset]
    if not prefix or any(
        byte not in _PROTO0_GLOBAL_NAME_BYTES and byte not in _PROTO0_1_IGNORABLE_TRAILING_BYTES for byte in prefix
    ):
        return False
    candidate = value[offset : offset + _MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES]
    if _extension_candidate_after_exhausted_context_should_scan(candidate):
        return False
    if offset + len(candidate) < len(value):
        return False
    operand_len = _BINARY_EXTENSION_OPCODE_OPERAND_LENGTHS[candidate[0]]
    return len(candidate) < 1 + operand_len


def _raw_nested_security_pickle_candidate_has_structural_signal(
    value: bytes, *, decoded: bool = False, probe: _NestedProbe | None = None
) -> bool:
    # Decoded text gets a first look at its leading candidate before the
    # structural search. A recognized binary protocol settles it either way.
    if probe is None:
        probe = _NestedProbe()
    if decoded:
        if any(marker in value for marker in _RAW_NESTED_SECURITY_PICKLE_TEXT_MARKERS):
            return True
        stripped = value.lstrip(b"c \t\r\n\x00")
        parse_budget_remaining = None
    else:
        parse_budget_remaining = [_MAX_RAW_NESTED_PICKLE_CANDIDATES]
        if _raw_nested_proto0_global_ref_seen(value):
            return True
        if _raw_nested_binary_protocol_candidate_has_structural_signal(value, parse_budget_remaining, probe=probe):
            return True
        if _raw_nested_extension_opcode_candidate_has_structural_signal(value, parse_budget_remaining, probe=probe):
            return True
        if _raw_nested_binary_opcode_candidate_has_structural_signal(value, parse_budget_remaining, probe=probe):
            return True
        stripped = value.lstrip(b" \t\r\n\x00")
    candidate = stripped[:_MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES]
    candidate_is_prefix = len(stripped) > len(candidate)
    if not candidate:
        return False
    marker = candidate[0]
    if marker in _BINARY_EXTENSION_SECURITY_OPCODE_BYTES:
        return True
    if parse_budget_remaining is not None and not _consume_raw_nested_structural_parse_budget(
        parse_budget_remaining, probe=probe
    ):
        return True
    if marker == 0x80 and _looks_like_binary_pickle_prefix(
        candidate, probe=probe, sample_is_prefix=candidate_is_prefix
    ):
        return _has_security_relevant_pickle_opcode(candidate, probe) or candidate_is_prefix
    if marker in _RAW_NESTED_BINARY_SECURITY_PICKLE_START_BYTES and _raw_nested_binary_candidate_should_scan(
        candidate, candidate_is_prefix=candidate_is_prefix, probe=probe.child()
    ):
        return True
    if not decoded and marker == ord("c"):
        return False
    if (
        marker in _PROTO0_1_START_BYTES
        and _has_security_relevant_pickle_opcode(candidate, probe)
        and (
            _has_complete_pickle_stream_without_frame_stop_overrun(candidate, probe)
            or _looks_like_proto0_or_1_pickle(candidate, probe=probe, sample_is_prefix=candidate_is_prefix)
        )
    ):
        return True
    return decoded and _raw_nested_security_pickle_candidate_has_structural_signal(stripped, probe=probe)


def _consume_raw_nested_structural_parse_budget(
    parse_budget_remaining: list[int], *, probe: _NestedProbe | None = None
) -> bool:
    if (probe is not None and probe.exhausted()) or parse_budget_remaining[0] <= 0:
        return False
    parse_budget_remaining[0] -= 1
    return True


def _raw_nested_proto0_global_ref_seen(value: bytes) -> bool:
    search_limit = min(len(value), _PICKLE_DISCOVERY_LONG_PROBE_BYTES)
    search_start = 0
    while search_start < search_limit:
        offset = value.find(b"c", search_start, search_limit)
        if offset < 0:
            return False
        module_start = offset + 1
        if module_start >= search_limit:
            return False
        if value[module_start] not in _PROTO0_GLOBAL_NAME_START_BYTES:
            search_start = module_start
            continue
        module_end = module_start
        while module_end < search_limit and value[module_end] in _PROTO0_GLOBAL_NAME_BYTES:
            module_end += 1
        if module_end >= search_limit:
            return False
        if value[module_end] != 0x0A:
            search_start = module_end + 1
            continue
        name_start = module_end + 1
        if name_start >= search_limit:
            return False
        if value[name_start] not in _PROTO0_GLOBAL_NAME_START_BYTES:
            search_start = name_start + 1
            continue
        name_end = name_start
        while name_end < search_limit and value[name_end] in _PROTO0_GLOBAL_NAME_BYTES:
            name_end += 1
        if name_end < search_limit and value[name_end] == 0x0A:
            return True
        search_start = name_end + 1
    return False


def _opcode_offsets(value: bytes, markers: bytes) -> Iterator[int]:
    """Visit markers in byte order, advancing only the marker just consumed."""
    end = min(len(value), _PICKLE_DISCOVERY_LONG_PROBE_BYTES)
    # Distinct one-byte opcodes cannot occur at the same position.
    pending = {pos: marker for marker in markers if (pos := value.find(marker, 0, end)) >= 0}
    while pending:
        offset = min(pending)
        yield offset
        marker = pending.pop(offset)
        if (found := value.find(marker, offset + 1, end)) >= 0:
            pending[found] = marker


def _raw_nested_binary_protocol_candidate_has_structural_signal(
    value: bytes,
    parse_budget_remaining: list[int],
    *,
    probe: _NestedProbe | None = None,
) -> bool:
    if probe is None:
        probe = _NestedProbe()
    search_limit = min(len(value), _PICKLE_DISCOVERY_LONG_PROBE_BYTES)
    for match in _PICKLE_PROTOCOL_RE.finditer(value, 0, search_limit):
        offset = match.start()
        if not _consume_raw_nested_structural_parse_budget(parse_budget_remaining, probe=probe):
            return True
        candidate = value[offset : offset + _MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES]
        candidate_is_prefix = offset + len(candidate) < len(value)
        if _looks_like_binary_pickle_prefix(candidate, probe=probe, sample_is_prefix=candidate_is_prefix) and (
            _has_security_relevant_pickle_opcode(candidate, probe) or candidate_is_prefix
        ):
            return True
    return False


def _raw_nested_extension_opcode_candidate_has_structural_signal(
    value: bytes,
    parse_budget_remaining: list[int],
    *,
    fail_closed_on_unknown_after_extension: bool = False,
    probe: _NestedProbe | None = None,
) -> bool:
    if probe is None:
        probe = _NestedProbe()
    for offset in _opcode_offsets(value, _BINARY_EXTENSION_SECURITY_OPCODE_BYTES):
        candidate_start, exhausted_budget = _raw_nested_extension_candidate_start(
            value, offset, parse_budget_remaining, probe=probe
        )
        if exhausted_budget:
            return True
        candidate = value[candidate_start : candidate_start + _MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES]
        candidate_is_prefix = candidate_start + len(candidate) < len(value)
        if _candidate_truncates_extension_operand(
            candidate_start=candidate_start,
            candidate=candidate,
            offset=offset,
            marker=value[offset],
        ):
            return True
        if _has_executable_extension_opcode_before_stop(
            candidate,
            fail_closed_on_truncated_extension=True,
            fail_closed_on_unknown_after_extension=fail_closed_on_unknown_after_extension,
        ):
            return True
        if _raw_nested_binary_candidate_should_scan(
            candidate, candidate_is_prefix=candidate_is_prefix, probe=probe.child()
        ):
            return True
    return False


def _raw_nested_extension_candidate_start(
    value: bytes,
    offset: int,
    parse_budget_remaining: list[int],
    *,
    probe: _NestedProbe | None = None,
) -> tuple[int, bool]:
    def parse_candidate(start: int) -> tuple[int | None, int | None, bool]:
        if not _consume_raw_nested_structural_parse_budget(parse_budget_remaining, probe=probe):
            return None, None, True
        candidate_start, stop_pos = _parsed_raw_nested_extension_candidate_start(value, start, offset)
        return candidate_start, stop_pos, False

    window_start = max(0, offset - _MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES + 1)
    search_start = window_start
    while search_start <= offset:
        while search_start < offset and value[search_start] in _PROTO0_1_IGNORABLE_TRAILING_BYTES:
            search_start += 1
        candidate_start, stop_pos, exhausted_budget = parse_candidate(search_start)
        if exhausted_budget:
            return search_start, True
        if candidate_start is not None:
            return candidate_start, False
        if stop_pos is None or stop_pos < search_start:
            break
        search_start = stop_pos + 1

    mark = value.rfind(bytes([_PICKLE_MARK_OPCODE_BYTE]), window_start, offset)
    while mark >= window_start:
        candidate_start, _stop_pos, exhausted_budget = parse_candidate(mark)
        if exhausted_budget:
            return mark, True
        if candidate_start is not None:
            return candidate_start, False
        mark = value.rfind(bytes([_PICKLE_MARK_OPCODE_BYTE]), window_start, mark)
    return offset, False


def _has_complete_extension_opcode_stream(candidate: bytes) -> bool:
    saw_extension_opcode = False
    try:
        for opcode, _arg, _pos in _storage_ops(candidate):
            if opcode.name in _PICKLE_EXTENSION_OPCODES:
                saw_extension_opcode = True
                continue
            if opcode.name == "STOP":
                return saw_extension_opcode
    except _PytorchZipDeadlineExceeded:
        raise
    except Exception:
        return False
    return False


def _extension_candidate_after_exhausted_context_should_scan(candidate: bytes) -> bool:
    return _has_complete_extension_opcode_stream(candidate) or _has_executable_extension_opcode_before_stop(
        candidate,
        fail_closed_on_truncated_extension=False,
    )


def _parsed_raw_nested_extension_candidate_start(
    value: bytes,
    start: int,
    offset: int,
) -> tuple[int | None, int | None]:
    parse_end = min(len(value), offset + 5)
    stack: list[int | None] = []

    def pop_stack() -> None:
        if stack:
            stack.pop()

    def pop_until_mark() -> None:
        while stack:
            if stack.pop() is not None:
                break

    try:
        for opcode, _arg, pos in _storage_ops(value[start:parse_end]):
            if pos is None:
                continue
            absolute_pos = start + pos
            if absolute_pos == offset:
                if opcode.name in _PICKLE_EXTENSION_OPCODES:
                    mark = next((item for item in reversed(stack) if item is not None), None)
                    return (mark if mark is not None else offset), None
                return None, None
            if absolute_pos > offset:
                return start, None
            if opcode.name == "STOP":
                return None, absolute_pos
            if opcode.name == "MARK":
                stack.append(absolute_pos)
                continue
            if opcode.name == "POP":
                pop_stack()
                continue
            if opcode.name == "POP_MARK":
                pop_until_mark()
                continue
            if opcode.stack_before:
                for _ in opcode.stack_before:
                    pop_stack()
            if opcode.stack_after:
                for _ in opcode.stack_after:
                    stack.append(None)
    except _PytorchZipDeadlineExceeded:
        raise
    except Exception:
        return None, None
    return None, None


def _raw_nested_binary_opcode_candidate_has_structural_signal(
    value: bytes, parse_budget_remaining: list[int], *, probe: _NestedProbe
) -> bool:
    for offset in _opcode_offsets(value, _RAW_NESTED_BINARY_SECURITY_PICKLE_START_BYTES):
        if not _consume_raw_nested_structural_parse_budget(parse_budget_remaining, probe=probe):
            return True
        candidate = value[offset : offset + _MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES]
        candidate_is_prefix = offset + len(candidate) < len(value)
        if _raw_nested_binary_candidate_should_scan(
            candidate, candidate_is_prefix=candidate_is_prefix, probe=probe.child()
        ):
            return True
    return False


def _raw_nested_binary_candidate_should_scan(
    candidate: bytes,
    *,
    candidate_is_prefix: bool,
    probe: _NestedProbe | None = None,
) -> bool:
    if probe is None:
        probe = _NestedProbe()
    if probe.exhausted():
        return True
    if _headerless_binary_pickle_prefix_needs_more_bytes(candidate, candidate_is_prefix=candidate_is_prefix):
        return True
    if _complete_trivial_literal_pickle_has_nested_security_pickle(candidate, probe=probe):
        return True
    if _trivial_complete_pickle_prefix_trailing_should_scan(
        candidate, sample_is_prefix=candidate_is_prefix, probe=probe.child()
    ):
        return True
    if not _has_security_relevant_pickle_opcode(candidate, probe):
        return False
    if _has_complete_pickle_stream_without_frame_stop_overrun(candidate, probe):
        return True
    if _frame_first_trusted_storage_probe_should_scan(candidate, probe=probe):
        return True
    return candidate_is_prefix and _has_security_relevant_opcode_in_incomplete_frame(candidate)


def _headerless_binary_byte_literal_has_possible_size(candidate: bytes, *, entry_size: int) -> bool:
    if not candidate or candidate[0] not in _PICKLE_BINARY_BYTE_LITERAL_START_BYTES:
        return True
    header = 1 + _BINARY_LENGTH_WIDTHS[candidate[0]]
    if entry_size < header + 1:
        return False
    return len(candidate) < header or header + int.from_bytes(candidate[1:header], "little") <= entry_size


def _headerless_binary_pickle_prefix_needs_more_bytes(candidate: bytes, *, candidate_is_prefix: bool) -> bool:
    if not candidate_is_prefix or not candidate or candidate[0] not in _HEADERLESS_BINARY_PICKLE_START_BYTES:
        return False
    opcode_count = 0
    try:
        for opcode, _arg, _pos in _storage_ops(candidate):
            opcode_count += 1
            if opcode.name == "STOP":
                return False
    except ValueError as exc:
        message = str(exc).lower()
        return (
            candidate_is_prefix
            and (opcode_count >= 4 or candidate[0] in _PICKLE_BINARY_BYTE_LITERAL_START_BYTES)
            and (
                "exhausted before seeing stop" in message
                or (
                    candidate[0] in _PICKLE_BINARY_BYTE_LITERAL_START_BYTES
                    and "expected" in message
                    and "bytes" in message
                )
            )
        )
    except _PytorchZipDeadlineExceeded:
        raise
    except Exception:
        return False
    return opcode_count >= 4


def _literal_value_has_encoded_nested_security_pickle(value: bytes, *, probe: _NestedProbe | None = None) -> bool:
    if probe is None:
        probe = _NestedProbe()
    if probe.exhausted():
        return True
    for match in _BASE64_NESTED_LITERAL_TOKEN_RE.finditer(value):
        token = match.group().translate(_STANDARD_BASE64, _BASE64_SEPARATORS)
        token_segments = base64_token_segments(token)
        if token_segments is None:
            return True
        for token_start, token_end in token_segments:
            candidate_token = token[token_start:token_end].rstrip(b"=")
            for shift in range(min(4, len(candidate_token))):
                shifted_token = candidate_token[shift:]
                shifted_token += b"=" * (-len(shifted_token) % 4)
                try:
                    decoded = base64.b64decode(shifted_token, validate=True)
                except (binascii.Error, ValueError):
                    continue
                if decoded and _literal_value_has_raw_nested_security_pickle(
                    decoded, fail_closed_on_candidate_budget=False, probe=probe.child()
                ):
                    return True
    for match in _HEX_NESTED_LITERAL_TOKEN_RE.finditer(value):
        compact = match.group().translate(None, b" \t\r\n\v\f")
        for shift in range(min(2, len(compact))):
            shifted_token = compact[shift:]
            shifted_token = shifted_token[: len(shifted_token) - (len(shifted_token) % 2)]
            if len(shifted_token) < 16:
                continue
            try:
                decoded = binascii.unhexlify(shifted_token)
            except (binascii.Error, ValueError):
                continue
            if decoded and _literal_value_has_raw_nested_security_pickle(
                decoded, fail_closed_on_candidate_budget=False, probe=probe.child()
            ):
                return True
    return False


def _contains_pickle_frame_opcode(sample: bytes) -> bool:
    try:
        return any(opcode.name == "FRAME" for opcode, _arg, _pos in _storage_ops(sample))
    except _PytorchZipDeadlineExceeded:
        raise
    except Exception:
        return False


@dataclass(frozen=True)
class _StreamProbe:
    """Walk concatenated pickle streams. An opcode alone suffices for the
    security probe, even in a malformed stream. The completeness probe needs
    STOP and frame bounds before accepting the first nontrivial stream.
    """

    require_complete: bool

    def __call__(self, sample: bytes, probe: _NestedProbe | None = None) -> bool:
        if probe is None:
            probe = _NestedProbe()
        require_complete = self.require_complete
        stream = io.BytesIO(sample)
        offset = 0
        skipped_trivial_prefix = False
        sample_length = len(sample)
        while offset < sample_length:
            if probe.exhausted():
                return True
            if (
                offset + 1 < sample_length
                and sample[offset : offset + 1] == b"#"
                and sample[offset + 1] in _PROTO0_1_START_BYTES
            ):
                offset += 1
            trivial_offset = _repeated_trivial_stream_offset(sample, offset)
            if trivial_offset != offset:
                if trivial_offset >= sample_length:
                    return False
                if sample[trivial_offset] in _BINARY_SECURITY_OPCODE_REQUIRING_EXISTING_STACK_BYTES:
                    return False
                offset = trivial_offset
                skipped_trivial_prefix = True
                continue
            stream.seek(offset)
            active_frame_end = 0
            opcode_count = 0
            has_non_trivial_opcode = False
            has_security_relevant_opcode = False
            try:
                for opcode, arg, pos in pickletools.genops(stream):
                    opcode_count += 1
                    if opcode_count % 256 == 0 and probe.exhausted():
                        return True
                    if not require_complete and opcode.name in _PICKLE_SECURITY_RELEVANT_OPCODES:
                        return True
                    if pos is None:
                        continue
                    if opcode.name == "STOP":
                        if require_complete:
                            if opcode_count < 2 or active_frame_end > sample_length:
                                return False
                            if has_non_trivial_opcode:
                                return has_security_relevant_opcode or not skipped_trivial_prefix
                        offset = pos + 1
                        while offset < sample_length and sample[offset] in _PROTO0_1_IGNORABLE_TRAILING_BYTES:
                            offset += 1
                        skipped_trivial_prefix = True
                        break
                    if not require_complete:
                        continue
                    if opcode.name == "FRAME":
                        if not isinstance(arg, int):
                            return False
                        active_frame_end = max(active_frame_end, pos + _PICKLE_FRAME_OPCODE_BYTES + arg)
                    elif opcode.name not in _PROTO0_1_TRIVIAL_LEADING_OPCODES:
                        has_non_trivial_opcode = True
                        if opcode.name in _PICKLE_SECURITY_RELEVANT_OPCODES:
                            has_security_relevant_opcode = True
                else:
                    return False
            except _PytorchZipDeadlineExceeded:
                raise
            except Exception:
                return False
        return False


_has_security_relevant_pickle_opcode = _StreamProbe(require_complete=False)
_has_complete_pickle_stream_without_frame_stop_overrun = _StreamProbe(require_complete=True)


def _repeated_trivial_stream_offset(sample: bytes, offset: int) -> int:
    sample_length = len(sample)
    while offset < sample_length:
        match = _REPEATED_TRIVIAL_STREAM_RE.match(sample, offset)
        if match is None:
            break
        offset = match.end()
    return offset


def _repeated_none_stream_trailing(sample: bytes) -> bytes | None:
    offset = 0
    saw_stream = False
    sample_length = len(sample)
    while offset + 2 <= sample_length and sample[offset : offset + 2] == b"N.":
        saw_stream = True
        offset += 2
        while offset < sample_length and sample[offset] in _PROTO0_1_IGNORABLE_TRAILING_BYTES:
            offset += 1
    if not saw_stream:
        return None
    return sample[offset:] if offset < sample_length else b""


def _looks_like_binary_pickle_prefix(
    sample: bytes, *, sample_is_prefix: bool, probe: _NestedProbe | None = None
) -> bool:
    probe = _NestedProbe() if probe is None else probe
    if probe.exhausted():
        return True
    # Keep structurally in sync with
    # ``modelaudit.scanners.pytorch_zip_scanner.PyTorchZipScanner._looks_like_binary_pickle_prefix``.
    # The two copies exist because ``modelaudit-picklescan`` ships as a
    # standalone package with no dependency on the main ``modelaudit`` tree.
    if not sample.startswith(_PICKLE_BINARY_PROTOCOL_PREFIXES):
        return False

    # Thresholds: ``>= 4`` clean opcodes is enough evidence on a complete
    # probe, ``>= 2`` when the sample is a prefix of a larger member and
    # ``genops`` either ran out of bytes or raised a truncation-style error.
    op_count = 0
    try:
        for opcode, _arg, _pos in _storage_ops(sample):
            op_count += 1
            if opcode.name == "STOP":
                return True
            if op_count >= 4:
                return True
    except ValueError as exc:
        message = str(exc).lower()
        return (
            sample_is_prefix
            and op_count >= 2
            and ("exhausted before seeing stop" in message or "not enough data" in message or "expected" in message)
        )

    return sample_is_prefix and op_count >= 2


def _looks_like_proto0_or_1_pickle(sample: bytes, *, sample_is_prefix: bool, probe: _NestedProbe) -> bool:
    # Concatenated streams are siblings. Reuse the stream and limits without
    # recursively copying the suffix or consuming literal nesting depth.
    stream = io.BytesIO(sample)
    offset = 0
    while offset < len(sample):
        if sample[offset] == ord("#"):
            offset += 1
        if offset and sample.startswith(_PICKLE_BINARY_PROTOCOL_PREFIXES, offset):
            return True
        if offset and offset < len(sample) and sample[offset] >= 0x80:
            return _raw_nested_binary_candidate_should_scan(
                sample[offset:], candidate_is_prefix=sample_is_prefix, probe=probe.child()
            )
        if len(sample) - offset < 2 or sample[offset] not in _PROTO0_1_START_BYTES:
            return False
        stream.seek(offset)
        opcode_count = 0
        has_non_trivial_opcode = False
        has_security_opcode = False
        try:
            for opcode, arg, pos in pickletools.genops(stream):
                if opcode_count % 256 == 0 and probe.exhausted():
                    return True
                if opcode.name in {"PUT", "GET"}:
                    try:
                        _proof_memo_index(arg)
                    except ValueError:
                        return True
                opcode_count += 1
                if opcode.name == "STOP":
                    stop_pos = 0 if pos is None else pos
                    if not has_security_opcode:
                        try:
                            pickletools.dis(sample[offset : stop_pos + 1], out=_ValidationSink(probe), indentlevel=0)
                        except _ReplayLimitReached:
                            return True
                        except ValueError as exc:
                            message = str(exc)
                            if not (
                                message.startswith("stack not empty after STOP")
                                or (message.startswith("memo key ") and message.endswith(" already defined"))
                            ):
                                return False
                    if has_non_trivial_opcode:
                        return opcode_count >= 2
                    offset = stop_pos + 1
                    while offset < len(sample) and sample[offset] in _PROTO0_1_IGNORABLE_TRAILING_BYTES:
                        offset += 1
                    if offset == len(sample):
                        return opcode_count >= 2
                    break
                if opcode.name not in _PROTO0_1_TRIVIAL_LEADING_OPCODES:
                    has_non_trivial_opcode = True
                if opcode.name in _PICKLE_SECURITY_RELEVANT_OPCODES:
                    has_security_opcode = True
                if opcode_count >= _PROTO0_1_MAX_PROBE_OPCODES:
                    return True
            else:
                return sample_is_prefix and opcode_count >= 2 and has_non_trivial_opcode
        except ValueError as exc:
            exc_message = str(exc)
            return (
                sample_is_prefix
                and opcode_count >= 2
                and has_non_trivial_opcode
                and exc_message.startswith(_PROTO0_1_PREFIX_TRUNCATION_ERROR_PREFIXES)
            )
        except _PytorchZipDeadlineExceeded:
            raise
        except (RecursionError, MemoryError):
            return True
        except Exception:
            return False

    return False


def _is_canonical_pytorch_zip_member_name(name: str) -> bool:
    if not name or "\\" in name or name.startswith("/"):
        return False
    parts = name.split("/")
    return all(part and part not in {".", ".."} for part in parts)


def _is_ascii_decimal_digits(value: str) -> bool:
    return value.isascii() and value.isdecimal()


def _coerce_pickle_string_arg(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return None
    return None


def _split_protocol0_persid_fields(text: str) -> list[str] | None:
    if not text.startswith("(") or not text.endswith(")"):
        return None
    fields: list[str] = []
    start = 1
    in_quote: str | None = None
    escaped = False
    for index, char in enumerate(text[1:-1], start=1):
        if escaped:
            escaped = False
            continue
        if in_quote is not None:
            if char == "\\":
                escaped = True
            elif char == in_quote:
                in_quote = None
            continue
        if char in {"'", '"'}:
            in_quote = char
        elif char == ",":
            fields.append(text[start:index].strip())
            start = index + 1
    if in_quote is not None:
        return None
    fields.append(text[start:-1].strip())
    return fields


def _quoted_protocol0_field_value(field: str) -> str | None:
    if len(field) < 2 or field[0] not in {"'", '"'} or field[-1] != field[0]:
        return None
    value = field[1:-1]
    return None if "\\" in value else value


def _parse_pytorch_storage_element_count_text(storage_size: str) -> int | None:
    if not storage_size.isascii() or not storage_size.isdecimal():
        return None
    normalized = storage_size.lstrip("0") or "0"
    if len(normalized) > len(_PYTORCH_STORAGE_TRUST_MAX_TENSOR_INDEX_TEXT):
        return None
    if (
        len(normalized) == len(_PYTORCH_STORAGE_TRUST_MAX_TENSOR_INDEX_TEXT)
        and normalized > _PYTORCH_STORAGE_TRUST_MAX_TENSOR_INDEX_TEXT
    ):
        return None
    return int(normalized)


def _parse_protocol0_storage_id(
    pid_text: Any,
    trusted_storage_keys: set[str] | None = None,
) -> _PytorchStorageRef | str | None:
    text = _coerce_pickle_string_arg(pid_text)
    if text is None or len(text) > _PROOF_MAX_KEY_LENGTH:
        return None
    fields = _split_protocol0_persid_fields(text)
    if fields is None or len(fields) < 4:
        return None
    if _quoted_protocol0_field_value(fields[0]) != "storage":
        return None
    storage_type_field = fields[1]
    if not storage_type_field.startswith("<class '") or not storage_type_field.endswith("'>"):
        return None
    module, separator, name = storage_type_field[len("<class '") : -len("'>")].rpartition(".")
    if not separator or (module, name) not in _PYTORCH_STORAGE_GLOBALS:
        return None
    storage_key = _quoted_protocol0_field_value(fields[2])
    if storage_key is None or not _is_ascii_decimal_digits(storage_key):
        return None
    if trusted_storage_keys is not None and storage_key not in trusted_storage_keys:
        return None
    location = _quoted_protocol0_field_value(fields[3])
    if location is None:
        return None
    element_count = _parse_pytorch_storage_element_count_text(fields[4]) if len(fields) == 5 else None
    if element_count is None:
        return storage_key
    return _PytorchStorageRef(
        storage_key,
        module,
        name,
        location,
        element_count,
        _PYTORCH_STORAGE_ITEM_SIZES.get(name),
    )


def _storage_key_from_protocol0_persid_text(
    pid_text: Any,
    trusted_storage_keys: set[str] | None = None,
) -> str | None:
    storage_ref = _parse_protocol0_storage_id(pid_text, trusted_storage_keys)
    return storage_ref.key if isinstance(storage_ref, _PytorchStorageRef) else None


def _protocol0_persid_text_from_preview(preview: Any) -> str | None:
    if not isinstance(preview, str) or not preview.startswith("str:") or len(preview) > 4096:
        return None
    try:
        value = ast.literal_eval(preview[len("str:") :])
    except (SyntaxError, TypeError, ValueError):
        return None
    return value if isinstance(value, str) else None


def _is_trusted_pytorch_storage_persistent_id_finding(
    finding: Finding,
    trusted_storage_keys: set[str],
) -> bool:
    if finding.rule_code != "PERSISTENT_ID" or "nested_details" in finding.details:
        return False
    details = finding.details
    storage_key = details.get("pytorch_storage_key")
    if (
        details.get("opcode") == "BINPERSID"
        and details.get("pytorch_storage_persistent_id") is True
        and isinstance(storage_key, str)
    ):
        return len(storage_key) <= _PROOF_MAX_KEY_LENGTH and storage_key in trusted_storage_keys

    if details.get("opcode") != "PERSID":
        return False
    if details.get("pytorch_storage_persistent_id") is True and isinstance(storage_key, str):
        return len(storage_key) <= _PROOF_MAX_KEY_LENGTH and storage_key in trusted_storage_keys

    persid_text = _protocol0_persid_text_from_preview(details.get("persistent_id_preview"))
    return _storage_key_from_protocol0_persid_text(persid_text, trusted_storage_keys) is not None


def _without_trusted_pytorch_data_pkl_findings(
    report: PickleReport,
    trusted_data_pkl: _PytorchZipDataPickleTrust,
    *,
    remove_persistent_ids: bool = True,
) -> PickleReport:
    findings = tuple(
        finding
        for finding in report.findings
        if not (
            remove_persistent_ids
            and (
                _is_trusted_pytorch_storage_persistent_id_finding(finding, trusted_data_pkl.storage_keys)
                or (
                    trusted_data_pkl.first_legacy_pid_position is not None
                    and finding.rule_code == "PERSISTENT_ID"
                    and finding.details.get("opcode") == "BINPERSID"
                    and finding.location == f"{report.source} (pos {trusted_data_pkl.first_legacy_pid_position})"
                )
            )
        )
        and not _is_trusted_canonical_pytorch_tensor_rebuild_finding(report, finding, trusted_data_pkl)
    )
    if len(findings) == len(report.findings):
        return report
    verdict = report.verdict if findings else SafetyVerdict.CLEAN
    if not findings and report.status != ScanStatus.COMPLETE:
        verdict = SafetyVerdict.UNKNOWN
    return replace(report, findings=findings, verdict=verdict)


def _is_trusted_canonical_pytorch_tensor_rebuild_finding(
    report: PickleReport,
    finding: Finding,
    trusted_data_pkl: _PytorchZipDataPickleTrust,
) -> bool:
    if (
        report.status != ScanStatus.COMPLETE
        or not trusted_data_pkl.canonical_tensor_rebuild_invocations
        or finding.rule_code != "NON_ALLOWLISTED_GLOBAL"
        or str(finding.details.get("module", "")) != "torch._utils"
        or str(finding.details.get("name", "")) != "_rebuild_tensor_v2"
        or module_is_loaded_without_import_hooks("torch")
        or module_is_loaded_without_import_hooks("torch._utils")
        or not _collections_ordered_dict_binding_is_canonical()
        or not _torch_utils_origin_matches_installed_distribution()
    ):
        return False
    metadata = report.metadata
    if (
        bool(metadata.get("import_references_truncated"))
        or bool(metadata.get("callable_invocations_truncated"))
        or bool(metadata.get("non_allowlisted_global_imports_truncated"))
    ):
        return False
    position = _optional_int(finding.details.get("position"))
    if position is None:
        return False
    if not _canonical_pytorch_tensor_rebuild_import_reference_matches(metadata.get("import_references"), position):
        return False
    return _canonical_pytorch_tensor_rebuild_invocations_match(
        metadata.get("callable_invocations"),
        position,
        trusted_data_pkl.canonical_tensor_rebuild_invocations,
    )


def _collections_ordered_dict_binding_is_canonical() -> bool:
    return _runtime_module_attribute_without_hooks("collections", "OrderedDict") is _CANONICAL_COLLECTIONS_ORDERED_DICT


def _verified_legacy_rebuild_origin() -> bool:
    return _collections_ordered_dict_binding_is_canonical() and _torch_utils_origin_matches_installed_distribution(
        verify_source=True
    )


def _torch_source_matches_record(source: Path, expected: str) -> bool:
    if not expected.startswith("sha256="):
        return False
    content, _ = _read_bounded_regular_file(source, 1024 * 1024)
    digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).decode("ascii").rstrip("=")
    return "sha256=" + digest == expected and not _source_has_importable_untrusted_cache(
        source, content.decode("utf-8")
    )


def _torch_utils_origin_matches_installed_distribution(*, verify_source: bool = False) -> bool:
    if import_only_module_requires_origin_review("torch._utils", "_rebuild_tensor_v2"):
        return False
    origins = _torch_and_utils_origins_without_imports()
    if origins is None or importlib_metadata.distribution is not _CANONICAL_DISTRIBUTION_LOOKUP:
        return False
    try:
        with _isolated_source_analysis():
            evidence = _source_parser.distribution_records("torch", origins)
        if evidence is None:
            return False
        directory, records = evidence
        sources = {"torch/__init__.py": Path(origins[0]), "torch/_utils.py": Path(origins[1])}
        if records.keys() != sources.keys():
            return False
        for name, source in sources.items():
            if source.resolve() != (Path(directory) / name).resolve():
                return False
            if verify_source and not _torch_source_matches_record(source, records[name][0]):
                return False
    except (OSError, RuntimeError, SyntaxError, ValueError):
        return False
    if module_is_loaded_without_import_hooks("torch") or module_is_loaded_without_import_hooks("torch._utils"):
        return False
    return _torch_and_utils_origins_without_imports() == origins


def _torch_and_utils_origins_without_imports() -> tuple[str, str] | None:
    torch_spec = _find_module_spec_without_imports("torch")
    torch_utils_spec = _find_module_spec_without_imports("torch._utils")
    if torch_spec is None or torch_utils_spec is None:
        return None
    torch_origin, _torch_loader = _module_spec_fields_without_hooks(torch_spec)
    torch_utils_origin, _torch_utils_loader = _module_spec_fields_without_hooks(torch_utils_spec)
    if type(torch_origin) is not str or type(torch_utils_origin) is not str:
        return None
    return torch_origin, torch_utils_origin


def _canonical_pytorch_tensor_rebuild_import_reference_matches(import_references: object, position: int) -> bool:
    references = [
        _mapping(raw_reference)
        for raw_reference in _sequence(import_references)
        if _optional_int(_mapping(raw_reference).get("position")) == position
    ]
    return bool(references) and all(
        str(reference.get("module", "")) == "torch._utils"
        and str(reference.get("name", "")) == "_rebuild_tensor_v2"
        and str(reference.get("opcode", "")) == "GLOBAL"
        for reference in references
    )


def _canonical_pytorch_tensor_rebuild_invocations_match(
    callable_invocations: object,
    position: int,
    canonical_invocations: frozenset[tuple[int, int]],
) -> bool:
    observed_invocations: set[tuple[int, int]] = set()
    for raw_invocation in _sequence(callable_invocations):
        invocation = _mapping(raw_invocation)
        if _optional_int(invocation.get("global_position")) != position:
            continue
        opcode_position = _optional_int(invocation.get("opcode_position"))
        if (
            str(invocation.get("module", "")) != "torch._utils"
            or str(invocation.get("name", "")) != "_rebuild_tensor_v2"
            or str(invocation.get("opcode", "")) != "REDUCE"
            or invocation.get("positional_arg_count") != 6
            or opcode_position is None
        ):
            return False
        observed_invocations.add((position, opcode_position))
    return bool(observed_invocations) and observed_invocations <= canonical_invocations


def _framework_replay_ops(
    stream: bytes | io.BytesIO,
    *,
    limit: int,
    remaining: list[int] | None,
    deadline: float | None,
) -> Iterator[tuple[pickletools.OpcodeInfo, Any, int | None]]:
    """Charge before decoding. A STOP completes exactly one framework proof stream."""
    ops = pickletools.genops(stream)
    for _ in range(limit):
        if deadline is not None:
            _check_pytorch_zip_deadline(deadline)
        if remaining is not None:
            if remaining[0] <= 0:
                break
            remaining[0] -= 1
        op = next(ops)
        if op[0].name == "STOP":
            if deadline is not None:
                _check_pytorch_zip_deadline(deadline)
            yield op
            return
        yield op
    raise _ReplayLimitReached


def _pytorch_storage_keys_from_pickle_bytes(
    pickle_data: bytes,
    *,
    opcode_budget_remaining: list[int] | None = None,
    deadline: float | None = None,
    position_offset: int = 0,
) -> _PytorchStorageReferenceParse:
    if not pickle_data:
        return _PytorchStorageReferenceParse()
    # One cursor for all sibling streams. Never split or replay uncharged bytes.
    stream = io.BytesIO(pickle_data)
    budget = opcode_budget_remaining if opcode_budget_remaining is not None else [_PYTORCH_STORAGE_TRUST_MAX_OPCODES]
    floor = max(0, budget[0] - _PYTORCH_STORAGE_TRUST_MAX_OPCODES)
    provenance_remaining = [_PYTORCH_STORAGE_TRUST_MAX_PROVENANCE_NODES]

    # Retain only cumulative PID evidence. Rebuild context is local to each stream.
    references: dict[str, _PytorchStorageRef] = {}
    keys: set[str] = set()
    positions: set[int] = set()
    complete = all_storage = True
    discarded = compacted = oversized = False
    while stream.tell() < len(pickle_data):
        first = stream.tell() == 0
        parsed = _parse_single_pytorch_storage_stream(
            pickle_data,
            stream=stream,
            strict_pid=False,
            provenance_remaining=provenance_remaining,
            opcode_budget_remaining=budget,
            max_opcodes=budget[0] - floor,
            deadline=deadline,
            position_offset=position_offset,
        )
        if first and stream.tell() == len(pickle_data):
            return parsed
        keys.update(parsed.referenced_keys)
        keys.update(parsed.unverified_keys)
        if parsed.rejected_at_stop:
            # Still collect unverified IDs from siblings after an unsupported key.
            complete = False
            continue
        if not parsed.parse_complete:
            # The next stream boundary may be unknown. Never resume mid-opcode.
            return _PytorchStorageReferenceParse(unverified_keys=keys)
        if not complete:
            continue
        for key, reference in parsed.storage_refs_by_key.items():
            if references.setdefault(key, reference) != reference:
                complete = False
                break
        positions.update(parsed.storage_global_positions)
        all_storage &= parsed.all_persistent_ids_are_pytorch_storage
        discarded |= parsed.discarded_tracked_storage_references
        compacted |= parsed.used_streaming_batch_compaction
        oversized |= parsed.accepted_oversized_state_batch
    if not complete:
        return _PytorchStorageReferenceParse(unverified_keys=keys)
    return _PytorchStorageReferenceParse(
        referenced_keys=keys,
        storage_refs_by_key=references,
        storage_global_positions=positions,
        parse_complete=True,
        all_persistent_ids_are_pytorch_storage=all_storage,
        discarded_tracked_storage_references=discarded,
        used_streaming_batch_compaction=compacted,
        accepted_oversized_state_batch=oversized,
    )


def _declared_torchscript_global_positions(
    data: bytes,
    parameters: frozenset[str],
    storage_member_sizes: Mapping[str, int],
    *,
    archive_version: int,
    max_opcodes: int,
    deadline: float,
) -> frozenset[int]:
    """Return loader-bound GLOBAL offsets for the complete declared protocol-2 tensor state."""
    if (
        archive_version not in {1, 2}
        or not parameters
        or not data.startswith(b"\x80\x02c__torch__\nModule\nq\x00)\x81}(")
    ):
        return frozenset()
    parsed = _parse_single_pytorch_storage_stream(
        data,
        opcode_budget_remaining=None,
        max_opcodes=min(max_opcodes, _PYTORCH_STORAGE_TRUST_MAX_OPCODES),
        provenance_remaining=[_PYTORCH_LARGE_STORAGE_PID_MAX_PROVENANCE_NODES],
        legacy_module=True,
        declared_parameters=parameters,
        version_two_module=archive_version == 2,
        deadline=deadline,
        position_offset=0,
    )
    if (
        not parsed.canonical_tensor_rebuild_invocations
        or _trusted_pytorch_storage_member_sizes(parsed, storage_member_sizes) is None
    ):
        return frozenset()
    return frozenset(
        {
            2,
            *parsed.storage_global_positions,
            *(position for position, _ in parsed.canonical_tensor_rebuild_invocations),
        }
    )


def _parse_single_pytorch_storage_stream(
    pickle_data: bytes,
    *,
    opcode_budget_remaining: list[int] | None,
    max_opcodes: int,
    stream: io.BytesIO | None = None,
    provenance_remaining: list[int],
    strict_pid: bool = True,
    legacy_module: bool = False,
    declared_parameters: frozenset[str] | None = None,
    version_two_module: bool = False,
    deadline: float | None,
    position_offset: int,
) -> _PytorchStorageReferenceParse:
    marker = object()
    canonical_tensor = object()
    legacy_instance = object()
    legacy_built = object()
    literal_none = object()
    first_legacy_pid_position: int | None = None
    canonical_batch_placeholder = object()
    canonical_batch_entries: list[tuple[str, object]] = []
    canonical_batch_target: object | None = None
    trusted_canonical_batch_seen = False
    pending_uncanonical_metadata_batch = False
    memo: dict[int, Any] = {}
    stack: list[Any] = []
    referenced_keys: set[str] = set()
    storage_refs_by_key: dict[str, _PytorchStorageRef] = {}
    storage_global_positions: set[int] = set()
    canonical_tensor_rebuild_invocations: set[tuple[int, int]] = set()
    tensor_rebuild_proof_valid = True
    all_persistent_ids_are_pytorch_storage = True
    discarded_tracked_storage_references = False
    used_streaming_batch_compaction = False
    accepted_oversized_state_batch = False

    def invalidate_tensor_rebuild_proof(*, discarded: bool = False) -> None:
        nonlocal tensor_rebuild_proof_valid, discarded_tracked_storage_references
        tensor_rebuild_proof_valid = False
        discarded_tracked_storage_references |= discarded

    def clear_stack_after_malformed_provenance(*discarded_values: object) -> None:
        nonlocal canonical_batch_target, trusted_canonical_batch_seen

        discarded = (
            any(value_contains_tracked_provenance(value) for value in discarded_values)
            or any(value_contains_tracked_provenance(value) for value in stack if value is not marker)
            or any(value_contains_tracked_provenance(value) for _key, value in canonical_batch_entries)
        )
        invalidate_tensor_rebuild_proof(discarded=discarded)
        stack.clear()
        canonical_batch_entries.clear()
        canonical_batch_target = None
        trusted_canonical_batch_seen = False

    def poison_stack_top() -> None:
        invalidate_tensor_rebuild_proof(discarded=value_contains_tracked_provenance(stack[-1]))
        stack[-1] = None

    def mutate_tracked_ordered_dict(value: _PytorchOrderedDictState) -> None:
        if value.used_as_hooks:
            invalidate_tensor_rebuild_proof()
        value.mutated = True

    def ordered_dict_is_empty_hooks(value: object) -> bool:
        if not isinstance(value, _PytorchOrderedDictState) or value.mutated:
            return False
        value.used_as_hooks = True
        return True

    def value_contains_tracked_provenance(
        value: object,
        seen: set[int] | None = None,
        *,
        storage_only: bool = False,
    ) -> bool:
        if provenance_remaining[0] <= 0:
            raise ValueError("PyTorch storage trust parser exceeded its bounded provenance workload")
        provenance_remaining[0] -= 1
        if deadline is not None and provenance_remaining[0] % 1024 == 0:
            _check_pytorch_zip_deadline(deadline)
        if value is canonical_tensor:
            return not storage_only
        if isinstance(value, _PytorchStorageRef):
            return True
        if isinstance(value, _PytorchOrderedDictState):
            return value.contains_untrusted_storage if storage_only else True
        if not isinstance(value, (tuple, list, dict)):
            return False
        if seen is None:
            seen = set()
        value_id = id(value)
        if value_id in seen:
            return False
        seen.add(value_id)
        if isinstance(value, dict):
            if storage_only and isinstance(value, _PytorchDictionaryState):
                return value.contains_untrusted_storage
            return any(
                value_contains_tracked_provenance(key, seen, storage_only=storage_only)
                or value_contains_tracked_provenance(item, seen, storage_only=storage_only)
                for key, item in value.items()
            )
        return any(value_contains_tracked_provenance(item, seen, storage_only=storage_only) for item in value)

    def setitems_entry_is_safe(key: object, value: object) -> bool:
        return isinstance(key, str) and (
            value is canonical_tensor
            or (
                isinstance(value, (str, int, float, bytes, type(None), tuple, list, dict))
                and not value_contains_tracked_provenance(value, storage_only=True)
                and (
                    not trusted_canonical_batch_seen
                    or not value_contains_tracked_provenance(value)
                    or setitems_entry_contains_canonical_tensor(value)
                )
            )
        )

    def setitems_entry_contains_canonical_tensor(value: object) -> bool:
        return value is canonical_tensor or (
            isinstance(value, (tuple, list, dict))
            and not value_contains_tracked_provenance(value, storage_only=True)
            and value_contains_tracked_provenance(value)
        )

    keys_budget = _ProofKeys(deadline)
    rejected_key = False
    protocol = 0

    def accept_key(key: object, target: object) -> bool:
        nonlocal rejected_key
        try:
            keys_budget.check(key, target=target, text_only=strict_pid)
        except ValueError:
            # Continue bounded replay to locate later PIDs without hashing
            # the rejected key. No part of this replay can grant trust.
            rejected_key = True
            return False
        return True

    def apply_setitems_to_target(items: tuple[tuple[Any, Any], ...]) -> None:
        if not all(accept_key(key, stack[-1]) for key, _value in items):
            return
        canonical_storage_context = (
            trusted_canonical_batch_seen
            or bool(canonical_batch_entries)
            or any(value is canonical_tensor for value in stack)
            or any(setitems_entry_contains_canonical_tensor(value) for _key, value in items)
        )
        items_contain_untrusted_storage = any(
            value_contains_tracked_provenance(key, storage_only=True)
            or (value is not canonical_tensor and value_contains_tracked_provenance(value, storage_only=True))
            for key, value in items
        )
        first_marker_index = next((index for index, value in enumerate(stack) if value is marker), len(stack))
        prior_state_contains_untrusted_storage = any(
            value_contains_tracked_provenance(value, storage_only=True)
            for index, value in enumerate(stack)
            if isinstance(value, (tuple, list, dict, _PytorchOrderedDictState))
            and (
                index < first_marker_index
                or index == len(stack) - 1
                or (index + 1 < len(stack) and stack[index + 1] is marker)
            )
        )
        if canonical_storage_context and (items_contain_untrusted_storage or prior_state_contains_untrusted_storage):
            invalidate_tensor_rebuild_proof(discarded=True)
        if isinstance(stack[-1], _PytorchStorageRef):
            poison_stack_top()
        elif isinstance(stack[-1], _PytorchOrderedDictState):
            target = stack[-1]
            target.contains_untrusted_storage = target.contains_untrusted_storage or items_contain_untrusted_storage
            for key, value in items:
                if key in target.keys_with_tracked_provenance:
                    invalidate_tensor_rebuild_proof(discarded=True)
                if value_contains_tracked_provenance(value):
                    target.keys_with_tracked_provenance.add(key)
                else:
                    target.keys_with_tracked_provenance.discard(key)
            mutate_tracked_ordered_dict(target)
        elif isinstance(stack[-1], dict):
            if isinstance(stack[-1], _PytorchDictionaryState):
                stack[-1].contains_untrusted_storage |= items_contain_untrusted_storage
            for key, value in items:
                if key in stack[-1] and value_contains_tracked_provenance(stack[-1][key]):
                    invalidate_tensor_rebuild_proof(discarded=True)
                stack[-1][key] = value
        else:
            if any(
                value_contains_tracked_provenance(key) or value_contains_tracked_provenance(value)
                for key, value in items
            ):
                invalidate_tensor_rebuild_proof(discarded=True)
            poison_stack_top()

    def pop_marked_tuple(*, max_width: int = _PYTORCH_STORAGE_TRUST_MAX_TUPLE_WIDTH) -> tuple[Any, ...] | None:
        for width, item in enumerate(reversed(stack)):
            if item is marker:
                start = len(stack) - width
                items = tuple(stack[start:])
                del stack[start - 1 :]
                return items
            if width >= max_width:
                raise ValueError("PyTorch storage trust parser marked collection exceeded its width limit")
        # Leave unmarked values for the malformed-stack provenance check.
        return None

    def compact_canonical_setitems_stack() -> bool:
        nonlocal canonical_batch_target, used_streaming_batch_compaction

        if len(canonical_batch_entries) >= _PYTORCH_STORAGE_TRUST_MAX_STACK_DEPTH:
            return False
        for marker_index, item in enumerate(stack):
            if item is not marker or not marker_index:
                continue
            target = stack[marker_index - 1]
            if not isinstance(target, dict | _PytorchOrderedDictState):
                continue
            if isinstance(target, _PytorchOrderedDictState) and target.used_as_hooks:
                continue
            if canonical_batch_target is not None and target is not canonical_batch_target:
                continue
            pair_index = marker_index + 1
            if pair_index < len(stack) and stack[pair_index] is canonical_batch_placeholder:
                pair_index += 1
            if pair_index + 1 >= len(stack):
                continue
            key = stack[pair_index]
            value = stack[pair_index + 1]
            if not setitems_entry_is_safe(key, value):
                continue
            if pair_index + 2 < len(stack) and stack[pair_index + 2] is marker:
                continue
            if canonical_batch_target is None:
                canonical_batch_target = target
                stack.insert(marker_index + 1, canonical_batch_placeholder)
                pair_index += 1
            canonical_batch_entries.append((key, value))
            del stack[pair_index : pair_index + 2]
            used_streaming_batch_compaction = True
            return True
        return False

    def within_limits() -> bool:
        while len(stack) > _PYTORCH_STORAGE_TRUST_MAX_STACK_DEPTH:
            if not compact_canonical_setitems_stack():
                return False
        if canonical_batch_entries and not any(
            item is marker
            and marker_index > 0
            and stack[marker_index - 1] is canonical_batch_target
            and marker_index + 1 < len(stack)
            and stack[marker_index + 1] is canonical_batch_placeholder
            for marker_index, item in enumerate(stack)
        ):
            return False
        return (
            len(memo) <= _PYTORCH_STORAGE_TRUST_MAX_MEMO_ENTRIES
            and len(referenced_keys) <= _PYTORCH_STORAGE_TRUST_MAX_REFERENCED_KEYS
        )

    def parse_binary_storage_id(pid: Any) -> _PytorchStorageRef | str | None:
        if not isinstance(pid, tuple) or len(pid) < 4 or pid[0] != "storage":
            return None
        storage_type = pid[1]
        if not (
            isinstance(storage_type, _PickleGlobalRef)
            and (storage_type.module, storage_type.name) in _PYTORCH_STORAGE_GLOBALS
        ):
            return None
        storage_key = _coerce_pickle_string_arg(pid[2])
        location = _coerce_pickle_string_arg(pid[3])
        if not storage_key or location is None:
            return None
        _validate_proof_key(storage_key)
        _validate_proof_key(location)
        # PyTorch's v1 JIT writer appends a literal NONE for view metadata.
        has_view_field = legacy_module and not version_two_module
        if len(pid) != (6 if has_view_field else 5) or (has_view_field and pid[5] is not literal_none):
            return storage_key
        storage_size = pid[4]
        if type(storage_size) is not int or not 0 <= storage_size <= _PYTORCH_STORAGE_TRUST_MAX_TENSOR_INDEX:
            return storage_key
        storage_global_positions.add(storage_type.position)
        return _PytorchStorageRef(
            storage_key,
            storage_type.module,
            storage_type.name,
            location,
            storage_size,
            _PYTORCH_STORAGE_ITEM_SIZES.get(storage_type.name),
        )

    def rebuild_tensor_v2_args_are_canonical(args: Any) -> bool:
        return (
            isinstance(args, tuple)
            and len(args) == 6
            and isinstance(args[0], _PytorchStorageRef)
            and _pytorch_storage_ref_has_zip_size_proof(args[0])
            and type(args[1]) is int
            and 0 <= args[1] <= _PYTORCH_STORAGE_TRUST_MAX_TENSOR_INDEX
            and _abstract_nonnegative_int_tuple(args[2])
            and _abstract_nonnegative_int_tuple(args[3])
            and len(args[2]) == len(args[3])
            and isinstance(args[4], bool)
            and ordered_dict_is_empty_hooks(args[5])
            and _pytorch_tensor_view_fits_storage(args[0], args[1], args[2], args[3])
        )

    def reduce_result(function: Any, args: Any, reduce_position: int) -> Any:
        target = (function.module, function.name) if isinstance(function, _PickleGlobalRef) else None
        if target == ("collections", "OrderedDict"):
            if legacy_module and args != ():
                raise ValueError("Unexpected TorchScript hook constructor arguments")
            if args != () and value_contains_tracked_provenance(args):
                invalidate_tensor_rebuild_proof(discarded=True)
            return _PytorchOrderedDictState() if args == () else None
        if target == ("torch._utils", "_rebuild_tensor_v2"):
            if rebuild_tensor_v2_args_are_canonical(args):
                canonical_tensor_rebuild_invocations.add((function.position, reduce_position))
                return canonical_tensor
            invalidate_tensor_rebuild_proof(discarded=value_contains_tracked_provenance(args))
            return None
        if legacy_module:
            raise ValueError("Unrecognized TorchScript reducer")
        if value_contains_tracked_provenance(function) or value_contains_tracked_provenance(args):
            invalidate_tensor_rebuild_proof(discarded=True)
        return None

    try:
        for opcode, arg, _pos in _framework_replay_ops(
            stream if stream is not None else pickle_data,
            limit=max_opcodes,
            remaining=opcode_budget_remaining,
            deadline=deadline,
        ):
            position = position_offset + (_pos if type(_pos) is int else 0)
            opcode_name = opcode.name
            if opcode_name == "PROTO":
                protocol = int(arg) if isinstance(arg, int) else 3
                continue
            if opcode_name == "FRAME":
                continue
            if (
                declared_parameters is not None
                and position > 23
                and (
                    opcode_name in {"NEWOBJ", "NEWOBJ_EX"}
                    or (opcode_name in {"GET", "PUT", "BINGET", "BINPUT", "LONG_BINGET", "LONG_BINPUT"} and arg == 0)
                )
            ):
                # Reusing or replacing the root class memo would make its first GLOBAL ambiguous.
                return _PytorchStorageReferenceParse(unverified_keys=referenced_keys)
            if opcode_name == "STOP":
                if legacy_module and (len(stack) != 1 or stack[0] is not legacy_built):
                    return _PytorchStorageReferenceParse(unverified_keys=referenced_keys)
                if canonical_batch_entries or (pending_uncanonical_metadata_batch and not trusted_canonical_batch_seen):
                    return _PytorchStorageReferenceParse(unverified_keys=referenced_keys)
                if (
                    stack
                    and isinstance(stack[-1], (tuple, list, dict, _PytorchOrderedDictState))
                    and canonical_tensor_rebuild_invocations
                    and (value_contains_tracked_provenance(stack[-1], storage_only=True))
                ):
                    invalidate_tensor_rebuild_proof(discarded=True)
                if any(value_contains_tracked_provenance(value) for value in stack[:-1] if value is not marker):
                    invalidate_tensor_rebuild_proof(discarded=True)
                if not isinstance(_pos, int) or (stream is None and _pos + 1 != len(pickle_data)):
                    return _PytorchStorageReferenceParse(unverified_keys=referenced_keys)
                continue
            # These fixed-arity operations all discard the malformed stack on underflow.
            if (opcode_name in {"STACK_GLOBAL", "APPEND", "REDUCE", "BUILD"} and len(stack) < 2) or (
                opcode_name == "SETITEM" and len(stack) < 3
            ):
                clear_stack_after_malformed_provenance()
                continue
            if opcode_name == "MARK":
                stack.append(marker)
            elif opcode_name in {
                "BINSTRING",
                "SHORT_BINSTRING",
                "BINUNICODE",
                "SHORT_BINUNICODE",
                "UNICODE",
                "BINBYTES",
                "SHORT_BINBYTES",
            }:
                if strict_pid and opcode_name not in {
                    "BINUNICODE",
                    "SHORT_BINUNICODE",
                    "UNICODE",
                }:
                    # PyTorch formats the original key into the member name.
                    # A bytes key b'0' does not address the text key's data/0.
                    return _PytorchStorageReferenceParse(unverified_keys=referenced_keys)
                stack.append(_coerce_pickle_string_arg(arg))
            elif opcode_name == "GLOBAL":
                global_name = _coerce_pickle_string_arg(arg)
                if global_name is None:
                    stack.append(None)
                else:
                    _validate_proof_key(global_name)
                    parts = global_name.split()
                    if strict_pid and global_name != " ".join(parts):
                        return _PytorchStorageReferenceParse(unverified_keys=referenced_keys)
                    stack.append(
                        _PickleGlobalRef(*_proof_global(parts[0], parts[1], protocol), position)
                        if len(parts) == 2
                        else None
                    )
            elif opcode_name == "STACK_GLOBAL":
                name_value = stack.pop()
                module_value = stack.pop()
                if value_contains_tracked_provenance(name_value) or value_contains_tracked_provenance(module_value):
                    invalidate_tensor_rebuild_proof(discarded=True)
                name = _coerce_pickle_string_arg(name_value)
                module = _coerce_pickle_string_arg(module_value)
                _validate_proof_key(module)
                _validate_proof_key(name)
                stack.append(
                    _PickleGlobalRef(module, name, position) if module is not None and name is not None else None
                )
            elif opcode_name == "EMPTY_TUPLE":
                stack.append(())
            elif opcode_name == "EMPTY_LIST":
                stack.append([])
            elif opcode_name == "EMPTY_DICT":
                stack.append(_PytorchDictionaryState())
            elif opcode_name in {"TUPLE", "LIST"}:
                items = pop_marked_tuple()
                if items is None:
                    clear_stack_after_malformed_provenance()
                else:
                    stack.append(list(items) if opcode_name == "LIST" else items)
            elif opcode_name in {"TUPLE1", "TUPLE2", "TUPLE3"}:
                tuple_size = int(opcode_name[-1])
                if len(stack) < tuple_size:
                    clear_stack_after_malformed_provenance()
                    continue
                stack[-tuple_size:] = [tuple(stack[-tuple_size:])]
            elif opcode_name == "DICT":
                dict_items = pop_marked_tuple()
                if dict_items is None or len(dict_items) % 2 != 0:
                    clear_stack_after_malformed_provenance(*(dict_items or ()))
                else:
                    built_dict = _PytorchDictionaryState()
                    for key, value in zip(dict_items[::2], dict_items[1::2], strict=True):
                        if not accept_key(key, built_dict):
                            continue
                        if key in built_dict and value_contains_tracked_provenance(built_dict[key]):
                            invalidate_tensor_rebuild_proof(discarded=True)
                        if value_contains_tracked_provenance(key, storage_only=True) or (
                            value is not canonical_tensor
                            and value_contains_tracked_provenance(value, storage_only=True)
                        ):
                            built_dict.contains_untrusted_storage = True
                        built_dict[key] = value
                    stack.append(built_dict)
            elif opcode_name in {"BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4", "INT", "FLOAT", "BINFLOAT"}:
                stack.append(arg)
            elif opcode_name == "NONE":
                stack.append(literal_none if legacy_module else None)
            elif opcode_name in {"NEWTRUE", "NEWFALSE"}:
                stack.append(opcode_name == "NEWTRUE")
            elif opcode_name in {"BINPUT", "LONG_BINPUT", "PUT", "MEMOIZE"}:
                key = len(memo) if opcode_name == "MEMOIZE" else _proof_memo_index(arg)
                if stack and key not in memo:
                    memo[key] = stack[-1]
                else:
                    invalidate_tensor_rebuild_proof()
            elif opcode_name in {"BINGET", "LONG_BINGET", "GET"}:
                key = _proof_memo_index(arg)
                if key not in memo:
                    invalidate_tensor_rebuild_proof()
                    stack.append(None)
                else:
                    stack.append(memo[key])
            elif opcode_name == "POP":
                if not stack:
                    invalidate_tensor_rebuild_proof()
                elif value_contains_tracked_provenance(stack.pop()):
                    invalidate_tensor_rebuild_proof(discarded=True)
            elif opcode_name == "POP_MARK":
                popped_values = pop_marked_tuple()
                if popped_values is None:
                    clear_stack_after_malformed_provenance()
                elif any(value_contains_tracked_provenance(value) for value in popped_values):
                    invalidate_tensor_rebuild_proof(discarded=True)
            elif opcode_name == "DUP":
                if stack:
                    stack.append(stack[-1])
                else:
                    invalidate_tensor_rebuild_proof()
            elif opcode_name == "APPEND":
                value = stack.pop()
                if isinstance(stack[-1], list):
                    stack[-1].append(value)
                else:
                    if value_contains_tracked_provenance(value):
                        invalidate_tensor_rebuild_proof(discarded=True)
                    poison_stack_top()
            elif opcode_name == "APPENDS":
                appended_items = pop_marked_tuple(
                    max_width=(
                        _PYTORCH_STORAGE_TRUST_MAX_STACK_DEPTH if strict_pid else _PYTORCH_STORAGE_TRUST_MAX_TUPLE_WIDTH
                    ),
                )
                if appended_items is None or not stack:
                    clear_stack_after_malformed_provenance(*(appended_items or ()))
                    continue
                if isinstance(stack[-1], list):
                    stack[-1].extend(appended_items)
                else:
                    if any(value_contains_tracked_provenance(value) for value in appended_items):
                        invalidate_tensor_rebuild_proof(discarded=True)
                    poison_stack_top()
            elif opcode_name in {"SETITEM", "SETITEMS"}:
                setitem_pairs: tuple[tuple[Any, Any], ...]
                if opcode_name == "SETITEM":
                    value = stack.pop()
                    setitem_pairs = ((stack.pop(), value),)
                    batch_has_canonical_tensor = setitems_entry_contains_canonical_tensor(value)
                else:
                    items = pop_marked_tuple(max_width=_PYTORCH_STORAGE_TRUST_MAX_STACK_DEPTH)
                    if items is None or not stack:
                        clear_stack_after_malformed_provenance(*(items or ()))
                        continue
                    # Only a compacted batch has a leading placeholder. A nested
                    # even-width batch must leave the outer entries untouched.
                    compacted = len(items) % 2 == 1
                    if compacted:
                        if items[0] is not canonical_batch_placeholder or stack[-1] is not canonical_batch_target:
                            clear_stack_after_malformed_provenance(*items)
                            continue
                        items = items[1:]
                        if len(canonical_batch_entries) + len(items) // 2 > _PYTORCH_STORAGE_TRUST_MAX_STACK_DEPTH:
                            return _PytorchStorageReferenceParse(unverified_keys=referenced_keys)
                    setitem_pairs = tuple(zip(items[::2], items[1::2], strict=True))
                    if compacted:
                        setitem_pairs = tuple(canonical_batch_entries) + setitem_pairs
                        canonical_batch_entries.clear()
                        canonical_batch_target = None
                    batch_has_canonical_tensor = any(
                        setitems_entry_contains_canonical_tensor(value) for _key, value in setitem_pairs
                    )
                    if len(setitem_pairs) * 2 > _PYTORCH_STORAGE_TRUST_MAX_TUPLE_WIDTH:
                        accepted_oversized_state_batch = True
                        if not tensor_rebuild_proof_valid or not all(
                            setitems_entry_is_safe(key, value) for key, value in setitem_pairs
                        ):
                            return _PytorchStorageReferenceParse(unverified_keys=referenced_keys)
                        if not batch_has_canonical_tensor and not trusted_canonical_batch_seen:
                            pending_uncanonical_metadata_batch = True
                apply_setitems_to_target(setitem_pairs)
                if batch_has_canonical_tensor:
                    trusted_canonical_batch_seen = True
                    pending_uncanonical_metadata_batch = False
            elif opcode_name in {"BINPERSID", "PERSID"}:
                if opcode_name == "BINPERSID":
                    if legacy_module and first_legacy_pid_position is None:
                        first_legacy_pid_position = position
                    storage_id = parse_binary_storage_id(stack.pop() if stack else None)
                else:
                    _validate_proof_key(arg, text_only=True)
                    storage_id = _parse_protocol0_storage_id(arg)
                storage_ref = storage_id if isinstance(storage_id, _PytorchStorageRef) else None
                if storage_ref is not None:
                    referenced_keys.add(storage_ref.key)
                    existing_ref = storage_refs_by_key.get(storage_ref.key)
                    if existing_ref is not None and existing_ref != storage_ref:
                        all_persistent_ids_are_pytorch_storage = False
                        if opcode_name == "BINPERSID":
                            invalidate_tensor_rebuild_proof()
                    storage_refs_by_key[storage_ref.key] = storage_ref
                else:
                    if isinstance(storage_id, str):
                        referenced_keys.add(storage_id)
                    all_persistent_ids_are_pytorch_storage = False
                if opcode_name == "PERSID":
                    invalidate_tensor_rebuild_proof()
                    storage_ref = None
                stack.append(storage_ref)
            elif opcode_name == "REDUCE":
                args = stack.pop()
                function = stack.pop()
                stack.append(reduce_result(function, args, position))
            elif opcode_name == "NEWOBJ" and legacy_module:
                if (
                    len(stack) != 2
                    or stack[-1] != ()
                    or not isinstance(stack[0], _PickleGlobalRef)
                    or (stack[0].module, stack[0].name) != ("__torch__", "Module")
                ):
                    return _PytorchStorageReferenceParse(unverified_keys=referenced_keys)
                stack[:] = [legacy_instance]
            elif opcode_name == "BUILD":
                state = stack.pop()
                obj = stack.pop()
                if legacy_module:
                    # Accept only the serialized parameter mapping for the PID proof.
                    # The module constructor, BUILD handler and their findings stay untrusted.
                    if (
                        stack
                        or obj is not legacy_instance
                        or type(state) is not _PytorchDictionaryState
                        or not state
                        or (declared_parameters is not None and state.keys() != declared_parameters)
                        or not all(type(k) is str and v is canonical_tensor for k, v in state.items())
                    ):
                        return _PytorchStorageReferenceParse(unverified_keys=referenced_keys)
                    stack.append(legacy_built)
                elif isinstance(obj, _PytorchStorageRef):
                    invalidate_tensor_rebuild_proof(discarded=True)
                    stack.append(None)
                elif isinstance(obj, _PytorchOrderedDictState):
                    if state is not None:
                        if value_contains_tracked_provenance(state, storage_only=True):
                            invalidate_tensor_rebuild_proof(discarded=True)
                        mutate_tracked_ordered_dict(obj)
                    stack.append(obj)
                else:
                    if value_contains_tracked_provenance(obj) or value_contains_tracked_provenance(state):
                        invalidate_tensor_rebuild_proof(discarded=True)
                    stack.append(obj if state is None else None)
            else:
                clear_stack_after_malformed_provenance()
            if not within_limits():
                return _PytorchStorageReferenceParse(unverified_keys=referenced_keys)
    except _PytorchZipDeadlineExceeded:
        raise
    except Exception:
        return _PytorchStorageReferenceParse(unverified_keys=referenced_keys)
    if rejected_key:
        return _PytorchStorageReferenceParse(unverified_keys=referenced_keys, rejected_at_stop=True)
    return _PytorchStorageReferenceParse(
        referenced_keys=referenced_keys,
        storage_refs_by_key=storage_refs_by_key,
        storage_global_positions=storage_global_positions,
        canonical_tensor_rebuild_invocations=(
            canonical_tensor_rebuild_invocations if tensor_rebuild_proof_valid else set()
        ),
        parse_complete=True,
        all_persistent_ids_are_pytorch_storage=all_persistent_ids_are_pytorch_storage,
        discarded_tracked_storage_references=discarded_tracked_storage_references,
        used_streaming_batch_compaction=used_streaming_batch_compaction,
        accepted_oversized_state_batch=accepted_oversized_state_batch,
        first_legacy_pid_position=first_legacy_pid_position,
    )


def _zip_coverage_notice(location: str, code: str, message: str, **details: Any) -> Notice:
    """Record an incomplete ZIP check, including its exact archive or member location."""
    return Notice(message=message, location=location, code=code, details={**details, "analysis_incomplete": True})


def _pytorch_zip_member_probe_notice(*, source: str, entry: zipfile.ZipInfo, error: Exception) -> Notice:
    return _zip_coverage_notice(
        f"{source}:{entry.filename}",
        "pytorch_zip_member_probe_failed",
        f"Could not inspect PyTorch ZIP member for hidden pickle payloads: {error!s}",
        member_name=entry.filename,
        member_size=entry.file_size,
        exception_type=type(error).__name__,
    )


def _pytorch_zip_notice_report(
    *,
    source: str,
    size: int,
    message: str,
    code: str,
    details: dict[str, Any],
) -> PickleReport:
    return PickleReport(
        source=source,
        status=ScanStatus.INCONCLUSIVE,
        verdict=SafetyVerdict.UNKNOWN,
        notices=(_zip_coverage_notice(source, code, message, container_type="pytorch_zip", **details),),
        coverage=CoverageSummary(
            bytes_scanned=0,
            bytes_total=size,
            raw_scan_complete=False,
            opcode_scan_complete=False,
        ),
        metadata={"container_type": "pytorch_zip", "archive_size_bytes": size},
    )


def _pytorch_zip_entry_limit_report(*, source: str, size: int, entry_count: int) -> PickleReport:
    return _pytorch_zip_notice_report(
        source=source,
        size=size,
        message=(
            "PyTorch ZIP analysis stopped because the archive contains too many entries "
            f"({entry_count} > {_MAX_PYTORCH_ZIP_ENTRIES})"
        ),
        code="pytorch_zip_entry_limit",
        details={
            "entry_count": entry_count,
            "max_entries": _MAX_PYTORCH_ZIP_ENTRIES,
        },
    )


def _pytorch_zip_pickle_discovery_probe_budget_notice(
    *,
    source: str,
    probe_bytes_read: int,
    probed_member_count: int,
    skipped_entries: list[zipfile.ZipInfo],
) -> Notice:
    return _zip_coverage_notice(
        source,
        "pytorch_zip_pickle_discovery_probe_budget",
        "PyTorch ZIP analysis stopped hidden pickle-member discovery because the archive exceeds the "
        "standalone aggregate decompressed probe-byte budget",
        probe_bytes_read=probe_bytes_read,
        max_probe_bytes=_MAX_PYTORCH_ZIP_PICKLE_DISCOVERY_PROBE_BYTES,
        probed_member_count=probed_member_count,
        skipped_member_count=len(skipped_entries),
        skipped_members=[entry.filename for entry in skipped_entries[:10]],
    )


def _combine_pytorch_zip_reports(
    *,
    source: str,
    size: int,
    entry_count: int,
    pickle_entries: list[zipfile.ZipInfo],
    member_reports: list[PickleReport],
    extra_notices: tuple[Notice, ...],
) -> PickleReport:
    findings = tuple(finding for report in member_reports for finding in report.findings)
    notices = (*extra_notices, *(notice for report in member_reports for notice in report.notices))
    errors = tuple(error for report in member_reports for error in report.errors)
    status = _combine_status(member_reports, extra_notices)
    verdict = _combine_verdict(member_reports, status, findings)
    opcode_counts = [
        report.coverage.opcode_count for report in member_reports if report.coverage.opcode_count is not None
    ]
    private_metadata = _combine_call_graph_source_fingerprint_private_metadata(member_reports)
    metadata: dict[str, Any] = {
        "container_type": "pytorch_zip",
        "archive_size_bytes": size,
        "archive_entry_count": entry_count,
        "pickle_files": [entry.filename for entry in pickle_entries],
        "member_reports": [
            {
                "source": report.source,
                "status": report.status.value,
                "verdict": report.verdict.value,
                "finding_count": len(report.findings),
                "notice_count": len(report.notices),
                "error_count": len(report.errors),
                "bytes_scanned": report.coverage.bytes_scanned,
                "opcode_count": report.coverage.opcode_count,
            }
            for report in member_reports
        ],
    }
    for metadata_key in _ZIP_MEMBER_FLAGS:
        if any(report.metadata.get(metadata_key) is True for report in member_reports):
            metadata[metadata_key] = True
    if any(notice.details.get("analysis_incomplete") is True for notice in extra_notices):
        metadata["analysis_incomplete"] = True
    return PickleReport(
        source=source,
        status=status,
        verdict=verdict,
        findings=findings,
        notices=notices,
        errors=errors,
        coverage=CoverageSummary(
            bytes_scanned=sum(report.coverage.bytes_scanned for report in member_reports),
            bytes_total=size,
            opcode_count=sum(opcode_counts) if opcode_counts else None,
            raw_scan_complete=status == ScanStatus.COMPLETE,
            opcode_scan_complete=status == ScanStatus.COMPLETE,
        ),
        metadata=metadata,
        private_metadata=private_metadata,
        duration_s=sum(report.duration_s for report in member_reports),
    )


def _combine_call_graph_source_fingerprint_private_metadata(
    member_reports: list[PickleReport],
) -> dict[str, Any]:
    combined: dict[str, Any] | None = None
    missing_member_fingerprints = False
    for report in member_reports:
        fingerprint_metadata = report.private_metadata.get(_CALL_GRAPH_SOURCE_FINGERPRINTS_KEY)
        if not isinstance(fingerprint_metadata, Mapping):
            missing_member_fingerprints = True
            continue
        combined = _merge_call_graph_source_fingerprint_metadata(combined, fingerprint_metadata)
    if missing_member_fingerprints:
        combined = combined or {}
        combined.pop("source_independent", None)
        combined.pop("critical_references_covered", None)
        combined["reusable"] = False
    return {_CALL_GRAPH_SOURCE_FINGERPRINTS_KEY: combined} if combined is not None else {}


_CALL_GRAPH_FINGERPRINT_MAPPING_KEYS = (
    "fingerprints",
    "read_fingerprints",
    "module_sources",
    "loaded_module_sources",
    "loaded_package_paths",
    "loaded_package_resolution_contexts",
    "namespace_package_resolution_contexts",
)


def _merge_call_graph_source_fingerprint_metadata(
    combined: dict[str, Any] | None,
    incoming: Mapping[str, Any],
) -> dict[str, Any]:
    """Extend the archive's own bindings without copying prior members on every merge."""
    if _is_source_independent_call_graph_fingerprint_metadata(incoming):
        if combined is None:
            return dict(incoming)
        if _is_source_independent_call_graph_fingerprint_metadata(combined):
            return _source_independent_call_graph_fingerprint_metadata(
                critical_references=(
                    incoming.get("critical_references_covered") is True
                    or combined.get("critical_references_covered") is True
                )
            )
        return combined

    if combined is not None and _is_source_independent_call_graph_fingerprint_metadata(combined):
        # A source-sensitive snapshot supersedes an independent proof. Own its mutable tables.
        return {key: dict(value) if isinstance(value, Mapping) else value for key, value in incoming.items()}

    contexts = {key: incoming.get(key) for key in ("search_context", "resolution_context")}
    compatible = combined is None or not any(combined.get(key) != value for key, value in contexts.items())
    reusable = incoming.get("reusable") is True and (combined is None or combined.get("reusable") is True)
    if combined is None:
        combined = {}
    for key in _CALL_GRAPH_FINGERPRINT_MAPPING_KEYS:
        if not isinstance(combined.get(key), dict):
            combined[key] = {}
        bindings = combined[key]
        additions = incoming.get(key)
        if isinstance(additions, Mapping):
            for name, value in additions.items():
                if name in bindings and bindings[name] != value:
                    reusable = False
                else:
                    bindings[name] = value

    if compatible:
        combined.update(contexts)
    combined["reusable"] = reusable and compatible
    return combined


def _combine_status(member_reports: list[PickleReport], notices: tuple[Notice, ...]) -> ScanStatus:
    if not member_reports:
        return ScanStatus.INCONCLUSIVE
    if any(report.status == ScanStatus.ERROR for report in member_reports):
        return ScanStatus.ERROR
    if notices or any(report.status != ScanStatus.COMPLETE for report in member_reports):
        return ScanStatus.INCONCLUSIVE
    return ScanStatus.COMPLETE


def _combine_verdict(
    member_reports: list[PickleReport],
    status: ScanStatus,
    findings: tuple[Finding, ...],
) -> SafetyVerdict:
    if any(report.verdict == SafetyVerdict.MALICIOUS for report in member_reports):
        return SafetyVerdict.MALICIOUS
    if any(report.verdict == SafetyVerdict.SUSPICIOUS for report in member_reports):
        return SafetyVerdict.SUSPICIOUS
    if findings:
        return SafetyVerdict.MALICIOUS
    if status == ScanStatus.COMPLETE and member_reports:
        return SafetyVerdict.CLEAN
    return SafetyVerdict.UNKNOWN


def _without_unproven_oversized_frame_tamper(
    report: PickleReport,
    *,
    bytes_total: int | None,
    stream_start_offset: int,
) -> PickleReport:
    normalized_stream_start_offset = max(stream_start_offset, 0)

    def oversized_frame_is_proven(details: Mapping[str, Any]) -> bool:
        if details.get("overrun_boundary") in {"stop", "next_frame"}:
            return True
        if bytes_total is None:
            return False
        position = details.get("position")
        stream_offset = details.get("stream_offset")
        frame_length = details.get("frame_length")
        if (
            isinstance(position, bool)
            or not isinstance(position, int)
            or isinstance(stream_offset, bool)
            or not isinstance(stream_offset, int)
            or isinstance(frame_length, bool)
            or not isinstance(frame_length, int)
        ):
            return True
        frame_payload_offset = position - normalized_stream_start_offset + _PICKLE_FRAME_OPCODE_BYTES
        if frame_payload_offset < 0:
            return True
        return frame_length > max(bytes_total - frame_payload_offset, 0)

    findings = tuple(
        finding
        for finding in report.findings
        if not (
            finding.rule_code == "STRUCTURAL_TAMPER"
            and finding.details.get("tamper_type") == "oversized_frame"
            and not oversized_frame_is_proven(finding.details)
        )
    )
    notices = tuple(
        notice
        for notice in report.notices
        if not (notice.code == "oversized_frame" and not oversized_frame_is_proven(notice.details))
    )
    if findings == report.findings and notices == report.notices:
        return report
    verdict = report.verdict
    if verdict == SafetyVerdict.SUSPICIOUS and not findings:
        verdict = SafetyVerdict.CLEAN
    return replace(
        report,
        verdict=verdict,
        findings=findings,
        notices=notices,
    )


def _with_incomplete_stream(
    report: PickleReport,
    *,
    source: str,
    bytes_read: int,
    bytes_total: int | None,
    limit: int,
    stream_start_offset: int,
    status: ScanStatus,
) -> PickleReport:
    report = _without_unproven_oversized_frame_tamper(
        report,
        bytes_total=bytes_total,
        stream_start_offset=stream_start_offset,
    )
    metadata = {**report.metadata, "analysis_incomplete": True}
    notices, errors = report.notices, report.errors
    bytes_scanned = report.coverage.bytes_scanned
    if status == ScanStatus.ERROR:
        short_read = _StreamShortReadError()
        bytes_scanned = max(bytes_scanned, bytes_read)
        metadata.update(stream_short_read=True, stream_bytes_read=bytes_read, stream_expected_size=bytes_total)
        error = ScanError(
            message=f"Could not read pickle stream: {short_read!s}",
            category="short_read",
            location=source,
            exception_type=type(short_read).__name__,
            details={"bytes_read": bytes_read, "expected_size": bytes_total, "analysis_incomplete": True},
        )
        errors = (*errors, error)
    else:
        details = {"bytes_scanned": bytes_read}
        if bytes_total is None:
            message = "Unbounded pickle stream scan stopped at configured byte limit"
            code = "unbounded_stream_truncated"
            details["max_unbounded_stream_read_bytes"] = limit
        else:
            message = "Known-size pickle stream coverage could not be proven complete"
            code = "known_stream_truncated"
            details.update(bytes_total=bytes_total, max_known_stream_read_bytes=limit)
        details["analysis_incomplete"] = True
        notices = (*notices, Notice(message=message, location=source, code=code, details=details))
    return replace(
        report,
        status=status,
        verdict=SafetyVerdict.UNKNOWN if report.verdict == SafetyVerdict.CLEAN else report.verdict,
        notices=notices,
        errors=errors,
        coverage=replace(
            report.coverage,
            bytes_scanned=bytes_scanned,
            bytes_total=bytes_total,
            raw_scan_complete=False,
            opcode_scan_complete=False,
        ),
        metadata=metadata,
    )


def _scan_error_report(
    *,
    source: str,
    category: str,
    exception: Exception,
    bytes_total: int | None,
    message: str | None = None,
    details: Mapping[str, Any] | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> PickleReport:
    error = ScanError(
        message=message if message is not None else str(exception),
        category=category,
        location=source,
        exception_type=type(exception).__name__,
        details=details or {},
    )
    return PickleReport(
        source=source,
        status=ScanStatus.ERROR,
        verdict=SafetyVerdict.UNKNOWN,
        errors=(error,),
        coverage=CoverageSummary(bytes_total=bytes_total, raw_scan_complete=False, opcode_scan_complete=False),
        metadata=metadata or {},
    )


def _has_pytorch_checkpoint_suffix(path: Path) -> bool:
    return path.suffix.lower() in _PYTORCH_CHECKPOINT_SUFFIXES


def _scan_pickle_payload_native(
    payload: bytes,
    *,
    source: str,
    options: ScanOptions,
    deadline: float | None = None,
    bytes_total: int | None = None,
    position_offset: int = 0,
    enrich_call_graph: bool = True,
) -> PickleReport:
    native_bytes_total = _normalize_stream_size(bytes_total)
    native_position_offset = max(position_offset, 0)
    try:
        native_module = import_module(_RUST_EXTENSION_MODULE)
        native_options = _options_to_native_dict(options)
        if deadline is not None:
            # Rust requires a positive timeout. The smallest float rounds to
            # zero nanoseconds, preserving the normal timeout and tail scan.
            native_options["timeout_s"] = max(math.ulp(0.0), deadline - time.monotonic())
        raw_report = native_module.scan_bytes(
            payload,
            source,
            native_options,
            native_bytes_total,
            native_position_offset,
            0,
        )
        if not isinstance(raw_report, Mapping):
            raise TypeError(f"Rust scanner returned {type(raw_report).__name__}, expected mapping")
        report = _with_canonical_pytorch_storage_persistent_id_metadata(
            _report_from_native_dict(raw_report),
            payload,
            position_offset=native_position_offset,
        )
        if enrich_call_graph:
            if _call_graph_enrichment_is_redundant(report):
                return _with_call_graph_source_fingerprint_metadata(
                    report,
                    _source_independent_call_graph_fingerprint_metadata(
                        critical_references=bool(
                            report.metadata.get("import_references") or report.metadata.get("callable_invocations")
                        )
                    ),
                )
            return _with_call_graph_findings(report, payload=payload)
        return _with_import_origin_findings(report)
    except Exception as error:
        return _scan_error_report(
            source=source,
            message=f"Rust pickle scanner failed: {error!s}",
            category="rust_engine_error",
            exception=error,
            bytes_total=native_bytes_total,
        )


def _options_to_native_dict(options: ScanOptions) -> dict[str, int | float]:
    return {
        "timeout_s": options.timeout_s,
        "max_opcodes": options.max_opcodes,
        "post_budget_scan_bytes": options.post_budget_scan_bytes,
        "max_string_literal_scan_chars": options.max_string_literal_scan_chars,
        "max_nested_pickle_bytes": options.max_nested_pickle_bytes,
        "max_nested_depth": options.max_nested_depth,
    }


def _report_from_native_dict(raw_report: Mapping[str, Any]) -> PickleReport:
    coverage = _mapping(raw_report.get("coverage", {}))
    return PickleReport(
        source=str(raw_report["source"]),
        status=ScanStatus(str(raw_report["status"])),
        verdict=SafetyVerdict(str(raw_report["verdict"])),
        findings=tuple(_finding_from_native_dict(_mapping(item)) for item in _sequence(raw_report.get("findings"))),
        notices=tuple(_notice_from_native_dict(_mapping(item)) for item in _sequence(raw_report.get("notices"))),
        errors=tuple(_error_from_native_dict(_mapping(item)) for item in _sequence(raw_report.get("errors"))),
        coverage=CoverageSummary(
            bytes_scanned=int(coverage.get("bytes_scanned", 0)),
            bytes_total=_optional_int(coverage.get("bytes_total")),
            opcode_count=_optional_int(coverage.get("opcode_count")),
            raw_scan_complete=_optional_bool(coverage.get("raw_scan_complete")),
            opcode_scan_complete=_optional_bool(coverage.get("opcode_scan_complete")),
        ),
        metadata=dict(_mapping(raw_report.get("metadata", {}))),
        private_metadata=dict(_mapping(raw_report.get("private_metadata", {}))),
        duration_s=float(raw_report.get("duration_s", 0.0)),
    )


def _with_canonical_pytorch_storage_persistent_id_metadata(
    report: PickleReport,
    payload: bytes,
    *,
    position_offset: int = 0,
) -> PickleReport:
    if not any(finding.rule_code == "PERSISTENT_ID" for finding in report.findings):
        return report
    try:
        parsed = _pytorch_storage_keys_from_pickle_bytes(
            payload, position_offset=position_offset, deadline=_source_parser._DEADLINE.get()
        )
    except Exception:
        parsed = _PytorchStorageReferenceParse()
    keys = parsed.referenced_keys
    proven = parsed.parse_complete and parsed.all_persistent_ids_are_pytorch_storage and bool(keys)

    # Native flags are an independent proof only if every flagged import is a known storage type.
    references = _sequence(report.metadata.get("import_references"))
    native = False
    for item in references:
        reference = _mapping(item)
        if reference.get("pytorch_storage_persistent_id") is True:
            native = _is_storage_global(reference)
            if not native:
                break

    # The report is frozen. Reuse unrelated findings instead of serializing and rebuilding them.
    findings = list(report.findings)
    for index, finding in enumerate(findings):
        if finding.details.get("opcode") not in {"BINPERSID", "PERSID"}:
            continue
        details = dict(finding.details)
        if proven:
            details["pytorch_storage_persistent_id"] = True
            if len(keys) == 1:
                details["pytorch_storage_key"] = next(iter(keys))
        elif native and details.get("pytorch_storage_persistent_id") is True:
            continue
        else:
            details.pop("pytorch_storage_persistent_id", None)
            details.pop("pytorch_storage_key", None)
        findings[index] = replace(finding, details=details)

    metadata = dict(report.metadata)
    if references:
        metadata["import_references"] = tuple(
            _canonical_pytorch_storage_import_reference(
                _mapping(item),
                proven_canonical_storage_ids=proven,
                rust_canonical_storage_ids=native,
                storage_global_positions=parsed.storage_global_positions,
            )
            for item in references
        )
    return replace(report, findings=tuple(findings), metadata=metadata)


def _is_storage_global(reference: Mapping[str, Any]) -> bool:
    module, name = reference.get("module"), reference.get("name")
    return type(module) is str and type(name) is str and (module, name) in _PYTORCH_STORAGE_GLOBALS


def _canonical_pytorch_storage_import_reference(
    reference: Mapping[str, Any],
    *,
    proven_canonical_storage_ids: bool,
    rust_canonical_storage_ids: bool,
    storage_global_positions: set[int],
) -> dict[str, Any]:
    normalized = dict(reference)
    if _is_storage_global(reference) and (
        (rust_canonical_storage_ids and reference.get("pytorch_storage_persistent_id") is True)
        or (proven_canonical_storage_ids and _optional_int(reference.get("position")) in storage_global_positions)
    ):
        normalized["pytorch_storage_persistent_id"] = True
    else:
        normalized.pop("pytorch_storage_persistent_id", None)
    return normalized


def _critical_finding_covers_invocation(finding: Finding) -> bool:
    # A write to a global during BUILD and an invocation of its __setstate__
    # hook are independent hazards, even for the same imported symbol.
    return finding.severity == Severity.CRITICAL and not (
        finding.details.get("opcode") == "BUILD" and "mutation_target" in finding.details
    )


def _call_graph_enrichment_is_redundant(report: PickleReport) -> bool:
    if any(
        report.metadata.get(key)
        for key in (
            "import_references_truncated",
            "callable_invocations_truncated",
            "non_allowlisted_global_imports_truncated",
        )
    ):
        return False

    references = {
        (str(reference.get("module", "")), str(reference.get("name", "")))
        for raw_reference in (
            *_sequence(report.metadata.get("import_references")),
            *_sequence(report.metadata.get("callable_invocations")),
        )
        if (reference := _mapping(raw_reference))
        and str(reference.get("module", ""))
        and str(reference.get("name", ""))
    }
    if not references:
        return True

    critical_references = {
        (str(finding.details.get("module", "")), str(finding.details.get("name", "")))
        for finding in report.findings
        if _critical_finding_covers_invocation(finding)
    }
    return references <= critical_references or _nested_execution_finding_covers_builtin_import_references(report)


def _nested_execution_finding_covers_builtin_import_references(report: PickleReport) -> bool:
    if not any(
        finding.severity == Severity.CRITICAL
        and finding.rule_code in _NESTED_EXECUTION_FINDING_RULE_CODES
        and finding.details.get("nested_has_execution_opcode") is True
        for finding in report.findings
    ):
        return False

    if any(_mapping(raw_invocation) for raw_invocation in _sequence(report.metadata.get("callable_invocations"))):
        return False

    saw_reference = False
    for raw_reference in _sequence(report.metadata.get("import_references")):
        reference = _mapping(raw_reference)
        if not _source_independent_builtin_import_reference(reference):
            return False
        saw_reference = True
    return saw_reference


def _source_independent_builtin_import_reference(reference: Mapping[str, object]) -> bool:
    module = str(reference.get("module", ""))
    name = str(reference.get("name", ""))
    return (
        module in _SOURCE_INDEPENDENT_BUILTIN_MODULES
        and bool(name)
        and name not in _BUILTIN_SINK_NAMES
        and reference.get("is_dangerous") is not True
    )


def _source_independent_call_graph_fingerprint_metadata(*, critical_references: bool = False) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "reusable": True,
        "source_independent": True,
        "fingerprints": {},
        "read_fingerprints": {},
        "module_sources": {},
        "loaded_module_sources": {},
        "loaded_package_paths": {},
    }
    if critical_references:
        metadata["critical_references_covered"] = True
    return metadata


def _is_source_independent_call_graph_fingerprint_metadata(metadata: Mapping[str, Any]) -> bool:
    normalized = dict(metadata)
    return normalized in (
        _source_independent_call_graph_fingerprint_metadata(),
        _source_independent_call_graph_fingerprint_metadata(critical_references=True),
    )


@dataclass(kw_only=True)
class _ImportProofs:
    """Evidence local to one report. Each set starts empty until its analysis supplies proof."""

    safe_numpy_reconstruct: bool = False
    invoked_positions: frozenset[int] = frozenset()
    analyzed_positions: frozenset[int] = frozenset()
    reconstruction_positions: frozenset[int] = frozenset()
    trusted_invocation_positions: frozenset[int] = frozenset()
    load_safe_modules: frozenset[str] = frozenset()
    inert_modules: frozenset[str] = frozenset()
    trusted_references: frozenset[tuple[str, str]] = frozenset()


def _with_call_graph_findings(report: PickleReport, *, payload: bytes | None = None) -> PickleReport:
    import_references = report.metadata.get("import_references")
    callable_invocations = report.metadata.get("callable_invocations", ())
    # This optional suppression proof builds Python dictionary keys. Hashing a
    # graph already flagged for expansion could itself expand that graph.
    proofs = _ImportProofs(
        safe_numpy_reconstruct=not any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings)
        and _pickle_payload_has_only_safe_numpy_ndarray_reconstruction(payload)
    )
    enrichment_errors: list[tuple[str, Exception]] = []

    @contextmanager
    def analysis(name: str) -> Iterator[None]:
        """Keep independent checks running, recording failures for the incomplete report."""
        try:
            yield
        except Exception as error:
            enrichment_errors.append((name, error))

    safe_getattr_reconstruction_keys: frozenset[tuple[int, int]] = frozenset()
    source_snapshot_stable = True
    ordinary_checkpoint_positions: frozenset[tuple[int, str, str]] = frozenset()
    callable_invocations_complete = not bool(report.metadata.get("callable_invocations_truncated"))
    non_allowlisted_global_imports_complete = not bool(report.metadata.get("non_allowlisted_global_imports_truncated"))
    try:
        proofs.invoked_positions, proofs.reconstruction_positions = _classify_invocation_positions(callable_invocations)
    except Exception as error:
        callable_invocations_complete = False
        enrichment_errors.append(("python_import_invocation_classification", error))
    with shared_source_sensitive_caches():
        report_generation = _begin_shared_source_report()
        call_graph_limit_exceeded = has_unanalyzed_call_graph_import_references(import_references)
        with analysis("python_import_allowlist_origin"):
            report = _with_untrusted_allowlisted_import_findings(report, import_references)
        try:
            call_graph_findings = find_dangerous_call_graphs(import_references, callable_invocations)
        except _CallGraphAnalysisLimitError as error:
            call_graph_findings = error.partial_findings
            enrichment_errors.append(("python_call_graph", error))
        except Exception as error:
            call_graph_findings = ()
            enrichment_errors.append(("python_call_graph", error))
        try:
            startup_hook_write_findings = find_startup_hook_write_call_graphs(
                import_references,
                callable_invocations,
                callable_invocations_complete=callable_invocations_complete,
            )
        except _CallGraphAnalysisLimitError as error:
            startup_hook_write_findings = error.partial_startup_hook_write_findings
            enrichment_errors.append(("python_call_graph_startup_hook_write", error))
        except Exception as error:
            startup_hook_write_findings = ()
            enrichment_errors.append(("python_call_graph_startup_hook_write", error))
        try:
            unanalyzed_references = find_unanalyzed_callable_call_graph_references(callable_invocations)
        except Exception as error:
            unanalyzed_references = ()
            enrichment_errors.append(("python_call_graph_source_unavailable", error))
        with analysis("python_import_invocation_analysis"):
            proofs.analyzed_positions = find_analyzed_callable_call_graph_global_positions(callable_invocations)
            # Analysis deduplicates call shapes. Check positions even on records it skipped.
            for raw_invocation in _sequence(callable_invocations):
                _optional_int(_mapping(raw_invocation).get("global_position"))
        with analysis("python_import_invocation_loaded_identity"):
            proofs.trusted_invocation_positions = _proven_trusted_invocation_global_positions(callable_invocations)
        with analysis("python_import_invocation_initialization"):
            proofs.load_safe_modules = _invocation_load_safe_modules(callable_invocations, proofs.invoked_positions)
        with analysis("python_import_allowlist_loaded_identity"):
            report = _with_untrusted_allowlisted_import_findings(report, import_references, proofs)
        with analysis("python_getattr_reconstruction_analysis"):
            if callable_invocations_complete:
                safe_getattr_reconstruction_keys = _proven_safe_getattr_reconstruction_keys(callable_invocations)
        with analysis("python_import_initialization"):
            proofs.inert_modules = _proven_inert_initialization_modules(report)
        with analysis("python_import_reference_trust"):
            proofs.trusted_references = _proven_trusted_import_references(report)
        with analysis("python_checkpoint_reconstruction"):
            if callable_invocations_complete and non_allowlisted_global_imports_complete:
                ordinary_checkpoint_positions = _ordinary_checkpoint_positions(
                    report, payload, proofs.safe_numpy_reconstruct
                )
        try:
            _ensure_shared_source_snapshot_stable(report_generation)
        except _CallGraphAnalysisLimitError as error:
            source_snapshot_stable = False
            enrichment_errors.append(("python_call_graph_source_stability", error))
        source_fingerprints = shared_source_fingerprint_metadata()

    if source_snapshot_stable and callable_invocations_complete and safe_getattr_reconstruction_keys:
        report = _without_proven_safe_getattr_reconstruction_findings(
            report,
            safe_getattr_reconstruction_keys,
        )

    if source_snapshot_stable and not enrichment_errors and ordinary_checkpoint_positions:
        findings = tuple(
            finding
            for finding in report.findings
            if finding.rule_code != "NON_ALLOWLISTED_GLOBAL"
            or (finding.details.get("position"), finding.details.get("module"), finding.details.get("name"))
            not in ordinary_checkpoint_positions
        )
        report = replace(
            report, findings=findings, verdict=_verdict_for_findings(report.status, findings), private_metadata={}
        )

    if (
        source_snapshot_stable
        and callable_invocations_complete
        and non_allowlisted_global_imports_complete
        and (proofs.inert_modules or proofs.trusted_references or proofs.trusted_invocation_positions)
    ):
        report = _without_proven_safe_import_findings(report, proofs)
    updated_report = _with_call_graph_source_fingerprint_metadata(report, source_fingerprints)
    if unanalyzed_references:
        updated_report = _with_unanalyzed_call_graph_notices(updated_report, unanalyzed_references)
    if (
        not call_graph_findings
        and not startup_hook_write_findings
        and not call_graph_limit_exceeded
        and not enrichment_errors
    ):
        return updated_report

    existing_critical_globals = {
        (str(finding.details.get("module", "")), str(finding.details.get("name", "")))
        for finding in updated_report.findings
        if _critical_finding_covers_invocation(finding)
    }
    rce_findings = tuple(
        Finding(
            message=(
                f"Pickle global '{finding.import_reference}' reaches dangerous Python "
                f"primitive '{finding.sink}' through the installed call graph"
            ),
            severity=Severity.CRITICAL,
            location=updated_report.source,
            rule_code="DANGEROUS_CALL_GRAPH",
            details={
                "module": finding.module,
                "name": finding.name,
                "import_reference": finding.import_reference,
                "sink": finding.sink,
                "call_path": list(finding.call_path),
                "analysis": "python_call_graph",
                **(
                    {"invocation_import_reference": finding.invocation_import_reference}
                    if finding.invocation_import_reference is not None
                    else {}
                ),
                **({"opcode": finding.invocation_opcode} if finding.invocation_opcode is not None else {}),
            },
            why=(
                "The pickle imports a Python wrapper whose source code reaches a known RCE-capable primitive "
                "when invoked."
            ),
        )
        for finding in call_graph_findings
        if (finding.module, finding.name) not in existing_critical_globals
        and not _call_graph_finding_is_safe_numpy_reconstruction_noise(
            finding,
            suppress_safe_numpy_reconstruct=proofs.safe_numpy_reconstruct,
        )
    )
    startup_findings = tuple(
        Finding(
            message=(
                f"Pickle globals '{finding.opener_import_reference}' and "
                f"'{finding.writer_import_reference}' can open and write "
                "attacker-controlled files through the installed call graph"
            ),
            severity=Severity.CRITICAL,
            location=updated_report.source,
            rule_code="DANGEROUS_CALL_GRAPH_FILE_WRITE",
            details={
                "module": finding.writer_module,
                "name": finding.writer_name,
                "import_reference": finding.writer_import_reference,
                "opener_module": finding.opener_module,
                "opener_name": finding.opener_name,
                "opener_import_reference": finding.opener_import_reference,
                "open_sink": finding.open_sink,
                "write_sink": finding.write_sink,
                "opener_call_path": list(finding.opener_call_path),
                "writer_call_path": list(finding.writer_call_path),
                "analysis": "python_call_graph_startup_hook_write",
            },
            why=(
                "The pickle imports Python wrappers that can open a pickle-controlled path and write "
                "pickle-controlled content, which can create executable Python startup hooks."
            ),
        )
        for finding in startup_hook_write_findings
        if (finding.writer_module, finding.writer_name) not in existing_critical_globals
        and (finding.opener_module, finding.opener_name) not in existing_critical_globals
    )
    limit_findings = (
        (
            Finding(
                message="Python call-graph analysis skipped import references beyond the unique-reference limit",
                severity=Severity.CRITICAL,
                location=updated_report.source,
                rule_code="DANGEROUS_CALL_GRAPH_LIMIT",
                details={
                    "analysis": "python_call_graph_limit",
                    "max_unique_import_references": 32,
                    "analysis_incomplete": True,
                },
                why=(
                    "The pickle imports more unique globals than the bounded Python call-graph pass analyzes; "
                    "unanalyzed globals can hide call-graph-only RCE primitives."
                ),
            ),
        )
        if call_graph_limit_exceeded and not rce_findings and not startup_findings
        else ()
    )
    additional_findings = (*rce_findings, *startup_findings, *limit_findings)
    if additional_findings:
        updated_report = replace(
            updated_report,
            verdict=SafetyVerdict.MALICIOUS,
            findings=(*updated_report.findings, *additional_findings),
        )
    return (
        _with_call_graph_enrichment_errors(updated_report, tuple(enrichment_errors))
        if enrichment_errors
        else updated_report
    )


def _with_import_origin_findings(report: PickleReport) -> PickleReport:
    enrichment_errors: list[tuple[str, Exception]] = []
    source_fingerprints: Mapping[str, Any] | None = None
    with shared_source_sensitive_caches():
        report_generation = _begin_shared_source_report()
        try:
            report = _with_untrusted_allowlisted_import_findings(
                report,
                report.metadata.get("import_references"),
            )
        except Exception as error:
            enrichment_errors.append(("python_import_allowlist_origin", error))
        try:
            _ensure_shared_source_snapshot_stable(report_generation)
        except _CallGraphAnalysisLimitError as error:
            enrichment_errors.append(("python_import_origin_stability", error))
        source_fingerprints = shared_source_fingerprint_metadata()
    updated_report = _with_call_graph_source_fingerprint_metadata(report, source_fingerprints)
    return (
        _with_call_graph_enrichment_errors(updated_report, tuple(enrichment_errors))
        if enrichment_errors
        else updated_report
    )


def _is_getattr_reduce(details: Mapping[str, object]) -> bool:
    return (
        str(details.get("opcode", "")) == "REDUCE"
        and str(details.get("module", "")) in {"builtins", "__builtin__", "__builtins__"}
        and str(details.get("name", "")) == "getattr"
    )


def _proven_safe_getattr_reconstruction_keys(callable_invocations: object) -> frozenset[tuple[int, int]]:
    keys: set[tuple[int, int]] = set()
    for raw_invocation in _sequence(callable_invocations):
        invocation = _mapping(raw_invocation)
        if not _is_getattr_reduce(invocation) or not _getattr_target_is_proven_safe(invocation):
            continue
        global_position = _optional_int(invocation.get("global_position"))
        opcode_position = _optional_int(invocation.get("opcode_position"))
        if global_position is None or opcode_position is None:
            continue
        keys.add((global_position, opcode_position))
    return frozenset(keys)


def _getattr_target_is_proven_safe(invocation: Mapping[str, object]) -> bool:
    if (
        invocation.get("getattr_reconstruction") is not True
        or invocation.get("getattr_attribute_is_safe_identifier") is not True
        or invocation.get("getattr_callable_is_direct") is not True
        or invocation.get("getattr_target_is_direct") is not True
    ):
        return False
    target_module = str(invocation.get("getattr_target_module", ""))
    target_name = str(invocation.get("getattr_target_name", ""))
    attribute_name = str(invocation.get("getattr_attribute_name", ""))
    resolved_module = str(invocation.get("getattr_resolved_module", ""))
    resolved_name = str(invocation.get("getattr_resolved_name", ""))
    if (target_module, target_name, attribute_name) not in _TRUSTED_STATIC_GETATTR_RECONSTRUCTIONS:
        return False
    if resolved_module != target_module or resolved_name != f"{target_name}.{attribute_name}":
        return False
    if not module_initialization_is_proven_inert(target_module):
        return False
    if not class_static_attribute_lookup_is_proven_source_backed(target_module, target_name, attribute_name):
        return False

    # Both analyses must cover the same resolved method before dropping evidence.
    resolved = (
        {
            "opcode": "REDUCE",
            "module": resolved_module,
            "name": resolved_name,
            "import_reference": f"{resolved_module}.{resolved_name}",
            "positional_arg_count": 0,
            "global_position": _GETATTR_RESOLVED_SOURCE_PROOF_POSITION,
            "opcode_position": invocation.get("opcode_position"),
        },
    )
    analyzed = find_analyzed_callable_call_graph_global_positions(resolved)
    return _GETATTR_RESOLVED_SOURCE_PROOF_POSITION in analyzed and not find_dangerous_call_graphs((), resolved)


def _without_proven_safe_getattr_reconstruction_findings(
    report: PickleReport,
    safe_getattr_reconstruction_keys: frozenset[tuple[int, int]],
) -> PickleReport:
    """Drop exact matches and unambiguous legacy matches, preserving finding order."""
    proof_counts = Counter(position for position, _ in safe_getattr_reconstruction_keys)
    legacy: dict[int, int | None] = {}
    remove: set[int] = set()
    for index, finding in enumerate(report.findings):
        details = finding.details
        opcode = _optional_int(details.get("opcode_position"))
        if finding.rule_code != "DANGEROUS_CALL" or not _is_getattr_reduce(details):
            continue
        position = _optional_int(details.get("global_position"))
        if position is None:
            continue
        if opcode is not None:
            if (position, opcode) in safe_getattr_reconstruction_keys:
                remove.add(index)
        elif proof_counts[position] == 1:
            # Older records lack an opcode position. A second candidate makes
            # the match ambiguous, so keep all such findings at this position.
            legacy[position] = None if position in legacy else index

    remove.update(index for index in legacy.values() if index is not None)
    if not remove:
        return report
    findings = tuple(finding for index, finding in enumerate(report.findings) if index not in remove)
    return replace(report, findings=findings, verdict=_verdict_for_findings(report.status, findings))


def _verdict_for_findings(status: ScanStatus, findings: tuple[Finding, ...]) -> SafetyVerdict:
    if any(finding.severity == Severity.CRITICAL for finding in findings):
        return SafetyVerdict.MALICIOUS
    if any(finding.severity == Severity.WARNING for finding in findings):
        return SafetyVerdict.SUSPICIOUS
    return SafetyVerdict.CLEAN if status == ScanStatus.COMPLETE else SafetyVerdict.UNKNOWN


def _proven_inert_initialization_modules(report: PickleReport) -> frozenset[str]:
    modules: dict[str, None] = {}
    for finding in report.findings:
        if finding.rule_code != "NON_ALLOWLISTED_GLOBAL":
            continue
        module = str(finding.details.get("module", ""))
        if module:
            modules[module] = None
        if len(modules) >= _MAX_INERT_INITIALIZATION_MODULES:
            break
    return frozenset(module for module in modules if module_initialization_is_proven_inert(module))


def _with_untrusted_allowlisted_import_findings(
    report: PickleReport,
    import_references: object,
    proofs: _ImportProofs | None = None,
) -> PickleReport:
    """Check origins first, then loaded implementations once invocation proofs are available."""
    if proofs is not None and not proofs.invoked_positions:
        return report
    existing_references = {
        (str(finding.details.get("import_reference", "")), finding.details.get("position"))
        for finding in report.findings
    }
    additional_findings: list[Finding] = []
    for raw_reference in _sequence(import_references):
        reference = _mapping(raw_reference)
        module = str(reference.get("module", ""))
        name = str(reference.get("name", ""))
        import_reference = str(reference.get("import_reference", ""))
        raw_position = reference.get("position")
        if proofs is None:
            position = raw_position if type(raw_position) is int else None
            if _is_skippable_pytorch_storage_persistent_id_reference(reference):
                continue
            # Observe initialization before deduplication for source fingerprinting.
            initialization_untrusted = (
                _source_backed_import_requires_initialization_proof((module, name))
                and not module_is_loaded_without_import_hooks(module)
                and not module_initialization_is_proven_inert(module)
            )
        else:
            position = _optional_int(raw_position)
        key = (import_reference, position)
        if (
            not module
            or not name
            or not import_reference
            or bool(reference.get("is_dangerous"))
            or not bool(reference.get("requires_origin_verification"))
            or key in existing_references
        ):
            continue
        if proofs is not None:
            if (
                position is None
                or position not in proofs.invoked_positions
                or (module, name) not in _SOURCE_BACKED_FRAMEWORK_IDENTITY_REFERENCES
                or _invoked_allowlisted_import_reference_is_proven_safe(module, name, position, proofs)
            ):
                continue
            extra = {"invoked": True}
            message = f"Found invoked allowlisted global without trusted loaded implementation: {import_reference}"
            why = (
                "Allowlisted callable globals are suppressible only when the loaded implementation can be "
                "tied back to trusted inspected source or an approved extension owner."
            )
        else:
            if not _allowlisted_import_requires_origin_finding(module, name) and not initialization_untrusted:
                continue
            extra = {"source_backed_import_initialization_untrusted": initialization_untrusted}
            if initialization_untrusted:
                message = (
                    "Found source-backed allowlisted global without inert import initialization proof: "
                    f"{import_reference}"
                )
                why = (
                    "Source-backed framework metadata can execute module-level code when pickle resolves an unloaded "
                    "GLOBAL; suppress it only when the module is already loaded or import-time initialization is "
                    "proven inert."
                )
            else:
                message = f"Found allowlisted global with an untrusted module or import dependency: {import_reference}"
                why = (
                    "Allowlisted modules are safe only when they resolve from the standard library or installed "
                    "site-packages; a project-local shadow module can execute arbitrary import-time code."
                )
        additional_findings.append(
            Finding(
                message=message,
                severity=Severity.WARNING,
                location=f"{report.source} (pos {position})" if position is not None else report.source,
                rule_code="NON_ALLOWLISTED_GLOBAL",
                details={
                    "opcode": str(reference.get("opcode", "")),
                    "module": module,
                    "name": name,
                    "import_reference": import_reference,
                    "position": position,
                    **extra,
                },
                why=why,
            )
        )
        existing_references.add(key)
    return _append_untrusted_import_findings(report, additional_findings)


def _invoked_allowlisted_import_reference_is_proven_safe(
    module: str,
    name: str,
    position: int,
    proofs: _ImportProofs,
) -> bool:
    reference = (module, name)
    if (
        not import_only_reference_is_proven_trusted(module, name)
        and position not in proofs.trusted_invocation_positions
    ):
        return False
    if (module, name) in _NUMPY_RECONSTRUCT_REFERENCES and not proofs.safe_numpy_reconstruct:
        return False
    if position in proofs.reconstruction_positions:
        return True
    if position in proofs.trusted_invocation_positions:
        return module in proofs.load_safe_modules
    if _source_backed_import_requires_initialization_proof(
        reference,
        suppress_safe_numpy_reconstruct=proofs.safe_numpy_reconstruct,
    ):
        return False
    return position in proofs.analyzed_positions and module in proofs.load_safe_modules


def _source_backed_framework_identity_requires_contextual_invocation(module: str, name: str) -> bool:
    reference = (module, name)
    return reference in _SOURCE_BACKED_FRAMEWORK_IDENTITY_REFERENCES and not (
        module == "numpy" or module.startswith("numpy.")
    )


def _distribution_owns_module(module: str) -> bool:
    if importlib_metadata.distribution is not _CANONICAL_DISTRIBUTION_LOOKUP:
        return False
    root = module.split(".", 1)[0]
    try:
        origins: list[str] = []
        parts = module.split(".")
        for length in range(1, len(parts) + 1):
            spec = _find_module_spec_without_imports(".".join(parts[:length]))
            if spec is None:
                return False
            origin, _loader = _module_spec_fields_without_hooks(spec)
            if not isinstance(origin, str):
                return False
            origins.append(origin)
        with _isolated_source_analysis():
            evidence = _source_parser.distribution_records(root, tuple(origins))
        if evidence is None:
            return False
        directory, files = evidence
        for origin in origins:
            path = Path(origin).resolve()
            entry = files.get(path.relative_to(directory).as_posix())
            if entry is None:
                return False
            expected, size = entry
            if not expected.startswith("sha256=") or size != str(path.stat().st_size):
                return False
            content, _ = _read_bounded_regular_file(path, 8 * 1024 * 1024)
            digest = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode("ascii")
            if "sha256=" + digest != expected:
                return False
        return True
    except (importlib_metadata.PackageNotFoundError, OSError, RuntimeError, ValueError):
        return False


def _checkpoint_opcodes(payload: bytes) -> list[tuple[str, Any, int, int | None]]:
    memo: dict[int, tuple[str, Any, int | None] | None] = {}
    operations: list[tuple[str, Any, int, int | None]] = []
    deadline = _source_parser._DEADLINE.get()
    if deadline is not None:
        _check_pytorch_zip_deadline(deadline)
    for count, (opcode, arg, position) in enumerate(pickletools.genops(payload), 1):
        if deadline is not None:
            _check_pytorch_zip_deadline(deadline)
        if count > _SAFE_NUMPY_RECONSTRUCT_MAX_OPCODES or position is None:
            return []
        name = opcode.name
        if name == "GLOBAL" and (not isinstance(arg, str) or len(arg) > _PROOF_MAX_KEY_LENGTH):
            return []
        if name in {"PUT", "GET"}:
            try:
                _proof_memo_index(arg)
            except ValueError:
                return []
        if name in {"BINPUT", "LONG_BINPUT", "PUT", "MEMOIZE"}:
            if name == "MEMOIZE":
                key = len(memo)
            elif arg is not None:
                key = int(arg)
            else:
                return []
            previous = operations[-1] if operations else None
            memo[key] = (
                (previous[0], previous[1], previous[3])
                if previous and previous[0] in {"GLOBAL", "BINUNICODE", "SHORT_BINUNICODE"}
                else None
            )
            continue
        value = memo.get(int(arg)) if name in {"BINGET", "LONG_BINGET", "GET"} and arg is not None else None
        if value is not None:
            kind, value_arg, definition = value
            operations.append((kind, value_arg, position, definition))
        else:
            operations.append((name, arg, position, position if name == "GLOBAL" else None))
    return operations if operations and operations[-1][0] == "STOP" and operations[-1][2] + 1 == len(payload) else []


def _checkpoint_tensor_call(operations: list[tuple[str, Any, int, int | None]], index: int) -> bool:
    window = operations[index : index + 64]
    if len(window) < 8 or window[1][0] != "MARK":
        return False
    reductions = [i for i, op in enumerate(window) if op[0] == "REDUCE"]
    if len(reductions) < 2:
        return False
    first, second = reductions[:2]
    if second != first + 2 or first < 2:
        return False
    prefix = window[2 : first - 2]
    allowed = {
        "MARK",
        "BINUNICODE",
        "SHORT_BINUNICODE",
        "GLOBAL",
        "BININT",
        "BININT1",
        "BININT2",
        "TUPLE",
        "TUPLE1",
        "TUPLE2",
        "TUPLE3",
        "EMPTY_TUPLE",
        "BINPERSID",
        "NEWFALSE",
        "NEWTRUE",
    }
    return (
        window[first - 2][0:2] == ("GLOBAL", "collections OrderedDict")
        and window[first - 1][0] == "EMPTY_TUPLE"
        and window[first + 1][0] == "TUPLE"
        and sum(op[0] == "BINPERSID" for op in prefix) == 1
        and all(
            op[0] in allowed and (op[0] != "GLOBAL" or tuple(str(op[1]).split()) in _PYTORCH_STORAGE_GLOBALS)
            for op in prefix
        )
    )


def _checkpoint_tensor_positions(payload: bytes) -> frozenset[int]:
    """One replay per report. Every use, including memo reads, must agree."""
    if len(payload) > _SAFE_NUMPY_RECONSTRUCT_MAX_PAYLOAD_BYTES:
        return frozenset()
    deadline = _source_parser._DEADLINE.get()
    operations = _checkpoint_opcodes(payload)
    proven: dict[int, bool] = {}
    for index, (op, arg, _, definition) in enumerate(operations):
        if deadline is not None:
            _check_pytorch_zip_deadline(deadline)
        if op == "GLOBAL" and arg == "torch._utils _rebuild_tensor_v2" and definition is not None:
            proven[definition] = proven.get(definition, True) and _checkpoint_tensor_call(operations, index)
    return frozenset(position for position, ordinary in proven.items() if ordinary)


def _ordinary_checkpoint_positions(
    report: PickleReport, payload: bytes | None, safe_numpy: bool
) -> frozenset[tuple[int, str, str]]:
    if report.status != ScanStatus.COMPLETE or report.verdict == SafetyVerdict.MALICIOUS or type(payload) is not bytes:
        return frozenset()
    supported = _SOURCE_BACKED_FRAMEWORK_IDENTITY_REFERENCES | _CODECS_ENCODE_REFERENCES
    calls: dict[int, list[Mapping[str, object]]] = {}
    for item in _sequence(report.metadata.get("callable_invocations")):
        invocation = _mapping(item)
        position = _optional_int(invocation.get("global_position"))
        if position is not None:
            calls.setdefault(position, []).append(invocation)
    ownership: dict[str, bool] = {}
    safe: set[tuple[int, str, str]] = set()
    tensor_positions: frozenset[int] | None = None
    deadline = _source_parser._DEADLINE.get()
    for finding in report.findings:
        if deadline is not None:
            _check_pytorch_zip_deadline(deadline)
        if finding.rule_code != "NON_ALLOWLISTED_GLOBAL":
            continue
        module, name = str(finding.details.get("module", "")), str(finding.details.get("name", ""))
        reference = (module, name)
        position = _optional_int(finding.details.get("position"))
        if reference not in supported or position is None or position < 0:
            continue
        header = f"c{module}\n{name}\n".encode()
        if not payload.startswith(header, position):
            continue
        invocations = calls.get(position, [])
        if not invocations or any((item.get("module"), item.get("name")) != reference for item in invocations):
            continue
        if reference == ("_codecs", "encode"):
            trusted = safe_numpy and _interpreter_reference_is_trusted(module, name)
        else:
            if module not in ownership:
                ownership[module] = _distribution_owns_module(module)
            trusted = ownership[module] and all(
                import_only_reference_is_proven_trusted_for_pickle_invocation(module, name, item)
                for item in invocations
            )
        if not trusted:
            continue
        shape = [(item.get("opcode"), item.get("positional_arg_count")) for item in invocations]
        if reference in _NUMPY_RECONSTRUCT_REFERENCES | _NUMPY_DTYPE_REFERENCES:
            ordinary = safe_numpy
        elif reference == ("_codecs", "encode"):
            ordinary = all(item == ("REDUCE", 2) for item in shape)
        elif reference == ("torch._utils", "_rebuild_tensor_v2"):
            if tensor_positions is None:
                tensor_positions = _checkpoint_tensor_positions(payload)
            ordinary = position in tensor_positions and _collections_ordered_dict_binding_is_canonical()
        elif reference == ("torch", "device"):
            ordinary = all(item in {("REDUCE", 1), ("REDUCE", 2)} for item in shape)
        else:
            context = _source_class_context(f"{module}.{name}")
            ordinary = context is not None and (
                (all(item == ("REDUCE", 1) for item in shape) and _checkpoint_is_enum(f"{module}.{name}"))
                or (
                    not context.class_node.bases
                    and shape == [("NEWOBJ", 0), ("BUILD", None)]
                    and invocations[1].get("build_uses_slot_state") is False
                )
            )
        if ordinary:
            safe.add((position, module, name))
    return frozenset(safe)


def _checkpoint_is_enum(target: str, depth: int = 0) -> bool:
    if target == "enum.Enum":
        return _runtime_module_attribute_without_hooks("enum", "Enum") is Enum
    if depth >= 4 or (context := _source_class_context(target)) is None:
        return False
    return any(
        resolved is not None and _checkpoint_is_enum(resolved, depth + 1)
        for base in context.scope.base_targets(context.class_node)
        if (resolved := _resolve_class_target(base)) not in {"str", "builtins.str"}
    )


def _proven_trusted_invocation_global_positions(callable_invocations: object) -> frozenset[int]:
    grouped: dict[int, list[Mapping[str, object]]] = {}
    for raw_invocation in _sequence(callable_invocations):
        invocation = _mapping(raw_invocation)
        position = _optional_int(invocation.get("global_position"))
        module = str(invocation.get("module", ""))
        name = str(invocation.get("name", ""))
        if position is None or not module or not name:
            continue
        if not _source_backed_framework_identity_requires_contextual_invocation(module, name):
            continue
        grouped.setdefault(position, []).append(invocation)
    trusted_positions: list[int] = []
    for position, invocations in grouped.items():
        if all(
            module_is_loaded_without_import_hooks(str(invocation.get("module", "")))
            and import_only_reference_is_proven_trusted_for_pickle_invocation(
                str(invocation.get("module", "")),
                str(invocation.get("name", "")),
                invocation,
            )
            for invocation in invocations
        ):
            trusted_positions.append(position)
            if len(trusted_positions) >= _MAX_INERT_INITIALIZATION_MODULES:
                break
    return frozenset(trusted_positions)


def _allowlisted_import_requires_origin_finding(module: str, name: str) -> bool:
    return import_only_module_requires_origin_review(
        module,
        name,
    ) or _noncanonical_pytorch_storage_like_reference(module, name)


def _noncanonical_pytorch_storage_like_reference(module: str, name: str) -> bool:
    return (
        module in {"torch", "torch.storage"}
        and name.endswith("Storage")
        and (module, name) not in _PYTORCH_STORAGE_GLOBALS
    )


def _proven_trusted_import_references(report: PickleReport) -> frozenset[tuple[str, str]]:
    references: list[tuple[str, str]] = []
    for finding in report.findings:
        if finding.rule_code != "NON_ALLOWLISTED_GLOBAL":
            continue
        module = str(finding.details.get("module", ""))
        name = str(finding.details.get("name", ""))
        if not module or not name or not import_only_reference_is_proven_trusted(module, name):
            continue
        references.append((module, name))
        if len(references) >= _MAX_INERT_INITIALIZATION_MODULES:
            break
    return frozenset(references)


def _without_proven_safe_import_findings(report: PickleReport, proofs: _ImportProofs) -> PickleReport:
    findings = tuple(
        finding
        for finding in report.findings
        if finding.rule_code != "NON_ALLOWLISTED_GLOBAL"
        or not _non_allowlisted_import_finding_is_proven_safe(finding, proofs)
    )
    if len(findings) == len(report.findings):
        return report
    verdict = report.verdict
    if verdict == SafetyVerdict.SUSPICIOUS and not findings:
        verdict = _verdict_for_findings(report.status, findings)
    return replace(
        report,
        verdict=verdict,
        findings=findings,
        private_metadata={},
    )


def _non_allowlisted_import_finding_is_proven_safe(finding: Finding, proofs: _ImportProofs) -> bool:
    module = str(finding.details.get("module", ""))
    name = str(finding.details.get("name", ""))
    raw_position = finding.details.get("position")
    position = raw_position if type(raw_position) is int else None
    reference = (module, name)
    invoked = position is not None and (finding.details.get("invoked") is True or position in proofs.invoked_positions)
    requires_initialization_proof = _source_backed_import_requires_initialization_proof(
        reference,
        suppress_safe_numpy_reconstruct=proofs.safe_numpy_reconstruct,
    )
    # Observe the loaded module even when a nested finding lacks an outer pickle position.
    safe_import_only = not invoked and (
        not requires_initialization_proof
        or module in proofs.inert_modules
        or module_is_loaded_without_import_hooks(module)
    )
    if position is None:
        return False
    if position in proofs.trusted_invocation_positions and module in proofs.load_safe_modules:
        return True
    if not invoked and module in proofs.inert_modules:
        return name.partition(".")[0] != "__annotations__" or module_annotation_lookup_is_inert(module)
    if reference not in proofs.trusted_references or (invoked and requires_initialization_proof):
        return False
    return (
        safe_import_only
        or position in proofs.reconstruction_positions
        or (
            position in proofs.analyzed_positions
            and not _source_backed_framework_identity_requires_contextual_invocation(module, name)
            and (reference not in _SOURCE_BACKED_FRAMEWORK_IDENTITY_REFERENCES or module in proofs.load_safe_modules)
        )
    )


def _invocation_load_safe_modules(
    callable_invocations: object,
    invoked_global_positions: frozenset[int],
) -> frozenset[str]:
    modules: set[str] = set()
    for raw_invocation in _sequence(callable_invocations):
        invocation = _mapping(raw_invocation)
        position = _optional_int(invocation.get("global_position"))
        module = str(invocation.get("module", ""))
        if (
            position is not None
            and position in invoked_global_positions
            and module
            and import_only_module_load_is_proven_safe_for_invocation(module)
        ):
            modules.add(module)
            if len(modules) >= _MAX_INERT_INITIALIZATION_MODULES:
                break
    return frozenset(modules)


def _classify_invocation_positions(callable_invocations: object) -> tuple[frozenset[int], frozenset[int]]:
    """Return all invoked positions and those used only for trusted reconstruction."""
    invoked: set[int] = set()
    named: set[int] = set()
    invalid_reductions: set[int] = set()
    invalid_reconstructions: set[int] = set()
    for raw_invocation in _sequence(callable_invocations):
        invocation = _mapping(raw_invocation)
        position = _optional_int(invocation.get("global_position"))
        if position is None:
            continue
        invoked.add(position)
        opcode = str(invocation.get("opcode", ""))
        module = str(invocation.get("module", ""))
        name = str(invocation.get("name", ""))
        reference = (module, name) if module and name else None
        if reference:
            named.add(position)
        if opcode != "REDUCE" or (reference and reference not in _TRUSTED_REDUCE_WITHOUT_SOURCE_ANALYSIS_REFERENCES):
            invalid_reductions.add(position)
        if opcode not in _TRUSTED_REFERENCE_RECONSTRUCTION_OPCODES or (
            reference and reference not in _TRUSTED_RECONSTRUCTION_WITHOUT_SOURCE_ANALYSIS_REFERENCES
        ):
            invalid_reconstructions.add(position)
    # At least one named reference is required, and one policy must cover the entire group.
    return frozenset(invoked), frozenset(named - (invalid_reductions & invalid_reconstructions))


def _call_graph_finding_is_safe_numpy_reconstruction_noise(
    finding: CallGraphFinding,
    *,
    suppress_safe_numpy_reconstruct: bool,
) -> bool:
    return (
        suppress_safe_numpy_reconstruct
        and (finding.module, finding.name) in _NUMPY_RECONSTRUCT_REFERENCES
        and import_only_reference_is_proven_trusted(finding.module, finding.name)
        and finding.sink == "builtins.__import__"
        and finding.invocation_opcode in {None, "BUILD", "REDUCE"}
        and (
            not finding.call_path
            or finding.call_path[0]
            in {
                "numpy._core.multiarray.__getattr__",
                "numpy.core.multiarray.__getattr__",
            }
        )
    )


def _pickle_payload_has_only_safe_numpy_ndarray_reconstruction(payload: bytes | None) -> bool:
    if not payload:
        return False
    if len(payload) > _SAFE_NUMPY_RECONSTRUCT_MAX_PAYLOAD_BYTES:
        return False

    remaining = [_SAFE_NUMPY_RECONSTRUCT_MAX_OPCODES]
    keys_budget = _ProofKeys(_source_parser._DEADLINE.get())
    saw_numpy_reconstruct = False
    stack: list[object] = []
    memo: dict[int, object] = {}

    def pop_value() -> object:
        return stack.pop() if stack else _ABSTRACT_UNKNOWN

    def pop_marked_items() -> list[object] | None:
        items: list[object] = []
        while stack:
            item = stack.pop()
            if item is _ABSTRACT_MARK:
                return list(reversed(items))
            items.append(item)
        return None

    try:
        # A bytes subclass can preserve its own slicing behavior through scan_bytes.
        stream = io.BytesIO(payload) if type(payload) is bytes else None
        offset = 0
        opcodes_left = [_SAFE_NUMPY_RECONSTRUCT_MAX_OPCODES]
        # Only the memo carries over; all streams share a replay budget.
        while (stream.tell() if stream is not None else offset) < len(payload):
            stack = []
            protocol = 0
            for opcode, arg, position in _framework_replay_ops(
                stream if stream is not None else payload[offset:],
                limit=opcodes_left[0],
                remaining=opcodes_left,
                deadline=keys_budget.deadline,
            ):
                opcode_name = opcode.name
                if opcode_name in {"EXT1", "EXT2", "EXT4", "NEXT_BUFFER", "READONLY_BUFFER"}:
                    return False
                if opcode_name == "PROTO":
                    protocol = int(arg) if isinstance(arg, int) else 3
                    continue
                if opcode_name == "FRAME":
                    continue
                if opcode_name == "STOP":
                    if position is None:
                        return False
                    if stream is None:
                        offset += position + 1
                    break
                if opcode_name == "MARK":
                    stack.append(_ABSTRACT_MARK)
                elif opcode_name == "GLOBAL":
                    module, name = _pickle_global_arg_parts(arg)
                    stack.append(
                        _AbstractGlobal(*_proof_global(module, name, protocol))
                        if module and name
                        else _ABSTRACT_UNKNOWN
                    )
                elif opcode_name == "STACK_GLOBAL":
                    stack_name = pop_value()
                    stack_module = pop_value()
                    stack.append(
                        _AbstractGlobal(stack_module, stack_name)
                        if isinstance(stack_module, str) and isinstance(stack_name, str)
                        else _ABSTRACT_UNKNOWN
                    )
                elif opcode_name in _PROTO0_1_LITERAL_OPCODES:
                    stack.append(str(arg))
                elif opcode_name in _PICKLE_BINARY_BYTE_LITERAL_OPCODES:
                    stack.append(_AbstractValue.BYTES)
                elif opcode_name in _PICKLE_NUMBER_OPCODES:
                    stack.append(arg)
                elif opcode_name == "NONE":
                    stack.append(None)
                elif opcode_name in {"NEWTRUE", "NEWFALSE"}:
                    stack.append(opcode_name == "NEWTRUE")
                elif opcode_name == "EMPTY_TUPLE":
                    stack.append(())
                elif opcode_name == "EMPTY_LIST":
                    stack.append([])
                elif opcode_name == "EMPTY_DICT":
                    stack.append(_ProofDictionary())
                elif opcode_name in {"LIST", "DICT", "TUPLE"}:
                    items = pop_marked_items()
                    if items is None:
                        stack.append(_ABSTRACT_UNKNOWN)
                    elif opcode_name == "DICT":
                        stack.append(_abstract_dict_from_items(items, keys_budget))
                    else:
                        stack.append(tuple(items) if opcode_name == "TUPLE" else items)
                elif opcode_name in {"TUPLE1", "TUPLE2", "TUPLE3"}:
                    tuple_size = int(opcode_name[-1])
                    if len(stack) < tuple_size:
                        stack.append(_ABSTRACT_UNKNOWN)
                        continue
                    items = stack[-tuple_size:]
                    del stack[-tuple_size:]
                    stack.append(tuple(items))
                elif opcode_name in {"APPEND", "APPENDS"}:
                    items = [pop_value()] if opcode_name == "APPEND" else pop_marked_items()
                    if items is not None and stack and isinstance(stack[-1], list):
                        stack[-1].extend(items)
                    else:
                        stack.append(_ABSTRACT_UNKNOWN)
                elif opcode_name == "SETITEM":
                    value = pop_value()
                    key = pop_value()
                    if stack and isinstance(stack[-1], dict):
                        keys_budget.check(key, target=stack[-1])
                        stack[-1][key] = value
                    else:
                        stack.append(_ABSTRACT_UNKNOWN)
                elif opcode_name == "SETITEMS":
                    items = pop_marked_items()
                    if items is not None and stack and isinstance(stack[-1], dict):
                        _abstract_dict_from_items(items, keys_budget, target=stack[-1])
                    else:
                        stack.append(_ABSTRACT_UNKNOWN)
                elif opcode_name in {"BINPUT", "LONG_BINPUT", "PUT", "MEMOIZE"}:
                    key = len(memo) if opcode_name == "MEMOIZE" else _proof_memo_index(arg)
                    if not stack:
                        return False
                    memo[key] = stack[-1]
                elif opcode_name in {"BINGET", "LONG_BINGET", "GET"}:
                    key = _proof_memo_index(arg)
                    if key not in memo:
                        return False
                    stack.append(memo[key])
                elif opcode_name == "REDUCE":
                    args = pop_value()
                    function = pop_value()
                    if _abstract_global_is(function, _CODECS_ENCODE_REFERENCES):
                        if not _codecs_encode_args_are_safe(args):
                            return False
                        stack.append(_AbstractValue.BYTES)
                    elif _abstract_global_is(function, _NUMPY_DTYPE_REFERENCES):
                        if not _numpy_dtype_reduce_args_are_safe(args):
                            return False
                        stack.append(_AbstractValue.NUMPY_DTYPE)
                    elif _abstract_global_is(function, _NUMPY_RECONSTRUCT_REFERENCES):
                        if not _numpy_reconstruct_args_are_safe(args, remaining):
                            return False
                        saw_numpy_reconstruct = True
                        stack.append(_AbstractValue.NUMPY_ARRAY_SEED)
                    else:
                        stack.append(_AbstractCallResult(function, args))
                elif opcode_name == "BUILD":
                    state = pop_value()
                    obj = pop_value()
                    if obj is _AbstractValue.NUMPY_ARRAY_SEED:
                        if not _numpy_ndarray_build_state_is_safe(state, remaining):
                            return False
                        obj = _AbstractValue.NUMPY_ARRAY
                    elif obj is _AbstractValue.NUMPY_DTYPE and not _abstract_value_is_inert(state, remaining):
                        return False
                    stack.append(obj)
                elif opcode_name == "POP":
                    if stack:
                        stack.pop()
                elif opcode_name == "POP_MARK":
                    pop_marked_items()
                elif opcode_name == "DUP":
                    stack.append(stack[-1] if stack else _ABSTRACT_UNKNOWN)
                else:
                    stack.append(_ABSTRACT_UNKNOWN)
            else:
                return False
    except Exception:
        return False

    return saw_numpy_reconstruct


def _pickle_global_arg_parts(arg: object) -> tuple[str, str]:
    if isinstance(arg, str):
        parts = arg.replace("\n", " ").split()
        if len(parts) == 2:
            return parts[0], parts[1]
    return "", ""


def _abstract_global_is(value: object, references: frozenset[tuple[str, str]]) -> bool:
    return (
        isinstance(value, _AbstractGlobal)
        and len(value.module) <= _PROOF_MAX_KEY_LENGTH
        and len(value.name) <= _PROOF_MAX_KEY_LENGTH
        and (value.module, value.name) in references
    )


def _proof_memo_index(value: Any) -> int:
    # LONG_BINPUT/LONG_BINGET use unsigned 32-bit indices. Apply the same
    # bound to textual indices before hashing them in any replay table.
    if not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
        raise ValueError("Framework proof requires a bounded memo index")
    # pickletools decodes decimal 00/01 as booleans. For PUT/GET only,
    # CPython treats these as slots 0/1. INT values must stay booleans.
    return int(value)


_SYMBOLIC_BUILTIN_KEYS = ("int", "str", "bool", "bytes", "float", "tuple", "list")


def _proof_global(module: str, name: str, protocol: int) -> tuple[str, str]:
    if module == "__builtin__" and protocol < 3:
        canonical = "int" if name == "long" else "str" if name == "unicode" else name
        if canonical in _SYMBOLIC_BUILTIN_KEYS:
            return "builtins", canonical
    return module, name


def _validate_proof_key(key: object, *, text_only: bool = False) -> None:
    # Hashing or comparing composite keys can expand a shared graph exponentially.
    if type(key) is str and len(key) <= _PROOF_MAX_KEY_LENGTH:
        return
    if not text_only and (
        key is None
        or (
            isinstance(key, (_PickleGlobalRef, _AbstractGlobal))
            and key.module == "builtins"
            and key.name in _SYMBOLIC_BUILTIN_KEYS
        )
        or key is _AbstractValue.BYTES
        or type(key) in (bool, float)
        or (type(key) is int and key.bit_length() <= 256)
        or (type(key) is bytes and len(key) <= _PROOF_MAX_KEY_LENGTH)
    ):
        return
    if not text_only and type(key) is tuple:
        # Tuple hashing/equality revisit shared children. Charge every edge
        # before hashing, even when the object identity was already seen.
        remaining_nodes, remaining_chars = 64, _PROOF_MAX_KEY_LENGTH
        pending: list[object] = [key]
        while pending:
            item = pending.pop()
            if type(item) is tuple:
                remaining_nodes -= len(item)
                if remaining_nodes < 0:
                    raise ValueError("Expanded tuple key exceeds framework proof budget")
                pending.extend(item)
            else:
                _validate_proof_key(item)
                if isinstance(item, (str, bytes)):
                    remaining_chars -= len(item)
                    if remaining_chars < 0:
                        raise ValueError("Expanded tuple key exceeds framework proof budget")
        return
    raise ValueError("Framework proof requires bounded scalar or tuple dictionary keys")


@dataclass
class _ProofKeys:
    """Bound the number of distinct colliding numeric and composite keys per destination."""

    deadline: float | None = None
    buckets: dict[int, set[object]] = field(default_factory=dict)

    def check_time(self) -> None:
        if self.deadline is not None:
            _check_pytorch_zip_deadline(self.deadline)

    def check(self, key: object, *, target: object = None, text_only: bool = False) -> None:
        self.check_time()
        _validate_proof_key(key, text_only=text_only)
        if type(key) in (tuple, int, float):
            buckets = (
                target.key_hashes if isinstance(target, (_ProofDictionary, _PytorchOrderedDictState)) else self.buckets
            )
            bucket = buckets.setdefault(hash(key), set())
            if len(bucket) >= 16 and key not in bucket:
                raise ValueError("Too many colliding framework proof keys")
            bucket.add(key)


def _abstract_dict_from_items(
    items: list[object], keys_budget: _ProofKeys | None = None, *, target: dict[object, object] | None = None
) -> dict[object, object]:
    keys_budget = keys_budget or _ProofKeys()
    result = target if target is not None else _ProofDictionary()
    for index in range(0, len(items) - 1, 2):
        key = items[index]
        keys_budget.check(key, target=result)
        result[key] = items[index + 1]
    return result


def _codecs_encode_args_are_safe(args: object) -> bool:
    return (
        isinstance(args, tuple)
        and len(args) == 2
        and isinstance(args[0], str)
        and isinstance(args[1], str)
        and args[1] in ("latin1", "latin-1")
    )


def _numpy_dtype_reduce_args_are_safe(args: object) -> bool:
    return (
        isinstance(args, tuple)
        and len(args) == 3
        and isinstance(args[0], str)
        and isinstance(args[1], bool)
        and isinstance(args[2], bool)
    )


def _numpy_reconstruct_args_are_safe(args: object, remaining: list[int]) -> bool:
    return (
        isinstance(args, tuple)
        and len(args) == 3
        and _abstract_global_is(args[0], _NUMPY_NDARRAY_REFERENCES)
        and _abstract_int_tuple_is_safe(args[1], remaining)
        and (isinstance(args[2], (str, bytes, bytearray)) or args[2] is _AbstractValue.BYTES)
    )


def _numpy_ndarray_build_state_is_safe(state: object, remaining: list[int]) -> bool:
    return (
        isinstance(state, tuple)
        and len(state) == 5
        and isinstance(state[0], int)
        and not isinstance(state[0], bool)
        and _abstract_int_tuple_is_safe(state[1], remaining)
        and state[2] is _AbstractValue.NUMPY_DTYPE
        and isinstance(state[3], bool)
        and _abstract_value_is_inert(state[4], remaining)
    )


def _abstract_int_tuple_is_safe(value: object, remaining: list[int]) -> bool:
    if not isinstance(value, tuple):
        return False
    remaining[0] -= len(value)
    return remaining[0] >= 0 and all(isinstance(item, int) and not isinstance(item, bool) for item in value)


def _abstract_nonnegative_int_tuple(value: object) -> bool:
    return (
        isinstance(value, tuple)
        and len(value) <= _PYTORCH_STORAGE_TRUST_MAX_TUPLE_WIDTH
        and all(
            isinstance(item, int)
            and not isinstance(item, bool)
            and 0 <= item <= _PYTORCH_STORAGE_TRUST_MAX_TENSOR_INDEX
            for item in value
        )
    )


def _pytorch_storage_ref_has_zip_size_proof(storage: _PytorchStorageRef) -> bool:
    return _is_ascii_decimal_digits(storage.key) and storage.location == "cpu" and storage.item_size is not None


def _pytorch_tensor_view_fits_storage(
    storage: _PytorchStorageRef,
    offset: int,
    size: tuple[int, ...],
    stride: tuple[int, ...],
) -> bool:
    if any(dim == 0 for dim in size):
        return offset <= storage.element_count
    max_index = offset + sum((dim - 1) * item_stride for dim, item_stride in zip(size, stride, strict=True))
    return max_index < storage.element_count


def _abstract_value_is_inert(value: object, remaining: list[int]) -> bool:
    # Memoized objects can mutate between BUILDs. Only reuse results within this walk.
    checked: dict[int, bool] = {}

    def visit(node: object) -> bool:
        remaining[0] -= 1
        if remaining[0] < 0:
            return False
        if isinstance(node, _AbstractValue):
            return node in (_AbstractValue.BYTES, _AbstractValue.NUMPY_DTYPE, _AbstractValue.NUMPY_ARRAY)
        if node is None or isinstance(node, (str, bytes, bytearray, int, float, bool)):
            return True
        identity = id(node)
        if identity in checked:
            return checked[identity]
        checked[identity] = False  # An unfinished visit denotes a cycle.
        if isinstance(node, (tuple, list)):
            checked[identity] = all(visit(item) for item in node)
        elif isinstance(node, dict):
            checked[identity] = all(visit(key) and visit(item) for key, item in node.items())
        return checked[identity]

    return visit(value)


def _call_graph_enrichment_error_details(analysis: str, error: Exception) -> dict[str, Any]:
    """Build error details, surfacing which snapshot gate failed when one is known."""
    details: dict[str, Any] = {"analysis": analysis, "analysis_incomplete": True}
    if isinstance(error, _CallGraphAnalysisLimitError):
        stability_reason = error.stability_reason
        if isinstance(stability_reason, str) and stability_reason:
            details["source_stability_reason"] = stability_reason
        if error.stability_details is not None:
            details["source_stability_details"] = error.stability_details
    return details


def _with_incomplete_analysis(
    report: PickleReport,
    *,
    errors: tuple[ScanError, ...] = (),
    notices: tuple[Notice, ...] = (),
) -> PickleReport:
    """Downgrade clean reports without losing security findings or prior errors."""
    return replace(
        report,
        status=ScanStatus.INCONCLUSIVE if report.status == ScanStatus.COMPLETE else report.status,
        verdict=SafetyVerdict.UNKNOWN if report.verdict == SafetyVerdict.CLEAN else report.verdict,
        notices=report.notices + notices,
        errors=report.errors + errors,
        metadata={**report.metadata, "analysis_incomplete": True},
    )


def _with_call_graph_enrichment_errors(
    report: PickleReport,
    enrichment_errors: tuple[tuple[str, Exception], ...],
) -> PickleReport:
    errors = tuple(
        ScanError(
            message=f"Python call-graph analysis could not complete: {error!s}",
            category="call_graph_analysis_error",
            location=report.source,
            exception_type=type(error).__name__,
            details=_call_graph_enrichment_error_details(analysis, error),
        )
        for analysis, error in enrichment_errors
    )
    return _with_incomplete_analysis(report, errors=errors)


def _with_call_graph_source_fingerprint_metadata(
    report: PickleReport,
    source_fingerprints: Mapping[str, Any] | None,
) -> PickleReport:
    if source_fingerprints is None:
        return report
    private_metadata = dict(report.private_metadata)
    private_metadata[_CALL_GRAPH_SOURCE_FINGERPRINTS_KEY] = dict(source_fingerprints)
    return replace(report, private_metadata=private_metadata)


def _with_unanalyzed_call_graph_notices(
    report: PickleReport,
    references: tuple[UnanalyzedCallGraphReference, ...],
) -> PickleReport:
    # Only direct critical calls cover references that could not be inspected.
    covered_names: set[tuple[str, str]] = set()
    covered_imports: set[str] = set()
    for finding in report.findings:
        if finding.severity != Severity.CRITICAL or finding.rule_code != "DANGEROUS_CALL":
            continue
        module = finding.details.get("module")
        name = finding.details.get("name")
        if isinstance(module, str) and isinstance(name, str):
            covered_names.add((module, name))
        imported = finding.details.get("import_reference")
        if isinstance(imported, str):
            covered_imports.add(imported)

    notices = tuple(
        Notice(
            message="Python call-graph analysis could not inspect invoked callable source",
            location=report.source,
            code="call_graph_source_unavailable",
            details={
                "module": reference.module,
                "name": reference.name,
                "import_reference": reference.import_reference,
                "reason": reference.reason,
                "analysis_incomplete": True,
                "complete_before_source_check": (
                    report.status == ScanStatus.COMPLETE and not report.metadata.get("analysis_incomplete")
                ),
            },
        )
        for reference in references
        if (reference.module, reference.name) not in covered_names and reference.import_reference not in covered_imports
    )
    return _with_incomplete_analysis(report, notices=notices) if notices else report


def _finding_from_native_dict(raw_finding: Mapping[str, Any]) -> Finding:
    message = str(raw_finding["message"])
    rule_code = _optional_str(raw_finding.get("rule_code"))
    details = dict(_mapping(raw_finding.get("details", {})))
    if rule_code == "POST_BUDGET_GLOBAL":
        # Older consumers merge by message and location across independent member
        # scans. Distinguish references without echoing untrusted names into text.
        inner = details
        while "nested_details" in inner:
            inner = inner["nested_details"]
        reference = hashlib.sha256(f"{len(inner['module'])}:{inner['reduce_proximate']}:".encode())
        reference.update(inner["module"].encode())
        reference.update(inner["name"].encode())
        message += f" (reference {reference.hexdigest()[:32]})"
    return Finding(
        message=message,
        severity=Severity(str(raw_finding["severity"])),
        location=_optional_str(raw_finding.get("location")),
        rule_code=rule_code,
        details=details,
        why=_optional_str(raw_finding.get("why")),
    )


def _notice_from_native_dict(raw_notice: Mapping[str, Any]) -> Notice:
    return Notice(
        message=str(raw_notice["message"]),
        severity=Severity(str(raw_notice.get("severity", Severity.INFO.value))),
        location=_optional_str(raw_notice.get("location")),
        code=_optional_str(raw_notice.get("code")),
        details=dict(_mapping(raw_notice.get("details", {}))),
    )


def _error_from_native_dict(raw_error: Mapping[str, Any]) -> ScanError:
    return ScanError(
        message=str(raw_error["message"]),
        category=str(raw_error["category"]),
        location=_optional_str(raw_error.get("location")),
        exception_type=_optional_str(raw_error.get("exception_type")),
        details=dict(_mapping(raw_error.get("details", {}))),
    )


def _mapping(value: object) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    raise TypeError(f"expected mapping, got {type(value).__name__}")


def _sequence(value: object) -> tuple[object, ...]:
    if value is None:
        return ()
    if isinstance(value, tuple):
        return value
    if isinstance(value, list):
        return tuple(value)
    raise TypeError(f"expected sequence, got {type(value).__name__}")


def _optional_str(value: object) -> str | None:
    if value is None:
        return None
    return str(value)


def _optional_int(value: object) -> int | None:
    if value is None:
        return None
    if type(value) is int:
        return value
    raise TypeError(f"expected int or None, got {type(value).__name__}")


def _optional_bool(value: object) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    raise TypeError(f"expected bool or None, got {type(value).__name__}")


def _normalize_stream_size(size: int | None) -> int | None:
    if size is None or size < 0:
        return None
    return size


def _stream_is_seekable(stream: BinaryIO) -> bool:
    try:
        return bool(stream.seekable())
    except (AttributeError, OSError, ValueError):
        return False


def _read_stream_payload(
    stream: BinaryIO, size: int | None, *, limit: int, spool_limit: int, deadline: float = math.inf
) -> tuple[bytes, ScanStatus | None]:
    """None means time expired before the boundary was verified, not a byte cap."""
    with tempfile.SpooledTemporaryFile(max_size=spool_limit, mode="w+b") as spool:
        remaining = limit if size is None else min(size, limit)
        # A size provider can depend on state released by read().
        capped = size is not None and size > limit
        while remaining > 0:
            chunk = stream.read(min(_RUST_STREAM_READ_CHUNK_SIZE, remaining))
            if not chunk:
                spool.seek(0)
                return spool.read(), ScanStatus.ERROR if size is not None else ScanStatus.COMPLETE
            spool.write(chunk)
            remaining -= len(chunk)
            if time.monotonic() >= deadline:
                spool.seek(0)
                return spool.read(), None

        if time.monotonic() >= deadline:
            spool.seek(0)
            return spool.read(), None
        elif remaining < 0:
            # The reader returned excess bytes. Keep the evidence without another read.
            truncated = True
        elif size is None:
            truncated = not _stream_is_seekable(stream) or bool(stream.read(1))
        else:
            truncated = capped or _known_stream_has_uncovered_data(stream)
        spool.seek(0)
        return spool.read(), ScanStatus.INCONCLUSIVE if truncated else ScanStatus.COMPLETE


def _known_stream_has_uncovered_data(stream: BinaryIO) -> bool:
    if not _stream_is_seekable(stream):
        return not at_deflate_end(stream)
    try:
        position = stream.tell()
    except (AttributeError, OSError, ValueError):
        return True

    try:
        trailing_data = bool(stream.read(1))
    except Exception:
        with suppress(AttributeError, OSError, ValueError):
            stream.seek(position)
        return True
    if not trailing_data:
        return False
    with suppress(AttributeError, OSError, ValueError):
        stream.seek(position)
    return True


def _append_untrusted_import_findings(report: PickleReport, additional_findings: list[Finding]) -> PickleReport:
    """Append untrusted import evidence without losing an existing malicious verdict."""
    if not additional_findings:
        return report
    return replace(
        report,
        verdict=SafetyVerdict.MALICIOUS if report.verdict == SafetyVerdict.MALICIOUS else SafetyVerdict.SUSPICIOUS,
        findings=(*report.findings, *additional_findings),
        private_metadata={},
    )
