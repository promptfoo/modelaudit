"""Scanner for TensorFlow MetaGraph (`.meta`) checkpoint graph definitions."""

from __future__ import annotations

import os
import re
import unicodedata
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any, ClassVar

from modelaudit.config.explanations import get_tf_op_explanation
from modelaudit.core_results import mark_operational_scan_error
from modelaudit.detectors.suspicious_symbols import SUSPICIOUS_OPS, TENSORFLOW_DANGEROUS_OPS
from modelaudit.scanner_results import mark_inconclusive_scan_result
from modelaudit.utils.tensorflow_compat import has_tensorflow_protobuf_stubs

from ._evidence_redaction import (
    REDACTED_EVIDENCE_VALUE,
    REDACTION_LOOKAHEAD_CHARS,
    STANDALONE_SECRET_RE,
    is_sensitive_evidence_key,
    redact_evidence_string,
)
from ._tf_graph import COMMAND_RE, NETWORK_RE, collection_signals, iter_nodes, report_parse_limit
from .base import BaseScanner, IssueSeverity, ScanResult

# Discovery assumptions for `.meta` support:
# 1) TensorFlow MetaGraph artifacts are protobuf-encoded `MetaGraphDef` payloads
#    (`tensorflow/core/protobuf/meta_graph.proto`).
# 2) Parsing relies on vendored TensorFlow protobuf stubs (`modelaudit.protos`) so
#    a TensorFlow runtime install is not required.
# 3) High-severity string findings require executable op context to reduce
#    token-only false positives from inert metadata.
DISCOVERY_ASSUMPTIONS = [
    "TensorFlow .meta files are parsed as MetaGraphDef protobuf messages.",
    "Scanner uses vendored TensorFlow protobuf stubs and does not require TensorFlow runtime imports.",
    "High-severity command/network/path findings require executable op context.",
]

_MAX_PARSE_BYTES = 20 * 1024 * 1024
_MIN_PARSE_BYTES = 8
_MAX_GRAPH_NODES = 200_000
_MAX_FUNCTION_NODES = 100_000
_MAX_ATTR_VALUE_BYTES = 32 * 1024
_MAX_SIGNAL_EXAMPLES = 8

# Align dangerous operation severity with SavedModel scanner behavior.
# Save/Restore ops are common in benign checkpoints and are not direct
# code-execution primitives in MetaGraph context.
_EXCLUDE_GENERIC_DANGEROUS = {"DecodeRaw", "DecodeJpeg", "DecodePng", "SaveV2", "RestoreV2"}
_DANGEROUS_TF_OPS = {
    op: IssueSeverity.CRITICAL for op in TENSORFLOW_DANGEROUS_OPS if op not in _EXCLUDE_GENERIC_DANGEROUS
}

_EXECUTABLE_CONTEXT_OPS = frozenset(
    {
        "PyFunc",
        "PyFuncStateless",
        "PyCall",
        "EagerPyFunc",
        "StatefulPartitionedCall",
        "PartitionedCall",
        "ExecuteOp",
        "ShellExecute",
        "LoadLibrary",
        "LoadLibraryV2",
    }
)

_LIBRARY_OR_PATH_RE = re.compile(
    r"(?i)(?:\b[a-z]:\\[^\s\"']+|\.\.[/\\][^\s\"']+|(?:/[^\s\"']+){2,}|[^\s\"']+\.(?:dll|so|dylib)\b)"
)
_ENCODED_PAYLOAD_RE = re.compile(r"(?<![A-Za-z0-9+_-])[A-Za-z0-9+_-][A-Za-z0-9+/_-]{119,}={0,2}(?![A-Za-z0-9+/_=-])")
_URL_AUTHORITY_PREFIX_RE = re.compile(r"(?i)[a-z][a-z0-9+.-]*://[^\s\"'<>]*\Z")
_DECODE_HINT_RE = re.compile(r"(?i)(?:base64|b64decode|frombase64string|decode\(|eval\(|exec\()")
_BENIGN_CHECKPOINT_IO_OPS = frozenset({"SaveV2", "RestoreV2"})
_FUNCTION_ATTRIBUTE_SUFFIX = ".func.name"
_ESCAPED_EVIDENCE_ASCII_RE = re.compile(
    r"\\(?:"
    r"(?P<continuation>\r\n|\r|\n)|"
    r"(?P<mnemonic>[abfnrtv])(?=\Z|[^A-Za-z0-9_])|"
    r"u00(?P<unicode>[0-7][0-9A-Fa-f])|"
    r"U000000(?P<long_unicode>[0-7][0-9A-Fa-f])|"
    r"u\{0{0,4}(?P<braced_unicode>[2-7][0-9A-Fa-f])\}|"
    r"N\{(?P<named_unicode>[A-Za-z0-9 -]{1,64})\}|"
    r"x(?P<hex>[2-7][0-9A-Fa-f])|"
    r"(?P<octal>[0-7]{1,3})|"
    r"(?P<literal>[\\/:=?&#@])"
    r")"
)
_UNRESOLVED_ESCAPED_EVIDENCE_RE = re.compile(r"\\(?:u(?:[0-9A-Fa-f]|\{)|U[0-9A-Fa-f]|N\{|x[0-9A-Fa-f]|[0-7])")
_WINDOWS_PATH_EVIDENCE_RE = re.compile(r"(?i)\A[a-z]:\\[^\r\n]*\Z")
_MAX_ESCAPED_EVIDENCE_DECODE_PASSES = 8
_MAX_ESCAPED_EVIDENCE_SEQUENCE_CHARS = 68
_PLAIN_EVIDENCE_IDENTIFIER_RE = re.compile(r"\A[a-z][a-z0-9_-]{0,63}\Z")
_SENSITIVE_IDENTIFIER_HINT_RE = re.compile(
    r"(?i)(?:access|api|auth|cookie|credential|key|pass|private|secret|session|signature|token)"
)


def _normalize_metagraph_evidence_escapes(text: str) -> str:
    """Expose bounded printable-ASCII escapes before evidence redaction."""

    def decode_escape(match: re.Match[str]) -> str:
        if match.group("continuation") is not None:
            return ""
        if match.group("mnemonic") is not None:
            return " "
        if match.group("unicode") is not None:
            decoded = chr(int(match.group("unicode"), 16))
        elif match.group("long_unicode") is not None:
            decoded = chr(int(match.group("long_unicode"), 16))
        elif match.group("braced_unicode") is not None:
            decoded = chr(int(match.group("braced_unicode"), 16))
        elif match.group("named_unicode") is not None:
            try:
                decoded = unicodedata.lookup(match.group("named_unicode").upper())
            except KeyError:
                return match.group(0)
        elif match.group("hex") is not None:
            decoded = chr(int(match.group("hex"), 16))
        elif match.group("octal") is not None:
            decoded = chr(int(match.group("octal"), 8))
        else:
            literal = match.group("literal")
            assert literal is not None
            decoded = literal
        return decoded if decoded.isascii() and decoded.isprintable() else match.group(0)

    normalized = text
    for _ in range(_MAX_ESCAPED_EVIDENCE_DECODE_PASSES):
        next_value = _ESCAPED_EVIDENCE_ASCII_RE.sub(decode_escape, normalized)
        if next_value == normalized:
            return REDACTED_EVIDENCE_VALUE if _UNRESOLVED_ESCAPED_EVIDENCE_RE.search(normalized) else normalized
        normalized = next_value

    if _UNRESOLVED_ESCAPED_EVIDENCE_RE.search(normalized):
        return REDACTED_EVIDENCE_VALUE
    return normalized


def _is_plain_metagraph_evidence(text: str) -> bool:
    """Recognize small generated-style identifiers that cannot contain credentials."""

    def is_plain_identifier(identifier: str) -> bool:
        return bool(
            _PLAIN_EVIDENCE_IDENTIFIER_RE.fullmatch(identifier)
            and not _SENSITIVE_IDENTIFIER_HINT_RE.search(identifier)
            and not STANDALONE_SECRET_RE.search(identifier)
        )

    if is_plain_identifier(text):
        return True
    if text.startswith("node: "):
        return is_plain_identifier(text.removeprefix("node: "))
    if text.startswith("function: "):
        function_name, separator, node_name = text.removeprefix("function: ").partition(", node: ")
        return bool(separator and is_plain_identifier(function_name) and is_plain_identifier(node_name))
    return False


def _redact_encoded_payload_match(match: re.Match[str]) -> str:
    raw_value = match.group(0)
    url_prefix_match = _URL_AUTHORITY_PREFIX_RE.search(match.string[: match.start()])
    if url_prefix_match is not None:
        authority_prefix = url_prefix_match.group(0).partition("://")[2]
        authority_tail, separator, _path = raw_value.partition("/")
        if (
            separator
            and "/" not in authority_prefix
            and len(authority_tail) <= 63
            and _ENCODED_PAYLOAD_RE.fullmatch(authority_tail) is None
        ):
            trailing_separator = "/" if raw_value.endswith("/") else ""
            return f"{authority_tail}/{REDACTED_EVIDENCE_VALUE}{trailing_separator}"
    return REDACTED_EVIDENCE_VALUE


def _redact_metagraph_evidence(text: str, max_chars: int) -> str:
    """Redact stored MetaGraph evidence without changing detection input."""
    normalization_limit = max(0, max_chars) + (2 * REDACTION_LOOKAHEAD_CHARS) + _MAX_ESCAPED_EVIDENCE_SEQUENCE_CHARS
    source_text = text[:normalization_limit]
    normalized_text = _normalize_metagraph_evidence_escapes(source_text)
    if normalized_text == REDACTED_EVIDENCE_VALUE:
        return normalized_text
    if _is_plain_metagraph_evidence(normalized_text):
        return normalized_text[:max_chars]
    secret_redacted = redact_evidence_string(normalized_text, max_chars=max_chars + REDACTION_LOOKAHEAD_CHARS)
    payload_redacted = _ENCODED_PAYLOAD_RE.sub(_redact_encoded_payload_match, secret_redacted)
    if (
        normalized_text != source_text
        and payload_redacted == normalized_text
        and _WINDOWS_PATH_EVIDENCE_RE.fullmatch(source_text) is not None
    ):
        secret_redacted = redact_evidence_string(source_text, max_chars=max_chars + REDACTION_LOOKAHEAD_CHARS)
        payload_redacted = _ENCODED_PAYLOAD_RE.sub(_redact_encoded_payload_match, secret_redacted)
    if payload_redacted == f"{REDACTED_EVIDENCE_VALUE}...":
        return REDACTED_EVIDENCE_VALUE
    if len(payload_redacted) <= max_chars:
        return payload_redacted
    if max_chars <= 3:
        return payload_redacted[:max_chars]
    return f"{payload_redacted[: max_chars - 3]}..."


def _attribute_context_name(attr_name: str) -> str:
    """Strip generated function metadata suffixes for conservative key classification."""
    end = len(attr_name)
    suffix_length = len(_FUNCTION_ATTRIBUTE_SUFFIX)
    while attr_name.endswith(_FUNCTION_ATTRIBUTE_SUFFIX, 0, end):
        end -= suffix_length
    return attr_name[:end]


def _is_sensitive_metagraph_evidence_key(key: str) -> bool:
    """Classify bounded escaped key spellings before storing their values."""
    if is_sensitive_evidence_key(key):
        return True
    normalized_key = _normalize_metagraph_evidence_escapes(key)
    return normalized_key == REDACTED_EVIDENCE_VALUE or is_sensitive_evidence_key(normalized_key)


def _read_bounded(path: str, max_bytes: int) -> tuple[bytes, bool]:
    with open(path, "rb") as f:
        data = f.read(max_bytes + 1)
    return data[:max_bytes], len(data) > max_bytes


def _parse_metagraph(data: bytes) -> Any:
    # Import vendored protos module (sets up sys.path for tensorflow.* imports)
    # Order matters: modelaudit.protos must be imported first to set up sys.path
    import modelaudit.protos  # noqa: F401, I001

    from tensorflow.core.protobuf.meta_graph_pb2 import MetaGraphDef

    metagraph = MetaGraphDef()
    metagraph.ParseFromString(data)
    return metagraph


def _node_evidence(path: str, node: Any, function: str | None) -> tuple[str, str]:
    prefix = "" if function is None else f"function: {function or 'unknown_function'}, "
    suffix = _redact_metagraph_evidence(f"{prefix}node: {node.name}", 240)
    return f"{path} ({suffix})", _redact_metagraph_evidence(node.name, 200)


@dataclass(frozen=True)
class _AttrString:
    attr_name: str
    attr_value: str
    byte_length: int


def _graph_counts(graph: Any) -> dict[str, int]:
    functions = graph.graph_def.library.function
    return {
        "graph_node_count": len(graph.graph_def.node),
        "function_count": len(functions),
        "function_node_count": sum(len(function.node_def) for function in functions),
        "collection_count": len(graph.collection_def),
    }


def _invalid_structure(graph: Any, counts: dict[str, int]) -> str | None:
    if not counts["collection_count"]:
        if not graph.HasField("graph_def"):
            return "missing_graph_def"
        if not counts["graph_node_count"] and not counts["function_node_count"]:
            return "no_graph_nodes_functions_or_collections"
    if counts["graph_node_count"] > _MAX_GRAPH_NODES:
        return "graph_node_limit_exceeded"
    if counts["function_node_count"] > _MAX_FUNCTION_NODES:
        return "function_node_limit_exceeded"
    return None


def _raw_attr_strings(attrs: Any) -> Iterable[tuple[str, bytes]]:
    for name, attr in attrs.items():
        if attr.s:
            yield name, attr.s
        if attr.func.name:
            yield f"{name}{_FUNCTION_ATTRIBUTE_SUFFIX}", attr.func.name.encode("utf-8")
        for item in attr.list.s:
            yield name, item
        if attr.list.func:
            function_key = f"{name}{_FUNCTION_ATTRIBUTE_SUFFIX}"
            for function in attr.list.func:
                if function.name:
                    yield function_key, function.name.encode("utf-8")


def _extract_attr_strings(attrs: Any) -> Iterable[_AttrString]:
    for name, raw in _raw_attr_strings(attrs):
        value = raw[:_MAX_ATTR_VALUE_BYTES].decode("utf-8", errors="ignore").strip()
        if value or len(raw) > _MAX_ATTR_VALUE_BYTES:
            yield _AttrString(name, value, len(raw))


def _has_decode_hint(attributes: Iterable[_AttrString]) -> bool:
    return any(_DECODE_HINT_RE.search(attribute.attr_value.lower()) for attribute in attributes)


@dataclass(frozen=True)
class _Signal:
    category: str
    name: str
    message: str
    severity: IssueSeverity = IssueSeverity.WARNING
    details: dict[str, Any] = field(default_factory=dict)


def _attribute_signals(attribute: _AttrString, has_decode_hint: bool) -> Iterator[_Signal]:
    value = attribute.attr_value
    if _LIBRARY_OR_PATH_RE.search(value):
        yield _Signal(
            "dynamic_library_or_path",
            "MetaGraph External Reference Check",
            "External library/path reference found in executable TensorFlow op context",
        )
    command = bool(COMMAND_RE.search(value))
    network = bool(NETWORK_RE.search(value))
    if command or network:
        critical = command and (network or attribute.attr_name.endswith(_FUNCTION_ATTRIBUTE_SUFFIX))
        yield _Signal(
            "command_or_network",
            "MetaGraph Executable String Check",
            "Suspicious command/network string found in executable TensorFlow op attribute",
            IssueSeverity.CRITICAL if critical else IssueSeverity.WARNING,
            {"command_pattern": command, "network_pattern": network},
        )
    if has_decode_hint and _ENCODED_PAYLOAD_RE.search(value):
        yield _Signal(
            "encoded_payload",
            "MetaGraph Encoded Payload Check",
            "Encoded payload indicator found in executable TensorFlow op attribute",
        )


class TensorFlowMetaGraphScanner(BaseScanner):
    """Scanner for TensorFlow MetaGraph protobuf files (.meta)."""

    name = "tf_metagraph"
    description = "Scans TensorFlow .meta graph definitions for unsafe operations and executable payload indicators"
    supported_extensions: ClassVar[list[str]] = [".meta"]

    @classmethod
    def can_handle(cls, path: str) -> bool:
        if not os.path.isfile(path):
            return False
        if os.path.splitext(path)[1].lower() not in cls.supported_extensions:
            return False
        if not has_tensorflow_protobuf_stubs():
            return False

        try:
            file_size = os.path.getsize(path)
            if file_size < _MIN_PARSE_BYTES:
                return False
            if file_size > _MAX_PARSE_BYTES:
                return True

            content, truncated = _read_bounded(path, _MAX_PARSE_BYTES)
            if truncated:
                return False
            metagraph = _parse_metagraph(content)
        except OSError:
            return True
        except Exception:
            return False

        return _invalid_structure(metagraph, _graph_counts(metagraph)) is None

    @staticmethod
    def _finish_read_failure(result: ScanResult, path: str, error: OSError) -> ScanResult:
        mark_inconclusive_scan_result(result, "metagraph_read_failed")
        mark_operational_scan_error(result, "metagraph_read_failed")
        result.add_check(
            name="MetaGraph File Read",
            passed=False,
            message=f"Unable to read .meta file: {error}",
            severity=IssueSeverity.INFO,
            location=path,
            details={
                "exception": str(error),
                "exception_type": type(error).__name__,
                "analysis_incomplete": True,
                "scan_outcome_reason": "metagraph_read_failed",
                "operational_error_reason": "metagraph_read_failed",
            },
        )
        result.finish(success=False)
        return result

    def scan(self, path: str) -> ScanResult:
        result = self._run_preflight_checks(path, on_unreadable=self._finish_read_failure)
        if not result.success or result.has_errors:
            return result

        result.metadata["file_size"] = self.get_file_size(path)
        result.metadata["scan_byte_limit"] = _MAX_PARSE_BYTES
        result.metadata["max_graph_nodes"] = _MAX_GRAPH_NODES
        result.metadata["max_function_nodes"] = _MAX_FUNCTION_NODES
        result.metadata["discovery_assumptions"] = DISCOVERY_ASSUMPTIONS

        if not has_tensorflow_protobuf_stubs():
            result.add_check(
                name="TensorFlow Protobuf Availability",
                passed=False,
                message="TensorFlow protobuf stubs are unavailable; cannot parse .meta file",
                severity=IssueSeverity.WARNING,
                location=path,
                details={"path": path},
            )
            result.finish(success=False)
            return result

        try:
            content, truncated = _read_bounded(path, _MAX_PARSE_BYTES)
        except OSError as e:
            return self._finish_read_failure(result, path, e)

        result.bytes_scanned = len(content)
        result.metadata["scan_truncated"] = truncated

        if truncated:
            report_parse_limit(result, path, "MetaGraph", _MAX_PARSE_BYTES)
            return result

        try:
            metagraph = _parse_metagraph(content)
        except Exception as e:
            result.add_check(
                name="MetaGraph Protobuf Parsing",
                passed=False,
                message=f"Invalid or corrupt TensorFlow MetaGraph protobuf: {e}",
                severity=IssueSeverity.CRITICAL,
                location=path,
                details={"exception": str(e), "exception_type": type(e).__name__},
            )
            result.finish(success=False)
            return result

        counts = _graph_counts(metagraph)
        result.metadata.update(counts)
        if reason := _invalid_structure(metagraph, counts):
            result.add_check(
                name="MetaGraph Structural Validation",
                passed=False,
                message="MetaGraph structure failed strict validation",
                severity=IssueSeverity.INFO,
                location=path,
                details={
                    "reason": reason,
                    "graph_node_count": counts["graph_node_count"],
                    "function_node_count": counts["function_node_count"],
                    "collection_count": counts["collection_count"],
                },
            )
            result.finish(success=False)
            return result

        # Keep one bounded list per signal, so its presence also records the category.
        examples: dict[str, list[str]] = {
            "dynamic_library_or_path": [],
            "command_or_network": [],
            "encoded_payload": [],
        }

        for node, function in iter_nodes(metagraph.graph_def):
            if node.op in _BENIGN_CHECKPOINT_IO_OPS:
                continue
            evidence = None

            if node.op in _DANGEROUS_TF_OPS or node.op in SUSPICIOUS_OPS:
                evidence = _node_evidence(path, node, function)
                location, evidence_node_name = evidence
                label = "Dangerous" if node.op in _DANGEROUS_TF_OPS else "Suspicious"
                result.add_check(
                    name="TensorFlow MetaGraph Operation Security Check",
                    passed=False,
                    message=f"{label} TensorFlow operation: {node.op}",
                    severity=_DANGEROUS_TF_OPS.get(node.op, IssueSeverity.WARNING),
                    location=location,
                    details={"op_type": node.op, "node_name": evidence_node_name},
                    why=get_tf_op_explanation(node.op),
                )

            if node.op not in _EXECUTABLE_CONTEXT_OPS:
                continue

            # Hints apply to earlier payloads too. Revisit the protobuf instead of retaining every value.
            has_decode_hint = _has_decode_hint(_extract_attr_strings(node.attr))
            for attribute in _extract_attr_strings(node.attr):
                signals = list(_attribute_signals(attribute, has_decode_hint))
                oversized = attribute.byte_length > _MAX_ATTR_VALUE_BYTES
                if not signals and not oversized:
                    continue

                # Keep evidence rendering at scan depth. A helper frame can exhaust the
                # recursion budget in URL normalization and hide the entire signal.
                if evidence is None:
                    evidence = _node_evidence(path, node, function)
                location, evidence_node_name = evidence
                attr_name = _redact_metagraph_evidence(attribute.attr_name, 200)
                details = {"op_type": node.op, "node_name": evidence_node_name, "attribute": attr_name}
                if signals:
                    sensitive = _is_sensitive_metagraph_evidence_key(_attribute_context_name(attribute.attr_name))
                    value = attribute.attr_value
                    preview = REDACTED_EVIDENCE_VALUE if sensitive else _redact_metagraph_evidence(value, 200)
                    example = None
                    for signal in signals:
                        samples = examples[signal.category]
                        if len(samples) < _MAX_SIGNAL_EXAMPLES:
                            if example is None:
                                example = (
                                    REDACTED_EVIDENCE_VALUE if sensitive else _redact_metagraph_evidence(value, 120)
                                )
                            samples.append(f"{node.op}:{attr_name}:{example}")
                        result.add_check(
                            name=signal.name,
                            message=signal.message,
                            passed=False,
                            severity=signal.severity,
                            location=location,
                            details={**details, **signal.details, "value_preview": preview},
                        )
                if oversized:
                    result.add_check(
                        name="MetaGraph Attribute Size Anomaly",
                        passed=False,
                        message="Large executable-context attribute detected (possible payload stuffing)",
                        severity=IssueSeverity.WARNING,
                        location=location,
                        details={
                            **details,
                            "attribute_length": attribute.byte_length,
                            "max_expected": _MAX_ATTR_VALUE_BYTES,
                        },
                    )

        for key, collection in metagraph.collection_def.items():
            evidence_key = None
            sensitive = _is_sensitive_metagraph_evidence_key(key)
            for item in collection_signals(key, collection):
                if evidence_key is None:
                    evidence_key = _redact_metagraph_evidence(key, 200)
                collection_details: dict[str, Any] = {"collection_key": evidence_key, **item.details}
                if item.value is not None:
                    collection_details["value_preview"] = (
                        REDACTED_EVIDENCE_VALUE if sensitive else _redact_metagraph_evidence(item.value, 200)
                    )
                result.add_check(
                    name=f"MetaGraph {item.name}",
                    passed=False,
                    message=item.message,
                    severity=IssueSeverity.WARNING,
                    location=path,
                    details=collection_details,
                )

        detected = {key: values for key, values in examples.items() if values}
        if len(detected) >= 2:
            result.add_check(
                name="MetaGraph Multi-Signal Correlation",
                passed=False,
                message="Multiple independent executable-context risk indicators detected in MetaGraph",
                severity=IssueSeverity.CRITICAL,
                location=path,
                details={
                    "signals": sorted(detected),
                    "examples": detected,
                },
            )

        if not result.issues:
            result.add_check(
                name="TensorFlow MetaGraph Static Security Analysis",
                passed=True,
                message="No suspicious executable MetaGraph patterns detected",
                location=path,
                details={
                    "graph_node_count": counts["graph_node_count"],
                    "function_node_count": counts["function_node_count"],
                },
            )

        result.finish(success=not result.has_errors)
        return result
