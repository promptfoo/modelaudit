"""Graph traversal and bounded checks shared by standalone and embedded MetaGraphDef messages."""

import re
from collections.abc import Callable, Iterator
from typing import Any

from ._evidence_redaction import REDACTED_EVIDENCE_VALUE
from .base import IssueSeverity, ScanResult

_MAX_COLLECTION_VALUE_BYTES = 256 * 1024
_COLLECTION_EXEC_HINTS = (
    "script",
    "command",
    "entrypoint",
    "hook",
    "callback",
    "runtime",
    "plugin",
    "library",
)
COMMAND_RE = re.compile(
    r"(?i)(?:\bos\.system\b|\bsubprocess\.(?:run|popen|call|check_call|check_output)\b|"
    r"\b(?:bash|sh|zsh|powershell(?:\.exe)?|cmd(?:\.exe)?)\b|\b(?:curl|wget)\b\s+https?://|"
    r"\bpython\s+-c\b|/bin/(?:sh|bash))"
)
NETWORK_RE = re.compile(r"(?i)(?:https?://|wss?://|ftp://|tcp://|udp://|\bsocket\b|\b(?:\d{1,3}\.){3}\d{1,3}\b)")


def iter_nodes(graph: Any) -> Iterator[tuple[Any, str | None]]:
    """Yield top-level nodes first. An empty function name is distinct from no function."""
    for node in graph.node:
        yield node, None
    for function in graph.library.function:
        name = function.signature.name
        for node in function.node_def:
            yield node, name


def report_parse_limit(result: ScanResult, path: str, label: str, limit: int) -> None:
    result.metadata["operational_error"] = True
    result.metadata["operational_error_reason"] = f"{label.lower()}_parse_budget_exceeded"
    result.add_check(
        name=f"{label} Parse Budget",
        passed=False,
        message=f"{label} exceeds bounded parse budget",
        severity=IssueSeverity.INFO,
        location=path,
        details={"max_parse_bytes": limit},
    )
    result.finish(success=False)


def scan_collections(
    graph: Any,
    result: ScanResult,
    path: str,
    *,
    key_preview: Callable[[str, int], str],
    value_preview: Callable[[str, int], str],
    sensitive_key: Callable[[str], bool] | None = None,
    tag: str | None = None,
) -> None:
    """Apply the same detection rules with each format's evidence conventions."""
    label = "SavedModel" if tag is not None else "MetaGraph"
    for key, collection in graph.collection_def.items():
        if not hasattr(collection, "bytes_list"):
            continue
        lowered = key.lower()
        executable = any(hint in lowered for hint in _COLLECTION_EXEC_HINTS)
        sensitive = sensitive_key is not None and sensitive_key(key)
        evidence_key = None
        for index, value in enumerate(collection.bytes_list.value):
            oversized = len(value) > _MAX_COLLECTION_VALUE_BYTES
            decoded = ""
            if executable:
                decoded = value[:_MAX_COLLECTION_VALUE_BYTES].decode("utf-8", errors="ignore")
            suspicious = decoded and COMMAND_RE.search(decoded) and NETWORK_RE.search(decoded)
            if not oversized and not suspicious:
                continue
            if evidence_key is None:
                evidence_key = key_preview(key, 200)
            details: dict[str, Any] = {"collection_key": evidence_key, "index": index}
            if tag is not None:
                details["meta_graph"] = tag
            if oversized:
                result.add_check(
                    name=f"{label} Collection Size Anomaly",
                    passed=False,
                    message="Large collection bytes entry detected (possible payload stuffing)",
                    severity=IssueSeverity.WARNING,
                    location=path,
                    details={**details, "entry_size": len(value), "max_expected": _MAX_COLLECTION_VALUE_BYTES},
                )
            if suspicious:
                result.add_check(
                    name=f"{label} Collection Executable Pattern",
                    passed=False,
                    message="Collection metadata contains command+network pattern in executable key context",
                    severity=IssueSeverity.WARNING,
                    location=path,
                    details={
                        **details,
                        "value_preview": REDACTED_EVIDENCE_VALUE if sensitive else value_preview(decoded, 200),
                    },
                )
