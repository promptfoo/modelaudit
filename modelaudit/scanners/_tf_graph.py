"""Graph traversal and bounded checks shared by standalone and embedded MetaGraphDef messages."""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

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


@dataclass
class CollectionSignal:
    name: str
    message: str
    details: dict[str, int]
    value: str | None = None


def collection_signals(key: str, collection: Any) -> Iterator[CollectionSignal]:
    """Leave redaction and reporting in the scanner frame for callers near the recursion limit."""
    if not hasattr(collection, "bytes_list"):
        return
    lowered = key.lower()
    executable = any(hint in lowered for hint in _COLLECTION_EXEC_HINTS)
    for index, value in enumerate(collection.bytes_list.value):
        if len(value) > _MAX_COLLECTION_VALUE_BYTES:
            yield CollectionSignal(
                "Collection Size Anomaly",
                "Large collection bytes entry detected (possible payload stuffing)",
                {"index": index, "entry_size": len(value), "max_expected": _MAX_COLLECTION_VALUE_BYTES},
            )
        if executable:
            decoded = value[:_MAX_COLLECTION_VALUE_BYTES].decode("utf-8", errors="ignore")
            if COMMAND_RE.search(decoded) and NETWORK_RE.search(decoded):
                yield CollectionSignal(
                    "Collection Executable Pattern",
                    "Collection metadata contains command+network pattern in executable key context",
                    {"index": index},
                    decoded,
                )
