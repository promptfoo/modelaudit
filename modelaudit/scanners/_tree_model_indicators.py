"""Shared recognition and bounded examples for native tree models."""

from __future__ import annotations

import re

_COMMAND_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bos\.system\s*\(", re.IGNORECASE), "os.system invocation"),
    (
        re.compile(r"\bsubprocess\.(?:popen|run|call|check_call|check_output)\s*\(", re.IGNORECASE),
        "subprocess invocation",
    ),
    (re.compile(r"\b(?:eval|exec)\s*\(", re.IGNORECASE), "dynamic code execution"),
    (re.compile(r"\b__import__\s*\(", re.IGNORECASE), "dynamic import invocation"),
    (
        re.compile(r"\b(?:cmd\.exe\s*/c|powershell(?:\.exe)?|bash\s+-c|sh\s+-c)\b", re.IGNORECASE),
        "shell interpreter invocation",
    ),
]
BASE64_PATTERN = re.compile(r"(?:[A-Za-z0-9+/]{100,}={0,2})")
HEX_ESCAPE_PATTERN = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")


def command_reason(text: str) -> str | None:
    for pattern, reason in _COMMAND_PATTERNS:
        if pattern.search(text):
            return reason
    return None


class IndicatorHits:
    """Count every hit while keeping only the first examples used for reporting."""

    def __init__(self, limit: int):
        self.limit = limit
        self.count = 0
        self.examples: list[dict[str, str]] = []

    def add(self, **example: str) -> None:
        self.count += 1
        if self.count <= self.limit:
            self.examples.append(example)
