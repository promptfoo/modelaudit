"""Shared compression-format helpers."""

from __future__ import annotations

from typing import Any

COMPRESSED_WRAPPER_NAME_CONFIG_KEY = "_compressed_logical_wrapper_name"


def compressed_wrapper_name(path: str, config: dict[str, Any]) -> str:
    """A logical name belongs to one file, even when archive members inherit its config."""
    names = config.get(COMPRESSED_WRAPPER_NAME_CONFIG_KEY)
    name = names.get(path) if isinstance(names, dict) else None
    return name if isinstance(name, str) and name else path


def is_zlib_header(prefix: bytes) -> bool:
    """Return True when the two-byte prefix is a valid zlib stream header."""
    if len(prefix) < 2:
        return False

    cmf = prefix[0]
    flg = prefix[1]

    if (cmf & 0x0F) != 8:
        return False
    if (cmf >> 4) > 7:
        return False

    return ((cmf << 8) + flg) % 31 == 0
