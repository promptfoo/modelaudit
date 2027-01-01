"""Shared scanner config parsing for nested archive recursion."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

# Extraction never makes a staged member executable. Bind its original mode to that path only.
EXECUTABLE_ARCHIVE_MEMBER_PATH_CONFIG_KEY = "_executable_archive_member_path"


def get_archive_depth(config: Mapping[str, Any], key: str = "_archive_depth") -> int:
    """Return a non-negative archive depth from scanner config."""
    raw_depth = config.get(key, 0)
    try:
        depth = int(raw_depth)
    except (TypeError, ValueError):
        return 0
    return max(depth, 0)


def archive_member_config(config: Mapping[str, Any], path: str, name: str, depth: int) -> dict[str, Any]:
    """Temporary files cannot be cached. Bind the logical name only to this extraction."""
    return {**config, "cache_enabled": False, "_archive_depth": depth + 1, "_archive_member_names": {path: name}}
