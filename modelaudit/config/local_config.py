"""Helpers for resolving local ModelAudit configuration files."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from itertools import chain
from pathlib import Path


@dataclass(frozen=True)
class LocalConfigCandidate:
    """Resolved local config file discovered from scan targets."""

    config_dir: Path
    config_path: Path
    source: str


def find_local_config_for_paths(paths: list[str]) -> LocalConfigCandidate | None:
    """Return a shared local config candidate when all local paths resolve to one."""
    shared: LocalConfigCandidate | None = None
    for path_str in paths:
        path = Path(path_str)
        if not path.exists():
            return None

        resolved_path = path.resolve()
        start_dir = resolved_path if resolved_path.is_dir() else resolved_path.parent
        candidate = _find_local_config(start_dir)
        if candidate is None or (shared is not None and candidate != shared):
            return None
        shared = candidate
    return shared


def _find_local_config(start_dir: Path) -> LocalConfigCandidate | None:
    """Walk parent directories and return the nearest supported config file."""
    for current in chain((start_dir,), start_dir.parents):
        modelaudit_toml = current / ".modelaudit.toml"
        if modelaudit_toml.is_file():
            return LocalConfigCandidate(config_dir=current, config_path=modelaudit_toml, source="modelaudit_toml")

        pyproject_toml = current / "pyproject.toml"
        if pyproject_toml.is_file() and _has_modelaudit_section(pyproject_toml):
            return LocalConfigCandidate(config_dir=current, config_path=pyproject_toml, source="pyproject_toml")

    return None


def _has_modelaudit_section(pyproject_path: Path) -> bool:
    """Return True when pyproject.toml contains a [tool.modelaudit] section."""
    try:
        with pyproject_path.open("rb") as handle:
            data = tomllib.load(handle)
        return bool(data.get("tool", {}).get("modelaudit"))
    except Exception:
        return False
