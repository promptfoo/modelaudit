"""Resolve producer evidence shared by SBOM and SARIF reports."""

import re
from collections.abc import Collection, Mapping
from typing import Any

# Scanners locate evidence inside a file as "model.pkl (pos 42)", "archive.zip:member" or both.
_LOCATION_IN_FILE = re.compile(r"(?::.*)?(?: \([^()]*\))*", re.DOTALL)


def is_location_in_file(location: Any, path: str) -> bool:
    return (
        type(location) is str
        and isinstance(path, str)
        and location.startswith(path)
        and _LOCATION_IN_FILE.fullmatch(location, len(path)) is not None
    )


def reported_source(location: str, details: Any, sources: Collection[str]) -> str | None:
    """Trust only inventory sources consistent with the finding's displayed location."""
    if not isinstance(details, Mapping):
        return None
    archive = details.get("archive_source")
    if type(archive) is str and archive in sources and is_location_in_file(location, archive):
        return archive
    for key in ("zip_entry", "tar_entry", "entry", "pickle_filename"):
        member = details.get(key)
        if type(member) is str:
            path, separator, suffix = location.rpartition(f":{member}")
            if separator and path in sources and _LOCATION_IN_FILE.fullmatch(suffix):
                return path
    source = details.get("pickle_source")
    if type(source) is str and source in sources and is_location_in_file(location, source):
        return source
    return None
