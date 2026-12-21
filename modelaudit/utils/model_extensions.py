"""Legacy extension helpers for local and remote file filtering."""

from functools import cache

from ..scanner_registry_metadata import get_registered_scanner_extensions


def get_all_scannable_extensions() -> set[str]:
    """Read registered suffixes without importing scanner modules."""
    return get_registered_scanner_extensions()


@cache
def get_model_extensions() -> set[str]:
    """Return the cached set of scannable file extensions."""
    return get_all_scannable_extensions()
