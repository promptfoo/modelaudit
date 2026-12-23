"""Archive path policy and location handling for nested scans."""

from __future__ import annotations

import os
from collections.abc import Iterator
from itertools import chain
from typing import Literal

from ..scanner_results import Check, Issue, ScanResult

# ZIP, TAR, MAR and OCI keep independent, mutable lists for callers that customize them.
DEFAULT_CRITICAL_SYSTEM_PATHS: tuple[str, ...] = (
    "/etc",
    "/bin",
    "/usr",
    "/var",
    "/lib",
    "/boot",
    "/sys",
    "/proc",
    "/dev",
    "/sbin",
    "C:\\Windows",
)


def rewrite_extracted_member_location(
    location: str | None,
    extracted_path: str,
    archive_location: str,
    *,
    preserve_non_delimited_suffix: bool = True,
) -> str:
    """Replace a temporary path, retaining suffixes unless the scanner requires a colon."""
    if not location:
        return archive_location

    if location == extracted_path:
        return archive_location

    if location.startswith(extracted_path):
        suffix = location[len(extracted_path) :]
        suffix_prefix = suffix[:1]
        if suffix_prefix in {":", ".", " ", os.sep, os.altsep}:
            if preserve_non_delimited_suffix or suffix.startswith(":"):
                return f"{archive_location}{suffix}"
            return archive_location

    return f"{archive_location} {location}"


def rewrite_extracted_member(
    finding: Issue | Check,
    extracted_path: str,
    archive_location: str,
    *,
    preserve_non_delimited_suffix: bool = True,
) -> None:
    """Replace a temporary path in the location and in the details that repeat it."""
    finding.location = rewrite_extracted_member_location(
        finding.location,
        extracted_path,
        archive_location,
        preserve_non_delimited_suffix=preserve_non_delimited_suffix,
    )
    for key, value in list((finding.details or {}).items()):
        if isinstance(value, str) and (value == extracted_path or value.startswith(f"{extracted_path}:")):
            finding.details[key] = f"{archive_location}{value[len(extracted_path) :]}"


def rewrite_nested_member(
    result: ScanResult,
    extracted_path: str,
    archive_path: str,
    member_name: str,
    *,
    entry_key: Literal["zip_entry", "tar_entry"],
) -> None:
    """Keep the full ZIP or TAR member chain in both the path and finding details."""
    archive_location = f"{archive_path}:{member_name}"
    findings: Iterator[Issue | Check] = chain(result.issues, result.checks)
    for finding in findings:
        rewrite_extracted_member(finding, extracted_path, archive_location, preserve_non_delimited_suffix=False)
        child = finding.details.get(entry_key)
        finding.details[entry_key] = f"{member_name}:{child}" if isinstance(child, str) and child else member_name
