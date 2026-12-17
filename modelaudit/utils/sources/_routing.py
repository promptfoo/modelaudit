import json
import struct
from collections.abc import Callable, Collection, Mapping
from pathlib import Path, PurePath
from typing import Any

from modelaudit.config.constants import SCANNABLE_MODEL_EXTENSIONS
from modelaudit.scanner_selection import (
    SCANNER_SELECTION_CONFIG_KEY,
    ScannerSelectionPolicy,
    _matching_path_extensions,
    policy_from_config,
    scanner_ids_for_detected_format,
    scanner_ids_for_extension,
)


def _filter_by_name(
    files: list[dict[str, Any]],
    listing_path: Callable[[str], Path],
    scannable_extensions: Collection[str] | None,
    scannable_filenames: Collection[str] | None,
) -> list[dict[str, Any]]:
    """Keep listing order and caller-supplied suffix spelling after provider path parsing."""
    extensions = SCANNABLE_MODEL_EXTENSIONS if scannable_extensions is None else frozenset(scannable_extensions)
    filenames = frozenset(str(filename).lower() for filename in (scannable_filenames or ()))
    selected = []
    for file in files:
        path = listing_path(file["path"])
        if path.name.lower() in filenames:
            selected.append(file)
            continue
        suffixes = [s.lower() for s in path.suffixes]
        if not suffixes and "" in extensions:
            selected.append(file)
            continue
        for i in range(1, len(suffixes) + 1):
            if "".join(suffixes[-i:]) in extensions:
                selected.append(file)
                break
    return selected


def _selection_policy(selection: Mapping[str, Any]) -> ScannerSelectionPolicy:
    return policy_from_config({SCANNER_SELECTION_CONFIG_KEY: selection})


def _has_mixed_suffix_owners(policy: ScannerSelectionPolicy, path: PurePath, extensions: Collection[str]) -> bool:
    """A selected suffix needs a content probe when its owners disagree on admission."""
    decisions = {
        policy.allows(scanner_id)
        for extension in _matching_path_extensions(path, extensions)
        for scanner_id in scanner_ids_for_extension(extension)
    }
    return decisions == {True, False}


def _allows_detected_format(policy: ScannerSelectionPolicy, detected_format: str) -> bool:
    return not policy.active or any(policy.allows(owner) for owner in scanner_ids_for_detected_format(detected_format))


def _detect_remote_magic(sample: bytes, *, sample_is_prefix: bool, size_hint: int = 0) -> str:
    """Use the same header windows and pickle sample for every remote provider."""
    from modelaudit.utils.file.detection import detect_format_from_magic_bytes

    return detect_format_from_magic_bytes(
        sample[:4],
        sample[:8],
        sample[:16],
        max(len(sample), size_hint),
        pickle_probe_sample=sample,
        pickle_probe_is_prefix=sample_is_prefix,
    )


def _is_remote_safetensors_candidate(
    prefix: bytes,
    file_size: int | None,
    read_prefix: Callable[[int], bytes] | None,
    *,
    unknown_oversized_minimum: int = 0,
) -> bool:
    """Share bounded framing while retaining caller read and completeness policies."""
    if len(prefix) < 9:
        return False
    header_len = struct.unpack("<Q", prefix[:8])[0]
    if header_len <= 0 or (file_size is not None and header_len > file_size - 8):
        return False

    if read_prefix is None:
        # JFrog has one fixed probe. Retain plausible headers that extend past it.
        if header_len > len(prefix) - 8:
            return prefix[8:9] == b"{"
        header_probe = prefix[: 8 + header_len]
    else:
        from modelaudit.utils.file.detection import SAFETENSORS_ROUTING_HEADER_PARSE_BYTES

        if header_len > SAFETENSORS_ROUTING_HEADER_PARSE_BYTES:
            return prefix[8:9] == b"{" and (file_size is not None or len(prefix) >= unknown_oversized_minimum)
        header_probe = read_prefix(8 + header_len)

    if len(header_probe) != 8 + header_len or header_probe[8:9] != b"{":
        return False
    try:
        parsed_header = json.loads(header_probe[8:].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return isinstance(parsed_header, dict)
