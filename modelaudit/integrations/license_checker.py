import itertools
import json
import os
import re
from collections.abc import Container, Mapping, MutableMapping
from pathlib import Path
from typing import Any

import requests

# Import Pydantic models instead of using dataclasses
from modelaudit.models import CopyrightNoticeModel as CopyrightInfo
from modelaudit.models import LicenseInfoModel as LicenseInfo

from ..config.constants import COMMON_MODEL_EXTENSIONS
from .dataset_license import is_model_repository_metadata, is_pickled_training_dataset

_CC_VERSION_4 = r"[\s,]+(?:(?:International|License|Version)[\s,]+)*4\.0"

# Common license patterns with SPDX IDs and commercial use status
LICENSE_PATTERNS = {
    # Permissive licenses (commercial-friendly)
    r"MIT\s+License|License\s*:\s*MIT|SPDX-License-Identifier:\s*MIT": {
        "spdx_id": "MIT",
        "name": "MIT License",
        "commercial_allowed": True,
    },
    r"Apache\s+License,?\s*Version\s+2\.0|Apache-2\.0|SPDX-License-Identifier:\s*Apache-2\.0": {
        "spdx_id": "Apache-2.0",
        "name": "Apache License 2.0",
        "commercial_allowed": True,
    },
    r"BSD\s+3-Clause|3-Clause\s+BSD|SPDX-License-Identifier:\s*BSD-3-Clause": {
        "spdx_id": "BSD-3-Clause",
        "name": "BSD 3-Clause License",
        "commercial_allowed": True,
    },
    r"BSD\s+2-Clause|2-Clause\s+BSD|SPDX-License-Identifier:\s*BSD-2-Clause": {
        "spdx_id": "BSD-2-Clause",
        "name": "BSD 2-Clause License",
        "commercial_allowed": True,
    },
    # Copyleft licenses (require careful consideration)
    r"GNU\s+General\s+Public\s+License.*version\s+3|GPL-3\.0|GPLv3|SPDX-License-Identifier:\s*GPL-3\.0": {
        "spdx_id": "GPL-3.0",
        "name": "GNU General Public License v3.0",
        "commercial_allowed": True,  # But with obligations
    },
    r"GNU\s+General\s+Public\s+License.*version\s+2|GPL-2\.0|GPLv2|SPDX-License-Identifier:\s*GPL-2\.0": {
        "spdx_id": "GPL-2.0",
        "name": "GNU General Public License v2.0",
        "commercial_allowed": True,  # But with obligations
    },
    r"GNU\s+Affero\s+General\s+Public\s+License|AGPL-3\.0|AGPLv3|SPDX-License-Identifier:\s*AGPL-3\.0": {
        "spdx_id": "AGPL-3.0",
        "name": "GNU Affero General Public License v3.0",
        "commercial_allowed": True,  # But with strong network use obligations
    },
    r"GNU\s+Lesser\s+General\s+Public\s+License|LGPL-2\.1|LGPL-3\.0|LGPLv[23]|SPDX-License-Identifier:\s*LGPL-[23]\.": {
        "spdx_id": "LGPL-2.1+",
        "name": "GNU Lesser General Public License",
        "commercial_allowed": True,  # But with linking obligations
    },
    # Creative Commons licenses
    rf"Creative\s+Commons[\s:,-]+Attribution{_CC_VERSION_4}|CC(?:\s+|-)BY(?:\s+|-)4\.0": {
        "spdx_id": "CC-BY-4.0",
        "name": "Creative Commons Attribution 4.0",
        "commercial_allowed": True,
    },
    rf"Creative\s+Commons[\s:,-]+Attribution[\s-]+ShareAlike{_CC_VERSION_4}|CC(?:\s+|-)BY-SA(?:\s+|-)4\.0": {
        "spdx_id": "CC-BY-SA-4.0",
        "name": "Creative Commons Attribution ShareAlike 4.0",
        "commercial_allowed": True,  # But with share-alike obligations
    },
    r"Creative\s+Commons.*Attribution.*NonCommercial|CC\s+BY-NC|CC-BY-NC": {
        "spdx_id": "CC-BY-NC-4.0",
        "name": "Creative Commons Attribution NonCommercial",
        "commercial_allowed": False,
    },
    # Common dataset licenses
    r"Open\s+Data\s+Commons.*Open\s+Database\s+License|ODbL-1\.0": {
        "spdx_id": "ODbL-1.0",
        "name": "Open Data Commons Open Database License",
        "commercial_allowed": True,  # But with share-alike obligations
    },
    r"Open\s+Data\s+Commons.*Public\s+Domain\s+Dedication|PDDL-1\.0": {
        "spdx_id": "PDDL-1.0",
        "name": "Open Data Commons Public Domain Dedication",
        "commercial_allowed": True,
    },
    # BigScience and RAIL licenses
    r"\bBigScience\s+(?:Open\s+)?RAIL(?:-M)?\b": {
        "spdx_id": "BigScience-OpenRAIL-M",
        "name": "BigScience Open RAIL License",
        "commercial_allowed": True,
    },
    r"\b(?:Responsible\s+AI\s+License|(?:Open)?RAIL(?:\s+License)?)\b": {
        "spdx_id": "RAIL",
        "name": "Responsible AI License",
        "commercial_allowed": True,
    },
}

# Copyright notice patterns
COPYRIGHT_PATTERNS = [
    r"Copyright\s+(?:\(c\)\s*)?(\d{4}(?:-\d{4})?)\s+(.+?)(?:\n|$)",
    r"\(c\)\s*(\d{4}(?:-\d{4})?)\s+(.+?)(?:\n|$)",
    r"©\s*(\d{4}(?:-\d{4})?)\s+(.+?)(?:\n|$)",
]

# Patterns indicating unlicensed or problematic licensing
UNLICENSED_INDICATORS = [
    r"all\s+rights\s+reserved",
    r"proprietary",
    r"confidential",
    r"internal\s+use\s+only",
]

# SPDX license metadata
SPDX_LICENSE_PATH = Path(__file__).parent.parent / "config" / "data" / "spdx_licenses.json"
SPDX_LICENSE_URL = "https://raw.githubusercontent.com/spdx/license-list-data/master/json/licenses.json"
_SPDX_LICENSES: dict[str, Any] | None = None
_LICENSE_HEADER_MAX_BYTES = 64 * 1024
_LICENSE_BINARY_CONTROL_BYTE_RATIO = 0.30
_LICENSE_TEXT_CONTROL_BYTES = frozenset({0x09, 0x0A, 0x0C, 0x0D})

_COMPILED_LICENSE_PATTERNS = tuple(
    (re.compile(pattern, re.IGNORECASE | re.MULTILINE), info) for pattern, info in LICENSE_PATTERNS.items()
)
_COMPILED_COPYRIGHT_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE | re.MULTILINE) for pattern in COPYRIGHT_PATTERNS
)
_LICENSE_PREFILTER_TERMS = (
    "license",
    "spdx",
    "mit",
    "apache",
    "bsd",
    "gnu",
    "gpl",
    "agpl",
    "lgpl",
    "creative commons",
    "cc by",
    "cc-by",
    "open data commons",
    "odbl",
    "pddl",
    "bigscience",
    "responsible ai",
    "rail",
    "openrail",
)
_COPYRIGHT_PREFILTER_TERMS = ("copyright", "(c)", "©")


def _looks_like_binary_header_sample(sample: bytes) -> bool:
    """Return True when a bounded prefix is likely binary payload data."""
    if not sample:
        return False
    if b"\x00" in sample:
        return True

    control_bytes = sum(1 for byte in sample if byte < 0x20 and byte not in _LICENSE_TEXT_CONTROL_BYTES)
    return (control_bytes / len(sample)) >= _LICENSE_BINARY_CONTROL_BYTE_RATIO


def _read_header_text(file_path: str, max_lines: int) -> str | None:
    """Read a text header while bounding binary payload scans."""
    if max_lines <= 0:
        return ""

    try:
        with open(file_path, "rb") as f:
            header_sample = f.read(_LICENSE_HEADER_MAX_BYTES)
            has_more_bytes = bool(header_sample) and len(header_sample) >= _LICENSE_HEADER_MAX_BYTES and bool(f.read(1))
    except OSError:
        return None

    if _looks_like_binary_header_sample(header_sample):
        return header_sample.decode("utf-8", errors="ignore")

    decoded_header = header_sample.decode("utf-8", errors="ignore")
    if not has_more_bytes:
        return "".join(decoded_header.splitlines(keepends=True)[:max_lines])
    if Path(file_path).name.lower() not in LICENSE_FILES:
        return "".join(decoded_header.splitlines(keepends=True)[:max_lines])

    # Explicit license files keep the richer line-oriented behavior so long
    # one-line license notices are not silently truncated by the byte cap.
    try:
        with open(file_path, encoding="utf-8", errors="ignore") as f:
            return "".join(itertools.islice(f, max_lines))
    except OSError:
        return None


def _content_has_prefilter_term(
    content: str,
    terms: tuple[str, ...],
    *,
    lowered_content: str | None = None,
) -> bool:
    lowered = lowered_content if lowered_content is not None else content.lower()
    return any(term in lowered for term in terms)


def load_spdx_license_data(download: bool = False) -> dict[str, Any]:
    """Load SPDX license metadata from bundled JSON or download if requested."""
    global _SPDX_LICENSES
    if _SPDX_LICENSES is not None and not download:
        return _SPDX_LICENSES

    if not SPDX_LICENSE_PATH.exists() or download:
        try:
            response = requests.get(SPDX_LICENSE_URL, timeout=10)
            response.raise_for_status()
            data = response.json()
            SPDX_LICENSE_PATH.write_text(json.dumps(data))
        except Exception:
            data = {}
    else:
        try:
            data = json.loads(SPDX_LICENSE_PATH.read_text())
        except Exception:
            data = {}

    _SPDX_LICENSES = {lic["licenseId"]: lic for lic in data.get("licenses", [])}
    return _SPDX_LICENSES


# File extensions that commonly contain license information
LICENSE_FILES = {
    "license",
    "license.txt",
    "license.md",
    "licence",
    "licence.txt",
    "licence.md",
    "copying",
    "copying.txt",
    "copyright",
    "copyright.txt",
    "notice",
    "notice.txt",
    "legal",
    "legal.txt",
    "terms",
    "terms.txt",
}


# Dataset file patterns that often lack proper licensing
DATASET_EXTENSIONS = {
    ".csv",
    ".json",
    ".jsonl",
    ".parquet",
    ".tsv",
    ".pkl",
    ".npy",
    ".npz",
}

# Model file patterns (using shared constants)
MODEL_EXTENSIONS = COMMON_MODEL_EXTENSIONS


def _scan_license_headers_from_content(
    content: str,
    *,
    lowered_content: str | None = None,
) -> list[LicenseInfo]:
    licenses: list[LicenseInfo] = []
    if not _content_has_prefilter_term(content, _LICENSE_PREFILTER_TERMS, lowered_content=lowered_content):
        return licenses

    # Search for license patterns
    for pattern_re, info in _COMPILED_LICENSE_PATTERNS:
        if pattern_re.search(content):
            license_info = LicenseInfo(
                spdx_id=str(info["spdx_id"]) if info["spdx_id"] else None,
                name=str(info["name"]) if info["name"] else None,
                commercial_allowed=info["commercial_allowed"] if isinstance(info["commercial_allowed"], bool) else None,
                source="file_header",
                confidence=0.8,  # High confidence for explicit patterns
                url=None,
                text=None,
            )
            licenses.append(license_info)

    return licenses


def scan_for_license_headers(file_path: str, max_lines: int = 50) -> list[LicenseInfo]:
    """
    Scan a file's header for license information.

    Args:
        file_path: Path to the file to scan
        max_lines: Maximum number of lines to scan from the beginning

    Returns:
        List of detected license information
    """
    content = _read_header_text(file_path, max_lines)
    if content is None:
        return []

    return _scan_license_headers_from_content(content)


def _extract_copyright_notices_from_content(
    content: str,
    *,
    lowered_content: str | None = None,
) -> list[CopyrightInfo]:
    copyrights: list[CopyrightInfo] = []
    if not _content_has_prefilter_term(content, _COPYRIGHT_PREFILTER_TERMS, lowered_content=lowered_content):
        return copyrights

    # Search for copyright patterns
    for pattern_re in _COMPILED_COPYRIGHT_PATTERNS:
        matches = pattern_re.findall(content)
        for match in matches:
            if len(match) >= 2:
                year = match[0].strip()
                holder = match[1].strip()
                copyright_info = CopyrightInfo(
                    holder=holder,
                    year=year,
                    text=f"Copyright {year} {holder}",
                    confidence=0.8,
                )
                copyrights.append(copyright_info)

    return copyrights


def extract_copyright_notices(
    file_path: str,
    max_lines: int = 50,
) -> list[CopyrightInfo]:
    """
    Extract copyright notices from a file.

    Args:
        file_path: Path to the file to scan
        max_lines: Maximum number of lines to scan

    Returns:
        List of copyright information found
    """
    content = _read_header_text(file_path, max_lines)
    if content is None:
        return []

    return _extract_copyright_notices_from_content(content)


def find_license_files(directory: str) -> list[str]:
    """
    Find license files in a directory.

    Args:
        directory: Directory to search

    Returns:
        List of paths to license files
    """
    license_files: list[str] = []

    if not os.path.isdir(directory):
        return license_files

    for root, dirs, files in os.walk(directory):
        for file in files:
            if file.lower() in LICENSE_FILES:
                license_files.append(os.path.join(root, file))

        # Don't recurse too deep
        if len(Path(root).parts) - len(Path(directory).parts) > 2:
            dirs.clear()

    return license_files


def detect_unlicensed_datasets(
    file_paths: list[str],
    *,
    license_info_by_path: Mapping[str, object] | None = None,
    known_non_dataset_paths: Container[str] = (),
) -> list[str]:
    """Find dataset candidates without a license declaration or sibling license file."""
    unlicensed = []
    is_ml_model_dir = _is_ml_model_directory(file_paths)
    has_license: dict[Path, bool] = {}

    for file_path in file_paths:
        path = Path(file_path)
        ext = path.suffix.lower()
        if ext not in DATASET_EXTENSIONS:
            continue
        if ext == ".json" and (file_path in known_non_dataset_paths or is_model_repository_metadata(path)):
            continue
        if is_ml_model_dir and (ext in MODEL_EXTENSIONS or _is_ml_config_file(path.name.lower())):
            continue

        directory = path.parent
        if directory not in has_license:
            try:
                names = {f.name.lower() for f in directory.iterdir() if f.is_file()}
                has_license[directory] = not LICENSE_FILES.isdisjoint(names)
            except OSError:
                has_license[directory] = False
        if has_license[directory]:
            continue

        # An empty license list is a completed header scan.
        if license_info_by_path is not None and file_path in license_info_by_path:
            licenses = license_info_by_path[file_path]
        else:
            licenses = scan_for_license_headers(file_path, max_lines=10)
        if not licenses:
            unlicensed.append(file_path)
    return unlicensed


def _get_license_info_from_metadata(metadata: Any) -> object | None:
    if isinstance(metadata, dict):
        return metadata.get("license_info")
    if hasattr(metadata, "license_info"):
        license_info: object | None = metadata.license_info
        return license_info
    if hasattr(metadata, "get"):
        mapped_license_info: object | None = metadata.get("license_info")
        return mapped_license_info
    return None


def _is_ml_config_file(filename: str) -> bool:
    """
    Determine if a filename represents an ML configuration file.

    Args:
        filename: Lowercase filename to check

    Returns:
        True if this appears to be an ML configuration file
    """
    return filename in {
        "config.json",
        "model.json",
        "tokenizer_config.json",
        "tokenizer.json",
        "vocab.json",
        "merges.txt",
        "generation_config.json",
        "preprocessor_config.json",
        "model_config.json",
        "training_args.json",
        "optimizer.json",
        "scheduler.json",
        # Sentence-transformers specific config files
        "special_tokens_map.json",
        "config_sentence_transformers.json",
        "sentence_bert_config.json",
        "data_config.json",
        "modules.json",
    }


def _is_ml_model_directory(file_paths: list[str]) -> bool:
    """
    Determine if the file paths represent an ML model directory.

    Args:
        file_paths: List of file paths to analyze

    Returns:
        True if this appears to be an ML model directory
    """
    ml_indicators = {
        "config.json",
        "model.json",
        "tokenizer_config.json",
        "model.safetensors",
        "pytorch_model.bin",
        "tf_model.h5",
        "model.onnx",
        "model.pb",
        "saved_model.pb",
    }

    has_weights = has_config = False
    for path in file_paths:
        name = Path(path).name.lower()
        if name in ml_indicators:
            return True
        if "model" in name and any(ext in name for ext in (".bin", ".h5", ".safetensors")):
            has_weights = True
        if "config" in name and name.endswith(".json"):
            has_config = True
    return has_weights and has_config


def _license_field(license_info: Any, field: str) -> object:
    return license_info.get(field) if isinstance(license_info, dict) else getattr(license_info, field, None)


def _spdx_id(license_info: Any) -> str | None:
    spdx_id = _license_field(license_info, "spdx_id")
    return spdx_id if isinstance(spdx_id, str) else None


def detect_agpl_components(scan_results: dict[str, Any] | Any) -> list[str]:
    """Find files that declare AGPL, counting each file once."""
    return [
        path
        for path, metadata in scan_results.get("file_metadata", {}).items()
        if any("AGPL" in (_spdx_id(info) or "") for info in metadata.get("license_info", []))
    ]


def _license_warning(files: list[str], severity: str, message: str, **details: str) -> dict[str, Any]:
    return {
        "type": "license_warning",
        "severity": severity,
        "message": message,
        "details": {"files": files[:5], "total_count": len(files), **details},
    }


def check_spdx_license_issues(scan_results: dict[str, Any], strict: bool = False) -> list[dict[str, Any]]:
    """Report files that declare deprecated SPDX license identifiers."""
    deprecated_files: list[str] = []
    for file_path, metadata in scan_results.get("file_metadata", {}).items():
        for license_info in metadata.get("license_info", []):
            spdx_id = _spdx_id(license_info)
            if spdx_id and load_spdx_license_data().get(spdx_id, {}).get("isDeprecatedLicenseId"):
                deprecated_files.append(file_path)
                break

    if not deprecated_files:
        return []
    return [
        _license_warning(
            deprecated_files,
            "error" if strict else "warning",
            f"Deprecated licenses detected ({len(deprecated_files)} files).",
        )
    ]


def check_commercial_use_warnings(scan_results: dict[str, Any] | Any, *, strict: bool = False) -> list[dict[str, Any]]:
    """
    Check for common license warnings related to commercial use.

    Args:
        scan_results: Scan results dictionary
        strict: Report non-commercial licenses and deprecated SPDX identifiers as errors

    Returns:
        List of warning dictionaries
    """
    warnings = []

    # Check for AGPL components
    agpl_files = detect_agpl_components(scan_results)
    if agpl_files:
        warnings.append(
            _license_warning(
                agpl_files,
                "warning",
                f"AGPL-licensed components detected ({len(agpl_files)} files). Review network use "
                "restrictions for SaaS deployment.",
                license_type="AGPL",
                impact="Requires source code disclosure for network services",
            )
        )

    # Check for datasets with unspecified licenses
    # Only warn if we have multiple files or files that are clearly datasets
    file_metadata = scan_results.get("file_metadata", {})
    all_files = list(file_metadata.keys())
    license_info_by_path = {}
    known_non_dataset_paths = set()
    for file_path, metadata in file_metadata.items():
        if metadata.get("is_dataset") is False:
            known_non_dataset_paths.add(file_path)
        license_info = _get_license_info_from_metadata(metadata)
        if license_info is not None:
            license_info_by_path[file_path] = license_info
    unlicensed_datasets = detect_unlicensed_datasets(
        all_files, license_info_by_path=license_info_by_path, known_non_dataset_paths=known_non_dataset_paths
    )

    dataset_files = []
    pickle_files = []
    for file_path in unlicensed_datasets:
        if len(all_files) == 1:
            # Only report a single candidate when it is substantial.
            try:
                if os.path.getsize(file_path) <= 100 * 1024:
                    continue
            except OSError:
                continue
        if Path(file_path).suffix.lower() == ".pkl":
            pickle_files.append(file_path)
        else:
            dataset_files.append(file_path)

    for files, kind, guidance in (
        (dataset_files, "Datasets", "Verify data usage rights."),
        (pickle_files, ".pkl files", "Verify usage rights for any data they contain."),
    ):
        if not files:
            continue
        file_count = "1 file" if len(files) == 1 else f"{len(files)} files"
        warnings.append(
            _license_warning(
                files,
                "info",
                f"{kind} with unspecified licenses detected ({file_count}). {guidance}",
                impact="May restrict commercial use or redistribution",
            )
        )

    nc_files = [
        path
        for path, metadata in file_metadata.items()
        if any(_license_field(info, "commercial_allowed") is False for info in metadata.get("license_info", []))
    ]
    if nc_files:
        warnings.append(
            _license_warning(
                nc_files,
                "error" if strict else "warning",
                f"Non-commercial licensed components detected ({len(nc_files)} files). "
                "These cannot be used commercially.",
                impact="Prohibited for commercial use",
            )
        )

    copyleft_files = [
        path
        for path, metadata in file_metadata.items()
        if any("GPL-" in (_spdx_id(info) or "") for info in metadata.get("license_info", []))
    ]
    if copyleft_files:
        warnings.append(
            _license_warning(
                copyleft_files,
                "info",
                f"Strong copyleft licensed components detected ({len(copyleft_files)} files). May "
                "require derivative works to be open-sourced.",
                impact="May require making derivative works available under the same license",
            )
        )

    # Append SPDX license warnings
    warnings.extend(check_spdx_license_issues(scan_results, strict=strict))

    return warnings


def collect_license_metadata(
    file_path: str,
    *,
    nearby_license_cache: MutableMapping[str, list[str]] | None = None,
    pickle_probe_limit: int | None = None,
) -> dict[str, Any]:
    """
    Collect comprehensive license metadata for a file.

    Args:
        file_path: Path to the file to analyze
        pickle_probe_limit: Maximum bytes admitted for pickle dataset evidence in this scan.

    Returns:
        Dictionary containing license metadata
    """
    metadata = {
        "license_info": [],
        "copyright_notices": [],
        "license_files_nearby": [],
        "is_dataset": False,
        "is_model": False,
    }

    # Detect file type
    ext = Path(file_path).suffix.lower()
    if ext == ".pkl":
        # A pickle can contain model state, training data, or other Python objects.
        metadata["is_dataset"] = True if is_pickled_training_dataset(Path(file_path), pickle_probe_limit) else None
    else:
        metadata["is_dataset"] = ext in DATASET_EXTENSIONS and not (
            ext == ".json" and is_model_repository_metadata(Path(file_path))
        )
    metadata["is_model"] = ext in MODEL_EXTENSIONS

    content = _read_header_text(file_path, max_lines=50)

    lowered_content = content.lower() if content is not None else None

    # Scan for license headers
    licenses = (
        _scan_license_headers_from_content(content, lowered_content=lowered_content) if content is not None else []
    )
    metadata["license_info"] = [
        {
            "spdx_id": lic.spdx_id,
            "name": lic.name,
            "commercial_allowed": lic.commercial_allowed,
            "source": lic.source,
            "confidence": lic.confidence,
        }
        for lic in licenses
    ]

    # Extract copyright notices
    copyrights = (
        _extract_copyright_notices_from_content(content, lowered_content=lowered_content) if content is not None else []
    )
    metadata["copyright_notices"] = [
        {
            "holder": cr.holder,
            "year": cr.year,
            "text": cr.text,
        }
        for cr in copyrights
    ]

    # Find nearby license files
    if os.path.isfile(file_path):
        dir_path = str(Path(file_path).parent)
        if nearby_license_cache is None:
            nearby_licenses = find_license_files(dir_path)
        else:
            cached_nearby_licenses = nearby_license_cache.get(dir_path)
            if cached_nearby_licenses is None:
                cached_nearby_licenses = find_license_files(dir_path)
                nearby_license_cache[dir_path] = cached_nearby_licenses
            nearby_licenses = cached_nearby_licenses
        metadata["license_files_nearby"] = nearby_licenses

    return metadata
