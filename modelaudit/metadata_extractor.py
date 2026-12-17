"""Model Metadata Extractor - Extract metadata from ML model files."""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .scanners import get_scanner_for_file
from .utils import is_within_directory

logger = logging.getLogger("modelaudit.metadata_extractor")

MAX_METADATA_DIRECTORY_FILES = 10_000
MAX_METADATA_DIRECTORY_BYTES = 1024 * 1024 * 1024
MAX_METADATA_DIRECTORY_DEPTH = 64
MAX_METADATA_DIRECTORY_ENTRIES = 20_000
METADATA_DIRECTORY_BUDGET_REASON = "metadata_directory_extraction_budget_exceeded"
NON_REGULAR_METADATA_ENTRY_ERROR = "Unsupported non-regular filesystem entry"


class ModelMetadataExtractor:
    """Extract metadata from ML model files using existing scanner infrastructure."""

    def extract(self, path: str, security_only: bool = False, allow_deserialization: bool = False) -> dict[str, Any]:
        """Extract metadata from a model file or directory."""
        if Path(path).is_dir():
            return self._extract_directory_metadata(path, security_only, allow_deserialization)
        return self._extract_file_metadata(path, security_only, allow_deserialization)

    def _extract_file_metadata(
        self, file_path: str, security_only: bool = False, allow_deserialization: bool = False
    ) -> dict[str, Any]:
        """Extract metadata from a single model file."""
        scanner = get_scanner_for_file(file_path, {"allow_metadata_deserialization": allow_deserialization})
        if scanner is None:
            return {
                "file": os.path.basename(file_path),
                "path": file_path,
                "format": "unknown",
                "error": "No scanner available for this file type",
            }

        try:
            metadata = scanner.extract_metadata(file_path)
        except Exception as e:
            logger.debug("extract_metadata failed for %s: %s", file_path, e, exc_info=True)
            metadata = {"extraction_error": str(e)}

        metadata.setdefault("file", os.path.basename(file_path))
        metadata.setdefault("path", file_path)
        metadata.setdefault("format", getattr(scanner, "name", "unknown"))
        return self._filter_security_metadata(metadata) if security_only else metadata

    def _extract_directory_metadata(
        self, directory: str, security_only: bool = False, allow_deserialization: bool = False
    ) -> dict[str, Any]:
        """Extract metadata from all model files in a directory."""
        results: dict[str, Any] = {"directory": directory, "files": [], "summary": {"total_files": 0, "formats": {}}}
        root = str(Path(directory).resolve())
        formats = results["summary"]["formats"]
        bytes_considered = 0
        for path in self._directory_files(root, results):
            try:
                if not is_within_directory(root, path):
                    _file_error(results, path, "Path traversal outside metadata directory")
                    continue

                size = Path(path).stat().st_size
                if bytes_considered + size > MAX_METADATA_DIRECTORY_BYTES:
                    _budget_exceeded(
                        results,
                        path,
                        "max_bytes",
                        MAX_METADATA_DIRECTORY_BYTES,
                        bytes_considered=bytes_considered,
                        next_file_size=size,
                    )
                    break

                bytes_considered += size
                metadata = self._extract_file_metadata(path, security_only, allow_deserialization)
                fmt = metadata.get("format", "unknown")
                if fmt != "unknown":
                    results["files"].append(metadata)
                    results["summary"]["total_files"] += 1
                    formats[fmt] = formats.get(fmt, 0) + 1
            except Exception as e:
                logger.debug("Metadata extraction failed for %s: %s", path, e, exc_info=True)
                _file_error(results, path, str(e))

        return results

    @staticmethod
    def _directory_files(root: str, results: dict[str, Any]) -> Iterator[str]:
        """Bound discovery before sorting each directory, counting even unusable files."""
        entries_seen = 1  # Include the root.
        files_seen = 0
        if entries_seen > MAX_METADATA_DIRECTORY_ENTRIES:
            _budget_exceeded(
                results, root, "max_entries", MAX_METADATA_DIRECTORY_ENTRIES, entries_considered=entries_seen
            )
            return

        pending = [(root, 0)]
        while pending:
            directory, depth = pending.pop()
            stop = False
            children: list[str] = []
            files: list[str] = []
            try:
                with os.scandir(directory) as entries:
                    for entry in entries:
                        path = entry.path
                        if entries_seen >= MAX_METADATA_DIRECTORY_ENTRIES:
                            _budget_exceeded(
                                results,
                                path,
                                "max_entries",
                                MAX_METADATA_DIRECTORY_ENTRIES,
                                entries_considered=entries_seen,
                            )
                            stop = True
                            break
                        entries_seen += 1
                        if _is_directory(entry, follow_symlinks=False):
                            if depth + 1 > MAX_METADATA_DIRECTORY_DEPTH:
                                _budget_exceeded(
                                    results,
                                    path,
                                    "max_depth",
                                    MAX_METADATA_DIRECTORY_DEPTH,
                                    observed_depth=depth + 1,
                                )
                            else:
                                children.append(path)
                            continue

                        try:
                            is_link = entry.is_symlink()
                        except OSError as e:
                            logger.debug("Failed to classify metadata symlink entry %s: %s", path, e)
                            is_link = False
                        if is_link and _is_directory(entry, follow_symlinks=True):
                            continue

                        if files_seen >= MAX_METADATA_DIRECTORY_FILES:
                            _budget_exceeded(
                                results,
                                path,
                                "max_files",
                                MAX_METADATA_DIRECTORY_FILES,
                                files_considered=files_seen,
                            )
                            stop = True
                            break
                        files_seen += 1
                        try:
                            if entry.is_file(follow_symlinks=is_link):
                                files.append(path)
                            else:
                                _file_error(results, path, NON_REGULAR_METADATA_ENTRY_ERROR)
                        except OSError as e:
                            _file_error(results, path, str(e))
            except OSError as e:
                _file_error(results, directory, str(e))
                continue

            yield from sorted(files)
            if stop:
                return
            pending.extend((child, depth + 1) for child in sorted(children, reverse=True))

    def _filter_security_metadata(self, metadata: dict[str, Any]) -> dict[str, Any]:
        """Filter metadata to show only security-relevant information."""
        security_keys = [
            "file",
            "path",
            "format",
            "file_size",
            "error",
            "extraction_error",
            "error_reading_metadata",
            "suspicious_patterns",
            "security_flags",
            "custom_operators",
            "dangerous_ops",
            "external_data",
            "urls",
            "imports",
            "producer",
            "framework_version",
            # ONNX security fields
            "external_data_paths",
            "model_producer",
            "domain",
            # SafeTensors security fields
            "tensor_count",
            "has_custom_metadata",
            "custom_metadata_entry_count",
            "custom_metadata_valid",
            "custom_metadata_type",
            "custom_metadata_invalid_value_count",
            "custom_metadata_security_flags",
            # Common security indicators
            "has_custom_operators",
            "has_external_data",
            # Deserialization status
            "deserialization_skipped",
            "allow_metadata_deserialization_ignored",
            "reason",
            "dangerous_opcodes",
            "has_dangerous_opcodes",
        ]

        filtered = {key: metadata[key] for key in security_keys if key in metadata}

        if "custom_metadata" in metadata:
            custom_metadata = metadata["custom_metadata"]
            if metadata.get("format") == "safetensors":
                from .scanners.safetensors_scanner import SafeTensorsScanner

                filtered.update(SafeTensorsScanner._summarize_custom_metadata(custom_metadata))
            else:
                filtered.setdefault("has_custom_metadata", True)
                if isinstance(custom_metadata, dict):
                    filtered.setdefault("custom_metadata_entry_count", len(custom_metadata))

        # Add any keys containing 'security', 'suspicious', 'dangerous', etc.
        for key, value in metadata.items():
            key_lower = key.lower()
            if any(term in key_lower for term in ["security", "suspicious", "dangerous", "malicious", "risk"]):
                filtered[key] = value

        return filtered


def _is_directory(entry: os.DirEntry[str], *, follow_symlinks: bool) -> bool:
    try:
        return entry.is_dir(follow_symlinks=follow_symlinks)
    except OSError as e:
        logger.debug("Failed to classify metadata directory entry %s: %s", entry.path, e)
        return False


def _file_error(results: dict[str, Any], path: str, message: str) -> None:
    results["files"].append({"file": os.path.basename(path), "path": path, "error": message})


def _budget_exceeded(results: dict[str, Any], path: str, limit: str, maximum: int, **details: int) -> None:
    for record in (results, results["summary"]):
        record["analysis_incomplete"] = True
        record["scan_outcome"] = "inconclusive"
        record["scan_outcome_reasons"] = [METADATA_DIRECTORY_BUDGET_REASON]
    results.setdefault("budget_events", []).append(
        {
            "reason": METADATA_DIRECTORY_BUDGET_REASON,
            "limit": limit,
            "analysis_incomplete": True,
            limit: maximum,
            **details,
            "path": path,
        }
    )
