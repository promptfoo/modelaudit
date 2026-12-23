"""Scanner for skops serialized files.

Skops is a serialization format for scikit-learn models. This scanner checks
for risks associated with CVE-2025-54412, CVE-2025-54413 and CVE-2025-54886.
"""

from __future__ import annotations

import json
import os
import re
import stat
import zipfile
from contextlib import suppress
from typing import Any, ClassVar

from modelaudit_picklescan.zip_reader import open_member

from ..utils.file.detection import (
    PROTO0_1_MAX_PROBE_BYTES,
    _is_complete_declared_text_payload,
    _looks_like_proto0_or_1_pickle,
    is_declared_text_content_filename,
    is_skops_archive,
    read_magic_bytes,
)
from ._archive_outcomes import mark_archive_scan_incomplete
from .archive_dispatch import (
    KNOWN_UNREADABLE_ARCHIVE_ENTRY_OFFSETS_CONFIG_KEY,
    SKIP_COMPOSED_ARCHIVE_MEMBER_SCAN_CONFIG_KEY,
)
from .base import INCONCLUSIVE_SCAN_OUTCOME, BaseScanner, IssueSeverity, ScanResult


class SkopsScanner(BaseScanner):
    """Scanner for skops serialized files (.skops format)."""

    name = "skops"
    description = "Scans skops files for CVE-2025-54412, CVE-2025-54413, CVE-2025-54886 vulnerabilities"
    supported_extensions: ClassVar[list[str]] = [".skops"]
    _OVERSIZED_ENTRY_REASON: ClassVar[str] = "skops_zip_entry_size_limited"
    _OVERSIZED_ENTRY_METADATA_KEY: ClassVar[str] = "oversized_zip_entries"
    _UNREADABLE_ENTRY_REASON: ClassVar[str] = "skops_zip_entry_read_failed"
    _UNREADABLE_ENTRY_METADATA_KEY: ClassVar[str] = "unreadable_zip_entries"
    _UNREADABLE_ENTRY_OFFSETS_METADATA_KEY: ClassVar[str] = KNOWN_UNREADABLE_ARCHIVE_ENTRY_OFFSETS_CONFIG_KEY
    _NOT_ZIP_REASON: ClassVar[str] = "skops_not_zip_archive"
    _BAD_ZIP_REASON: ClassVar[str] = "skops_bad_zip_file"
    _SCAN_FAILURE_REASON: ClassVar[str] = "skops_scan_failed"
    _FILE_COUNT_LIMIT_REASON: ClassVar[str] = "skops_archive_file_count_limited"
    _UNCOMPRESSED_SIZE_LIMIT_REASON: ClassVar[str] = "skops_archive_uncompressed_size_limited"
    _STRUCTURED_JSON_PARSE_REASON: ClassVar[str] = "skops_structured_json_parse_failed"
    _CVE_54412_LOADER: ClassVar[str] = "OperatorFuncNode"
    _CVE_54413_LOADER: ClassVar[str] = "MethodNode"

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(config)
        # Security limits for decompression bomb protection
        self.max_file_size = self.config.get("max_skops_file_size", 500 * 1024 * 1024)  # 500MB
        self.max_files_in_archive = self.config.get("max_files_in_archive", 10000)
        self.max_zip_entry_read_size = self.config.get("max_zip_entry_read_size", 10 * 1024 * 1024)

    @staticmethod
    def _record_once(result: ScanResult, key: str, value: str | int) -> bool:
        entries = result.metadata.get(key)
        if not isinstance(entries, list):
            result.metadata[key] = [value]
        elif value in entries:
            return False
        else:
            entries.append(value)
        return True

    def _read_zip_entry_safely(
        self, zip_file: zipfile.ZipFile, info: zipfile.ZipInfo, *, result: ScanResult, zip_path: str
    ) -> bytes | None:
        """Bound decompression and report each skipped name once, retaining all unreadable offsets."""
        limit = self.max_zip_entry_read_size
        filename = info.filename
        details: dict[str, Any]
        try:
            if info.file_size <= limit:
                with open_member(zip_file, info, limit) as entry:
                    content = entry.read(limit + 1)
                if len(content) <= limit:
                    return content
        except (OSError, RuntimeError, NotImplementedError, zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
            self._record_once(result, self._UNREADABLE_ENTRY_OFFSETS_METADATA_KEY, info.header_offset)
            if not self._record_once(result, self._UNREADABLE_ENTRY_METADATA_KEY, filename):
                return None
            reason = self._UNREADABLE_ENTRY_REASON
            name = "Skops ZIP Entry Read"
            message = f"Unable to read ZIP entry {filename} for Skops analysis: {exc}"
            details = {"entry": filename, "exception_type": type(exc).__name__}
            why = "Skops CVE coverage is incomplete because this archive member could not be read."
        else:
            # The nested archive scanner handles numeric arrays.
            if os.path.splitext(filename.lower())[1] in {".npy", ".npz"}:
                return None
            if not self._record_once(result, self._OVERSIZED_ENTRY_METADATA_KEY, filename):
                return None
            reason = self._OVERSIZED_ENTRY_REASON
            name = "Skops Oversized ZIP Entry"
            message = f"Skipped oversized ZIP entry {filename} ({info.file_size} bytes > {limit} byte read limit)"
            details = {"entry": filename, "entry_size": info.file_size, "max_zip_entry_read_size": limit}
            why = (
                "The scanner did not inspect this archive member because reading it would exceed the configured "
                "per-entry limit, so Skops CVE coverage for the archive is incomplete."
            )
        details.update(analysis_incomplete=True, scan_outcome_reason=reason)
        result.add_check(
            name=name,
            passed=False,
            message=message,
            severity=IssueSeverity.INFO,
            location=f"{zip_path}:{filename}",
            details=details,
            why=why,
        )
        mark_archive_scan_incomplete(result, reason)
        return None

    @classmethod
    def can_handle(cls, path: str) -> bool:
        """Check if this scanner can handle the file."""
        if not os.path.isfile(path):
            return False

        ext = os.path.splitext(path)[1].lower()
        if ext == ".skops":
            return True

        return is_skops_archive(path)

    def _detect_loader_cves(self, zip_file: zipfile.ZipFile, result: ScanResult, zip_path: str) -> None:
        """Report each loader independently so a later parse failure cannot hide the earlier finding."""
        loaders = (
            (
                self._CVE_54412_LOADER,
                "CVE-2025-54412",
                "OperatorFuncNode trusted-type confusion",
                "allows arbitrary code execution through malicious OperatorFuncNode "
                "objects that bypass trusted type validation.",
            ),
            (
                self._CVE_54413_LOADER,
                "CVE-2025-54413",
                "MethodNode inconsistency allows dangerous attribute access",
                "allows dangerous attribute access through inconsistent MethodNode objects.",
            ),
        )
        for loader, cve, vulnerability, impact in loaders:
            matches = self._find_structured_loader_references(zip_file, result, zip_path, loader_name=loader)
            if not matches:
                continue
            result.add_check(
                name=f"{cve} Detection",
                passed=False,
                message=f"Detected {loader} patterns - potential {cve} exploitation",
                severity=IssueSeverity.CRITICAL,
                location=zip_path,
                details={
                    "cve_id": cve,
                    "cvss": "9.8 (Critical)",
                    "cwe": "CWE-502: Deserialization of Untrusted Data",
                    "affected_versions": "skops < 0.12.0",
                    "patterns_matched": matches,
                    "vulnerability": vulnerability,
                    "remediation": "Upgrade to skops >= 0.12.0",
                },
                why=f"{cve} {impact} Affected versions: skops < 0.12.0. Remediation: Upgrade to skops >= 0.12.0",
            )

    def _check_protocol_version(self, zip_file: zipfile.ZipFile, result: ScanResult, zip_path: str) -> None:
        """Read optional protocol metadata without treating its absence as a scan failure."""
        with suppress(Exception):
            for filename in zip_file.namelist():
                lower_name = filename.lower()
                if not any(key in lower_name for key in ("schema", "version", "protocol")):
                    continue
                raw = self._read_zip_entry_safely(
                    zip_file, zip_file.getinfo(filename), result=result, zip_path=zip_path
                )
                if raw is None:
                    continue
                content = raw.decode("utf-8", errors="ignore")
                if "PROTOCOL" not in content and "version" not in content.lower():
                    continue
                match = re.search(r"(?:PROTOCOL|version)\s*=\s*['\"]?([0-9.]+)", content, re.IGNORECASE)
                if match:
                    result.add_check(
                        name="Skops Protocol Version Check",
                        passed=True,
                        message=f"Detected skops protocol version: {match[1]}",
                        severity=IssueSeverity.INFO,
                        location=f"{zip_path}:{filename}",
                        details={"protocol_version": match[1], "file": filename},
                    )

    _SKOPS_METADATA_FILES: ClassVar[frozenset[str]] = frozenset({"schema.json", "schema"})
    _CARD_GET_MODEL_PATTERN: ClassVar[re.Pattern[str]] = re.compile(r"\bget_model\b", re.IGNORECASE)
    _CARD_JOBLIB_FALLBACK_PATTERN: ClassVar[re.Pattern[str]] = re.compile(
        r"\bjoblib(?:\.load)?\b|\bpickle\.load\b",
        re.IGNORECASE,
    )
    _CARD_DIRECT_FALLBACK_PATTERN: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(?:joblib|pickle)\.load\b",
        re.IGNORECASE,
    )

    @classmethod
    def _is_skops_metadata(cls, filename: str) -> bool:
        """Exclude only the schema basename from the generic sklearn fallback signal."""
        return os.path.basename(filename).lower() in cls._SKOPS_METADATA_FILES

    @classmethod
    def _contains_card_joblib_fallback_signal(cls, content: str) -> bool:
        """Return True when model-card text references an explicit joblib/pickle fallback."""
        if cls._CARD_DIRECT_FALLBACK_PATTERN.search(content):
            return True

        return bool(cls._CARD_GET_MODEL_PATTERN.search(content) and cls._CARD_JOBLIB_FALLBACK_PATTERN.search(content))

    @staticmethod
    def _contains_malicious_loader_state(value: Any, loader_name: str) -> bool:
        """Return whether decoded Skops JSON contains an exploit-shaped loader node."""
        if isinstance(value, dict):
            if value.get("__loader__") == loader_name:
                if loader_name == SkopsScanner._CVE_54412_LOADER:
                    return value.get("__module__") != "operator"
                if loader_name == SkopsScanner._CVE_54413_LOADER:
                    content = value.get("content")
                    obj = content.get("obj") if isinstance(content, dict) else None
                    if isinstance(obj, dict):
                        return value.get("__module__") != obj.get("__module__") or value.get("__class__") != obj.get(
                            "__class__"
                        )
            return any(SkopsScanner._contains_malicious_loader_state(child, loader_name) for child in value.values())
        elif isinstance(value, list):
            return any(SkopsScanner._contains_malicious_loader_state(child, loader_name) for child in value)
        return False

    def _find_structured_loader_references(
        self,
        zip_file: zipfile.ZipFile,
        result: ScanResult,
        zip_path: str,
        *,
        loader_name: str,
    ) -> list[str]:
        """Find exploit-shaped loader states inside authoritative Skops schema documents."""
        matches: list[str] = []
        for file_info in zip_file.filelist:
            raw_content = self._read_zip_entry_safely(zip_file, file_info, result=result, zip_path=zip_path)
            if raw_content is None or not self._is_skops_metadata(file_info.filename):
                continue
            try:
                decoded = json.loads(raw_content)
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
                if not any(
                    check.name == "Skops Structured JSON Parse Check"
                    and check.details.get("entry") == file_info.filename
                    for check in result.checks
                ):
                    result.add_check(
                        name="Skops Structured JSON Parse Check",
                        passed=False,
                        message=f"Unable to parse Skops JSON entry {file_info.filename}: {exc}",
                        severity=IssueSeverity.INFO,
                        location=f"{zip_path}:{file_info.filename}",
                        details={
                            "entry": file_info.filename,
                            "analysis_incomplete": True,
                            "scan_outcome_reason": self._STRUCTURED_JSON_PARSE_REASON,
                        },
                        why="Structured Skops loader inspection was incomplete for this archive member.",
                    )
                mark_archive_scan_incomplete(result, self._STRUCTURED_JSON_PARSE_REASON)
                continue

            if self._contains_malicious_loader_state(decoded, loader_name):
                matches.append(f"loader: {loader_name} in {file_info.filename}")
        return matches

    @staticmethod
    def _is_plain_readme_member(info: zipfile.ZipInfo, content: bytes) -> bool:
        basename = info.filename.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if not (
            basename == "readme" or (basename.startswith("readme.") and is_declared_text_content_filename(basename))
        ):
            return False
        mode = info.external_attr >> 16
        if stat.S_IFMT(mode) not in {0, stat.S_IFREG} or mode & 0o111 or content.startswith((b"#!", b"\xef\xbb\xbf#!")):
            return False
        if len(content) != info.file_size or not _is_complete_declared_text_payload(content):
            return False
        # The text form of pickle can consist entirely of printable ASCII.
        return not _looks_like_proto0_or_1_pickle(
            content[:PROTO0_1_MAX_PROBE_BYTES], sample_is_prefix=len(content) > PROTO0_1_MAX_PROBE_BYTES
        )

    def _check_unsafe_joblib_fallback(self, zip_file: zipfile.ZipFile, result: ScanResult, zip_path: str) -> None:
        """Classify loader references in the archive and its documentation."""
        joblib_patterns = (b"joblib.load", b"sklearn", b"pickle.load", b"_pickle")
        suspicious_files = []
        files_with_joblib = []
        readme_references = []

        for info in zip_file.filelist:
            content = self._read_zip_entry_safely(zip_file, info, result=result, zip_path=zip_path)
            if content is None:
                continue
            name = info.filename.lower()
            card_fallback = ("card" in name or "readme" in name) and self._contains_card_joblib_fallback_signal(
                content.decode("utf-8", errors="ignore")
            )
            is_metadata = self._is_skops_metadata(info.filename)
            pattern = next((p for p in joblib_patterns if not (is_metadata and p == b"sklearn") and p in content), None)
            if not card_fallback and pattern is None:
                continue
            if self._is_plain_readme_member(info, content):
                readme_references.append(
                    {
                        "file": info.filename,
                        "pattern": pattern.decode("ascii") if pattern is not None else "Card.get_model fallback",
                    }
                )
                continue
            if card_fallback:
                suspicious_files.append(info.filename)
            if pattern is not None:
                files_with_joblib.append({"file": info.filename, "pattern": pattern.decode("ascii")})

        if readme_references:
            result.add_check(
                name="Skops README Loader Reference",
                passed=False,
                message="README documentation references scikit-learn or pickle/joblib loading",
                severity=IssueSeverity.INFO,
                location=zip_path,
                details={"references": readme_references[:10], "total_count": len(readme_references)},
            )

        if suspicious_files:
            result.add_check(
                name="CVE-2025-54886 Detection",
                passed=False,
                message="Detected Card.get_model with potential joblib fallback - CVE-2025-54886 risk",
                severity=IssueSeverity.CRITICAL,
                location=zip_path,
                details={
                    "cve_id": "CVE-2025-54886",
                    "cvss": "8.4 (High)",
                    "cwe": "CWE-502: Deserialization of Untrusted Data",
                    "affected_versions": "skops < 0.13.0",
                    "suspicious_files": suspicious_files,
                    "vulnerability": "Card.get_model silent joblib fallback",
                    "remediation": "Upgrade to skops >= 0.13.0",
                },
                why=(
                    "CVE-2025-54886: Card.get_model silently falls back to unsafe joblib deserialization "
                    "when given a non-ZIP model, enabling arbitrary code execution. "
                    "Affected versions: skops < 0.13.0. Remediation: Upgrade to skops >= 0.13.0"
                ),
            )

        if files_with_joblib:
            result.add_check(
                name="Unsafe Joblib Fallback Detection",
                passed=False,
                message=f"Detected {len(files_with_joblib)} files with joblib/pickle patterns",
                severity=IssueSeverity.WARNING,
                location=zip_path,
                details={
                    "files_with_joblib": files_with_joblib[:10],  # Limit to first 10
                    "total_count": len(files_with_joblib),
                    "risk": "Unsafe deserialization through joblib fallback",
                },
                why=(
                    "Skops files should not contain joblib or pickle deserialization patterns. "
                    "This may indicate use of vulnerable Card.get_model with unsafe fallback."
                ),
            )

    def _scan_archive_members(
        self,
        path: str,
        result: ScanResult,
        archive: zipfile.ZipFile | None = None,
    ) -> None:
        """Recursively scan embedded archive members through the generic ZIP pipeline."""
        if self.config.get(SKIP_COMPOSED_ARCHIVE_MEMBER_SCAN_CONFIG_KEY):
            return

        from .zip_scanner import ZipScanner

        unreadable_offsets = result.metadata.pop(self._UNREADABLE_ENTRY_OFFSETS_METADATA_KEY, ())
        nested_config = dict(self.config)
        known_unreadable_offsets = (
            {offset for offset in unreadable_offsets if isinstance(offset, int) and not isinstance(offset, bool)}
            if isinstance(unreadable_offsets, list)
            else set()
        )

        if known_unreadable_offsets:
            nested_config[KNOWN_UNREADABLE_ARCHIVE_ENTRY_OFFSETS_CONFIG_KEY] = sorted(known_unreadable_offsets)

        existing_reasons = result.metadata.get("scan_outcome_reasons")
        preserved_reasons = (
            [reason for reason in existing_reasons if isinstance(reason, str)]
            if isinstance(existing_reasons, list)
            else []
        )
        zip_scanner = ZipScanner(config=nested_config)
        result.merge(zip_scanner.scan_archive_members(path, archive=archive))
        for reason in preserved_reasons:
            mark_archive_scan_incomplete(result, reason)

    def scan(self, path: str) -> ScanResult:
        """Scan a skops file for security vulnerabilities."""
        result = self._run_preflight_checks(path)
        if not result.success or result.has_errors:
            return result

        file_size = self.get_file_size(path)
        result.metadata["file_size"] = file_size

        from .zip_scanner import ZipPreflightRejected, open_preflighted_zip

        try:
            self.current_file_path = path

            # Verify it's a ZIP file
            magic = read_magic_bytes(path, 4)
            if not magic.startswith(b"PK") and not zipfile.is_zipfile(path):
                result.add_check(
                    name="Skops File Format Check",
                    passed=False,
                    message="File does not appear to be a valid skops file (not a ZIP archive)",
                    severity=IssueSeverity.INFO,
                    location=path,
                    details={"magic_bytes": magic.hex()},
                )
                mark_archive_scan_incomplete(result, self._NOT_ZIP_REASON)
                result.finish(success=False)
                return result

            # Open as ZIP archive
            with open_preflighted_zip(path, self.config) as zip_file:
                # Get file list
                file_list = zip_file.namelist()

                # Check for too many files (decompression bomb indicator)
                if len(file_list) > self.max_files_in_archive:
                    result.add_check(
                        name="Archive Bomb Detection",
                        passed=False,
                        message=(
                            f"Suspicious: Archive contains {len(file_list)} files (max: {self.max_files_in_archive})"
                        ),
                        severity=IssueSeverity.INFO,
                        location=path,
                        details={
                            "file_count": len(file_list),
                            "max_files": self.max_files_in_archive,
                        },
                        why="Excessive number of files may indicate a decompression bomb attack",
                    )
                    mark_archive_scan_incomplete(result, self._FILE_COUNT_LIMIT_REASON)
                    result.finish(success=False)
                    return result

                result.metadata["file_count"] = len(file_list)
                result.metadata["files"] = file_list[:100]  # Store first 100 files

                total_uncompressed_size = sum(file_info.file_size for file_info in zip_file.filelist)
                result.metadata["archive_uncompressed_size"] = total_uncompressed_size

                if total_uncompressed_size > self.max_file_size:
                    result.add_check(
                        name="Archive Uncompressed Size Limit",
                        passed=False,
                        message=(
                            "Suspicious: Archive uncompressed content exceeds configured skops size limit "
                            f"({total_uncompressed_size} bytes > {self.max_file_size} bytes)"
                        ),
                        severity=IssueSeverity.INFO,
                        location=path,
                        details={
                            "archive_uncompressed_size": total_uncompressed_size,
                            "max_skops_file_size": self.max_file_size,
                        },
                        why=(
                            "Large uncompressed archive content may indicate a decompression bomb that can "
                            "exhaust memory during scanning."
                        ),
                    )
                    mark_archive_scan_incomplete(result, self._UNCOMPRESSED_SIZE_LIMIT_REASON)
                    result.finish(success=False)
                    return result

                # Run CVE detection checks (with content analysis)
                self._detect_loader_cves(zip_file, result, path)

                # Check protocol version
                self._check_protocol_version(zip_file, result, path)

                # Check for unsafe joblib fallback
                self._check_unsafe_joblib_fallback(zip_file, result, path)

                # Recursively scan embedded members with the broader scanner suite.
                self._scan_archive_members(path, result, archive=zip_file)

                # Add file integrity check
                self.add_file_integrity_check(path, result)

                result.bytes_scanned += file_size

        except ZipPreflightRejected as exc:
            return exc.result
        except zipfile.BadZipFile:
            result.add_check(
                name="Skops File Format Check",
                passed=False,
                message="Invalid ZIP file - may be corrupted or malicious",
                severity=IssueSeverity.INFO,
                location=path,
            )
            mark_archive_scan_incomplete(result, self._BAD_ZIP_REASON)
            result.finish(success=False)
            return result
        except Exception as e:
            mark_archive_scan_incomplete(result, self._SCAN_FAILURE_REASON)
            result.add_check(
                name="Skops File Scan",
                passed=False,
                message=f"Error scanning skops file: {e}",
                severity=IssueSeverity.INFO,
                location=path,
                details={
                    "exception": str(e),
                    "exception_type": type(e).__name__,
                    "analysis_incomplete": True,
                    "scan_outcome_reason": self._SCAN_FAILURE_REASON,
                },
            )
            result.finish(success=False)
            return result

        result.finish(
            success=not result.has_errors and result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME
        )
        return result
