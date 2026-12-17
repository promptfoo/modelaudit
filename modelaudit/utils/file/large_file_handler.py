"""Full-file and chunked scanning with progress, timeouts and optional caching."""

import logging
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..helpers.cache_decorator import (
    add_optional_dependency_availability_to_version_context,
    should_bypass_cache_for_file_backed_hdf5,
    should_bypass_cache_for_safetensors_header_limit,
    should_bypass_cache_for_unavailable_hdf5_analysis,
    should_bypass_cache_for_zip_entry_preflight,
    should_defer_hash_for_file_backed_onnx,
)

# Lazy import to avoid circular dependency
if TYPE_CHECKING:
    from ...scanner_results import ScanResult

logger = logging.getLogger(__name__)

# Scanners with a chunk analyzer get chunks only in the (10 GiB, 500 GiB] range.
SMALL_FILE_THRESHOLD = 10 * 1024**3
MEDIUM_FILE_THRESHOLD = 500 * 1024**3
LARGE_FILE_THRESHOLD = 1024**4
DEFAULT_CHUNK_SIZE = 10 * 1024**3

# Legacy module constants, retained for import compatibility.
VERY_LARGE_FILE_THRESHOLD = 2 * 1024**4
LARGE_CHUNK_SIZE = 50 * 1024**3
STREAM_BUFFER_SIZE = 1024**2


class LargeFileHandler:
    """Handler for scanning large model files efficiently."""

    def __init__(
        self,
        file_path: str,
        scanner: Any,
        progress_callback: Callable[[str, float], None] | None = None,
        timeout: int = 3600,
    ):
        self.file_path = file_path
        self.scanner = scanner
        self.progress_callback = progress_callback
        self.timeout = timeout
        self.start_time = time.time()

        self.file_size = os.path.getsize(file_path)
        self.file_name = Path(file_path).name

        # Preserve the strategy labels used by callers and diagnostics.
        if self.file_size <= SMALL_FILE_THRESHOLD:
            self.strategy = "normal"
        elif self.file_size <= MEDIUM_FILE_THRESHOLD:
            self.strategy = "chunked"
        else:
            self.strategy = "streaming" if self.file_size <= LARGE_FILE_THRESHOLD else "optimized"

    def _report_progress(self, message: str, percentage: float) -> None:
        """Report progress if callback is available."""
        if self.progress_callback:
            self.progress_callback(message, percentage)

    def scan(self) -> "ScanResult":
        logger.debug(f"File scan strategy: {self.strategy} for {self.file_name} ({self.file_size:,} bytes)")
        if self.strategy == "chunked":
            return self._scan_chunked()
        return self._scan_normal()

    def _scan_normal(self) -> "ScanResult":
        """All non-chunked strategies must scan the complete file."""
        self._report_progress(f"Scanning {self.file_name}", 0)

        result: ScanResult = self.scanner.scan(self.file_path)

        self._report_progress(f"Completed {self.file_name}", 100)
        return result

    def _scan_chunked(self) -> "ScanResult":
        from ...scanner_results import IssueSeverity, ScanResult

        result = ScanResult(scanner_name=self.scanner.name)
        bytes_processed = 0
        chunk_size = DEFAULT_CHUNK_SIZE
        success = True

        self._report_progress(f"Scanning {self.file_name} in chunks", 0)

        try:
            # For pickle files, we need special handling
            if hasattr(self.scanner, "_scan_pickle_chunks"):
                chunk_result: ScanResult = self.scanner._scan_pickle_chunks(
                    self.file_path, chunk_size, self.progress_callback
                )
                if chunk_result.end_time is None:
                    chunk_result.finish(success=not chunk_result.has_errors)
                return chunk_result

            # Fall back to the scanner's full-file implementation when no chunk
            # analyzer exists so large-file routing cannot bypass detection.
            if not hasattr(self.scanner, "_analyze_chunk"):
                return self._scan_normal()

            analyze_chunk = self.scanner._analyze_chunk

            # For chunk-capable scanners, scan incrementally with progress updates.
            with open(self.file_path, "rb") as f:
                while True:
                    if time.time() - self.start_time > self.timeout:
                        result.add_check(
                            name="Scan Timeout Check",
                            passed=False,
                            message=f"Scan timeout after {self.timeout} seconds",
                            severity=IssueSeverity.WARNING,
                            details={
                                "bytes_processed": bytes_processed,
                                "total_bytes": self.file_size,
                                "percentage": (bytes_processed / self.file_size) * 100,
                            },
                        )
                        success = False
                        break

                    chunk = f.read(chunk_size)
                    if not chunk:
                        break

                    bytes_processed += len(chunk)
                    percentage = (bytes_processed / self.file_size) * 100
                    self._report_progress(
                        f"Scanning {self.file_name}: {bytes_processed:,}/{self.file_size:,} bytes", percentage
                    )

                    # Analyze chunk for patterns
                    chunk_result = analyze_chunk(chunk, bytes_processed)
                    result.merge(chunk_result)

        except Exception as e:
            logger.error(f"Error during chunked scanning: {e}")
            result.add_check(
                name="Chunked Scan",
                passed=False,
                message=f"Scanning error: {e!s}",
                severity=IssueSeverity.WARNING,
                details={"error": str(e)},
            )
            success = False

        result.bytes_scanned = bytes_processed
        self._report_progress(f"Completed {self.file_name}", 100)
        result.finish(success=success and not result.has_errors)
        return result


def should_use_large_file_handler(file_path: str) -> bool:
    try:
        return os.path.getsize(file_path) > SMALL_FILE_THRESHOLD
    except OSError:
        return False


def scan_large_file(
    file_path: str,
    scanner: Any,
    progress_callback: Callable[[str, float], None] | None = None,
    timeout: int = 3600,
) -> "ScanResult":
    """Scan with caching only when header, preflight and dependency checks permit it."""
    config = getattr(scanner, "config", {})

    if should_bypass_cache_for_safetensors_header_limit(file_path, config):
        logger.debug(f"Bypassing large-file cache for bounded SafeTensors header failure: {file_path}")
        return scanner.scan(file_path)  # type: ignore[no-any-return]

    if should_bypass_cache_for_file_backed_hdf5(file_path):
        logger.debug(f"Bypassing large-file cache for file-backed HDF5 inspection: {file_path}")
        return _scan_large_file_internal(file_path, scanner, progress_callback, timeout)

    if should_defer_hash_for_file_backed_onnx(file_path, config):
        logger.debug(f"Bypassing large-file cache for file-backed ONNX inspection: {file_path}")
        return _scan_large_file_internal(file_path, scanner, progress_callback, timeout)

    # If caching is disabled, proceed with direct scan
    if not config.get("cache_enabled", True):
        return _scan_large_file_internal(file_path, scanner, progress_callback, timeout)
    if should_bypass_cache_for_zip_entry_preflight(file_path, config):
        logger.debug(f"Bypassing large-file cache for bounded ZIP entry preflight: {file_path}")
        return _scan_large_file_internal(file_path, scanner, progress_callback, timeout)
    if should_bypass_cache_for_unavailable_hdf5_analysis(file_path):
        logger.debug(f"Bypassing large-file cache because HDF5 analysis is unavailable: {file_path}")
        return _scan_large_file_internal(file_path, scanner, progress_callback, timeout)

    try:
        from ...cache import get_cache_manager
        from ...cache.optimized_config import build_cache_version_context

        cache_manager = get_cache_manager(config.get("cache_dir"), enabled=True)
        version_context = add_optional_dependency_availability_to_version_context(build_cache_version_context(config))

        def cached_large_scan_wrapper(fpath: str) -> dict:
            result = _scan_large_file_internal(fpath, scanner, progress_callback, timeout)
            return result.to_dict(include_private_metadata=True)

        result_dict = cache_manager.cached_scan(
            file_path,
            cached_large_scan_wrapper,
            version_context=version_context,
            include_private_metadata=True,
        )

        from ...utils.helpers.result_conversion import scan_result_from_dict

        return scan_result_from_dict(result_dict)  # type: ignore[no-any-return]

    except Exception as e:
        logger.warning(f"Large file cache error for {file_path}: {e}. Falling back to direct scan.")
        return _scan_large_file_internal(file_path, scanner, progress_callback, timeout)


def _scan_large_file_internal(
    file_path: str,
    scanner: Any,
    progress_callback: Callable[[str, float], None] | None = None,
    timeout: int = 3600,
) -> "ScanResult":
    return LargeFileHandler(file_path, scanner, progress_callback, timeout).scan()
