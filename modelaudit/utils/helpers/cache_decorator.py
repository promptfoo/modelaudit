"""Unified caching decorator for ModelAudit scanning operations.

This module provides a single, consistent caching interface that eliminates
duplicate caching logic between core.py and scanners/base.py.
"""

import functools
import io
import logging
import os
import time
import zipfile
from collections.abc import Callable
from typing import Any, TypeVar

from ...cache.optimized_config import CacheConfiguration, _extract_config_and_path
from ..file.hdf5 import find_hdf5_signature_offset

logger = logging.getLogger(__name__)
F = TypeVar("F", bound=Callable[..., Any])

_READ_FAILURE_AWARE_CACHE_PROBE_EXTENSIONS = frozenset(
    {
        ".bin",
        ".cmf",
        ".dnn",
        ".engine",
        ".lgb",
        ".lightgbm",
        ".meta",
        ".mlmodel",
        ".npy",
        ".npz",
        ".pb",
        ".pdiparams",
        ".pdmodel",
        ".plan",
        ".rda",
        ".rdata",
        ".rds",
        ".safetensors",
        ".trt",
    }
)
_PYTORCH_READ_LIMIT_DEFERRAL_EXTENSIONS = frozenset({".bin", ".ckpt", ".pkl", ".pt", ".pth"})


def _is_read_failure_aware_scanner_path(file_path: str) -> bool:
    try:
        from ...scanners.manifest_scanner import ManifestScanner
        from ...scanners.metadata_scanner import MetadataScanner
        from ...scanners.text_scanner import TextScanner
    except Exception:
        return False

    return (
        ManifestScanner.can_handle(file_path)
        or MetadataScanner.can_handle(file_path)
        or TextScanner.can_handle(file_path)
    )


def _is_read_failure_aware_content_route(file_path: str) -> bool:
    try:
        from ..file.detection import _looks_like_renamed_r_serialized_header, read_magic_bytes
    except Exception:
        return False

    try:
        return _looks_like_renamed_r_serialized_header(read_magic_bytes(file_path, 16))
    except Exception:
        return False


def should_bypass_cache_for_read_failure_aware_file(file_path: str) -> bool:
    """Bypass stale clean cache entries for formats with explicit read-failure outcomes."""
    extension_is_read_failure_aware = (
        os.path.splitext(file_path)[1].lower() in _READ_FAILURE_AWARE_CACHE_PROBE_EXTENSIONS
    )
    return (
        extension_is_read_failure_aware
        or _is_read_failure_aware_content_route(file_path)
        or _is_read_failure_aware_scanner_path(file_path)
    )


def should_bypass_cache_for_sharded_model(file_path: str) -> bool:
    """Bypass representative-only cache keys for files that can expand to sibling shards."""
    try:
        from ..file.handlers import ShardedModelDetector
    except Exception:
        return False
    return ShardedModelDetector.match_shard_filename(os.path.basename(file_path)) is not None


def should_bypass_cache_for_openvino_sidecar(file_path: str) -> bool:
    """Bypass XML-only cache keys when OpenVINO findings depend on a .bin sidecar."""
    try:
        from ...scanners.openvino_scanner import OpenVinoScanner, openvino_weights_companion_for_xml
    except Exception:
        return False

    if not OpenVinoScanner.can_handle(file_path):
        return False
    weights_path = openvino_weights_companion_for_xml(file_path)
    return weights_path is not None and (weights_path.is_file() or weights_path.is_symlink())


def _jinja_sandbox_availability() -> bool | None:
    try:
        from ...scanners.jinja2_template_scanner import jinja_sandbox_supported
    except Exception:
        return None

    return jinja_sandbox_supported()


def _h5py_availability() -> bool:
    """Return whether Keras HDF5 analysis is available in this process."""
    try:
        from ...scanners.keras_h5_scanner import HAS_H5PY
    except Exception:
        return False

    return HAS_H5PY


def _defusedxml_availability() -> bool:
    """Return whether hardened PMML XML analysis is available in this process."""
    try:
        from ...scanners.pmml_scanner import HAS_DEFUSEDXML
    except Exception:
        return False

    return HAS_DEFUSEDXML


def _openvino_defusedxml_availability() -> bool:
    try:
        from ...scanners.openvino_scanner import openvino_xml_parser_available
    except Exception:
        return False

    return openvino_xml_parser_available()


def add_optional_dependency_availability_to_version_context(version_context: dict[str, Any]) -> dict[str, Any]:
    """Key caches on optional dependencies that change scan coverage."""
    return {
        **version_context,
        "optional_dependency_availability": {
            "jinja_sandbox": _jinja_sandbox_availability(),
            "defusedxml": _defusedxml_availability(),
            "h5py": _h5py_availability(),
            "openvino_defusedxml": _openvino_defusedxml_availability(),
        },
    }


def _hdf5_h5py_availability(file_path: str) -> bool | None:
    """Return h5py availability for validated HDF5 files."""
    if find_hdf5_signature_offset(file_path) is None:
        return None
    return _h5py_availability()


def should_bypass_cache_for_missing_h5py(file_path: str) -> bool:
    """Bypass stale HDF5 cache entries when Keras H5 analysis is unavailable."""
    return _hdf5_h5py_availability(file_path) is False


def should_bypass_cache_for_unavailable_hdf5_analysis(file_path: str) -> bool:
    """Bypass HDF5 caches when the owning scanner cannot currently open the file."""
    is_hdf5 = find_hdf5_signature_offset(file_path) is not None
    has_embedded_keras_hdf5 = _has_embedded_keras_hdf5_weights(file_path)
    if not is_hdf5 and not has_embedded_keras_hdf5:
        return False
    if not _h5py_runtime_available():
        return True
    if has_embedded_keras_hdf5:
        return False

    try:
        from ...scanners.keras_h5_scanner import KerasH5Scanner

        return not KerasH5Scanner.can_handle(file_path)
    except Exception:
        return True


def should_bypass_cache_for_file_backed_hdf5(file_path: str) -> bool:
    """Bypass content-hash cache probes for HDF5 files scanned through bounded file-backed inspection."""
    try:
        from ...scanners.base import DEFAULT_MAX_FILE_READ_SIZE

        file_size = os.path.getsize(file_path)
    except OSError:
        return False
    return file_size > DEFAULT_MAX_FILE_READ_SIZE and find_hdf5_signature_offset(file_path) is not None


def should_defer_hash_for_file_backed_onnx(
    file_path: str,
    config: dict[str, Any],
    file_size: int | None = None,
) -> bool:
    """Avoid whole-file hashes when ONNX uses bounded file-backed inspection."""
    try:
        from ...scanner_selection import allows_protobuf_model_candidate_analyzer, policy_from_config
        from ...scanners.onnx_scanner import OnnxScanner, resolve_onnx_raw_detector_max_bytes
        from ..file.detection import PROTOBUF_MODEL_CANDIDATE_FORMAT, detect_file_format_for_skip_filter

        size = os.path.getsize(file_path) if file_size is None else file_size
        max_bytes = resolve_onnx_raw_detector_max_bytes(config)
        scanner_selection = policy_from_config(config)
    except Exception:
        return False
    if size <= max_bytes:
        return False
    try:
        detected_format = detect_file_format_for_skip_filter(file_path)
    except Exception:
        return scanner_selection.allows("onnx") and OnnxScanner.can_handle(file_path)
    if detected_format == "onnx":
        return scanner_selection.allows("onnx")
    if detected_format == PROTOBUF_MODEL_CANDIDATE_FORMAT:
        return allows_protobuf_model_candidate_analyzer(scanner_selection, "onnx")
    return detected_format == "unknown" and scanner_selection.allows("onnx") and OnnxScanner.can_handle(file_path)


def should_bypass_cache_for_zip_entry_preflight(file_path: str, config: dict[str, Any]) -> bool:
    """Avoid cache probes that materialize an over-limit or inconsistent ZIP directory."""
    try:
        from ...scanner_selection import allows_zip_structure_analysis, policy_from_config
        from ...scanners.zip_scanner import ZipScanner

        if not allows_zip_structure_analysis(policy_from_config(config), file_path):
            return False
        max_entries = int(config.get("max_zip_entries", ZipScanner.DEFAULT_MAX_ENTRIES))
        max_directory_size = ZipScanner.central_directory_size_limit(config)
        return ZipScanner.requires_preflight_result(file_path, max_entries, max_directory_size)
    except (OSError, TypeError, ValueError):
        return False


def _h5py_runtime_available() -> bool:
    """Return whether h5py can create and close an in-memory HDF5 file."""
    if not _h5py_availability():
        return False
    try:
        from ...scanners.keras_h5_scanner import h5py

        with h5py.File(io.BytesIO(), "w"):
            pass
    except Exception:
        return False
    return True


def _has_embedded_keras_hdf5_weights(file_path: str) -> bool:
    """Return whether a Keras ZIP contains its standard HDF5 weights member."""
    try:
        from ...scanners.zip_scanner import ZipPreflightRejected, open_preflighted_zip
        from ..file.detection import _normalize_archive_member_name

        with open_preflighted_zip(file_path) as archive:
            member_names = {
                _normalize_archive_member_name(info.filename)
                for info in archive.infolist()
                if info.filename and not info.is_dir()
            }
    except (OSError, zipfile.BadZipFile, ZipPreflightRejected, UnicodeError, NotImplementedError):
        return False
    return "config.json" in member_names and "model.weights.h5" in member_names


def should_bypass_cache_for_safetensors_header_limit(file_path: str, config: dict[str, Any]) -> bool:
    """Do not key or store terminal bounded outcomes from oversized SafeTensors framing."""
    try:
        from ...scanners.safetensors_scanner import MAX_HEADER_BYTES
        from ..file.detection import should_defer_safetensors_header_limit_hash

        max_header_bytes = int(config.get("max_safetensors_header_bytes", MAX_HEADER_BYTES))
    except (ImportError, TypeError, ValueError):
        return False
    return should_defer_safetensors_header_limit_hash(file_path, max_header_bytes)


def _max_file_read_size_for_hash_deferral(config: dict[str, Any]) -> int:
    from ...scanners.base import BaseScanner

    if "max_file_read_size" in config:
        value = config["max_file_read_size"]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return BaseScanner.default_max_file_read_size
        return value

    if "max_file_size" in config:
        value = config["max_file_size"]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return BaseScanner.default_max_file_read_size

    return BaseScanner.default_max_file_read_size


def _should_defer_hash_for_legacy_pytorch_read_limit(
    file_path: str,
    config: dict[str, Any],
    file_size: int,
    max_file_read_size: int,
) -> bool:
    try:
        from ...scanners.pickle_scanner import (
            PickleScanner,
            _legacy_pytorch_incomplete_sys_info_needs_more_bytes,
            _legacy_pytorch_object_probe_needs_more_bytes,
        )

        scanner = PickleScanner(config=config)
        control_probe_size = min(
            scanner._legacy_pytorch_control_probe_size(file_size),
            max_file_read_size,
        )
        if control_probe_size <= 0:
            return False
        with open(file_path, "rb") as handle:
            control_probe = handle.read(control_probe_size)

            legacy_layout = scanner._legacy_pytorch_layout_for_scan(
                control_probe,
                total_size=file_size,
            )
    except Exception:
        return False
    if legacy_layout is not None:
        return True
    return _legacy_pytorch_incomplete_sys_info_needs_more_bytes(
        control_probe
    ) or _legacy_pytorch_object_probe_needs_more_bytes(control_probe)


def should_defer_hash_for_pytorch_read_limit(
    file_path: str,
    config: dict[str, Any],
    file_size: int | None = None,
) -> bool:
    """Avoid full-file hashes for PyTorch artifacts that scanners inspect with bounded reads."""
    if os.path.splitext(file_path)[1].lower() not in _PYTORCH_READ_LIMIT_DEFERRAL_EXTENSIONS:
        return False
    max_file_read_size = _max_file_read_size_for_hash_deferral(config)
    if max_file_read_size <= 0:
        return False

    try:
        resolved_file_size = os.path.getsize(file_path) if file_size is None else file_size
        with open(file_path, "rb") as handle:
            header = handle.read(4)
    except OSError:
        return False
    if resolved_file_size <= max_file_read_size:
        return False

    if header.startswith(b"PK"):
        try:
            from ..file.detection import is_pytorch_zip_archive

            return is_pytorch_zip_archive(file_path, config)
        except Exception:
            return True

    return _should_defer_hash_for_legacy_pytorch_read_limit(
        file_path,
        config,
        resolved_file_size,
        max_file_read_size,
    )


def _known_uncacheable_scan_result(result: Any) -> bool:
    """Return True for ScanResult objects policy will reject without serialization."""
    try:
        from ...scanner_results import INCONCLUSIVE_SCAN_OUTCOME, ScanResult, normalize_unclassified_scan_failure
    except Exception:
        return False

    if not isinstance(result, ScanResult):
        return False

    normalize_unclassified_scan_failure(result)
    metadata = result.metadata
    return (
        result.success is False
        or bool(metadata.get("operational_error"))
        or bool(metadata.get("analysis_incomplete"))
        or metadata.get("scan_outcome") == INCONCLUSIVE_SCAN_OUTCOME
    )


def _normalize_uncached_scan_result(result: Any) -> Any:
    """Preserve fail-closed ScanResult metadata on direct cache bypasses."""
    try:
        from ...scanner_results import ScanResult, normalize_unclassified_scan_failure
    except Exception:
        return result

    if isinstance(result, ScanResult):
        normalize_unclassified_scan_failure(result)
    return result


def should_bypass_cache_for_max_file_size(file_path: str, config: dict[str, Any], file_size: int) -> bool:
    """Bypass cache key hashing when regular scanning will reject the file size."""
    try:
        max_file_size = int(config.get("max_file_size", 0) or 0)
    except (TypeError, ValueError):
        return False
    if max_file_size <= 0 or file_size <= max_file_size:
        return False

    try:
        from ..file.handlers import should_use_advanced_handler
    except Exception:
        return True

    return not should_use_advanced_handler(file_path)


def _can_cache_file(file_path: str, cache_config: CacheConfiguration, raw_config: dict[str, Any]) -> bool:
    """Check cheap exclusions and bounded format probes before any cache hashing."""
    file_stat = os.stat(file_path)
    file_ext = os.path.splitext(file_path)[1]

    if not os.access(file_path, os.R_OK):
        logger.debug(f"Bypassing cache for unreadable file: {file_path}")
        return False

    if should_bypass_cache_for_read_failure_aware_file(file_path):
        logger.debug(f"Bypassing cache for read-failure-aware scanner: {file_path}")
        return False

    if should_bypass_cache_for_sharded_model(file_path):
        logger.debug(f"Bypassing cache for sharded model family: {file_path}")
        return False

    if should_bypass_cache_for_openvino_sidecar(file_path):
        logger.debug(f"Bypassing cache for OpenVINO sidecar-dependent scan: {file_path}")
        return False

    if should_bypass_cache_for_zip_entry_preflight(file_path, raw_config or {}):
        logger.debug(f"Bypassing cache for bounded ZIP entry preflight: {file_path}")
        return False

    if should_bypass_cache_for_unavailable_hdf5_analysis(file_path):
        logger.debug(f"Bypassing cache because HDF5 analysis is unavailable: {file_path}")
        return False

    if should_bypass_cache_for_file_backed_hdf5(file_path):
        logger.debug(f"Bypassing cache for file-backed HDF5 inspection: {file_path}")
        return False

    if should_defer_hash_for_file_backed_onnx(file_path, raw_config or {}, file_stat.st_size):
        logger.debug(f"Bypassing cache for file-backed ONNX inspection: {file_path}")
        return False

    if not cache_config.should_cache_file(file_stat.st_size, file_ext):
        logger.debug(f"File {file_path} not suitable for caching, calling function directly")
        return False

    if should_bypass_cache_for_safetensors_header_limit(file_path, raw_config or {}):
        logger.debug(f"Bypassing cache for bounded SafeTensors header failure: {file_path}")
        return False
    if should_bypass_cache_for_max_file_size(file_path, raw_config or {}, file_stat.st_size):
        logger.debug(f"Bypassing cache for max_file_size rejection: {file_path}")
        return False
    if should_defer_hash_for_pytorch_read_limit(file_path, raw_config or {}, file_stat.st_size):
        logger.debug(f"Bypassing cache for bounded PyTorch read-limit scan: {file_path}")
        return False

    return True


def _cache_payload(result: Any) -> Any:
    """Keep incomplete results in memory and include private evidence in serialized results."""
    if _known_uncacheable_scan_result(result):
        return result
    if hasattr(result, "to_dict"):
        from ...scanner_results import ScanResult, normalize_unclassified_scan_failure

        if isinstance(result, ScanResult):
            normalize_unclassified_scan_failure(result)
        return result.to_dict(include_private_metadata=True)
    if isinstance(result, dict):
        return result
    logger.warning(f"Unexpected result type {type(result)} for caching")
    return {"result": str(result), "success": True}


def _lookup_or_scan(file_path: str, cache_config: CacheConfiguration, scan: Callable[[], Any]) -> Any:
    """Hold the identity from lookup through a miss scan and any conditional write."""
    from ...cache import get_cache_manager
    from ...cache.cache_policy import should_cache_scan_result

    manager = get_cache_manager(cache_config.cache_dir, enabled=True)
    if manager.cache is None:
        return _normalize_uncached_scan_result(scan())
    version_context = add_optional_dependency_availability_to_version_context(cache_config.get_version_context())
    logger.debug(f"Attempting cached scan for {file_path}")

    identity = None
    try:
        payload, identity = manager.get_cached_result_with_identity(
            file_path,
            version_context=version_context,
            include_private_metadata=True,
        )
        if payload is not None:
            logger.debug(f"Cache hit for {os.path.basename(file_path)}")
        else:
            logger.debug(f"Cache miss for {os.path.basename(file_path)}, performing scan")
            if identity is None:
                logger.debug(f"Bypassing cache store for {file_path}: stable identity unavailable")
                return _normalize_uncached_scan_result(scan())

            file_stat, file_hash, change_token, ancestor_identity = identity
            scan_start = time.perf_counter()
            payload = _cache_payload(scan())
            if not isinstance(payload, dict):
                logger.debug(f"Skipping cache store for known uncacheable result from {os.path.basename(file_path)}")
                return payload
            if should_cache_scan_result(payload):
                manager.store_result(
                    file_path,
                    payload,
                    int((time.perf_counter() - scan_start) * 1000),
                    version_context=version_context,
                    expected_file_stat=file_stat,
                    expected_file_hash=file_hash,
                    expected_change_token=change_token,
                    expected_ancestor_identity=ancestor_identity,
                )
            else:
                logger.debug(f"Skipping cache store for operational result from {os.path.basename(file_path)}")
    finally:
        if identity is not None:
            manager.cache.release_ancestor_identity(identity[-1])

    if isinstance(payload, dict) and "scanner" in payload:
        from .result_conversion import scan_result_from_dict

        logger.debug(f"Converting cached result back to ScanResult for {file_path}")
        return scan_result_from_dict(payload)
    payload.pop("_private_metadata", None)
    return payload


def cached_scan(cache_enabled_key: str = "cache_enabled", cache_dir_key: str = "cache_dir") -> Callable[[F], F]:
    """
    Cache decorator for scan functions that take (path, config) arguments.

    This decorator provides unified caching logic that can be applied to both
    core-level scan functions and scanner-level scan methods.

    Args:
        cache_enabled_key: Config key to check if caching is enabled (default: "cache_enabled")
        cache_dir_key: Config key for cache directory (default: "cache_dir")

    Returns:
        Decorated function with caching support

    Usage:
        @cached_scan()
        def scan_file(path: str, config: Optional[dict] = None) -> ScanResult:
            return scan_model(path, config)

        @cached_scan()
        def scan(self, path: str) -> ScanResult:
            return self._actual_scan(path)
    """

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            raw_config, file_path = _extract_config_and_path(args, kwargs)
            if not file_path:
                logger.debug("No file path found, calling function directly")
                return _normalize_uncached_scan_result(func(*args, **kwargs))

            cache_config = CacheConfiguration(raw_config)
            if not cache_config.enabled:
                logger.debug(f"Cache disabled for {file_path}, calling function directly")
                return _normalize_uncached_scan_result(func(*args, **kwargs))

            # Check if file should be cached based on characteristics
            try:
                if not _can_cache_file(file_path, cache_config, raw_config):
                    return _normalize_uncached_scan_result(func(*args, **kwargs))
            except OSError:
                # File doesn't exist or can't be accessed, call function directly
                logger.debug(f"Cannot access {file_path}, calling function directly")
                return _normalize_uncached_scan_result(func(*args, **kwargs))

            # Use cache manager for cache-enabled operations
            try:
                return _lookup_or_scan(file_path, cache_config, lambda: func(*args, **kwargs))
            except Exception as e:
                logger.warning(f"Cache system error for {file_path}: {e}. Falling back to direct execution.")
                return _normalize_uncached_scan_result(func(*args, **kwargs))

        return wrapper  # type: ignore[return-value]

    return decorator


def scan_with_cache(scan_func: Callable) -> Callable:
    """
    Alternative decorator for explicit caching without configuration keys.

    This is a simpler version that assumes standard config structure.

    Args:
        scan_func: The scan function to wrap with caching

    Returns:
        Cache-wrapped function
    """
    return cached_scan()(scan_func)
