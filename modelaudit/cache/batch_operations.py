"""Batch cache operations for optimized multi-file scanning."""

import logging
import os
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .cache_manager import CacheManager
from .cache_policy import should_cache_scan_result
from .scan_results_cache import ScannedFileIdentity, ScanResultsCache

logger = logging.getLogger(__name__)


class BatchCacheOperations:
    """Optimized batch operations for cache management."""

    def __init__(self, cache_manager: CacheManager):
        self.cache_manager = cache_manager

    def batch_lookup(
        self,
        file_paths: list[str],
        max_workers: int = 4,
        version_context: dict[str, Any] | None = None,
    ) -> dict[str, dict[str, Any] | None]:
        """Return one result per path, treating per-file failures as misses."""
        cache = self.cache_manager.cache
        if not self.cache_manager.enabled or cache is None:
            return dict.fromkeys(file_paths)

        def lookup(path: str) -> tuple[str, dict[str, Any] | None]:
            try:
                if cache._path_has_symlink_component(path):
                    return path, None
                file_stat = os.stat(path)
                key = cache.generate_cache_key(path, file_stat=file_stat, version_context=version_context)
                if key:
                    return path, cache.get_cached_result_by_key(
                        key, file_path=path, file_stat=file_stat, version_context=version_context
                    )
            except Exception as error:
                logger.debug("Batch cache lookup failed for %s: %s", path, error)
            return path, None

        # A hit rewrites its access time. Do not race another lookup of the same entry.
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            return dict(executor.map(lookup, dict.fromkeys(file_paths)))

    def batch_store(
        self,
        scan_results: list[tuple[str, dict[str, Any], int | None]],
        max_workers: int = 2,
        version_context: dict[str, Any] | None = None,
        expected_file_identities: dict[str, ScannedFileIdentity] | None = None,
    ) -> int:
        """Count persisted results and release all supplied identity monitors."""
        cache = self.cache_manager.cache
        identities = expected_file_identities or {}

        def store(item: tuple[str, dict[str, Any], int | None]) -> bool:
            path, result, duration = item
            try:
                identity = identities.get(path)
                if identity is None or not should_cache_scan_result(result):
                    return False
                file_stat, file_hash, change_token, ancestors = identity
                return self.cache_manager.store_result(
                    path,
                    result,
                    duration,
                    version_context=version_context,
                    expected_file_stat=file_stat,
                    expected_file_hash=file_hash,
                    expected_change_token=change_token,
                    expected_ancestor_identity=ancestors,
                )
            except Exception as error:
                logger.debug("Batch cache store failed for %s: %s", path, error)
                return False

        try:
            if not self.cache_manager.enabled or cache is None:
                return 0
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                return sum(executor.map(store, scan_results))
        finally:
            release = (
                cache.release_ancestor_identity if cache is not None else ScanResultsCache.release_ancestor_identity
            )
            for identity in identities.values():
                release(identity[-1])

    def prefetch_cache_metadata(self, file_paths: list[str]) -> None:
        """Warm filesystem caches for the first 50 paths without retaining stale identities."""
        generator = self.cache_manager.key_generator
        cache = self.cache_manager.cache
        if not self.cache_manager.enabled or generator is None or cache is None:
            return
        for path in file_paths[:50]:
            try:
                if not cache._path_has_symlink_component(path):
                    generator.generate_key(path)
            except OSError:
                continue

    def get_batch_stats(self) -> dict[str, Any]:
        """Get performance statistics for batch operations."""
        if not self.cache_manager.enabled or not self.cache_manager.key_generator:
            return {"enabled": False}

        key_gen_stats = self.cache_manager.key_generator.get_performance_stats()
        cache_stats = self.cache_manager.get_stats()

        return {
            "enabled": True,
            "key_generation": key_gen_stats,
            "cache_stats": cache_stats,
        }
