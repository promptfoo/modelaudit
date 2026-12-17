"""Batch cache operations for optimized multi-file scanning."""

import logging
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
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

        def lookup(item: tuple[str, str | None]) -> tuple[str, dict[str, Any] | None]:
            path, key = item
            try:
                if key:
                    result = cache.get_cached_result_by_key(key, file_path=path, version_context=version_context)
                    return path, self.cache_manager._check_dependencies(path, result)
            except Exception as error:
                logger.debug("Batch cache lookup failed for %s: %s", path, error)
            return path, None

        def keyed_paths() -> Iterator[tuple[str, str | None]]:
            # A hit rewrites its access time. Do not race a second lookup of that entry.
            for path in dict.fromkeys(file_paths):
                try:
                    key = cache.generate_cache_key(path, version_context=version_context)
                except Exception as error:
                    logger.debug("Batch cache key failed for %s: %s", path, error)
                    key = None
                yield path, key

        # Resolve caller-local settings on the submitting thread.
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            return dict(executor.map(lookup, keyed_paths()))

    def batch_store(
        self,
        scan_results: list[tuple[str, dict[str, Any], int | None]],
        max_workers: int = 2,
        version_context: dict[str, Any] | None = None,
        expected_file_identities: dict[str, ScannedFileIdentity] | None = None,
    ) -> int:
        """Count persisted results and release all supplied identity monitors."""
        cache = self.cache_manager.cache
        identities = {} if expected_file_identities is None else expected_file_identities

        def store(
            path: str, result: dict[str, Any], duration: int | None, identity: ScannedFileIdentity | None
        ) -> bool:
            try:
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
                # Bind each result and identity together on the calling thread.
                writes = [
                    executor.submit(store, path, result, duration, identities.get(path))
                    for path, result, duration in scan_results
                ]
                return sum(write.result() for write in writes)
        finally:
            release = (
                cache.release_ancestor_identity if cache is not None else ScanResultsCache.release_ancestor_identity
            )
            for identity in identities.values():
                release(identity[-1])

    def prefetch_cache_metadata(self, file_paths: list[str]) -> None:
        """Warm filesystem caches for the first 50 paths without retaining stale identities."""
        cache = self.cache_manager.cache
        if not self.cache_manager.enabled or cache is None:
            return
        # The symlink check lstats every component. No content hash is retained.
        for path in file_paths[:50]:
            with suppress(OSError):
                cache._path_has_symlink_component(path)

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
