"""Adaptive cache key generation with optimized performance.

This module provides efficient cache key generation that avoids redundant
file system calls and uses size-aware key selection based on file characteristics.
"""

import hashlib
import os
from dataclasses import dataclass

from ..utils.helpers.secure_hasher import SecureFileHasher


@dataclass
class FileFingerprint:
    """Lightweight file fingerprint for efficient cache key generation."""

    path_hash: str
    size: int
    mtime_ns: int
    inode: int
    content_hash: str | None = None  # Lazy-loaded for large files

    @classmethod
    def from_stat(cls, file_path: str, stat_result: os.stat_result) -> "FileFingerprint":
        """Create fingerprint from existing stat result to avoid redundant syscalls."""
        # Use blake2b for fast path hashing (much faster than sha256)
        path_hash = hashlib.blake2b(file_path.encode(), digest_size=8).hexdigest()
        mtime_ns = getattr(stat_result, "st_mtime_ns", int(stat_result.st_mtime * 1_000_000_000))

        return cls(path_hash=path_hash, size=stat_result.st_size, mtime_ns=mtime_ns, inode=stat_result.st_ino)

    @classmethod
    def from_path(cls, file_path: str) -> "FileFingerprint":
        """Create fingerprint with single stat call."""
        stat_result = os.stat(file_path)
        return cls.from_stat(file_path, stat_result)

    def quick_key(self) -> str:
        """Generate fast cache key without content hash (for small files)."""
        return f"{self.path_hash}_{self.size}_{self.mtime_ns}_{self.inode}"

    def secure_key(self, file_path: str, hasher: SecureFileHasher | None = None) -> str:
        """Generate secure cache key with content hash (lazy-loaded)."""
        if self.content_hash is None:
            if hasher is None:
                hasher = SecureFileHasher()
            self.content_hash = hasher.hash_file(file_path)

        return f"{self.quick_key()}_{self.content_hash}"


class AdaptiveCacheKeyGenerator:
    """Optimized cache key generation with size-aware key selection."""

    # Thresholds for cache key strategy
    CONTENT_HASH_THRESHOLD = 10 * 1024 * 1024  # 10MB - use content hash for larger files
    QUICK_KEY_MAX_SIZE = 1 * 1024 * 1024  # 1MB - quick keys for small files

    def __init__(self):
        self.hasher = SecureFileHasher()

    def generate_key_material_with_stat_reuse(
        self,
        file_path: str,
        stat_result: os.stat_result,
        content_hash: str | None = None,
    ) -> tuple[str, str | None]:
        """Generate a cache key plus any content hash already needed for that key."""
        fingerprint = FileFingerprint.from_stat(file_path, stat_result)
        if stat_result.st_size <= self.CONTENT_HASH_THRESHOLD:
            return fingerprint.quick_key(), None
        fingerprint.content_hash = content_hash
        return fingerprint.secure_key(file_path, self.hasher), fingerprint.content_hash

    def generate_key_with_stat_reuse(self, file_path: str, stat_result: os.stat_result) -> str:
        """Generate cache key reusing existing stat result for optimal performance."""
        cache_key, _content_hash = self.generate_key_material_with_stat_reuse(file_path, stat_result)
        return cache_key

    def generate_key(self, file_path: str) -> str:
        """Refresh the stat even on repeated calls so replacements change the key."""
        return self.generate_key_with_stat_reuse(file_path, os.stat(file_path))

    def get_performance_stats(self) -> dict:
        """Get performance statistics for monitoring."""
        return {
            "cached_fingerprints": 0,
            "content_hash_threshold_mb": self.CONTENT_HASH_THRESHOLD / (1024 * 1024),
            "quick_key_max_size_mb": self.QUICK_KEY_MAX_SIZE / (1024 * 1024),
        }
