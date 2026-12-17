"""File digests for the scan cache and model inventories."""

import hashlib
import logging
import os
import re
import stat
import time

from .._path_hardening import _file_stat_matches

logger = logging.getLogger(__name__)
_MIB = 1024**2


class HashVerificationError(Exception):
    """Raised when hash verification fails."""


class SecureFileHasher:
    """Use full BLAKE2b digests through 2 GiB by default, then sampled cache fingerprints."""

    def __init__(self, full_hash_threshold: int = 2 * 1024**3):
        self.full_hash_threshold = full_hash_threshold
        self.chunk_size = 256 * 1024

    def hash_file(self, file_path: str) -> str:
        return self.hash_file_with_stat(file_path, None)

    def hash_file_with_stat(self, file_path: str, file_stat: os.stat_result | None) -> str:
        """Hash a file, optionally checking it against the cache's established identity."""
        return self._hash(file_path, file_stat, force_full=False)

    def _hash(self, file_path: str, file_stat: os.stat_result | None, *, force_full: bool) -> str:
        try:
            expected = file_stat if file_stat is not None else os.stat(file_path)
        except FileNotFoundError as exc:
            raise ValueError(f"File does not exist: {file_path}") from exc
        if not stat.S_ISREG(expected.st_mode):
            raise ValueError(f"File does not exist: {file_path}")
        size = expected.st_size
        if size == 0:
            raise ValueError(f"File is empty: {file_path}")

        if self.chunk_size <= 0:
            raise ValueError("Hash chunk size must be positive")
        start = time.perf_counter()
        sampled = not force_full and size > self.full_hash_threshold
        digest = hashlib.blake2b(digest_size=32)

        def open_nonblocking(name: str, flags: int) -> int:
            return os.open(name, flags | getattr(os, "O_NONBLOCK", 0))

        try:
            with open(file_path, "rb", opener=open_nonblocking) as source:
                opened = os.fstat(source.fileno())
                if not _file_stat_matches(opened, expected, cross_view=True):
                    raise ValueError(f"File changed before hashing: {file_path}")

                ranges = _fingerprint_ranges(size) if sampled else [(0, size)]
                # Reuse the same buffer across overlapping samples and long sequential reads.
                buffer = memoryview(bytearray(min(size, self.chunk_size)))
                for offset, length in ranges:
                    if sampled:
                        source.seek(offset)
                    remaining = min(length, size - offset)
                    while remaining:
                        consumed = source.readinto(buffer[:remaining])
                        if not consumed:
                            raise ValueError(f"File truncated during hashing: {file_path}")
                        digest.update(buffer[:consumed])
                        remaining -= consumed

                # The last sample and full reads both end at the advertised size.
                if source.read(1):
                    raise ValueError(f"File changed during hashing: {file_path}")
                if not _file_stat_matches(opened, os.fstat(source.fileno())) or not _file_stat_matches(
                    expected, os.stat(file_path)
                ):
                    raise ValueError(f"File changed during hashing: {file_path}")
        except OSError as exc:
            raise OSError(f"Failed to hash file {file_path}: {exc}") from exc

        if sampled:
            for value in (size, int(expected.st_mtime), expected.st_ino):
                digest.update(str(value).encode())
        method = "fingerprint" if sampled else "secure"
        logger.debug("%s hash of %s (%d bytes) took %.2fs", method, file_path, size, time.perf_counter() - start)
        return f"{method}:{digest.hexdigest()}"

    def verify_hash(self, file_path: str, expected_hash: str) -> bool:
        """Always verify the whole file. Edits between samples can leave a fingerprint unchanged."""
        try:
            if not re.fullmatch(r"secure:[0-9a-f]{64}", expected_hash):
                return False
            return self._hash(file_path, None, force_full=True) == expected_hash
        except Exception as exc:
            logger.warning(f"Hash verification failed for {file_path}: {exc}")
            return False

    def get_hash_info(self, hash_string: str) -> dict[str, str]:
        """Identify the digest method by its prefix."""
        prefix, separator, value = hash_string.partition(":")
        if separator and prefix == "secure":
            method, level = "full_hash", "high"
        elif separator and prefix == "fingerprint":
            method, level = "enhanced_fingerprint", "medium"
        else:
            return {"method": "unknown", "algorithm": "unknown", "security_level": "unknown", "hash": hash_string}
        return {"method": method, "algorithm": "blake2b", "security_level": level, "hash": value}


def _fingerprint_ranges(size: int) -> list[tuple[int, int]]:
    """Preserve cache sample positions, including overlaps on small files."""
    return [
        (0, 2 * _MIB),
        (size // 4, _MIB),
        (size // 2, _MIB),
        (3 * size // 4, _MIB),
        (max(0, size - 2 * _MIB), 2 * _MIB),
    ]


def hash_file_secure(file_path: str, threshold: int | None = None) -> str:
    """Return a full digest or, above the threshold, a sampled fingerprint."""
    hasher = SecureFileHasher(threshold) if threshold else SecureFileHasher()
    return hasher.hash_file(file_path)


def verify_file_hash(file_path: str, expected_hash: str) -> bool:
    return SecureFileHasher().verify_hash(file_path, expected_hash)


def compute_aggregate_hash(file_hashes: list[str]) -> str:
    """SHA-256 of sorted file digests, preserving duplicates and ignoring file order."""
    return hashlib.sha256("".join(sorted(file_hashes)).encode()).hexdigest()


def benchmark_hashing_performance(test_file_path: str, iterations: int = 3) -> dict:
    """Measure hashing time and throughput for repeated reads of a file."""
    if not os.path.isfile(test_file_path):
        raise ValueError(f"Test file does not exist: {test_file_path}")
    if iterations <= 0:
        raise ValueError("Iterations must be greater than 0")

    hasher = SecureFileHasher()
    file_size = os.path.getsize(test_file_path)
    times = []
    first_hash = None
    for _ in range(iterations):
        start_time = time.perf_counter()
        result = hasher.hash_file(test_file_path)
        times.append(time.perf_counter() - start_time)
        if first_hash is None:
            first_hash = result
        elif result != first_hash:
            raise AssertionError("Hash inconsistency detected!")

    avg_time = sum(times) / len(times)
    return {
        "file_size_mb": file_size / _MIB,
        "avg_time_seconds": avg_time,
        "min_time_seconds": min(times),
        "max_time_seconds": max(times),
        "throughput_mbps": file_size / _MIB / avg_time if avg_time > 0 else float("inf"),
        "hash_method": hasher.get_hash_info(result)["method"],
        "hash_result": result,
    }
