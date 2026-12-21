"""Content digests for model inventories and cached scan results."""

import hashlib
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from modelaudit.utils.helpers.secure_hasher import (
    SecureFileHasher,
    benchmark_hashing_performance,
    compute_aggregate_hash,
    hash_file_secure,
    verify_file_hash,
)

# b2sum -l 256 of b"abc"
_ABC_HASH = "secure:bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"


def test_aggregate_hash_preserves_sorted_hex_digests_including_duplicates() -> None:
    a, b = "a" * 64, "b" * 64
    assert compute_aggregate_hash([]) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert compute_aggregate_hash([a]) == "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
    # SHA-256 of 64 ASCII a's followed by 128 ASCII b's.
    assert compute_aggregate_hash([b, a, b]) == "c40e34c3f17759f94ff5ebb98799bb39dbd44330bf2f4f21e179068286351650"


def test_full_hash_at_threshold_and_verification_after_replacement(tmp_path: Path) -> None:
    path = tmp_path / "weights.bin"
    path.write_bytes(b"abc")

    assert hash_file_secure(str(path), threshold=3) == _ABC_HASH
    assert verify_file_hash(str(path), _ABC_HASH)
    path.write_bytes(b"abd")
    assert not verify_file_hash(str(path), _ABC_HASH)
    path.unlink()
    assert not verify_file_hash(str(path), _ABC_HASH)


def test_default_threshold_requires_full_hash_through_two_gib() -> None:
    assert SecureFileHasher().full_hash_threshold == 2 * 1024**3


def test_full_hash_falls_back_when_mmap_unavailable(tmp_path: Path) -> None:
    path = tmp_path / "weights.bin"
    path.write_bytes(b"abc")
    hasher = SecureFileHasher()
    hasher.chunk_size = 2
    with patch("mmap.mmap", side_effect=OSError("mapping unavailable")):
        assert hasher.hash_file_with_stat(str(path), path.stat()) == _ABC_HASH


def test_fingerprint_detects_middle_change_with_same_size_and_timestamp(tmp_path: Path) -> None:
    path = tmp_path / "weights.bin"
    # One byte between the first and last 2 MiB samples.
    middle = 2 * 1024 * 1024
    with path.open("wb") as stream:
        stream.truncate(2 * middle + 1)
    before = path.stat()
    digest = hash_file_secure(str(path), threshold=2 * middle)
    assert digest.startswith("fingerprint:")
    assert len(digest.removeprefix("fingerprint:")) == 64

    with path.open("r+b") as stream:
        stream.seek(middle)
        stream.write(b"X")
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))

    assert hash_file_secure(str(path), threshold=2 * middle) != digest


def test_matching_sampled_fingerprint_cannot_verify_file_integrity(tmp_path: Path) -> None:
    path = tmp_path / "weights.bin"
    mib = 1024**2
    with path.open("wb") as stream:
        stream.truncate(8 * mib)
    before = path.stat()
    hasher = SecureFileHasher(full_hash_threshold=mib)
    fingerprint = hasher.hash_file(str(path))
    assert fingerprint.startswith("fingerprint:")
    full_hash = hash_file_secure(str(path))
    assert hasher.verify_hash(str(path), full_hash)
    assert not hasher.verify_hash(str(path), fingerprint.replace("fingerprint:", "secure:"))

    with path.open("r+b") as stream:
        stream.seek(3 * mib + 1)  # Between the 25% and 50% samples.
        stream.write(b"changed")
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))

    assert hasher.hash_file(str(path)) == fingerprint
    assert not hasher.verify_hash(str(path), fingerprint)
    assert not hasher.verify_hash(str(path), full_hash)


def test_secure_hash_rejects_missing_or_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "weights.bin"
    with pytest.raises(ValueError, match="File does not exist"):
        hash_file_secure(str(path))
    path.touch()
    with pytest.raises(ValueError, match="File is empty"):
        hash_file_secure(str(path))


@pytest.mark.parametrize("threshold", [2, 3], ids=["fingerprint", "full"])
def test_secure_hash_propagates_read_failure(tmp_path: Path, threshold: int) -> None:
    path = tmp_path / "weights.bin"
    path.write_bytes(b"abc")
    with (
        patch("modelaudit.utils.helpers.secure_hasher.open", side_effect=PermissionError("access denied")),
        pytest.raises(OSError, match="access denied"),
    ):
        hash_file_secure(str(path), threshold=threshold)


def test_hash_metadata_identifies_full_sampled_and_unknown_digests() -> None:
    info = SecureFileHasher().get_hash_info
    assert info("secure:abc") == {
        "method": "full_hash",
        "algorithm": "blake2b",
        "security_level": "high",
        "hash": "abc",
    }
    assert info("fingerprint:abc") == {
        "method": "enhanced_fingerprint",
        "algorithm": "blake2b",
        "security_level": "medium",
        "hash": "abc",
    }
    assert info("legacy:abc") == {
        "method": "unknown",
        "algorithm": "unknown",
        "security_level": "unknown",
        "hash": "legacy:abc",
    }


def test_benchmark_hashing_performance(tmp_path: Path) -> None:
    path = tmp_path / "weights.bin"
    path.write_bytes(b"abc")
    result = benchmark_hashing_performance(str(path), iterations=2)
    assert result["file_size_mb"] == 3 / 1024**2
    assert result["hash_result"] == _ABC_HASH
    assert result["hash_method"] == "full_hash"
    assert 0 <= result["min_time_seconds"] <= result["avg_time_seconds"] <= result["max_time_seconds"]
    assert result["throughput_mbps"] > 0


def test_benchmark_rejects_missing_input_or_zero_iterations(tmp_path: Path) -> None:
    path = tmp_path / "weights.bin"
    with pytest.raises(ValueError, match="Test file does not exist"):
        benchmark_hashing_performance(str(path))
    path.write_bytes(b"abc")
    with pytest.raises(ValueError, match="Iterations"):
        benchmark_hashing_performance(str(path), iterations=0)


@pytest.mark.parametrize("threshold", [1, 10], ids=["fingerprint", "full"])
def test_rejects_stale_cache_stat(tmp_path: Path, threshold: int) -> None:
    path = tmp_path / "weights.bin"
    path.write_bytes(b"abc")
    original_stat = path.stat()
    replacement = tmp_path / "replacement"
    replacement.write_bytes(b"def")
    replacement.replace(path)

    with pytest.raises(ValueError, match="changed before hashing"):
        SecureFileHasher(threshold).hash_file_with_stat(str(path), original_stat)


@pytest.mark.parametrize("threshold", [1, 10], ids=["fingerprint", "full"])
def test_rejects_growth_during_hash(tmp_path: Path, threshold: int) -> None:
    path = tmp_path / "weights.bin"
    path.write_bytes(b"abc")
    fstat = os.fstat

    def grow_after_open(fd: int) -> os.stat_result:
        opened = fstat(fd)
        if opened.st_size == 3:
            with path.open("ab") as stream:
                stream.write(b"d")
        return opened

    with (
        patch("modelaudit.utils.helpers.secure_hasher.os.fstat", side_effect=grow_after_open),
        pytest.raises(ValueError, match="changed during hashing"),
    ):
        SecureFileHasher(threshold).hash_file(str(path))


@pytest.mark.parametrize("threshold", [1, 10], ids=["fingerprint", "full"])
def test_reject_content_beyond_reported_end(tmp_path: Path, threshold: int) -> None:
    path = tmp_path / "weights.bin"
    path.write_bytes(b"abc")
    stale = path.stat()
    prefix = "secure:" + hashlib.blake2b(b"abc", digest_size=32).hexdigest()
    path.write_bytes(b"abcdefg")
    hasher = SecureFileHasher(threshold)

    with patch.object(os, "stat", return_value=stale), patch.object(os, "fstat", return_value=stale):
        verified_prefix = hasher.verify_hash(str(path), prefix)
        with pytest.raises(ValueError, match="changed during hashing"):
            hasher.hash_file(str(path))
    assert not verified_prefix
