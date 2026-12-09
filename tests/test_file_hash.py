"""SHA-256 digests used to identify downloaded files."""

from pathlib import Path

import pytest

from modelaudit.utils.helpers.file_hash import compute_sha256_hash


def test_compute_sha256_hash_includes_short_final_binary_chunk(tmp_path: Path) -> None:
    path = tmp_path / "weights.bin"
    path.write_bytes(b"\x00\xff\r\nZ")

    expected = "d08c7643c9bb163f2cd10bdc095b57c97234259fe1e479f73e5d6695b6aa4974"
    assert compute_sha256_hash(path) == expected
    assert compute_sha256_hash(str(path), chunk_size=2) == expected
    path.unlink()


def test_compute_sha256_hash_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "empty.bin"
    path.touch()
    assert compute_sha256_hash(path) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_compute_sha256_hash_invalid_path(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        compute_sha256_hash(tmp_path / "missing.bin")
    with pytest.raises(ValueError, match="Path is not a file"):
        compute_sha256_hash(tmp_path)
