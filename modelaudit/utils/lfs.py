"""Identify Git LFS pointers left in place of model weights after checkout."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from os import PathLike
from pathlib import Path
from stat import S_ISREG
from typing import Literal

from modelaudit._size_format import _format_size_scaled

logger = logging.getLogger(__name__)

LFS_SIGNATURE = b"version https://git-lfs.github.com/spec/v1"
# Real pointers use about 130-200 bytes. Allow optional extension fields.
LFS_MAX_POINTER_SIZE = 512
LFS_HEADER_CHECK_SIZE = 50

_VERSION_PATTERN = re.compile(r"^version\s+(.+)$", re.MULTILINE)
_OID_PATTERN = re.compile(r"^oid\s+(.+)$", re.MULTILINE)
_SIZE_PATTERN = re.compile(r"^size\s+(\d+)$", re.MULTILINE)


@dataclass(frozen=True)
class LFSPointerInfo:
    """The declared object, not the size or hash of the local pointer file."""

    version: str
    oid: str
    size: int

    @property
    def hash_algorithm(self) -> str:
        """Extract the hash algorithm from the oid (e.g., 'sha256')."""
        if ":" in self.oid:
            return self.oid.split(":", 1)[0]
        return "unknown"

    @property
    def content_hash(self) -> str:
        """Extract the hash value from the oid (without algorithm prefix)."""
        if ":" in self.oid:
            return self.oid.split(":", 1)[1]
        return self.oid

    def format_expected_size(self) -> str:
        """Keep byte counts exact when the declared size cannot fit in a float."""
        if self.size < 1024:
            return f"{self.size} B"
        try:
            return _format_size_scaled(self.size)
        except OverflowError:
            return f"{self.size} B"


def _probe(
    path: str | PathLike[str], mode: Literal["header", "metadata", "scan"]
) -> tuple[bool, LFSPointerInfo | None]:
    """Read at most one small pointer and one extra byte to detect concurrent growth."""
    file = Path(path)
    detected = False
    try:
        info = file.stat()
        if not S_ISREG(info.st_mode) or info.st_size > LFS_MAX_POINTER_SIZE:
            return False, None

        with file.open("rb") as stream:
            header = stream.read(LFS_HEADER_CHECK_SIZE)
            detected = header.startswith(LFS_SIGNATURE)
            if mode == "header" or (mode == "scan" and not detected):
                return detected, None
            data = header + stream.read(LFS_MAX_POINTER_SIZE + 1 - len(header))

        if len(data) <= LFS_MAX_POINTER_SIZE:
            # Match text-mode universal newlines, including bare CR.
            content = data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
            version = _VERSION_PATTERN.search(content)
            oid = _OID_PATTERN.search(content)
            size = _SIZE_PATTERN.search(content)
            if version and oid and size:
                return detected, LFSPointerInfo(version.group(1).strip(), oid.group(1).strip(), int(size.group(1)))
    except (OSError, ValueError) as exc:
        logger.debug("Error reading LFS pointer %s: %s", path, exc)
    # A malformed or unreadable body must not erase a positive signature.
    return detected, None


def is_lfs_pointer(path: str | PathLike[str]) -> bool:
    """Check the first 50 bytes for a Git LFS v1 signature."""
    return _probe(path, "header")[0]


def parse_lfs_pointer(path: str | PathLike[str]) -> LFSPointerInfo | None:
    """Read version, oid and size fields independently of the v1 signature."""
    return _probe(path, "metadata")[1]


def check_lfs_pointer(path: str | PathLike[str]) -> tuple[bool, LFSPointerInfo | None]:
    """Return (True, None) for a recognized signature with invalid metadata."""
    return _probe(path, "scan")


def get_lfs_issue_details(
    file_path: str | PathLike[str],
    pointer_info: LFSPointerInfo | None,
) -> dict:
    """Include declared size and hash only when all required fields parsed."""
    path = Path(file_path)
    actual_size = path.stat().st_size if path.exists() else 0

    details: dict = {
        "file_path": str(path),
        "actual_size_bytes": actual_size,
        "issue_type": "lfs_pointer",
    }

    if pointer_info:
        details.update(
            {
                "lfs_version": pointer_info.version,
                "lfs_oid": pointer_info.oid,
                "expected_size_bytes": pointer_info.size,
                "expected_size_human": pointer_info.format_expected_size(),
                "hash_algorithm": pointer_info.hash_algorithm,
                "content_hash": pointer_info.content_hash,
            }
        )

    return details


def get_lfs_remediation_steps(repo_hint: str | None = None) -> list[str]:
    """Suggest how to fetch the actual model before scanning it."""
    return [
        "Run 'git lfs pull' in the repository to download the actual file",
        (
            f"Download directly: huggingface-cli download {repo_hint}"
            if repo_hint
            else "Download directly using huggingface-cli download <repo-id> <filename>"
        ),
        "Use the HuggingFace web interface to download the file",
        "Check your Git LFS installation: git lfs install && git lfs pull",
    ]
