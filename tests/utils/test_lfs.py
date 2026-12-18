"""Git LFS pointer recognition and scan reports."""

from pathlib import Path
from unittest.mock import patch

import pytest

from modelaudit.core import scan_file
from modelaudit.utils.lfs import (
    LFS_MAX_POINTER_SIZE,
    LFSPointerInfo,
    check_lfs_pointer,
    get_lfs_remediation_steps,
    parse_lfs_pointer,
)

_HEADER = b"version https://git-lfs.github.com/spec/v1\n"
_POINTER = b"""version https://git-lfs.github.com/spec/v1
oid sha256:04d7c5a28a1b2c3d4e5f67890123456789abcdef0123456789abcdef01234567
size 7516192768
"""


def test_pointer_scan_reports_missing_weights_and_recovery(tmp_path: Path) -> None:
    path = tmp_path / "model.bin"
    path.write_bytes(_POINTER)
    result = scan_file(str(path))

    assert result.scanner_name == "lfs_check"
    assert not result.success
    (issue,) = result.issues
    assert issue.severity.value == "critical"
    assert issue.location == str(path)
    assert "Git LFS pointer" in issue.message
    details = issue.details
    assert details
    assert details["issue_type"] == "lfs_pointer"
    assert details["file_path"] == str(path)
    assert details["actual_size_bytes"] == len(_POINTER)
    assert details["expected_size_bytes"] == 7516192768
    assert details["expected_size_human"] == "7.0 GB"
    assert details["lfs_version"] == "https://git-lfs.github.com/spec/v1"
    digest = "04d7c5a28a1b2c3d4e5f67890123456789abcdef0123456789abcdef01234567"
    assert details["lfs_oid"] == f"sha256:{digest}"
    assert details["hash_algorithm"] == "sha256"
    assert details["content_hash"] == digest
    assert any("git lfs pull" in step for step in details["remediation"])
    assert any("huggingface-cli download" in step for step in details["remediation"])


def test_malformed_pointer_still_stops_scan(tmp_path: Path) -> None:
    path = tmp_path / "model.bin"
    path.write_bytes(_HEADER + b"size 1024\n")
    result = scan_file(str(path))

    assert result.scanner_name == "lfs_check"
    assert not result.success
    (issue,) = result.issues
    assert issue.severity.value == "critical"
    assert issue.details is not None
    assert issue.details["issue_type"] == "lfs_pointer"
    assert "expected_size_bytes" not in issue.details
    assert "lfs_version" not in issue.details


def test_pickle_reaches_format_scanner(tmp_path: Path) -> None:
    path = tmp_path / "model.pkl"
    path.write_bytes(b"\x80\x04N.")
    result = scan_file(str(path))
    assert result.scanner_name == "pickle"
    assert result.success


def test_pointer_size_limit_is_inclusive(tmp_path: Path) -> None:
    path = tmp_path / "model.bin"
    path.write_bytes(_POINTER.ljust(LFS_MAX_POINTER_SIZE, b"\n"))
    detected, info = check_lfs_pointer(path)
    assert detected and info is not None

    path.write_bytes(_POINTER.ljust(LFS_MAX_POINTER_SIZE + 1, b"\n"))
    assert check_lfs_pointer(path) == (False, None)
    assert parse_lfs_pointer(path) is None


def test_crlf_and_extension_fields_preserve_zero_size(tmp_path: Path) -> None:
    path = tmp_path / "model.bin"
    path.write_bytes(
        b"version https://git-lfs.github.com/spec/v1\r\next-0-foo extra\r\noid sha256:abc123  \r\nsize 0\r\n\r\n"
    )
    assert check_lfs_pointer(path) == (True, LFSPointerInfo("https://git-lfs.github.com/spec/v1", "sha256:abc123", 0))


@pytest.mark.usefixtures("requires_symlinks")
def test_pointer_symlink(tmp_path: Path) -> None:
    source = tmp_path / "blob"
    source.write_bytes(_POINTER)
    alias = tmp_path / "model.bin"
    alias.symlink_to(source)
    detected, info = check_lfs_pointer(alias)
    assert detected and info is not None and info.size == 7516192768


@pytest.mark.parametrize("fields", [b"oid sha256:abc123\n", b"\xff"])
def test_pointer_with_missing_size_or_invalid_encoding(tmp_path: Path, fields: bytes) -> None:
    path = tmp_path / "weights"
    path.write_bytes(_HEADER + fields)
    assert check_lfs_pointer(path) == (True, None)


@pytest.mark.parametrize("header", [b"", b"version https://git-lfs.github.com/spec/v", b"x" + _HEADER])
def test_nonmatching_header(tmp_path: Path, header: bytes) -> None:
    path = tmp_path / "weights"
    path.write_bytes(header)
    assert check_lfs_pointer(path) == (False, None)


def test_parsing_requires_a_version(tmp_path: Path) -> None:
    path = tmp_path / "weights"
    path.write_bytes(b"oid sha256:abc123\nsize 1024\n")
    assert parse_lfs_pointer(path) is None


def test_missing_or_unreadable_file(tmp_path: Path) -> None:
    path = tmp_path / "missing"
    assert check_lfs_pointer(tmp_path) == (False, None)
    assert check_lfs_pointer(path) == (False, None)
    assert parse_lfs_pointer(path) is None
    path.write_bytes(_POINTER)
    with patch.object(Path, "open", side_effect=PermissionError):
        assert check_lfs_pointer(path) == (False, None)


def test_unprefixed_oid_is_preserved() -> None:
    info = LFSPointerInfo("v1", "opaque-id", 100)
    assert info.hash_algorithm == "unknown"
    assert info.content_hash == "opaque-id"


@pytest.mark.parametrize(
    ("size", "label"),
    [(1023, "1023 B"), (1024, "1.0 KB"), (5 * 1024**2, "5.0 MB"), (1024**5, "1.0 PB")],
)
def test_size_units(size: int, label: str) -> None:
    assert LFSPointerInfo("v1", "sha256:abc", size).format_expected_size() == label


def test_download_command_uses_repo_hint() -> None:
    steps = get_lfs_remediation_steps(repo_hint="org/model")
    assert any("huggingface-cli download org/model" in step for step in steps)


def test_lfs_probe_uses_one_bounded_open_even_when_pointer_grows(tmp_path: Path) -> None:
    from io import BytesIO

    path = tmp_path / "model.bin"
    path.write_bytes(_POINTER)
    stream = BytesIO(_POINTER.ljust(8192, b"\n"))
    with patch.object(Path, "open") as opened:
        opened.return_value.__enter__.return_value = stream
        assert check_lfs_pointer(path) == (True, None)
        opened.assert_called_once_with("rb")
    assert stream.tell() == LFS_MAX_POINTER_SIZE + 1


def test_lfs_standalone_parser_accepts_another_version(tmp_path: Path) -> None:
    path = tmp_path / "model.bin"
    path.write_bytes(b"version alternate\roid sha256:abcd\rsize 12\r")
    assert check_lfs_pointer(path) == (False, None)
    assert parse_lfs_pointer(path) == LFSPointerInfo("alternate", "sha256:abcd", 12)


def test_lfs_oversized_declaration_still_reports_missing_weights(tmp_path: Path) -> None:
    path = tmp_path / "model.bin"
    digits = "9" * 400
    path.write_bytes(_HEADER + b"oid sha256:abc\nsize " + digits.encode() + b"\n")
    result = scan_file(str(path))
    assert result.scanner_name == "lfs_check"
    assert not result.success
    (issue,) = result.issues
    assert issue.severity.value == "critical"
    assert issue.details is not None
    assert issue.details["expected_size_human"] == f"{digits} B"


def test_pickle_with_embedded_pointer_cannot_hide_dangerous_global(tmp_path: Path) -> None:
    path = tmp_path / "model.pkl"
    path.write_bytes(b"cos\nsystem\n(Vnever-run\ntR." + _POINTER)
    result = scan_file(str(path))
    assert result.scanner_name == "pickle"
    assert any(issue.rule_code == "S201" and issue.severity.value == "critical" for issue in result.issues)
