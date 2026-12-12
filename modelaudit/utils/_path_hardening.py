"""Internal helpers for non-symlink path hardening."""

from __future__ import annotations

import errno
import os
import platform
import stat
from contextlib import suppress
from pathlib import Path


def _cross_view_ctime_matches(descriptor_ctime_ns: int, path_ctime_ns: int) -> bool:
    """Windows can report different creation times for a file through fstat and stat."""
    return os.name == "nt" or descriptor_ctime_ns == path_ctime_ns


def _file_stat_matches(left: os.stat_result, right: os.stat_result, *, cross_view: bool = False) -> bool:
    """Compare identity and content metadata across reads. Use cross_view for fstat versus stat."""
    return (
        os.path.samestat(left, right)
        and left.st_mode == right.st_mode
        and left.st_size == right.st_size
        and left.st_mtime_ns == right.st_mtime_ns
        and (
            _cross_view_ctime_matches(left.st_ctime_ns, right.st_ctime_ns)
            if cross_view
            else left.st_ctime_ns == right.st_ctime_ns
        )
    )


def read_metadata_bytes(path: Path, size_limit: int, *, follow_symlinks: bool, label: str = "Metadata") -> bytes:
    """Read a bounded regular file, checking identity and stability when refusing symlinks."""

    def open_nonblocking(name: str, flags: int) -> int:
        if not follow_symlinks:
            flags |= getattr(os, "O_NOFOLLOW", 0)
        return os.open(name, flags | getattr(os, "O_NONBLOCK", 0))

    def check_size(info: os.stat_result) -> None:
        if not stat.S_ISREG(info.st_mode) or info.st_size > size_limit:
            raise ValueError(f"{label} must be a regular file of at most {size_limit / 1024**2:g} MiB")

    expected = None if follow_symlinks else path.lstat()
    if expected is not None:
        check_size(expected)
    with open(path, "rb", opener=open_nonblocking) as source:
        info = os.fstat(source.fileno())
        if expected is not None and not _file_stat_matches(info, expected, cross_view=True):
            raise ValueError(f"{label} changed before read")
        check_size(info)
        raw = source.read(info.st_size + 1)
        stable = expected is None or (
            _file_stat_matches(info, os.fstat(source.fileno()))
            and _file_stat_matches(info, path.lstat(), cross_view=True)
        )
        if len(raw) != info.st_size or not stable:
            raise ValueError(f"{label} changed during read")
        return raw


def _darwin_fd_has_extended_acl(fd: int) -> bool:
    """Return whether a macOS descriptor has an extended ACL."""
    if platform.system() != "Darwin":
        return False

    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    try:
        libc.acl_get_fd.argtypes = (ctypes.c_int,)
        libc.acl_get_fd.restype = ctypes.c_void_p
        libc.acl_get_entry.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p))
        libc.acl_valid.argtypes = (ctypes.c_void_p,)
        libc.acl_free.argtypes = (ctypes.c_void_p,)
    except AttributeError as exc:
        raise OSError(errno.ENOSYS, "macOS ACL inspection is unavailable") from exc

    ctypes.set_errno(0)
    acl = libc.acl_get_fd(fd)
    if acl is None:
        error = ctypes.get_errno() or errno.EIO
        if error == errno.ENOENT:  # No FILESEC_ACL on the pinned descriptor.
            return False
        raise OSError(error, os.strerror(error))
    try:
        entry = ctypes.c_void_p()
        ctypes.set_errno(0)
        if libc.acl_get_entry(acl, 0, ctypes.byref(entry)) == 0:  # ACL_FIRST_ENTRY
            return True
        error = ctypes.get_errno() or errno.EIO
        # Darwin reports EINVAL for both an empty ACL and an invalid ACL.
        if error == errno.EINVAL and libc.acl_valid(acl) == 0:
            return False
        raise OSError(error, os.strerror(error))
    finally:
        libc.acl_free(acl)


def _tighten_permissions(path: Path, mode: int) -> None:
    """Best-effort permission hardening for sensitive local paths."""
    if os.name == "nt":
        return

    with suppress(OSError):
        path.chmod(mode)


def _has_symlink_component(path: Path) -> bool:
    """Return True when path or any ancestor is a symlink or unreadable."""
    current = path
    while True:
        try:
            if current.is_symlink():
                return True
        except OSError:
            return True
        if current == current.parent:
            return False
        current = current.parent


def _is_secure_directory(path: Path) -> bool:
    """Return True when the path is a usable non-symlink directory."""
    try:
        return path.exists() and path.is_dir() and not _has_symlink_component(path)
    except OSError:
        return False


def _ensure_secure_directory(path: Path) -> bool:
    """Create a directory when possible and reject symlinked targets."""
    if _has_symlink_component(path):
        return False

    missing_directories: list[Path] = []
    current = path
    while not current.exists():
        missing_directories.append(current)
        if current == current.parent:
            break
        current = current.parent

    try:
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
    except OSError:
        return False

    if not _is_secure_directory(path):
        return False

    for created_dir in missing_directories:
        _tighten_permissions(created_dir, 0o700)
    _tighten_permissions(path, 0o700)
    return True
