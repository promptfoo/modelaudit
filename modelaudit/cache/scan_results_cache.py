"""File-based scan results cache implementation."""

import hashlib
import json
import logging
import os
import select
import stat
import struct
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from contextlib import ExitStack, suppress
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from functools import cache
from importlib.machinery import (
    SOURCE_SUFFIXES,
    ModuleSpec,
)
from pathlib import Path
from types import ModuleType
from typing import Any, BinaryIO, cast

from modelaudit_picklescan.call_graph import (
    _current_module_source_path,
    _path_importer_resolution_context,
    _read_candidate_fingerprint,
    _resolution_candidate_fingerprint,
    _resolution_context_allows_trusted_cache_population,
    _search_path_has_untrusted_importer,
)
from modelaudit_picklescan.call_graph import _source_resolution_context as _picklescan_source_resolution_context

from ..utils.helpers.secure_hasher import SecureFileHasher
from ..utils.repository_context import REPOSITORY_SCAN_ROOT_CONFIG_KEY
from .adaptive_cache_keys import AdaptiveCacheKeyGenerator
from .optimized_config import CACHE_SCHEMA_VERSION, build_cache_version_context

logger = logging.getLogger(__name__)

_CAPTURE_REPOSITORY_SCAN_ROOT: ContextVar[Path | None] = ContextVar(
    "modelaudit_capture_repository_scan_root",
    default=None,
)

_CALL_GRAPH_SOURCE_FINGERPRINTS_KEY = "call_graph_source_fingerprints"
_CACHE_PRIVATE_KEYS = (_CALL_GRAPH_SOURCE_FINGERPRINTS_KEY, "shard_metadata", "safetensors_structure_validated")
_CALL_GRAPH_READ_FINGERPRINT_MAX_BYTES = 4 * 1024 * 1024
_MAX_SOURCE_FINGERPRINT_CANDIDATES = 4096
_MAX_SOURCE_MODULE_NAME_CHARS = 4096
_PICKLE_CALL_GRAPH_INPUT_KEYS = frozenset({"import_references", "callable_invocations"})
_PICKLE_RESULT_METADATA_KEYS = frozenset({"pickle_report_status", "pickle_verdict", "pickle_source"})
_ResolutionContext = tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]

AncestorEntry = tuple[str, int, int, int, int, int]
_DARWIN_STABLE_SYMLINK_ALIASES = {
    "/tmp": "/private/tmp",
    "/var": "/private/var",
}


class _AncestorPathMonitor:
    """Track replacements of path components without treating sibling churn as a change."""

    _EVENT_STRUCT = struct.Struct("iIII")
    _IN_ATTRIB = 0x00000004
    _IN_MOVED_FROM = 0x00000040
    _IN_MOVED_TO = 0x00000080
    _IN_CREATE = 0x00000100
    _IN_DELETE = 0x00000200
    _IN_DELETE_SELF = 0x00000400
    _IN_MOVE_SELF = 0x00000800
    _IN_UNMOUNT = 0x00002000
    _IN_Q_OVERFLOW = 0x00004000
    _IN_IGNORED = 0x00008000
    _CHILD_EVENT_MASK = _IN_ATTRIB | _IN_MOVED_FROM | _IN_MOVED_TO | _IN_CREATE | _IN_DELETE
    _SELF_EVENT_MASK = _IN_DELETE_SELF | _IN_MOVE_SELF | _IN_UNMOUNT | _IN_IGNORED
    _WATCH_MASK = _CHILD_EVENT_MASK | _SELF_EVENT_MASK

    def __init__(self, file_path: str, ancestor_identity: tuple[AncestorEntry, ...]) -> None:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        init = libc.inotify_init1
        init.argtypes = [ctypes.c_int]
        init.restype = ctypes.c_int
        add_watch = libc.inotify_add_watch
        add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        add_watch.restype = ctypes.c_int

        self._fd = init(os.O_NONBLOCK | os.O_CLOEXEC)
        if self._fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")

        self._self_watches: set[int] = set()
        self._child_names: dict[int, set[str]] = {}
        watched_paths: dict[str, int] = {}

        def watch(path: str) -> int:
            existing = watched_paths.get(path)
            if existing is not None:
                return existing
            descriptor = int(add_watch(self._fd, os.fsencode(path), self._WATCH_MASK))
            if descriptor < 0:
                raise OSError(ctypes.get_errno(), f"inotify_add_watch failed for {path}")
            watched_paths[path] = descriptor
            return descriptor

        try:
            direct_parent = Path(ancestor_identity[0][0])
            self._child_names.setdefault(watch(str(direct_parent)), set()).add(Path(file_path).name)
            for entry in ancestor_identity:
                ancestor = Path(entry[0])
                self._self_watches.add(watch(str(ancestor)))
                self._child_names.setdefault(watch(str(ancestor.parent)), set()).add(ancestor.name)
        except Exception:
            self.close()
            raise

    def changed(self) -> bool:
        if self._fd < 0:
            return True
        while True:
            try:
                data = os.read(self._fd, 64 * 1024)
            except BlockingIOError:
                return False
            except OSError:
                return True
            if not data:
                return True

            offset = 0
            while offset + self._EVENT_STRUCT.size <= len(data):
                descriptor, mask, _cookie, name_length = self._EVENT_STRUCT.unpack_from(data, offset)
                offset += self._EVENT_STRUCT.size
                raw_name = data[offset : offset + name_length]
                offset += name_length
                name = os.fsdecode(raw_name.split(b"\0", 1)[0])
                if mask & self._IN_Q_OVERFLOW:
                    return True
                if descriptor in self._self_watches and mask & self._SELF_EVENT_MASK:
                    return True
                if mask & self._CHILD_EVENT_MASK and name in self._child_names.get(descriptor, set()):
                    return True

    def close(self) -> None:
        if getattr(self, "_fd", -1) >= 0:
            with suppress(OSError):
                os.close(self._fd)
            self._fd = -1

    def __del__(self) -> None:
        self.close()


class _DarwinPathMonitor:
    """Observe vnode replacement without rejecting unrelated directory writes."""

    def __init__(self, file_path: str, ancestor_identity: tuple[AncestorEntry, ...]) -> None:
        select_module: Any = select
        self._queue: Any = None
        self._descriptor_stack: ExitStack | None = None
        self._file_descriptor: int | None = None
        self._attribute_flag = 0
        self._event_error_flag = 0
        self._unsafe_event_seen = False

        try:
            self._queue = select_module.kqueue()
            vnode_filter = select_module.KQ_FILTER_VNODE
            event_flags = select_module.KQ_EV_ADD | select_module.KQ_EV_CLEAR
            change_flags = (
                select_module.KQ_NOTE_DELETE
                | select_module.KQ_NOTE_RENAME
                | select_module.KQ_NOTE_REVOKE
                | select_module.KQ_NOTE_ATTRIB
            )
            self._attribute_flag = select_module.KQ_NOTE_ATTRIB
            self._event_error_flag = getattr(select_module, "KQ_EV_ERROR", 0)
            descriptor_flags = getattr(os, "O_EVTONLY", os.O_RDONLY) | getattr(os, "O_CLOEXEC", 0)
            descriptor_flags |= getattr(os, "O_NOFOLLOW", 0)
            paths = [os.path.abspath(file_path), *(entry[0] for entry in ancestor_identity)]
            self._descriptor_stack = ExitStack()
            events = []
            for path in dict.fromkeys(paths):
                watched_path = _DARWIN_STABLE_SYMLINK_ALIASES.get(path, path)
                descriptor = os.open(watched_path, descriptor_flags)
                try:
                    self._descriptor_stack.callback(os.close, descriptor)
                except BaseException:
                    with suppress(OSError):
                        os.close(descriptor)
                    raise
                if self._file_descriptor is None:
                    self._file_descriptor = descriptor
                events.append(
                    select_module.kevent(
                        descriptor,
                        filter=vnode_filter,
                        flags=event_flags,
                        fflags=change_flags,
                    )
                )
            self._event_count = len(events)
            self._queue.control(events, 0, 0)
        except BaseException:
            # Unwind setup with the active exception before closing the queue.
            try:
                if self._descriptor_stack is not None:
                    self._descriptor_stack.__exit__(*sys.exc_info())
            finally:
                self.close()
            raise

    def discard_validated_file_attribute_event(self) -> None:
        """Discard only pending pure file attribute events after identity validation."""
        if self._queue is None:
            self._unsafe_event_seen = True
            return

        try:
            events = self._queue.control(None, self._event_count, 0)
        except (OSError, ValueError):
            self._unsafe_event_seen = True
            return

        for event in events:
            if (
                getattr(event, "ident", None) != self._file_descriptor
                or getattr(event, "fflags", None) != self._attribute_flag
                or (self._event_error_flag and getattr(event, "flags", 0) & self._event_error_flag)
            ):
                self._unsafe_event_seen = True
                return

    def changed(self) -> bool:
        if self._unsafe_event_seen or self._queue is None:
            return True
        try:
            return bool(self._queue.control(None, self._event_count, 0))
        except (OSError, ValueError):
            return True

    def close(self) -> None:
        queue = getattr(self, "_queue", None)
        self._queue = None
        self._file_descriptor = None
        descriptor_stack = getattr(self, "_descriptor_stack", None)
        self._descriptor_stack = None
        if queue is not None:
            with suppress(OSError):
                queue.close()
        if descriptor_stack is not None:
            with suppress(OSError):
                descriptor_stack.close()

    def __del__(self) -> None:
        self.close()


class _WindowsPathLockMonitor:
    """Prevent file and ancestor replacement while a Windows scan is in flight."""

    _FILE_SHARE_READ = 0x00000001
    _FILE_SHARE_WRITE = 0x00000002
    _OPEN_EXISTING = 3
    _FILE_FLAG_BACKUP_SEMANTICS = 0x02000000

    def __init__(self, file_path: str, ancestor_identity: tuple[AncestorEntry, ...]) -> None:
        import ctypes

        kernel32 = vars(ctypes)["WinDLL"]("kernel32", use_last_error=True)
        create_file = kernel32.CreateFileW
        create_file.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        create_file.restype = ctypes.c_void_p
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [ctypes.c_void_p]
        close_handle.restype = ctypes.c_int

        self._close_handle = close_handle
        self._handles: list[int] = []
        invalid_handle = ctypes.c_void_p(-1).value
        paths = [file_path, *(entry[0] for entry in ancestor_identity)]
        try:
            for path in dict.fromkeys(paths):
                handle = create_file(
                    os.path.abspath(path),
                    0,
                    self._FILE_SHARE_READ | self._FILE_SHARE_WRITE,
                    None,
                    self._OPEN_EXISTING,
                    self._FILE_FLAG_BACKUP_SEMANTICS,
                    None,
                )
                if handle in {None, invalid_handle}:
                    raise OSError(vars(ctypes)["get_last_error"](), f"CreateFileW failed for {path}")
                self._handles.append(int(handle))
        except Exception:
            self.close()
            raise

    def changed(self) -> bool:
        return False

    def close(self) -> None:
        for handle in getattr(self, "_handles", []):
            with suppress(OSError):
                self._close_handle(handle)
        self._handles = []

    def __del__(self) -> None:
        self.close()


class AncestorIdentity(tuple[AncestorEntry, ...]):
    monitor: _AncestorPathMonitor | _DarwinPathMonitor | _WindowsPathLockMonitor | None

    def __new__(
        cls,
        entries: tuple[AncestorEntry, ...] | list[AncestorEntry],
        monitor: _AncestorPathMonitor | _DarwinPathMonitor | _WindowsPathLockMonitor | None = None,
    ) -> "AncestorIdentity":
        identity = super().__new__(cls, entries)
        identity.monitor = monitor
        return identity


ScannedFileIdentity = tuple[os.stat_result, str, int, AncestorIdentity]

_MAX_CHANGE_CLOCK_ADVANCE_WAIT_SECONDS = 2.1
_MAX_IDENTITY_BARRIER_ATTEMPTS = 3
_MAX_IDENTITY_CAPTURE_ATTEMPTS = 5


def _is_sampled_hash(value: object) -> bool:
    return isinstance(value, str) and value.startswith("fingerprint:")


def _source_resolution_context() -> dict[str, list[str]]:
    meta_path, path_hooks, path_importers = _picklescan_source_resolution_context()
    return {
        "meta_path": list(meta_path),
        "path_hooks": list(path_hooks),
        "path_importers": list(path_importers),
    }


def _parse_resolution_context(
    value: object,
) -> _ResolutionContext | None:
    if not isinstance(value, dict):
        return None
    parts: list[tuple[str, ...]] = []
    for name in ("meta_path", "path_hooks", "path_importers"):
        raw_part = value.get(name)
        if not isinstance(raw_part, list) or not all(isinstance(identity, str) for identity in raw_part):
            return None
        parts.append(tuple(raw_part))
    return parts[0], parts[1], parts[2]


def _path_importer_context_status(search_path: object, resolution_context: object) -> tuple[bool, bool]:
    if (
        not isinstance(search_path, list)
        or not all(isinstance(entry, str) for entry in search_path)
        or not isinstance(resolution_context, list)
        or not all(isinstance(identity, str) for identity in resolution_context)
        or _search_path_has_untrusted_importer(search_path)
    ):
        return False, False
    expected = tuple(resolution_context)
    current = _path_importer_resolution_context(search_path)
    if current == expected:
        return True, False
    populated = _resolution_context_allows_trusted_cache_population(((), (), expected), ((), (), current))
    return populated, populated


def _loaded_module_source_override(module_name: str) -> tuple[bool, str | None]:
    if len(module_name) > _MAX_SOURCE_MODULE_NAME_CHARS:
        return True, None

    if module_name not in sys.modules:
        return False, None
    loaded_module = sys.modules[module_name]
    loaded_spec = getattr(loaded_module, "__spec__", None)
    if (
        isinstance(loaded_spec, ModuleSpec)
        and isinstance(loaded_spec.origin, str)
        and loaded_spec.origin.endswith(tuple(SOURCE_SUFFIXES))
    ):
        return True, str(Path(loaded_spec.origin).absolute())
    return True, None


def _loaded_parent_package_names(module_name: str) -> tuple[str, ...]:
    parts = module_name.split(".")
    return tuple(
        parent_name
        for parent_name in (".".join(parts[:index]) for index in range(1, len(parts)))
        if parent_name in sys.modules
    )


def _loaded_package_search_path(module_name: str) -> list[str] | None:
    loaded_module = sys.modules.get(module_name)
    if not isinstance(loaded_module, ModuleType):
        return None
    raw_search_path = vars(loaded_module).get("__path__")
    if not isinstance(raw_search_path, (list, tuple)) or not all(isinstance(entry, str) for entry in raw_search_path):
        return None
    return [str(Path(entry or os.getcwd()).absolute()) for entry in raw_search_path]


@dataclass
class CacheEntry:
    """Data class for cache entries."""

    cache_key: str
    file_info: dict[str, Any]
    version_info: dict[str, Any]
    scan_result: dict[str, Any]
    cache_metadata: dict[str, Any]


@cache
def _picklescan_version() -> str:
    """The installed scanner distribution can upgrade independently of ModelAudit."""
    from importlib.metadata import version

    return version("modelaudit-picklescan")


class ScanResultsCache:
    """
    File-based scan results cache using content hash + version for cache keys.

    Cache structure:
    ~/.modelaudit/cache/scan_results/
    ├── cache_metadata.json
    ├── ab/cd/abcd...ef.json  (hash-based file storage)
    └── xy/zw/xyzw...gh.json
    """

    def __init__(self, cache_dir: str | None = None):
        """
        Initialize the scan results cache.

        Args:
            cache_dir: Optional cache directory path. Defaults to ~/.modelaudit/cache/scan_results
        """
        self.cache_dir = Path(cache_dir or Path.home() / ".modelaudit" / "cache" / "scan_results")
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        self.metadata_file = self.cache_dir / "cache_metadata.json"
        self.hasher = SecureFileHasher()
        self.key_generator = AdaptiveCacheKeyGenerator()
        self._change_clock_probes: dict[int, tuple[BinaryIO, Path]] = {}
        self._change_clock_probe_lock = threading.Lock()
        self._change_clock_probe_condition = threading.Condition(self._change_clock_probe_lock)
        self._active_identity_captures = 0
        self._cache_clear_in_progress = False

        if not self.metadata_file.exists():
            self._create_initial_metadata()

    def get_cached_result(
        self,
        file_path: str,
        version_context: dict[str, Any] | None = None,
        *,
        include_private_metadata: bool = False,
    ) -> dict[str, Any] | None:
        """Look up a result without retaining a monitor for a subsequent scan."""
        cached_result, file_identity = self.get_cached_result_with_identity(
            file_path,
            version_context=version_context,
            include_private_metadata=include_private_metadata,
        )
        if file_identity is not None:
            self.release_ancestor_identity(file_identity[-1])
        return cached_result

    def get_cached_result_with_stat(
        self,
        file_path: str,
        file_stat: os.stat_result,
        version_context: dict[str, Any] | None = None,
        *,
        include_private_metadata: bool = False,
    ) -> dict[str, Any] | None:
        """Reuse a stat hint unless an override needs to perform the lookup."""
        if (
            getattr(self.get_cached_result_with_identity, "__func__", None)
            is not ScanResultsCache.get_cached_result_with_identity
        ):
            return ScanResultsCache.get_cached_result(
                self, file_path, version_context=version_context, include_private_metadata=include_private_metadata
            )
        result, identity = self._get_cached_result_with_identity(
            file_path,
            version_context=version_context,
            file_stat=file_stat,
            include_private_metadata=include_private_metadata,
        )
        if identity is not None:
            self.release_ancestor_identity(identity[-1])
        return result

    def get_cached_result_with_identity(
        self,
        file_path: str,
        version_context: dict[str, Any] | None = None,
        *,
        include_private_metadata: bool = False,
    ) -> tuple[dict[str, Any] | None, ScannedFileIdentity | None]:
        """Return a cache lookup plus the monitored identity reusable by a miss scan."""
        return self._get_cached_result_with_identity(
            file_path,
            version_context=version_context,
            file_stat=None,
            include_private_metadata=include_private_metadata,
        )

    @staticmethod
    def _configured_repository_scan_root(version_context: dict[str, Any] | None) -> Path | None:
        if version_context is None:
            return None
        scan_config = version_context.get("scan_config")
        if not isinstance(scan_config, dict):
            return None
        configured_root = scan_config.get(REPOSITORY_SCAN_ROOT_CONFIG_KEY)
        if not isinstance(configured_root, str):
            return None
        return Path(configured_root).resolve(strict=False)

    def _capture_lookup_identity(
        self,
        file_path: str,
        file_stat: os.stat_result | None,
        scan_root: Path | None,
    ) -> ScannedFileIdentity:
        if getattr(self.capture_file_identity, "__func__", None) is ScanResultsCache.capture_file_identity:
            if scan_root is not None:
                return self._capture_file_identity(file_path, file_stat=file_stat, scan_root=scan_root)
            if file_stat is not None:
                return self._capture_file_identity(file_path, file_stat=file_stat)

        # Preserve the one-argument capture override and its repository context.
        if scan_root is None:
            return self.capture_file_identity(file_path)
        root_token = _CAPTURE_REPOSITORY_SCAN_ROOT.set(scan_root)
        try:
            return self.capture_file_identity(file_path)
        finally:
            _CAPTURE_REPOSITORY_SCAN_ROOT.reset(root_token)

    def _get_cached_result_with_identity(
        self,
        file_path: str,
        version_context: dict[str, Any] | None,
        *,
        file_stat: os.stat_result | None,
        include_private_metadata: bool,
    ) -> tuple[dict[str, Any] | None, ScannedFileIdentity | None]:
        file_identity: ScannedFileIdentity | None = None
        try:
            if self._path_has_symlink_component(file_path):
                logger.debug("Bypassing scan-result cache lookup for symlinked path %s", file_path)
                return None, None

            scan_root = self._configured_repository_scan_root(version_context)
            file_identity = self._capture_lookup_identity(file_path, file_stat, scan_root)
            file_stat, file_hash, _change_token, _ancestor_identity = file_identity
            cache_key = self._generate_cache_key(
                file_path,
                file_stat=file_stat,
                version_context=version_context,
                content_hash=file_hash,
            )
            if not cache_key:
                return None, file_identity

            result = self._lookup_entry(cache_key, (file_path, file_identity), include_private_metadata)
            return result, file_identity
        except Exception as e:
            logger.debug(f"Cache lookup failed for {file_path}: {e}")
            self._record_lookup("cache_misses")
            return None, file_identity
        except BaseException:
            if file_identity is not None:
                self.release_ancestor_identity(file_identity[-1])
            raise

    def get_cached_result_by_key(
        self,
        cache_key: str,
        *,
        file_path: str | None = None,
        file_stat: os.stat_result | None = None,
        version_context: dict[str, Any] | None = None,
        include_private_metadata: bool = False,
    ) -> dict[str, Any] | None:
        """Check a precomputed key, validating the source when provided."""
        file_identity: ScannedFileIdentity | None = None
        source = None
        try:
            if file_path is not None:
                if self._path_has_symlink_component(file_path):
                    logger.debug("Bypassing scan-result cache lookup for symlinked path %s", file_path)
                    return None
                if not self._get_cache_file_path(cache_key).exists():
                    self._record_lookup("cache_misses")
                    return None
                scan_root = self._configured_repository_scan_root(version_context)
                # Keyed lookups outside a repository capture a fresh stat.
                file_identity = self._capture_lookup_identity(
                    file_path,
                    file_stat if scan_root is not None else None,
                    scan_root,
                )
                source = file_path, file_identity
                if self._path_has_symlink_component(file_path):
                    logger.debug("Bypassing scan-result cache lookup for symlinked path %s", file_path)
                    return None

            return self._lookup_entry(cache_key, source, include_private_metadata, precomputed_key=True)
        except Exception as e:
            logger.debug(f"Cache lookup failed for key {cache_key[:8]}...: {e}")
            self._record_lookup("cache_misses")
            return None
        finally:
            if file_identity is not None:
                self.release_ancestor_identity(file_identity[-1])

    def _lookup_entry(
        self,
        cache_key: str,
        source: tuple[str, ScannedFileIdentity] | None,
        include_private_metadata: bool,
        *,
        precomputed_key: bool = False,
    ) -> dict[str, Any] | None:
        """Use the same validation and accounting for both lookup paths."""
        path = self._get_cache_file_path(cache_key)
        if not path.exists():
            self._record_lookup("cache_misses")
            return None
        with open(path, encoding="utf-8") as f:
            entry = json.load(f)
        # A retained key bypasses schema invalidation and sample rejection in _generate_cache_key.
        version = entry.get("version_info") if isinstance(entry, dict) else None
        if (
            not isinstance(version, dict)
            or version.get("cache_schema_version") != CACHE_SCHEMA_VERSION
            or (precomputed_key and any(version.get(k) != v for k, v in self._policy_versions().items()))
            or (precomputed_key and _is_sampled_hash(entry.get("file_info", {}).get("hash")))
        ):
            valid = False
        elif source is None:
            valid = self._call_graph_source_fingerprints_are_valid(entry)
        else:
            file_path, identity = source
            if precomputed_key and cache_key != self._generate_cache_key(
                file_path, file_stat=identity[0], content_hash=identity[1], version_info=version
            ):
                # The entry can still be valid at its original path.
                self._record_lookup("cache_misses")
                return None
            valid = self._cache_entry_matches_identity(entry, identity)
        if not valid:
            path.unlink()
            self._record_lookup("cache_misses")
            return None

        self._update_cached_entry_access(path, entry)
        if source is not None and not self._file_identity_matches(*source):
            self._record_lookup("cache_misses")
            return None

        self._record_lookup("cache_hits")
        logger.debug("Cache hit for key %s...", cache_key[:8])
        return self._result_from_cache_entry(entry, include_private_metadata=include_private_metadata)

    @staticmethod
    def _update_cached_entry_access(cache_file_path: Path, cache_entry: dict[str, Any]) -> None:
        cache_entry["cache_metadata"]["access_count"] += 1
        cache_entry["cache_metadata"]["last_access"] = time.time()
        try:
            ScanResultsCache._publish_entry(cache_file_path, cache_entry)
        except OSError as error:
            logger.debug("Failed to update cache access metadata for %s: %s", cache_file_path.name, error)

    @staticmethod
    def _publish_entry(
        cache_file_path: Path, cache_entry: dict[str, Any], verify: Callable[[], bool] | None = None
    ) -> bool:
        """Write privately and recheck the source before making a new result visible."""
        temporary_cache_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=cache_file_path.parent,
                prefix=f".{cache_file_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as cache_file:
                temporary_cache_path = Path(cache_file.name)
                json.dump(cache_entry, cache_file, indent=2)
            if verify is not None and not verify():
                return False
            os.replace(temporary_cache_path, cache_file_path)
            temporary_cache_path = None
            return True
        finally:
            if temporary_cache_path is not None:
                with suppress(OSError):
                    temporary_cache_path.unlink(missing_ok=True)

    @staticmethod
    def _result_from_cache_entry(
        cache_entry: dict[str, Any],
        *,
        include_private_metadata: bool,
    ) -> dict[str, Any]:
        scan_result = cache_entry["scan_result"]
        if not isinstance(scan_result, dict):
            return scan_result  # type: ignore[no-any-return]
        result = dict(scan_result)
        metadata = result.get("metadata")
        public_fingerprint_metadata = None
        if isinstance(metadata, dict):
            metadata = dict(metadata)
            public_fingerprint_metadata = metadata.pop(_CALL_GRAPH_SOURCE_FINGERPRINTS_KEY, None)
            result["metadata"] = metadata
        if not include_private_metadata:
            result.pop("_private_metadata", None)
            return result

        cache_metadata = cache_entry.get("cache_metadata")
        restored = {
            key: cache_metadata[key]
            for key in _CACHE_PRIVATE_KEYS
            if isinstance(cache_metadata, dict) and cache_metadata.get(key) is not None
        }
        if public_fingerprint_metadata is not None:
            restored.setdefault(_CALL_GRAPH_SOURCE_FINGERPRINTS_KEY, public_fingerprint_metadata)
        if restored:
            private_metadata = result.get("_private_metadata")
            result["_private_metadata"] = {
                **(private_metadata if isinstance(private_metadata, dict) else {}),
                **restored,
            }
        return result

    def store_result(
        self,
        file_path: str,
        scan_result: dict[str, Any],
        scan_duration_ms: int | None = None,
        version_context: dict[str, Any] | None = None,
        expected_file_stat: os.stat_result | None = None,
        expected_file_hash: str | None = None,
        expected_change_token: int | None = None,
        expected_ancestor_identity: AncestorIdentity | None = None,
    ) -> bool:
        """Store only if the monitored file still matches its pre-scan identity."""
        try:
            if self._path_has_symlink_component(file_path):
                logger.debug("Skipping cache store for symlinked path %s", file_path)
                return False
            if (
                expected_file_stat is None
                or expected_file_hash is None
                or expected_change_token is None
                or expected_ancestor_identity is None
            ):
                logger.debug("Skipping cache store for %s: missing expected file identity", file_path)
                return False

            def observed_stat(phase: str, token_subject: str = "file", *, poll_monitor: bool) -> os.stat_result | None:
                current = os.stat(file_path)
                if not self._stat_matches(current, expected_file_stat):
                    logger.debug(f"Skipping cache store for %s: file metadata changed {phase}", file_path)
                    return None
                if self._get_file_change_token(file_path, current) != expected_change_token:
                    logger.debug(f"Skipping cache store for %s: {token_subject} changed {phase}", file_path)
                    return None
                if (
                    poll_monitor and self._ancestor_monitor_changed(expected_ancestor_identity)
                ) or not self._ancestor_identity_matches_for_store(
                    expected_ancestor_identity,
                    self._capture_ancestor_identity(file_path),
                ):
                    logger.debug(f"Skipping cache store for %s: ancestor path changed {phase}", file_path)
                    return None
                return current

            def settled_stat(phase: str, settling: str, token_subject: str = "file") -> os.stat_result | None:
                # Reads can update atime. Validate before discarding that event, then poll again.
                if observed_stat(phase, token_subject, poll_monitor=False) is None:
                    return None
                self._discard_validated_file_attribute_event(expected_ancestor_identity)
                return observed_stat(settling, poll_monitor=True)

            pre_hash_stat = settled_stat("during scan", "while starting store", "file change token")
            if pre_hash_stat is None:
                return False
            verified_current_hash = self.hasher.hash_file_with_stat(file_path, pre_hash_stat)
            if verified_current_hash != expected_file_hash:
                logger.debug("Skipping cache store for %s: file hash changed during scan", file_path)
                return False
            file_stat = settled_stat("during verification", "while settling monitor")
            if file_stat is None:
                return False

            version_info = self._get_version_info(version_context)
            if version_info is None:
                return False

            # Pass file_stat to avoid redundant calls
            cache_key = self._generate_cache_key(
                file_path,
                file_stat=file_stat,
                version_context=version_context,
                version_info=version_info,
                content_hash=verified_current_hash,
            )
            if not cache_key:
                return False

            mtime_ns = getattr(file_stat, "st_mtime_ns", int(file_stat.st_mtime * 1_000_000_000))
            private_metadata = scan_result.get("_private_metadata") if isinstance(scan_result, dict) else None
            cache_private_metadata = {
                key: private_metadata[key]
                for key in _CACHE_PRIVATE_KEYS
                if isinstance(private_metadata, dict) and private_metadata.get(key) is not None
            }
            persisted_scan_result = dict(scan_result)
            persisted_scan_result.pop("_private_metadata", None)

            cache_entry = CacheEntry(
                cache_key=cache_key,
                file_info={
                    "hash": verified_current_hash,
                    "size": file_stat.st_size,
                    "original_name": os.path.basename(file_path),
                    "mtime": file_stat.st_mtime,
                    "mtime_ns": mtime_ns,
                },
                version_info=version_info,
                scan_result=persisted_scan_result,
                cache_metadata={
                    "scanned_at": time.time(),
                    "last_access": time.time(),
                    "access_count": 1,
                    "scan_duration_ms": scan_duration_ms,
                    "file_format": self._detect_file_format(file_path),
                    **cache_private_metadata,
                },
            )

            cache_file_path = self._get_cache_file_path(cache_key)
            cache_file_path.parent.mkdir(parents=True, exist_ok=True)
            return self._publish_entry(
                cache_file_path,
                asdict(cache_entry),
                lambda: observed_stat("during persistence", poll_monitor=True) is not None,
            )

        except Exception as e:
            logger.debug(f"Failed to cache result for {file_path}: {e}")
            return False
        finally:
            self.release_ancestor_identity(expected_ancestor_identity)

    def capture_file_identity(self, file_path: str) -> ScannedFileIdentity:
        """Capture a stable stat, content hash, and platform change token before scanning."""
        scan_root = _CAPTURE_REPOSITORY_SCAN_ROOT.get()
        if scan_root is None:
            return self._capture_file_identity(file_path, file_stat=None)
        return self._capture_file_identity(
            file_path,
            file_stat=None,
            scan_root=scan_root,
        )

    def _capture_file_identity(
        self,
        file_path: str,
        *,
        file_stat: os.stat_result | None,
        scan_root: Path | None = None,
    ) -> ScannedFileIdentity:
        with self._change_clock_probe_condition:
            while self._cache_clear_in_progress:
                self._change_clock_probe_condition.wait()
            self._active_identity_captures += 1

        try:
            if scan_root is None:
                return self._capture_file_identity_leased(file_path, file_stat=file_stat)
            return self._capture_file_identity_leased(
                file_path,
                file_stat=file_stat,
                scan_root=scan_root,
            )
        finally:
            with self._change_clock_probe_condition:
                self._active_identity_captures -= 1
                if self._active_identity_captures == 0:
                    self._change_clock_probe_condition.notify_all()

    def _capture_file_identity_leased(
        self,
        file_path: str,
        *,
        file_stat: os.stat_result | None,
        scan_root: Path | None = None,
    ) -> ScannedFileIdentity:
        if self._path_has_symlink_component(file_path):
            raise ValueError(f"Symlinked paths are not cacheable: {file_path}")

        last_change_error: ValueError | None = None
        stat_hint = file_stat
        for _capture_attempt in range(_MAX_IDENTITY_CAPTURE_ATTEMPTS):
            preliminary_stat = stat_hint if stat_hint is not None else os.stat(file_path)
            stat_hint = None
            if scan_root is None:
                probe = self._get_change_clock_probe(file_path, preliminary_stat.st_dev)
            else:
                probe = self._get_change_clock_probe(
                    file_path,
                    preliminary_stat.st_dev,
                    scan_root=scan_root,
                )
            preliminary_change_token = self._get_file_change_token(file_path, preliminary_stat)
            preliminary_ancestor_identity = self._capture_ancestor_identity(file_path)

            for _attempt in range(_MAX_IDENTITY_BARRIER_ATTEMPTS):
                barrier_token = self._advance_change_clock(
                    file_path,
                    probe,
                    preliminary_change_token,
                    preliminary_ancestor_identity,
                )
                if self._path_has_symlink_component(file_path):
                    raise ValueError(f"Symlinked paths are not cacheable: {file_path}")
                initial_stat = os.stat(file_path)
                initial_change_token = self._get_file_change_token(file_path, initial_stat)
                initial_ancestor_identity = self._capture_ancestor_identity(file_path)
                newest_initial_token = self._newest_identity_change_token(
                    initial_change_token,
                    initial_ancestor_identity,
                )
                if newest_initial_token < barrier_token:
                    break
                preliminary_change_token = initial_change_token
                preliminary_ancestor_identity = initial_ancestor_identity
            else:
                last_change_error = ValueError(f"Cache identity barrier did not settle: {file_path}")
                time.sleep(0.01)
                continue

            monitored_ancestor_identity = self._monitor_ancestor_identity(file_path, initial_ancestor_identity)
            try:
                monitored_stat = os.stat(file_path)
                if (
                    not self._stat_matches(initial_stat, monitored_stat)
                    or initial_change_token != self._get_file_change_token(file_path, monitored_stat)
                    or not self._ancestor_identity_matches(
                        initial_ancestor_identity,
                        self._capture_ancestor_identity(file_path),
                    )
                ):
                    raise ValueError(f"File changed while starting cache identity monitor: {file_path}")

                content_hash = self.hasher.hash_file_with_stat(file_path, initial_stat)
                verified_stat = os.stat(file_path)
                verified_change_token = self._get_file_change_token(file_path, verified_stat)
                verified_ancestor_identity = self._capture_ancestor_identity(file_path)

                if (
                    not self._stat_matches(initial_stat, verified_stat)
                    or initial_change_token != verified_change_token
                    or not self._ancestor_identity_matches_for_store(
                        monitored_ancestor_identity,
                        verified_ancestor_identity,
                    )
                ):
                    raise ValueError(f"File changed while capturing cache identity: {file_path}")

                self._discard_validated_file_attribute_event(monitored_ancestor_identity)
                settled_stat = os.stat(file_path)
                settled_change_token = self._get_file_change_token(file_path, settled_stat)
                settled_ancestor_identity = self._capture_ancestor_identity(file_path)

                if (
                    not self._stat_matches(initial_stat, settled_stat)
                    or initial_change_token != settled_change_token
                    or self._ancestor_monitor_changed(monitored_ancestor_identity)
                    or not self._ancestor_identity_matches_for_store(
                        monitored_ancestor_identity,
                        settled_ancestor_identity,
                    )
                ):
                    raise ValueError(f"File changed while settling cache identity monitor: {file_path}")

                return (
                    settled_stat,
                    content_hash,
                    settled_change_token,
                    monitored_ancestor_identity,
                )
            except ValueError as exc:
                self.release_ancestor_identity(monitored_ancestor_identity)
                if str(exc).startswith("File changed while"):
                    last_change_error = exc
                    time.sleep(0.01)
                    continue
                raise
            except BaseException:
                self.release_ancestor_identity(monitored_ancestor_identity)
                raise

        raise ValueError(f"File kept changing while capturing cache identity: {file_path}") from last_change_error

    @staticmethod
    def _close_change_clock_probe(probe: BinaryIO) -> None:
        """Close a probe, including a previously closed tempfile wrapper."""
        close_failed = False
        try:
            probe.close()
        except OSError:
            close_failed = True

        if not probe.closed and not close_failed:
            underlying_probe = getattr(probe, "file", None)
            wrapper_closer = getattr(probe, "_closer", None)
            if (
                underlying_probe is not None
                and underlying_probe is not probe
                and getattr(wrapper_closer, "file", None) is underlying_probe
                and getattr(wrapper_closer, "close_called", False)
            ):
                with suppress(OSError):
                    cast(BinaryIO, underlying_probe).close()

    def _get_change_clock_probe(
        self,
        file_path: str,
        file_device: int,
        *,
        scan_root: Path | None = None,
    ) -> BinaryIO:
        """Return a reusable probe whose inode lives on the scanned file's filesystem."""
        with self._change_clock_probe_lock:
            try:
                scanned_parent = Path(file_path).resolve(strict=False).parent
                normalized_scan_root = scan_root.resolve(strict=False) if scan_root is not None else None
            except (OSError, RuntimeError) as exc:
                raise ValueError(f"No writable cache identity probe directory for: {file_path}") from exc
            protected_root = normalized_scan_root or scanned_parent

            existing = self._change_clock_probes.get(file_device)
            if existing is not None:
                try:
                    existing_directory = existing[1].resolve(strict=False)
                except (OSError, RuntimeError) as exc:
                    raise ValueError(f"No writable cache identity probe directory for: {file_path}") from exc
                if os.name == "nt" and (
                    existing_directory == protected_root or protected_root in existing_directory.parents
                ):
                    if normalized_scan_root is None or self._active_identity_captures > 1:
                        raise ValueError(f"No writable cache identity probe directory for: {file_path}")

                    existing_probe = existing[0]
                    self._close_change_clock_probe(existing_probe)
                    if not existing_probe.closed:
                        raise ValueError(f"No writable cache identity probe directory for: {file_path}")
                    self._change_clock_probes.pop(file_device, None)
                else:
                    return existing[0]

            if os.name == "nt":
                # Windows keeps TemporaryFile names visible and locked until close, so a
                # probe is observable to every concurrent scan that walks the directory
                # holding it. Ancestors are only reached when the temp and cache
                # directories live on another volume; walk them outermost-first so the
                # fallback settles near the volume root instead of inside a deep tree
                # that an unrelated scan is enumerating.
                candidates = [Path(tempfile.gettempdir()), self.cache_dir]
                candidates.extend(reversed(protected_root.parents))
            else:
                candidates = [self.cache_dir, Path(tempfile.gettempdir())]
                candidates.extend((scanned_parent, *scanned_parent.parents))

            checked: set[Path] = set()
            for candidate in candidates:
                try:
                    normalized_candidate = candidate.resolve(strict=False)
                except (OSError, RuntimeError):
                    continue
                if os.name == "nt" and (
                    normalized_candidate == protected_root or protected_root in normalized_candidate.parents
                ):
                    continue
                if normalized_candidate in checked:
                    continue
                checked.add(normalized_candidate)
                if not self._directory_is_on_device(candidate, file_device):
                    continue

                probe: BinaryIO | None = None
                try:
                    # Keep the probe open so nested captures do not mutate ancestor directories.
                    probe = tempfile.TemporaryFile(  # noqa: SIM115
                        mode="w+b",
                        prefix=".modelaudit-cache-clock-",
                        dir=candidate,
                    )
                    if os.fstat(probe.fileno()).st_dev != file_device:
                        probe.close()
                        continue
                    self._change_clock_probes[file_device] = (probe, candidate)
                    return probe
                except OSError:
                    if probe is not None:
                        with suppress(OSError):
                            probe.close()

        raise ValueError(f"No writable cache identity probe directory for: {file_path}")

    @staticmethod
    def _directory_is_on_device(directory: Path, device: int) -> bool:
        try:
            return directory.is_dir() and directory.stat().st_dev == device
        except OSError:
            return False

    def _advance_change_clock(
        self,
        file_path: str,
        probe: BinaryIO,
        file_change_token: int,
        ancestor_identity: AncestorIdentity,
    ) -> int:
        """Advance the filesystem change clock past the captured identity or decline caching."""
        file_stat = os.stat(file_path)
        if os.fstat(probe.fileno()).st_dev != file_stat.st_dev:
            raise ValueError(f"Cache identity probe is on a different filesystem: {file_path}")

        newest_captured_token = self._newest_identity_change_token(
            file_change_token,
            ancestor_identity,
        )

        deadline = time.monotonic() + _MAX_CHANGE_CLOCK_ADVANCE_WAIT_SECONDS
        while time.monotonic() < deadline:
            probe_token = self._touch_change_clock_probe(probe)
            if probe_token > newest_captured_token:
                return probe_token
            time.sleep(0.001)

        raise ValueError(f"Filesystem change clock did not advance for cache identity: {file_path}")

    @staticmethod
    def _newest_identity_change_token(
        file_change_token: int,
        ancestor_identity: AncestorIdentity,
    ) -> int:
        captured_tokens = [file_change_token]
        if os.name != "nt":
            captured_tokens.extend(entry[-1] for entry in ancestor_identity)
        return max(captured_tokens)

    def _touch_change_clock_probe(self, probe: BinaryIO) -> int:
        if os.name != "nt":
            os.utime(probe.fileno(), None)
            probe_stat = os.fstat(probe.fileno())
            return self._get_file_change_token("", probe_stat)

        import msvcrt

        probe.seek(0)
        probe.truncate(0)
        probe.write(b"\0")
        probe.flush()
        os.fsync(probe.fileno())
        msvcrt_windows: Any = msvcrt
        return self._get_windows_handle_change_token(msvcrt_windows.get_osfhandle(probe.fileno()))

    def _capture_ancestor_identity(self, file_path: str) -> AncestorIdentity:
        """Capture lexical ancestors, including a change token for the direct parent."""
        file_device = os.stat(file_path).st_dev
        ancestor = Path(os.path.abspath(file_path)).parent
        identity: list[AncestorEntry] = []
        direct_parent = True
        while True:
            ancestor_path = str(ancestor)
            if ancestor.is_symlink() and not self._is_stable_platform_symlink_component(ancestor):
                raise ValueError(f"Symlink ancestors are not cacheable: {ancestor_path}")
            ancestor_stat = os.stat(ancestor_path)
            if ancestor_stat.st_dev != file_device:
                break
            parent_on_same_device = ancestor.parent != ancestor and os.stat(ancestor.parent).st_dev == file_device
            if not direct_parent and not parent_on_same_device:
                break
            identity.append(
                (
                    ancestor_path,
                    ancestor_stat.st_dev,
                    ancestor_stat.st_ino,
                    ancestor_stat.st_mode,
                    getattr(
                        ancestor_stat,
                        "st_mtime_ns",
                        int(ancestor_stat.st_mtime * 1_000_000_000),
                    ),
                    self._get_file_change_token(ancestor_path, ancestor_stat),
                )
            )
            if not parent_on_same_device:
                break
            direct_parent = False
            ancestor = ancestor.parent
        return AncestorIdentity(identity)

    @staticmethod
    def _ancestor_identity_matches(expected: AncestorIdentity, current: AncestorIdentity) -> bool:
        return len(expected) == len(current) and all(
            expected_entry == current_entry for expected_entry, current_entry in zip(expected, current, strict=True)
        )

    @staticmethod
    def _ancestor_identity_matches_for_store(expected: AncestorIdentity, current: AncestorIdentity) -> bool:
        if expected.monitor is None:
            return ScanResultsCache._ancestor_identity_matches(expected, current)
        return len(expected) == len(current) and all(
            expected_entry[:4] == current_entry[:4]
            for expected_entry, current_entry in zip(expected, current, strict=True)
        )

    @staticmethod
    def _ancestor_monitor_changed(identity: AncestorIdentity) -> bool:
        return identity.monitor is not None and identity.monitor.changed()

    @staticmethod
    def _discard_validated_file_attribute_event(identity: AncestorIdentity) -> None:
        discard_event = getattr(identity.monitor, "discard_validated_file_attribute_event", None)
        if callable(discard_event):
            discard_event()

    def _file_identity_matches(self, file_path: str, expected: ScannedFileIdentity) -> bool:
        expected_stat, _expected_hash, expected_change_token, expected_ancestor_identity = expected
        try:
            current_stat = os.stat(file_path)
            return (
                self._stat_matches(current_stat, expected_stat)
                and self._get_file_change_token(file_path, current_stat) == expected_change_token
                and not self._ancestor_monitor_changed(expected_ancestor_identity)
                and self._ancestor_identity_matches_for_store(
                    expected_ancestor_identity,
                    self._capture_ancestor_identity(file_path),
                )
            )
        except (OSError, ValueError):
            return False

    @staticmethod
    def release_ancestor_identity(identity: AncestorIdentity | None) -> None:
        if identity is not None and identity.monitor is not None:
            identity.monitor.close()

    @staticmethod
    def _monitor_ancestor_identity(file_path: str, identity: AncestorIdentity) -> AncestorIdentity:
        if not identity:
            return identity
        try:
            monitor: _AncestorPathMonitor | _DarwinPathMonitor | _WindowsPathLockMonitor | None = None
            platform_name = getattr(sys, "platform", "")
            if platform_name.startswith("linux"):
                monitor = _AncestorPathMonitor(
                    file_path,
                    tuple(identity),
                )
            elif platform_name == "darwin":
                monitor = _DarwinPathMonitor(file_path, tuple(identity))
            elif platform_name == "win32":
                monitor = _WindowsPathLockMonitor(file_path, tuple(identity))
            if monitor is None:
                return identity
            return AncestorIdentity(tuple(identity), monitor)
        except (AttributeError, OSError):
            return identity

    @staticmethod
    def _is_stable_platform_symlink_component(path: Path) -> bool:
        if getattr(sys, "platform", "") != "darwin":
            return False
        expected_target = _DARWIN_STABLE_SYMLINK_ALIASES.get(str(path))
        return expected_target is not None and os.path.realpath(path) == expected_target

    @staticmethod
    def _path_has_symlink_component(file_path: str) -> bool:
        path = Path(file_path)
        if not path.is_absolute():
            path = Path.cwd() / path
        current = Path(path.anchor)
        for component in path.parts[1:]:
            if component in {"", "."}:
                continue
            if component == "..":
                current = current.parent
                continue
            current /= component
            component_stat = os.lstat(current)
            if stat.S_ISLNK(component_stat.st_mode) or (getattr(component_stat, "st_file_attributes", 0) or 0) & 0x400:
                if ScanResultsCache._is_stable_platform_symlink_component(current):
                    continue
                return True
        return False

    @staticmethod
    def _get_file_change_token(file_path: str, file_stat: os.stat_result) -> int:
        """Return a modification generation that changes even when mtime is restored."""
        if os.name != "nt":
            return getattr(file_stat, "st_ctime_ns", int(file_stat.st_ctime * 1_000_000_000))

        import ctypes
        import ctypes.wintypes as wintypes

        win_dll = ctypes.WinDLL  # type: ignore[attr-defined]
        get_last_error = ctypes.get_last_error  # type: ignore[attr-defined]
        win_error = ctypes.WinError  # type: ignore[attr-defined]
        kernel32 = win_dll("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.GetFileInformationByHandleEx.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            wintypes.LPVOID,
            wintypes.DWORD,
        ]
        kernel32.GetFileInformationByHandleEx.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        handle = kernel32.CreateFileW(
            file_path,
            0x0080,
            0x0001 | 0x0002 | 0x0004,
            None,
            3,
            0x02000000,
            None,
        )
        if handle == wintypes.HANDLE(-1).value:
            raise win_error(get_last_error())

        try:
            return ScanResultsCache._get_windows_handle_change_token(handle)
        finally:
            kernel32.CloseHandle(handle)

    @staticmethod
    def _get_windows_handle_change_token(handle: int) -> int:
        import ctypes
        import ctypes.wintypes as wintypes

        class FileBasicInfo(ctypes.Structure):
            _fields_ = [
                ("creation_time", ctypes.c_longlong),
                ("last_access_time", ctypes.c_longlong),
                ("last_write_time", ctypes.c_longlong),
                ("change_time", ctypes.c_longlong),
                ("file_attributes", wintypes.DWORD),
            ]

        win_dll = ctypes.WinDLL  # type: ignore[attr-defined]
        get_last_error = ctypes.get_last_error  # type: ignore[attr-defined]
        win_error = ctypes.WinError  # type: ignore[attr-defined]
        kernel32 = win_dll("kernel32", use_last_error=True)
        kernel32.GetFileInformationByHandleEx.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            wintypes.LPVOID,
            wintypes.DWORD,
        ]
        kernel32.GetFileInformationByHandleEx.restype = wintypes.BOOL

        basic_info = FileBasicInfo()
        if not kernel32.GetFileInformationByHandleEx(
            handle,
            0,
            ctypes.byref(basic_info),
            ctypes.sizeof(basic_info),
        ):
            raise win_error(get_last_error())
        return int(basic_info.change_time)

    @staticmethod
    def _stat_matches(left: os.stat_result, right: os.stat_result) -> bool:
        return (
            left.st_dev == right.st_dev
            and left.st_ino == right.st_ino
            and left.st_mode == right.st_mode
            and left.st_size == right.st_size
            and getattr(left, "st_mtime_ns", int(left.st_mtime * 1_000_000_000))
            == getattr(right, "st_mtime_ns", int(right.st_mtime * 1_000_000_000))
            and getattr(left, "st_ctime_ns", int(left.st_ctime * 1_000_000_000))
            == getattr(right, "st_ctime_ns", int(right.st_ctime * 1_000_000_000))
        )

    def generate_cache_key(
        self,
        file_path: str,
        file_stat: os.stat_result | None = None,
        version_context: dict[str, Any] | None = None,
        version_info: dict[str, Any] | None = None,
    ) -> str | None:
        """Public wrapper for cache key generation used by higher-level cache callers."""
        return self._generate_cache_key(
            file_path,
            file_stat=file_stat,
            version_context=version_context,
            version_info=version_info,
        )

    def _generate_cache_key(
        self,
        file_path: str,
        file_stat: os.stat_result | None = None,
        version_context: dict[str, Any] | None = None,
        version_info: dict[str, Any] | None = None,
        *,
        content_hash: str | None = None,
    ) -> str | None:
        """Combine an adaptive file key with the scan version, rejecting sampled content."""
        try:
            if self._path_has_symlink_component(file_path):
                logger.debug("Skipping scan-result cache key for symlinked path %s", file_path)
                return None

            if file_stat is None:
                file_stat = os.stat(file_path)

            file_key, key_hash = self.key_generator.generate_key_material_with_stat_reuse(
                file_path,
                file_stat,
                content_hash=content_hash,
            )
            # A quick key omits the supplied hash, which can itself be a sample.
            if _is_sampled_hash(content_hash) or _is_sampled_hash(key_hash):
                logger.debug(
                    "Skipping scan-result cache key for %s: sampled large-file fingerprints are not cacheable",
                    file_path,
                )
                return None

            resolved_version_info = (
                version_info if version_info is not None else self._get_version_info(version_context)
            )
            if resolved_version_info is None:
                return None

            # Routing and neighboring files depend on the path, even for identical bytes.
            key = json.dumps((os.path.abspath(file_path), file_key, resolved_version_info), sort_keys=True)
            return hashlib.blake2b(key.encode(), digest_size=32).hexdigest()

        except Exception as e:
            logger.debug(f"Failed to generate cache key for {file_path}: {e}")
            return None

    def _get_cache_file_path(self, cache_key: str) -> Path:
        """
        Get file system path for cache key using hash-based directory structure.

        Args:
            cache_key: Cache key string

        Returns:
            Path to cache file
        """
        # Create nested directory structure: ab/cd/cache_key.json
        # This prevents too many files in a single directory
        return self.cache_dir / cache_key[:2] / cache_key[2:4] / f"{cache_key}.json"

    def _get_version_info(self, version_context: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """Get current version information for cache invalidation.

        Returns None when a material component cannot be resolved, signalling
        that caching must be skipped to avoid key collisions.
        """
        try:
            return {**self._policy_versions(), "config_hash": self._get_config_hash(version_context)}
        except Exception as e:
            logger.debug(f"Failed to resolve cache versions or configuration, disabling cache for this key: {e}")
            return None

    def _policy_versions(self) -> dict[str, Any]:
        """Policy fields that apply even to saved keys and custom configuration contexts."""
        from modelaudit import __version__

        picklescan_version = _picklescan_version()
        if not __version__ or __version__ == "unknown" or not picklescan_version:
            raise ValueError("Scanner package versions are unavailable")
        return {
            "cache_schema_version": CACHE_SCHEMA_VERSION,
            "modelaudit_version": __version__,
            "picklescan_version": picklescan_version,
            "scanner_versions": self._get_scanner_versions(),
        }

    def _get_scanner_versions(self) -> dict[str, str]:
        """Get version fingerprint for all scanners."""
        from modelaudit.scanners import _registry

        versions = {}
        for scanner_id in sorted(_registry.get_available_scanners()):
            info = _registry.get_scanner_info(scanner_id) or {}
            versions[scanner_id] = str(info.get("version", "1.0"))

        return versions

    def _get_config_hash(self, version_context: dict[str, Any] | None = None) -> str:
        """Hash of current scanning configuration that affects results."""
        config_data = version_context or build_cache_version_context()

        config_str = json.dumps(config_data, sort_keys=True)
        return hashlib.blake2b(config_str.encode(), digest_size=16).hexdigest()

    def _cache_entry_matches_identity(
        self,
        cache_entry: dict[str, Any],
        identity: ScannedFileIdentity,
    ) -> bool:
        file_stat, file_hash, _change_token, _ancestor_identity = identity
        try:
            info = cache_entry["file_info"]
            cached_mtime_ns = info.get("mtime_ns")
            if cached_mtime_ns is None:
                cached_mtime_ns = int(float(info["mtime"]) * 1_000_000_000)
            current_mtime_ns = getattr(file_stat, "st_mtime_ns", int(file_stat.st_mtime * 1_000_000_000))
            if int(cached_mtime_ns) != current_mtime_ns or file_stat.st_size != info["size"]:
                return False

            # Quick keys also need a verified hash to detect restored-mtime rewrites.
            if info.get("hash") != file_hash:
                return False

            if not self._call_graph_source_fingerprints_are_valid(cache_entry):
                return False

            # Check entry isn't too old (30 days default)
            scanned_at = cache_entry["cache_metadata"]["scanned_at"]
            age_days = (time.time() - scanned_at) / (24 * 60 * 60)

            return not age_days > 30

        except Exception:
            return False

    @staticmethod
    def _source_search_context() -> list[str]:
        return [str(Path(entry or os.getcwd()).absolute()) for entry in sys.path]

    @staticmethod
    def _bounded_source_fingerprint(path: Path) -> str | None:
        reusable, fingerprint = _resolution_candidate_fingerprint(path)
        if not reusable:
            raise ValueError("source fingerprint unavailable or candidate changed while being read")
        return fingerprint.hex() if isinstance(fingerprint, bytes) else fingerprint

    @staticmethod
    def _bounded_read_fingerprint(path: Path, read_limit: int, require_complete: bool) -> str | None:
        if read_limit < 0 or read_limit > _CALL_GRAPH_READ_FINGERPRINT_MAX_BYTES:
            raise ValueError("read fingerprint budget is invalid")
        reusable, fingerprint = _read_candidate_fingerprint(
            path, read_limit=read_limit, require_complete=require_complete
        )
        if not reusable:
            raise ValueError("read fingerprint unavailable or candidate changed while being read")
        return fingerprint.hex() if fingerprint is not None else None

    def _call_graph_source_fingerprints_are_valid(self, cache_entry: dict[str, Any]) -> bool:
        scan_result = cache_entry.get("scan_result")
        metadata = scan_result.get("metadata") if isinstance(scan_result, dict) else None
        cache_metadata = cache_entry.get("cache_metadata")
        fingerprint_metadata = (
            cache_metadata.get(_CALL_GRAPH_SOURCE_FINGERPRINTS_KEY) if isinstance(cache_metadata, dict) else None
        )
        if fingerprint_metadata is None:
            if not isinstance(metadata, dict):
                return True
            if _CALL_GRAPH_SOURCE_FINGERPRINTS_KEY not in metadata:
                return not self._legacy_pickle_call_graph_metadata_requires_fingerprints(metadata)
            fingerprint_metadata = metadata[_CALL_GRAPH_SOURCE_FINGERPRINTS_KEY]
        if not isinstance(fingerprint_metadata, dict):
            return False
        if fingerprint_metadata.get("source_independent") is True:
            return (
                isinstance(scan_result, dict)
                and isinstance(metadata, dict)
                and self._source_independent_call_graph_fingerprints_are_valid(
                    fingerprint_metadata,
                    metadata,
                    scan_result,
                )
            )
        if fingerprint_metadata.get("reusable") is not True:
            return False
        if fingerprint_metadata.get("search_context") != self._source_search_context():
            return False
        expected_resolution_context = fingerprint_metadata.get("resolution_context")
        current_resolution_context = _source_resolution_context()
        importer_cache_was_populated = expected_resolution_context != current_resolution_context
        if expected_resolution_context != current_resolution_context:
            expected_context = _parse_resolution_context(expected_resolution_context)
            current_context = _parse_resolution_context(current_resolution_context)
            if (
                expected_context is None
                or current_context is None
                or not _resolution_context_allows_trusted_cache_population(expected_context, current_context)
            ):
                return False
        module_sources = fingerprint_metadata.get("module_sources")
        if not isinstance(module_sources, dict):
            return False
        unresolved_module_sources: list[tuple[str, str]] = []
        for module_name, expected_source in module_sources.items():
            if not isinstance(module_name, str) or not isinstance(expected_source, str):
                return False
            is_overridden, current_source = _loaded_module_source_override(module_name)
            if is_overridden and current_source != expected_source:
                return False
            if not is_overridden:
                unresolved_module_sources.append((module_name, expected_source))
        loaded_module_sources = fingerprint_metadata.get("loaded_module_sources")
        if not isinstance(loaded_module_sources, dict):
            return False
        for module_name, expected_source in loaded_module_sources.items():
            if not isinstance(module_name, str) or not isinstance(expected_source, str):
                return False
            is_overridden, current_source = _loaded_module_source_override(module_name)
            if not is_overridden or current_source != expected_source:
                return False
        loaded_package_paths = fingerprint_metadata.get("loaded_package_paths")
        if not isinstance(loaded_package_paths, dict):
            return False
        loaded_package_resolution_contexts = fingerprint_metadata.get("loaded_package_resolution_contexts", {})
        if not isinstance(loaded_package_resolution_contexts, dict):
            return False
        if set(loaded_package_resolution_contexts) != set(loaded_package_paths):
            return False
        for module_name, expected_search_path in loaded_package_paths.items():
            if not isinstance(module_name, str):
                return False
            current_search_path = _loaded_package_search_path(module_name)
            if current_search_path != expected_search_path:
                return False
            expected_resolution_context = loaded_package_resolution_contexts.get(module_name)
            context_is_current, context_was_populated = _path_importer_context_status(
                current_search_path,
                expected_resolution_context,
            )
            if not context_is_current:
                return False
            importer_cache_was_populated |= context_was_populated
        for module_name in module_sources:
            if any(
                parent_name not in loaded_package_paths for parent_name in _loaded_parent_package_names(module_name)
            ):
                return False
        namespace_package_contexts = fingerprint_metadata.get("namespace_package_resolution_contexts")
        if not isinstance(namespace_package_contexts, dict):
            return False
        for module_name, raw_context in namespace_package_contexts.items():
            if not isinstance(module_name, str) or not isinstance(raw_context, dict):
                return False
            search_path = raw_context.get("search_path")
            expected_resolution_context = raw_context.get("path_importers")
            context_is_current, context_was_populated = _path_importer_context_status(
                search_path,
                expected_resolution_context,
            )
            if module_name in sys.modules or not context_is_current:
                return False
            importer_cache_was_populated |= context_was_populated
        if importer_cache_was_populated or namespace_package_contexts:
            for module_name, expected_source in unresolved_module_sources:
                if _current_module_source_path(module_name) != expected_source:
                    return False
        fingerprints = fingerprint_metadata.get("fingerprints")
        if not isinstance(fingerprints, dict) or len(fingerprints) > _MAX_SOURCE_FINGERPRINT_CANDIDATES:
            return False
        try:
            for raw_path, expected_fingerprint in fingerprints.items():
                if not isinstance(raw_path, str):
                    return False
                current_fingerprint = self._bounded_source_fingerprint(Path(raw_path))
                if expected_fingerprint is None:
                    if current_fingerprint is not None:
                        return False
                elif not isinstance(expected_fingerprint, str) or current_fingerprint != expected_fingerprint:
                    return False
        except (OSError, ValueError):
            return False
        read_fingerprints = fingerprint_metadata.get("read_fingerprints")
        if not isinstance(read_fingerprints, dict) or len(read_fingerprints) > _MAX_SOURCE_FINGERPRINT_CANDIDATES:
            return False
        try:
            for raw_path, raw_record in read_fingerprints.items():
                if not isinstance(raw_path, str) or not isinstance(raw_record, dict):
                    return False
                read_limit = raw_record.get("read_limit")
                require_complete = raw_record.get("require_complete")
                expected_fingerprint = raw_record.get("fingerprint")
                if isinstance(read_limit, bool) or not isinstance(read_limit, int):
                    return False
                if not isinstance(require_complete, bool):
                    return False
                if expected_fingerprint is not None and not isinstance(expected_fingerprint, str):
                    return False
                current_fingerprint = self._bounded_read_fingerprint(
                    Path(raw_path),
                    read_limit,
                    require_complete,
                )
                if current_fingerprint != expected_fingerprint:
                    return False
        except (OSError, ValueError):
            return False
        return True

    @staticmethod
    def _source_independent_call_graph_fingerprints_are_valid(
        fingerprint_metadata: dict[str, Any],
        metadata: dict[str, Any],
        scan_result: dict[str, Any],
    ) -> bool:
        expected_metadata: dict[str, Any] = {
            "reusable": True,
            "source_independent": True,
            "fingerprints": {},
            "read_fingerprints": {},
            "module_sources": {},
            "loaded_module_sources": {},
            "loaded_package_paths": {},
        }
        critical_references_covered = fingerprint_metadata.get("critical_references_covered") is True
        if critical_references_covered:
            expected_metadata["critical_references_covered"] = True
        if fingerprint_metadata != expected_metadata:
            return False
        if not _PICKLE_RESULT_METADATA_KEYS.intersection(metadata):
            return False
        if any(
            metadata.get(key)
            for key in (
                "import_references_truncated",
                "callable_invocations_truncated",
                "non_allowlisted_global_imports_truncated",
            )
        ):
            return False
        if metadata.get("container_type") == "pytorch_zip" and not critical_references_covered:
            return True
        if critical_references_covered:
            return ScanResultsCache._critical_call_graph_inputs_are_covered(scan_result, metadata)
        return not any(metadata.get(key) for key in _PICKLE_CALL_GRAPH_INPUT_KEYS)

    @staticmethod
    def _critical_call_graph_inputs_are_covered(
        scan_result: dict[str, Any],
        metadata: dict[str, Any],
    ) -> bool:
        if metadata.get("pickle_report_status") != "complete" or metadata.get("pickle_verdict") != "malicious":
            return False
        references: set[tuple[str, str]] = set()
        for key in _PICKLE_CALL_GRAPH_INPUT_KEYS:
            raw_references = metadata.get(key, [])
            if not isinstance(raw_references, list):
                return False
            for raw_reference in raw_references:
                if not isinstance(raw_reference, dict):
                    return False
                module = raw_reference.get("module")
                name = raw_reference.get("name")
                if not isinstance(module, str) or not module or not isinstance(name, str) or not name:
                    return False
                references.add((module, name))
        if not references:
            return False

        critical_references: set[tuple[str, str]] = set()
        checks = scan_result.get("checks")
        if not isinstance(checks, list):
            return False
        for check in checks:
            if not isinstance(check, dict) or check.get("status") != "failed" or check.get("severity") != "critical":
                continue
            details = check.get("details")
            if not isinstance(details, dict) or details.get("pickle_rule_code") not in {
                "DANGEROUS_CALL",
                "DANGEROUS_GLOBAL",
            }:
                continue
            module = details.get("module")
            name = details.get("name")
            if isinstance(module, str) and isinstance(name, str):
                critical_references.add((module, name))
        return references <= critical_references

    @staticmethod
    def _legacy_pickle_call_graph_metadata_requires_fingerprints(metadata: dict[str, Any]) -> bool:
        if not _PICKLE_RESULT_METADATA_KEYS.intersection(metadata):
            return False
        return metadata.get("container_type") == "pytorch_zip" or any(
            key in metadata for key in _PICKLE_CALL_GRAPH_INPUT_KEYS
        )

    def _detect_file_format(self, file_path: str) -> str:
        """Detect file format for analytics."""
        extension = Path(file_path).suffix.lower()

        format_map = {
            ".pkl": "pickle",
            ".pickle": "pickle",
            ".pt": "pytorch",
            ".pth": "pytorch",
            ".bin": "pytorch",
            ".h5": "keras",
            ".keras": "keras",
            ".pb": "tensorflow",
            ".onnx": "onnx",
            ".safetensors": "safetensors",
        }

        return format_map.get(extension, "unknown")

    def cleanup_old_entries(self, max_age_days: int = 30) -> int:
        """Remove expired or unreadable entries and prune empty cache directories."""
        cutoff = time.time() - max_age_days * 24 * 60 * 60
        removed = 0
        for path in self.cache_dir.rglob("*.json"):
            if path.name == "cache_metadata.json" or not path.is_file():
                continue
            try:
                with open(path, encoding="utf-8") as f:
                    expired = json.load(f)["cache_metadata"]["last_access"] < cutoff
            except Exception as error:
                logger.debug("Error processing cache file %s: %s", path, error)
                expired = True
            if expired:
                path.unlink(missing_ok=True)
                removed += 1

        for root, dirs, _ in os.walk(self.cache_dir, topdown=False):
            for directory in dirs:
                with suppress(OSError):
                    (Path(root) / directory).rmdir()
        return removed

    def get_cache_stats(self) -> dict[str, Any]:
        """Count entries and disk usage in a single walk."""
        try:
            stats = self._load_cache_metadata().get("statistics", {})
            entries = size = 0
            for path in self.cache_dir.rglob("*"):
                if path.is_file():
                    size += path.stat().st_size
                    if path.suffix == ".json" and path != self.metadata_file:
                        entries += 1
            hits = stats.get("cache_hits", 0)
            misses = stats.get("cache_misses", 0)
            rate = hits / (hits + misses) if hits + misses > 0 else 0.0
            average = stats.get("avg_scan_time_ms", 0.0)
        except Exception as error:
            logger.warning("Failed to get cache stats: %s", error)
            entries = size = hits = misses = 0
            rate = average = 0.0
        return {
            "total_entries": entries,
            "total_size_mb": size / (1024 * 1024),
            "cache_hits": hits,
            "cache_misses": misses,
            "hit_rate": rate,
            "avg_scan_time_ms": average,
        }

    def clear_cache(self) -> None:
        """Clear entire cache."""
        import shutil

        logger.debug("Clearing entire scan results cache")

        retained_probe_paths: set[Path] = set()
        with self._change_clock_probe_condition:
            while self._cache_clear_in_progress:
                self._change_clock_probe_condition.wait()
            self._cache_clear_in_progress = True
            try:
                while self._active_identity_captures:
                    self._change_clock_probe_condition.wait()

                for file_device, (probe, probe_directory) in tuple(self._change_clock_probes.items()):
                    self._close_change_clock_probe(probe)
                    if not probe.closed:
                        probe_name = getattr(probe, "name", None)
                        if isinstance(probe_name, str):
                            probe_path = Path(os.path.abspath(probe_name))
                            cache_path = Path(os.path.abspath(self.cache_dir))
                            normalized_cache_path = cache_path.resolve(strict=False)
                            if (
                                probe_directory.resolve(strict=False) == normalized_cache_path
                                and probe_path.parent.resolve(strict=False) == normalized_cache_path
                                and probe_path.name.startswith(".modelaudit-cache-clock-")
                            ):
                                retained_probe_paths.add(cache_path / probe_path.name)
                        continue

                    self._change_clock_probes.pop(file_device, None)

                # Remove all cache files except metadata while excluding new probes.
                for item in self.cache_dir.iterdir():
                    if Path(os.path.abspath(item)) in retained_probe_paths:
                        continue
                    if item.name != "cache_metadata.json":
                        if item.is_dir():
                            shutil.rmtree(item)
                        else:
                            item.unlink()

                self._create_initial_metadata()
            finally:
                self._cache_clear_in_progress = False
                self._change_clock_probe_condition.notify_all()

        logger.debug("Cache cleared successfully")

    def _create_initial_metadata(self):
        """Create initial cache metadata."""
        metadata = {
            "version": "1.0",
            "created_at": time.time(),
            "last_cleanup": time.time(),
            "statistics": {"total_entries": 0, "cache_hits": 0, "cache_misses": 0, "avg_scan_time_ms": 0.0},
            "settings": {"max_entries": 100000, "max_age_days": 30, "cleanup_threshold": 0.9},
        }

        with open(self.metadata_file, "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2)

    def _load_cache_metadata(self) -> dict[str, Any]:
        """Load cache metadata from file."""
        try:
            with open(self.metadata_file, encoding="utf-8") as f:
                return json.load(f)  # type: ignore[no-any-return]
        except Exception:
            # Return default metadata if file can't be loaded
            return {"statistics": {"cache_hits": 0, "cache_misses": 0, "avg_scan_time_ms": 0.0}}

    def _record_lookup(self, counter: str) -> None:
        """Update best-effort lookup statistics without failing the scan."""
        try:
            metadata = self._load_cache_metadata()
            metadata["statistics"][counter] += 1
            with open(self.metadata_file, "w", encoding="utf-8") as f:
                json.dump(metadata, f, indent=2)
        except Exception as error:
            logger.debug("Failed to update %s: %s", counter, error)
