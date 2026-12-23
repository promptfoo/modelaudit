import hashlib
import json
import os
import re
import stat
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from importlib.metadata import version as _pkg_version
from typing import Any, cast

from cyclonedx.model import HashType, Property
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.license import LicenseExpression
from cyclonedx.output import OutputFormat, SchemaVersion, make_outputter

from ..finding_identity import finding_identity
from ..models import FileMetadataModel, ModelAuditResultModel
from ..scanner_results import Issue, IssueSeverity
from .source_serialization import serialize_source_identifier, serialize_source_value

SCANNER_VERSION = f"v{_pkg_version('modelaudit')}"
_MAX_SYMLINK_HOPS = 40
# Scanners locate evidence inside a file as "model.pkl (pos 42)", "archive.zip:member" or both.
_LOCATION_IN_FILE = re.compile(r"(?::.*)?(?: \([^()]*\))*", re.DOTALL)
_DESCRIPTOR_WALK_SUPPORTED = (
    hasattr(os, "O_DIRECTORY")
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "fwalk")
    and os.open in os.supports_dir_fd
    and os.readlink in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
)


def _field(record: Any, key: str) -> Any:
    """Read typed attributes directly. Mapping views may return serialized values."""
    return record.get(key) if isinstance(record, dict) else getattr(record, key, None)


def _serialize_member_file_hashes(value: object) -> str:
    return json.dumps(serialize_source_value(value), sort_keys=True, separators=(",", ":"))


@dataclass
class _BomRefState:
    counts: dict[str, int] = field(default_factory=dict)
    reserved: set[str] = field(default_factory=set)
    used: set[str] = field(default_factory=set)

    def allocate(self, base_reference: str, *, literal_reference: bool) -> str:
        if literal_reference and base_reference not in self.used:
            self.used.add(base_reference)
            return base_reference

        occurrence = self.counts.get(base_reference, 0)
        while True:
            occurrence += 1
            candidate = base_reference if occurrence == 1 else f"{base_reference}#modelaudit-component-{occurrence}"
            if candidate not in self.used and candidate not in self.reserved:
                self.counts[base_reference] = occurrence
                self.used.add(candidate)
                return candidate


def _get_component_type(path: str, metadata: dict[str, Any] | None) -> ComponentType:
    """Determine the appropriate CycloneDX v1.6 component type for a file."""
    file_ext = os.path.splitext(path.lower())[1]
    if file_ext in {
        ".pkl",
        ".pickle",
        ".safetensors",
        ".gguf",
        ".ggml",
        ".ggmf",
        ".ggjt",
        ".ggla",
        ".ggsa",
        ".h5",
        ".hdf5",
        ".onnx",
        ".bin",
        ".pth",
        ".pt",
        ".pb",
        ".tflite",
        ".mlmodel",
        ".joblib",
        ".dill",
        ".xgb",
        ".lgb",
        ".cbm",
        ".pmml",
    } or (metadata and (metadata.get("is_model") or metadata.get("tensors"))):
        return ComponentType.MACHINE_LEARNING_MODEL

    if file_ext in {".zip", ".tar", ".gz", ".7z", ".bz2"}:
        return ComponentType.CONTAINER

    if file_ext in {".json", ".yaml", ".yml", ".xml", ".csv", ".txt", ".md"}:
        return ComponentType.DATA

    return ComponentType.FILE


def _source_identity_path(path: str, metadata: FileMetadataModel | dict[str, Any] | None) -> str:
    """Keep the producer's component semantics while exporting its raw source."""
    identity = metadata.get("source_identity") if isinstance(metadata, (dict, FileMetadataModel)) else None
    if isinstance(identity, dict) and identity.get("producer") in (
        "stream",
        "huggingface_acquisition",
        "mlflow_acquisition",
    ):
        identity_path = identity.get("path")
        if isinstance(identity_path, str):
            return identity_path
    return path


def _cli_source_classification_path(path: str) -> str:
    """Preserve the CLI's historical type input without changing source evidence."""
    from urllib.parse import urlparse, urlunparse

    from ..utils.sources.cloud_storage import is_cleartext_cloud_url, is_cloud_url, is_stream_url
    from ..utils.sources.huggingface_paths import _huggingface_classification_url
    from ..utils.sources.jfrog import (
        _get_configured_jfrog_hosts,
        _is_local_jfrog_host,
        _normalize_hostname,
    )
    from ..utils.sources.pytorch_hub import is_cleartext_pytorch_hub_url, is_pytorch_hub_url
    from ._sarif_identity_urls import redact_stream_url_for_display, redact_url_for_display

    if path.startswith("models:/"):
        from ._mlflow_identity import _redact_mlflow_error_for_display

        return _redact_mlflow_error_for_display(path)
    if is_stream_url(path):
        return f"stream://{redact_stream_url_for_display(path[9:])}"
    if (
        is_cloud_url(path)
        or is_cleartext_cloud_url(path)
        or is_pytorch_hub_url(path)
        or is_cleartext_pytorch_hub_url(path)
    ):
        return redact_url_for_display(path)
    parsed = urlparse(path)
    hostname = _normalize_hostname(parsed.hostname or "")
    if (
        parsed.scheme in {"http", "https"}
        and hostname
        and "/artifactory/" in parsed.path
        and (
            (hostname == "jfrog.io" or hostname.endswith(".jfrog.io"))
            or _is_local_jfrog_host(hostname)
            or hostname in _get_configured_jfrog_hosts()
        )
    ):
        netloc = parsed.netloc
        if "@" in netloc:
            netloc = parsed.hostname or ""
            try:
                port = parsed.port
            except ValueError:
                port = None
            if port is not None:
                netloc = f"{netloc}:{port}"
            netloc = f"<credentials-redacted>@{netloc}"
        return urlunparse((parsed.scheme, netloc, parsed.path, "", "", ""))
    return _huggingface_classification_url(path)


def _is_path_within_directory(path: str, directory: str) -> bool:
    try:
        normalized_path = os.path.normcase(os.path.realpath(path))
        normalized_directory = os.path.normcase(os.path.normpath(directory))
        return os.path.commonpath([normalized_path, normalized_directory]) == normalized_directory
    except (OSError, ValueError):
        return False


def _supports_descriptor_walk() -> bool:
    return _DESCRIPTOR_WALK_SUPPORTED


def _directory_open_flags(*, readable: bool) -> int:
    search = getattr(os, "O_PATH", getattr(os, "O_SEARCH", os.O_RDONLY))
    return (os.O_RDONLY if readable else search) | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _file_open_flags() -> int:
    flags = os.O_RDONLY
    for name in ("O_BINARY", "O_NOFOLLOW", "O_CLOEXEC", "O_NONBLOCK"):
        flags |= getattr(os, name, 0)
    return flags


def _open_scan_root_fd(scan_root: str, *, readable: bool = False) -> int | None:
    if not _supports_descriptor_walk():
        return None

    components = [component for component in scan_root.split(os.path.sep) if component]
    ancestor_flags = _directory_open_flags(readable=False)
    root_flags = _directory_open_flags(readable=readable)

    current_fd = -1
    try:
        current_fd = os.open(os.path.sep, root_flags if not components else ancestor_flags)
        for index, component in enumerate(components):
            flags = root_flags if index == len(components) - 1 else ancestor_flags
            next_fd = os.open(component, flags, dir_fd=current_fd)
            os.close(current_fd)
            current_fd = next_fd
        return current_fd
    except OSError:
        if current_fd >= 0:
            os.close(current_fd)
        return None


def _iter_scan_root_files(
    input_path: str,
    scan_root_fd: int | None,
) -> Iterable[tuple[str, str]]:
    """Yield display and root-relative paths from a pinned directory when available."""
    if scan_root_fd is not None:
        try:
            for relative_root, _, files, _ in os.fwalk(
                os.curdir,
                follow_symlinks=False,
                dir_fd=scan_root_fd,
            ):
                for filename in files:
                    relative_path = os.path.normpath(os.path.join(relative_root, filename))
                    yield os.path.join(input_path, relative_path), relative_path
        except OSError:
            return
        return

    if _supports_descriptor_walk():
        return

    for root, _, files in os.walk(input_path):
        for filename in files:
            display_path = os.path.join(root, filename)
            yield display_path, os.path.relpath(display_path, input_path)


def _relative_path_parts(path: str) -> list[str] | None:
    if os.path.isabs(path):
        return None

    normalized = os.path.normpath(path)
    if normalized in {"", os.curdir}:
        return []

    parts = normalized.split(os.sep)
    if any(part in {"", os.curdir, os.pardir} for part in parts):
        return None
    return parts


def _symlink_target_parts(target: str, resolved_parts: list[str], scan_root: str) -> list[str] | None:
    if os.path.isabs(target):
        resolved_target = os.path.realpath(target)
        if not _is_path_within_directory(resolved_target, scan_root):
            return None
        relative_target = os.path.relpath(resolved_target, scan_root)
    else:
        relative_target = os.path.join(*resolved_parts, target) if resolved_parts else target

    return _relative_path_parts(relative_target)


def _open_file_beneath_root(root_fd: int, relative_path: str, scan_root: str, *, follow_links: bool) -> int | None:
    """Open a root-relative file without following mutable parent paths."""
    pending_parts = _relative_path_parts(relative_path)
    if not pending_parts:
        return None

    resolved_parts: list[str] = []
    symlink_hops = 0
    current_fd = -1
    try:
        current_fd = os.dup(root_fd)
        while pending_parts:
            component = pending_parts.pop(0)
            component_stat = os.stat(component, dir_fd=current_fd, follow_symlinks=False)
            if stat.S_ISLNK(component_stat.st_mode):
                symlink_hops += 1
                if not follow_links or symlink_hops > _MAX_SYMLINK_HOPS:
                    return None
                target = os.readlink(component, dir_fd=current_fd)
                current_stat = os.stat(component, dir_fd=current_fd, follow_symlinks=False)
                if not os.path.samestat(component_stat, current_stat):
                    return None
                target_parts = _symlink_target_parts(target, resolved_parts, scan_root)
                if target_parts is None:
                    return None
                pending_parts = target_parts + pending_parts
                os.close(current_fd)
                current_fd = -1
                current_fd = os.dup(root_fd)
                resolved_parts.clear()
                continue

            if not pending_parts:
                if not stat.S_ISREG(component_stat.st_mode):
                    return None
                return os.open(component, _file_open_flags(), dir_fd=current_fd)

            if not stat.S_ISDIR(component_stat.st_mode):
                return None
            opened_fd = os.open(component, _directory_open_flags(readable=True), dir_fd=current_fd)
            os.close(current_fd)
            current_fd = opened_fd
            resolved_parts.append(component)
    except OSError:
        return None
    finally:
        if current_fd >= 0:
            os.close(current_fd)

    return None


_LocalRoot = tuple[str, int | None, str]


def _component_digest(
    path: str, local: _LocalRoot | None, metadata: FileMetadataModel | dict[str, Any] | None, *, allow_recorded: bool
) -> tuple[int, str]:
    """Use recorded evidence only for opaque identifiers and confirmed missing streams."""
    if local is None:
        return _recorded_digest(metadata) if allow_recorded else (0, "")

    root, root_fd, relative = local
    appeared = None
    if allow_recorded:
        # Metadata lookup can materialize an absent file. Only ENOENT confirms it is still absent.
        try:
            appeared = os.lstat(path)
        except FileNotFoundError:
            return _recorded_digest(metadata)
        except OSError:
            return 0, ""
        if not stat.S_ISREG(appeared.st_mode):
            return appeared.st_size, ""

    # Only a newly materialized stream can also have created its parent.
    new_stream = appeared is not None
    reopen = new_stream and root_fd is None and _supports_descriptor_walk()
    if reopen:
        root_fd = _open_scan_root_fd(root)
    if root_fd is not None:
        try:
            fd = _open_file_beneath_root(root_fd, relative, root, follow_links=not new_stream)
        finally:
            if reopen:
                os.close(root_fd)
        if fd is None:
            return 0, ""
    else:
        # A failed descriptor walk must never downgrade to path-based access.
        if _supports_descriptor_walk() or not _is_path_within_directory(path, root):
            return 0, ""
        # Preserve the final name for O_NOFOLLOW even if the link target has the same inode.
        hash_path = os.path.join(root, relative) if new_stream else os.path.realpath(path)
        if not _is_path_within_directory(hash_path, root):
            return 0, ""
        try:
            if not stat.S_ISREG(os.stat(hash_path, follow_symlinks=False).st_mode):
                return 0, ""
            fd = os.open(hash_path, _file_open_flags())
        except OSError:
            return 0, ""

    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or (appeared is not None and not os.path.samestat(appeared, opened)):
            return 0, ""
        if root_fd is None:
            current_path = os.path.realpath(path)
            if os.path.normcase(current_path) != os.path.normcase(hash_path) or not _is_path_within_directory(
                current_path, root
            ):
                return 0, ""
            try:
                current = os.stat(current_path, follow_symlinks=False)
            except OSError:
                return 0, ""
            if not os.path.samestat(opened, current):
                return 0, ""

        digest = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as stream:
            for chunk in iter(lambda: stream.read(8192), b""):
                digest.update(chunk)
        return opened.st_size, digest.hexdigest()
    finally:
        os.close(fd)


def _recorded_digest(metadata: FileMetadataModel | dict[str, Any] | None) -> tuple[int, str]:
    """Use scan evidence only for remote identifiers and missing streamed files."""
    if isinstance(metadata, FileMetadataModel):
        # Read the value after checking availability. Resolving it can also finalize the producer path.
        file_size = metadata.file_size if metadata.file_size is not None else 0
        sha256 = metadata.file_hashes.sha256 if metadata.file_hashes and metadata.file_hashes.sha256 else ""
        return file_size, sha256
    if isinstance(metadata, dict):
        raw_size = metadata.get("file_size")
        size = raw_size if isinstance(raw_size, int) else 0
        hashes = metadata.get("file_hashes")
        digest = hashes.get("sha256") if isinstance(hashes, dict) else None
        return size, digest if isinstance(digest, str) else ""
    return 0, ""


def _component_files(path: str, streamed: set[str]) -> Iterable[tuple[str, _LocalRoot | None, bool]]:
    """Yield each path, its local root, and whether recorded evidence is eligible."""
    # A schemeless URL can also name a local file on POSIX.
    double_slash = path.startswith("//") and not path.startswith("///")
    stream = double_slash or path in streamed
    if "://" in path or (double_slash and os.name == "nt") or (stream and "\x00" in path):
        yield path, None, True
        return

    directory = os.path.isdir(path)
    parent = path if directory else os.path.dirname(path) or "."
    allow_recorded = not directory and stream
    missing_stream = False
    try:
        if allow_recorded:
            # Only genuine absence allows lazy materialization.
            try:
                os.lstat(path)
            except FileNotFoundError:
                missing_stream = True
        root = os.path.realpath(parent)
        relative = "" if directory else os.path.relpath(path, parent)
    except (OSError, ValueError, RecursionError):
        if not allow_recorded:
            raise
        # An inaccessible path cannot establish absence or a safe root for hashing.
        yield path, None, False
        return

    root_fd = _open_scan_root_fd(root, readable=directory)
    try:
        if not directory:
            yield path, (root, root_fd, relative), missing_stream
            return
        for file_path, relative in _iter_scan_root_files(path, root_fd):
            name = os.path.basename(file_path)
            if name.endswith((".metadata", ".lock")) or name in {".gitignore", ".gitattributes", "main", "HEAD"}:
                continue
            yield file_path, (root, root_fd, relative), False
    finally:
        if root_fd is not None:
            os.close(root_fd)


def _component_identity(
    path: str, sha256: str, bom_ref_state: _BomRefState | None = None, reported_path: str | None = None
) -> tuple[str, str]:
    """Preserve source identities and disambiguate bounded or expanded references."""
    identifier = serialize_source_identifier(path if reported_path is None else reported_path)
    reference = identifier
    if identifier != path and sha256:
        reference = f"{reference}#modelaudit-content-sha256-{sha256}"
    if bom_ref_state:
        reference = bom_ref_state.allocate(reference, literal_reference=identifier == path)
    return os.path.basename(identifier) or identifier, reference


def _source_order(
    paths: Iterable[str], risk_score: Callable[[str], int], metadata_for: Callable[[str], Any]
) -> list[str]:
    """Sort raw sources, retaining tie order when oversized identifiers are bounded."""

    def order_key(path: str) -> tuple[str, bool, int, str]:
        identifier = serialize_source_identifier(path)
        if identifier == path:
            return identifier, False, 0, ""
        metadata = metadata_for(path)
        if hasattr(metadata, "model_dump"):
            metadata = metadata.model_dump(mode="python")
        metadata = serialize_source_value(metadata or {})
        if isinstance(metadata, dict):
            metadata.pop("risk_score", None)
            metadata.pop("scan_timestamp", None)
        encoded = json.dumps(metadata, sort_keys=True, separators=(",", ":"), default=repr)
        return identifier, True, -risk_score(path), hashlib.sha256(encoded.encode()).hexdigest()

    return sorted(dict.fromkeys(paths), key=order_key)


def _trusted_metadata_fallback_paths(assets: Iterable[Any] | None) -> set[str]:
    """Collect ephemeral streamed assets whose scan-time metadata is authoritative."""
    streamed: set[str] = set()
    for asset in () if assets is None else assets:
        # Lazy assets may finalize their streaming status when resolving the path.
        path = _field(asset, "path")
        kind = _field(asset, "type")
        if (_field(asset, "is_streamed") is True or kind == "streaming") and isinstance(path, str):
            streamed.add(path)
    return streamed


def _is_location_in_file(location: Any, path: str) -> bool:
    return (
        type(location) is str
        and isinstance(path, str)
        and location.startswith(path)
        and _LOCATION_IN_FILE.fullmatch(location, len(path)) is not None
    )


def _reported_source(location: str, details: Any, sources: frozenset[str]) -> str | None:
    """Prefer the outer archive over a member, ignoring stale or unrelated metadata."""
    if isinstance(details, Mapping):
        for key in ("archive_source", "pickle_source"):
            source = details.get(key)
            if type(source) is str and source in sources and _is_location_in_file(location, source):
                return source
    return None


def _calculate_risk_score(
    path: str,
    issues: Iterable[Issue | Mapping[str, Any]],
    *,
    typed: bool,
    owners: dict[str, int] | None = None,
    sources: frozenset[str] = frozenset(),
) -> int:
    """Score producer locations using the original severity representation."""
    critical, warning, info = (
        (IssueSeverity.CRITICAL, IssueSeverity.WARNING, IssueSeverity.INFO)
        if typed
        else ("critical", "warning", "info")
    )
    score = 0
    for record in issues:
        issue = finding_identity(record)
        if typed:
            location = issue.location
            matches = location == path or _is_location_in_file(location, path)
            if not matches:
                continue
        else:
            location = issue.get("location")
            if location != path and not _is_location_in_file(location, path):
                continue
        if owners is not None and type(location) is str:
            source = _reported_source(location, issue.details if typed else issue.get("details"), sources)
            if source is not None:
                if path != source:
                    continue
            elif owners.setdefault(location, len(path)) > len(path):
                continue
        severity = issue.severity if typed else issue.get("severity")
        if severity == critical:
            score += 5
        elif severity == warning:
            score += 2
        elif severity == info:
            score += 1
    return min(score, 10)


def _license_expression(legacy: str | None, detected: Iterable[Any] | None, *, typed: bool) -> LicenseExpression | None:
    """Preserve first-seen license identifiers from the caller's schema."""
    identifiers = [str(legacy)] if legacy else []
    for item in () if detected is None else detected:
        if typed:
            identifier = item.spdx_id or item.name
            if identifier:
                identifiers.append(str(identifier))
        elif isinstance(item, dict):
            if item.get("spdx_id"):
                identifiers.append(str(item["spdx_id"]))
            elif item.get("name"):
                identifiers.append(str(item["name"]))
    return LicenseExpression(" OR ".join(dict.fromkeys(identifiers))) if identifiers else None


def _append_metadata_properties(props: list[Property], metadata: FileMetadataModel | dict[str, Any]) -> None:
    """Emit properties in order, retaining the typed and legacy representations."""
    typed = isinstance(metadata, FileMetadataModel)

    def field(key: str, record: Any = metadata) -> Any:
        # The metadata schema also determines how to read nested context fields.
        return getattr(record, key, None) if typed else record.get(key)

    for key in ("is_dataset", "is_model"):
        if field(key):
            props.append(Property(name=f"ml:{key}", value="true"))

    context = field("ml_context")
    if context and (typed or isinstance(context, dict)):
        for key in ("framework", "model_type"):
            if value := field(key, context):
                props.append(Property(name=f"ml:{key}", value=str(value if typed else context[key])))
        confidence = field("confidence", context)
        if confidence is not None:
            props.append(
                Property(name="ml:confidence_score", value=str(confidence if typed else context["confidence"]))
            )

    notices = field("copyright_notices")
    if notices:
        # Legacy output keeps empty holder slots between separators.
        holders = (
            [notice.holder for notice in notices if notice.holder]
            if typed
            else [notice.get("holder", "") for notice in notices if isinstance(notice, dict)]
        )
        if holders:
            props.append(Property(name="copyright_holders", value=", ".join(holders)))

    files = field("license_files_nearby")
    if files:
        props.append(Property(name="license_files_found", value=str(len(files))))

    members = field("member_file_hashes")
    if (typed or isinstance(members, dict)) and members:
        if typed:
            members = {path: record.model_dump(mode="json", exclude_none=True) for path, record in members.items()}
        props.append(Property(name="modelaudit:member_file_hashes", value=_serialize_member_file_hashes(members)))
    for key in ("member_file_hashes_total", "member_file_hashes_truncated", "member_file_hashes_omitted"):
        value = field(key)
        if value is not None and (typed or isinstance(value, (bool, int))):
            props.append(
                Property(name=f"modelaudit:{key}", value=str(value).lower() if isinstance(value, bool) else str(value))
            )


def _component_for_file(
    path: str,
    metadata: FileMetadataModel | dict[str, Any] | None,
    sha256: str,
    props: list[Property],
    identity_path: str,
    bom_ref_state: _BomRefState,
    *,
    reported_path: str | None,
    typed: bool,
) -> Component:
    # The entrypoint decides how to read licenses and classify components.
    # A typed plugin provider can itself be a dictionary subclass.
    license_expression = None
    if typed:
        model = cast(FileMetadataModel, metadata)
        if model:
            license_expression = _license_expression(model.license, model.license_info or (), typed=True)
            _append_metadata_properties(props, model)
    elif isinstance(metadata, dict):
        license_expression = _license_expression(metadata.get("license"), metadata.get("license_info", []), typed=False)
        _append_metadata_properties(props, metadata)

    if not typed or metadata:
        props.append(Property(name="security:scanned", value="true"))
        props.append(Property(name="security:scanner", value="ModelAudit"))
        props.append(Property(name="security:scanner_version", value=SCANNER_VERSION))

    if typed:
        component_metadata = model.model_dump() if model else None
    else:
        component_metadata = metadata if isinstance(metadata, dict) else None
    component_type = _get_component_type(identity_path, component_metadata)
    component_name, bom_ref = _component_identity(path, sha256, bom_ref_state, reported_path)

    component = Component(
        name=component_name,
        bom_ref=bom_ref,
        type=component_type,
        hashes=[HashType.from_hashlib_alg("sha256", sha256)] if sha256 else [],
        properties=props,
    )

    if license_expression is not None:
        component.licenses.add(license_expression)

    return component


def _generate_sbom(
    paths: Iterable[str],
    results: Any,
    *,
    typed: bool,
    classification_paths: dict[str, str] | None = None,
    reported_paths: dict[str, str] | None = None,
) -> str:
    bom = Bom()
    issues = results.issues or [] if typed else results.get("issues", [])
    if not typed:
        issues = [issue.model_dump() if hasattr(issue, "model_dump") else issue for issue in issues]
    file_meta = results.file_metadata or {} if typed else results.get("file_metadata", {})
    trusted_metadata_paths = _trusted_metadata_fallback_paths(results.assets if typed else results.get("assets", []))

    def source_score(path: str) -> int:
        identity = _source_identity_path(path, file_meta.get(path))
        if classification_paths:
            identity = classification_paths.get(path, identity)
        return _calculate_risk_score(identity, issues, typed=typed)

    ordered_paths = _source_order(paths, source_score, file_meta.get)
    refs = _BomRefState(reserved={path for path in ordered_paths if serialize_source_identifier(path) == path})
    components: list[tuple[str, Component]] = []
    for source in ordered_paths:
        for path, local, allow_recorded in _component_files(source, trusted_metadata_paths):
            metadata = file_meta.get(path)
            if not typed:
                # A false metadata record means absent, except when explicitly serialized.
                metadata = (
                    metadata.model_dump()
                    if metadata is not None and hasattr(metadata, "model_dump")
                    else metadata or {}
                )

            # Only explicit inputs retain the original source object. Lazy overrides can
            # finish collecting hashes and issue locations, just like the metadata lookup.
            identity_path = classification_paths.get(path) if path is source and classification_paths else None
            reported_path = reported_paths.get(path) if path is source and reported_paths else None

            size, sha256 = _component_digest(path, local, metadata, allow_recorded=allow_recorded)
            # Rendering size can finish resolving the producer and its findings.
            props = [Property(name="size", value=str(size))]
            if identity_path is None:
                identity_path = _source_identity_path(path, metadata)
            component = _component_for_file(
                path, metadata, sha256, props, identity_path, refs, reported_path=reported_path, typed=typed
            )
            components.append((identity_path, component))
    # Finish resolving directory entries and producer identities first. Without an explicit
    # producer source, the longest matching identity owns the displayed location.
    sources = frozenset(identity for identity, _ in components if type(identity) is str)
    owners: dict[str, int] = {}
    for identity, component in sorted(components, key=lambda pair: len(pair[0]), reverse=True):
        score = _calculate_risk_score(identity, issues, typed=typed, owners=owners, sources=sources)
        component.properties.add(Property(name="risk_score", value=str(score)))
        bom.components.add(component)
    outputter = make_outputter(bom, OutputFormat.JSON, SchemaVersion.V1_6)
    return str(outputter.output_as_string(indent=2))


def generate_sbom(paths: Iterable[str], results: dict[str, Any] | Any) -> str:
    return _generate_sbom(paths, results, typed=False)


def generate_sbom_pydantic(
    paths: Iterable[str],
    results: ModelAuditResultModel,
    *,
    _classification_paths: dict[str, str] | None = None,
    _reported_paths: dict[str, str] | None = None,
) -> str:
    """
    Generate SBOM directly from Pydantic models (type-safe version).

    This is the preferred method that works directly with Pydantic models
    without any dict conversions, providing full type safety.
    """
    return _generate_sbom(
        paths, results, typed=True, classification_paths=_classification_paths, reported_paths=_reported_paths
    )
