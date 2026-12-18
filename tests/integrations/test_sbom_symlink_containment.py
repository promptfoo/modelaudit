"""SBOM symlink containment regressions."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from modelaudit.integrations.sbom_generator import (
    _supports_descriptor_walk,
    generate_sbom,
    generate_sbom_pydantic,
)
from modelaudit.models import AssetModel, FileHashesModel, FileMetadataModel, create_initial_audit_result
from modelaudit.scanner_results import Issue, IssueSeverity


def _generate_empty_sbom(path: Path, use_pydantic: bool) -> str:
    if use_pydantic:
        return generate_sbom_pydantic([str(path)], create_initial_audit_result())
    return generate_sbom([str(path)], {"issues": [], "file_metadata": {}})


def _patch_open(monkeypatch: pytest.MonkeyPatch, before_open: Callable[[str], None]) -> None:
    real_open = os.open

    def open_file(
        path: str,
        flags: int,
        mode: int = 0o600,
        *,
        dir_fd: int | None = None,
    ) -> int:
        before_open(path)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", open_file)


def _component_named(sbom_data: dict[str, Any], name: str) -> dict[str, Any]:
    components = sbom_data.get("components", [])
    assert isinstance(components, list)
    for component in components:
        if isinstance(component, dict) and component.get("name") == name:
            return component
    raise AssertionError(f"missing SBOM component {name!r}")


def _sha256_values(component: dict[str, Any]) -> list[str]:
    hashes = component.get("hashes", [])
    assert isinstance(hashes, list)
    return [entry["content"] for entry in hashes if isinstance(entry, dict) and entry.get("alg") == "SHA-256"]


def _property_value(component: dict[str, Any], name: str) -> str:
    properties = component.get("properties", [])
    assert isinstance(properties, list)
    for prop in properties:
        if isinstance(prop, dict) and prop.get("name") == name:
            value = prop.get("value")
            assert isinstance(value, str)
            return value
    raise AssertionError(f"missing SBOM property {name!r}")


def test_sbom_does_not_hash_outside_root_symlink(
    tmp_path: Path,
    requires_symlinks: None,
) -> None:
    scan_root = tmp_path / "scan-root"
    scan_root.mkdir()
    outside_root = tmp_path / "outside-root"
    outside_root.mkdir()

    outside_file = outside_root / "secret.bin"
    outside_content = b"outside target must not be hashed into the SBOM"
    outside_file.write_bytes(outside_content)
    outside_hash = hashlib.sha256(outside_content).hexdigest()

    link = scan_root / "external.bin"
    link.symlink_to(outside_file)
    fake_metadata = {
        "file_size": len(outside_content),
        "file_hashes": {"sha256": outside_hash},
    }

    dict_sbom: dict[str, Any] = json.loads(
        generate_sbom([str(scan_root)], {"issues": [], "file_metadata": {str(link): fake_metadata}})
    )
    dict_component = _component_named(dict_sbom, "external.bin")
    assert _sha256_values(dict_component) == []
    assert _property_value(dict_component, "size") == "0"

    pydantic_result = create_initial_audit_result()
    pydantic_result.file_metadata[str(link)] = FileMetadataModel(
        file_size=len(outside_content),
        file_hashes=FileHashesModel(sha256=outside_hash),
    )
    pydantic_sbom: dict[str, Any] = json.loads(generate_sbom_pydantic([str(scan_root)], pydantic_result))
    pydantic_component = _component_named(pydantic_sbom, "external.bin")
    assert _sha256_values(pydantic_component) == []
    assert _property_value(pydantic_component, "size") == "0"


def test_sbom_hashes_ordinary_files(tmp_path: Path) -> None:
    scan_root = tmp_path / "scan-root"
    scan_root.mkdir()
    model_file = scan_root / "model.bin"
    content = b"ordinary model content remains covered"
    model_file.write_bytes(content)

    sbom_data: dict[str, Any] = json.loads(generate_sbom([str(scan_root)], {"issues": [], "file_metadata": {}}))
    component = _component_named(sbom_data, "model.bin")

    assert _sha256_values(component) == [hashlib.sha256(content).hexdigest()]
    assert _property_value(component, "size") == str(len(content))


def test_sbom_normalizes_top_level_component_metadata_path(tmp_path: Path) -> None:
    scan_root = tmp_path / "scan-root"
    scan_root.mkdir()
    model_file = scan_root / "model.bin"
    model_file.write_bytes(b"top-level model content")
    results = {
        "issues": [{"location": str(model_file), "severity": "critical"}],
        "file_metadata": {str(model_file): {"is_model": True}},
    }

    component = _component_named(json.loads(generate_sbom([str(scan_root)], results)), model_file.name)

    assert component["bom-ref"] == str(model_file)
    assert _property_value(component, "ml:is_model") == "true"
    assert _property_value(component, "risk_score") == "5"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are not supported on this platform")
@pytest.mark.parametrize("use_pydantic", [False, True])
def test_sbom_rejects_fifo_without_opening(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    use_pydantic: bool,
) -> None:
    scan_root = tmp_path / "scan-root"
    scan_root.mkdir()
    fifo_path = scan_root / "model.bin"
    os.mkfifo(fifo_path)

    def reject_fifo_open(path: str) -> None:
        if path in {str(fifo_path), fifo_path.name}:
            raise AssertionError("SBOM hashing must reject a known FIFO before opening it")

    _patch_open(monkeypatch, reject_fifo_open)

    sbom_text = _generate_empty_sbom(scan_root, use_pydantic)

    component = _component_named(json.loads(sbom_text), fifo_path.name)
    assert _sha256_values(component) == []
    assert _property_value(component, "size") == "0"


@pytest.mark.parametrize("use_pydantic", [False, True])
def test_sbom_omits_hash_when_file_becomes_directory_before_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    use_pydantic: bool,
) -> None:
    scan_root = tmp_path / "scan-root"
    scan_root.mkdir()
    model_file = scan_root / "model.bin"
    model_file.write_bytes(b"regular before enumeration")
    replaced = False

    def _replace_file_before_open(path: str) -> None:
        nonlocal replaced
        if path in {model_file.name, str(model_file)} and not replaced:
            replaced = True
            model_file.unlink()
            model_file.mkdir()

    _patch_open(monkeypatch, _replace_file_before_open)

    sbom_text = _generate_empty_sbom(scan_root, use_pydantic)

    component = _component_named(json.loads(sbom_text), model_file.name)
    assert replaced is True
    assert _sha256_values(component) == []
    assert _property_value(component, "size") == "0"


def test_sbom_hashes_in_root_symlink_targets(
    tmp_path: Path,
    requires_symlinks: None,
) -> None:
    scan_root = tmp_path / "scan-root"
    scan_root.mkdir()
    target = scan_root / "weights.bin"
    content = b"in-root target remains covered"
    target.write_bytes(content)

    link = scan_root / "weights-link.bin"
    link.symlink_to(target.name)

    pydantic_result = create_initial_audit_result()
    sbom_data: dict[str, Any] = json.loads(generate_sbom_pydantic([str(scan_root)], pydantic_result))
    component = _component_named(sbom_data, "weights-link.bin")

    assert _sha256_values(component) == [hashlib.sha256(content).hexdigest()]
    assert _property_value(component, "size") == str(len(content))


@pytest.mark.skipif(
    not _supports_descriptor_walk(),
    reason="requires descriptor-relative symlink validation",
)
def test_sbom_omits_hash_when_in_root_symlink_target_changes_during_validation(
    tmp_path: Path,
    requires_symlinks: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan_root = tmp_path / "scan-root"
    scan_root.mkdir()
    inside_file = scan_root / "inside.bin"
    inside_content = b"contained target selected before the symlink swap"
    inside_file.write_bytes(inside_content)
    outside_file = tmp_path / "outside.bin"
    outside_content = b"outside target must never be hashed after the symlink swap"
    outside_file.write_bytes(outside_content)

    link = scan_root / "swapped.bin"
    link.symlink_to(inside_file)
    real_readlink = os.readlink
    swapped = False

    def _swap_link_before_read(
        path: str,
        *,
        dir_fd: int | None = None,
    ) -> str:
        nonlocal swapped
        if path == link.name and dir_fd is not None and not swapped:
            swapped = True
            link.unlink()
            link.symlink_to(outside_file)
        return real_readlink(path, dir_fd=dir_fd)

    monkeypatch.setattr(os, "readlink", _swap_link_before_read)

    sbom_data: dict[str, Any] = json.loads(generate_sbom([str(scan_root)], {"issues": [], "file_metadata": {}}))
    component = _component_named(sbom_data, "swapped.bin")

    assert _sha256_values(component) == []
    assert hashlib.sha256(outside_content).hexdigest() not in _sha256_values(component)
    assert _property_value(component, "size") == "0"


def test_sbom_omits_hash_when_regular_file_becomes_outside_root_symlink_before_open(
    tmp_path: Path,
    requires_symlinks: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan_root = tmp_path / "scan-root"
    scan_root.mkdir()
    model_file = scan_root / "swapped.bin"
    model_file.write_bytes(b"ordinary file before the swap")
    outside_file = tmp_path / "outside.bin"
    outside_content = b"outside target must never be hashed after the file swap"
    outside_file.write_bytes(outside_content)

    swapped = False

    def _swap_file_before_open(path: str) -> None:
        nonlocal swapped
        if path in {str(model_file), model_file.name} and not swapped:
            swapped = True
            model_file.unlink()
            model_file.symlink_to(outside_file)

    _patch_open(monkeypatch, _swap_file_before_open)

    sbom_data: dict[str, Any] = json.loads(generate_sbom([str(scan_root)], {"issues": [], "file_metadata": {}}))
    component = _component_named(sbom_data, "swapped.bin")

    assert _sha256_values(component) == []
    assert hashlib.sha256(outside_content).hexdigest() not in _sha256_values(component)
    assert _property_value(component, "size") == "0"


def test_sbom_hashing_stays_bound_to_open_parent_directory_during_swap(
    tmp_path: Path,
    requires_symlinks: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan_root = tmp_path / "scan-root"
    parent = scan_root / "models"
    parent.mkdir(parents=True)
    model_file = parent / "model.bin"
    inside_content = b"descriptor-bound in-root model"
    model_file.write_bytes(inside_content)

    outside_parent = tmp_path / "outside-models"
    outside_parent.mkdir()
    outside_content = b"outside model selected by a parent symlink swap"
    (outside_parent / model_file.name).write_bytes(outside_content)
    moved_parent = scan_root / "models-original"

    swapped = False

    def _swap_parent_before_file_open(path: str) -> None:
        nonlocal swapped
        if path in {model_file.name, str(model_file)} and not swapped:
            swapped = True
            parent.rename(moved_parent)
            parent.symlink_to(outside_parent, target_is_directory=True)

    _patch_open(monkeypatch, _swap_parent_before_file_open)

    sbom_data: dict[str, Any] = json.loads(generate_sbom([str(scan_root)], {"issues": [], "file_metadata": {}}))
    component = _component_named(sbom_data, model_file.name)

    if _supports_descriptor_walk():
        assert _sha256_values(component) == [hashlib.sha256(inside_content).hexdigest()]
    else:
        assert _sha256_values(component) == []
    assert hashlib.sha256(outside_content).hexdigest() not in _sha256_values(component)


@pytest.mark.skipif(
    not _supports_descriptor_walk(),
    reason="requires descriptor-relative symlink validation",
)
def test_sbom_omits_recorded_hash_when_listed_symlink_disappears_after_containment_check(
    tmp_path: Path,
    requires_symlinks: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan_root = tmp_path / "scan-root"
    scan_root.mkdir()
    inside_file = scan_root / "inside.bin"
    inside_file.write_bytes(b"contained target selected before deletion")
    outside_content = b"recorded outside digest must not survive a lost binding"
    outside_hash = hashlib.sha256(outside_content).hexdigest()

    link = scan_root / "disappearing.bin"
    link.symlink_to(inside_file)
    real_readlink = os.readlink
    removed = False

    def _remove_link_before_read(
        path: str,
        *,
        dir_fd: int | None = None,
    ) -> str:
        nonlocal removed
        if path == link.name and dir_fd is not None and not removed:
            removed = True
            link.unlink()
        return real_readlink(path, dir_fd=dir_fd)

    monkeypatch.setattr(os, "readlink", _remove_link_before_read)
    fake_metadata = {
        "file_size": len(outside_content),
        "file_hashes": {"sha256": outside_hash},
    }

    sbom_data: dict[str, Any] = json.loads(
        generate_sbom([str(scan_root)], {"issues": [], "file_metadata": {str(link): fake_metadata}})
    )
    component = _component_named(sbom_data, "disappearing.bin")

    assert _sha256_values(component) == []
    assert outside_hash not in _sha256_values(component)
    assert _property_value(component, "size") == "0"


def test_sbom_omits_recorded_hash_for_local_input_missing_before_generation(tmp_path: Path) -> None:
    missing_file = tmp_path / "missing.bin"
    recorded_content = b"metadata-only component"
    recorded_hash = hashlib.sha256(recorded_content).hexdigest()
    metadata = {
        "file_size": len(recorded_content),
        "file_hashes": {"sha256": recorded_hash},
    }

    sbom_data: dict[str, Any] = json.loads(
        generate_sbom([str(missing_file)], {"issues": [], "file_metadata": {str(missing_file): metadata}})
    )
    component = _component_named(sbom_data, "missing.bin")

    assert _sha256_values(component) == []
    assert _property_value(component, "size") == "0"


def test_sbom_omits_recorded_hash_for_removed_outside_symlink(
    tmp_path: Path,
    requires_symlinks: None,
) -> None:
    outside_file = tmp_path / "outside.bin"
    outside_content = b"outside symlink target scanned before the link disappeared"
    outside_file.write_bytes(outside_content)
    outside_hash = hashlib.sha256(outside_content).hexdigest()
    link = tmp_path / "removed-link.bin"
    link.symlink_to(outside_file)
    link.unlink()

    metadata = {
        "file_size": len(outside_content),
        "file_hashes": {"sha256": outside_hash},
    }
    sbom_data: dict[str, Any] = json.loads(
        generate_sbom([str(link)], {"issues": [], "file_metadata": {str(link): metadata}})
    )
    component = _component_named(sbom_data, "removed-link.bin")

    assert _sha256_values(component) == []
    assert _property_value(component, "size") == "0"


def test_sbom_preserves_recorded_hash_for_remote_identifier() -> None:
    remote_path = "s3://model-bucket/model.bin"
    recorded_content = b"remote metadata-only component"
    recorded_hash = hashlib.sha256(recorded_content).hexdigest()
    metadata = {
        "file_size": len(recorded_content),
        "file_hashes": {"sha256": recorded_hash},
    }

    sbom_data: dict[str, Any] = json.loads(
        generate_sbom([remote_path], {"issues": [], "file_metadata": {remote_path: metadata}})
    )
    component = _component_named(sbom_data, "model.bin")

    assert _sha256_values(component) == [recorded_hash]
    assert _property_value(component, "size") == str(len(recorded_content))


def test_sbom_omits_partial_sha256_prefix_for_remote_identifier() -> None:
    remote_path = "s3://model-bucket/model.pt"
    metadata = {
        "file_size": 2048,
        "file_hashes": {"sha256_prefix": "c" * 64},
    }

    sbom_data: dict[str, Any] = json.loads(
        generate_sbom([remote_path], {"issues": [], "file_metadata": {remote_path: metadata}})
    )
    component = _component_named(sbom_data, "model.pt")

    assert _sha256_values(component) == []
    assert _property_value(component, "size") == "2048"


@pytest.mark.parametrize("source", ["directory", "file", "streamed", "new_parent", "schemeless"])
def test_sbom_hashes_local_bytes_after_metadata_lookup(tmp_path: Path, source: str) -> None:
    local = (tmp_path / "new" if source == "new_parent" else tmp_path) / "model.bin"
    streamed = source in {"streamed", "new_parent"}
    if source == "schemeless":
        if os.name == "nt":
            pytest.skip("UNC paths are always remote on Windows")
        local = Path("/" + str(local))
    elif not streamed:
        local.write_bytes(b"old")

    class LazyMetadata:
        def model_dump(self) -> dict[str, Any]:
            local.parent.mkdir(exist_ok=True)
            local.write_bytes(b"resolved")
            return {"file_size": 123, "file_hashes": {"sha256": "a" * 64}}

    assets = [{"path": str(local), "is_streamed": streamed}]
    results = {"assets": assets, "file_metadata": {str(local): LazyMetadata()}}
    paths = [str(tmp_path if source == "directory" else local)]
    component = _component_named(json.loads(generate_sbom(paths, results)), local.name)

    assert _sha256_values(component) == [hashlib.sha256(b"resolved").hexdigest()]
    assert _property_value(component, "size") == "8"


@pytest.mark.parametrize("fallback", [False, True])
def test_sbom_rejects_stream_link_swapped_after_stat(
    tmp_path: Path, requires_symlinks: None, monkeypatch: pytest.MonkeyPatch, fallback: bool
) -> None:
    if fallback:
        monkeypatch.setattr("modelaudit.integrations.sbom_generator._supports_descriptor_walk", lambda: False)
    local = tmp_path / "model.bin"
    target = tmp_path / "other.bin"
    is_regular = stat.S_ISREG

    def replace_after_stat(mode: int) -> bool:
        # Renaming keeps the inode identical even though the final path is now a link.
        monkeypatch.setattr(stat, "S_ISREG", is_regular)
        local.rename(target)
        local.symlink_to(target.name)
        return is_regular(mode)

    class LazyMetadata:
        def model_dump(self) -> dict[str, Any]:
            local.write_bytes(b"resolved")
            monkeypatch.setattr(stat, "S_ISREG", replace_after_stat)
            return {}

    assets = [{"path": str(local), "is_streamed": True}]
    results = {"assets": assets, "file_metadata": {str(local): LazyMetadata()}}
    component = _component_named(json.loads(generate_sbom([str(local)], results)), local.name)
    assert local.is_symlink()
    assert _sha256_values(component) == []


def test_sbom_does_not_follow_a_link_replacing_a_missing_stream(tmp_path: Path) -> None:
    local = tmp_path / "model.bin"
    target = tmp_path / "other.bin"
    target.write_bytes(b"different bytes")

    class LazyMetadata:
        def model_dump(self) -> dict[str, Any]:
            try:
                local.symlink_to(target.name)
            except OSError:
                pytest.skip("symlinks unavailable")
            return {"file_hashes": {"sha256": "a" * 64}}

    assets = [{"path": str(local), "is_streamed": True}]
    results = {"assets": assets, "file_metadata": {str(local): LazyMetadata()}}
    component = _component_named(json.loads(generate_sbom([str(local)], results)), local.name)
    assert _sha256_values(component) == []
    assert _property_value(component, "size") == str(local.lstat().st_size)


@pytest.mark.parametrize("streamed", [False, True])
def test_sbom_checks_streaming_status_after_resolving_asset_path(tmp_path: Path, streamed: bool) -> None:
    missing = tmp_path / "asset.bin"

    class LazyAsset:
        is_streamed = not streamed

        @property
        def path(self) -> str:
            self.is_streamed = streamed
            return str(missing)

    metadata = {"file_size": 123, "file_hashes": {"sha256": "a" * 64}}
    results = {"assets": [LazyAsset()], "file_metadata": {str(missing): metadata}}
    component = _component_named(json.loads(generate_sbom([str(missing)], results)), missing.name)

    assert _sha256_values(component) == (["a" * 64] if streamed else [])
    assert _property_value(component, "size") == ("123" if streamed else "0")


def test_sbom_preserves_recorded_hash_for_trusted_streamed_asset(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    streamed_path = tmp_path / "streamed.bin"
    recorded_content = b"ephemeral streamed component"
    recorded_hash = hashlib.sha256(recorded_content).hexdigest()
    metadata = {
        "file_size": len(recorded_content),
        "file_hashes": {"sha256": recorded_hash},
    }
    results = {
        "issues": [],
        "assets": [{"path": str(streamed_path), "type": "pickle", "is_streamed": True}],
        "file_metadata": {str(streamed_path): metadata},
    }

    def _reject_late_streamed_path_open(path: str) -> None:
        if path == str(streamed_path):
            raise AssertionError("missing streamed paths must use trusted metadata without reopening")

    _patch_open(monkeypatch, _reject_late_streamed_path_open)

    sbom_data: dict[str, Any] = json.loads(generate_sbom([str(streamed_path)], results))
    component = _component_named(sbom_data, streamed_path.name)

    assert _sha256_values(component) == [recorded_hash]
    assert _property_value(component, "size") == str(len(recorded_content))


@pytest.mark.parametrize("use_pydantic", [False, True])
def test_sbom_enumeration_stays_bound_to_replaced_scan_root(
    tmp_path: Path,
    requires_symlinks: None,
    monkeypatch: pytest.MonkeyPatch,
    use_pydantic: bool,
) -> None:
    scan_root = tmp_path / "scan-root"
    scan_root.mkdir()
    (scan_root / "inside.bin").write_bytes(b"original contained file")
    inside_hash = hashlib.sha256(b"original contained file").hexdigest()
    moved_root = tmp_path / "moved-root"
    outside_root = tmp_path / "outside-root"
    outside_root.mkdir()
    outside_content = b"outside directory content must not be hashed"
    (outside_root / "secret.bin").write_bytes(outside_content)
    outside_hash = hashlib.sha256(outside_content).hexdigest()
    real_walk = os.walk
    real_fwalk = getattr(os, "fwalk", None)
    swapped = False

    def _replace_root() -> None:
        nonlocal swapped
        if not swapped:
            swapped = True
            scan_root.rename(moved_root)
            scan_root.symlink_to(outside_root, target_is_directory=True)

    def _replace_root_before_walk(path: str) -> Any:
        if path == str(scan_root):
            _replace_root()
        return real_walk(path)

    def _replace_root_before_fwalk(*args: Any, **kwargs: Any) -> Any:
        _replace_root()
        assert real_fwalk is not None
        return real_fwalk(*args, **kwargs)

    monkeypatch.setattr(os, "walk", _replace_root_before_walk)
    if real_fwalk is not None:
        monkeypatch.setattr(os, "fwalk", _replace_root_before_fwalk)

    sbom_text = _generate_empty_sbom(scan_root, use_pydantic)
    sbom_data: dict[str, Any] = json.loads(sbom_text)

    assert outside_hash not in json.dumps(sbom_data)
    if _supports_descriptor_walk():
        component = _component_named(sbom_data, "inside.bin")
        assert _sha256_values(component) == [inside_hash]
        assert all(entry.get("name") != "secret.bin" for entry in sbom_data.get("components", []))
    else:
        component = _component_named(sbom_data, "secret.bin")
        assert _sha256_values(component) == []
        assert _property_value(component, "size") == "0"


@pytest.mark.skipif(
    os.name == "nt" or not (hasattr(os, "O_PATH") or hasattr(os, "O_SEARCH")),
    reason="execute-only directory descriptors are unavailable",
)
@pytest.mark.parametrize("use_pydantic", [False, True])
@pytest.mark.parametrize("scan_directory", [False, True], ids=["single_file", "directory"])
def test_sbom_hashes_beneath_execute_only_parent(
    tmp_path: Path,
    use_pydantic: bool,
    scan_directory: bool,
) -> None:
    parent = tmp_path / "execute-only"
    scan_root = parent / "models" if scan_directory else parent
    scan_root.mkdir(parents=True)
    model_file = scan_root / "model.bin"
    content = (
        b"readable scan root beneath an execute-only parent"
        if scan_directory
        else b"readable file beneath an execute-only parent"
    )
    model_file.write_bytes(content)
    parent.chmod(0o111)
    try:
        sbom_text = _generate_empty_sbom(scan_root if scan_directory else model_file, use_pydantic)
    finally:
        parent.chmod(0o700)

    component = _component_named(json.loads(sbom_text), model_file.name)
    assert _sha256_values(component) == [hashlib.sha256(content).hexdigest()]
    assert _property_value(component, "size") == str(len(content))


@pytest.mark.skipif(not _supports_descriptor_walk(), reason="requires descriptor-relative containment")
@pytest.mark.parametrize("directory", [True, False])
def test_sbom_failed_root_pin_never_falls_back_to_path_or_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, directory: bool
) -> None:
    path = tmp_path / "weights.bin"
    path.write_bytes(b"local bytes")
    metadata = {"file_size": 10, "file_hashes": {"sha256": "a" * 64}}
    monkeypatch.setattr("modelaudit.integrations.sbom_generator._open_scan_root_fd", lambda *a, **kw: None)
    source = tmp_path if directory else path
    report = json.loads(generate_sbom([str(source)], {"file_metadata": {str(path): metadata}}))
    if directory:
        assert not report.get("components")
    else:
        component = _component_named(report, path.name)
        assert _sha256_values(component) == []
        assert _property_value(component, "size") == "0"


@pytest.mark.parametrize("appears", [True, False])
def test_sbom_decides_stream_fallback_before_opening_parent(
    tmp_path: Path, requires_symlinks: None, monkeypatch: pytest.MonkeyPatch, appears: bool
) -> None:
    local = tmp_path / "model.bin"
    sibling = tmp_path / "other.bin"
    sibling.write_bytes(b"not scanned")
    if not appears:
        local.write_bytes(b"local")

    from modelaudit.integrations import sbom_generator

    original = sbom_generator._open_scan_root_fd

    def change_path(root: str, *, readable: bool = False) -> int | None:
        if appears:
            local.symlink_to(sibling.name)
        else:
            local.unlink()
        return original(root, readable=readable)

    monkeypatch.setattr(sbom_generator, "_open_scan_root_fd", change_path)
    results = {
        "assets": [{"path": str(local), "is_streamed": True}],
        "file_metadata": {str(local): {"file_size": 6, "file_hashes": {"sha256": "a" * 64}}},
    }
    component = _component_named(json.loads(generate_sbom([str(local)], results)), local.name)
    assert _sha256_values(component) == []


@pytest.mark.parametrize("legacy", [False, True])
def test_sbom_keeps_risk_without_a_digest_for_a_stream_beneath_a_parent_loop(
    tmp_path: Path, requires_symlinks: None, legacy: bool
) -> None:
    parent = tmp_path / "stage"
    parent.symlink_to(parent.name, target_is_directory=True)
    path = str(parent / "model.bin")
    report = create_initial_audit_result()
    report.assets = [AssetModel(path=path, type="streaming", size=123)]
    report.issues = [Issue(message="unsafe", severity=IssueSeverity.CRITICAL, location=path)]
    report.file_metadata[path] = FileMetadataModel(file_size=123, file_hashes=FileHashesModel(sha256="a" * 64))

    output = generate_sbom([path], report.model_dump()) if legacy else generate_sbom_pydantic([path], report)
    component = _component_named(json.loads(output), "model.bin")
    assert _sha256_values(component) == []
    assert _property_value(component, "size") == "0"
    assert _property_value(component, "risk_score") == "5"


def test_sbom_rechecks_stream_absence_after_resolving_metadata(tmp_path: Path, requires_symlinks: None) -> None:
    parent = tmp_path / "stage"
    path = str(parent / "model.bin")

    class LazyMetadata:
        def model_dump(self) -> dict[str, Any]:
            parent.symlink_to(parent.name, target_is_directory=True)
            return {"file_size": 123, "file_hashes": {"sha256": "a" * 64}}

    results = {"assets": [{"path": path, "is_streamed": True}], "file_metadata": {path: LazyMetadata()}}
    component = _component_named(json.loads(generate_sbom([path], results)), "model.bin")
    assert _sha256_values(component) == []
    assert _property_value(component, "size") == "0"


def test_sbom_rejects_stream_materialized_after_parent_loop(tmp_path: Path, requires_symlinks: None) -> None:
    parent = tmp_path / "stage"
    parent.symlink_to(parent.name, target_is_directory=True)
    local = parent / "model.bin"

    class LazyMetadata:
        def model_dump(self) -> dict[str, Any]:
            parent.unlink()
            parent.mkdir()
            local.write_bytes(b"unverified")
            return {"file_size": 123, "file_hashes": {"sha256": "a" * 64}}

    assets = [{"path": str(local), "is_streamed": True}]
    results = {"assets": assets, "file_metadata": {str(local): LazyMetadata()}}
    component = _component_named(json.loads(generate_sbom([str(local)], results)), local.name)
    assert local.is_file()
    assert _sha256_values(component) == []
    assert _property_value(component, "size") == "0"
