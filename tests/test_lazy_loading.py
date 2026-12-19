"""Contracts for lazy scanner discovery and public exports."""

import subprocess
import sys
from collections.abc import Collection
from pathlib import Path

import pytest

from modelaudit import core, scanners
from modelaudit.scanners import SCANNER_REGISTRY, ScannerRegistry
from modelaudit.scanners.base import BaseScanner
from modelaudit.scanners.pickle_scanner import PickleScanner
from modelaudit.scanners.zip_scanner import ZipScanner


def test_cold_scanner_discovery_defers_framework_imports() -> None:
    code = """
import sys
import modelaudit.telemetry
assert "modelaudit.scanners" not in sys.modules

from modelaudit.scanners import SCANNER_REGISTRY, _registry
assert "pickle" in _registry.get_available_scanners()
assert _registry.has_scanner_class("PickleScanner")
assert "modelaudit.scanners.pickle_scanner" not in sys.modules

from modelaudit.scanners import PickleScanner
assert PickleScanner.name == "pickle"
loaded = {"tensorflow", "torch", "h5py", "onnx"} & sys.modules.keys()
assert not loaded, loaded

from modelaudit.scanners.text_scanner import TextScanner
assert TextScanner.name == "text"
assert "modelaudit.scanners.text_scanner_support.documentation_commands" not in sys.modules
"""
    subprocess.run([sys.executable, "-c", code], check=True)


def test_scanning_pickle_and_config_skips_unrelated_scanners(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "model.pkl").write_bytes(b"\x80\x04N.")
    (tmp_path / "config.json").write_text('{"model_type": "bert"}')
    registry = ScannerRegistry()
    monkeypatch.setattr(scanners, "_registry", registry)
    monkeypatch.setattr(core, "_registry", registry)

    result = core.scan_model_directory_or_file(str(tmp_path), cache_enabled=False)

    assert set(result.scanner_names) == {"manifest", "pickle"}
    assert {"keras_h5", "weight_distribution"}.isdisjoint(registry._loaded_scanners)


def test_config_backup_does_not_select_manifest_scanner(tmp_path: Path) -> None:
    path = tmp_path / "config.json.backup"
    path.write_text('{"model_type": "bert"}')
    assert ScannerRegistry().get_scanner_for_path(str(path)) is None


def test_loaded_scanner_remains_available_without_reimport(monkeypatch: pytest.MonkeyPatch) -> None:
    registry = ScannerRegistry()
    assert registry.load_scanner_by_id("pickle") is PickleScanner
    monkeypatch.setitem(sys.modules, PickleScanner.__module__, None)
    assert registry.load_scanner_by_id("pickle") is PickleScanner


def test_legacy_registry_sequence_prioritizes_pickle_over_zip() -> None:
    assert isinstance(SCANNER_REGISTRY, Collection)
    classes = list(SCANNER_REGISTRY)
    assert PickleScanner in SCANNER_REGISTRY
    assert classes.index(PickleScanner) < classes.index(ZipScanner)
    assert SCANNER_REGISTRY[classes.index(ZipScanner)] is ZipScanner
    assert len(SCANNER_REGISTRY) == len(classes)


def test_unknown_scanner() -> None:
    registry = ScannerRegistry()
    assert registry.get_scanner_info("missing") is None
    assert registry.load_scanner_by_id("missing") is None
    with pytest.raises(AttributeError, match="MissingScanner"):
        _ = scanners.MissingScanner


def test_unavailable_scanner_export_identifies_class(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scanners, "_registry", ScannerRegistry())
    monkeypatch.setitem(sys.modules, "modelaudit.scanners.tf_savedmodel_scanner", None)
    with pytest.raises(ImportError, match="TensorFlowSavedModelScanner"):
        _ = scanners.TensorFlowSavedModelScanner


def test_scanner_exports_resolve_registered_classes() -> None:
    registry = ScannerRegistry()
    for scanner_id in registry.get_available_scanners():
        info = registry.get_scanner_info(scanner_id)
        assert info is not None
        name = info["class"]
        assert registry.get_scanner_id_for_class(name) == scanner_id
        if not info["dependencies"]:
            exported = getattr(scanners, name)
            assert issubclass(exported, BaseScanner)
            assert exported is registry.load_scanner_by_id(scanner_id)


def test_analysis_all_exports_resolve() -> None:
    import modelaudit.analysis as analysis

    namespace: dict[str, object] = {}
    exec("from modelaudit.analysis import *", {}, namespace)
    for name in analysis.__all__:
        assert namespace[name] is getattr(analysis, name)
