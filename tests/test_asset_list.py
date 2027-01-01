"""Asset inventory as seen by CLI and library callers."""

import io
import json
import pickle
import zipfile
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from click.testing import CliRunner

from modelaudit import core
from modelaudit.cli import cli
from modelaudit.scanner_results import ScanResult


def _safetensors(*names: str) -> bytes:
    pytest.importorskip("safetensors")
    from safetensors.numpy import save

    return save({name: np.zeros(1, dtype=np.float32) for name in names})


def test_cli_inventory_attributes_metadata_to_files_and_archive_members(tmp_path: Path) -> None:
    weights = tmp_path / "model.safetensors"
    weights.write_bytes(_safetensors("layer.weight", "layer.bias"))
    config = tmp_path / "config.json"
    config.write_text('{"model_type":"bert","hidden_size":8}')
    tokenizer = tmp_path / "tokenizer" / "tokenizer_config.json"
    tokenizer.parent.mkdir()
    tokenizer.write_text('{"tokenizer_class":"BertTokenizer","vocab_size":12}')
    packed = tmp_path / "weights.zip"
    optimizer = _safetensors("optimizer.weight")
    with zipfile.ZipFile(packed, "w") as archive:
        archive.writestr("optimizer.safetensors", optimizer)
        archive.writestr("config.json", '{"model_type":"nested","head_dim":8}')
        # Protocol 5 uses _frombuffer and still exercises attribution of the dtype warning.
        archive.writestr("model_state.pkl", pickle.dumps({"model_state": {"layer1": np.arange(3)}}, protocol=5))
        archive.writestr("README.txt", "Model documentation")

    result = CliRunner().invoke(cli, ["scan", "--format", "json", "--no-cache", str(tmp_path)])

    assert result.exit_code == 1, result.output
    report = json.loads(result.stdout)
    assets = {Path(asset["path"]): asset for asset in report["assets"]}
    assert len(report["assets"]) == report["files_scanned"] == 4
    assert {path: asset["type"] for path, asset in assets.items()} == {
        weights: "safetensors",
        config: "manifest",
        tokenizer: "jinja2_template",
        packed: "zip",
    }
    assert assets[weights]["size"] == weights.stat().st_size
    assert sorted(assets[weights]["tensors"]) == ["layer.bias", "layer.weight"]
    assert sorted(assets[config]["keys"]) == ["hidden_size", "model_type"]

    members = {asset["path"]: asset for asset in assets[packed]["contents"]}
    assert {path: asset["type"] for path, asset in members.items()} == {
        f"{packed}:optimizer.safetensors": "safetensors",
        f"{packed}:config.json": "manifest",
        f"{packed}:model_state.pkl": "pickle",
        f"{packed}:README.txt": "text",
    }
    assert members[f"{packed}:optimizer.safetensors"]["tensors"] == ["optimizer.weight"]
    assert members[f"{packed}:optimizer.safetensors"]["size"] == len(optimizer)
    assert sorted(members[f"{packed}:config.json"]["keys"]) == ["head_dim", "model_type"]
    warnings = [issue for issue in report["issues"] if "invoked allowlisted global without trusted" in issue["message"]]
    assert {(issue["location"], issue["severity"]) for issue in warnings} == {(f"{packed}:model_state.pkl", "warning")}


def test_nested_zip_inventory_preserves_tensor_metadata(tmp_path: Path) -> None:
    weights = _safetensors("embedding.weight")
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as archive:
        archive.writestr("model.safetensors", weights)
    path = tmp_path / "outer.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("models/inner.zip", inner.getvalue())

    (outer,) = core.scan_model_directory_or_file(str(path)).assets

    assert outer.type == "zip"
    assert outer.contents is not None
    (member,) = outer.contents
    assert member["path"] == f"{path}:models/inner.zip"
    assert member["type"] == "zip"
    (leaf,) = member["contents"]
    assert leaf["path"].endswith(":model.safetensors")
    assert leaf["type"] == "safetensors"
    assert leaf["tensors"] == ["embedding.weight"]
    assert leaf["size"] == len(weights)


def test_inventory_distinguishes_tensor_preview_from_total(tmp_path: Path) -> None:
    weights = tmp_path / "model.safetensors"
    names = [f"tensor_{i:04d}" for i in range(1025)]
    weights.write_bytes(_safetensors(*names))

    result = core.scan_model_directory_or_file(str(weights))

    (asset,) = result.assets
    assert asset.path == str(weights)
    assert asset.tensors is not None
    assert len(set(asset.tensors)) == len(asset.tensors) == 1024
    assert set(asset.tensors) < set(names)
    metadata = result.file_metadata[str(weights)]
    assert metadata.get("tensor_count") == 1025
    assert metadata.get("tensor_count_reported") == 1024
    assert metadata.get("tensor_metadata_truncated") is True
    assert result.success


def test_directory_inventory_keeps_failed_unknown_and_scanned_files_distinct(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    failed = tmp_path / "failed.pkl"
    failed.write_bytes(pickle.dumps(1))
    valid = tmp_path / "valid.pkl"
    valid.write_bytes(pickle.dumps(2))
    unknown = tmp_path / "data.json"
    unknown.write_text('{"number":42}')
    scan_file = core.scan_file

    def scan(path: str, config: dict[str, Any] | None = None) -> ScanResult:
        if Path(path) == failed:
            raise PermissionError("unreadable model")
        return scan_file(path, config)

    monkeypatch.setattr(core, "scan_file", scan)
    result = core.scan_model_directory_or_file(str(tmp_path), cache_enabled=False)

    assert core.determine_exit_code(result) == 2
    assert len(result.assets) == 3
    assert {Path(asset.path): asset.type for asset in result.assets} == {
        failed: "error",
        unknown: "unknown",
        valid: "pickle",
    }
    assert next(a.size for a in result.assets if a.path == str(valid)) == valid.stat().st_size


def test_explicit_plain_text_file_is_inventoried(tmp_path: Path) -> None:
    path = tmp_path / "test.txt"
    path.write_text("test content")
    (asset,) = core.scan_model_directory_or_file(str(path)).assets
    assert (asset.path, asset.type) == (str(path), "unknown")


def test_empty_directory_inventory(tmp_path: Path) -> None:
    result = core.scan_model_directory_or_file(str(tmp_path))
    assert result.success
    assert result.files_scanned == 0
    assert result.assets == []


@pytest.mark.performance
def test_asset_inventory_performance_large_directory(tmp_path: Path) -> None:
    for i in range(50):
        (tmp_path / f"config_{i:03d}.json").write_text(json.dumps({"id": i, "name": f"model_{i}"}))

    result = core.scan_model_directory_or_file(str(tmp_path))

    assert result.success
    assert result.files_scanned == len(result.assets) == 50
    assert all(asset.type == "manifest" and set(asset.keys or []) == {"id", "name"} for asset in result.assets)
    assert result.duration < 10.0
