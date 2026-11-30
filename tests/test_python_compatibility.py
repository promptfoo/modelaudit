"""Runtime regression coverage shared by the supported Python/platform lanes."""

import json
import os
import pickle
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from modelaudit.cli import cli
from modelaudit.core import scan_file, scan_model_directory_or_file
from modelaudit.models import ModelAuditResultModel, create_initial_audit_result
from modelaudit.scanners.base import IssueSeverity
from modelaudit.scanners.pickle_scanner import PickleScanner
from tests import conftest as root_conftest
from tests.helpers.file_creators import SystemCommandPayload


def test_recent_python_versions_keep_the_broad_test_profile() -> None:
    assert {(3, 14), (3, 15)}.isdisjoint(root_conftest.RESTRICTED_PYTHON_VERSIONS)


def test_safetensors_shards_are_scanned_together(tmp_path: Path) -> None:
    shards = [tmp_path / f"model-{index:05d}-of-00002.safetensors" for index in (1, 2)]
    for index, shard in enumerate(shards):
        header = json.dumps({str(index): {"dtype": "U8", "shape": [1], "data_offsets": [0, 1]}}).encode()
        shard.write_bytes(len(header).to_bytes(8, "little") + header + b"x")

    directory = scan_model_directory_or_file(str(tmp_path), cache_enabled=False)
    assert directory.success
    assert directory.bytes_scanned == sum(shard.stat().st_size for shard in shards)

    result = scan_file(str(shards[0]), config={"cache_enabled": False})

    assert result.success
    assert result.bytes_scanned == sum(shard.stat().st_size for shard in shards)
    assert {Path(check.location or "").name for check in result.checks if check.name == "Tensor Offset Validation"} == {
        shard.name for shard in shards
    }


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS uses a monitored snapshot directory")
@pytest.mark.parametrize("swap_parent", [False, True])
def test_macos_shard_pin_detects_restored_staging_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, swap_parent: bool
) -> None:
    from modelaudit.utils.file.handlers import _pinned_shard_scan_path

    shard = tmp_path / "model-00001-of-00001.safetensors"
    shard.write_bytes(b"original")
    root = tmp_path.resolve() / "temp"
    root.mkdir(mode=0o700)
    monkeypatch.setenv("TMPDIR", str(root))
    monkeypatch.setattr("tempfile.tempdir", None)
    with _pinned_shard_scan_path(str(shard.resolve()), {"inode": shard.stat().st_ino}) as pin:
        staging = Path(pin.path).parent
        assert staging.parent == root
        moved = root if swap_parent else staging
        moved.rename(tmp_path / "moved").rename(moved)
    assert pin.changed_during_scan
    assert not staging.exists()


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS verifies APFS clone identity")
def test_macos_shard_rejects_replacement_before_watch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from modelaudit.utils.file import handlers

    shard = tmp_path / "model-00001-of-00001.safetensors"
    shard.write_bytes(b"original")
    pin = handlers._pinned_macos_shard

    def replace(source_fd: int, staging_fd: int, path: Path) -> object:
        path.unlink()
        path.write_bytes(b"replaced")
        return pin(source_fd, staging_fd, path)

    monkeypatch.setattr(handlers, "_pinned_macos_shard", replace)
    with (
        pytest.raises(handlers._ShardPinUnavailableError),
        handlers._pinned_shard_scan_path(str(shard.resolve()), {"inode": shard.stat().st_ino}),
    ):
        pytest.fail("accepted a replaced clone")


@pytest.mark.skipif(sys.platform != "darwin", reason="Native macOS ACLs are required")
def test_macos_cli_report_permissions(tmp_path: Path) -> None:
    report = tmp_path / "scanners.json"
    args = ["scan", "--list-scanners", "--format", "json", "--output", str(report)]
    runner = CliRunner()
    result = runner.invoke(cli, args)
    assert result.exit_code == 0, result.output
    assert json.loads(report.read_text())["scanners"]
    assert stat.S_IMODE(report.stat().st_mode) == 0o600

    report.write_text("sentinel")
    subprocess.run(["chmod", "+a", "everyone allow readattr", str(report)], check=True)
    result = runner.invoke(cli, args)
    assert result.exit_code == 2, result.output
    assert "Unable to preserve extended output ACL" in result.output
    assert report.read_text() == "sentinel"


@pytest.mark.parametrize("protocol", [None, 4, 5], ids=["runtime-default", "protocol-4", "protocol-5"])
@pytest.mark.parametrize("malicious", [False, True], ids=["benign", "malicious"])
def test_pickle_runtime_protocols_preserve_native_verdicts(
    tmp_path: Path, protocol: int | None, malicious: bool
) -> None:
    payload = (
        SystemCommandPayload("echo modelaudit-compatibility", lambda: os.system) if malicious else {"weights": [1, 2]}
    )
    data = pickle.dumps(payload) if protocol is None else pickle.dumps(payload, protocol=protocol)
    path = tmp_path / "model.pkl"
    path.write_bytes(data)

    result = PickleScanner().scan(str(path))

    assert result.success is True
    assert result.metadata["pickle_primary_engine"] == "rust"
    critical = [issue for issue in result.issues if issue.severity == IssueSeverity.CRITICAL]
    if malicious:
        expected = "nt.system" if os.name == "nt" else "posix.system"
        assert any(issue.details.get("import_reference") == expected for issue in critical)
    else:
        assert not critical
        assert not any(issue.severity == IssueSeverity.WARNING for issue in result.issues)


@pytest.mark.h5py
@pytest.mark.parametrize("libver", ["earliest", "latest"])
@pytest.mark.parametrize("malicious", [False, True], ids=["benign", "malicious"])
def test_hdf5_runtime_formats_preserve_verdicts(tmp_path: Path, libver: str, malicious: bool) -> None:
    import h5py

    from modelaudit.scanners.keras_h5_scanner import KerasH5Scanner

    layers = [{"class_name": "Dense", "config": {"units": 2, "activation": "relu"}}]
    if malicious:
        layers.append(
            {
                "class_name": "Lambda",
                "config": {"function": "lambda x: __import__('os').system('echo modelaudit-compatibility')"},
            }
        )
    path = tmp_path / "model.h5"
    with h5py.File(path, "w", libver=libver) as model:
        model.attrs["model_config"] = json.dumps({"class_name": "Sequential", "config": {"layers": layers}})
        model.attrs["keras_version"] = "3.15.0"
        model.create_group("model_weights").create_dataset("dense/kernel:0", data=[[1.0, 2.0]])

    result = KerasH5Scanner().scan(str(path))

    assert result.success is (not malicious)
    critical = [issue for issue in result.issues if issue.severity == IssueSeverity.CRITICAL]
    assert bool(critical) is malicious
    if not malicious:
        assert not any(issue.severity == IssueSeverity.WARNING for issue in result.issues)


def test_result_models_resolve_runtime_annotations_and_round_trip() -> None:
    result = create_initial_audit_result()
    encoded = result.model_dump_json()
    restored = ModelAuditResultModel.model_validate_json(encoded)

    assert restored.model_dump(mode="json") == result.model_dump(mode="json")
    assert ModelAuditResultModel.model_json_schema()["properties"]["files_scanned"]
