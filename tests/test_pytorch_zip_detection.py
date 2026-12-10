"""Route ambiguous PyTorch filenames by content and inspect all pickle members."""

import pickle
import zipfile
from pathlib import Path

import pytest

from modelaudit.core import scan_file
from modelaudit.scanners.base import IssueSeverity
from modelaudit.utils.file.detection import detect_file_format
from tests.helpers import write_mock_pytorch_zip_metadata
from tests.helpers.file_creators import SystemCommandPayload


@pytest.mark.parametrize(
    ("zip_serialization", "file_format", "scanner"),
    [(True, "zip", "pytorch_zip"), (False, "pickle", "pickle")],
)
def test_torch_saved_pkl_uses_serialization_format(
    tmp_path: Path, zip_serialization: bool, file_format: str, scanner: str
) -> None:
    torch = pytest.importorskip("torch")
    path = tmp_path / "model.pkl"
    weights = {"weights": torch.tensor([1.0, 2.0, 3.0]), "epochs": [1, 2]}
    if not zip_serialization:
        weights.update(device=torch.device("cpu"), dtype=torch.float32)
    torch.save(weights, path, _use_new_zipfile_serialization=zip_serialization)

    assert detect_file_format(str(path)) == file_format
    result = scan_file(str(path))
    assert result.scanner_name == scanner
    assert result.success, result.issues
    assert result.bytes_scanned > 0
    if zip_serialization:
        (storage,) = [check for check in result.checks if check.name == "PyTorch Tensor Storage"]
        assert storage.details["verified_members"] == 1
    assert not any("unicode" in issue.message.lower() for issue in result.issues)


@pytest.mark.parametrize(
    ("filename", "prefix", "scanner"),
    [
        ("model.bin", "archive", "pytorch_zip"),
        ("model.ckpt", "archive", "pytorch_zip"),
        ("model.pkl", "", "pytorch_zip"),
        ("generic.pkl", None, "zip"),
    ],
)
def test_pickle_reducer_is_detected_with_or_without_pytorch_zip_metadata(
    tmp_path: Path, filename: str, prefix: str | None, scanner: str
) -> None:
    path = tmp_path / filename
    member = f"{prefix}/data.pkl" if prefix else "data.pkl"
    with zipfile.ZipFile(path, "w") as archive:
        if prefix is not None:
            write_mock_pytorch_zip_metadata(archive, prefix=prefix)
        archive.writestr(member, pickle.dumps({"model": SystemCommandPayload("echo payload")}))

    assert detect_file_format(str(path)) == "zip"
    result = scan_file(str(path))

    assert result.scanner_name == scanner
    assert not result.success
    assert any(
        issue.severity == IssueSeverity.CRITICAL and "system" in issue.message and member in str(issue.location)
        for issue in result.issues
    )


def test_pytorch_bin_inspects_named_and_extensionless_pickle_members(tmp_path: Path) -> None:
    path = tmp_path / "multi_pickle.bin"
    members = {
        "data.pkl": {"weights": [1, 2, 3]},
        "archive/data.pkl": {"code": "exec('import os; os.system(\"ls\")')"},
        "model.pkl": {},
        "data": {"x": 1},
        "archive/data": {"y": 2},
        "archive/constants": SystemCommandPayload("echo payload"),
    }
    with zipfile.ZipFile(path, "w") as archive:
        write_mock_pytorch_zip_metadata(archive)
        write_mock_pytorch_zip_metadata(archive, prefix="archive")
        for name, obj in members.items():
            protocol = 0 if name == "archive/constants" else pickle.DEFAULT_PROTOCOL
            archive.writestr(name, pickle.dumps(obj, protocol=protocol))

    result = scan_file(str(path))

    assert result.scanner_name == "pytorch_zip"
    assert set(result.metadata["pickle_files"]) == set(members)
    assert any(
        issue.details.get("pickle_filename") == "archive/data.pkl" and "exec" in issue.message.lower()
        for issue in result.issues
    )
    assert any(
        issue.details.get("pickle_filename") == "archive/constants"
        and issue.severity == IssueSeverity.CRITICAL
        and "system" in issue.message
        for issue in result.issues
    )


@pytest.mark.parametrize(
    ("payload", "scanner"),
    [(b"\x00\x01\x02\x03" * 100, "pytorch_binary"), (pickle.dumps({"weights": [1, 2, 3]}), "pickle")],
    ids=["raw-binary", "pickle"],
)
def test_unwrapped_bin_routes_without_format_discrepancy(tmp_path: Path, payload: bytes, scanner: str) -> None:
    path = tmp_path / "model.bin"
    path.write_bytes(payload)

    assert detect_file_format(str(path)) == scanner
    result = scan_file(str(path))

    assert result.scanner_name == scanner
    assert not any(check.name == "Format Validation" for check in result.checks)
