"""Exercise parent scanner integrity checks without loading a model."""

import struct
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path

import pytest

from modelaudit.scanners.base import BaseScanner
from modelaudit.scanners.executorch_scanner import ExecuTorchScanner
from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner
from modelaudit.scanners.zip_scanner import ZipScanner
from modelaudit.utils.file.detection import _read_zip_member_prefix

_SCANNERS: dict[str, Callable[[], BaseScanner]] = {
    ".zip": ZipScanner,
    ".pt": PyTorchZipScanner,
    ".pte": ExecuTorchScanner,
}


def _checkpoint(path: Path, *, truncated: bool, sibling: bool = False, empty: bool = False) -> None:
    prefix = b"" if empty else b"\x80\x04N."
    hidden = b"cbuiltins\neval\n(V6*7\ntR."
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("m/data.pkl", prefix + (hidden if truncated else b""))
        archive.writestr("m/version", b"3\n")
        if sibling:
            archive.writestr("m/aux.pkl", hidden)
    if truncated:
        # Make both headers agree and give the prefix a valid CRC. ZipExtFile
        # ordinarily discards the extra output before checking that CRC.
        data = bytearray(path.read_bytes())
        central = data.index(b"PK\x01\x02")
        for offset in (14, central + 16):
            struct.pack_into("<I", data, offset, zlib.crc32(prefix))
            struct.pack_into("<I", data, offset + 8, len(prefix))
        path.write_bytes(data)


@pytest.mark.parametrize("extension", [".zip", ".pt", ".pte"])
@pytest.mark.parametrize("truncated", [False, True])
def test_underdeclared_deflate_cannot_pass_as_complete(tmp_path: Path, extension: str, truncated: bool) -> None:
    path = tmp_path / ("model" + extension)
    _checkpoint(path, truncated=truncated)
    scanner = _SCANNERS[extension]()
    result = scanner.scan(str(path))
    assert result.success is not truncated
    assert not result.metadata.get("relaxed_crc_used")


def test_detection_does_not_accept_silently_truncated_member(tmp_path: Path) -> None:
    path = tmp_path / "checkpoint.pt"
    _checkpoint(path, truncated=True)
    with zipfile.ZipFile(path) as archive, pytest.raises(zipfile.BadZipFile):
        _read_zip_member_prefix(archive, archive.getinfo("m/data.pkl"), 16)


@pytest.mark.parametrize("extension", [".zip", ".pt", ".pte"])
def test_malformed_deflate_does_not_mask_sibling(tmp_path: Path, extension: str) -> None:
    path = tmp_path / ("model" + extension)
    _checkpoint(path, truncated=True, sibling=True)
    scanner = _SCANNERS[extension]()
    result = scanner.scan(str(path))
    assert not result.success
    assert any("eval" in issue.message for issue in result.issues)


@pytest.mark.parametrize("extension", [".zip", ".pt", ".pte"])
def test_empty_header_cannot_hide_deflate_output(tmp_path: Path, extension: str) -> None:
    path = tmp_path / ("model" + extension)
    _checkpoint(path, truncated=True, empty=True)
    scanner = _SCANNERS[extension]()
    result = scanner.scan(str(path))
    assert not result.success


def test_failed_hidden_probe_spends_budget(tmp_path: Path) -> None:
    path = tmp_path / "checkpoint.pte"
    _checkpoint(path, truncated=True)
    remaining = [4]
    with zipfile.ZipFile(path) as archive, pytest.raises(zipfile.BadZipFile):
        ExecuTorchScanner()._entry_looks_like_pickle(archive, archive.getinfo("m/data.pkl"), remaining)
    assert remaining == [0]


@pytest.mark.parametrize("truncated", [False, True])
def test_auxiliary_zip_readers_share_physical_limit(tmp_path: Path, truncated: bool) -> None:
    from modelaudit.scanners.keras_zip_scanner import KerasZipScanner
    from modelaudit.scanners.skops_scanner import SkopsScanner
    from modelaudit.scanners.torchserve_mar_scanner import TorchServeMarScanner
    from modelaudit.scanners.weight_distribution_scanner import WeightDistributionScanner

    path = tmp_path / "model.zip"
    _checkpoint(path, truncated=truncated)
    skops = SkopsScanner()
    keras = KerasZipScanner()
    with zipfile.ZipFile(path) as archive:
        info = archive.getinfo("m/data.pkl")
        expected = None if truncated else b"\x80\x04N."
        assert (
            skops._read_zip_entry_safely(archive, info, result=skops._create_result(), zip_path=str(path)) == expected
        )
        for read in (
            lambda: TorchServeMarScanner()._read_member_bounded(archive, info, 16),
            lambda: WeightDistributionScanner()._read_zip_member_bounded(archive, info),
        ):
            if truncated:
                with pytest.raises(zipfile.BadZipFile):
                    read()
            else:
                assert read() == expected

        def scan_payload() -> bool:
            return keras._scan_embedded_weights_full_payload_security(
                archive,
                info,
                keras._create_result(),
                zip_scanner=ZipScanner(),
                nested_config={},
                hdf5_signature_offset=None,
            )

        if truncated:
            with pytest.raises(zipfile.BadZipFile):
                scan_payload()
        else:
            assert not scan_payload()


def test_legacy_record_requires_deflate_end(tmp_path: Path) -> None:
    path = tmp_path / "model.pt"
    _checkpoint(path, truncated=False)
    with zipfile.ZipFile(path) as archive:
        entry = archive.getinfo("m/data.pkl")
        assert PyTorchZipScanner._read_legacy_torchscript_record(archive, entry, 16) == b"\x80\x04N."
    # Clearing BFINAL leaves output and CRC unchanged, but no final block.
    data = bytearray(path.read_bytes())
    start = 30 + sum(struct.unpack_from("<HH", data, 26))
    assert data[start] & 1
    data[start] &= 0xFE
    path.write_bytes(data)
    with zipfile.ZipFile(path) as archive, pytest.raises(zipfile.BadZipFile):
        PyTorchZipScanner._read_legacy_torchscript_record(archive, archive.getinfo("m/data.pkl"), 16)
