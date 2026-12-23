"""Verify direct scanners against synthetic ZIP layouts without loading a model."""

import zipfile
from pathlib import Path

import pytest

from modelaudit.scanners.executorch_scanner import ExecuTorchScanner
from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner

_CALL = b"cbuiltins\neval\n(V6*7\ntR."


@pytest.mark.parametrize("omit", [False, True])
def test_direct_executorch_detects_interior_gap(tmp_path: Path, omit: bool) -> None:
    path = tmp_path / "model.pte"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("version", b"3\n")
        archive.writestr("hidden.pkl", _CALL)
        archive.writestr("data.pkl", b"N.")
        if omit:
            del archive.filelist[1]
    result = ExecuTorchScanner().scan(str(path))
    if omit:
        assert not result.success
        assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert any("eval" in issue.message for issue in result.issues)


@pytest.mark.parametrize("marker", [False, True])
@pytest.mark.parametrize("dangerous", [False, True])
def test_direct_pytorch_analyses_prefix_without_complete_markers(tmp_path: Path, marker: bool, dangerous: bool) -> None:
    path = tmp_path / "launcher.pt"
    with zipfile.ZipFile(path, "w") as archive:
        if marker:
            archive.writestr("m/version", b"3\n")
        archive.writestr("m/visible.pkl" if marker else "m/data.pkl", b"N.")
    # End pickle decoding here. Otherwise the ZIP header can encode a second
    # stream's PERSID depending on its timestamp and member contents.
    path.write_bytes(b"MZ\x000" + (_CALL if dangerous else b"N.") + b"\xff" + path.read_bytes())
    result = PyTorchZipScanner().scan(str(path))
    assert any("eval" in issue.message for issue in result.issues) is dangerous
    if not dangerous:
        assert result.success


@pytest.mark.parametrize("absolute", [False, True])
@pytest.mark.parametrize("dangerous", [False, True])
@pytest.mark.parametrize("separator", [b"/", b"\\"])
def test_rejected_checkpoint_preserves_only_prefix_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, absolute: bool, dangerous: bool, separator: bytes
) -> None:
    from modelaudit.scanners.zip_scanner import ZipScanner

    path = tmp_path / "overlap.pt"
    prefix = b"\x80\x04" + (_CALL if dangerous else b"N.")
    with path.open("wb") as handle:
        if absolute:
            handle.write(prefix)
        with zipfile.ZipFile(handle, "w") as archive:
            archive.writestr("m/version", b"3\n")
            archive.writestr("m/data.pkl", _CALL)
    # Change both on-disk headers since ZipInfo normalizes separators on Windows.
    records = path.read_bytes().replace(b"m/", b"m" + separator)
    path.write_bytes(records if absolute else prefix + records)

    def deny(*args: object, **kwargs: object) -> None:
        pytest.fail("rejected archive reached a member read")

    monkeypatch.setattr(zipfile.ZipFile, "open", deny)
    result = ZipScanner().scan(str(path))
    assert not result.success
    assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    assert any("eval" in i.message for i in result.issues) is dangerous


def test_parent_rejects_empty_parsed_name() -> None:
    from modelaudit.scanners.zip_scanner import _InvalidZipDirectory, _validate_parsed_members

    with pytest.raises(_InvalidZipDirectory, match="member name"):
        _validate_parsed_members([zipfile.ZipInfo("")])


def test_parent_checks_aliases_even_if_original_name_appears_first() -> None:
    from modelaudit.scanners.zip_scanner import _InvalidZipDirectory, _validate_parsed_members

    label = zipfile.ZipInfo("cafe.txt")
    label.filename = "café.txt"
    with pytest.raises(_InvalidZipDirectory, match="Conflicting ZIP member names"):
        _validate_parsed_members([zipfile.ZipInfo("cafe.txt"), label])
