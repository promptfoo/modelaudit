"""Scan-only regressions for parent checkpoint detection and storage trust."""

import json
import zipfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from modelaudit.cli import cli
from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner


def test_oversized_pid_does_not_reach_decimal_check(monkeypatch: pytest.MonkeyPatch) -> None:
    lengths = []
    original = PyTorchZipScanner._is_ascii_decimal_digits

    def check(value: str) -> bool:
        lengths.append(len(value))
        return original(value)

    monkeypatch.setattr(PyTorchZipScanner, "_is_ascii_decimal_digits", staticmethod(check))
    for size in (8192, 1):
        key = b"9" * size
        binary = b"(Vstorage\nctorch\nByteStorage\nV" + key + b"\nVcpu\nI1\ntq\x00Q" + b"0h\x00Q" * 64
        textual = b"P('storage', <class 'torch.ByteStorage'>, '" + key + b"', 'cpu', 1)\n"
        for pid in (binary, textual):
            result = PyTorchZipScanner._trusted_storage_keys_from_pickle_bytes(pid + b".")
            assert result.all_persistent_ids_are_pytorch_storage is (size == 1)
    assert lengths and max(lengths) == 1


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("header", [b"", b"\x80\x04"])
def test_cli_hidden_storage_after_scalar_siblings(header: bytes, tmp_path: Path, strict: bool) -> None:
    path = tmp_path / "checkpoint.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", b"3\n")
        archive.writestr("archive/data.pkl", b"N.")
        archive.writestr("archive/data/0", b"N." * 512 + header + b"cposix\nsystem\nVtrue\n\x85R.")
    result = CliRunner().invoke(
        cli, ["scan", str(path), "--no-cache", "--format", "json", *(["--strict"] if strict else [])]
    )
    assert result.exit_code == 1
    assert any("posix.system" in issue["message"] for issue in json.loads(result.stdout)["issues"])


@pytest.mark.parametrize("op", [b"p", b"g"])
def test_decimal_memo_bounds_before_parent_proof_or_disassembly(op: bytes, monkeypatch: pytest.MonkeyPatch) -> None:
    import pickletools

    from modelaudit.utils.file import detection

    parse = PyTorchZipScanner._trusted_storage_keys_from_pickle_bytes
    assert parse(b"Np00\n0g00\n.").parse_complete
    assert not parse(b"N.", deadline=0).parse_complete
    oversized = b"N" + op + b"4294967296\n."
    assert not parse(oversized).parse_complete

    def fail(*args: object, **kwargs: object) -> None:
        pytest.fail("Oversized decimal memo reached disassembly")

    monkeypatch.setattr(pickletools, "dis", fail)
    assert detection._looks_like_proto0_or_1_pickle(oversized)
    assert detection._has_bounded_binary_pickle_security_signal(b"\x80\x02" + oversized)
    assert detection._classify_protocolless_binary_pickle_security_signal(b"\x88" + oversized, sample_is_prefix=False)
