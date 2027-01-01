import io
import json
import pickle
import struct
import zipfile
import zlib
from pathlib import Path
from typing import IO, Any

import pytest

from modelaudit_picklescan import SafetyVerdict, ScanOptions, ScanStatus, api, scan_bytes, scan_file
from modelaudit_picklescan.api import _read_zip_directory

_DANGEROUS = b"cbuiltins\neval\n(V6*7\ntR."
_SAFE = b"V" + b"x" * (len(_DANGEROUS) - 3) + b"\n."


def _checkpoint(payload: bytes, prefix: bytes = b"") -> bytes:
    stream = io.BytesIO()
    stream.write(prefix)
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("m/data.pkl", payload)
        archive.writestr("m/version", b"3\n")
    return stream.getvalue()


def _assert_rejected(path: Path, message: str) -> None:
    report = scan_file(path, enrich_call_graph=False)
    assert report.status is ScanStatus.ERROR
    assert report.verdict is SafetyVerdict.UNKNOWN
    assert report.errors[0].category == "zip_error"
    assert message in report.errors[0].message
    assert not report.coverage.opcode_scan_complete


@pytest.mark.parametrize("absolute", [False, True])
@pytest.mark.parametrize("first_zip", [False, True])
def test_checkpoint_must_start_at_zero(tmp_path: Path, absolute: bool, first_zip: bool) -> None:
    path = tmp_path / "model.pt"
    prefix = _checkpoint(_DANGEROUS) if first_zip else _DANGEROUS
    path.write_bytes(_checkpoint(_SAFE, prefix) if absolute else prefix + _checkpoint(_SAFE))
    _assert_rejected(path, "omits" if absolute else "offsets")


def test_raw_and_unambiguous_checkpoint_still_detect_call(tmp_path: Path) -> None:
    path = tmp_path / "model.pt"
    path.write_bytes(_checkpoint(_DANGEROUS))
    for report in (scan_bytes(_DANGEROUS, enrich_call_graph=False), scan_file(path, enrich_call_graph=False)):
        assert report.verdict is SafetyVerdict.MALICIOUS
        assert any(f.rule_code == "DANGEROUS_CALL" for f in report.findings)


@pytest.mark.parametrize("dangerous", [False, True])
@pytest.mark.parametrize("offset", [0, 4])
def test_empty_end_record_in_pickle_literal_preserves_opcode_scan(tmp_path: Path, dangerous: bool, offset: int) -> None:
    path = tmp_path / "raw.pkl"
    literal = b"PK\x05\x06" + bytes(12) + struct.pack("<IH", offset, 0)
    path.write_bytes(b"\x80\x04C" + bytes([len(literal)]) + literal + (b"0" + _DANGEROUS if dangerous else b"."))
    report = scan_file(path, enrich_call_graph=False)
    assert report.status is ScanStatus.COMPLETE
    assert report.verdict is (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.CLEAN)
    assert any(f.rule_code == "DANGEROUS_CALL" for f in report.findings) == dangerous


@pytest.mark.parametrize("dangerous", [False, True])
@pytest.mark.parametrize("leading", [b"", b"N."])
def test_nonempty_zip_literal_preserves_raw_scan(tmp_path: Path, dangerous: bool, leading: bytes) -> None:
    path = tmp_path / "raw.pkl"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(zipfile.ZipInfo("notes.txt"), b"memo")
    literal = buffer.getvalue()
    payload = leading + (
        b"\x80\x04C" + bytes([len(literal)]) + literal + b"0" + _DANGEROUS
        if dangerous
        else pickle.dumps(literal, protocol=4)
    )
    path.write_bytes(payload)
    report = scan_file(path, enrich_call_graph=False)
    assert report.verdict == scan_bytes(payload, enrich_call_graph=False).verdict
    assert report.status is ScanStatus.COMPLETE
    assert report.verdict is (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.CLEAN)
    assert any(f.rule_code == "DANGEROUS_CALL" for f in report.findings) == dangerous


def test_literal_cannot_hide_checkpoint_view(tmp_path: Path) -> None:
    path = tmp_path / "checkpoint.pt"
    path.write_bytes(pickle.dumps(_checkpoint(_SAFE), protocol=4))
    _assert_rejected(path, "Conflicting checkpoint ZIP offsets")


def test_directory_offset_containing_end_signature(tmp_path: Path) -> None:
    start = int.from_bytes(b"PK\x05\x06", "little")
    with (tmp_path / "sparse").open("w+b") as handle:
        handle.seek(start + 64)
        handle.write(struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 1, 1, 64, start, 0))
        assert _read_zip_directory(handle, handle.tell()) == (1, start, start + 64, 0, None)


def test_directory_cannot_omit_an_interior_member(tmp_path: Path) -> None:
    path = tmp_path / "model.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("version", b"3\n")
        archive.writestr("hidden.pkl", _DANGEROUS)
        archive.writestr("data.pkl", _SAFE)
        del archive.filelist[1]
    _assert_rejected(path, "offsets")


def test_local_sizes_cannot_disagree_with_directory(tmp_path: Path) -> None:
    path = tmp_path / "model.pt"
    data = bytearray(_checkpoint(_SAFE))
    struct.pack_into("<II", data, 18, 0, 0)
    path.write_bytes(data)
    _assert_rejected(path, "local sizes")


def test_nonempty_directory_cannot_bypass_discovery(tmp_path: Path) -> None:
    path = tmp_path / "model.pt"
    path.write_bytes(_checkpoint(_SAFE))
    with zipfile.ZipFile(path, "a") as archive:
        archive.writestr("m/hidden/", _DANGEROUS)
    _assert_rejected(path, "nonempty directory")


def _unicode_info(name: str, alias: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name)
    data = struct.pack("<BI", 1, zlib.crc32(name.encode())) + alias.encode()
    info.extra = struct.pack("<HH", 0x7075, len(data)) + data
    return info


def test_unicode_directory_alias_cannot_hide_pickle(tmp_path: Path) -> None:
    path = tmp_path / "model.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(_unicode_info("m/data.pkl", "m/隠/"), _DANGEROUS)
        archive.writestr("m/visible.pkl", _SAFE)
        archive.writestr("m/version", b"3\n")
    with zipfile.ZipFile(path) as archive:
        overridden = archive.infolist()[0].is_dir()
    if overridden:
        _assert_rejected(path, "member name")
    else:
        # Older Python versions expose and scan the original name.
        assert scan_file(path, enrich_call_graph=False).verdict is SafetyVerdict.MALICIOUS


def test_cli_filter_preserves_rejection_before_any_member_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    filtering = pytest.importorskip("modelaudit.utils.file.filtering")
    zip_scanner = pytest.importorskip("modelaudit.scanners.zip_scanner")
    path = tmp_path / "checkpoint.docx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(_unicode_info("m/data.pkl", "m/隠/"), _DANGEROUS)
        archive.writestr("m/version", b"3\n")

    def unexpected_open(*args: object, **kwargs: object) -> None:
        pytest.fail("rejected archive reached a member read")

    monkeypatch.setattr(zipfile.ZipFile, "open", unexpected_open)
    assert not filtering.should_skip_file(str(path))
    result = zip_scanner.ZipScanner().scan(str(path))
    assert not result.success
    message = "Unicode member name"
    assert any(message in check.message for check in result.checks)


def test_cli_generic_prefix_and_competing_checkpoint(tmp_path: Path) -> None:
    zip_scanner = pytest.importorskip("modelaudit.scanners.zip_scanner")
    filtering = pytest.importorskip("modelaudit.utils.file.filtering")
    path = tmp_path / "docs.docx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("docs/version", b"3")
        archive.writestr("notes.txt", b"ok")
    docs = path.read_bytes()
    assert filtering.should_skip_file(str(path))
    path.write_bytes(b"MZstub" + docs)
    with zip_scanner.open_preflighted_zip(path) as archive:
        assert archive.read("docs/version") == b"3"
    path.write_bytes(_checkpoint(_DANGEROUS) + docs)
    assert not filtering.should_skip_file(str(path))
    with pytest.raises(zip_scanner.ZipPreflightRejected), zip_scanner.open_preflighted_zip(path):
        pass


def test_cli_comment_directory_cannot_substitute_equal_count_members(tmp_path: Path) -> None:
    path = tmp_path / "checkpoint.docx"
    data = bytearray(_checkpoint(_DANGEROUS))
    directory = data[data.index(b"PK\x01\x02") : -22]
    end = data[-22:]
    struct.pack_into("<I", end, 16, len(data))
    struct.pack_into("<H", data, len(data) - 2, len(directory) + len(end))
    path.write_bytes(data + directory.replace(b"data.pkl", b"data.txt") + end)
    with zipfile.ZipFile(path) as archive:
        assert archive.namelist() == ["m/data.txt", "m/version"]
    _assert_rejected(path, "local header")
    zip_scanner = pytest.importorskip("modelaudit.scanners.zip_scanner")
    with pytest.raises(zip_scanner.ZipPreflightRejected), zip_scanner.open_preflighted_zip(path):
        pass


def test_zip64_cannot_override_conflicting_directory_offset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 1)
    path = tmp_path / "checkpoint.pt"
    data = bytearray(_checkpoint(_SAFE))
    struct.pack_into("<I", data, len(data) - 6, 1)
    path.write_bytes(data)
    _assert_rejected(path, "Conflicting ZIP64 directory")
    zip_scanner = pytest.importorskip("modelaudit.scanners.zip_scanner")
    with pytest.raises(zip_scanner.ZipPreflightRejected), zip_scanner.open_preflighted_zip(path):
        pass


def _guard_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    original = zipfile.ZipFile.open

    def checked(archive: zipfile.ZipFile, name: str | zipfile.ZipInfo, *args: Any, **kwargs: Any) -> IO[bytes]:
        info = name if isinstance(name, zipfile.ZipInfo) else archive.getinfo(name)
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            pytest.fail("attempted to open unsupported member")
        return original(archive, name, *args, **kwargs)

    monkeypatch.setattr(zipfile.ZipFile, "open", checked)


@pytest.mark.parametrize("codec", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
@pytest.mark.parametrize("dangerous", [False, True])
def test_mixed_checkpoint_preserves_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, codec: int, dangerous: bool
) -> None:
    path = tmp_path / "checkpoint.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("m/x.png", bytes(64), compress_type=codec)
        archive.writestr("m/data.pkl", _DANGEROUS if dangerous else _SAFE)
        archive.writestr("m/version", b"3\n")

    _guard_reads(monkeypatch)
    report = scan_file(path, enrich_call_graph=False)
    assert report.status is ScanStatus.INCONCLUSIVE
    assert report.verdict is (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.UNKNOWN)
    assert bool(report.findings) is dangerous
    assert report.metadata["analysis_incomplete"] is True
    assert not report.coverage.opcode_scan_complete


@pytest.mark.parametrize("codec", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_unsupported_primary_pickle_is_incomplete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, codec: int) -> None:
    path = tmp_path / "model.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("version", b"3\n")
        archive.writestr("data/0", bytes(4))
        archive.writestr("data.pkl", _SAFE, compress_type=codec)
    _guard_reads(monkeypatch)
    report = scan_file(path, enrich_call_graph=False)
    assert report.status is ScanStatus.INCONCLUSIVE
    assert report.verdict is SafetyVerdict.UNKNOWN
    assert any(n.code == "pytorch_zip_unsupported_compression" for n in report.notices)


@pytest.mark.parametrize("dangerous", [False, True])
def test_cli_filter_and_zip_scan_keep_readable_siblings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dangerous: bool
) -> None:
    filtering = pytest.importorskip("modelaudit.utils.file.filtering")
    zip_scanner = pytest.importorskip("modelaudit.scanners.zip_scanner")
    path = tmp_path / "checkpoint.docx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("x.png", bytes(64), compress_type=zipfile.ZIP_BZIP2)
        archive.writestr("m/data.pkl", _DANGEROUS if dangerous else _SAFE)
        archive.writestr("m/version", b"3\n")
    _guard_reads(monkeypatch)
    assert not filtering.should_skip_file(str(path))
    result = zip_scanner.ZipScanner().scan(str(path))
    assert not result.success
    assert any("compression method" in check.message for check in result.checks)
    assert any(i.severity.value == "critical" for i in result.issues) is dangerous


@pytest.mark.parametrize("zip64", [False, True])
def test_streamed_unicode_checkpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, zip64: bool) -> None:
    class Stream(io.BytesIO):
        def seek(self, offset: int, whence: int = 0) -> int:
            raise io.UnsupportedOperation

    if zip64:
        monkeypatch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 1)
    stream = Stream()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.comment = b"checkpoint"
        archive.writestr("重/", b"")
        archive.writestr("重/version", b"3\n")
        info = _unicode_info("重/data.pkl", "重/data.pkl")
        info.compress_type = zipfile.ZIP_DEFLATED
        with archive.open(info, "w", force_zip64=zip64) as member:
            member.write(_SAFE)
    path = tmp_path / "model.pt"
    path.write_bytes(stream.getvalue())
    report = scan_file(path, enrich_call_graph=False)
    assert report.status is ScanStatus.COMPLETE
    assert report.verdict is SafetyVerdict.CLEAN
    if zip64:
        data = bytearray(stream.getvalue())
        struct.pack_into("<Q", data, data.rindex(b"PK\x06\x07") + 8, 0)
        path.write_bytes(data)
        _assert_rejected(path, "ZIP64 end record offset")


def test_cli_generic_prefixed_data_pickle_stays_scannable(tmp_path: Path) -> None:
    zip_scanner = pytest.importorskip("modelaudit.scanners.zip_scanner")
    path = tmp_path / "generic.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("docs/data.pkl", _SAFE)
    path.write_bytes(b"MZstub" + path.read_bytes())
    with zip_scanner.open_preflighted_zip(path) as archive:
        assert archive.read("docs/data.pkl") == _SAFE


def _competing_directories() -> bytes:
    first = bytearray(_checkpoint(_DANGEROUS))
    # Version zero disguises the first layout from local-header heuristics.
    with zipfile.ZipFile(io.BytesIO(first)) as archive:
        for entry in archive.infolist():
            struct.pack_into("<H", first, entry.header_offset + 4, 0)
    second = _checkpoint(_SAFE).replace(b"data.pkl", b"note.txt").replace(b"version", b"log.txt")
    assert first[-22:] == second[-22:]
    return bytes(first[:-22]) + second


@pytest.mark.parametrize("suffix", [".zip", ".pt", ".docx"])
def test_cli_rejects_competing_single_end_record(tmp_path: Path, suffix: str) -> None:
    path = tmp_path / ("checkpoint" + suffix)
    path.write_bytes(_competing_directories())
    _assert_rejected(path, "offsets")
    zip_scanner = pytest.importorskip("modelaudit.scanners.zip_scanner")
    filtering = pytest.importorskip("modelaudit.utils.file.filtering")
    assert not filtering.should_skip_file(str(path))
    with pytest.raises(zip_scanner.ZipPreflightRejected), zip_scanner.open_preflighted_zip(path):
        pass
    assert not zip_scanner.ZipScanner().scan(str(path)).success
    cli = pytest.importorskip("modelaudit.cli").cli
    runner = pytest.importorskip("click.testing").CliRunner()
    result = runner.invoke(cli, ["scan", "--no-cache", "--format", "json", str(path)])
    assert result.exit_code == 2, result.output
    assert json.loads(result.stdout)["incomplete_coverage"] is True


@pytest.mark.parametrize("streamed", [False, True])
@pytest.mark.parametrize("dangerous", [False, True])
def test_checkpoint_archive_extra_data_before_directory(tmp_path: Path, streamed: bool, dangerous: bool) -> None:
    class Stream(io.BytesIO):
        def seek(self, offset: int, whence: int = 0) -> int:
            raise io.UnsupportedOperation

    stream = Stream() if streamed else io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("m/version", b"3\n")
        archive.writestr("m/data.pkl", _DANGEROUS if dangerous else _SAFE)
    data = bytearray(stream.getvalue())
    extra = b"PK\x06\x08" + struct.pack("<I", 3) + b"abc"
    directory = data.index(b"PK\x01\x02")
    data[directory:directory] = extra
    struct.pack_into("<I", data, len(data) - 6, directory + len(extra))
    path = tmp_path / "model.pt"
    path.write_bytes(data)
    report = scan_file(path, enrich_call_graph=False)
    assert report.status is ScanStatus.COMPLETE
    assert report.verdict is (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.CLEAN)
    assert any(f.rule_code == "DANGEROUS_CALL" for f in report.findings) == dangerous
    data[directory + 4] = 4
    path.write_bytes(data)
    _assert_rejected(path, "offsets")


@pytest.mark.parametrize("dangerous", [False, True])
def test_zip_prefix_pickle_and_inert_control(tmp_path: Path, dangerous: bool) -> None:
    scanner = pytest.importorskip("modelaudit.scanners.zip_scanner")
    path = tmp_path / "launcher.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(zipfile.ZipInfo("visible.pkl"), b"N.")
    path.write_bytes(b"MZ\x000" + (_DANGEROUS if dangerous else b"N.") + path.read_bytes())
    result = scanner.ZipScanner().scan_archive_members(str(path))
    assert result.success or dangerous
    assert any("eval" in issue.message for issue in result.issues) is dangerous


@pytest.mark.parametrize("dangerous", [False, True])
@pytest.mark.parametrize("padding", [0, 65536])
def test_nested_zip_byte_literal(tmp_path: Path, dangerous: bool, padding: int) -> None:
    path = tmp_path / "notes.pkl"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_BZIP2) as archive:
        archive.writestr(zipfile.ZipInfo("notes.txt"), b"notes", compress_type=zipfile.ZIP_BZIP2)
    raw = pickle.dumps(([b"z" * padding] if padding else []) + [path.read_bytes()], protocol=3)
    path.write_bytes(raw[:-1] + b"0" + _DANGEROUS if dangerous else raw)
    report = scan_file(path, enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.CLEAN)


@pytest.mark.parametrize("dangerous", [False, True])
@pytest.mark.parametrize("suffix", ["", "-1"])
@pytest.mark.parametrize("label", ["café", "CAFÉ"])
def test_text_spelling_preserves_data_scan(tmp_path: Path, dangerous: bool, suffix: str, label: str) -> None:
    path = tmp_path / "weights.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(_unicode_info(f"m/cafe{suffix}.txt", f"m/{label}{suffix}.txt"), b"notes")
        archive.writestr("m/data.pkl", _DANGEROUS if dangerous else b"N.")
        archive.writestr("m/version", b"3\n")
    report = scan_file(path, enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.CLEAN)


def test_executorch_does_not_decode_unsupported_members(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    scanner = pytest.importorskip("modelaudit.scanners.executorch_scanner")
    path = tmp_path / "model.pte"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_BZIP2) as archive:
        archive.writestr("opaque", b"N.")

    def unexpected_open(*args: object, **kwargs: object) -> None:
        pytest.fail("unbounded decoder selected")

    monkeypatch.setattr(zipfile.ZipFile, "open", unexpected_open)
    assert not scanner.ExecuTorchScanner().scan(str(path)).success


@pytest.mark.parametrize("dangerous", [False, True])
def test_pickle_can_resume_in_zip_comment(tmp_path: Path, dangerous: bool) -> None:
    scanner = pytest.importorskip("modelaudit.scanners.zip_scanner")
    path = tmp_path / "model.pt"
    comment = b"0" + (_DANGEROUS if dangerous else b"N.")
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("visible.pkl", b"N.")
        archive.comment = comment
    records = path.read_bytes()
    path.write_bytes(b"MZ\x000B" + struct.pack("<I", len(records) - len(comment)) + records)
    result = scanner.ZipScanner().scan_archive_members(str(path))
    assert any("eval" in issue.message for issue in result.issues) is dangerous
    assert dangerous or result.success


@pytest.mark.parametrize("dangerous", [False, True])
def test_zip_literal_after_integer(tmp_path: Path, dangerous: bool) -> None:
    path = tmp_path / "tuple.pkl"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(zipfile.ZipInfo("notes.txt"), b"notes")
    literal = path.read_bytes()
    tail = b"\x860" + _DANGEROUS if dangerous else b"\x86."
    path.write_bytes(b"\x80\x04K\x01B" + struct.pack("<I", len(literal)) + literal + tail)
    report = scan_file(path, enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.CLEAN)


def test_direct_executorch_competing_offsets(tmp_path: Path) -> None:
    scanner = pytest.importorskip("modelaudit.scanners.executorch_scanner")
    path = tmp_path / "competing.pte"
    path.write_bytes(_checkpoint(_DANGEROUS)[:-22] + _checkpoint(_SAFE))
    assert not scanner.ExecuTorchScanner().scan(str(path)).success


def test_aliased_label_collision_is_incomplete(tmp_path: Path) -> None:
    path = tmp_path / "weights.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(_unicode_info("m/cafe.txt", "m/café.txt"), b"label")
        archive.writestr("m/café.txt", b"other")
        archive.writestr("m/version", b"3\n")
        archive.writestr("m/data.pkl", b"N.")
    with zipfile.ZipFile(path) as archive:
        if archive.filelist[0].filename == archive.filelist[0].orig_filename:
            pytest.skip("Interpreter ignores Unicode extra fields")
    _assert_rejected(path, "Conflicting ZIP member names")


def test_terminal_directory_offset_contains_end_signature(tmp_path: Path) -> None:
    cli = pytest.importorskip("modelaudit.cli")
    runner = pytest.importorskip("click.testing").CliRunner()
    path = tmp_path / "offset.pt"
    start = int.from_bytes(b"PK\x05\x06", "little")
    info = _unicode_info("m/data.pkl", "m/隠/")
    with path.open("wb") as handle:
        handle.seek(start - 30 - len(info.filename) - len(info.extra) - len(_DANGEROUS))
        with zipfile.ZipFile(handle, "w") as archive:
            archive.writestr(info, _DANGEROUS)
    with zipfile.ZipFile(path) as archive:
        assert archive.start_dir == start
    result = runner.invoke(cli.cli, ["scan", "--no-cache", "--format", "json", str(path)])
    assert result.exit_code == 2
    report = json.loads(result.stdout[result.stdout.index("{") :])
    assert report["success"] is False
    assert any("Unicode member name" in issue["message"] for issue in report["issues"])


def test_unsupported_duplicate_cannot_shadow_readable_pickle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "dup.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("data.pkl", _DANGEROUS, compress_type=zipfile.ZIP_DEFLATED)
        with pytest.warns(UserWarning, match="Duplicate"):
            archive.writestr("data.pkl", _SAFE, compress_type=zipfile.ZIP_BZIP2)
        archive.writestr("version", b"3\n")
    _guard_reads(monkeypatch)
    report = scan_file(path, enrich_call_graph=False)
    assert report.status is ScanStatus.INCONCLUSIVE
    assert report.verdict is SafetyVerdict.MALICIOUS


def test_zip_skips_unsafe_symlink_payload_but_preserves_traversal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scanner = pytest.importorskip("modelaudit.scanners.zip_scanner")
    path = tmp_path / "links.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for name in ("link", "../outside"):
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = 0o120777 << 16
            archive.writestr(info, b"target", compress_type=zipfile.ZIP_LZMA)
    _guard_reads(monkeypatch)
    result = scanner.ZipScanner().scan_archive_members(str(path))
    assert not result.success
    assert any("traversal" in i.message for i in result.issues)


@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize("dangerous", [False, True])
def test_literal_can_extend_on_either_side_of_zip(tmp_path: Path, nested: bool, dangerous: bool) -> None:
    path = tmp_path / "buffer.pkl"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(zipfile.ZipInfo("notes.txt"), b"notes")
    data = path.read_bytes()
    obj = [b"x" * 4200, data] if nested else b"abc" + data + b"xyz"
    raw = pickle.dumps(obj, protocol=3)
    path.write_bytes(raw[:-1] + b"0" + _DANGEROUS if dangerous else raw)
    report = scan_file(path, enrich_call_graph=False)
    assert report.status is ScanStatus.COMPLETE
    assert report.verdict == (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.CLEAN)


@pytest.mark.parametrize("dangerous", [False, True])
@pytest.mark.parametrize("padding,zip64", [(65536, False), (0, True), (65536, True)])
def test_literal_boundary_uses_operand_length(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, padding: int, zip64: bool, dangerous: bool
) -> None:
    if zip64:
        monkeypatch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 0)
    path = tmp_path / "buffer.pkl"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(zipfile.ZipInfo("readme.txt"), b"notes")
    raw = pickle.dumps(b"x" * padding + path.read_bytes(), protocol=4)
    path.write_bytes(raw[:-1] + b"0" + _DANGEROUS if dangerous else raw)
    report = scan_file(path, enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.CLEAN)


def _timestamped_zip(second: int) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr(zipfile.ZipInfo("readme.txt", (2026, 12, 23, 6, 16, second)), b"notes")
    return stream.getvalue()


@pytest.mark.parametrize("truncated", [False, True])
def test_nested_zip_timestamp_can_terminate_persistent_id(truncated: bool) -> None:
    data = _timestamped_zip(20)
    assert data[10] == 10  # LF in the DOS timestamp terminates a valid PERSID.
    report = scan_bytes(
        pickle.dumps(b"x" * 65536 + data, protocol=4),
        options=ScanOptions(max_nested_pickle_bytes=len(data) - int(truncated)),
        enrich_call_graph=False,
    )
    assert report.status is ScanStatus.INCONCLUSIVE
    assert report.verdict is SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "PERSISTENT_ID" for f in report.findings)
    (prefix,) = [f for f in report.findings if f.rule_code == "S213"]
    assert prefix.details["nested_has_execution_opcode"] is True
    assert prefix.details["analysis_incomplete"] is True
    assert prefix.details["payload_size"] == len(data)
    assert "persistent_load" in (prefix.why or "")
    diagnostic = next(n for n in report.notices if n.code == "nested_pickle_incomplete")
    assert prefix.details["nested_status"] == diagnostic.details["nested_status"]
    assert diagnostic.details["nested_notices"]
    assert ("byte limit" in prefix.message) is truncated
    if not truncated:
        assert "ZIP signature also starts a persistent ID" in prefix.message


def test_nested_zip_end_record_cannot_hide_appended_pickle() -> None:
    data = b"x" * 65536 + _timestamped_zip(22)
    assert scan_bytes(pickle.dumps(data, protocol=4), enrich_call_graph=False).is_clean

    # The P in the end record consumes "cbuiltins" as part of its ID.
    report = scan_bytes(pickle.dumps(data + _DANGEROUS, protocol=4), enrich_call_graph=False)
    assert report.status is ScanStatus.INCONCLUSIVE
    assert report.verdict is SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "PERSISTENT_ID" for f in report.findings)
    assert any(
        f.rule_code == "DANGEROUS_CALL" and f.details.get("import_reference") == "builtins.eval"
        for f in report.findings
    )
    assert not any("byte limit" in f.message for f in report.findings)


@pytest.mark.parametrize("prefix, calls", [(b"Pa\n!", 1), (b"Pa\n0.", 1), (b"Pa\n0.P", 1), (b"P" + _DANGEROUS, 2)])
@pytest.mark.parametrize("tail", [_DANGEROUS, b"\x80\x04" + _DANGEROUS[:-1] + b"P\xff\n."])
@pytest.mark.parametrize("trim", [0, 1])
def test_nested_persistent_id_counts_each_call_once(prefix: bytes, calls: int, tail: bytes, trim: int) -> None:
    data = prefix + tail
    options = ScanOptions(max_nested_pickle_bytes=len(data) - trim)
    report = scan_bytes(pickle.dumps(data, protocol=4), options=options, enrich_call_graph=False)
    assert sum(f.rule_code == "DANGEROUS_CALL" for f in report.findings) == calls
    assert report.metadata["nested_opcode_counts"]["REDUCE"] == calls


def test_nested_zip_persistent_id_recovery_shares_probe_limit() -> None:
    data = _timestamped_zip(22) + b"P\x00\n!" * 65
    report = scan_bytes(pickle.dumps(data, protocol=4), enrich_call_graph=False)
    assert report.status is ScanStatus.INCONCLUSIVE
    assert report.verdict is SafetyVerdict.MALICIOUS
    assert sum(f.rule_code == "PERSISTENT_ID" for f in report.findings) == 1
    assert any(n.code == "nested_probe_limit" for n in report.notices)


@pytest.mark.parametrize("count", [0, 1, 4])
def test_directory_count_checked_before_zip_allocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int
) -> None:

    path = tmp_path / "count.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", "3")
        archive.writestr("archive/data.pkl", b"N.")
        for i in range(3):
            archive.writestr(f"archive/{i}", b"")
    assert scan_file(path).status is ScanStatus.COMPLETE
    data = bytearray(path.read_bytes())
    struct.pack_into("<HH", data, len(data) - 14, count, count)
    path.write_bytes(data)
    monkeypatch.setattr(api, "_MAX_PYTORCH_ZIP_ENTRIES", 4)
    monkeypatch.setattr(zipfile.ZipFile, "_RealGetContents", lambda _: pytest.fail("ZIP parsed before count check"))
    _assert_rejected(path, "miscounts")


def test_zip_directory_byte_limit_before_allocation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

    path = tmp_path / "size.pt"
    path.write_bytes(_checkpoint(_SAFE))
    directory_size = struct.unpack_from("<I", path.read_bytes(), -10)[0]
    monkeypatch.setattr(api, "_MAX_ZIP_DIRECTORY_BYTES", directory_size)
    assert scan_file(path).status is ScanStatus.COMPLETE
    monkeypatch.setattr(api, "_MAX_ZIP_DIRECTORY_BYTES", directory_size - 1)
    monkeypatch.setattr(zipfile.ZipFile, "_RealGetContents", lambda _: pytest.fail("ZIP parsed before size check"))
    _assert_rejected(path, "byte limit")


@pytest.mark.parametrize("forged", [False, True])
def test_deflate_cannot_exceed_charged_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, forged: bool) -> None:
    from modelaudit_picklescan.api import _read_zip_entry_probe

    path = tmp_path / "model.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("m/data.pkl", b"N." + b"x" * 8192, compress_type=zipfile.ZIP_DEFLATED)
        archive.writestr("m/visible.pkl", _DANGEROUS)
        archive.writestr("m/version", b"3\n")
    if forged:
        data = bytearray(path.read_bytes())
        for offset in (14, data.index(b"PK\x01\x02") + 16):
            struct.pack_into("<I", data, offset, zlib.crc32(b"N."))
            struct.pack_into("<I", data, offset + 8, 2)
        path.write_bytes(data)
        report = scan_file(path, enrich_call_graph=False)
        assert report.status is not ScanStatus.COMPLETE
        assert report.verdict is SafetyVerdict.MALICIOUS
        assert any(f.rule_code == "DANGEROUS_CALL" for f in report.findings)

    original = zlib.decompressobj
    emitted: list[int] = []

    class Inflater:
        def __init__(self, wbits: int):
            self.inner = original(wbits)

        def decompress(self, data: bytes, max_length: int = 0) -> bytes:
            value = self.inner.decompress(data, max_length)
            emitted.append(len(value))
            return value

        def __getattr__(self, name: str) -> Any:
            return getattr(self.inner, name)

    with zipfile.ZipFile(path) as archive:
        monkeypatch.setattr(zlib, "decompressobj", Inflater)
        entry = archive.getinfo("m/data.pkl")
        budget = [2]
        if forged:
            with pytest.raises(zipfile.BadZipFile, match="DEFLATE length"):
                _read_zip_entry_probe(archive, entry, 2, budget, float("inf"))
        else:
            assert _read_zip_entry_probe(archive, entry, 2, budget, float("inf")) == b"N."
        assert budget == [0] and sum(emitted) == 2


@pytest.mark.parametrize("level", [0, 6])
def test_valid_deflate_with_buffered_output(tmp_path: Path, level: int) -> None:
    from modelaudit_picklescan.zip_reader import open_member, read_probe

    path = tmp_path / "model.pt"
    payload = b"a" * 65537
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=level) as archive:
        archive.writestr("m/", b"")
        archive.writestr("m/data.pkl", b"N.")
        archive.writestr("m/version", b"3\n")
        archive.writestr("m/notes.txt", payload)
    with zipfile.ZipFile(path) as archive, open_member(archive, archive.getinfo("m/notes.txt")) as member:
        assert not member.seekable()
        assert read_probe(member, 16) == payload[:16]
        assert b"".join(iter(lambda: member.read(4096), b"")) == payload[16:]
    assert scan_file(path).status is ScanStatus.COMPLETE


@pytest.mark.parametrize("corrupt", ["version", "utf8"])
def test_bad_zip_metadata_returns_error_instead_of_aborting_batch(tmp_path: Path, corrupt: str) -> None:
    path = tmp_path / "model.pt"
    data = bytearray(_checkpoint(b"N."))
    central = data.index(b"PK\x01\x02")
    if corrupt == "version":
        struct.pack_into("<H", data, central + 6, 100)
    else:
        struct.pack_into("<H", data, central + 8, 0x800)
        data[central + 46] = 0xFF
    path.write_bytes(data)
    report = scan_file(path)
    assert report.status is ScanStatus.ERROR
    assert report.errors[0].category == "zip_error"
    path.write_bytes(_checkpoint(b"N."))
    assert scan_file(path).is_clean


def test_member_calls_are_not_retained_between_scans(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

    path = tmp_path / "model.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("m/data.pkl", _DANGEROUS)
        archive.writestr("m/more.pkl", _DANGEROUS)
        archive.writestr("m/version", b"3\n")
    assert scan_bytes(_DANGEROUS, enrich_call_graph=False).metadata["callable_invocations"]
    combine = api._combine_pytorch_zip_reports
    counts = []

    def observe(**kwargs: Any) -> Any:
        for report in kwargs["member_reports"]:
            counts.append(len(report.metadata.get("callable_invocations", ())))
        return combine(**kwargs)

    monkeypatch.setattr(api, "_combine_pytorch_zip_reports", observe)
    report = scan_file(path, enrich_call_graph=False)
    assert counts == [0, 0]
    assert len([f for f in report.findings if f.rule_code == "DANGEROUS_CALL"]) == 2


def test_extreme_member_labels_are_bounded_and_distinct(tmp_path: Path) -> None:
    path = tmp_path / "model.pt"
    names = [f"m/{'x' * 3000}{digit}{'x' * 3000}.pkl" for digit in "12"]
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("m/version", b"3\n")
        for name in names:
            archive.writestr(name, _DANGEROUS)
    report = scan_file(path, enrich_call_graph=False)
    assert list(report.metadata["pickle_files"]) == names
    locations = [f.location for f in report.findings if f.rule_code == "DANGEROUS_CALL"]
    assert len(set(locations)) == 2
    assert all(label and len(label) < 1024 for label in locations)


@pytest.mark.parametrize("dangerous", [False, True])
def test_zip_literal_after_split_control_opcode(tmp_path: Path, dangerous: bool) -> None:
    path = tmp_path / "notes.pkl"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(zipfile.ZipInfo("readme.txt"), b"notes")
    literal = path.read_bytes()
    raw = (
        b"\x80\x04B"
        + (65528).to_bytes(4, "little")
        + b"z" * 65528
        + b"K\x01C"
        + bytes([len(literal)])
        + literal
        + b"\x87"
    )
    path.write_bytes(raw + (b"0" + _DANGEROUS if dangerous else b"."))
    r = scan_file(path, enrich_call_graph=False)
    assert r.status == ScanStatus.COMPLETE
    assert r.verdict == (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.CLEAN)


@pytest.mark.parametrize(
    "prefix",
    [b"\x880", b"\x80\x04B" + (66000).to_bytes(4, "little") + b"!" * 66000 + b"0"],
    ids=["headerless", "oversize"],
)
@pytest.mark.parametrize("suffix", [_DANGEROUS, b"N."], ids=["action", "data"])
def test_discarded_literal_does_not_hide_auxiliary_pickle(tmp_path: Path, prefix: bytes, suffix: bytes) -> None:
    path = tmp_path / "model.pt"
    path.write_bytes(_checkpoint(b"N."))
    with zipfile.ZipFile(path, "a") as archive:
        archive.writestr("m/other", prefix + suffix)
    report = scan_file(path, enrich_call_graph=False)
    assert report.status is ScanStatus.COMPLETE
    assert report.verdict is (SafetyVerdict.MALICIOUS if suffix == _DANGEROUS else SafetyVerdict.CLEAN)


def _ascii_zip() -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        member = zipfile.ZipInfo("notes.txt")
        member.external_attr = 1
        archive.writestr(member, b"")
    result = stream.getvalue()
    assert result.isascii()
    return result


@pytest.mark.parametrize("opcode,width", [(b"U", 1), (b"T", 4), (b"X", 4), (b"\x8c", 1), (b"\x8d", 8)])
@pytest.mark.parametrize("dangerous", [False, True])
def test_zip_in_string_preserves_raw_scan(tmp_path: Path, opcode: bytes, width: int, dangerous: bool) -> None:
    text = (b"" if opcode in (b"U", b"T") else b"\xc3\xa9") + _ascii_zip()
    body = opcode + len(text).to_bytes(width, "little") + text + (b"0" + _DANGEROUS if dangerous else b".")
    raw = b"\x80\x04\x95" + len(body).to_bytes(8, "little") + body
    path = tmp_path / "raw.pkl"
    path.write_bytes(raw)
    report = scan_file(path, enrich_call_graph=False)
    assert report.status is ScanStatus.COMPLETE
    assert report.verdict == scan_bytes(raw, enrich_call_graph=False).verdict
    assert report.verdict is (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.CLEAN)
    assert any(f.rule_code == "DANGEROUS_CALL" for f in report.findings) == dangerous


@pytest.mark.parametrize("invalid", ["ascii", "utf8", "frame", "overlap"])
def test_invalid_string_does_not_exempt_zip(tmp_path: Path, invalid: str) -> None:
    text = {"ascii": b"\x80", "utf8": b"\xc0"}.get(invalid, b"") + _ascii_zip()
    length = len(text) - int(invalid == "overlap")
    body = (b"T" if invalid == "ascii" else b"X") + length.to_bytes(4, "little") + text + b"."
    frame = len(body) - (2 if invalid == "frame" else 0)
    path = tmp_path / "invalid.pkl"
    path.write_bytes(b"\x80\x04\x95" + frame.to_bytes(8, "little") + body)
    _assert_rejected(path, "Conflicting ZIP end record")


@pytest.mark.parametrize("dangerous", [False, True])
@pytest.mark.parametrize("prior", [False, True])
def test_zip_text_limit_keeps_outer_findings(tmp_path: Path, dangerous: bool, prior: bool) -> None:
    padding = b"x" * (256 * 1024)

    def text(data: bytes) -> bytes:
        return b"X" + len(data).to_bytes(4, "little") + data

    body = text(padding) + b"0" + text(_ascii_zip()) if prior else text(padding + _ascii_zip())
    path = tmp_path / "large.pkl"
    path.write_bytes(b"\x80\x04" + body + (b"0" + _DANGEROUS if dangerous else b"."))
    report = scan_file(path, enrich_call_graph=False)
    assert report.status is ScanStatus.INCONCLUSIVE
    assert any(n.code == "zip_literal_text_limit" for n in report.notices)
    assert report.verdict is (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.UNKNOWN)
    assert any(f.rule_code == "DANGEROUS_CALL" for f in report.findings) == dangerous


def test_zip_text_limit_cannot_hide_checkpoint(tmp_path: Path) -> None:
    body = b"x" * (256 * 1024) + _checkpoint(_SAFE)
    path = tmp_path / "checkpoint.pkl"
    path.write_bytes(b"\x80\x04X" + len(body).to_bytes(4, "little") + body + b".")
    _assert_rejected(path, "Conflicting checkpoint ZIP offsets")


@pytest.mark.parametrize("legacy", [b"U\x01", b"T\x01\0\0\0"])
@pytest.mark.parametrize("value", [b"x", b"\xff"])
@pytest.mark.parametrize("dangerous", [False, True])
def test_unrelated_legacy_string_before_zip(tmp_path: Path, legacy: bytes, value: bytes, dangerous: bool) -> None:
    archive = _ascii_zip()
    raw = b"\x80\x04" + legacy + value + b"0C" + bytes([len(archive)]) + archive
    raw += b"0" + _DANGEROUS if dangerous else b"."
    path = tmp_path / "legacy.pkl"
    path.write_bytes(raw)
    report = scan_file(path, enrich_call_graph=False)
    native = scan_bytes(raw, enrich_call_graph=False)
    assert report.status is native.status is ScanStatus.COMPLETE
    assert report.verdict is native.verdict
    assert report.coverage.opcode_scan_complete
    assert any(f.rule_code == "DANGEROUS_CALL" for f in report.findings) == dangerous


@pytest.mark.parametrize("split_text", [False, True])
@pytest.mark.parametrize("dangerous", [False, True])
def test_zip_after_control_or_split_literal_limit(tmp_path: Path, split_text: bool, dangerous: bool) -> None:
    if split_text:
        padding = (b"X" + (65536).to_bytes(4, "little") + b"x" * 65536 + b"0") * 4
    else:
        padding = b"V" + b"x" * 262144 + b"\n0"
    archive = _ascii_zip()
    raw = b"\x80\x04" + padding + b"X" + len(archive).to_bytes(4, "little") + archive
    raw += b"0" + _DANGEROUS if dangerous else b"."
    path = tmp_path / "padded.pkl"
    path.write_bytes(raw)
    result = scan_file(path, enrich_call_graph=False)
    assert result.status is ScanStatus.INCONCLUSIVE
    assert result.verdict is (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.UNKNOWN)
    assert any(f.rule_code == "DANGEROUS_CALL" for f in result.findings) == dangerous
    code = "zip_literal_text_limit" if split_text else "zip_literal_control_limit"
    assert any(n.code == code for n in result.notices)


def test_control_limit_does_not_exempt_checkpoint(tmp_path: Path) -> None:
    archive = _checkpoint(_SAFE)
    path = tmp_path / "checkpoint.pkl"
    path.write_bytes(b"V" + b"x" * 262144 + b"\n0B" + len(archive).to_bytes(4, "little") + archive + b".")
    _assert_rejected(path, "Conflicting checkpoint ZIP offsets")


def test_layout_rejects_empty_parsed_name() -> None:
    from modelaudit_picklescan.api import _validate_zip_layout

    entry = zipfile.ZipInfo("")
    entry.header_offset = 0
    with pytest.raises(zipfile.BadZipFile, match="member name"):
        _validate_zip_layout(io.BytesIO(), [entry], 1, 30, float("inf"), 0, set())


def test_alias_collision_checks_both_spellings() -> None:
    from modelaudit_picklescan.zip_reader import has_name_collision

    label = zipfile.ZipInfo("cafe.txt")
    label.filename = "café.txt"
    assert has_name_collision([label, zipfile.ZipInfo("cafe.txt")])
    assert has_name_collision([zipfile.ZipInfo("café.txt"), label])
    assert not has_name_collision([label, zipfile.ZipInfo("x"), zipfile.ZipInfo("x")])


def test_descriptor_signature_can_also_be_the_crc() -> None:
    from modelaudit_picklescan.zip_reader import descriptor_ends

    signature = b"PK\x07\x08"
    crc = int.from_bytes(signature, "little")
    assert descriptor_ends(signature * 4, 100, (crc, crc, crc), wide=False) == {112, 116}
    expected = (crc, 1 << 32, 9)
    payload = struct.pack("<IQQ", *expected)
    assert descriptor_ends(payload, 100, expected, wide=False) == set()
    assert descriptor_ends(payload, 100, expected, wide=True) == {120}
    assert descriptor_ends(signature + payload, 100, expected, wide=True) == {124}
    assert descriptor_ends(payload[:-1], 100, expected, wide=True) == set()


@pytest.mark.parametrize("wide_index", [0, 1])
def test_partial_zip64_size_binds_only_its_marked_field(wide_index: int) -> None:
    from modelaudit_picklescan.zip_reader import local_descriptor_widths

    sizes = [13, 29]
    extra = struct.pack("<HHQ", 1, 8, sizes[wide_index])
    sizes[wide_index] = 0xFFFFFFFF
    header = bytearray(30)
    header[6] = 8
    struct.pack_into("<II", header, 18, *sizes)
    expected = (5, 13, 29)
    assert local_descriptor_widths(bytes(header), extra, expected, wide=False) == (True,)
    with pytest.raises(zipfile.BadZipFile):
        local_descriptor_widths(bytes(header), extra[:-1], expected, wide=False)
