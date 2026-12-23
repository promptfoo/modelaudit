from __future__ import annotations

import contextlib
import io
import os
import pickle
import zipfile
from pathlib import Path
from typing import Any

import pytest
from framework_fixtures import SystemCommandPayload

import modelaudit_picklescan.api as package_api
from modelaudit_picklescan import PickleScanner, SafetyVerdict, ScanOptions, ScanStatus, scan_file


def test_scan_stream_declared_size_trailing_payload_fails_closed() -> None:
    benign_prefix = pickle.dumps({"safe": True}, protocol=4)
    payload = benign_prefix + pickle.dumps(SystemCommandPayload("echo pwned", lambda: os.system), protocol=4)
    stream = io.BytesIO(payload)

    report = PickleScanner().scan_stream(
        stream,
        source="known-size-with-trailing-payload.pkl",
        size=len(benign_prefix),
    )

    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.UNKNOWN
    assert report.findings == ()
    notice = next(notice for notice in report.notices if notice.code == "known_stream_truncated")
    assert notice.details["bytes_scanned"] == len(benign_prefix)
    assert notice.details["bytes_total"] == len(benign_prefix)
    assert notice.details["analysis_incomplete"] is True
    assert report.coverage.bytes_scanned == len(benign_prefix)
    assert report.coverage.bytes_total == len(benign_prefix)
    assert not report.coverage.raw_scan_complete
    assert stream.tell() == len(benign_prefix)


def test_scan_stream_exact_declared_size_stays_clean() -> None:
    payload = pickle.dumps({"safe": True}, protocol=4)
    stream = io.BytesIO(payload)

    report = PickleScanner().scan_stream(
        stream,
        source="exact-known-size.pkl",
        size=len(payload),
    )

    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN
    assert not any(notice.code == "known_stream_truncated" for notice in report.notices)
    assert report.coverage.bytes_scanned == len(payload)
    assert report.coverage.bytes_total == len(payload)
    assert stream.tell() == len(payload)


def test_scan_stream_exact_size_does_not_require_redundant_eof_rewind() -> None:
    payload = pickle.dumps({"safe": True}, protocol=4)

    class BrokenRewindStream(io.BytesIO):
        def seek(self, *_args: object, **_kwargs: object) -> int:
            raise OSError("rewind failed")

    report = PickleScanner().scan_stream(
        BrokenRewindStream(payload),
        source="exact-known-size-broken-rewind.pkl",
        size=len(payload),
    )

    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN
    assert not any(notice.code == "known_stream_truncated" for notice in report.notices)


def test_scan_stream_nonseekable_declared_boundary_fails_closed_without_probe() -> None:
    payload = pickle.dumps({"safe": True}, protocol=4)

    class NonSeekableStream:
        def __init__(self, data: bytes) -> None:
            self.data = data
            self.position = 0

        def read(self, size: int = -1) -> bytes:
            if self.position >= len(self.data):
                raise AssertionError("known-size non-seekable stream must not be probed past its boundary")
            end = len(self.data) if size < 0 else min(self.position + size, len(self.data))
            chunk = self.data[self.position : end]
            self.position = end
            return chunk

        def seekable(self) -> bool:
            return False

        def tell(self) -> int:
            raise OSError("stream position unavailable")

    report = PickleScanner().scan_stream(
        NonSeekableStream(payload),  # type: ignore[arg-type]
        source="nonseekable-known-size.pkl",
        size=len(payload),
    )

    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.UNKNOWN
    assert any(notice.code == "known_stream_truncated" for notice in report.notices)


@pytest.mark.parametrize("known_size", [True, False])
def test_overlong_read_preserves_findings_without_a_boundary_probe(known_size: bool) -> None:
    payload = pickle.dumps(SystemCommandPayload("noop", lambda: os.system), protocol=4)

    class OverlongStream(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            if self.tell():
                pytest.fail("Unexpected boundary read")
            return super().read()

    options = ScanOptions(max_unbounded_stream_read_bytes=len(payload))
    report = PickleScanner(options).scan_stream(
        OverlongStream(payload + b"x"), size=len(payload) if known_size else None
    )
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert not report.coverage.opcode_scan_complete
    assert any(finding.rule_code == "DANGEROUS_CALL" for finding in report.findings)


def test_scan_stream_probe_error_preserves_malicious_declared_payload() -> None:
    payload = pickle.dumps(SystemCommandPayload("echo pwned", lambda: os.system), protocol=4)

    class ProbeErrorStream(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            if self.tell() >= len(payload):
                raise OSError("trailing boundary unavailable")
            return super().read(size)

    report = PickleScanner().scan_stream(
        ProbeErrorStream(payload),
        source="probe-error-known-size.pkl",
        size=len(payload),
    )

    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(finding.rule_code == "DANGEROUS_CALL" for finding in report.findings)
    assert any(notice.code == "known_stream_truncated" for notice in report.notices)


def test_scan_file_uses_open_descriptor_size_after_path_replacement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload_path = tmp_path / "race.pkl"
    benign_prefix = pickle.dumps({"safe": True}, protocol=4)
    replacement_payload = benign_prefix + pickle.dumps(
        SystemCommandPayload("echo pwned", lambda: os.system), protocol=4
    )
    payload_path.write_bytes(benign_prefix)
    original_open = package_api._open_scan_file
    replaced = False

    def replace_before_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        nonlocal replaced
        if self == payload_path and not replaced:
            replaced = True
            payload_path.write_bytes(replacement_payload)
        return original_open(self, *args, **kwargs)

    monkeypatch.setattr(package_api, "_open_scan_file", replace_before_open)

    report = scan_file(payload_path)

    assert replaced
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(finding.rule_code == "DANGEROUS_CALL" for finding in report.findings)
    assert report.coverage.bytes_total == len(replacement_payload)


def _replace_with_safe_pickle_on_zip_check(monkeypatch: pytest.MonkeyPatch, target: Path, replacement: Path) -> None:
    replacement.write_bytes(pickle.dumps({"safe": True}, protocol=4))
    original_is_zipfile = package_api.zipfile.is_zipfile

    def replace_and_check_zipfile(candidate: Any) -> bool:
        # Windows refuses to replace a file that the scanner holds open; the
        # scanner keeps reading its original descriptor either way, which is the
        # property under test.
        with contextlib.suppress(OSError):
            replacement.replace(target)
        return original_is_zipfile(candidate)

    monkeypatch.setattr(package_api.zipfile, "is_zipfile", replace_and_check_zipfile)


def test_scan_file_keeps_plain_descriptor_after_path_replacement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload_path = tmp_path / "descriptor.pkl"
    replacement_path = tmp_path / "replacement.pkl"
    malicious_payload = pickle.dumps(SystemCommandPayload("echo pwned", lambda: os.system), protocol=4)
    payload_path.write_bytes(malicious_payload)
    _replace_with_safe_pickle_on_zip_check(monkeypatch, payload_path, replacement_path)

    report = scan_file(payload_path)

    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(finding.rule_code == "DANGEROUS_CALL" for finding in report.findings)
    assert report.coverage.bytes_total == len(malicious_payload)


def test_scan_file_keeps_zip_descriptor_after_path_replacement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "descriptor.pt"
    replacement_path = tmp_path / "replacement.pkl"
    malicious_payload = pickle.dumps(SystemCommandPayload("echo pwned", lambda: os.system), protocol=4)
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("data.pkl", malicious_payload)
        archive.writestr("version", "3\n")
    original_size = archive_path.stat().st_size
    _replace_with_safe_pickle_on_zip_check(monkeypatch, archive_path, replacement_path)

    report = scan_file(archive_path)

    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(finding.rule_code == "DANGEROUS_CALL" for finding in report.findings)
    assert report.coverage.bytes_total == original_size


def test_empty_declared_stream_reports_short_read_without_native_parse() -> None:
    report = PickleScanner().scan_stream(io.BytesIO(), size=16)
    assert report.status == ScanStatus.ERROR
    assert report.verdict == SafetyVerdict.UNKNOWN
    assert [(error.category, error.exception_type) for error in report.errors] == [
        ("short_read", "_StreamShortReadError")
    ]
    assert report.coverage.bytes_scanned == 0
    assert report.coverage.bytes_total == 16
    assert report.coverage.raw_scan_complete is False
    assert report.coverage.opcode_scan_complete is False


@pytest.mark.parametrize("early_eof", [True, False])
def test_partial_malicious_prefix_distinguishes_early_eof_from_cap(early_eof: bool) -> None:
    payload = pickle.dumps(SystemCommandPayload("echo never-run", lambda: os.system), protocol=4)
    size = len(payload) + 8
    limit = len(payload) + int(early_eof)
    report = PickleScanner(ScanOptions(max_known_stream_read_bytes=limit)).scan_stream(io.BytesIO(payload), size=size)

    assert report.status == (ScanStatus.ERROR if early_eof else ScanStatus.INCONCLUSIVE)
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(finding.rule_code == "DANGEROUS_CALL" for finding in report.findings)
    assert report.metadata["analysis_incomplete"] is True
    assert report.coverage.bytes_scanned == len(payload)
    assert report.coverage.bytes_total == size
    assert report.coverage.raw_scan_complete is report.coverage.opcode_scan_complete is False
    if early_eof:
        assert report.errors[-1].category == "short_read"
        assert report.metadata["stream_bytes_read"] == len(payload)
        assert report.metadata["stream_expected_size"] == size
    else:
        assert report.errors == ()
        assert report.notices[-1].code == "known_stream_truncated"
        assert report.notices[-1].details["max_known_stream_read_bytes"] == limit


@pytest.mark.parametrize("size", [None, 2])
def test_read_timeout_is_not_a_byte_limit(size: int | None) -> None:
    report = PickleScanner(options=ScanOptions(timeout_s=1e-9)).scan_stream(io.BytesIO(b"N."), size=size)
    codes = {n.code for n in report.notices}
    assert report.status == ScanStatus.INCONCLUSIVE
    assert "timeout" in codes
    assert not codes.intersection({"unbounded_stream_truncated", "known_stream_truncated"})


def test_named_pipe_replacement_never_blocks_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mkfifo = getattr(os, "mkfifo", None)
    if mkfifo is None:
        pytest.skip("requires POSIX named pipes")
    nonblock = getattr(os, "O_NONBLOCK", 0)
    path = tmp_path / "sample.pkl"
    path.write_bytes(b"N.")
    assert scan_file(path).is_clean
    original = os.open

    def replace(target: Path, flags: int) -> int:
        assert target == path
        assert flags & nonblock
        path.unlink()
        mkfifo(path)
        return original(target, flags)

    with monkeypatch.context() as swapped:
        swapped.setattr(os, "open", replace)
        r = scan_file(path)
    assert not r.is_clean and r.status != ScanStatus.COMPLETE
    assert not scan_file(path).is_clean


def test_deflate_final_block_can_be_in_the_next_input_chunk() -> None:
    import io
    import struct
    import zipfile
    import zlib

    from modelaudit_picklescan.zip_reader import open_member

    payload = b"x" * 4091
    compressed = b"\x00" + struct.pack("<HH", len(payload), 0xFFFF - len(payload)) + payload + b"\x03\x00"
    # Store a real multi-block raw DEFLATE stream. Patch only the method,
    # output CRC and output length on both otherwise valid ZIP headers.
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as out:
        out.writestr("a", compressed)
    raw = bytearray(stream.getvalue())
    cd = raw.index(b"PK\x01\x02")
    for method, crc, size in ((8, 14, 22), (cd + 10, cd + 16, cd + 24)):
        struct.pack_into("<H", raw, method, zipfile.ZIP_DEFLATED)
        struct.pack_into("<I", raw, crc, zlib.crc32(payload))
        struct.pack_into("<I", raw, size, len(payload))
    with zipfile.ZipFile(io.BytesIO(raw)) as archive, open_member(archive, archive.infolist()[0]) as member:
        assert member.read(4091) == payload


def test_empty_deflate_checks_multiblock_and_trailing_bytes() -> None:
    from modelaudit_picklescan.zip_reader import valid_empty_deflate

    value = b"\0\0\0\xff\xff\x01\0\0\xff\xff"
    assert valid_empty_deflate(io.BytesIO(value), len(value))
    for bad in [value + b"x", value[:-1], b"\x01\x01\0\xfe\xffx"]:
        assert not valid_empty_deflate(io.BytesIO(bad), len(bad))
