import io
import pickle
import zipfile
from importlib import import_module
from pathlib import Path
from unittest.mock import patch

import pytest

from modelaudit_picklescan import PickleScanner, SafetyVerdict, ScanOptions, ScanStatus, api


@pytest.mark.parametrize("escaped", ["é", "界", "🦀", "\r\n"])
def test_escaped_character_at_literal_overlap(tmp_path: Path, escaped: str) -> None:
    scanner = PickleScanner(ScanOptions(max_string_literal_scan_chars=8192))
    # The second window starts immediately after the backslash. A URL
    # requires copying the remainder of the quoted text from the saved offset.
    text = "'" + " " * 4094 + "\\" + escaped + " https://example.invalid/'" + " " * 4200
    data = pickle.dumps(text, protocol=4)
    path = tmp_path / "literal.pkl"
    path.write_bytes(data)
    for report in (
        scanner.scan_bytes(data),
        scanner.scan_stream(io.BytesIO(data), size=len(data)),
        scanner.scan_file(path),
    ):
        assert report.status == ScanStatus.INCONCLUSIVE
        assert report.verdict == SafetyVerdict.UNKNOWN
        assert any(n.code == "literal_scan_truncated" for n in report.notices)

    report = scanner.scan_bytes(pickle.dumps(text + "os.system('x')", protocol=4))
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    assert any(f.rule_code == "SUSPICIOUS_STRING" for f in report.findings)


def test_escape_inside_quoted_url_at_overlap() -> None:
    scanner = PickleScanner(ScanOptions(max_string_literal_scan_chars=8192))
    url = "'https://example.invalid/".ljust(4095, "x") + "\\界/path'"
    text = url + " " * 4200 + "os.system('x')"
    report = scanner.scan_bytes(pickle.dumps(text, protocol=4))
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    assert any(f.rule_code == "SUSPICIOUS_STRING" for f in report.findings)


def test_rejected_unicode_probes_share_the_opcode_deadline() -> None:
    scanner = PickleScanner(ScanOptions(timeout_s=0.25))
    # Each MARK starts a plausible nested stream, but none has a STOP.
    report = scanner.scan_bytes(pickle.dumps("(" * 16000 + "\x7f", protocol=4), enrich_call_graph=False)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.UNKNOWN
    assert not report.coverage.opcode_scan_complete
    assert report.metadata["analysis_incomplete"]
    assert any(n.code == "timeout" and n.details.get("analysis_incomplete") for n in report.notices)
    control = PickleScanner().scan_bytes(pickle.dumps("(" * 25000, protocol=4), enrich_call_graph=False)
    assert control.status == ScanStatus.COMPLETE
    assert control.verdict == SafetyVerdict.CLEAN


def test_deadline_after_native_report() -> None:
    scanner = PickleScanner(ScanOptions(timeout_s=1))
    with patch.object(api, "time") as clock:
        clock.monotonic.side_effect = [0.0, 0.0, 1.1]
        report = scanner.scan_bytes(b"N.")
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.UNKNOWN
    assert any(n.code == "timeout" for n in report.notices)


def test_last_zip_member_cannot_reset_archive_deadline(tmp_path: Path) -> None:
    path = tmp_path / "model.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", "3\n")
        archive.writestr("archive/data.pkl", b"cos\nsystem\n)R.")
    scanner = PickleScanner(ScanOptions(timeout_s=1))
    native = import_module("modelaudit_picklescan._rust")
    with (
        patch.object(api, "time") as clock,
        patch.object(scanner, "scan_stream", wraps=scanner.scan_stream) as member,
        patch.object(native, "scan_bytes", wraps=native.scan_bytes) as scan,
    ):
        clock.monotonic.side_effect = lambda: 1.1 if scan.called else 0.75 if member.called else 0.0
        report = scanner.scan_file(path, enrich_call_graph=False)
    assert scan.call_args.args[2]["timeout_s"] == 0.25
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(n.code == "pytorch_zip_scan_timeout" for n in report.notices)


@pytest.mark.parametrize("payload", [b"N.", b"cos\nsystem\n)R."])
def test_zip_deadline_includes_outer_file_close(tmp_path: Path, payload: bytes) -> None:
    path = tmp_path / "model.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", "3\n")
        archive.writestr("archive/data.pkl", payload)
    scanner = PickleScanner(ScanOptions(timeout_s=10))
    control = scanner.scan_file(path, enrich_call_graph=False)
    assert control.status == ScanStatus.COMPLETE
    assert control.verdict == (SafetyVerdict.CLEAN if payload == b"N." else SafetyVerdict.MALICIOUS)
    with (
        path.open("rb") as handle,
        patch.object(api, "_open_scan_file", return_value=handle),
        patch.object(api, "time") as clock,
    ):
        clock.monotonic.side_effect = lambda: 10.0 if handle.closed else 0.0
        report = scanner.scan_file(path, enrich_call_graph=False)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == (SafetyVerdict.UNKNOWN if payload == b"N." else SafetyVerdict.MALICIOUS)
    assert report.findings == control.findings
    assert report.metadata["analysis_incomplete"]
    assert not report.coverage.opcode_scan_complete
    assert not report.coverage.raw_scan_complete
    assert any(n.code == "pytorch_zip_scan_timeout" and n.details["analysis_incomplete"] for n in report.notices)


def test_stream_read_exhausts_native_budget() -> None:
    scanner = PickleScanner(ScanOptions(timeout_s=1))
    stream = io.BytesIO(b"N.N.N.")
    with patch.object(api, "time") as clock, patch.object(api, "_RUST_STREAM_READ_CHUNK_SIZE", 2):
        clock.monotonic.side_effect = lambda: 1.0 if stream.tell() else 0.0
        report = scanner.scan_stream(stream, size=6, enrich_call_graph=False)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.UNKNOWN
    assert not report.coverage.opcode_scan_complete
    assert stream.tell() == report.coverage.bytes_scanned == 2
    assert report.coverage.bytes_total == 6
    assert not report.coverage.raw_scan_complete
    (timeout,) = (n for n in report.notices if n.code == "timeout")
    assert timeout.details["opcode_count"] == 0
    assert timeout.details["timeout_s"] == 1
