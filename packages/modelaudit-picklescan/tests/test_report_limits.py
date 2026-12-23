"""Scan-only positional evidence and recovery regression fixtures."""

import pytest

from modelaudit_picklescan import SafetyVerdict, ScanOptions, ScanStatus, scan_bytes

_CALL = b"cbuiltins\neval\nV2+2\n\x85R."


@pytest.mark.parametrize("length", [1, 32768])
def test_shared_name_does_not_expand_unbounded_position_records(length: int) -> None:
    name = b"X" + length.to_bytes(4, "little") + b"x" * length
    body = b"\x80\x04Vmodelmod\nq\x000" + name + b"q\x010" + b"h\x00h\x01\x930" * 96
    report = scan_bytes(body + _CALL, enrich_call_graph=False)
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL" for f in report.findings)
    assert (report.status == ScanStatus.INCONCLUSIVE) == (length > 1)
    assert sum(n.code == "report_evidence_limit" for n in report.notices) == int(length > 1)
    assert (len(report.metadata["import_references"]) < 97) == (length > 1)


@pytest.mark.parametrize("opcodes", [2, 10000])
def test_repeated_crossing_frames_keep_later_critical(opcodes: int) -> None:
    frames = (b"\x95" + b"\xff" * 8) * 1250
    r = scan_bytes(b"\x80\x04N" + frames + _CALL, options=ScanOptions(max_opcodes=opcodes), enrich_call_graph=False)
    assert r.status == ScanStatus.INCONCLUSIVE
    assert r.verdict == SafetyVerdict.MALICIOUS
    assert sum(n.code == "report_evidence_limit" for n in r.notices) == 1
    assert len(r.findings) < 1250 and len(r.notices) < 1250


def test_tail_reset_keeps_inherited_noncontiguous_bindings() -> None:
    prefix = b"\x80\x04Vbuiltins\nq\xff0Veval\nq\xfe0"
    local = b"".join(b"Nq" + bytes([i]) + b"0" for i in range(128))
    stream = prefix + local + b"\xff" + b"Nq\x000\xff" * 16 + b"h\xffh\xfe\x93V2+2\n\x85R."
    r = scan_bytes(stream, options=ScanOptions(max_opcodes=7), enrich_call_graph=False)
    assert r.status == ScanStatus.INCONCLUSIVE
    assert r.verdict == SafetyVerdict.MALICIOUS


def test_inherited_memo_cannot_certify_a_trailing_reducer() -> None:
    first = b"\x80\x04Veval\n\x94."
    second = b"\x80\x04Vstr\n\x940Vbuiltins\nh\x00\x93V6*7\n\x85R."
    assert scan_bytes(first + second, enrich_call_graph=False).status == ScanStatus.INCONCLUSIVE
    assert scan_bytes(second, enrich_call_graph=False).is_clean
    assert scan_bytes(first + b"\x80\x04N\x940h\x00.", enrich_call_graph=False).is_clean
