"""Analyze bounded pickle bytes without materializing or hashing the graph."""

import pickle

import pytest

from modelaudit_picklescan import SafetyVerdict, ScanStatus, scan_bytes


@pytest.mark.parametrize("payload", [{"x": ([],) * 17}, ([1],) * 17])
def test_terminal_wide_list_data(payload: object) -> None:
    assert scan_bytes(pickle.dumps(payload, protocol=4)).is_clean


@pytest.mark.parametrize("key", [True, False])
@pytest.mark.parametrize("wrapped", [True, False])
def test_large_inert_arguments_keep_positions(key: bool, wrapped: bool) -> None:
    graph = b"N" + b"2\x86" * 29
    args = b"}" + (graph + b"K\x00" if key else b"K\x00" + graph) + b"\x87"
    if wrapped:
        args = b"cbuiltins\ntuple.__new__\ncbuiltins\ntuple\n" + args + b"\x86R"
    r = scan_bytes(b"\x80\x04cbuiltins\ndict.get\n" + args + b"R.")
    assert r.status is ScanStatus.COMPLETE
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in r.findings) == key
    assert r.is_clean != key


@pytest.mark.parametrize("depth", [2, 29])
@pytest.mark.parametrize(
    ("before", "after"),
    [(b"ccopy\ncopy\n", b"\x85"), (b"coperator\nadd\n)", b"\x86"), (b"cbuiltins\ntuple.__add__\n", b")\x86")],
)
def test_identity_wrappers_preserve_cost(before: bytes, after: bytes, depth: int) -> None:
    graph = b"N" + b"2\x86" * depth
    r = scan_bytes(b"\x80\x04}" + before + graph + after + b"RNs.")
    assert r.status is ScanStatus.COMPLETE
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in r.findings) == (depth == 29)


def test_unrelated_edges_do_not_hide_neighbor_overlap() -> None:
    body = bytearray(b"\x80\x04")
    for i in range(16):
        body.extend(b"NN\x86q" + bytes([i]) + b"0")
        body.extend((b"(" + b"N" * 256 + b"t0") * 32)
    for width in range(15, 0, -1):
        for i in range(width):
            body.extend(b"h" + bytes([i]) + b"h" + bytes([i + 1]) + b"\x86q" + bytes([i]) + b"0")
    r = scan_bytes(bytes(body) + b"}h\x00Ns.", enrich_call_graph=False)
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in r.findings)


@pytest.mark.parametrize("index", [b"K\x10", b"I-1\n"])
def test_wide_tuple_retains_original_callable_position(index: bytes) -> None:
    body = b"coperator\ngetitem\n(" + b"N" * 16 + b"cpathlib\nPath.read_text\nt" + index + b"\x86R"
    r = scan_bytes(b"\x80\x04" + body + b"cpathlib\nPosixPath\nVmarker.txt\n\x85R\x85R.")
    assert r.status is ScanStatus.INCONCLUSIVE
    assert r.verdict is SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL" for f in r.findings)
