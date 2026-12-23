"""Scan index encodings without deserializing the generated streams."""

import pytest

from modelaudit_picklescan import ScanStatus, scan_bytes

_GET = b"coperator\ngetitem\n"
_READ = b"cpathlib\nPath.read_text\n"
_CALL = b"cpathlib\nPosixPath\nVmarker.txt\n\x85R\x85R."
_ITER = b"cbuiltins\niter\ncbuiltins\nhelp\nN\x86R"


@pytest.mark.parametrize(
    "index",
    [
        b"\x8a\x11" + bytes(17),
        b"\x8b\x11\0\0\0" + b"\xff" * 17,
        b"cbuiltins\nbool\n)R",
        b"cbuiltins\nint\nI-1\n\x85R",
    ],
)
def test_equivalent_small_index(index: bytes) -> None:
    selection = b"\x80\x04" + _GET + _READ + b"\x85" + index + b"\x86R"
    called = scan_bytes(selection + _CALL)
    assert any(f.rule_code == "DANGEROUS_CALL" and "Path.read_text" in f.message for f in called.findings)
    assert scan_bytes(selection + b".").is_clean


@pytest.mark.parametrize("tee", [b"(citertools\ntee\n" + _ITER + b"o", b"(" + _ITER + b"iitertools\ntee\n"])
def test_legacy_tee_padded_index(tee: bytes) -> None:
    payload = b"\x80\x04cbuiltins\nnext\n" + _GET + tee + b"\x8a\x11" + b"\xff" * 17 + b"\x86R\x85R."
    report = scan_bytes(payload, enrich_call_graph=False)
    assert any(call["name"] == "help" for call in report.metadata["callable_invocations"])


def test_integer_with_significant_high_bits_is_not_truncated() -> None:
    payload = b"\x80\x04" + _GET + _READ + b"\x85\x8a\x11" + bytes(16) + b"\x01\x86R" + _CALL
    report = scan_bytes(payload)
    assert not any(f.rule_code == "DANGEROUS_CALL" and "Path.read_text" in f.message for f in report.findings)


def test_selection_past_tuple_limit_is_not_certified() -> None:
    payload = b"\x80\x04" + _GET + b"(" + _READ + b"N" * 16 + b"t\x89\x86R" + _CALL
    report = scan_bytes(payload)
    assert report.status == ScanStatus.INCONCLUSIVE


@pytest.mark.parametrize("base", [10, 16])
def test_tee_count_honors_newobj_ex_base_keyword(base: int) -> None:
    count = b"cbuiltins\nint\nV10\n\x85}Vbase\nK" + bytes([base]) + b"s\x92"
    tee = b"citertools\ntee\n" + _ITER + count + b"\x86R"
    payload = b"\x80\x04cbuiltins\nnext\n" + _GET + tee + b"K\x0b\x86R\x85R."
    r = scan_bytes(payload, enrich_call_graph=False)
    assert any(c["name"] == "help" for c in r.metadata["callable_invocations"]) == (base == 16)


@pytest.mark.parametrize("base", [8, 10])
def test_aliased_keyword_controls_tuple_index(base: int) -> None:
    init = b"\x80\x04}q\x00Vbase\nK" + bytes([base]) + b"s0"
    index = b"cbuiltins\nint\nV10\n\x85h\x00\x92"
    items = b"(" + b"N" * 8 + _READ + b"Ncbuiltins\nstr\nt"
    r = scan_bytes(init + _GET + items + index + b"\x86R" + _CALL, enrich_call_graph=False)
    assert r.status == ScanStatus.COMPLETE
    assert any(f.rule_code == "DANGEROUS_CALL" and "Path.read_text" in f.message for f in r.findings) == (base == 8)


@pytest.mark.parametrize(
    "selector", [b"cfunctools\n_CacheInfo.__getitem__\n", b"cdecimal\nDecimalTuple.__base__.__getitem__\n"]
)
def test_inherited_tuple_descriptors(selector: bytes) -> None:
    p = b"\x80\x04" + selector + _READ + b"\x85\x89\x86R"
    assert scan_bytes(p + b".", enrich_call_graph=False).is_clean
    r = scan_bytes(p + _CALL, enrich_call_graph=False)
    assert any(f.rule_code == "DANGEROUS_CALL" and "Path.read_text" in f.message for f in r.findings)


@pytest.mark.parametrize("index", [b"K\x02", b"cbuiltins\nint\nV10\n\x85}Vbase\nK\x02s\x92"])
@pytest.mark.parametrize("method_position", [2, 10])
def test_binary_keyword_selects_two_and_skips_ten(index: bytes, method_position: int) -> None:
    items = [b"cbuiltins\nstr\n"] * 11
    items[method_position] = _READ
    p = b"\x80\x04" + _GET + b"(" + b"".join(items) + b"t" + index + b"\x86R"
    r = scan_bytes(p + _CALL, enrich_call_graph=False)
    assert r.status == ScanStatus.COMPLETE
    assert r.is_clean == (method_position == 10)
    if method_position == 2:
        assert any(f.rule_code == "DANGEROUS_CALL" and "Path.read_text" in f.message for f in r.findings)


@pytest.mark.parametrize("index", [b"K\x02", b"cbuiltins\nint\nV10\n\x85}Vbase\nK\x02s\x92"])
def test_binary_keyword_selects_third_tee_branch(index: bytes) -> None:
    tee = b"citertools\ntee\n" + _ITER + b"K\x03\x86R"
    r = scan_bytes(b"\x80\x04cbuiltins\nnext\n" + _GET + tee + index + b"\x86R\x85R.", enrich_call_graph=False)
    assert any(c["name"] == "help" for c in r.metadata["callable_invocations"])
