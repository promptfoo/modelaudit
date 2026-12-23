"""Scan-only fixtures. Never hash, compare, or deserialize the represented keys."""

import pytest

from modelaudit_picklescan import ScanStatus, scan_bytes

_NEW = b"cbuiltins\ntuple.__new__\ncbuiltins\ntuple\n"


def _put(index: int) -> bytes:
    return b"q" + bytes([index]) + b"0"


def _get(index: int) -> bytes:
    return b"h" + bytes([index])


@pytest.mark.parametrize("shape", ["neighbors", "unequal", "wrapped"])
@pytest.mark.parametrize("depth", [2, 29])
def test_overlapping_key_growth(shape: str, depth: int) -> None:
    body = bytearray(b"\x80\x04")
    root = 0
    if shape == "neighbors":
        # Distinct adjacent parents share grandchildren, not dominant children.
        for i in range(depth):
            body.extend(b"NN\x86" + _put(i))
        for width in range(depth - 1, 0, -1):
            for i in range(width):
                body.extend(_get(i) + _get(i + 1) + b"\x86" + _put(i))
    elif shape == "unequal":
        body.extend(b"NN\x86" + _put(0) + b"NN\x86" + _put(1))
        for i in range(depth):
            left, right = _get(2 * i), _get(2 * i + 1)
            body.extend(right + left + b"N\x87" + _put(2 * i + 2))
            body.extend(right + b"N\x86" + left + b"\x86" + _put(2 * i + 3))
        root = depth * 2
    else:
        body.extend(b"N" + _put(0))
        for i in range(depth):
            body.extend(_NEW + b"](" + _get(i) * 2 + b"e\x86R" + _put(i + 1))
        root = depth
    report = scan_bytes(bytes(body) + b"}" + _get(root) + b"Ns.")
    assert report.status is ScanStatus.COMPLETE
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings) == (depth == 29)


@pytest.mark.parametrize("is_key", [False, True])
def test_tuple_new_preserves_dict_get_argument_positions(is_key: bool) -> None:
    graph = b"N" + b"2\x86" * 29
    args = b"}" + (graph + b"N" if is_key else b"N" + graph) + b"\x87"
    prefix = b"\x80\x04cbuiltins\ndict.get\n"
    literal = scan_bytes(prefix + args + b"R.")
    wrapped = scan_bytes(prefix + _NEW + args + b"\x86" + _put(0) + _get(0) + b"RR.")
    assert wrapped.status is literal.status
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in wrapped.findings) == is_key


def test_large_unshared_key_does_not_prove_expansion() -> None:
    # Every occurrence is physically present. Equal values are not aliases.
    block = b"(" + b"N" * 256 + b"t"
    report = scan_bytes(b"\x80\x04}(" + block * 256 + b"tNs.", enrich_call_graph=False)
    assert not any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings)


@pytest.mark.parametrize("clear_after", [False, True])
@pytest.mark.parametrize("use_new", [False, True])
def test_list_clear_and_tuple_snapshot_order(clear_after: bool, use_new: bool) -> None:
    body = b"\x80\x04]N" + b"2\x86" * 29 + b"a" + _put(0)
    clear = b"cbuiltins\nlist.clear\n" + _get(0) + b"\x85R0"
    make = (_NEW + _get(0) + b"\x86R" if use_new else b"cbuiltins\ntuple\n" + _get(0) + b"\x85R") + _put(1)
    body += make + clear if clear_after else clear + make
    report = scan_bytes(body + b"}" + _get(1) + b"Ns.")
    assert report.status is ScanStatus.COMPLETE
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings) == clear_after
