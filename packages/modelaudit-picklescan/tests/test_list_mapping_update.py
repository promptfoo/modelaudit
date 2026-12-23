"""Scan-only checks for Python mapping methods invoked on lists."""

import pytest

from modelaudit_picklescan import ScanStatus, scan_bytes

_LIVE = b"cbuiltins\n__getstate__\n)R"


@pytest.mark.parametrize("method", [b"ccollections.abc\nMutableMapping.update\n", b"ccollections\nChainMap.update\n"])
@pytest.mark.parametrize("live", [True, False])
@pytest.mark.parametrize("wrapped", [False, True])
def test_unbound_update_replaces_memoized_chainmap_member(method: bytes, live: bool, wrapped: bool) -> None:
    before, after = (b"}", _LIVE) if live else (_LIVE, b"}")
    data = b"\x80\x04ccollections\nChainMap\n)R}Vmaps\n]" + before + b"aq\x00sbq\x010"
    receiver = b"ccollections\nChainMap\nh\x00\x85R" if wrapped else b"h\x00"
    data += method + receiver + b"}K\x00" + after + b"s\x86R0h\x01Vascii\nNs."
    r = scan_bytes(data, enrich_call_graph=False)
    assert r.status == ScanStatus.COMPLETE
    assert r.is_clean != live
    assert any(f.details.get("mutation_target") == "builtins.__dict__" for f in r.findings) == live


@pytest.mark.parametrize("live", [True, False])
@pytest.mark.parametrize("method", [b"ccollections.abc\nMutableMapping.update\n", b"ccollections\nChainMap.update\n"])
def test_ordered_pair_update_on_list_alias(method: bytes, live: bool) -> None:
    safe = b"cbuiltins\nstr\n"
    effect = b"cpathlib\nPath.read_text\n"
    first, last = (safe, effect) if live else (effect, safe)
    # Indices 0 and -1 select the same element. A read through the other
    # memo slot must see the last assignment, in both directions.
    data = b"\x80\x04]" + first + b"aq\x00q\x010"
    data += method + b"h\x00K\x00" + first + b"\x86I-1\n" + last + b"\x86\x86\x86R0"
    data += b"coperator\ngetitem\nh\x01K\x00\x86Rcpathlib\nPosixPath\nVmarker.txt\n\x85R\x85R."
    r = scan_bytes(data, enrich_call_graph=False)
    assert r.status == ScanStatus.COMPLETE
    assert r.is_clean != live
    assert any(f.rule_code == "DANGEROUS_CALL" for f in r.findings) == live
