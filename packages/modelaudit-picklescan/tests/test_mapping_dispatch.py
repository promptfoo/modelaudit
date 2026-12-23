"""Exercise mapping visibility and call attribution without loading any streams."""

import pytest

from modelaudit_picklescan import ScanStatus, scan_bytes


@pytest.mark.parametrize("empty_maps", [15, 16])
def test_chainmap_lookup_with_partial_backing_list(empty_maps: int) -> None:
    factory = b"ccollections\ndefaultdict\ncbuiltins\nhelp\n\x85Rq\x00"
    chain = b"ccollections\nChainMap\n" + factory + b"\x85R"
    state = b"}Vmaps\n](" + b"}" * empty_maps + b"h\x00esb"
    payload = b"\x80\x04cbuiltins\nstr.format_map\nV{x}\n" + chain + state + b"\x86R."
    report = scan_bytes(payload, enrich_call_graph=False)
    if empty_maps == 16:
        assert report.status == ScanStatus.INCONCLUSIVE
        assert any(n.code == "unresolved_mapping" for n in report.notices)
    else:
        assert any(c["name"] == "help" for c in report.metadata["callable_invocations"])


def test_bound_setter_retains_import_offset() -> None:
    bound = b"ccollections\nChainMap.__setitem__.__get__\nccollections\nChainMap\n)R\x85R"
    report = scan_bytes(b"\x80\x04" + bound + b"Vkey\nN\x86R.", enrich_call_graph=False)
    setter = next(c for c in report.metadata["callable_invocations"] if c["name"] == "ChainMap.__setitem__")
    assert setter["global_position"] == 2


@pytest.mark.parametrize("use_return", [True, False])
def test_sequence_pop_default_on_dictionary(use_return: bool) -> None:
    table = b"}I-1\ncbuiltins\nhelp\nsq\x000"
    pop = b"ccollections.abc\nMutableSequence.pop\nh\x00\x85R"
    lookup = b"0cbuiltins\ndict.setdefault\nh\x00I-1\ncbuiltins\nstr\n\x87R"
    body = table + pop + (b"" if use_return else lookup)
    report = scan_bytes(b"\x80\x04" + body + b")R.", enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert any(c["name"] == "help" for c in report.metadata["callable_invocations"]) is use_return
