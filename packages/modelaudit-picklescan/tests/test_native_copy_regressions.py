"""Scan-only checks for immutable sharing and operand charges."""

import pickle

import pytest

from modelaudit_picklescan import ScanStatus, scan_bytes


def test_alias_reads_share_the_first_live_tuple() -> None:
    value = (tuple(range(16)),) * 4
    assert scan_bytes(pickle.dumps([value] * 800, protocol=4), enrich_call_graph=False).is_clean


@pytest.mark.parametrize(("module", "function"), [(b"builtins", b"str"), (b"os", b"system")])
def test_alias_reads_preserve_global_identity(module: bytes, function: bytes) -> None:
    row = b"(" + b"K\x01" * 16 + b"tq\x010(" + b"h\x01" * 16 + b"tq\x020"
    names = b"(V" + module + b"\n" + b"h\x02" * 15 + b"tq\x030"
    invoke = b"coperator\ngetitem\nh\x03K\x00\x86RV" + function + b"\n\x93Vtrue\n\x85R"
    r = scan_bytes(b"\x80\x04" + row + names + b"](" + b"h\x03" * 10 + invoke + b"e.", enrich_call_graph=False)
    assert r.status == ScanStatus.COMPLETE
    assert r.is_clean == (module == b"builtins")
    if module == b"os":
        assert any(f.details.get("import_reference") == "os.system" for f in r.findings)


@pytest.mark.parametrize("memo", [b"p1\n", b""])
def test_marked_dictionary_charges_an_aliased_key_once(memo: bytes) -> None:
    r = scan_bytes(b"(V" + b"x" * 1_500_000 + b"\n" + memo + b"Nd.", enrich_call_graph=False)
    assert r.is_clean


def test_rebinding_replaces_a_cached_tuple_read() -> None:
    # The earlier read is still on the stack when the slot is overwritten.
    prefix = b"\x80\x04Vlen\n\x85q\x000h\x00Veval\n\x85q\x000"
    select = b"Vbuiltins\ncoperator\ngetitem\nh\x00K\x00\x86R\x93V1\n\x85R\x86."
    r = scan_bytes(prefix + select, enrich_call_graph=False)
    assert r.status == ScanStatus.COMPLETE
    assert any(f.details.get("import_reference") == "builtins.eval" for f in r.findings)


def test_batched_dictionary_charges_aliased_tuple_once() -> None:
    value = (tuple(range(16)),) * 4
    data = {str(i): value for i in range(800)}
    assert scan_bytes(pickle.dumps(data, protocol=4), enrich_call_graph=False).is_clean


def test_discarded_mark_does_not_allocate_an_operand_array() -> None:
    payload = b"\x80\x02(" + b"N" * 60_000
    assert scan_bytes(payload + b"1N.", enrich_call_graph=False).is_clean
    r = scan_bytes(payload + b"t.", enrich_call_graph=False)
    assert r.status == ScanStatus.INCONCLUSIVE
    assert any(n.code == "tracked_state_budget" for n in r.notices)
