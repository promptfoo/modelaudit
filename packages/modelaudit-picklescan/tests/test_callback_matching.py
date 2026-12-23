"""Compare passive, reached and shadowed callbacks without loading any input."""

import pytest

from modelaudit_picklescan import ScanStatus, scan_bytes

_H = b"cbuiltins\nhelp\n"
_RX = b"cre\nPattern.sub\ncre\ncompile\n"


def calls(body: bytes) -> list[str]:
    r = scan_bytes(b"\x80\x05" + body + b".", enrich_call_graph=False)
    assert r.status == ScanStatus.COMPLETE
    return [call["name"] for call in r.metadata["callable_invocations"]]


@pytest.mark.parametrize("subject", [b"X", b"x", b"a"])
def test_anchored_ignorecase(subject: bytes) -> None:
    payload = _RX + b"V^x$\nK\x02\x86R" + _H + b"V" + subject + b"\n\x87R"
    assert ("help" in calls(payload)) == (subject.lower() == b"x")


@pytest.mark.parametrize("subject", [b"\xff", b"\n"])
def test_binary_subject_dot(subject: bytes) -> None:
    assert ("help" in calls(_RX + b"C\x01.\x85R" + _H + b"C\x01" + subject + b"\x87R")) == (subject != b"\n")


@pytest.mark.parametrize("subject", [b"x-y", b"y", b"yx", b"z"])
def test_ordered_scanner_starts_at_current_position(subject: bytes) -> None:
    body = b"cre\nScanner.scan\ncre\nScanner\nVy\ncbuiltins\nstr\n\x86Vx\n" + _H
    body += b"\x86\x86\x85RV" + subject + b"\n\x86R"
    assert ("help" in calls(body)) == (subject in (b"x-y", b"yx"))


def test_weakref_descriptor_alias() -> None:
    body = b"clogging\nweakref.ref\nccollections\nUserList\n)R" + _H + b"\x86R"
    assert "help" in calls(body)
    assert "help" not in calls(_H)


@pytest.mark.parametrize("live", [True, False])
def test_bytearray_write_through_memo_alias(live: bool) -> None:
    first, last = (b"a", b"x") if live else (b"x", b"a")
    setup = b"\x96" + (1).to_bytes(8, "little") + first + b"q\x00q\x010h\x01K\x00K" + last + b"s0"
    body = _RX + b"C\x01x\x85R" + _H + b"h\x00\x87R"
    assert ("help" in calls(setup + body)) == live


def test_protocol_five_bytearray_consumes_join_input() -> None:
    body = b"cbuiltins\nbytearray.join\n\x96" + b"\0" * 8 + b"cbuiltins\niter\n" + _H + b"N\x86R\x86R"
    assert "help" in calls(body)


def test_class_builder_records_invocation_of_the_body() -> None:
    body = b"cbuiltins\n__build_class__\nccompanion\nbody\nVRow\n\x86R"
    assert "body" in calls(body)
    assert "body" not in calls(b"ccompanion\nbody\n")


@pytest.mark.parametrize("start,end", [(b"", b"s"), (b"(", b"u")])
@pytest.mark.parametrize("callback", [b"breakpoint", b"int"])
def test_list_slice_callbacks_use_the_same_native_policy(start: bytes, end: bytes, callback: bytes) -> None:
    # This is a static scan. No reducer or callback is executed.
    data = b"\x80\x04]" + start + b"cbuiltins\nslice\nN\x85R"
    data += b"cbuiltins\niter\ncbuiltins\n" + callback + b"\nK\x00\x86R" + end + b"."
    r = scan_bytes(data, enrich_call_graph=False)
    assert r.status.name == "COMPLETE"
    if callback == b"int":
        assert r.is_clean
    else:
        assert any(f.rule_code == "DANGEROUS_CALL" for f in r.findings)


@pytest.mark.parametrize("same", [True, False])
@pytest.mark.parametrize("mixin", [b"ccollections.abc\nMutableSequence.pop\n", b"cbuiltins\ndict.pop\n"])
def test_unbound_pop_observes_shared_mapping(mixin: bytes, same: bool) -> None:
    # Both keys exist. Removing the other key keeps the inert target.
    key = b"Vk\n"
    other = b"Vj\n"
    data = b"\x80\x04}q\0" + key + b"cbuiltins\nstr\ns" + other + b"Ns0"
    data += mixin + b"h\0" + (key if same else other) + b"\x86R0"
    data += b"cbuiltins\ndict.setdefault\nh\0" + key + b"cpathlib\nPath.read_text\n\x87R"
    data += b"cpathlib\nPath\nVunused\n\x85R\x85R."
    r = scan_bytes(data, enrich_call_graph=False)
    invoked = any(f.rule_code == "DANGEROUS_CALL" and "read_text" in f.message for f in r.findings)
    assert invoked == same


@pytest.mark.parametrize("reorder", [True, False])
def test_heap_sifting_does_not_leave_a_stale_index(reorder: bool) -> None:
    data = b"\x80\x04]q\0(K\x01K\x00e0"
    if reorder:
        data += b"cheapq\n_siftdown\nh\0K\0K\x01\x87R0"
    data += b"coperator\ngetitem\ncpathlib\nPath.read_text\ncbuiltins\nstr\n\x86"
    data += b"coperator\ngetitem\nh\0K\0\x86R\x86R"
    data += b"cpathlib\nPath\nVunused\n\x85R\x85R."
    r = scan_bytes(data, enrich_call_graph=False)
    effect = any(f.rule_code == "DANGEROUS_CALL" and "read_text" in f.message for f in r.findings)
    assert effect == reorder
    assert r.status == ScanStatus.COMPLETE


@pytest.mark.parametrize("mapping", [True, False])
@pytest.mark.parametrize("mutate", [True, False])
def test_abc_subscription_uses_actual_receiver(mapping: bool, mutate: bool) -> None:
    inert = b"cbuiltins\nstr\n"
    protected = b"cpathlib\nPath.read_text\n"
    if mapping:
        receiver = b"}K\0" + inert + b"sK\1" + protected + b"s"
        change = b"ccollections.abc\nMutableSequence.reverse\nh\0\x85R0"
    else:
        receiver = b"](" + inert + protected + b"e"
        change = b"ccollections.abc\nMutableMapping.pop\nh\0K\0\x86R0"
    data = b"\x80\x04" + receiver + b"q\x000" + (change if mutate else b"")
    data += b"coperator\ngetitem\nh\0K\0\x86Rcpathlib\nPath\nVunused\n\x85R\x85R."
    r = scan_bytes(data, enrich_call_graph=False)
    assert any(f.rule_code == "DANGEROUS_CALL" and "read_text" in f.message for f in r.findings) == mutate


def _lookup_call(key: bytes, value: bytes, query: bytes, default: bytes) -> bytes:
    return (
        b"\x80\x04cbuiltins\ndict.get\n}"
        + key
        + value
        + b"s"
        + query
        + default
        + b"\x87Rcpathlib\nPosixPath\nVunused\n\x85R\x85R."
    )


def test_opaque_tuple_key_cannot_prove_absence() -> None:
    hit = b"K\x01\x85"

    def lookup(q: bytes) -> bytes:
        return _lookup_call(hit, b"cpathlib\nPath.read_text\n", q, b"cbuiltins\nstr\n")

    assert scan_bytes(lookup(b"F1.0\n\x85"), enrich_call_graph=False).status == ScanStatus.INCONCLUSIVE
    assert any(f.rule_code == "DANGEROUS_CALL" for f in scan_bytes(lookup(hit), enrich_call_graph=False).findings)
    r = scan_bytes(lookup(b"K\x02\x85"), enrich_call_graph=False)
    assert r.status == ScanStatus.COMPLETE and not any(f.rule_code == "DANGEROUS_CALL" for f in r.findings)


def test_surrogate_is_distinct_from_its_ascii_spelling() -> None:
    key = b"\x8c\x06\\ud800"
    for q in (key, b"V\\ud800\n", b"V\\U0000d800\n"):
        r = scan_bytes(
            _lookup_call(key, b"cbuiltins\nstr\n", q, b"cpathlib\nPath.read_text\n"), enrich_call_graph=False
        )
        assert (r.status == ScanStatus.INCONCLUSIVE) == (q != key)
        assert any(f.rule_code == "DANGEROUS_CALL" for f in r.findings) == (q != key)


@pytest.mark.parametrize("method", [b"_siftdown", b"_siftup", b"_siftdown_max", b"_siftup_max"])
def test_heap_sifting_on_a_mapping_cannot_prove_a_clean_lookup(method: bytes) -> None:
    # Each heap helper writes by integer index and accepts a dict. The
    # pre-mutation key points to str, the reordered key to read_text.
    maximum = method.endswith(b"_max")
    values = b"K\0K\0K\1K\1" if maximum else b"K\0K\1K\1K\0"
    data = b"\x80\x04}q\0(" + values + b"u0"
    args = b"h\0K\0" + (b"K\1\x87" if b"down" in method else b"\x86")
    sift = b"cheapq\n" + method + b"\n" + args + b"R0"
    inert, effect = b"cbuiltins\nstr\n", b"cpathlib\nPath.read_text\n"
    lookup = b"coperator\ngetitem\n" + (inert + effect if maximum else effect + inert) + b"\x86"
    lookup += b"coperator\ngetitem\nh\0K\0\x86R\x86Rcpathlib\nPath\nVunused\n\x85R\x85R."
    assert scan_bytes(data + lookup, enrich_call_graph=False).status == ScanStatus.COMPLETE
    r = scan_bytes(data + sift + lookup, enrich_call_graph=False)
    assert r.status == ScanStatus.INCONCLUSIVE
    assert any(n.code == "incomplete_dispatch" for n in r.notices)


def test_shuffle_is_not_a_passive_read() -> None:
    shuffle = b"\x80\x04crandom\nshuffle\n"
    assert scan_bytes(shuffle + b".", enrich_call_graph=False).status == ScanStatus.COMPLETE
    report = scan_bytes(shuffle + b"}(K\0K\1K\1K\0u\x85R.", enrich_call_graph=False)
    assert report.status == ScanStatus.INCONCLUSIVE
