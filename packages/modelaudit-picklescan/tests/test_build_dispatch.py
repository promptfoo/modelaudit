"""Scan only. Instance callbacks can run without a REDUCE of the selected member."""

import pytest

from modelaudit_picklescan import SafetyVerdict, ScanStatus, scan_bytes

_INSTANCE = b"ctypes\nSimpleNamespace\n)R"
_APPEND = b"V6*7\na"


def _state(name: bytes, method: bytes = b"append") -> bytes:
    lookup = b"cbuiltins\ndict.get\ncbuiltins\n__getstate__\n)RV" + name + b"\n\x86R"
    return b"}V" + method + b"\n" + lookup + b"s"


@pytest.mark.parametrize("slots", [False, True])
@pytest.mark.parametrize(
    ("method", "use", "opcode"),
    [
        (b"append", _APPEND, "APPEND"),
        (b"append", b"(V6*7\ne", "APPENDS"),
        (b"add", b"(V6*7\n\x90", "ADDITEMS"),
        (b"__setstate__", b"V6*7\nb", "BUILD"),
    ],
)
def test_dispatch_after_build(slots: bool, method: bytes, use: bytes, opcode: str) -> None:
    for name, verdict in [(b"eval", SafetyVerdict.MALICIOUS), (b"len", SafetyVerdict.CLEAN)]:
        state = _state(name, method)
        if slots:
            state = b"N" + state + b"\x86"
        body = b"\x80\x04" + _INSTANCE + state + b"b" + use + b"."
        report = scan_bytes(body)
        assert report.status is ScanStatus.COMPLETE
        # The literal __setstate__ already triggers the magic-method warning.
        if opcode == "BUILD" and name == b"len":
            assert {f.rule_code for f in report.findings} == {"SUSPICIOUS_STRING"}
        else:
            assert report.verdict is verdict
        assert any(
            call["opcode"] == opcode and call["name"] == name.decode() and call["opcode_position"] == len(body) - 2
            for call in report.metadata["callable_invocations"]
        )


@pytest.mark.parametrize("alias", [b"2", b"q\x00h\x00"])
def test_build_is_shared_and_slots_override_dict_state(alias: bytes) -> None:
    state = _state(b"len") + _state(b"eval") + b"\x86b"
    report = scan_bytes(b"\x80\x04" + _INSTANCE + alias + state + b"0" + _APPEND + b".")
    assert report.verdict is SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL" and "APPEND" in f.message for f in report.findings)


@pytest.mark.parametrize(
    "tail",
    [
        b"b",
        b"b(e",
        b"b" + _state(b"len") + b"b" + _APPEND,
        _state(b"len") + b"\x86b" + _APPEND,
        b"b" + _state(b"len", b"extend") + b"b(V6*7\ne",
        b"b0" + _INSTANCE + _state(b"len") + b"b" + _APPEND,
    ],
)
def test_passive_and_overwritten_methods_are_not_invoked(tail: bytes) -> None:
    report = scan_bytes(b"\x80\x04" + _INSTANCE + _state(b"eval") + tail + b".")
    assert report.status is ScanStatus.COMPLETE
    assert report.verdict is SafetyVerdict.CLEAN
    assert all(call["name"] != "eval" for call in report.metadata["callable_invocations"])


def test_single_append_can_call_extend_in_accelerated_unpickler() -> None:
    report = scan_bytes(b"\x80\x04" + _INSTANCE + _state(b"len", b"extend") + b"b" + _APPEND + b".")
    assert report.verdict is SafetyVerdict.CLEAN
    assert any(call["name"] == "len" and call["opcode"] == "APPEND" for call in report.metadata["callable_invocations"])


def test_uncertain_dict_get_default_is_not_a_proven_callable() -> None:
    fallback = b"cbuiltins\ndict.get\ncbuiltins\n__getstate__\n)RVeval\n\x86R"
    state = b"}Vappend\ncbuiltins\ndict.get\ncbuiltins\n__getstate__\n)RVmissing\n" + fallback + b"\x87Rs"
    prefix = b"\x80\x04" + _INSTANCE + state + b"b"
    assert scan_bytes(prefix + b".").verdict is SafetyVerdict.CLEAN
    report = scan_bytes(prefix + _APPEND + b".")
    assert report.status is ScanStatus.INCONCLUSIVE
    assert report.verdict is not SafetyVerdict.CLEAN
    assert any(notice.code == "unresolved_instance_method" for notice in report.notices)


@pytest.mark.parametrize(
    "memo",
    [
        b"q\x00}q\x000",  # Old state on stack while a new dict replaces the slot.
        b"q\x00q\x010Nq\x000h\x01",  # Second slot retains the same dictionary.
        b"2q\x00}q\x0000",  # Private DUP identity survives a public rebind.
    ],
)
def test_rebinding_memo_does_not_replace_build_state(memo: bytes) -> None:
    for name, verdict in [(b"eval", SafetyVerdict.MALICIOUS), (b"len", SafetyVerdict.CLEAN)]:
        report = scan_bytes(b"\x80\x04" + _INSTANCE + _state(name) + memo + b"b" + _APPEND + b".")
        assert report.status is ScanStatus.COMPLETE
        assert report.verdict is verdict


@pytest.mark.parametrize(
    "selector",
    [
        b"cbuiltins\ndict.get.__call__\ncbuiltins\n__getstate__\n)R",
        b"cbuiltins\ndict.get\ncbuiltins\nlen.__self__.__getstate__\n)R",
        b"ccollections\nCounter.get\ncbuiltins\n__getstate__\n)R",
    ],
)
def test_equivalent_namespace_selectors(selector: bytes) -> None:
    for name, verdict in [(b"eval", SafetyVerdict.MALICIOUS), (b"len", SafetyVerdict.CLEAN)]:
        state = b"}Vappend\n" + selector + b"V" + name + b"\n\x86Rs"
        report = scan_bytes(b"\x80\x04" + _INSTANCE + state + b"b" + _APPEND + b".")
        assert report.status is ScanStatus.COMPLETE
        assert report.verdict is verdict


def test_userlist_extend_does_not_invoke_instance_append() -> None:
    body = b"ccollections\nUserList\n)R" + _state(b"eval") + b"b(V6*7\ne"
    report = scan_bytes(b"\x80\x04" + body + b".")
    assert all(call["name"] != "eval" for call in report.metadata["callable_invocations"])


def test_opaque_method_name_cannot_hide_dispatch() -> None:
    state = _state(b"len") + _state(b"eval")[1:].replace(b"Vappend\n", b"cbuiltins\nstr.rstrip\nVappend \n\x85R")
    prefix = b"\x80\x04" + _INSTANCE + state + b"b"
    assert scan_bytes(prefix + b".").verdict is SafetyVerdict.CLEAN
    report = scan_bytes(prefix + _APPEND + b".")
    assert report.status is ScanStatus.INCONCLUSIVE
    assert report.verdict is not SafetyVerdict.CLEAN


@pytest.mark.parametrize(
    "select",
    [
        b"cbuiltins\ndict.get\n}Vk\n%ssVk\n\x86R",
        b"cbuiltins\ntuple.__getitem__\n%s\x85K\x00\x86R",
    ],
)
def test_copy_and_selection_preserve_overwrites(select: bytes) -> None:
    for name, verdict in [(b"eval", SafetyVerdict.MALICIOUS), (b"len", SafetyVerdict.CLEAN)]:
        fn = b"cbuiltins\ndict.get\ncbuiltins\n__getstate__\n)RV" + name + b"\nN\x87R"
        copied = b"cbuiltins\ndict.copy\n}cbuiltins\nstr\nVappend\n\x85R" + select % fn + b"s\x85R"
        report = scan_bytes(b"\x80\x04" + _INSTANCE + _state(b"eval") + b"b" + copied + b"b" + _APPEND + b".")
        assert report.status is ScanStatus.COMPLETE
        assert report.verdict is verdict


def test_chainmap_retains_installed_method_and_receiver_identity() -> None:
    receiver = b"ccollections\nChainMap\nccollections\ndefaultdict\ncbuiltins\nlen\n\x85R\x85Rq\x00"
    report = scan_bytes(b"\x80\x04" + receiver + _state(b"eval") + b"b0h\x00" + _APPEND + b".")
    assert any(f.rule_code == "DANGEROUS_CALL" and "APPEND" in f.message for f in report.findings)


def test_implicit_registry_mutator_receives_each_batch_item() -> None:
    state = b"}Vappend\ncbuiltins\ndict.popitem\ns"
    items = b"(}K\x01Nsccopyreg\ndispatch_table\ne"
    report = scan_bytes(b"\x80\x04" + _INSTANCE + state + b"b" + items + b".")
    assert any(f.rule_code == "DANGEROUS_CALL" and "process-global" in f.message for f in report.findings)


def test_empty_batch_only_invokes_extend() -> None:
    report = scan_bytes(b"\x80\x04" + _INSTANCE + _state(b"len", b"extend") + b"b(e.")
    assert report.verdict is SafetyVerdict.CLEAN
    assert any(call["name"] == "len" for call in report.metadata["callable_invocations"])


@pytest.mark.parametrize("receiver", [_INSTANCE, b"cargparse\nNamespace\n)R", b"ccollections\nUserDict\n)R"])
def test_popitem_preserves_slot_state(receiver: bytes) -> None:
    # Update the first map with {None: state}, then pop (None, state).
    update = b"ccollections\nChainMap.update\nccollections\nChainMap\n}q\x00\x85R}N"
    pop = b"s\x86R0cbuiltins\ndict.popitem\nh\x00\x85R"
    for name, verdict in [(b"eval", SafetyVerdict.MALICIOUS), (b"len", SafetyVerdict.CLEAN)]:
        report = scan_bytes(b"\x80\x04" + receiver + update + _state(name) + pop + b"b" + _APPEND + b".")
        assert report.status is ScanStatus.COMPLETE
        assert report.verdict is verdict


def test_known_builtin_with_none_default_remains_clean() -> None:
    state = _state(b"abs").replace(b"Vabs\n\x86R", b"Vabs\nN\x87R")
    report = scan_bytes(b"\x80\x04" + _INSTANCE + state + b"bK\x01a.")
    assert report.status is ScanStatus.COMPLETE
    assert report.verdict is SafetyVerdict.CLEAN


@pytest.mark.parametrize("via", ["chain", "dict", "receiver"])
def test_selection_and_mutation_preserve_instance_and_state(via: str) -> None:
    for name, verdict in [(b"eval", SafetyVerdict.MALICIOUS), (b"len", SafetyVerdict.CLEAN)]:
        state = _state(name)
        get = b"cbuiltins\ndict.get\n}Vk\n"
        if via == "receiver":
            body = get + _INSTANCE + state + b"bsVk\n\x86R"
        else:
            before = _state(b"len" if name == b"eval" else b"eval") + b"q\x000"
            if via == "dict":
                update = b"cbuiltins\ndict.update\nh\x00" + get + state + b"sVk\n\x86R"
            else:
                update = b"ccollections\nChainMap.update\nccollections\nChainMap\nh\x00\x85R" + state
            body = before + update + b"\x86R0" + _INSTANCE + b"h\x00b"
        report = scan_bytes(b"\x80\x04" + body + _APPEND + b".")
        assert report.status is ScanStatus.COMPLETE
        assert report.verdict is verdict


@pytest.mark.parametrize(
    "key", [b"F1.5\n", b")", b"K\x01\x85", b"C\x06extend", b"C\x01\xff", b"cbuiltins\nstr.lower\nVLABEL\n\x85R"]
)
def test_known_non_method_keys_leave_userlist_extend_alone(key: bytes) -> None:
    report = scan_bytes(b"\x80\x04ccollections\nUserList\n)R}" + key + b"Nsb(K\x01e.")
    assert report.status is ScanStatus.COMPLETE
    assert report.verdict is SafetyVerdict.CLEAN


def test_computed_selection_preserves_dispatch_evidence() -> None:
    owner = b"}Vk\n" + _INSTANCE + _state(b"eval") + b"bs"
    key = b"cbuiltins\nstr.strip\nVk \n\x85R"
    prefix = b"\x80\x04cbuiltins\ndict.get\n" + owner + key + b"\x86R"
    assert scan_bytes(prefix + b".").verdict is SafetyVerdict.CLEAN
    report = scan_bytes(prefix + _APPEND + b".")
    assert report.status is ScanStatus.COMPLETE
    assert any(f.rule_code == "DANGEROUS_CALL" for f in report.findings)


def test_repeated_build_calls_computed_slot_setstate() -> None:
    method = b"cbuiltins\nstr.join\nV\nV__set\nVstate__\n\x86\x86R"
    state = _state(b"eval").replace(b"Vappend\n", method)
    pair = b"cbuiltins\ndict.popitem\n}N" + state + b"s\x85R"
    report = scan_bytes(b"\x80\x04" + _INSTANCE + pair + b"bV6*7\nb.")
    assert report.verdict is SafetyVerdict.MALICIOUS


@pytest.mark.parametrize("write", [b"ccollections\nChainMap.update\n", b"coperator\nior\n", b"s", b"u"])
@pytest.mark.parametrize("via", ["direct", "reinsert", "retarget", "list-map", "list-wrapper", "new-child", "init"])
def test_later_pop_does_not_remove_an_earlier_callback(write: bytes, via: str) -> None:
    # The wrapper adds x last. Popping x leaves the computed __add__ intact.
    key = b"cbuiltins\nstr.join\nV\nV__ad\nVd__\n\x86\x86Rq\x000"
    state = b"}h\x00cpathlib\nPath.read_text\nsq\x010"
    if via == "reinsert":
        state = b"}Vx\nNs" + state[1:] + b"cbuiltins\ndict.__delitem__\nh\x01Vx\n\x86R0"
    wrapper = b"ccollections\nChainMap\nh\x01\x85R"
    if via == "retarget":
        wrapper = b"ccollections\nChainMap\n)R}Vmaps\n]h\x01asb"
    if via == "list-map":
        wrapper = b"ccollections\nChainMap\ncoperator\ngetitem\n]h\x01aK\x00\x86R\x85R"
    if via == "list-wrapper":
        wrapper = b"coperator\ngetitem\n]" + wrapper + b"aK\x00\x86R"
    if via == "new-child":
        wrapper = b"ccollections\nChainMap.new_child\nccollections\nChainMap\n)Rh\x01\x86R"
    if via == "init":
        wrapper = b"ccollections\nChainMap.__init__\nccollections\nChainMap\n)Rq\x02h\x01\x86R0h\x02"
    if write in (b"s", b"u"):
        update = wrapper + (b"(" if write == b"u" else b"") + b"Vx\nN" + write + b"0"
    else:
        update = write + wrapper + b"}Vx\nNs\x86R0"
    pop = b"cbuiltins\ndict.popitem\nh\x01\x85R0"
    cls = b"cbuiltins\ntype\nVK\ncpathlib\nPosixPath\n\x85h\x01\x87RVmarker.txt\n\x85R"
    report = scan_bytes(b"\x80\x04" + key + state + update + pop + b"coperator\nadd\n" + cls + b"N\x86R.")
    assert report.status is ScanStatus.COMPLETE
    assert [f.rule_code for f in report.findings] == ["DYNAMIC_TYPE_CALLABLE_ATTRIBUTE"]


@pytest.mark.parametrize("remove", [b"dict.popitem", b"dict.popitem.__call__", b"dict.clear", b"dict.pop"])
def test_overwriting_old_key_preserves_order_before_pop(remove: bytes) -> None:
    # x stays first. The override of append is removed before the second BUILD.
    for name, verdict in [(b"eval", SafetyVerdict.MALICIOUS), (b"len", SafetyVerdict.CLEAN)]:
        instance = _INSTANCE + _state(name) + b"b"
        override = _state(b"len" if name == b"eval" else b"eval")
        body = b"}Vx\nNs" + override[1:] + b"Vx\nK\x01sq\x000cbuiltins\n" + remove + b"\nh\x00"
        body += (b"Vappend\n\x86" if remove == b"dict.pop" else b"\x85") + b"R0h\x00b"
        report = scan_bytes(b"\x80\x04" + instance + body + _APPEND + b".")
        assert report.status is ScanStatus.COMPLETE
        assert report.verdict is verdict


def test_chainmap_union_preserves_receiver() -> None:
    for name, verdict in [(b"eval", SafetyVerdict.MALICIOUS), (b"len", SafetyVerdict.CLEAN)]:
        instance = b"ccollections\nChainMap\n)R" + _state(name) + b"b"
        report = scan_bytes(b"\x80\x04coperator\nior\n" + instance + b"}\x86R" + _APPEND + b".")
        assert report.status is ScanStatus.COMPLETE
        assert report.verdict is verdict


@pytest.mark.parametrize("after", [False, True])
def test_slot_dict_replacement_follows_assignment_order(after: bool) -> None:
    attr = b"cbuiltins\nstr.join\nV\nV__di\nVct__\n\x86\x86R"
    for name, verdict in [(b"eval", SafetyVerdict.MALICIOUS), (b"len", SafetyVerdict.CLEAN)]:
        previous = _state(b"len" if name == b"eval" else b"eval")
        slot = b"}" + attr + previous + b"s" + _state(name)[1:] if after else previous + attr + _state(name) + b"s"
        report = scan_bytes(b"\x80\x04ccollections\nChainMap\n)R" + previous + slot + b"\x86b" + _APPEND + b".")
        assert report.status is ScanStatus.COMPLETE
        assert report.verdict is verdict


def test_list_selection_does_not_certify_unknown_receiver_safe() -> None:
    for name in (b"eval", b"len"):
        receiver = b"\x80\x04coperator\ngetitem\n]" + _INSTANCE + _state(name) + b"baK\x00\x86R"
        assert scan_bytes(receiver + b".").verdict is SafetyVerdict.CLEAN
        report = scan_bytes(receiver + _APPEND + b".")
        if name == b"len":
            assert report.verdict is SafetyVerdict.CLEAN
        else:
            assert report.verdict is SafetyVerdict.MALICIOUS
            assert report.status is ScanStatus.COMPLETE


@pytest.mark.parametrize("via", ["list", "before-build", "pop", "namespace", "copy"])
def test_selection_uses_the_current_receiver_state(via: str) -> None:
    for name, verdict in [(b"eval", SafetyVerdict.MALICIOUS), (b"len", SafetyVerdict.CLEAN)]:
        initial = b"len" if name == b"eval" else b"eval"
        select = b"coperator\ngetitem\n"
        if via == "list":
            obj = select + b"(" + _INSTANCE + _state(name) + b"blK\x00\x86R"
        elif via == "before-build":
            obj = b"]" + _INSTANCE + b"q\x00aq\x010h\x00" + _state(name) + b"b0" + select + b"h\x01K\x00\x86R"
        elif via == "pop":
            obj = b"cbuiltins\ndict.pop\n}Vk\n" + _INSTANCE + _state(name) + b"bsVk\n\x86R"
        else:
            namespace = b"cbuiltins\nobject.__getstate__\nh\x00\x85R"
            if via == "copy":
                namespace = b"cbuiltins\ndict.copy\n" + namespace + b"\x85R"
                name, initial = initial, name
            obj = _INSTANCE + _state(initial) + b"bq\x00" + namespace + _state(name)[1:] + b"0"
        report = scan_bytes(b"\x80\x04" + obj + _APPEND + b".")
        assert report.status is ScanStatus.COMPLETE
        assert report.verdict is verdict


def test_unrelated_list_is_not_affected_by_installed_methods() -> None:
    report = scan_bytes(b"\x80\x04" + _INSTANCE + _state(b"eval") + b"b0]K\x01a.")
    assert report.status is ScanStatus.COMPLETE
    assert report.verdict is SafetyVerdict.CLEAN


@pytest.mark.parametrize("dangerous", [False, True])
def test_partial_restores_live_instance_namespace(dangerous: bool) -> None:
    make = b"cfunctools\npartial\ncbuiltins\nint\n\x85R"
    initial, current = (b"len", b"eval") if dangerous else (b"eval", b"len")
    state = b"(cbuiltins\nint\n)}" + _state(initial) + b"q\x00tb"
    change = b"h\x00" + _state(current)[1:] + b"0"
    report = scan_bytes(b"\x80\x04" + make + state + change + _APPEND + b".", enrich_call_graph=False)
    assert report.status is ScanStatus.COMPLETE
    # A partial retains its independent warning even when the callback is inert.
    assert report.verdict is (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.SUSPICIOUS)
    assert any(
        c["opcode"] == "APPEND" and c["name"] == current.decode() for c in report.metadata["callable_invocations"]
    )


def test_shared_constructor_keeps_instance_state_separate_from_global_position() -> None:
    first = b"\x80\x04ctypes\nSimpleNamespace\nq\x00)R" + _state(b"eval") + b"bq\x010"
    second = b"h\x00)R" + _state(b"len") + b"b"
    for select, verdict in ((b"", SafetyVerdict.CLEAN), (b"0h\x01", SafetyVerdict.MALICIOUS)):
        report = scan_bytes(first + second + select + _APPEND + b".")
        assert report.verdict is verdict
        invocations = report.metadata["callable_invocations"]
        positions = {item["global_position"] for item in invocations if item["name"] == "SimpleNamespace"}
        assert positions == {2}
