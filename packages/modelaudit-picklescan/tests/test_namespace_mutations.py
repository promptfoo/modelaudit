"""Scan namespace write attempts without deserializing the fixtures."""

import pytest

from modelaudit_picklescan import SafetyVerdict, ScanStatus, scan_bytes

_NS = b"cbuiltins\n__getstate__\n)R"
_CHAIN = b"ccollections\nChainMap\n"
_LOOKUP = b"cbuiltins\ndict.get\n" + _NS + b"Veval\n\x86R"
_ENTRY = b"Vascii\n" + _LOOKUP
_UPDATE = b"}" + _ENTRY + b"s"
_USE = b"0cbuiltins\nascii\nV6*7\n\x85R"


def _check(body: bytes, live: bool) -> None:
    report = scan_bytes(b"\x80\x04" + body + b".", enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == (SafetyVerdict.MALICIOUS if live else SafetyVerdict.CLEAN)
    if live:
        assert any(
            f.rule_code == "DANGEROUS_CALL" and f.details.get("mutation_target") == "builtins.__dict__"
            for f in report.findings
        )


@pytest.mark.parametrize("live", [True, False])
@pytest.mark.parametrize(
    "fn",
    [
        b"cbuiltins\ndict.__setitem__\n",
        b"ccollections\nCounter.__setitem__\n",
        b"ccollections\ndefaultdict.__setitem__.__call__\n",
        b"c_operator\nsetitem\n",
    ],
)
def test_namespace_setter(fn: bytes, live: bool) -> None:
    receiver = _NS if live else b"}"
    _check(fn + receiver + _ENTRY + b"\x87R" + _USE, live)


@pytest.mark.parametrize("live", [True, False])
@pytest.mark.parametrize(
    "fn", [b"ccollections\nChainMap.update\n", b"ccollections\nChainMap.__ior__\n", b"coperator\nior\n"]
)
def test_only_first_map_is_written(fn: bytes, live: bool) -> None:
    pair = _NS + b"}" if live else b"}" + _NS
    nested = _CHAIN + _CHAIN + pair + b"\x86R\x85Rq\x000h\x00"
    _check(fn + nested + _UPDATE + b"\x86R" + _USE, live)


@pytest.mark.parametrize(
    "wrapper", [_NS, _CHAIN + _NS + b"\x85R", b"(" + _CHAIN + _NS + b"o", b"(" + _NS + b"icollections\nChainMap\n"]
)
@pytest.mark.parametrize("write", [_ENTRY + b"s", b"(" + _ENTRY + b"u"])
def test_item_opcodes(wrapper: bytes, write: bytes) -> None:
    _check(wrapper + write + _USE, True)


@pytest.mark.parametrize(
    "body",
    [
        b"coperator\niadd\ncmath\npi\nK\x01\x86R",
        b"cbuiltins\ndict.get\n" + _NS + b"Vlen\n\x86R",
        b"ccollections\nCounter.__setitem__\ncbuiltins\ndict\n" + _NS + b"\x85R" + _ENTRY + b"\x87R",
        b"N200ccollections\nChainMap.update\n" + _CHAIN + _NS + b"\x85R}\x86R",
        b"cbuiltins\ndict.setdefault\n" + _NS + _ENTRY + b"\x87R",
        _NS + b"(u",
    ],
)
def test_no_namespace_write(body: bytes) -> None:
    _check(body, False)


def test_empty_union_returns_a_live_alias() -> None:
    merged = b"coperator\nior\n" + _CHAIN + _NS + b"\x85R}\x86R"
    _check(merged, False)
    _check(merged + _ENTRY + b"s" + _USE, True)


def test_new_name_can_be_installed_with_setdefault() -> None:
    _check(b"cbuiltins\ndict.setdefault\n" + _NS + b"Vnew_name\n" + _LOOKUP + b"\x87R", True)


@pytest.mark.parametrize("live", [False, True])
def test_reinitializing_nested_first_map_updates_memo_aliases(live: bool) -> None:
    # Rebinding the inner ChainMap alone does not write to its old or new maps.
    old, new = (b"}", _NS) if live else (_NS, b"}")
    before = _CHAIN + _CHAIN + old + b"\x85Rq\x00\x85Rq\x010"
    reinit = b"ccollections\nChainMap.__init__\nh\x00" + new + b"\x86R"
    _check(before + reinit, False)
    _check(before + reinit + b"0h\x01" + _ENTRY + b"s" + _USE, live)


def test_reused_constructor_has_distinct_receivers() -> None:
    setup = _CHAIN + b"q\x00" + _NS + b"\x85Rq\x010h\x00}\x85Rq\x020"
    _check(setup + b"h\x01" + _ENTRY + b"s" + _USE, True)
    _check(setup + b"h\x02" + _ENTRY + b"s" + _USE, False)


def test_empty_merge_source_changed_through_an_alias() -> None:
    prepared = b"ccollections\nChainMap.update\n" + _CHAIN + _NS + b"\x85R}q\x00\x86"
    _check(prepared + b"h\x00" + _ENTRY + b"s0R" + _USE, True)


@pytest.mark.parametrize("live", [False, True])
def test_inherited_updates_and_new_child(live: bool) -> None:
    ns = _NS if live else b"}"
    _check(b"ccollections\nChainMap.update\n" + ns + _UPDATE + b"\x86R", live)
    _check(b"ccollections\nUserDict.update\n" + _CHAIN + ns + b"\x85R" + _UPDATE + b"\x86R", live)
    child = b"ccollections\nChainMap.new_child\n" + _CHAIN + b")R" + ns + b"\x86R"
    _check(child + _ENTRY + b"s", live)


@pytest.mark.parametrize("live", [True, False])
def test_dict_lookup_returns_receiver(live: bool) -> None:
    ns = _NS if live else b"}"
    for params in (b"}Vmissing\n" + ns + b"\x87", b"}Vx\n" + ns + b"sVx\n\x86"):
        _check(b"cbuiltins\ndict.get\n" + params + b"R" + _ENTRY + b"s" + _USE, live)
    # The key is present, so a live default is not returned.
    _check(b"cbuiltins\ndict.get\n}Vx\n}sVx\n" + _NS + b"\x87R" + _ENTRY + b"s", False)


def test_descriptor_owners() -> None:
    alias = b"cbuiltins\nobject.__getstate__\ncbuiltins\nlen.__self__\n\x85R"
    for owner in (b"Counter.__base__", b"Counter.items.__objclass__", b"OrderedDict.get.__objclass__"):
        _check(b"ccollections\n" + owner + b".__setitem__\n" + alias + _ENTRY + b"\x87R", True)


def test_noop_update_sources() -> None:
    merge = b"ccollections\nChainMap.update\n" + _CHAIN + _NS + b"\x85R"
    for empty in (b")", b"(d", b"]"):
        _check(merge + empty + b"\x86R", False)
    _check(b"}q\x020" + merge + b"h\x02\x86R", False)
    _check(b"cbuiltins\ndict.update\n" + _NS + b"\x85R", False)
    _check(merge + b"}\x86\x94R", False)
    for name in (b"sorted", b"pow", b"zip", b"round"):
        _check(b"cbuiltins\ndict.setdefault\n" + _NS + b"V" + name + b"\nN\x87R", False)


@pytest.mark.parametrize("live", [True, False])
def test_build_replaces_first_map_for_memo_aliases(live: bool) -> None:
    old, new = (b"}", _NS) if live else (_NS, b"}")
    for obj in (_CHAIN + old + b"\x85R", _CHAIN + b")\x81"):
        built = obj + b"q\x00}Vmaps\n]" + new + b"asb0"
        _check(built + b"h\x00" + _ENTRY + b"s", live)


def test_build_on_builtins_module() -> None:
    module = b"cbuiltins\nlen.__self__\n"
    _check(module + b"}b", False)
    _check(module + _UPDATE + b"b" + _USE, True)


@pytest.mark.parametrize("live", [False, True])
def test_inherited_writes_update_private_aliases(live: bool) -> None:
    dest = _NS if live else b"}"
    put = b"ccollections\nCounter.get.__objclass__.get.__objclass__.__setitem__\nh\x00Vx\n" + dest + b"\x87R"
    merge = b"ccollections\nChainMap.__base__.update\n" + _CHAIN + b"h\x00\x85R}Vx\n" + dest + b"s\x86R"
    for update in (put, merge):
        _check(b"}q\x000" + update + b"0cbuiltins\ndict.get\nh\x00Vx\n\x86R" + _ENTRY + b"s", live)


@pytest.mark.parametrize("live", [False, True])
def test_alias_keys_deletion_and_list_selection(live: bool) -> None:
    target, other = (_NS, b"}") if live else (b"}", _NS)
    deleted = b"}Vx\n" + other + b"sq\x000cbuiltins\ndict.pop\nh\x00Vx\n\x86R0"
    for alias in (
        deleted + b"cbuiltins\ndict.get\nh\x00Vx\n" + target + b"\x87R",
        b"cbuiltins\ndict.get\n}K\x01" + target + b"sV1\n" + other + b"sK\x01\x86R",
        b"coperator\ngetitem\n](" + other + target + b"eK\x01\x86R",
    ):
        _check(alias + _ENTRY + b"s", live)


def test_forwarded_overwrite_preserves_popitem_order() -> None:
    setup = b"}Vold\nNsVlast\n" + _NS + b"sq\x000"
    update = b"ccollections\nChainMap.update\n" + _CHAIN + b"h\x00\x85R}Vold\nNs\x86R0"
    pick = b"coperator\ngetitem\ncbuiltins\ndict.popitem\nh\x00\x85RK\x01\x86R"
    _check(setup + update + pick + _ENTRY + b"s", True)


def test_registry_preserves_popitem_finding() -> None:
    table = b"ccopyreg\ndispatch_table\n"
    merge = b"ccollections\nChainMap.update\n" + _CHAIN + table + b"\x85R}Vx\nNs\x86R0"
    report = scan_bytes(b"\x80\x04" + merge + b"cbuiltins\ndict.popitem\n" + table + b"\x85R.", enrich_call_graph=False)
    assert any(f.rule_code == "DANGEROUS_CALL" and "dict.popitem" in f.message for f in report.findings)


@pytest.mark.parametrize("live", [True, False])
def test_second_memo_slot_is_not_an_independent_copy(live: bool) -> None:
    setup = b"}q\x00q\x010h\x01Vx\n" + (_NS if live else b"}") + b"s0"
    _check(setup + b"cbuiltins\ndict.get\nh\x00Vx\n\x86R" + _ENTRY + b"s", live)


@pytest.mark.parametrize("live", [True, False])
def test_wrapped_lookup_prefers_first_matching_key(live: bool) -> None:
    pair = (_NS, b"}") if live else (b"}", _NS)
    maps = b"}Vx\n" + pair[0] + b"s}Vx\n" + pair[1] + b"s"
    for lookup in (b"ccollections\nChainMap.get\n", b"coperator\ngetitem\n"):
        _check(lookup + _CHAIN + maps + b"\x86RVx\n\x86R" + _ENTRY + b"s", live)


@pytest.mark.parametrize("live", [True, False])
def test_mixin_popitem_selects_first_dict_selects_last(live: bool) -> None:
    pair = (_NS, b"}") if live else (b"}", _NS)
    source = b"}Vfirst\n" + pair[0] + b"sVlast\n" + pair[1] + b"s"
    for pop, first in ((b"ccollections\nChainMap.__base__.popitem\n", True), (b"cbuiltins\ndict.popitem\n", False)):
        selector = b"coperator\ngetitem\n" + pop + source + b"\x85RK\x01\x86R"
        _check(selector + _ENTRY + b"s", first == live)


@pytest.mark.parametrize("fn", [b"ccollections\nChainMap.update\n", b"coperator\nior\n"])
def test_wrapped_update_keeps_dynamic_type_evidence_after_popitem(fn: bytes) -> None:
    start = b"}V__del__\ncpathlib\nPath.touch\nsq\x000"
    via_wrapper = b"ccollections\nChainMap.get\n" + _CHAIN + b"}Vx\nh\x00s\x85RVx\n\x86R"
    update = fn + _CHAIN + via_wrapper + b"\x85R}Vlast\nNs\x86R0"
    remove = b"cbuiltins\ndict.popitem\nh\x00\x85R0"
    cls = b"cbuiltins\ntype\nVK\ncpathlib\nPosixPath\n\x85h\x00\x87R"
    report = scan_bytes(b"\x80\x04" + start + update + remove + cls + b".", enrich_call_graph=False)
    assert any(f.rule_code == "DYNAMIC_TYPE_CALLABLE_ATTRIBUTE" for f in report.findings)


@pytest.mark.parametrize("live", [False, True])
def test_descriptor_copy_and_restored_backing_dict(live: bool) -> None:
    ns = _NS if live else b"}"
    _check(b"ccollections\nUserDict\n)R}Vdata\n" + ns + b"sb" + _ENTRY + b"s", live)
    _check(b"cbuiltins\ndict.get\ncbuiltins\ndict.copy\n}Vx\n" + ns + b"s\x85RVx\n\x86R" + _ENTRY + b"s", live)
    _check(b"cbuiltins\ndict.__setitem__.__get__\n" + ns + b"\x85R" + _ENTRY + b"\x86R", live)


def test_passive_list_aliases_and_noops() -> None:
    for item in (b"K\x01", b"}q\x02"):
        _check(b"]" + item + b"aq\x000cbuiltins\nlist.reverse\nh\x00\x85R0coperator\ngetitem\nh\x00K\x00\x86R", False)
    _check(b"ccollections\nChainMap.update\n" + _CHAIN + _NS + b"\x85Rcbuiltins\ndict\n)R\x86R", False)
    _check(b"cbuiltins\ndict.setdefault\n" + _NS + b"VValueError\nN\x87R", False)


@pytest.mark.parametrize("live", [False, True])
def test_bound_chainmap_write_retains_its_receiver(live: bool) -> None:
    target = _NS if live else b"}"
    bound = b"ccollections\nChainMap.__setitem__.__get__\n" + _CHAIN + target + b"\x85R\x85R"
    _check(bound + _ENTRY + b"\x86R", live)


@pytest.mark.parametrize("live", [False, True])
def test_live_instance_dict_replaces_first_map(live: bool) -> None:
    old, new = (b"}", _NS) if live else (_NS, b"}")
    obj = _CHAIN + old + b"\x85Rq\x000"
    state = b"cbuiltins\nobject.__getstate__\nh\x00\x85R"
    for write in (
        state + b"Vmaps\n]" + new + b"as",
        b"cbuiltins\ndict.get\n" + state + b"Vmaps\n\x86RK\x00" + new + b"s",
    ):
        _check(obj + write + b"0h\x00" + _ENTRY + b"s", live)


@pytest.mark.parametrize("live", [False, True])
@pytest.mark.parametrize("installed", [False, True])
def test_reverse_preserves_receiver_for_later_write(live: bool, installed: bool) -> None:
    start = b"](}" + (_NS if live else b"}") + b"eq\x000"
    reverse = (
        b"ctypes\nSimpleNamespace\n)R}Vappend\ncbuiltins\nlist.reverse\nsbh\x00a0"
        if installed
        else b"ccollections.abc\nMutableSequence.reverse\nh\x00\x85R0"
    )
    select = b"coperator\ngetitem\nh\x00K\x00\x86R"
    _check(start + reverse + b"ccollections\nCounter.__setitem__\n" + select + _ENTRY + b"\x87R" + _USE, live)


@pytest.mark.parametrize("call", [False, True])
def test_heap_callback_updates_memoized_dictionary(call: bool) -> None:
    start = b"}Vx\ncbuiltins\nstr\nsq\x000"
    callback = b"cheapq\nnlargest\nK\x01h\x00\x85cbuiltins\ndict.clear\n\x87R0"
    default = b"cpathlib\nPath.read_text\n" if call else b"cbuiltins\nstr\n"
    target = b"cbuiltins\ndict.setdefault\nh\x00Vx\n" + default + b"\x87R"
    invoke = b"cpathlib\nPath\nVmarker.txt\n\x85R\x85R"
    report = scan_bytes(b"\x80\x04" + start + callback + target + invoke + b".", enrich_call_graph=False)
    assert report.verdict == (SafetyVerdict.MALICIOUS if call else SafetyVerdict.CLEAN)


def test_sys_maxsize_addition_preserves_global_policy_without_a_write() -> None:
    report = scan_bytes(b"\x80\x04coperator\niadd\ncsys\nmaxsize\nK\x01\x86R.", enrich_call_graph=False)
    assert any(f.rule_code == "DANGEROUS_GLOBAL" for f in report.findings)
    assert not any(f.rule_code == "DANGEROUS_CALL" for f in report.findings)


@pytest.mark.parametrize("receiver", [b"cdatetime\nMINYEAR\n", b"cdecimal\nMAX_PREC\n"])
def test_addition_on_numeric_constant_is_not_a_namespace_write(receiver: bytes) -> None:
    _check(b"coperator\niadd\n" + receiver + b"K\x01\x86R", False)


@pytest.mark.parametrize("reader", [False, True])
@pytest.mark.parametrize(
    "index",
    [b"cbuiltins\nFalse\n", b"Vbuiltins\nVFalse\n\x93", b"cbuiltins\nint\nV0\n\x85R", b"coperator\nindex\nK\x00\x85R"],
)
def test_known_scalar_index_keeps_callable(reader: bool, index: bytes) -> None:
    item = b"cpathlib\nPath.read_text\n" if reader else b"cbuiltins\nstr\n"
    call = b"coperator\ngetitem\n" + item + b"\x85" + index + b"\x86Rcpathlib\nPath\nVmarker.txt\n\x85R\x85R"
    report = scan_bytes(b"\x80\x04" + call + b".", enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == (SafetyVerdict.MALICIOUS if reader else SafetyVerdict.CLEAN)
