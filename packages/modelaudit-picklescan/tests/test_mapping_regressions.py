"""Scan synthetic pickle streams without loading them."""

import pytest

from modelaudit_picklescan import SafetyVerdict, ScanStatus, scan_bytes


def _text(value: bytes) -> bytes:
    return b"\x8c" + bytes([len(value)]) + value


def _hook(left: bytes, right: bytes) -> bytes:
    return b"cbuiltins\nstr.join\n" + _text(b"") + _text(left) + _text(right) + b"\x86\x86R"


_KEY = _hook(b"__set", b"item__")
_WRITER = b"cpathlib\nPath.write_text\n"
_DEFAULT = b"cbuiltins\ndict.setdefault\nh\x00" + _KEY + _WRITER + b"\x87R0"


def _check(prefix: bytes, slot: int = 0, *, present: bool = True, reader: bool = False) -> None:
    namespace = b"cbuiltins\ntype\n" + _text(b"K") + b"cpathlib\nPosixPath\n\x85h" + bytes([slot]) + b"\x87R"
    instance = namespace + _text(b"marker.txt") + b"\x85R"
    use = b"coperator\nadd\n" + instance + _text(b"UTF-8") + b"\x86R" if reader else instance + _text(b"value") + b"Ns"
    report = scan_bytes(b"\x80\x04" + prefix + use + b".")
    assert report.status == ScanStatus.COMPLETE, report.notices
    bindings = [
        (finding.details.get("attribute_name"), finding.details.get("callable_import_reference"))
        for finding in report.findings
        if finding.rule_code == "DYNAMIC_TYPE_CALLABLE_ATTRIBUTE"
    ]
    expected = ("__add__", "pathlib.Path.read_text") if reader else ("__setitem__", "pathlib.Path.write_text")
    assert bindings == ([expected] if present else [])
    if present:
        assert report.verdict == SafetyVerdict.SUSPICIOUS


@pytest.mark.parametrize("slot", [0, 1])
def test_multiple_memo_slots(slot: int) -> None:
    _check(b"}q\x00q\x01" + _KEY + _WRITER + b"s0", slot)


def test_rebinding_slot_after_dup_and_memoize() -> None:
    prefix = b"}2\x940\x940}q\x000h\x01" + _KEY + _WRITER + b"s0"
    _check(prefix, 1)
    _check(prefix, 0, present=False)


def test_reference_in_tuple_survives_slot_replacement() -> None:
    prefix = b"}q\x00q\x01\x85q\x020Nq\x000h\x01" + _KEY + _WRITER + b"s0"
    prefix += b"coperator\ngetitem\nh\x02K\x00\x86Rq\x030"
    _check(prefix, 3)


def test_tuple_memoized_before_its_dictionary() -> None:
    get_dict = b"coperator\ngetitem\nh\x00K\x00\x86R"
    prefix = b"}\x85q\x000" + get_dict + _KEY + _WRITER + b"s0"
    _check(prefix + get_dict + b"q\x010", 1)


@pytest.mark.parametrize(
    "removal",
    [
        b"cbuiltins\ndict.clear\nh\x01\x85",
        b"cbuiltins\ndict.popitem\nh\x01\x85",
        b"cbuiltins\ndict.pop\nh\x01" + _KEY + b"N\x87",
        b"cbuiltins\ndict.__delitem__\nh\x01" + _KEY + b"\x86",
        b"c_operator\ndelitem\nh\x01" + _KEY + b"\x86",
    ],
)
def test_removal_before_setdefault(removal: bytes) -> None:
    # Overwriting x must leave the hook last in insertion order.
    prefix = b"}Vx\nNs" + _KEY + b"NsVx\nNsq\x00q\x010"
    _check(prefix + removal + b"R0" + _DEFAULT)
    _check(prefix + _DEFAULT, present=False)


@pytest.mark.parametrize("key", [b"C\x0b__setitem__", b"C\x01\xff"])
def test_distinct_bytes_key(key: bytes) -> None:
    prefix = b"}" + _KEY + _WRITER + b"s" + key + b"Nsq\x000"
    _check(prefix + b"cbuiltins\ndict.pop\nh\x00" + key + b"\x86R0")
    _check(prefix + b"cbuiltins\ndict.pop\nh\x00" + _KEY + b"\x86R0", present=False)


def test_dict_update_and_copy_keep_key_types() -> None:
    prefix = b"}(" + _KEY + _WRITER + b"uq\x000"
    prefix += b"cbuiltins\ndict.update\nh\x00(C\x0b__setitem__Nd\x86R0"
    prefix += b"cbuiltins\ndict\nh\x00\x85Rq\x010cbuiltins\ndict.clear\nh\x00\x85R0"
    _check(prefix, 1)
    _check(prefix, present=False)


@pytest.mark.parametrize("allocation", [b"\x81", b"}\x92", b"R"])
def test_dict_allocation_versus_initialization(allocation: bytes) -> None:
    prefix = _hook(b"__ad", b"d__") + b"q\x000cbuiltins\ndict\n}h\x00Ns\x85" + allocation + b"q\x010"
    prefix += b"cbuiltins\ndict.setdefault\nh\x01h\x00cpathlib\nPath.read_text\n\x87R0"
    _check(prefix, 1, reader=True, present=allocation != b"R")


@pytest.mark.parametrize(
    "alias",
    [
        b"cbuiltins\ndict.__ior__\nh\x00}\x86R",
        b"coperator\nior\nh\x00}\x86R",
        b"coperator\ngetitem\nh\x01Vx\n\x86R",
        b"cbuiltins\ndict.get\nh\x01Vx\n\x86R",
        b"cbuiltins\ndict.setdefault\nh\x01Vx\n}\x87R",
        b"cbuiltins\ndict.pop\nh\x01Vx\n\x86R",
        b"cbuiltins\ndict.pop\nh\x01Vy\nh\x00\x87R",
    ],
)
def test_returned_alias_and_pop_order(alias: bytes) -> None:
    prefix = b"}q\x000}Vx\nh\x00sq\x010" + alias + b"q\x020"
    _check(prefix + b"h\x02" + _KEY + _WRITER + b"s0")
    prefix += b"h\x00" + _KEY + _WRITER + b"s0"
    pop = b"cbuiltins\ndict.popitem\nh\x00\x85R0"
    _check(prefix + b"h\x02Vy\nNs0" + pop)
    _check(prefix + pop, present=False)


def test_default_and_shallow_copy_share_nested_dictionary() -> None:
    prefix = b"}q\x000cbuiltins\ndict.setdefault\nh\x00Vx\n}\x87Rq\x010"
    prefix += b"cbuiltins\ndict.copy\nh\x00\x85Rq\x020cbuiltins\ndict.clear\nh\x00\x85R0"
    prefix += b"cbuiltins\ndict.__getitem__\nh\x02Vx\n\x86R" + _KEY + _WRITER + b"s0"
    _check(prefix, 1)
    _check(prefix, present=False)


def test_popitem_returns_original_key_and_callable() -> None:
    prefix = b"}" + _KEY + _WRITER + b"sq\x000cbuiltins\ndict.popitem\nh\x00\x85Rq\x010"
    item = b"coperator\ngetitem\nh\x01K"
    _check(prefix + b"h\x00" + item + b"\x00\x86R" + item + b"\x01\x86Rs0")


_FACTORY = b"ccollections\ndefaultdict\ncbuiltins\nhelp\n\x85R"


def _factory_check(payload: bytes, *, called: bool, opaque: bool = False) -> None:
    report = scan_bytes(b"\x80\x04" + payload + b".")
    assert report.status == (ScanStatus.INCONCLUSIVE if opaque else ScanStatus.COMPLETE), report.notices
    if opaque:
        assert any(n.code == "unresolved_mapping" for n in report.notices)
    assert report.verdict == (SafetyVerdict.MALICIOUS if called else SafetyVerdict.CLEAN)
    assert (
        any(
            (i["module"], i["name"], i["positional_arg_count"]) == ("builtins", "help", 0)
            for i in report.metadata["callable_invocations"]
        )
        == called
    )


def test_reinsert_popped_factory() -> None:
    prefix = b"}Vx\n" + _FACTORY + b"sq\x000"
    pop = b"cbuiltins\ndict.pop\nh\x00Vx\n\x86R"
    lookup = b"cbuiltins\nstr.format\nV{0[x][missing]}\nh\x00\x86R"
    _factory_check(prefix + b"cbuiltins\ndict.setdefault\nh\x00Vx\n" + pop + b"\x87R0" + lookup, called=True)
    _factory_check(prefix + pop + b"0" + lookup, called=False)


def test_opaque_deletion_cannot_hide_chainmap_fallback() -> None:
    prefix = b"}K\x01Nsq\x000"
    lookup = b"coperator\ngetitem\nccollections\nChainMap\nh\x00" + _FACTORY + b"\x86RK\x01\x86R"
    _factory_check(prefix + lookup, called=False)
    for key in (b"K\x01", b"F1.0\n"):
        _factory_check(
            prefix + b"cbuiltins\ndict.pop\nh\x00" + key + b"\x86R0" + lookup, called=True, opaque=key.startswith(b"F")
        )


def test_dictionary_memo_budget() -> None:
    key = b"X" + (4096).to_bytes(4, "little") + b"x" * 4096 + b"q\x000"
    for body in (key + b"}h\x00Nsq\x010" * 1026 + b"N", b"]" + b"}\x94a" * 32769):
        report = scan_bytes(b"\x80\x04" + body + b".")
        assert report.status == ScanStatus.COMPLETE, report.notices
        assert report.verdict == SafetyVerdict.CLEAN


@pytest.mark.parametrize("wrapper", [b"ccollections\nChainMap\n", b"ctypes\nMappingProxyType\n"])
def test_wrapper_observes_later_insertion(wrapper: bytes) -> None:
    prefix = b"}q\x000}q\x010" + wrapper + b"h\x01\x85Rq\x020h\x01Vx\nh\x00s0"
    _check(prefix + b"coperator\ngetitem\nh\x02Vx\n\x86R" + _KEY + _WRITER + b"s0")


def test_collection_keeps_live_alias_and_releases_cycles() -> None:
    key = b"X" + (4096).to_bytes(4, "little") + b"x" * 4096 + b"q\x020"
    prefix = b"}q\x00q\x010" + key + b"}q\x00h\x02h\x00s0" * 1026
    _check(prefix + b"h\x01" + _KEY + _WRITER + b"s0", 1)


def test_legacy_obj_in_place_update_from_pairs() -> None:
    prefix = b"}q\x000(coperator\nior\nh\x00" + _KEY + _WRITER + b"\x86\x85oq\x010"
    _check(prefix, 1)


@pytest.mark.parametrize("count", [1, 17])
def test_pair_iterable_preserves_regex_scanner_callback(count: int) -> None:
    rules = b"(" + b"Vx\ncbuiltins\nhelp\n\x86" * count + b"t"
    scanner = b"cre\nScanner\n" + rules + b"\x85R"
    report = scan_bytes(b"\x80\x04cre\nScanner.scan\n" + scanner + b"Vx\n\x86R.")
    assert report.status == (ScanStatus.INCONCLUSIVE if count > 16 else ScanStatus.COMPLETE), report.notices
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(
        (i["module"], i["name"], i["positional_arg_count"]) == ("builtins", "help", 2)
        for i in report.metadata["callable_invocations"]
    )


def test_reinsert_popped_hook() -> None:
    prefix = b"}" + _KEY + _WRITER + b"sq\x000"
    pop = b"cbuiltins\ndict.pop\nh\x00" + _KEY + b"\x86R"
    _check(prefix + b"cbuiltins\ndict.setdefault\nh\x00" + _KEY + pop + b"\x87R0")
    _check(prefix + pop + b"0", present=False)


def test_popitem_with_unknown_order_is_inconclusive() -> None:
    report = scan_bytes(b"\x80\x04}Vx\nNsF1.5\nNsq\x000cbuiltins\ndict.popitem\nh\x00\x85R.")
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.UNKNOWN
    assert any(n.code == "unresolved_mapping" and n.details.get("analysis_incomplete") for n in report.notices)


@pytest.mark.parametrize(
    "alias",
    [
        b"h\x00",
        b"ccollections\nChainMap\nh\x00\x85R",
        b"cbuiltins\ntuple.__getitem__\nh\x00\x85K\x00\x86R",
        pytest.param(b"coperator\ngetitem\n]h\x00aK\x00\x86R", id="list-operator"),
        pytest.param(b"cbuiltins\nlist.__getitem__\n](h\x00eK\x00\x86R", id="list-method"),
    ],
)
def test_alias_writes_preserve_hook_and_insertion_order(alias: bytes) -> None:
    base = b"}q\x000"
    installed = base + alias + _KEY + _WRITER + b"s0"
    _check(installed)
    pop = b"cbuiltins\ndict.popitem\nh\x00\x85R0"
    _check(installed + pop, present=False)
    _check(installed + alias + b"(Vother\nNu0" + pop)
    placeholder = base + b"h\x00" + _KEY + b"Ns0"
    _check(placeholder + _DEFAULT, present=False)
    _check(placeholder + b"coperator\ndelitem\n" + alias + _KEY + b"\x86R0" + _DEFAULT)


def test_chainmap_deletion_exposes_factory_in_second_map() -> None:
    prefix = b"}K\x01Nsq\x000"
    wrapper = b"ccollections\nChainMap\nh\x00" + _FACTORY + b"\x86R"
    lookup = b"coperator\ngetitem\n" + wrapper + b"K\x01\x86R"
    _factory_check(prefix + lookup, called=False)
    _factory_check(prefix + b"coperator\ndelitem\n" + wrapper + b"K\x01\x86R0" + lookup, called=True)


@pytest.mark.parametrize("protocol", [0, 4])
def test_dictionary_reuses_immutable_memoized_text(protocol: int) -> None:
    import pickle

    data = pickle.dumps(dict.fromkeys(range(70), "x" * 65536), protocol=protocol)
    report = scan_bytes(data)
    assert report.status == ScanStatus.COMPLETE, report.notices
    assert report.verdict == SafetyVerdict.CLEAN


@pytest.mark.parametrize("count", [8, 1025])
def test_dictionary_memo_accounts_for_integer_spellings(count: int) -> None:
    number = b"L" + b"0" * 4096 + b"L\nq\x000"
    report = scan_bytes(b"\x80\x04" + number + b"}Nh\x00s\x940" * count + b"N.")
    if count == 8:
        assert report.status == ScanStatus.COMPLETE
        assert report.verdict == SafetyVerdict.CLEAN
    else:
        assert report.status == ScanStatus.INCONCLUSIVE
        assert report.verdict == SafetyVerdict.UNKNOWN
        assert any(n.code == "tracked_state_budget" for n in report.notices)


_LIVE = b"cbuiltins\n__getstate__\n)R"


@pytest.mark.parametrize(
    ("prefix", "suffix"),
    [
        (b"ccollections\nChainMap\n", b"\x85R"),
        (b"crandom\nchoice\n", b"\x85\x85R"),
        (b"crandom\nchoice\n]", b"a\x85R"),
    ],
)
@pytest.mark.parametrize("live", [False, True])
def test_forwarded_item_write_distinguishes_live_and_local(prefix: bytes, suffix: bytes, live: bool) -> None:
    receiver = prefix + (_LIVE if live else b"}") + suffix
    write = b"Vabs\ncpathlib\nPath.read_text\ns0"
    call = b"cbuiltins\nabs\ncpathlib\nPosixPath\nVmarker.txt\n\x85R\x85R."
    report = scan_bytes(b"\x80\x04" + receiver + write + call, enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == (SafetyVerdict.MALICIOUS if live else SafetyVerdict.CLEAN)
    assert (
        any(
            f.rule_code == "DANGEROUS_CALL" and f.details.get("mutation_target") == "builtins.__dict__"
            for f in report.findings
        )
        == live
    )


@pytest.mark.parametrize("live_first", [True, False])
def test_chainmap_callable_write_targets_only_first_mapping(live_first: bool) -> None:
    maps = _LIVE + b"}" if live_first else b"}" + _LIVE
    body = b"coperator\nsetitem\nccollections\nChainMap\n" + maps + b"\x86RVabs\nN\x87R."
    report = scan_bytes(b"\x80\x04" + body, enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == (SafetyVerdict.MALICIOUS if live_first else SafetyVerdict.CLEAN)


def test_opaque_reducer_can_forward_a_namespace_to_a_write() -> None:
    receiver = b"csecrets\nchoice\n" + _LIVE + b"}\x86\x85R"
    report = scan_bytes(b"\x80\x04" + receiver + b"Vabs\nNs.", enrich_call_graph=False)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert any(n.code == "unresolved_dynamic_callable" for n in report.notices)


def test_selecting_a_branch_of_empty_tee_stays_clean() -> None:
    report = scan_bytes(b"\x80\x04coperator\ngetitem\ncitertools\ntee\n)\x85RK\x00\x86R.")
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN


@pytest.mark.parametrize("chain", [False, True])
@pytest.mark.parametrize("live_first", [False, True])
def test_unbound_setter_selects_attribute_on_alternate_receiver(chain: bool, live_first: bool) -> None:
    # Both attributes are present. ChainMap writes only to maps[0],
    # whereas UserDict writes to data, even on a SimpleNamespace.
    first, second = (_LIVE, b"}") if live_first else (b"}", _LIVE)
    holder = b"ctypes\nSimpleNamespace\n)R}Vmaps\n](" + first + second + b"esVdata\n" + second + b"sb"
    setter = b"ccollections\n" + (b"ChainMap" if chain else b"UserDict") + b".__setitem__\n"
    report = scan_bytes(b"\x80\x04" + setter + holder + b"Vabs\nN\x87R.", enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert report.is_clean == (chain != live_first)
    assert any(f.details.get("mutation_target") == "builtins.__dict__" for f in report.findings) == (
        chain == live_first
    )


@pytest.mark.parametrize("owner", [b"_collections_abc.", b"abc."])
@pytest.mark.parametrize("selected", [False, True])
def test_dotted_sequence_mutator_changes_selected_callable(owner: bytes, selected: bool) -> None:
    path, scalar = b"cpathlib\nPath.read_text\n", b"cbuiltins\nstr\n"
    items = scalar + path if selected else path + scalar
    data = b"\x80\x04](" + items + b"eq\x000ccollections\n" + owner + b"MutableSequence.reverse\nh\x00\x85R0"
    data += b"coperator\ngetitem\nh\x00K\x00\x86Rcpathlib\nPosixPath\nVmarker.txt\n\x85R\x85R."
    report = scan_bytes(data, enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert any(f.rule_code == "DANGEROUS_CALL" and "Path.read_text" in f.message for f in report.findings) == selected
