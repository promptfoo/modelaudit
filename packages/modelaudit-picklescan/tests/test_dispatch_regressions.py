import pickle

import pytest

from modelaudit_picklescan import SafetyVerdict, ScanStatus, scan_bytes

_TYPE = b"cbuiltins\ntype\n"
_FIELDS = b"\x8c\x01Kcpathlib\nPosixPath\n\x85}"
_HOOK = b"cbuiltins\nstr.join\n\x8c\x00\x8c\x05__set\x8c\x06item__\x86\x86Rcpathlib\nPath.write_text\n"
_READ = b"cpathlib\nPath.read_text\n"
_GET = b"coperator\ngetitem\n"
_PATH = b"cpathlib\nPosixPath\n\x8c\x0amarker.txt\x85R"
_ITER = b"cbuiltins\niter\ncbuiltins\nhelp\nN\x86R"
_SLICE = b"cbuiltins\nslice\nN\x85R"
_KEY_CALL = b"cheapq\nnlargest\nK\x01h\x00cbuiltins\nhelp\n\x87R"


@pytest.mark.parametrize(
    "body",
    [
        _TYPE + b"cbuiltins\ntuple.__new__\ncbuiltins\ntuple\n" + _FIELDS + _HOOK + b"s\x87\x86RR",
        _TYPE + _FIELDS + _HOOK + b"s\x87R",
        _GET + b"cbuiltins\nlist.__call__\n)R" + _TYPE + b"aK\x00\x86R" + _FIELDS + _HOOK + b"s\x87R",
        _TYPE + b"cbuiltins\ntuple.__add__\n" + _FIELDS + _HOOK + b"s\x87)\x86RR",
        _TYPE + b"cbuiltins\ntuple\n" + _FIELDS + _HOOK + b"s\x87\x85RR",
        _TYPE + _FIELDS + b"\x87Rq\x000(h\x00" + _HOOK + b"ibuiltins\ntype.__setattr__\n",
        b"(" + _TYPE + _FIELDS + b"oq\x000cbuiltins\ntype.__setattr__\nh\x00" + _HOOK + b"\x87R",
        b"(" + _FIELDS + b"ibuiltins\ntype\nq\x000(cbuiltins\ntype.__setattr__\nh\x00" + _HOOK + b"o",
    ],
)
def test_dynamic_class_hook(body: bytes) -> None:
    report = scan_bytes(b"\x80\x04" + body + b".")
    assert report.verdict in (SafetyVerdict.SUSPICIOUS, SafetyVerdict.MALICIOUS)
    assert any(f.details.get("callable_import_reference") == "pathlib.Path.write_text" for f in report.findings)


@pytest.mark.parametrize(
    "selection",
    [
        _GET + _READ + b"\x85NbK\x00\x86R",
        _GET + b"(" + _READ + b"lK\x00\x86R",
        _GET + b"]" + _READ + b"aNbK\x00\x86R",
        b"cbuiltins\nlist.pop\n](N" + _READ + b"e\x85R",
        # Pop via a second memo slot, then select through the original alias.
        b"(N" + _READ + b"lq\x00q\x010cbuiltins\nlist.pop\nh\x01K\x00\x86R0" + _GET + b"h\x00K\x00\x86R",
        _GET + b"cbuiltins\nlist\nN\x85\x85\x81" + _READ + b"aK\x00\x86R",
        _GET + b"coperator\n__iadd__\n]" + _READ + b"\x85\x86RK\x00\x86R",
        _GET + b"]2" + _READ + b"a0J\xff\xff\xff\xff\x86R",
        _GET + b"(NlK\x00" + _READ + b"sK\x00\x86R",
        b"cbuiltins\nlist.reverse\n(N" + _READ + b"lq\x00\x85R0" + _GET + b"h\x00K\x00\x86R",
        b"cheapq\nheapreplace\n(Nlq\x00" + _READ + b"\x86R0" + _GET + b"h\x00K\x00\x86R",
        # Clearing the source must not change a shallow copy.
        b"cbuiltins\nlist.__add__\n("
        + _READ
        + b"lq\x00]\x86Rq\x010cbuiltins\nlist.clear\nh\x00\x85R0"
        + _GET
        + b"h\x01K\x00\x86R",
        pytest.param(
            b"(" + _READ + b"lq\x000" + (b"(" + b"N" * 16 + b"l0") * 3000 + _GET + b"h\x00K\x00\x86R",
            id="live-alias-after-discarded-lists",
        ),
    ],
)
def test_selected_callable_is_invoked(selection: bytes) -> None:
    report = scan_bytes(b"\x80\x04" + selection + _PATH + b"\x85R.")
    assert report.verdict in (SafetyVerdict.SUSPICIOUS, SafetyVerdict.MALICIOUS)
    assert any(i["import_reference"] == "pathlib.Path.read_text" for i in report.metadata["callable_invocations"])


@pytest.mark.parametrize(
    ("body", "arity"),
    [
        (_GET + b"ccollections\ndefaultdict\ncbuiltins\nhelp\n\x85RNbK\x00\x86R", 0),
        (b"coperator\niadd\n(lcbuiltins\niter\ncbuiltins\nhelp\nN\x86R\x86R", 0),
        (b"cheapq\nnlargest\nK\x01]Nacbuiltins\nhelp\n\x87R", 1),
        (b"cheapq\nheappush\n]q\x00N\x86R0" + _KEY_CALL, 1),
        (b"cbuiltins\nlist.__iadd__\n]" + _ITER + b"\x86R", 0),
        (b"cbuiltins\nlist.__setitem__\n]" + _SLICE + _ITER + b"\x87R", 0),
        (b"]" + _SLICE + _ITER + b"s", 0),
    ],
)
def test_implicit_callbacks(body: bytes, arity: int) -> None:
    report = scan_bytes(b"\x80\x04" + body + b".", enrich_call_graph=False)
    assert any(
        i["import_reference"] == "builtins.help" and i["positional_arg_count"] == arity
        for i in report.metadata["callable_invocations"]
    )


@pytest.mark.parametrize(
    "body",
    [
        _TYPE + b"cbuiltins\ntuple\n" + _FIELDS + b"\x87\x85RR",
        _GET + b"(N" + _READ + b"lNbK\x00\x86R",
        b"cheapq\nnlargest\nK\x01(lcbuiltins\nhelp\n\x87R",
        b"(" + b"N" * 32 + b"l",
        b"]q\x00h\x00a",
        b"cbuiltins\nlist.reverse\n]q\x00\x85R0" + _KEY_CALL,
        b"cbuiltins\nlist\n\x8c\x00\x85Rq\x000" + _KEY_CALL,
        pytest.param(b"](" + (b"]\x94(" + b"K\x00" * 16 + b"e") * 3000 + b"e", id="data-lists"),
    ],
)
def test_benign_dispatch(body: bytes) -> None:
    report = scan_bytes(b"\x80\x04" + body + b".")
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"cbuiltins\nlist.sort\n(" + _READ + b"lq\x00\x85R0" + _GET + b"h\x00K\x00\x86R", "list selection"),
        (b"cbuiltins\nlist\ncbuiltins\niter\n)\x85R\x85Rq\x000" + _KEY_CALL, "occupancy"),
        (
            _TYPE
            + b"cbuiltins\ntuple.__new__\ncbuiltins\ntuple\ncbuiltins\niter\n"
            + _FIELDS
            + _HOOK
            + b"s\x87\x85R\x86RR",
            "argument tuple",
        ),
        (_GET + b"(" + b"N" * 32 + _READ + b"lK\x20\x86R", "list selection"),
        (b"cstring\nTemplate\n\x8c\x01x\x85R}\x8c\x08template\x8c\x01ysb", "BUILD state"),
    ],
)
def test_unresolved_dispatch(body: bytes, message: str) -> None:
    report = scan_bytes(b"\x80\x04" + body + b".")
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.UNKNOWN
    assert all(i["import_reference"] != "builtins.help" for i in report.metadata.get("callable_invocations", ()))
    assert any(message in notice.message for notice in report.notices)


@pytest.mark.parametrize("slots", [b"", b"\x8c\x01xNs"])
def test_build_inspects_memoized_slot_state(slots: bytes) -> None:
    body = b"cbuiltins\nobject\n)\x81N}" + slots + b"q\x00\x86b"
    report = scan_bytes(b"\x80\x04" + body + b".", enrich_call_graph=False)
    assert any(
        i["opcode"] == "BUILD" and i["build_uses_slot_state"] is bool(slots)
        for i in report.metadata["callable_invocations"]
    )


@pytest.mark.parametrize("constructor", [b"list", b"list.__call__", b"tuple.__call__"])
def test_bound_constructor_preserves_selected_callable(constructor: bytes) -> None:
    make = b"cbuiltins\n" + constructor + b"\n"
    sequence = make + (_READ + b"\x85\x85R" if constructor.startswith(b"tuple") else b")R" + _READ + b"a")
    report = scan_bytes(b"\x80\x04" + _GET + sequence + b"K\x00\x86R" + _PATH + b"\x85R.")
    assert report.verdict in (SafetyVerdict.SUSPICIOUS, SafetyVerdict.MALICIOUS)
    assert any(i["import_reference"] == "pathlib.Path.read_text" for i in report.metadata["callable_invocations"])


@pytest.mark.parametrize("build", [b"", b"Nb"])
def test_tuple_tracking_limit_cannot_hide_callable_selection(build: bytes) -> None:
    sequence = b"(" + _READ + b"N" * 16 + b"t" + build
    report = scan_bytes(b"\x80\x04" + _GET + sequence + b"K\x00\x86R" + _PATH + b"\x85R.")
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict != SafetyVerdict.CLEAN
    assert any("selection" in n.message for n in report.notices)
    assert scan_bytes(b"\x80\x04(" + b"N" * 17 + b"t.").is_clean


@pytest.mark.parametrize("allocation", [b"\x81", b"}\x92"])
@pytest.mark.parametrize("receiver", [b"tuple", b"list"])
def test_tuple_allocation_consumes_iterator_but_list_allocation_does_not(receiver: bytes, allocation: bytes) -> None:
    body = b"cbuiltins\n" + receiver + b"\n" + _ITER + b"\x85" + allocation
    report = scan_bytes(b"\x80\x04" + body + b".")
    assert any(i["import_reference"] == "builtins.help" for i in report.metadata["callable_invocations"]) is (
        receiver == b"tuple"
    )
    if receiver == b"tuple":
        assert report.verdict != SafetyVerdict.CLEAN


@pytest.mark.parametrize("length", [16, 17])
def test_selecting_from_a_large_tuple_inside_a_list(length: int) -> None:
    items = b"](" + _READ + b"N" * (length - 1) + b"ta"
    body = _GET + _GET + items + b"K\x00\x86R" * 2 + _PATH + b"\x85R"
    report = scan_bytes(b"\x80\x04" + body + b".")
    assert report.verdict != SafetyVerdict.CLEAN
    if length == 16:
        assert any(i["import_reference"] == "pathlib.Path.read_text" for i in report.metadata["callable_invocations"])
    else:
        assert report.status == ScanStatus.INCONCLUSIVE
        assert any("selection" in n.message for n in report.notices)
        assert scan_bytes(b"\x80\x04" + items.replace(_READ, b"N") + b".").is_clean


@pytest.mark.parametrize("operator", [b"mul", b"imul"])
def test_repeated_empty_list_retains_empty_occupancy(operator: bytes) -> None:
    report = scan_bytes(b"\x80\x04coperator\n" + operator + b"\n]K\x02\x86Rq\x000" + _KEY_CALL + b".")
    assert report.is_clean
    assert all(i["import_reference"] != "builtins.help" for i in report.metadata["callable_invocations"])


def test_heap_key_still_sees_occupancy_after_tuple_overflow() -> None:
    report = scan_bytes(b"\x80\x04(" + b"N" * 17 + b"tq\x000" + _KEY_CALL + b".")
    assert any(i["import_reference"] == "builtins.help" for i in report.metadata["callable_invocations"])


def test_unselected_large_tuple_conversion_stays_clean() -> None:
    conversion = b"cbuiltins\ntuple\n(" + b"N" * 17 + b"l\x85R"
    assert scan_bytes(b"\x80\x04" + conversion + b".").is_clean
    selected = scan_bytes(b"\x80\x04" + _GET + conversion + b"K\x00\x86R.")
    assert selected.status == ScanStatus.INCONCLUSIVE
    assert any("selection" in n.message for n in selected.notices)


def test_numeric_tables_fit_existing_tracking_limits() -> None:
    assert scan_bytes(pickle.dumps([(i,) * 16 for i in range(4000)], protocol=4)).is_clean


def test_empty_list_dictionary_overflow_fails_closed_on_lookup() -> None:
    assert scan_bytes(pickle.dumps({str(i): [] for i in range(2049)}, protocol=4)).is_clean
    # Mutate the last list through a second reference after its entry could
    # not be retained. It is no longer safe to infer a value from the dict.
    pairs = b"".join(b"V" + str(i).encode() + b"\n]" for i in range(2049))
    container = b"}(" + pairs + b"q\x00uh\x00" + _READ + b"a0"
    select = _GET + _GET + container + b"V2048\n\x86RK\x00\x86R"
    report = scan_bytes(b"\x80\x04" + select + _PATH + b"\x85R.")
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict != SafetyVerdict.CLEAN


@pytest.mark.parametrize("store", [b"]}a", b"]NaK\x00}s", b"]Na(K\x00}u"])
def test_repeated_list_selections_share_the_same_dictionary(store: bytes) -> None:
    get = _GET + b"h\x00K\x00\x86R"
    start = b"\x80\x04" + store + b"q\x000"
    create = _TYPE + _FIELDS[:-1] + get + b"\x87R."
    assert scan_bytes(start + create).is_clean
    report = scan_bytes(start + get + _HOOK + b"s0" + create)
    assert any(f.details.get("callable_import_reference") == "pathlib.Path.write_text" for f in report.findings)
