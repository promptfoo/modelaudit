"""Follow deferred callbacks using static scans only."""

import pytest

from modelaudit_picklescan import ScanStatus, scan_bytes

_ITER = b"cbuiltins\niter\n"
_NEXT = b"cbuiltins\nnext\n"
_STR = b"cbuiltins\nstr\n"
_READ = b"cpathlib\nPath.read_text\n"
_HELP = _ITER + b"cbuiltins\nhelp\nN\x86R"
_CHAIN = b"citertools\nchain.from_iterable\n"
_UPDATE = b"ccollections\nChainMap.update\nh\x00"
_USE = b"coperator\ngetitem\nh\x00K\x00\x86Rcpathlib\nPosixPath\nVmarker.txt\n\x85R\x85R"


def _calls(body: bytes) -> list[str]:
    report = scan_bytes(b"\x80\x04" + body + b".", enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    return [call["name"] for call in report.metadata["callable_invocations"]]


@pytest.mark.parametrize("live", [True, False])
def test_tuple_iterator_update_replaces_list_element(live: bool) -> None:
    before, after = (_STR, _READ) if live else (_READ, _STR)
    data = b"]" + before + b"aq\x000" + _UPDATE + _ITER + b"K\x00" + after + b"\x86\x85\x85R\x86R0"
    assert ("Path.read_text" in _calls(data + _USE)) == live


def test_update_skips_previously_consumed_pairs_and_drains_aliases() -> None:
    setup = b"](" + _STR * 2 + b"eq\x000" + _ITER + b"K\x00" + _READ + b"\x86K\x01" + _READ + b"\x86\x86\x85Rq\x010"
    update = _UPDATE + b"h\x01\x86R0"
    assert "Path.read_text" in _calls(setup + update + _USE)
    assert "Path.read_text" not in _calls(setup + _NEXT + b"h\x01\x85R0" + update + _USE)
    replace = b"h\x00K\x00" + _STR + b"s0"
    assert "Path.read_text" not in _calls(setup + update + replace + update + _USE)


@pytest.mark.parametrize("build", [True, False])
@pytest.mark.parametrize("active", [_HELP, _ITER + _STR + b"N\x86R"])
def test_restored_active_chain_only_calls_on_consumption(build: bool, active: bytes) -> None:
    setup = _CHAIN + b"]\x85Rq\x00q\x010" + _NEXT + b"h\x00N\x86R0"
    state = _ITER + b")\x85R" + active + b"\x86"
    mutation = b"h\x00" + state + b"b0" if build else b"citertools\nchain.__setstate__\nh\x00" + state + b"\x86R0"
    assert "help" not in _calls(setup + mutation + b"h\x01")
    assert ("help" in _calls(setup + mutation + _NEXT + b"h\x01N\x86R")) == (active == _HELP)


def test_restoring_a_chain_does_not_replace_another_users_source() -> None:
    setup = _ITER + b"]" + _HELP + b"a\x85Rq\x000" + _CHAIN + b"h\x00\x85Rq\x010"
    restore = b"h\x01" + _ITER + b")\x85R\x85b0"
    assert "help" not in _calls(setup + restore + _NEXT + b"h\x01N\x86R")
    assert "help" in _calls(setup + restore + _NEXT + _CHAIN + b"h\x00\x85RN\x86R")


@pytest.mark.parametrize("first", [True, False])
@pytest.mark.parametrize("stops", [True, False])
def test_zip_reaches_callbacks_in_input_order(first: bool, stops: bool) -> None:
    other = _ITER + b"cbuiltins\nint\nK" + bytes([0 if stops else 1]) + b"\x86R"
    iterator = b"cbuiltins\nzip\n" + (_HELP + other if first else other + _HELP) + b"\x86R"
    assert "help" not in _calls(iterator)
    calls = _calls(b"cbuiltins\nlist\n" + iterator + b"\x85R")
    assert ("help" in calls) == (first or not stops)
    if not first and not stops:
        assert calls.index("int") < calls.index("help")


@pytest.mark.parametrize("attr", [b"__slots__", b"data"])
def test_class_creation_consumes_only_slots_iterator(attr: bytes) -> None:
    body = b"cbuiltins\ntype\nVA\n)}V" + attr + b"\n" + _HELP + b"s\x87R"
    assert ("help" in _calls(body)) == (attr == b"__slots__")


def test_defaultdict_distinguishes_missing_key_factory_from_initializer() -> None:
    factory = b"ccollections\ndefaultdict\ncbuiltins\nhelp\n}\x86R"
    assert "help" not in _calls(factory)
    assert "help" in _calls(b"cbuiltins\ndict.__getitem__\n" + factory + b"Vmissing\n\x86R")
    assert "help" in _calls(b"ccollections\ndefaultdict\nN" + _HELP + b"\x86R")
