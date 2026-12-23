"""Inspect pickle streams statically. No iterator or callback is executed."""

import pytest

from modelaudit_picklescan import ScanStatus, scan_bytes

_CHAIN = b"citertools\nchain.from_iterable\n"
_NEXT = b"cbuiltins\nnext\n"
_HELP = b"cbuiltins\niter\ncbuiltins\nhelp\nN\x86R"
_STR = b"cbuiltins\niter\ncbuiltins\nstr\nN\x86R"


def _check(body: bytes, invoked: bool, *, complete: bool = True) -> None:
    r = scan_bytes(b"\x80\x04" + body + b".", enrich_call_graph=False)
    assert r.status == (ScanStatus.COMPLETE if complete else ScanStatus.INCONCLUSIVE)
    assert any(call["name"] == "help" for call in r.metadata["callable_invocations"]) is invoked


@pytest.mark.parametrize("inner", [_HELP, _STR])
@pytest.mark.parametrize("wrap", [True, False])
def test_callback_in_list_is_only_reported_at_consumption(inner: bytes, wrap: bool) -> None:
    chain = _CHAIN + b"]" + inner + b"a\x85R"
    if wrap:
        chain = b"cbuiltins\niter\n" + chain + b"\x85R"
    _check(chain, False)
    _check(_NEXT + chain + b"N\x86R", inner == _HELP)


@pytest.mark.parametrize(("initial", "after"), [(_HELP, _STR), (_STR, _HELP), (b")", _HELP), (_HELP, b")")])
def test_chain_sees_list_overwrite_through_an_alias(initial: bytes, after: bytes) -> None:
    setup = _CHAIN + b"]" + initial + b"aq\x00\x85Rq\x010"
    update = b"h\x00K\x00" + after + b"s0"
    _check(setup + update + _NEXT + b"h\x01N\x86R", after == _HELP)


def test_chain_consumption_uses_current_list_length() -> None:
    setup = _CHAIN + b"]q\x00\x85Rq\x010h\x00" + _HELP + b"a0"
    _check(setup + _NEXT + b"h\x01N\x86R", True)
    _check(setup + b"cbuiltins\nlist.clear\nh\x00\x85R0" + _NEXT + b"h\x01N\x86R", False)


def test_chain_position_is_shared_across_aliases() -> None:
    chain = _CHAIN + b"](K\x01\x85" + _HELP + b"e\x85R"
    _check(_NEXT + chain + b"N\x86R", False)
    _check(b"cbuiltins\nlist\n" + chain + b"\x85R", True)
    _check(_NEXT + chain + b"q\x00N\x86R0" + _NEXT + b"h\x00N\x86R", True)


def test_untracked_contents_are_incomplete_only_when_consumed() -> None:
    chain = _CHAIN + b"](" + b")" * 16 + _HELP + b"e\x85R"
    _check(chain, False)
    _check(_NEXT + chain + b"N\x86R", False, complete=False)


def test_scalar_inner_list_does_not_expose_a_later_callback_on_first_step() -> None:
    chain = _CHAIN + b"](]K\x01a" + _HELP + b"e\x85R"
    _check(_NEXT + chain + b"N\x86R", False)
    _check(b"cbuiltins\nlist\n" + chain + b"\x85R", True)


@pytest.mark.parametrize("inner", [_HELP, _STR])
def test_iter_list_keeps_live_identity(inner: bytes) -> None:
    chain = _CHAIN + b"cbuiltins\niter\n]q\x00\x85R\x85Rq\x010"
    update = b"h\x00" + inner + b"a0"
    _check(chain + update + b"h\x01", False)
    _check(chain + update + _NEXT + b"h\x01N\x86R", inner == _HELP)


def test_chain_respects_consumption_of_aliased_outer_list_iterator() -> None:
    outer = b"cbuiltins\niter\n]" + _HELP + b"a\x85Rq\x00"
    setup = _CHAIN + outer + b"\x85Rq\x010" + _NEXT + b"h\x00N\x86R0"
    _check(setup + _NEXT + b"h\x01N\x86R", False)


@pytest.mark.parametrize("build", [True, False])
@pytest.mark.parametrize("exhausted", [True, False])
def test_chain_state_replacement_invalidates_all_positions(build: bool, exhausted: bool) -> None:
    setup = _CHAIN + b"]\x85Rq\x00q\x010"
    if exhausted:
        setup += _NEXT + b"h\x00N\x86R0"
    state = b"cbuiltins\niter\n]" + _HELP + b"a\x85R\x85"
    update = b"h\x00" + state + b"b0" if build else b"citertools\nchain.__setstate__\nh\x00" + state + b"\x86R0"
    _check(setup + update + b"h\x01", False)
    _check(setup + update + _NEXT + b"h\x01N\x86R", False, complete=False)


@pytest.mark.parametrize("inner", [_HELP, _STR])
def test_returning_an_iterator_is_distinct_from_consuming_it(inner: bytes) -> None:
    selected = _NEXT + b"cbuiltins\niter\n]" + inner + b"a\x85R\x85R"
    _check(selected, False)
    _check(_NEXT + selected + b"N\x86R", inner == _HELP)


def test_next_reads_current_position_or_default() -> None:
    setup = b"cbuiltins\niter\n](" + _STR + _HELP + b"e\x85Rq\x000"
    step = _NEXT + b"h\x00\x85R"
    _check(setup + step + b"0" + _NEXT + step + b"N\x86R", True)
    default = _NEXT + b"h\x00" + _HELP + b"\x86R"
    _check(setup + _NEXT + default + b"N\x86R", False)
    _check(setup + (step + b"0") * 2 + _NEXT + default + b"N\x86R", True)


def test_untracked_list_selection_is_inconclusive() -> None:
    source = b"cbuiltins\niter\n](" + b"N" * 16 + _HELP + b"e\x85Rq\x000"
    step = _NEXT + b"h\x00\x85R"
    _check(source + (step + b"0") * 16 + step, False, complete=False)
