"""Check field and factory selection without loading models."""

import pytest

from modelaudit_picklescan import ScanStatus, scan_bytes

_DD = b"ccollections\ndefaultdict\n"
_HELP = b"cbuiltins\nhelp\n"
_STR = b"cbuiltins\nstr\n"
_INNER = _DD + _HELP + b"\x85R"
_FMT = b"cbuiltins\nstr.format\n"
_FMT_MAP = b"cbuiltins\nstr.format_map\n"
_GET = b"cbuiltins\ndict.__getitem__\n"


def _calls(data: bytes) -> list[str]:
    r = scan_bytes(b"\x80\x04" + data + b".", enrich_call_graph=False)
    assert r.status == ScanStatus.COMPLETE
    return [c["name"] for c in r.metadata["callable_invocations"]]


def _text(value: str) -> bytes:
    encoded = value.encode()
    return b"\x8c" + bytes([len(encoded)]) + encoded


@pytest.mark.parametrize("init", [True, False])
@pytest.mark.parametrize("key", [b"inner", b"absent"])
def test_defaultdict_prefers_entries_to_factory(init: bool, key: bytes) -> None:
    entry = b"Vinner\n" + _INNER + b"s"
    outer = _DD + _STR + (b"}" + entry + b"\x86R" if init else b"\x85R" + entry)
    calls = _calls(_FMT_MAP + b"V{" + key + b"[x]}\n" + outer + b"\x86R")
    assert ("help" in calls) == (key == b"inner")
    assert ("str" in calls) == (key == b"absent")


@pytest.mark.parametrize("factory", [_HELP, _STR])
@pytest.mark.parametrize("present", [True, False])
def test_reinit_preserves_alias_and_existing_keys(factory: bytes, present: bool) -> None:
    start = _DD + b")RVpresent\nK\x01sq\x00q\x010"
    change = b"ccollections\ndefaultdict.__init__\nh\x00" + factory + b"\x86R0"
    key = b"Vpresent\n" if present else b"Vmissing\n"
    assert "help" not in _calls(start + change + b"h\x01")
    calls = _calls(start + change + _GET + b"h\x01" + key + b"\x86R")
    assert ("help" in calls) == (factory == _HELP and not present)


def test_explicit_missing_activates_factory_even_on_present_key() -> None:
    lookup = _INNER + b"Vx\nK\x00sVx\n\x86R"
    assert "help" not in _calls(_GET + lookup)
    assert "help" in _calls(b"ccollections\ndefaultdict.__missing__\n" + lookup)


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [("{0[ip]:b}", True), ("{0[ip]!s}", False), ("{{0[ip]:b}}", False), ("{0[other]}", False)],
)
def test_only_the_formatted_value_receives_format(pattern: str, expected: bool) -> None:
    receiver = b"}Vip\ncipaddress\nIPv4Address\nK\x01\x85RsVother\nK\x00s"
    calls = _calls(_FMT + _text(pattern) + receiver + b"\x86R")
    assert ("IPv4Address.__format__" in calls) == expected


@pytest.mark.parametrize(
    ("pattern", "arg"),
    [
        ("{0[0][x]}", _INNER + b"\x85"),
        ("{0[0][x]}", b"]" + _INNER + b"a"),
        ("{0.maps[0][x]}", b"ccollections\nChainMap\n" + _INNER + b"\x85R"),
        ("{0[{]}", _INNER),
        ("{0[}]}", _INNER),
    ],
)
def test_factories_in_nested_fields(pattern: str, arg: bytes) -> None:
    assert "help" in _calls(_FMT + _text(pattern) + arg + b"\x86R")
    assert "help" not in _calls(_FMT + _text("{{x}}") + arg + b"\x86R")


@pytest.mark.parametrize("zero", [0x10D40, 0x116D0, 0x116DA, 0x11BF0, 0x16130, 0x16D70, 0x1CCF0, 0x1E5F1])
def test_decimal_roots_follow_runtime_unicode_version(zero: int) -> None:
    digit = chr(zero)
    calls = _calls(_FMT + _text("{" + digit + "[x]}") + _INNER + b"\x86R")
    assert ("help" in calls) == digit.isdecimal()


def test_untracked_item_is_inconclusive() -> None:
    data = b"\x80\x04" + _FMT + _text("{0[16][x]}") + b"](" + b"N" * 16 + _INNER + b"e\x86R."
    assert scan_bytes(data, enrich_call_graph=False).status == ScanStatus.INCONCLUSIVE


def test_positional_formatter_argument() -> None:
    method = b"cstring\nFormatter.vformat\n(cstring\nFormatter\n)R"
    assert "help" in _calls(method + _text("{0[x]}") + _INNER + b"\x85}tR")
    assert "help" not in _calls(method + _text("literal") + _INNER + b"\x85}tR")


def test_explicit_factory_replacement_is_shared() -> None:
    setup = _DD + _STR + b"\x85Rq\x00q\x010"
    change = b"cbuiltins\nsetattr\nh\x00Vdefault_factory\n" + _HELP + b"\x87R0"
    read = _GET + b"h\x01Vkey\n\x86R"
    assert "help" not in _calls(setup + read)
    assert "help" in _calls(setup + change + read)


@pytest.mark.parametrize("index", [0, 1])
def test_named_field_can_select_an_inner_chainmap_layer(index: int) -> None:
    layers = b"ccollections\nChainMap\n}Vx\nK\x00s" + _INNER + b"\x86R"
    mapping = b"}Vrow\n" + layers + b"s"
    calls = _calls(_FMT_MAP + _text(f"{{row.maps[{index}][x]}}") + mapping + b"\x86R")
    assert ("help" in calls) == (index == 1)
