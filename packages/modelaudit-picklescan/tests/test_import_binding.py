"""Inspect binding semantics statically, without invoking imported callables."""

import pickle
import sys
from importlib.machinery import FrozenImporter
from types import ModuleType

import pytest

from modelaudit_picklescan import ScanStatus, scan_bytes


def test_forged_collections_abc_alias_still_requires_origin_review(monkeypatch: pytest.MonkeyPatch) -> None:
    data = b"\x80\x04ccollections.abc\nMutableSequence.reverse\n]\x85R."
    assert scan_bytes(data, enrich_call_graph=False).is_clean
    shadow = ModuleType("_collections_abc")
    shadow.__spec__ = FrozenImporter.find_spec("_collections_abc")
    with monkeypatch.context() as patch:
        patch.setitem(sys.modules, "collections.abc", shadow)
        report = scan_bytes(data, enrich_call_graph=False)
    assert any(f.rule_code == "NON_ALLOWLISTED_GLOBAL" for f in report.findings)


def _expands(data: bytes) -> bool:
    return any(f.rule_code == "PICKLE_EXPANSION" for f in scan_bytes(data, enrich_call_graph=False).findings)


_KEY = b"N" + b"2\x86" * 30
_METHOD = b"cbuiltins\ndict.get\n"


@pytest.mark.parametrize("protocol", [3, 4])
@pytest.mark.parametrize(
    "body",
    [
        _METHOD + b"}" + _KEY + b"\x86R",
        b"Vbuiltins\nVdict.get\nq\x000h\x00\x93}" + _KEY + b"\x86R",
        b"(}" + _KEY + b"ibuiltins\ndict.get\n",
    ],
    ids=["global", "stack-global", "inst"],
)
def test_dotted_key_operation_requires_dotted_import(protocol: int, body: bytes) -> None:
    report = scan_bytes(bytes([128, protocol]) + body + b".", enrich_call_graph=False)
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings) == (protocol == 4)
    if protocol == 3:
        assert report.status == ScanStatus.INCONCLUSIVE


@pytest.mark.parametrize("first,second", [(3, 4), (4, 3)])
def test_memoized_operation_keeps_binding_at_import(first: int, second: int) -> None:
    body = bytes([128, first]) + _METHOD + b"q\x000" + bytes([128, second]) + b"h\x00}" + _KEY
    assert _expands(body + b"\x86R.") == (first == 4)


def test_explicit_attribute_lookup_is_independent_of_import_mode() -> None:
    assert _expands(b"\x80\x03cbuiltins\ngetattr\n}Vget\n\x86R" + _KEY + b"\x85R.")


def test_shallow_shared_tuple_fanout_does_not_imply_recursive_growth() -> None:
    value = (tuple(range(16)),) * 4
    report = scan_bytes(pickle.dumps([value] * 1100, protocol=4), enrich_call_graph=False)
    assert report.is_clean


def test_high_read_ratio_with_nested_growth_remains_suspicious() -> None:
    value: tuple[object, ...] = (1, 2)
    for _ in range(16):
        value = (value, value)
    assert _expands(pickle.dumps([value] * 1100, protocol=4))
