"""Static analysis of unused container aliases and custom BUILD arguments."""

import pickle
import random

import pytest

from modelaudit_picklescan import SafetyVerdict, ScanStatus, scan_bytes


@pytest.mark.parametrize("value", [([],) * 17, ({},) * 17, ((((([],),),),),), random.Random(0)])
def test_terminal_inert_state_retains_coverage(value: object) -> None:
    report = scan_bytes(pickle.dumps(value, protocol=4), enrich_call_graph=False)
    assert report.status is ScanStatus.COMPLETE
    assert not any(n.code in {"tracked_state_budget", "unresolved_mapping"} for n in report.notices)


def test_wide_tuple_then_mutated_alias_is_not_certified() -> None:
    prefix = b"\x80\x04(]q\x00" + b"h\x00" * 16 + b"t"
    assert scan_bytes(prefix + b".").verdict is SafetyVerdict.CLEAN
    report = scan_bytes(prefix + b"q\x010h\x00cbuiltins\nlen\na0h\x01.")
    assert report.status is ScanStatus.INCONCLUSIVE
    assert any(n.code == "tracked_state_budget" for n in report.notices)


def test_unknown_custom_state_dispatch_is_not_certified() -> None:
    # Use a protocol without FRAME to keep the appended opcode within a valid stream.
    body = pickle.dumps(random.Random(0), protocol=2)
    report = scan_bytes(body[:-1] + b"V1\na.", enrich_call_graph=False)
    assert report.status is ScanStatus.INCONCLUSIVE
    assert any(n.code == "unresolved_instance_method" for n in report.notices)
