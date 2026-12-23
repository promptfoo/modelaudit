"""Verify callback attribution with the scanner alone."""

import pytest

from modelaudit_picklescan import ScanStatus, scan_bytes

_EXEC = b"cbuiltins\ndict.get\ncbuiltins\nobject.__getstate__\ncbuiltins\nabs.__self__\n\x85RVexec\n\x86R"


def _calls(data: bytes) -> list[str]:
    r = scan_bytes(b"\x80\x04" + data + b".", enrich_call_graph=False)
    assert r.status == ScanStatus.COMPLETE
    return [c["name"] for c in r.metadata["callable_invocations"]]


def test_class_initialization_requires_construction() -> None:
    cls = b"cbuiltins\ntype\nVK\n)}V__init__\n" + _EXEC + b"s\x87R"
    assert "exec" not in _calls(cls)
    assert "exec" not in _calls(cls + b")\x81")
    assert "exec" in _calls(b"cbuiltins\ntype.__call__\n" + cls + b"Vpass\n}\x87R")
    assert "exec" in _calls(cls + b"Vpass\n}\x86R")


@pytest.mark.parametrize("setter", [True, False])
def test_property_calls_only_its_selected_accessor(setter: bool) -> None:
    slots = b"N" + _EXEC + b"N" if setter else b"NN" + _EXEC
    desc = b"cbuiltins\nproperty\n" + slots + b"\x87R"
    assert "exec" not in _calls(desc)
    assert ("exec" in _calls(b"cbuiltins\nproperty.__set__\n" + desc + b"Vpass\n}\x87R")) == setter
    assert ("exec" in _calls(b"cbuiltins\nproperty.__delete__\n" + desc + b"Vpass\n\x86R")) != setter


@pytest.mark.parametrize("build", [True, False])
@pytest.mark.parametrize("state", [b"FINISHED", b"PENDING"])
def test_future_state_changes_only_affect_later_registration(build: bool, state: bytes) -> None:
    setup = b"cconcurrent.futures\nFuture\n)Rq\x00q\x010"
    value = b"V_state\nV" + state + b"\n"
    change = b"h\x00}" + value + b"sb0" if build else b"cbuiltins\nobject.__setattr__\nh\x00" + value + b"\x87R0"
    register = b"cconcurrent.futures\nFuture.add_done_callback\nh\x01cbuiltins\nhelp\n\x86R"
    assert "help" not in _calls(setup + register + b"0" + change + b"N")
    assert ("help" in _calls(setup + change + register)) == (state == b"FINISHED")
