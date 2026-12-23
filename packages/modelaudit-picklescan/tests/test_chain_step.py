"""Scan single steps and consumption through a shared iterator."""

import pytest

from modelaudit_picklescan import ScanStatus, scan_bytes

_NEXT = b"cbuiltins\nnext\n"
_IDLE = b"cbuiltins\niter\ncbuiltins\nstr\nV\n\x86R"
_ACTIVE = b"cbuiltins\niter\ncbuiltins\nhelp\nN\x86R"


@pytest.mark.parametrize(
    ("consumer", "prefix", "suffix", "count"),
    [
        (_NEXT, b"K\x01\x85", b"N\x86R", 0),
        (_NEXT, b")", b"N\x86R", 1),
        (b"cbuiltins\nlist\n", b"K\x01\x85", b"\x85R", 1),
        (_NEXT, b"K\x01\x85", b"q\x00N\x86R0" + _NEXT + b"h\x00N\x86R", 1),
    ],
)
def test_scalar_chain_prefix_defers_callback_only_for_first_step(
    consumer: bytes, prefix: bytes, suffix: bytes, count: int
) -> None:
    payload = b"\x80\x04" + consumer + b"citertools\nchain\n" + prefix + _IDLE + _ACTIVE + b"\x87R" + suffix + b"."
    report = scan_bytes(payload, enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert sum(c["name"] == "help" for c in report.metadata["callable_invocations"]) == count
