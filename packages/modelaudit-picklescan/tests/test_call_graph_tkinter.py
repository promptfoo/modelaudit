"""Focused call-graph regressions for tkinter Tcl dispatch surfaces."""

from __future__ import annotations

import pickle
import sys
from importlib.util import find_spec
from pathlib import Path

import pytest
from pickle_test_helpers import (
    _global_operand,
    _has_critical_call_graph_finding,
    _text_operand,
    _tuple_payload_operands,
)

from modelaudit_picklescan import SafetyVerdict, scan_bytes
from modelaudit_picklescan.api import _RUST_EXTENSION_MODULE
from modelaudit_picklescan.call_graph import _find_sink_path

pytestmark = pytest.mark.skipif(
    find_spec(_RUST_EXTENSION_MODULE) is None,
    reason="Rust picklescan extension is not built",
)


def _command_operands(program: Path) -> list[bytes]:
    return [_text_operand("exec"), _text_operand(sys.executable), _text_operand(str(program))]


def test_scan_bytes_allows_command_tuple_without_tcl_dispatch(tmp_path: Path) -> None:
    args = _tuple_payload_operands(_command_operands(tmp_path / "program.py"))
    assert scan_bytes(b"\x80\x04" + args + b".").is_clean


def test_call_graph_distinguishes_parameter_controlled_tcl_commands() -> None:
    if find_spec("tkinter") is None:
        pytest.skip("tkinter source is unavailable")
    for name in ("Misc._getconfigure", "Misc._getconfigure1"):
        entrypoint = f"tkinter.{name}"
        assert _find_sink_path(entrypoint) == (entrypoint, "tkinter.Misc.tk.call")
    assert _find_sink_path("tkinter.Misc._configure") is None
    assert _find_sink_path("tkinter.Misc.grid_bbox") is None
    assert _find_sink_path("tkinter.Canvas.delete") is None


@pytest.mark.parametrize("method_name", ["_unbind", "_getconfigure", "_getconfigure1"])
def test_scan_bytes_blocks_tkinter_misc_tcl_dispatch_rce(tmp_path: Path, method_name: str) -> None:
    tkinter = pytest.importorskip("tkinter")
    if method_name == "_unbind" and not hasattr(tkinter.Misc, method_name):
        pytest.skip("this tkinter version predates Misc._unbind")
    program = tmp_path / "program.py"
    program.write_text(
        "from pathlib import Path\nPath(__file__).with_suffix('.called').touch()\nprint('-name')\n",
        encoding="utf-8",
    )
    marker = program.with_suffix(".called")
    arguments = _command_operands(program)
    if method_name == "_unbind":
        arguments = [_tuple_payload_operands(arguments)]
    receiver = _global_operand("tkinter", "Tcl") + b")R"
    entrypoint = f"Misc.{method_name}"
    payload = (
        b"\x80\x04" + _global_operand("tkinter", entrypoint) + _tuple_payload_operands([receiver, *arguments]) + b"R."
    )

    report = scan_bytes(payload)

    assert report.verdict == SafetyVerdict.MALICIOUS
    assert _has_critical_call_graph_finding(report, "tkinter", entrypoint, "tkinter.Misc.tk.call")
    assert not marker.exists()
    pickle.loads(payload)
    assert marker.exists()
