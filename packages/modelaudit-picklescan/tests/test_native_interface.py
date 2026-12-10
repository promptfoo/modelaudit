from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

from modelaudit_picklescan import SafetyVerdict, ScanStatus, scan_bytes


@pytest.mark.parametrize(
    ("backend", "exception_type"),
    [
        (None, "ModuleNotFoundError"),
        (SimpleNamespace(scan_bytes=lambda *_: []), "TypeError"),
    ],
    ids=["unavailable", "malformed-report"],
)
def test_native_backend_failure_returns_incomplete_error_report(
    monkeypatch: pytest.MonkeyPatch, backend: SimpleNamespace | None, exception_type: str
) -> None:
    monkeypatch.setitem(sys.modules, "modelaudit_picklescan._rust", backend)
    report = scan_bytes(b"cos\nsystem\n)R.", source="payload.pkl")

    assert report.status == ScanStatus.ERROR
    assert report.verdict == SafetyVerdict.UNKNOWN
    assert report.coverage.opcode_scan_complete is False
    assert report.coverage.raw_scan_complete is False
    (error,) = report.errors
    assert error.category == "rust_engine_error"
    assert error.location == "payload.pkl"
    assert error.exception_type == exception_type
