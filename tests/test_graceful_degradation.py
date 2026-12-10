"""Diagnostics when a scanner can't load."""

import logging
import sys
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from modelaudit import scanners
from modelaudit.cli import cli
from modelaudit.scanners import ScannerRegistry


def test_doctor_distinguishes_failures_and_still_lists_working_scanners(monkeypatch: pytest.MonkeyPatch) -> None:
    from modelaudit.scanners import gguf_scanner

    registry = ScannerRegistry()
    registry._scanners = {key: registry._scanners[key] for key in ("pickle", "tf_savedmodel", "keras_h5", "gguf")}
    monkeypatch.setattr(scanners, "_registry", registry)
    monkeypatch.setitem(sys.modules, "modelaudit.scanners.tf_savedmodel_scanner", None)
    monkeypatch.delattr(gguf_scanner, "GgufScanner")
    with patch("importlib.import_module", side_effect=ValueError("numpy.dtype size changed")):
        assert registry.load_scanner_by_id("keras_h5") is None

    result = CliRunner().invoke(cli, ["doctor", "--show-failed"])

    assert result.exit_code == 0
    assert "Failed to load: 3" in result.output
    assert "Install: pip install modelaudit[tensorflow]" in result.output
    assert "NumPy Compatibility Issues:" in result.output
    assert "Scanner keras_h5 failed due to NumPy compatibility issue" in result.output
    assert "GgufScanner not found in modelaudit.scanners.gguf_scanner" in result.output
    assert "pickle" in result.output


class TestGracefulDegradation:
    def test_successful_lazy_load_does_not_log_scanner_identifier(self, caplog: pytest.LogCaptureFixture) -> None:
        """Lazy-load logging records the event without copying descriptor content."""
        fresh_registry = ScannerRegistry()

        with caplog.at_level(logging.DEBUG, logger="modelaudit.scanners"):
            scanner_class = fresh_registry.load_scanner_by_id("pickle")

        assert scanner_class is not None
        assert "pickle" not in caplog.text
        assert "Scanner loaded successfully" in caplog.text

    @pytest.mark.parametrize(
        ("exception_type", "expected_log"),
        [
            (ImportError, "Scanner unavailable during lazy loading"),
            (RuntimeError, "Scanner failed to load unexpectedly"),
        ],
    )
    def test_lazy_load_error_payload_is_retained_but_not_logged(
        self,
        caplog: pytest.LogCaptureFixture,
        exception_type: type[Exception],
        expected_log: str,
    ) -> None:
        """Registry diagnostics may retain errors while logs omit their payload."""
        secret = "loader-production-secret"
        fresh_registry = ScannerRegistry()

        with (
            patch("importlib.import_module", side_effect=exception_type(secret)),
            caplog.at_level(logging.DEBUG, logger="modelaudit.scanners"),
        ):
            scanner_class = fresh_registry.load_scanner_by_id("pickle")

        assert scanner_class is None
        assert secret in fresh_registry.get_failed_scanners()["pickle"]
        assert secret not in caplog.text
        assert expected_log in caplog.text


@pytest.mark.parametrize(
    "message",
    [
        "compiled using numpy 1.x cannot be run in numpy 2",
        "_ARRAY_API not found",
        "numpy.dtype size changed",
        "binary incompatibility",
        "compiled against NumPy",
    ],
)
def test_numpy_abi_failures_identified_for_scanner_without_numpy_dependency(message: str) -> None:
    registry = ScannerRegistry()
    with patch("importlib.import_module", side_effect=RuntimeError(message)):
        assert registry.load_scanner_by_id("pickle") is None
    assert f"NumPy compatibility error: {message}" in registry.get_failed_scanners()["pickle"]
