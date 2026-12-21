"""Test interrupt handling functionality."""

import signal
import subprocess
import sys
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from modelaudit.utils.helpers.interrupt_handler import (
    check_interrupted,
    interruptible_scan,
    is_interrupted,
    reset_interrupt,
)


@pytest.fixture(autouse=True)
def clear_pending_interrupt() -> Iterator[None]:
    yield
    reset_interrupt()


@pytest.mark.parametrize("interrupt", ["sigint", "keyboard-interrupt"])
def test_module_entrypoint_handles_interrupt_during_startup_imports(interrupt: str) -> None:
    script = """
import runpy, signal, sys

class InterruptOnStartupImport:
    def find_spec(self, name, *args):
        # An eager scanner_results import during package discovery can precede the startup guard.
        if name in ("modelaudit.cli", "modelaudit.scanner_results"):
            if sys.argv[1] == "keyboard-interrupt":
                raise KeyboardInterrupt
            signal.raise_signal(signal.SIGINT)

sys.meta_path.insert(0, InterruptOnStartupImport())
runpy.run_module("modelaudit", run_name="__main__")
"""
    result = subprocess.run(
        [sys.executable, "-c", script, interrupt], capture_output=True, text=True, timeout=30, check=False
    )
    assert result.returncode == 2, result.stderr
    assert result.stderr == "Scan interrupted by user\n"


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_interrupt_reaches_worker_and_next_scan_starts_clean(signum: signal.Signals) -> None:
    original = signal.getsignal(signum)
    with ThreadPoolExecutor(max_workers=1) as worker, interruptible_scan():
        assert not worker.submit(is_interrupted).result()
        assert signal.getsignal(signum) != original
        signal.raise_signal(signum)
        assert is_interrupted()
        with pytest.raises(KeyboardInterrupt, match="Scan interrupted by user"):
            worker.submit(check_interrupted).result()

    assert signal.getsignal(signum) == original
    with interruptible_scan():
        assert not is_interrupted()


def test_second_sigint_forces_exit_after_nested_scan() -> None:
    original = signal.getsignal(signal.SIGINT)
    with patch("os._exit") as force_exit, interruptible_scan():
        with interruptible_scan():
            signal.raise_signal(signal.SIGINT)
        force_exit.assert_not_called()
        assert signal.getsignal(signal.SIGINT) != original
        signal.raise_signal(signal.SIGINT)
        force_exit.assert_called_once_with(130)
    assert signal.getsignal(signal.SIGINT) == original


def test_sigint_stops_cli_directory_scan_after_first_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from modelaudit import core
    from modelaudit.cli import cli
    from modelaudit.scanner_results import ScanResult

    (tmp_path / "config.json").write_text('{"model_type": "bert"}')
    (tmp_path / "tokenizer_config.json").write_text('{"model_max_length": 512}')
    scan_file = core.scan_file

    def interrupt_after_file(path: str, config: dict[str, Any] | None = None) -> ScanResult:
        result = scan_file(path, config)
        monkeypatch.setattr(core, "scan_file", scan_file)
        signal.raise_signal(signal.SIGINT)
        return result

    monkeypatch.setattr(core, "scan_file", interrupt_after_file)
    result = CliRunner().invoke(cli, ["scan", "--format", "text", "--no-cache", str(tmp_path)], catch_exceptions=False)

    assert result.exit_code == 2, result.output
    assert "Files: 1" in result.stdout
    assert "Scan interrupted by user" in result.stdout


def test_nested_scan_cannot_clear_pending_interrupt() -> None:
    original = signal.getsignal(signal.SIGINT)
    with pytest.raises(KeyboardInterrupt, match="Scan interrupted by user"), interruptible_scan():
        signal.raise_signal(signal.SIGINT)
        with interruptible_scan():
            assert is_interrupted()
        check_interrupted()
    assert signal.getsignal(signal.SIGINT) == original
    with interruptible_scan():
        assert not is_interrupted()
