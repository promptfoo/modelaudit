"""Regression tests for the CLI boundary with Promptfoo."""

import sys
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

from modelaudit.cli import can_use_trusted_local_config, cli


@pytest.mark.parametrize("args", [["auth", "login", "--api-key", "test-token"], ["delegate-info"]])
def test_account_commands_do_not_become_implicit_scans(args: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    scan = Mock()
    monkeypatch.setattr(cli.commands["scan"], "callback", scan)
    result = CliRunner().invoke(cli, args)
    assert result.exit_code == 2
    assert "Account commands were removed" in result.output
    assert "test-token" not in result.output
    scan.assert_not_called()


def test_delegation_still_disables_trusted_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("modelaudit.cli.detect_ci_environment", lambda: False)
    monkeypatch.delenv("PROMPTFOO_DELEGATED", raising=False)
    assert can_use_trusted_local_config("text")
    monkeypatch.setenv("PROMPTFOO_DELEGATED", "1")
    assert not can_use_trusted_local_config("text")
