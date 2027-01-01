"""Tests for the ModelAudit rule system."""

import logging
import sys
from pathlib import Path

import pytest

from modelaudit.cache.trusted_config_store import TrustedConfigStore
from modelaudit.config import ModelAuditConfig, reset_config, set_config
from modelaudit.config.local_config import find_local_config_for_paths
from modelaudit.rule_catalog import RULE_CATALOG
from modelaudit.rules import RuleRegistry, Severity
from modelaudit.scanners.base import Issue, IssueSeverity, ScanResult


@pytest.fixture
def requires_symlinks(tmp_path: Path) -> None:
    """Skip tests when creating symlinks is not supported in this environment."""
    target = tmp_path / "target"
    link = tmp_path / "link"
    target.mkdir()
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks are not supported in this environment")


class TestRuleRegistry:
    """Test the rule registry functionality."""

    @pytest.mark.parametrize(
        "message",
        [
            "",
            "   ",
            None,
            "import osx",
            "from osx import path",
            "import osx; import sysx",
            "empty.spawn()",
            "barcode.InteractiveConsole()",
            "dtypes.FunctionType()",
            "fast.parse(source)",
        ],
    )
    def test_find_matching_rule_edge_case_non_matches(self, message: str | None) -> None:
        """Empty, missing, and partial messages should not match rule patterns."""
        assert RuleRegistry.find_matching_rule(message) is None

    @pytest.mark.parametrize(
        ("rule_code", "expected_severity"),
        [
            ("S111", Severity.CRITICAL),
            ("S112", Severity.CRITICAL),
            ("S113", Severity.HIGH),
            ("S114", Severity.MEDIUM),
        ],
    )
    def test_get_import_mapper_rules(self, rule_code: str, expected_severity: Severity) -> None:
        rule = RuleRegistry.get_rule(rule_code)

        assert rule is not None
        assert rule.default_severity == expected_severity

    def test_get_rules_by_range(self) -> None:
        assert set(RuleRegistry.get_rules_by_range(101, 102)) == {"S101", "S102"}
        assert set(RuleRegistry.get_rules_by_range(201, 201)) == {"S201"}
        assert set(RuleRegistry.get_rules_by_range(1110, 1111)) == {"S1110", "S1111"}
        assert RuleRegistry.get_rules_by_range(102, 101) == {}

    def test_initialize_loads_catalog_order_after_reset(self) -> None:
        RuleRegistry.find_matching_rule("import os")
        assert "import os" in RuleRegistry._message_match_cache
        RuleRegistry.reset_for_testing()
        assert RuleRegistry._message_match_cache == {}

        rules = RuleRegistry.get_all_rules()
        codes = [entry.code for entry in RULE_CATALOG]
        assert list(rules) == codes
        assert "S110" in rules
        rule = rules.pop("S101")
        assert rule.code == "S101"
        assert rule.name == "os module import"
        assert rule.default_severity == Severity.CRITICAL

        # A caller editing the returned mapping must not remove registered rules.
        assert RuleRegistry.get_rule("S101") == rule
        assert RuleRegistry.get_rule("S9999") is None
        RuleRegistry.initialize()
        assert list(RuleRegistry.get_all_rules()) == codes


class TestConfiguration:
    """Test configuration loading and management."""

    def test_default_config(self):
        """Test default configuration with no file."""
        config = ModelAuditConfig()
        assert len(config.suppress) == 0
        assert len(config.severity) == 0
        assert len(config.ignore) == 0

    def test_load_from_toml(self, tmp_path: Path) -> None:
        """Test loading configuration from TOML file."""
        config_content = """
suppress = ["S710", "S801"]

[severity]
S301 = "HIGH"
S701 = "CRITICAL"

[ignore]
"tests/**" = ["S101", "S102"]
"""
        config_path = tmp_path / "rules.toml"
        config_path.write_text(config_content, encoding="utf-8")

        config = ModelAuditConfig.load(config_path)
        assert set(config.suppress) == {"S710", "S801"}
        assert config.severity == {"S301": Severity.HIGH, "S701": Severity.CRITICAL}
        assert set(config.ignore["tests/**"]) == {"S101", "S102"}

    def test_load_from_pyproject(self, tmp_path: Path) -> None:
        """Explicit pyproject paths should load the [tool.modelaudit] section."""
        config_path = tmp_path / "pyproject.toml"
        config_path.write_text(
            """
[tool.modelaudit]
suppress = ["S710"]

[tool.modelaudit.severity]
S301 = "HIGH"
""".strip()
            + "\n"
        )

        config = ModelAuditConfig.load(config_path)

        assert config.suppress == {"S710"}
        assert config.severity["S301"] == Severity.HIGH

    def test_is_suppressed(self):
        """Test rule suppression checking."""
        config = ModelAuditConfig()
        config.suppress = {"S710", "S801"}

        assert config.is_suppressed("S710")
        assert config.is_suppressed("S801")
        assert not config.is_suppressed("S101")

    def test_is_suppressed_with_file_pattern(self):
        """Test file-specific suppression."""
        config = ModelAuditConfig()
        config.ignore = {
            "tests/*.py": ["S101", "S102"],
            "*.pkl": ["S201"],
        }

        assert config.is_suppressed("S101", "tests/test_foo.py")
        assert config.is_suppressed("S201", "model.pkl")
        assert not config.is_suppressed("S101", "src/main.py")

    def test_get_severity(self):
        """Test severity override retrieval."""
        config = ModelAuditConfig()
        config.severity = {
            "S301": Severity.HIGH,
            "S701": Severity.CRITICAL,
        }

        assert config.get_severity("S301", Severity.MEDIUM) == Severity.HIGH
        assert config.get_severity("S701", Severity.MEDIUM) == Severity.CRITICAL
        assert config.get_severity("S999", Severity.LOW) == Severity.LOW  # No override

    def test_from_cli_args(self):
        """Test creating config from CLI arguments."""
        config = ModelAuditConfig.from_cli_args(
            suppress=["S710", "S801"], severity={"S301": "HIGH", "S701": "CRITICAL"}
        )

        assert "S710" in config.suppress
        assert "S801" in config.suppress
        assert config.severity["S301"] == Severity.HIGH
        assert config.severity["S701"] == Severity.CRITICAL

    def test_from_cli_args_accepts_import_mapper_rule_codes(self) -> None:
        config = ModelAuditConfig.from_cli_args(suppress=["S111", "S112"], severity={"S113": "HIGH", "S114": "MEDIUM"})

        assert {"S111", "S112"} <= config.suppress
        assert config.severity["S113"] == Severity.HIGH
        assert config.severity["S114"] == Severity.MEDIUM

    def test_from_cli_args_rejects_unknown_rule_codes(self):
        """Unknown CLI rule codes should fail fast."""
        with pytest.raises(ValueError, match="Unknown rule code"):
            ModelAuditConfig.from_cli_args(suppress=["S9999"])

        with pytest.raises(ValueError, match="Unknown rule code"):
            ModelAuditConfig.from_cli_args(severity={"S9999": "CRITICAL"})

    def test_from_cli_args_rejects_invalid_severity(self):
        """Invalid CLI severity values should fail fast."""
        with pytest.raises(ValueError, match="Invalid severity"):
            ModelAuditConfig.from_cli_args(severity={"S301": "SEVERE"})

    def test_from_cli_args_uses_provided_base_config(self) -> None:
        """CLI overrides should merge onto an explicitly supplied base config."""
        base_config = ModelAuditConfig()
        base_config.suppress = {"S710"}

        config = ModelAuditConfig.from_cli_args(suppress=["S801"], base_config=base_config)

        assert config.suppress == {"S710", "S801"}
        assert base_config.suppress == {"S710"}

    def test_ignore_range_expansion(self) -> None:
        """Test that ignore ranges expand correctly."""
        config = ModelAuditConfig()
        config._parse_config({"ignore": {"tests/**": ["S200-S202", "S999"]}})

        assert "tests/**" in config.ignore
        assert set(config.ignore["tests/**"]) == {"S201", "S202", "S999"}
        assert "S200" not in config.ignore["tests/**"]
        assert config.is_suppressed("S201", "tests/example.py")
        assert not config.is_suppressed("S203", "tests/example.py")

    def test_parse_config_filters_unknown_codes(self) -> None:
        """Unknown config rule codes should be ignored instead of persisted."""
        config = ModelAuditConfig()
        config._parse_config(
            {
                "suppress": ["S710", "S700-S702", "s9999"],
                "severity": {"s301": "HIGH", "S302": "INVALID", "S9999": "CRITICAL"},
                # Lowercase "all" exercises keyword normalization to "ALL".
                "ignore": {"tests/**": ["S200-S202", "S9999", "all"]},
            }
        )

        # S700-S702 expands the whole numeric span, then filters out currently unknown S700.
        assert config.suppress == {"S701", "S702", "S710"}
        assert "S700" not in config.suppress
        assert config.severity == {"S301": Severity.HIGH}
        assert set(config.ignore["tests/**"]) == {"S201", "S202", "ALL"}


def test_load_does_not_auto_discover_local_config_by_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Local config files should not be auto-loaded unless explicitly enabled."""
    (tmp_path / ".modelaudit.toml").write_text('suppress = ["S710"]\n')
    monkeypatch.chdir(tmp_path)

    config = ModelAuditConfig.load()

    assert "S710" not in config.suppress


def test_load_can_discover_local_config_when_opted_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Local config discovery remains available for explicit trusted flows."""
    (tmp_path / ".modelaudit.toml").write_text('suppress = ["S710"]\n')
    monkeypatch.chdir(tmp_path)

    config = ModelAuditConfig.load(discover_local=True)

    assert "S710" in config.suppress


def test_discovery_stops_at_malformed_explicit_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".modelaudit.toml").write_text('suppress = ["S101"]')
    explicit = tmp_path / "rules.toml"
    explicit.write_text("invalid toml")

    assert ModelAuditConfig.load(explicit, discover_local=True).suppress == set()


@pytest.mark.parametrize(
    "content",
    [
        'suppress = ["S101" "S104"]\n[severity]\nS902 = "CRITICAL"\n',
        'suppress = ["S1-S50000"]\n[severity]\nS902 = "CRITICAL"\n',
    ],
    ids=["invalid-toml", "oversized-range"],
)
def test_load_warns_when_config_is_ignored(tmp_path: Path, caplog: pytest.LogCaptureFixture, content: str) -> None:
    """A config that cannot be loaded must not look like an applied one."""
    config_path = tmp_path / ".modelaudit.toml"
    config_path.write_text(content)

    with caplog.at_level(logging.WARNING, logger="modelaudit.config.rule_config"):
        config = ModelAuditConfig.load(config_path)

    assert config == ModelAuditConfig()
    assert f"Ignoring all rules in config {config_path}" in caplog.text


def test_failed_range_does_not_partially_apply_ignores(tmp_path: Path) -> None:
    limit = sys.get_int_max_str_digits()
    if not 0 < limit <= 10000:
        pytest.skip("Requires a bounded integer conversion limit")
    path = tmp_path / "rules.toml"
    oversized = "0" * limit + "1"
    path.write_text(f'[ignore]\n"*.pkl" = ["ALL"]\n"*.pt" = ["S{oversized}-S1"]\n', encoding="utf-8")

    config = ModelAuditConfig.load(path)
    assert not config.is_suppressed("S101", "model.pkl")


def test_rule_expansion_is_bounded_for_cli_and_files(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="too many codes"):
        ModelAuditConfig.from_cli_args(suppress=["S1-S50000"])

    config_path = tmp_path / "rules.toml"
    config_path.write_text('suppress = ["S101"]\n[ignore]\n"*.pkl" = ["S1-S50000"]\n')
    config = ModelAuditConfig.load(config_path)
    assert not config.is_suppressed("S101", "model.pkl")


def test_all_is_only_valid_in_path_specific_ignores(tmp_path: Path) -> None:
    config_path = tmp_path / "rules.toml"
    config_path.write_text(
        'suppress = ["all", "s101"]\n[ignore]\n"model.pkl" = ["ALL"]\n"other.pkl" = ["S102", "S101-S103", "s102"]\n'
    )

    config = ModelAuditConfig.load(config_path)
    assert config.suppress == {"S101"}
    assert config.ignore["other.pkl"] == ["S102", "S101", "S103"]
    assert config.is_suppressed("S201", "nested/model.pkl")
    assert not config.is_suppressed("S201", "nested/other.pkl")


def test_find_local_config_for_paths_uses_shared_ancestor(tmp_path: Path) -> None:
    """All scanned paths under the same config root should resolve one candidate."""
    root = tmp_path / "repo"
    nested = root / "models" / "nested"
    sibling = root / "models" / "other"
    nested.mkdir(parents=True)
    sibling.mkdir(parents=True)
    (root / ".modelaudit.toml").write_text('suppress = ["S710"]\n')
    first_file = nested / "model.pkl"
    second_file = sibling / "model.pkl"
    first_file.write_bytes(b"test")
    second_file.write_bytes(b"other")

    candidate = find_local_config_for_paths([str(first_file), str(second_file)])

    assert candidate is not None
    assert candidate.config_dir == root
    assert candidate.config_path == root / ".modelaudit.toml"


def test_find_local_config_for_paths_returns_none_for_mixed_roots(tmp_path: Path) -> None:
    """Mixed local config roots should not auto-resolve to any one candidate."""
    repo_one = tmp_path / "repo-one"
    repo_two = tmp_path / "repo-two"
    (repo_one / "models").mkdir(parents=True)
    (repo_two / "models").mkdir(parents=True)
    (repo_one / ".modelaudit.toml").write_text('suppress = ["S710"]\n')
    (repo_two / ".modelaudit.toml").write_text('suppress = ["S801"]\n')
    first = repo_one / "models" / "model-one.pkl"
    second = repo_two / "models" / "model-two.pkl"
    first.write_bytes(b"one")
    second.write_bytes(b"two")

    candidate = find_local_config_for_paths([str(first), str(second)])

    assert candidate is None


def test_trusted_config_store_invalidates_when_config_changes(tmp_path: Path) -> None:
    """Changing a trusted config should require trust to be re-established."""
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    config_path = repo_root / ".modelaudit.toml"
    config_path.write_text('suppress = ["S710"]\n')
    store = TrustedConfigStore(tmp_path / "cache" / "trusted_local_configs.json")

    candidate = find_local_config_for_paths([str(config_path)])
    assert candidate is not None

    store.trust(candidate)
    assert store.is_trusted(candidate)

    config_path.write_text('suppress = ["S801"]\n')

    assert not store.is_trusted(candidate)


def test_trusted_config_store_rejects_broken_symlink_ancestor(tmp_path: Path, requires_symlinks: None) -> None:
    """Trust records should not be written through broken symlink ancestors."""
    cache_root = tmp_path / "redirected-cache"
    cache_root.symlink_to(tmp_path / "missing-cache", target_is_directory=True)

    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    config_path = repo_root / ".modelaudit.toml"
    config_path.write_text('suppress = ["S710"]\n')
    candidate = find_local_config_for_paths([str(config_path)])

    assert candidate is not None

    store = TrustedConfigStore(cache_root / "trusted_local_configs.json")
    store.trust(candidate)

    assert not store.store_path.exists()


class TestScanResultIntegration:
    """Test integration with ScanResult class."""

    def setup_method(self):
        """Reset config before each test."""
        reset_config()

    def test_add_issue_with_auto_detection(self):
        """Test that issues auto-detect rule codes."""
        result = ScanResult("test_scanner")
        result.add_issue("import os", severity=IssueSeverity.CRITICAL)

        assert len(result.issues) == 1
        assert result.issues[0].rule_code == "S101"
        assert result.issues[0].message == "import os"

    def test_add_issue_with_explicit_rule(self):
        """Test adding issue with explicit rule code."""
        result = ScanResult("test_scanner")
        result.add_issue("Custom message", severity=IssueSeverity.WARNING, rule_code="S301")

        assert len(result.issues) == 1
        assert result.issues[0].rule_code == "S301"

    def test_add_issue_with_suppression(self):
        """Test that suppressed rules are not added."""
        config = ModelAuditConfig()
        config.suppress = {"S710"}
        set_config(config)

        result = ScanResult("test_scanner")
        result.add_issue("entropy high", severity=IssueSeverity.INFO)

        # Should be suppressed (S710 matches entropy patterns)
        assert len(result.issues) == 0

    def test_add_issue_with_severity_override(self):
        """Test that severity overrides work."""
        config = ModelAuditConfig()
        config.severity = {"S301": Severity.CRITICAL}
        set_config(config)

        result = ScanResult("test_scanner")
        result.add_issue("import socket", severity=IssueSeverity.WARNING)

        assert len(result.issues) == 1
        # Should be upgraded to CRITICAL
        assert result.issues[0].severity == IssueSeverity.CRITICAL

    @pytest.mark.parametrize(
        ("code", "expression"),
        [
            ("S111", "pty.spawn(cmd)"),
            ("S112", "code.InteractiveInterpreter()"),
            ("S113", "types.CodeType()"),
            ("S114", "ast.parse(source)"),
        ],
    )
    def test_import_suppression_does_not_hide_unrelated_findings(self, code: str, expression: str) -> None:
        """A model name can contain Python syntax without being an import finding."""
        set_config(ModelAuditConfig.from_cli_args(suppress=[code]))
        result = ScanResult("test_scanner")
        result.add_issue(expression, severity=IssueSeverity.CRITICAL)
        assert not result.issues

        message = f"Model name blocked by policy: quarantined-{expression}"
        result.add_issue(message, severity=IssueSeverity.CRITICAL)
        assert [(issue.message, issue.severity) for issue in result.issues] == [(message, IssueSeverity.CRITICAL)]

    def test_add_check_with_rule_detection(self):
        """Test that checks also detect rules."""
        result = ScanResult("test_scanner")
        result.add_check(
            name="Import Check", passed=False, message="import subprocess", severity=IssueSeverity.CRITICAL
        )

        assert len(result.issues) == 1
        assert result.issues[0].rule_code == "S103"

    def test_failed_check_payload_is_retained_but_not_logged(self, caplog: pytest.LogCaptureFixture) -> None:
        """Finding messages remain reportable without being copied into logs."""
        sensitive_message = "detected credential=production-secret"
        result = ScanResult("test_scanner")

        with caplog.at_level(logging.CRITICAL, logger="modelaudit.scanners"):
            result.add_check(
                name="Credential Check",
                passed=False,
                message=sensitive_message,
                severity=IssueSeverity.CRITICAL,
            )

        assert result.issues[0].message == sensitive_message
        assert "production-secret" not in caplog.text
        assert "Security finding recorded" in caplog.text

    def test_suppressed_check_payload_is_not_logged(self, caplog: pytest.LogCaptureFixture) -> None:
        """Suppressed findings must not disclose their payload through debug logs."""
        config = ModelAuditConfig()
        config.suppress = {"S301"}
        set_config(config)
        result = ScanResult("test_scanner")

        with caplog.at_level(logging.DEBUG, logger="modelaudit.scanners"):
            result.add_check(
                name="Suppressed Check",
                passed=False,
                message="sensitive-token=production-secret",
                severity=IssueSeverity.WARNING,
                rule_code="S301",
            )

        assert not result.issues
        assert "production-secret" not in caplog.text
        assert "Suppressed security finding" in caplog.text

    def test_passed_check_payload_is_retained_but_not_logged(self, caplog: pytest.LogCaptureFixture) -> None:
        """Successful check details remain structured data rather than log output."""
        sensitive_message = "checked path containing production-secret"
        result = ScanResult("test_scanner")

        with caplog.at_level(logging.DEBUG, logger="modelaudit.scanners"):
            result.add_check(name="Path Check", passed=True, message=sensitive_message)

        assert result.checks[0].message == sensitive_message
        assert "production-secret" not in caplog.text
        assert "Security check passed" in caplog.text

    def test_issue_string_representation(self):
        """Test that issues display with rule codes."""
        issue = Issue(
            message="import os",
            severity=IssueSeverity.CRITICAL,
            rule_code="S101",
            location=None,
            details={},
            why=None,
            type=None,
        )

        issue_str = str(issue)
        assert "[S101]" in issue_str
        assert "CRITICAL" in issue_str
        assert "import os" in issue_str


class TestRulePatterns:
    """Test that rule patterns match expected messages."""

    def test_code_execution_patterns(self) -> None:
        """Test S100-S199 patterns."""
        test_cases = [
            ("import os", "S101"),
            ("from os import system", "S101"),
            ("import sys", "S102"),
            ("import subprocess", "S103"),
            ("eval(code)", "S104"),
            ("exec(code)", "S104"),
            ("compile(source)", "S105"),
            ("__import__('os')", "S101"),  # Matches S101 pattern first
            ("import importlib", "S107"),
            ("import runpy", "S108"),
            ("import webbrowser", "S109"),
            ("import ctypes", "S110"),
            ("pty.spawn('/bin/sh')", "S111"),
            ("code.InteractiveConsole()", "S112"),
            ("types.FunctionType(code, globals())", "S113"),
            ("ast.parse(source)", "S114"),
        ]

        for message, expected_code in test_cases:
            match = RuleRegistry.find_matching_rule(message)
            assert match is not None, f"No match for '{message}'"
            code, _ = match
            assert code == expected_code, f"Expected {expected_code} for '{message}', got {code}"

    def test_pickle_patterns(self):
        """Test S200-S299 patterns."""
        test_cases = [
            ("pickle opcode REDUCE detected", "S201"),
            ("dangerous INST opcode", "S202"),
            ("pickle OBJ found", "S203"),
            ("NEWOBJ opcode", "S204"),
            ("NEWOBJ_EX opcode", "S204"),
            ("STACK_GLOBAL opcode", "S205"),
            ("GLOBAL opcode imports module", "S206"),
        ]

        for message, expected_code in test_cases:
            match = RuleRegistry.find_matching_rule(message)
            assert match is not None, f"No match for '{message}'"
            code, _ = match
            assert code == expected_code, f"Expected {expected_code} for '{message}', got {code}"


def test_local_config_stops_at_same_directory(tmp_path: Path) -> None:
    """Do not allocate every ancestor when the current directory already has a policy."""
    from unittest.mock import patch

    path = tmp_path / ".modelaudit.toml"
    path.write_text('suppress = ["S710"]\n')
    with patch.object(Path, "parents") as parents:
        candidate = find_local_config_for_paths([str(tmp_path)])

    assert candidate is not None and candidate.config_path == path.resolve()
    parents.__iter__.assert_not_called()
