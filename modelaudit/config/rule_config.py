"""
Configuration management for ModelAudit rule system.
Supports TOML-based configuration for suppressing rules and adjusting severity.
"""

from __future__ import annotations

import logging
import re
import tomllib
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

from ..rules import RuleRegistry, Severity

logger = logging.getLogger(__name__)

RULE_RANGE_PATTERN = re.compile(r"^S(\d+)-S(\d+)$")


def _expand_rule_codes(codes: list[str]) -> list[str]:
    """Expand rule ranges like S200-S299 into explicit codes."""
    expanded: list[str] = []
    for code in codes:
        match = RULE_RANGE_PATTERN.match(code)
        if match:
            start, end = match.groups()
            start_num, end_num = int(start), int(end)
            if end_num < start_num:
                logger.warning("Invalid rule range %s (end before start); skipping", code)
                continue
            if len(expanded) + end_num - start_num + 1 > 10_000:
                raise ValueError("Rule ranges expand to too many codes")
            expanded.extend(f"S{num}" for num in range(start_num, end_num + 1))
        else:
            expanded.append(code)
    return expanded


def _summarize_codes(codes: set[str], limit: int = 10) -> str:
    """Summarize a set of codes for warning logs."""
    sorted_codes = sorted(codes)
    if len(sorted_codes) <= limit:
        return ", ".join(sorted_codes)
    remaining = len(sorted_codes) - limit
    return f"{', '.join(sorted_codes[:limit])}, ... (+{remaining} more)"


@dataclass
class ModelAuditConfig:
    """Configuration for ModelAudit scanning."""

    suppress: set[str] = field(default_factory=set)
    severity: dict[str, Severity] = field(default_factory=dict)
    ignore: dict[str, list[str]] = field(default_factory=dict)
    options: dict[str, Any] = field(default_factory=dict)

    def copy(self) -> ModelAuditConfig:
        """Return a shallow copy of this configuration."""
        return ModelAuditConfig(
            suppress=set(self.suppress),
            severity=dict(self.severity),
            ignore={pattern: list(rules) for pattern, rules in self.ignore.items()},
            options=dict(self.options),
        )

    @classmethod
    def load(cls, path: Path | None = None, *, discover_local: bool = False) -> ModelAuditConfig:
        """Read an explicit path. Only search the working directory when opted in."""
        config = cls()
        candidates = [path] if path is not None else []
        if discover_local:
            candidates.extend((Path(".modelaudit.toml"), Path("pyproject.toml")))
        for candidate in candidates:
            if not candidate.exists():
                continue
            try:
                with candidate.open("rb") as handle:
                    data = tomllib.load(handle)
                if candidate.name == "pyproject.toml":
                    data = data.get("tool", {}).get("modelaudit", {})
                if isinstance(data, dict):
                    config._parse_config(data)
            except Exception as exc:
                logger.warning("Ignoring all rules in config %s: %s", candidate, exc)
                # Never return suppressions that were set before a parse failure.
                return cls()
            # A malformed higher-priority config must not enable local fallback.
            break
        return config

    def _parse_config(self, data: dict[str, Any]) -> None:
        """Parse TOML rules, warning on invalid entries instead of rejecting the file."""
        valid = RuleRegistry.get_all_rules().keys()

        def file_codes(codes: list[Any], pattern: str | None = None) -> list[str]:
            raw = [code.strip().upper() for code in codes if isinstance(code, str)]
            expanded = dict.fromkeys(_expand_rule_codes(raw))
            unknown = expanded.keys() - valid
            if pattern is not None:
                unknown.discard("ALL")
            if unknown:
                summary = _summarize_codes(unknown)
                if pattern is None:
                    logger.warning("Ignoring unknown suppress rule code(s): %s", summary)
                else:
                    logger.warning("Ignoring unknown ignore rule code(s) for pattern '%s': %s", pattern, summary)
            return [code for code in expanded if code not in unknown]

        suppress = data.get("suppress")
        if isinstance(suppress, list):
            self.suppress = set(file_codes(suppress))

        severity = data.get("severity")
        if isinstance(severity, dict):
            for rule_code, severity_str in severity.items():
                normalized_code = str(rule_code).strip().upper()
                if normalized_code not in valid:
                    logger.warning("Ignoring unknown severity override rule code: %s", normalized_code)
                    continue
                try:
                    self.severity[normalized_code] = Severity(str(severity_str).strip().upper())
                except ValueError:
                    logger.warning("Ignoring invalid severity '%s' for rule %s", severity_str, normalized_code)

        ignore = data.get("ignore")
        if isinstance(ignore, dict):
            # A later invalid range must not leave earlier suppressions active.
            patterns = {}
            for pattern, codes in ignore.items():
                if isinstance(codes, list) and (accepted := file_codes(codes, pattern)):
                    patterns[pattern] = accepted
            self.ignore = patterns

        if isinstance(data.get("options"), dict):
            self.options = data["options"]

    def is_suppressed(self, rule_code: str, file_path: str | None = None) -> bool:
        """Check global suppressions and globs matching either full path or basename."""
        if rule_code in self.suppress:
            return True
        if not file_path or not self.ignore:
            return False
        for pattern, rules in self.ignore.items():
            if (rule_code in rules or "ALL" in rules) and (
                fnmatch(file_path, pattern) or fnmatch(Path(file_path).name, pattern)
            ):
                return True
        return False

    def get_severity(self, rule_code: str, default: Severity) -> Severity:
        """Get the configured severity for a rule."""
        return self.severity.get(rule_code, default)

    @classmethod
    def from_cli_args(
        cls,
        suppress: list[str] | None = None,
        severity: dict[str, str] | None = None,
        *,
        base_config: ModelAuditConfig | None = None,
    ) -> ModelAuditConfig:
        """
        Create config from CLI arguments merged with file config.
        """
        config = base_config.copy() if base_config is not None else cls.load(discover_local=False)
        valid_rule_codes = RuleRegistry.get_all_rules().keys()

        if suppress:
            expanded_suppress = _expand_rule_codes(list(suppress))
            unknown_suppress = sorted({code for code in expanded_suppress if code not in valid_rule_codes})
            if unknown_suppress:
                unknown = ", ".join(unknown_suppress)
                raise ValueError(f"Unknown rule code(s) in --suppress: {unknown}")
            config.suppress.update(expanded_suppress)

        if severity:
            for rule_code, severity_str in severity.items():
                normalized_code = rule_code.upper()
                if normalized_code not in valid_rule_codes:
                    raise ValueError(f"Unknown rule code in --severity: {normalized_code}")
                try:
                    config.severity[normalized_code] = Severity(severity_str.upper())
                except (ValueError, AttributeError) as exc:
                    raise ValueError(
                        f"Invalid severity '{severity_str}' for rule {normalized_code}. "
                        "Use one of: CRITICAL, HIGH, MEDIUM, LOW, INFO."
                    ) from exc

        return config


_global_config: ModelAuditConfig | None = None


def get_config() -> ModelAuditConfig:
    """Get the global configuration instance."""
    global _global_config
    if _global_config is None:
        _global_config = ModelAuditConfig.load(discover_local=False)
    return _global_config


def set_config(config: ModelAuditConfig) -> None:
    """Set the global configuration instance."""
    global _global_config
    _global_config = config


def reset_config() -> None:
    """Reset the global configuration (useful for testing)."""
    global _global_config
    _global_config = None
