"""Consistency checks for scanner rule code literals."""

import ast
import re
from pathlib import Path

from modelaudit.rules import RuleRegistry

SCANNERS_DIR = Path(__file__).resolve().parents[2] / "modelaudit" / "scanners"


def _extract_literal_rule_codes(path: Path) -> set[str]:
    """Check explicit rule_code arguments and the mapper's lookup tables and return values."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    codes: set[str] = set()
    is_mapper = path.name == "rule_mapper.py"
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "rule_code":
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                code = node.value.value.strip().upper()
                if code.startswith("S"):
                    codes.add(code)
        elif (
            is_mapper
            and isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and re.fullmatch(r"S\d{3,4}", node.value)
        ):
            codes.add(node.value)
    return codes


def test_scanner_literal_rule_codes_are_registered() -> None:
    """All literal scanner rule codes should exist in RuleRegistry."""
    known_codes = RuleRegistry.get_all_rules().keys()
    unknown_by_file: dict[str, list[str]] = {}

    for scanner_file in SCANNERS_DIR.glob("*.py"):
        if scanner_file.name == "__init__.py":
            continue

        unknown_codes = sorted(_extract_literal_rule_codes(scanner_file) - known_codes)
        if unknown_codes:
            unknown_by_file[scanner_file.name] = unknown_codes

    assert not unknown_by_file, f"Scanner files contain unknown rule code literals: {unknown_by_file}"
