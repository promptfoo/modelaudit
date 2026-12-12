"""Read the comparison fields of a previous local ModelAudit SARIF report."""

import hashlib
import json
import math
import os
import re
import stat
from pathlib import Path, PureWindowsPath
from typing import Any

from modelaudit.utils._path_hardening import _file_stat_matches
from modelaudit.utils.helpers.json_limits import validate_json_structural_limits

_MAX_BYTES = 16 * 1024 * 1024

# Full result digest and (rule, locations, level, primary fingerprint).
ResultKey = tuple[bytes, tuple[str, bytes, str, str]]
SarifBaseline = list[ResultKey]


def _digest(value: object) -> bytes:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).digest()


def result_key(result: dict[str, Any]) -> ResultKey:
    content = {k: v for k, v in result.items() if k not in {"baselineState", "ruleIndex"}}
    return _digest(content), (
        result["ruleId"],
        _digest(result["locations"]),
        result["level"],
        result["partialFingerprints"]["primaryLocationLineHash"],
    )


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key in SARIF baseline")
    return obj


def _integer(text: str) -> int:
    if len(text) > 4300:
        raise ValueError("Oversized integer in SARIF baseline")
    return int(text)


def _finite_number(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("Non-finite number in SARIF baseline")
    return number


def _validate_result(result: Any, rules: list[Any]) -> ResultKey:
    index = result["ruleIndex"]
    if (
        type(index) is not int
        or not 0 <= index < len(rules)
        or not isinstance(result["ruleId"], str)
        or not result["ruleId"]
        or result["ruleId"] != rules[index]["id"]
        or result["level"] not in ("error", "warning", "note", "none")
        or not isinstance(result["message"]["text"], str)
        or result.get("baselineState", "new") not in ("new", "unchanged", "updated")
        or not isinstance(result["locations"], list)
        or not re.fullmatch("[0-9a-f]{16}", result["partialFingerprints"]["primaryLocationLineHash"])
    ):
        raise ValueError("Invalid ModelAudit SARIF result")
    for location in result["locations"]:
        if not isinstance(location["physicalLocation"]["artifactLocation"]["uri"], str):
            raise ValueError("Invalid ModelAudit SARIF location")
    return result_key(result)


def load_sarif_baseline(path: Path) -> SarifBaseline:
    """Read one bounded report without resolving any of its artifact references."""
    if PureWindowsPath(path).drive.startswith("\\\\"):
        raise ValueError("Expected a local SARIF baseline path")
    expected = path.lstat()
    if not stat.S_ISREG(expected.st_mode) or expected.st_size > _MAX_BYTES:
        raise ValueError("SARIF baseline must be a regular file of at most 16 MiB")

    def opener(name: str, flags: int) -> int:
        return os.open(name, flags | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))

    with open(path, "rb", opener=opener) as stream:
        before = os.fstat(stream.fileno())
        if not _file_stat_matches(before, expected, cross_view=True):
            raise ValueError("SARIF baseline changed before read")
        raw = stream.read(before.st_size + 1)
        if len(raw) != before.st_size or not _file_stat_matches(before, os.fstat(stream.fileno())):
            raise ValueError("SARIF baseline changed during read")

    validate_json_structural_limits(raw, 1_000_000, "SARIF baseline", field_weight=2)
    report = json.loads(
        raw.decode(),
        object_pairs_hook=_unique_keys,
        parse_int=_integer,
        parse_float=_finite_number,
        parse_constant=_finite_number,
    )
    try:
        runs = report["runs"]
        if report["version"] != "2.1.0" or not isinstance(runs, list) or len(runs) != 1:
            raise ValueError("Expected one SARIF 2.1.0 run")
        driver = runs[0]["tool"]["driver"]
        results = runs[0]["results"]
        if driver["name"] != "ModelAudit" or not isinstance(driver["rules"], list) or not isinstance(results, list):
            raise ValueError("Expected a ModelAudit run with rules and results")
        return [_validate_result(result, driver["rules"]) for result in results]
    except (KeyError, TypeError) as exc:
        raise ValueError("Missing or invalid ModelAudit SARIF comparison fields") from exc
