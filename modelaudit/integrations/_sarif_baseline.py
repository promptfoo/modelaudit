"""Read the comparison fields of a previous local ModelAudit SARIF report."""

import hashlib
import json
import math
import re
from pathlib import Path, PureWindowsPath
from typing import Any
from urllib.parse import quote

from modelaudit.utils._path_hardening import read_metadata_bytes
from modelaudit.utils.helpers.json_limits import unique_keys, validate_json_structural_limits

_MAX_BYTES = 16 * 1024 * 1024

# Full result digest and (rule, locations, level, primary fingerprint).
ResultKey = tuple[bytes, tuple[str, bytes, str, str]]
SarifBaseline = list[ResultKey]


def _digest(value: object) -> bytes:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).digest()


def result_key(result: dict[str, Any], prior_locations: set[bytes] | None = None) -> ResultKey:
    content = {k: v for k, v in result.items() if k not in {"baselineState", "ruleIndex"}}
    locations = content["locations"]
    match locations:
        case [{"physicalLocation": physical, "logicalLocations": [{"fullyQualifiedName": str(name)}]} as location]:
            # A member's line still distinguishes occurrences, even though it isn't a region of the archive.
            properties = result.get("properties")
            if isinstance(properties, dict) and "line" in properties and "region" not in physical:
                region = {"startLine": properties["line"], "startColumn": properties.get("column", 1)}
                physical = {**physical, "region": region}
                locations = [{**location, "physicalLocation": physical}]
            # Older reports used the entire logical name as the URI. Prefer a matching modern location.
            if prior_locations is not None and _digest(locations) not in prior_locations:
                uri = quote(Path(name).as_posix(), safe="/", errors="backslashreplace")
                artifact = {**physical["artifactLocation"], "uri": uri}
                locations = [{"physicalLocation": {**physical, "artifactLocation": artifact}}]
            content["locations"] = locations
    fingerprint = result["partialFingerprints"]["primaryLocationLineHash"]
    identity = (result["ruleId"], _digest(locations), result["level"], fingerprint)
    return _digest(content), identity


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
    raw = read_metadata_bytes(path, _MAX_BYTES, follow_symlinks=False, label="SARIF baseline")
    validate_json_structural_limits(raw, 1_000_000, "SARIF baseline", field_weight=2)
    report = json.loads(
        raw.decode(),
        object_pairs_hook=lambda pairs: unique_keys(pairs, "Duplicate JSON key in SARIF baseline"),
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
