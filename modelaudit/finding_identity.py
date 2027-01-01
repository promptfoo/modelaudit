"""Retain producer-derived identity inputs separately from displayed evidence."""

from collections.abc import Mapping
from typing import Any

_FIELDS = frozenset({"message", "location", "type", "rule_code", "name"})
DETAIL_FIELDS = frozenset(
    {"evidence_fingerprint", "zip_entry_id", "zip_entry", "check_consolidation_key", "archive_source", "pickle_source"}
)


def post_budget_global_key(details: dict[str, Any]) -> tuple[str, str, bool, int] | None:
    """Use the symbol at a shared opcode offset, independent of its display number."""
    code = details.get("pickle_rule_code")
    if type(code) is not str or code != "POST_BUDGET_GLOBAL":
        return None
    module, name = details.get("module"), details.get("name")
    if type(module) is not str or type(name) is not str:
        return None
    # PickleScan promotes the symbol, but leaves proximity on the innermost finding.
    seen: set[int] = set()
    while isinstance(nested := details.get("nested_details"), dict) and id(nested) not in seen:
        seen.add(id(nested))
        details = nested
    # Archive rewriting can put a direct and a nested reference at the same location.
    return module, name, details.get("reduce_proximate") is True, len(seen)


def readme_adjusted_occurrence(details: dict[str, Any]) -> str | int | None:
    """Identify README occurrences that could coincide after a severity adjustment."""
    if details.get("readme_severity_adjusted") is not True:
        return None
    fingerprint = details.get("evidence_fingerprint")
    if isinstance(fingerprint, str) and fingerprint:
        return fingerprint
    position = details.get("position")
    return position if type(position) is int and position >= 0 else None


def finding_identity(record: Any) -> Any:
    """Return an identity copy, accepting only producer-stamped record metadata."""
    mapping = isinstance(record, Mapping)
    metadata = record.get("finding_identity") if mapping else getattr(record, "finding_identity", None)
    if not isinstance(metadata, dict):
        return record
    producer = metadata.get("producer")
    if not isinstance(producer, str) or producer not in {
        "mlflow_acquisition",
        "directory_owner",
        "stream",
        "huggingface_acquisition",
        "check_consolidation",
    }:
        return record
    fields = metadata.get("fields")
    if not isinstance(fields, dict):
        return record
    updates: dict[str, Any] = {
        name: value for name, value in fields.items() if name in _FIELDS and isinstance(value, str)
    }
    details = fields.get("details")
    if isinstance(details, dict):
        original = record.get("details", {}) if mapping else record.details
        updates["details"] = {
            **(original if isinstance(original, dict) else {}),
            **{name: value for name, value in details.items() if name in DETAIL_FIELDS and isinstance(value, str)},
        }
    return {**record, **updates} if mapping else record.model_copy(update=updates)


def preserve_finding_identity(record: Any, producer: str, **fields: Any) -> None:
    """Store only identity inputs changed by raw evidence presentation."""
    get = record.get if isinstance(record, dict) else lambda name: getattr(record, name, None)
    changed = {name: value for name, value in fields.items() if name != "details" and value != get(name)}
    if isinstance(fields.get("details"), dict):
        details = {
            name: value for name, value in fields["details"].items() if value != (get("details") or {}).get(name)
        }
        if details:
            changed["details"] = details
    if changed:
        metadata = {"producer": producer, "fields": changed}
        if isinstance(record, dict):
            record["finding_identity"] = metadata
        else:
            record.finding_identity = metadata
