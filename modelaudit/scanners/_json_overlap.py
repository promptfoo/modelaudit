"""Supplemental JSON analyses for MXNet, XGBoost and inconclusive routing."""

from collections.abc import Callable
from typing import Any

from ..scanner_selection import add_scanner_selection_skip_check, policy_from_config
from .base import INCONCLUSIVE_SCAN_OUTCOME, BaseScanner, ScanResult


def _merge_owner(result: ScanResult, child: ScanResult) -> None:
    """Retain earlier incomplete coverage even if the next scanner succeeds."""
    existing_reasons = list(result.metadata.get("scan_outcome_reasons", []))
    result.merge(child)
    for reason in existing_reasons:
        BaseScanner._mark_inconclusive_reason_first(result, reason, INCONCLUSIVE_SCAN_OUTCOME)


def scan_json_overlap(
    path: str,
    result: ScanResult,
    config: dict[str, Any],
    *,
    jax_config: dict[str, Any] | None,
    jinja_config: dict[str, Any] | None,
    merge: Callable[[ScanResult, ScanResult], None] = _merge_owner,
) -> None:
    """Run applicable JSON scanners once, preserving selection and coverage evidence."""
    from .jax_checkpoint_scanner import JaxCheckpointScanner
    from .jinja2_template_scanner import Jinja2TemplateScanner
    from .manifest_scanner import ManifestScanner

    selection = policy_from_config(config)

    def scan(scanner: type[BaseScanner], label: str, options: dict[str, Any]) -> ScanResult | None:
        if not selection.allows(scanner.name):
            if selection.active:
                add_scanner_selection_skip_check(
                    result, path, scanner.name, selection, context=f"overlapping {label} JSON analysis"
                )
            return None

        child = scanner(config=options).scan(path)
        merge(result, child)
        return child

    if jax_config is not None:
        scan(JaxCheckpointScanner, "JAX", jax_config)
    if ManifestScanner.can_handle(path):
        manifest = scan(ManifestScanner, "manifest", config)
        # A complete manifest scan already covers its embedded templates.
        if manifest is not None and manifest.metadata.get("analysis_incomplete") is not True:
            return
    if jinja_config is not None and Jinja2TemplateScanner.can_handle(path):
        scan(Jinja2TemplateScanner, "Jinja", jinja_config)
