"""Filename-based analyses that also apply to MXNet and XGBoost JSON."""

from typing import Any

from ..scanner_selection import add_scanner_selection_skip_check, policy_from_config
from ..utils.file.detection import has_jax_json_checkpoint_structure, huggingface_tokenizer_json_has_jax_route_evidence
from .base import INCONCLUSIVE_SCAN_OUTCOME, BaseScanner, ScanResult


def _merge_owner(result: ScanResult, child: ScanResult) -> None:
    """Merging the next report must not erase earlier incomplete coverage."""
    reasons = list(result.metadata.get("scan_outcome_reasons", []))
    result.merge(child)
    for reason in reasons:
        BaseScanner._mark_inconclusive_reason_first(result, reason, INCONCLUSIVE_SCAN_OUTCOME)


def scan_json_overlaps(
    path: str,
    result: ScanResult,
    config: dict[str, Any],
    payload: object | None = None,
    *,
    from_xgboost: bool,
) -> None:
    """Keep scanner calls at the original depth for recursion-limited JSON parsers."""
    from .jax_checkpoint_scanner import (
        JAX_SKIP_JINJA_JSON_OVERLAP_CONFIG_KEY,
        JAX_SKIP_XGBOOST_JSON_OVERLAP_CONFIG_KEY,
        JaxCheckpointScanner,
    )
    from .jinja2_template_scanner import JINJA_SKIP_JAX_JSON_OVERLAP_CONFIG_KEY, Jinja2TemplateScanner
    from .manifest_scanner import ManifestScanner

    selection = policy_from_config(config)

    def allowed(name: str, label: str) -> bool:
        if selection.allows(name):
            return True
        if selection.active:
            add_scanner_selection_skip_check(
                result, path, name, selection, context=f"overlapping {label} JSON analysis"
            )
        return False

    has_jax = payload is not None and has_jax_json_checkpoint_structure(payload)
    if from_xgboost:
        from .xgboost_scanner import (
            XGBOOST_SKIP_JAX_JSON_OVERLAP_CONFIG_KEY,
            XGBOOST_SKIP_JINJA_JSON_OVERLAP_CONFIG_KEY,
        )

        if payload is None:
            has_jax = huggingface_tokenizer_json_has_jax_route_evidence(path)
        if config.get(XGBOOST_SKIP_JAX_JSON_OVERLAP_CONFIG_KEY) is True:
            has_jax = False

    if has_jax and allowed("jax_checkpoint", "JAX"):
        jax_config = config
        if from_xgboost:
            jax_config = dict(config)
            jax_config[JAX_SKIP_JINJA_JSON_OVERLAP_CONFIG_KEY] = True
            jax_config[JAX_SKIP_XGBOOST_JSON_OVERLAP_CONFIG_KEY] = True
        _merge_owner(result, JaxCheckpointScanner(config=jax_config).scan(path))

    if ManifestScanner.can_handle(path) and allowed("manifest", "manifest"):
        manifest = ManifestScanner(config=config).scan(path)
        _merge_owner(result, manifest)
        # A complete manifest scan already covers embedded templates.
        if manifest.metadata.get("analysis_incomplete") is not True:
            return

    if from_xgboost and config.get(XGBOOST_SKIP_JINJA_JSON_OVERLAP_CONFIG_KEY) is True:
        return
    if Jinja2TemplateScanner.can_handle(path) and allowed("jinja2_template", "Jinja"):
        jinja_config = config
        if from_xgboost:
            jinja_config = dict(config)
            skip = JINJA_SKIP_JAX_JSON_OVERLAP_CONFIG_KEY if has_jax else JAX_SKIP_XGBOOST_JSON_OVERLAP_CONFIG_KEY
            jinja_config[skip] = True
        _merge_owner(result, Jinja2TemplateScanner(config=jinja_config).scan(path))
