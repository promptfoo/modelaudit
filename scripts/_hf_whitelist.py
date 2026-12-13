"""Shared Hugging Face whitelist download and Python source boundaries."""

import json
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.request import Request

MODELS_PER_PAGE = 30


def page_count(count: int) -> int:
    return (count + MODELS_PER_PAGE - 1) // MODELS_PER_PAGE


def fetch_page(url: str, resource: str, open_url: Callable[..., Any]) -> dict[str, Any]:
    request = Request(url, headers={"User-Agent": "ModelAudit/1.0"})
    with open_url(request, timeout=30) as response:
        data = json.loads(response.read().decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Hugging Face {resource} response must be a JSON object")
        return data


def append_page(model_ids: list[str], page: dict[str, Any], limit: int | None) -> None:
    """Keep IDs collected before a malformed row. Only an explicit nonzero limit caps a page."""
    for model in page.get("models", []):
        if limit and len(model_ids) >= limit:
            break
        if model_id := model.get("id"):
            model_ids.append(model_id)


def _validated_ids(model_ids: Iterable[str]) -> Iterator[str]:
    for model_id in model_ids:
        if not isinstance(model_id, str):
            raise ValueError("Model IDs must be strings")
        yield model_id


def write_module(
    model_ids: Iterable[str], output_path: Path, *, organizations: dict[str, list[str]] | None = None
) -> None:
    """Render one of the two fixed whitelist modules. Quote even names in comments as JSON."""
    validated = _validated_ids(model_ids)
    ids = sorted(validated if organizations is None else set(validated))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    generated = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    if organizations is None:
        stats = f"Total models: {len(ids)}"
        set_name = "POPULAR_MODELS"
        predicate = "is_popular_model"
        membership = "in the popular models whitelist"
        description = "in the whitelist"
        example = '"bert-base-uncased" or "openai/whisper-large"'
        revision = "'@'"
        header = f'''"""
HuggingFace Popular Models Whitelist

This module contains a whitelist of the top {len(ids)} most downloaded models
from HuggingFace. These models are widely used and trusted by the community,
so security findings for these models are downgraded to INFO severity.

Generated: {generated}
Source: https://huggingface.co/models-json?sort=downloads
{stats}

This whitelist is used by ModelAudit to reduce false positives when scanning
popular, well-established models. Users can disable this behavior via the
'use_hf_whitelist' configuration option.
"""

# Set of model IDs (author/model-name format)'''
    else:
        stats = f"Total organizations: {len(organizations)}\nTotal unique models: {len(ids)}"
        set_name = "ORGANIZATION_MODELS"
        predicate = "is_from_trusted_organization"
        membership = description = "from a trusted organization"
        example = '"hf-internal-testing/tiny-bert"'
        revision = '"@"'
        org_summary = "\n".join(
            f"#   - {json.dumps(org, ensure_ascii=False)}: {len(models)} models"
            for org, models in sorted(organizations.items())
        )
        header = f'''"""
HuggingFace Trusted Organizations Whitelist

This module contains a whitelist of models from trusted HuggingFace organizations.
These organizations are well-established and their models are considered safe,
so security findings for these models are downgraded to INFO severity.

Generated: {generated}
Source: HuggingFace Organizations API
{stats}

This whitelist is used by ModelAudit to reduce false positives when scanning
models from trusted organizations. Users can disable this behavior via the
'use_hf_whitelist' configuration option.
"""

# Organizations included:
{org_summary}

# Set of model IDs from trusted organizations'''

    literals = "".join(f"    {json.dumps(model_id, ensure_ascii=False)},\n" for model_id in ids)
    content = f'''{header}
{set_name}: set[str] = {{
{literals}}}


def {predicate}(model_id: str | None) -> bool:
    """
    Check if a model ID is {membership}.

    Args:
        model_id: HuggingFace model ID (e.g., {example})

    Returns:
        True if the model is {description}, False otherwise
    """
    if not model_id:
        return False

    # Normalize the model ID (remove any revision/branch info)
    # e.g., "author/model@main" -> "author/model"
    normalized_id = model_id.split({revision})[0].strip()

    return normalized_id in {set_name}
'''
    output_path.write_text(content, encoding="utf-8")
    print(f"\nWhitelist module written to: {output_path}")
    print(stats)
