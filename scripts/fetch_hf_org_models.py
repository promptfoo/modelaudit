#!/usr/bin/env python3
"""
Script to fetch models from trusted HuggingFace organizations.

This script queries the HuggingFace API to get all models from trusted
organizations (like hf-internal-testing, facebook, google, etc.) and
generates a whitelist module.

Usage:
    python scripts/fetch_hf_org_models.py --output modelaudit/whitelists/huggingface_organizations.py
"""

import argparse
import sys
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.error import HTTPError
from urllib.request import urlopen

if TYPE_CHECKING:
    from scripts import _hf_whitelist as hf
else:
    # Direct -I/-P execution may omit the script directory. Never import a namesake from sys.path.
    spec = spec_from_file_location("_hf_whitelist", Path(__file__).resolve().with_name("_hf_whitelist.py"))
    assert spec is not None and spec.loader is not None
    hf = module_from_spec(spec)
    spec.loader.exec_module(hf)

# List of trusted organizations whose models should be whitelisted
TRUSTED_ORGANIZATIONS = [
    "hf-internal-testing",  # HuggingFace's internal testing models
    "facebook",  # Meta/Facebook AI
    "FacebookAI",  # Meta/Facebook AI (alternative name)
    "google",  # Google AI
    "openai",  # OpenAI
    "microsoft",  # Microsoft
    "huggingface",  # HuggingFace's own models
    "stabilityai",  # Stability AI
    "EleutherAI",  # EleutherAI
    "bigscience",  # BigScience
    "nvidia",  # NVIDIA
    "meta-llama",  # Meta's LLaMA models
    "mistralai",  # Mistral AI
    "anthropic",  # Anthropic (Claude)
    "sentence-transformers",  # Sentence Transformers
    "bert-base-uncased",  # BERT models
    "OpenAssistant",  # Open Assistant
    "bigcode",  # BigCode
    "tiiuae",  # Technology Innovation Institute (Falcon)
    "CompVis",  # Computer Vision models (Stable Diffusion)
]


def fetch_organization_models_page(org: str, page: int) -> dict[str, Any]:
    """Fetch a single page of models from a HuggingFace organization."""
    url = f"https://huggingface.co/api/organizations/{org}/models-json?p={page}&sort=modified&withCount=true"

    try:
        return hf.fetch_page(url, "organization", urlopen)
    except Exception as e:
        if isinstance(e, HTTPError) and e.code == 404:
            print(f"Organization '{org}' not found", file=sys.stderr)
            return {"models": [], "numTotalItems": 0}
        print(f"Error fetching page {page} for org '{org}': {e}", file=sys.stderr)
        raise


def fetch_organization_models(org: str, max_models: int | None = None) -> list[str]:
    """
    Fetch all models from a HuggingFace organization.

    Args:
        org: Organization name
        max_models: Maximum number of models to fetch (None = all)

    Returns:
        List of model IDs
    """
    model_ids: list[str] = []

    print(f"\nFetching models from organization: {org}")

    try:
        # Get first page to determine total count
        first_page = fetch_organization_models_page(org, 0)
        total_count = first_page.get("numTotalItems", 0)

        if total_count == 0:
            print(f"  No models found for organization '{org}'")
            return []

        # Determine how many models to fetch
        target_count = min(total_count, max_models) if max_models else total_count
        pages_needed = hf.page_count(target_count)

        print(f"  Total models: {total_count}, fetching: {target_count}")
        print(f"  Fetching {pages_needed} pages...")

        hf.append_page(model_ids, first_page, max_models)
        for page in range(1, pages_needed):
            if max_models and len(model_ids) >= max_models:
                break

            print(f"  Fetching page {page + 1}/{pages_needed}...", end=" ")
            try:
                hf.append_page(model_ids, fetch_organization_models_page(org, page), max_models)
                print(f"✓ ({len(model_ids)} total)")

            except Exception as e:
                print(f"✗ Error: {e}", file=sys.stderr)

        print(f"  Successfully fetched {len(model_ids)} model IDs from '{org}'")
        return model_ids

    except Exception as e:
        print(f"  Error fetching models from '{org}': {e}", file=sys.stderr)
        return []


def fetch_all_organizations(organizations: list[str], max_per_org: int | None = None) -> dict[str, list[str]]:
    """
    Fetch models from multiple organizations.

    Args:
        organizations: List of organization names
        max_per_org: Maximum models per organization (None = all)

    Returns:
        Dictionary mapping org name to list of model IDs
    """
    all_models: dict[str, list[str]] = {}

    print(f"Fetching models from {len(organizations)} organizations...")

    for org in organizations:
        models = fetch_organization_models(org, max_per_org)
        if models:
            all_models[org] = models

    return all_models


def generate_whitelist_module(org_models: dict[str, list[str]], output_path: Path) -> None:
    """Generate the organization whitelist with per-organization counts."""
    if any(not isinstance(org, str) for org in org_models):
        raise ValueError("Organization names must be strings")
    ids = (model_id for models in org_models.values() for model_id in models)
    hf.write_module(ids, output_path, organizations=org_models)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Fetch models from trusted HuggingFace organizations and generate whitelist module"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("modelaudit/whitelists/huggingface_organizations.py"),
        help="Output path for the whitelist module",
    )
    parser.add_argument(
        "--max-per-org",
        type=int,
        default=None,
        help="Maximum models to fetch per organization (default: all)",
    )
    parser.add_argument(
        "--orgs",
        nargs="+",
        default=TRUSTED_ORGANIZATIONS,
        help="List of organizations to fetch (default: predefined trusted list)",
    )

    args = parser.parse_args()

    try:
        # Fetch models from organizations
        org_models = fetch_all_organizations(args.orgs, args.max_per_org)

        if not org_models:
            print("Error: No models fetched from any organization!", file=sys.stderr)
            sys.exit(1)

        # Generate the module
        generate_whitelist_module(org_models, args.output)

        print("\n✓ Done!")

    except KeyboardInterrupt:
        print("\n\nInterrupted by user", file=sys.stderr)
        sys.exit(130)
    except Exception as e:
        print(f"\nError: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
