#!/usr/bin/env python3
"""
Script to fetch the top N models from HuggingFace by downloads.

This script queries the HuggingFace API to get the most popular models
and generates a whitelist module that can be used by ModelAudit to
downgrade security findings for well-established, widely-used models.

Usage:
    python scripts/fetch_hf_top_models.py --count 2000 --output modelaudit/whitelists/huggingface_popular.py
"""

import argparse
import sys
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.error import URLError
from urllib.request import urlopen

if TYPE_CHECKING:
    from scripts import _hf_whitelist as hf
else:
    # Direct -I/-P execution may omit the script directory. Never import a namesake from sys.path.
    spec = spec_from_file_location("_hf_whitelist", Path(__file__).resolve().with_name("_hf_whitelist.py"))
    assert spec is not None and spec.loader is not None
    hf = module_from_spec(spec)
    spec.loader.exec_module(hf)


def fetch_models_page(page: int, sort: str = "downloads") -> dict[str, Any]:
    """Fetch a single page of models from HuggingFace API."""
    url = f"https://huggingface.co/models-json?p={page}&sort={sort}&withCount=true"

    try:
        return hf.fetch_page(url, "models", urlopen)
    except URLError as e:
        print(f"Error fetching page {page}: {e}", file=sys.stderr)
        raise


def fetch_top_models(count: int) -> list[str]:
    """
    Fetch the top N models from HuggingFace by downloads.

    Args:
        count: Number of top models to fetch

    Returns:
        List of model IDs (e.g., "author/model-name")
    """
    pages_needed = hf.page_count(count)
    model_ids: list[str] = []

    print(f"Fetching top {count} models from HuggingFace...")
    print(f"Will fetch {pages_needed} pages ({hf.MODELS_PER_PAGE} models per page)")

    for page in range(pages_needed):
        print(f"Fetching page {page + 1}/{pages_needed}...", end=" ")
        try:
            hf.append_page(model_ids, fetch_models_page(page), count)
            print(f"✓ ({len(model_ids)} total)")

            if len(model_ids) >= count:
                break

        except Exception as e:
            print(f"✗ Error: {e}", file=sys.stderr)

    print(f"\nSuccessfully fetched {len(model_ids)} model IDs")
    return model_ids


def generate_whitelist_module(model_ids: list[str], output_path: Path) -> None:
    """Generate the popular models whitelist in stable model ID order."""
    hf.write_module(model_ids, output_path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Fetch top HuggingFace models and generate whitelist module")
    parser.add_argument("--count", type=int, default=2000, help="Number of top models to fetch (default: 2000)")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("modelaudit/whitelists/huggingface_popular.py"),
        help="Output path for the whitelist module",
    )

    args = parser.parse_args()

    try:
        # Fetch the models
        model_ids = fetch_top_models(args.count)

        if not model_ids:
            print("Error: No models fetched!", file=sys.stderr)
            sys.exit(1)

        # Generate the module
        generate_whitelist_module(model_ids, args.output)

        print("\n✓ Done!")

    except KeyboardInterrupt:
        print("\n\nInterrupted by user", file=sys.stderr)
        sys.exit(130)
    except Exception as e:
        print(f"\nError: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
