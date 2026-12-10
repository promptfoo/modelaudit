"""Exact Hugging Face model identity for severity downgrades."""

import pytest

from modelaudit.whitelists import (
    ALL_WHITELISTED_MODELS,
    ORGANIZATION_MODELS,
    POPULAR_MODELS,
    is_from_trusted_organization,
    is_popular_model,
    is_whitelisted_model,
)


def test_whitelist_snapshots_are_populated() -> None:
    assert len(POPULAR_MODELS) > 100
    assert len(ORGANIZATION_MODELS) > 5000
    assert len(ALL_WHITELISTED_MODELS) >= 6000
    assert all(model.strip() for model in POPULAR_MODELS)
    assert all("/" in model for model in ORGANIZATION_MODELS)
    assert {"google/flan-t5-base", "facebook/opt-125m"} <= ORGANIZATION_MODELS


def test_both_sources_accept_exact_models_at_revisions() -> None:
    assert {"BAAI/bge-m3", "hf-internal-testing/tiny-random-BertModel"} <= ALL_WHITELISTED_MODELS
    assert is_popular_model("BAAI/bge-m3@main")
    assert is_from_trusted_organization("hf-internal-testing/tiny-random-BertModel@main")
    assert is_whitelisted_model(" BAAI/bge-m3 @main")
    assert is_whitelisted_model("hf-internal-testing/tiny-random-BertModel")


@pytest.mark.parametrize(
    "model_id",
    [None, "", "unknown/flan-t5-base", "facebook/opt-125m-copy", "baai/bge-m3", "google/flan-t5-base/extra"],
)
def test_missing_and_lookalike_models_do_not_inherit_trust(model_id: str | None) -> None:
    assert not is_whitelisted_model(model_id)
