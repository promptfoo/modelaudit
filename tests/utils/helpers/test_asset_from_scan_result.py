from typing import Any

import pytest

from modelaudit.scanner_results import ScanResult
from modelaudit.utils.helpers.assets import asset_from_scan_result


def test_asset_projects_names_from_gguf_tensor_descriptors() -> None:
    result = ScanResult(scanner_name="gguf")
    result.metadata = {
        "version": 3,
        "file_size": 128,
        "tensors": [{"name": "weight", "dims": [4, 4]}, {"name": "bias", "dims": [4]}],
    }

    asset = asset_from_scan_result("model.gguf", result)

    assert asset["tensors"] == ["weight", "bias"]
    assert "version" not in asset


def test_asset_uses_supplied_metadata_even_when_empty() -> None:
    result = ScanResult(scanner_name="gguf")
    result.metadata = {"tensors": ["stale_tensor"]}
    assert "tensors" not in asset_from_scan_result("model.gguf", result, metadata={})


@pytest.mark.parametrize("tensors", [None, [], [{"name": "weight"}, {"dims": [4]}], ["bias", {"name": "weight"}]])
def test_asset_preserves_incomplete_tensor_metadata(tensors: list[Any] | None) -> None:
    result = ScanResult(scanner_name="gguf")
    result.metadata = {"tensors": tensors}
    assert asset_from_scan_result("model.gguf", result)["tensors"] == tensors
