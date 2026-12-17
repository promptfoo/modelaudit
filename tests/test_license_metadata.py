"""Unit tests for license metadata in scan reports."""

from pathlib import Path
from types import MappingProxyType

from modelaudit.integrations.license_checker import check_commercial_use_warnings


def test_read_only_metadata_preserves_cached_license_results(tmp_path: Path) -> None:
    licensed = tmp_path / "licensed.csv"
    unlicensed = tmp_path / "unlicensed.csv"
    # The current headers disagree with the cached scan in both directions.
    licensed.write_text("name,age\nAlice,25")
    unlicensed.write_text("# SPDX-License-Identifier: MIT\n")
    metadata = {
        str(licensed): MappingProxyType({"license_info": [{"spdx_id": "MIT"}]}),
        str(unlicensed): MappingProxyType({"license_info": []}),
    }

    [warning] = check_commercial_use_warnings({"file_metadata": metadata})

    assert warning["details"]["files"] == [str(unlicensed)]
    assert "unspecified licenses" in warning["message"]
