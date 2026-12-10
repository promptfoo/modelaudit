"""License findings and component metadata in scan reports."""

import json
import pickle
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from modelaudit.cli import cli
from modelaudit.core import scan_model_directory_or_file
from modelaudit.integrations.license_checker import check_commercial_use_warnings, find_license_files
from modelaudit.integrations.sbom_generator import generate_sbom, generate_sbom_pydantic


def _properties(component: dict[str, Any]) -> dict[str, str]:
    return {prop["name"]: prop["value"] for prop in component["properties"]}


@pytest.mark.parametrize(("flags", "severity"), [([], "warning"), (["--strict"], "critical")])
def test_cli_reports_license_obligations_per_file(tmp_path: Path, flags: list[str], severity: str) -> None:
    service = tmp_path / "service.py"
    service.write_text("# GNU Affero General Public License v3.0\n")
    data = tmp_path / "data.csv"
    data.write_text("# CC-BY-NC-4.0\n")

    result = CliRunner().invoke(cli, ["scan", *flags, "--no-cache", "--format", "json", str(tmp_path)])

    assert result.exit_code == 1, result.output
    notices = [issue for issue in json.loads(result.stdout)["issues"] if issue.get("type") == "license_warning"]
    agpl = next(issue for issue in notices if "AGPL" in issue["message"])
    assert agpl["details"]["files"] == [str(service)]
    assert agpl["severity"] == "warning"
    assert "network use restrictions" in agpl["message"]
    assert "source code disclosure" in agpl["details"]["impact"]
    copyleft = next(issue for issue in notices if "copyleft" in issue["message"])
    assert copyleft["details"]["files"] == [str(service)]
    noncommercial = next(issue for issue in notices if "Non-commercial" in issue["message"])
    assert noncommercial["details"]["files"] == [str(data)]
    assert noncommercial["severity"] == severity


def test_cli_distinguishes_licensed_and_unlicensed_datasets_in_json_and_sbom(tmp_path: Path) -> None:
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    licensed = inputs / "licensed.csv"
    licensed.write_text(
        "# MIT License or Apache-2.0\n# Copyright 2024 Example Corp\n# Copyright 2023 Another Corp\nx,y\n1,2\n"
    )
    unlicensed = inputs / "training.csv"
    unlicensed.write_text("x,y\n1,2\n")
    sbom = tmp_path / "sbom.json"

    result = CliRunner().invoke(
        cli, ["scan", "--no-cache", "--format", "json", "--sbom", str(sbom), "--verbose", str(inputs)]
    )

    assert result.exit_code == 0, result.output
    (notice,) = [issue for issue in json.loads(result.stdout)["issues"] if issue.get("type") == "license_warning"]
    assert notice["severity"] == "info"
    assert "Verify data usage rights" in notice["message"]
    assert notice["details"]["files"] == [str(unlicensed)]
    components = {item["name"]: item for item in json.loads(sbom.read_text(encoding="utf-8"))["components"]}
    assert components[licensed.name]["licenses"] == [{"expression": "MIT OR Apache-2.0"}]
    assert _properties(components[licensed.name])["copyright_holders"] == "Example Corp, Another Corp"
    assert not components[unlicensed.name].get("licenses")


def test_directory_scan_reuses_nearby_license_discovery(tmp_path: Path) -> None:
    (tmp_path / "LICENSE").write_text("MIT License")
    (tmp_path / "first.dat").touch()
    (tmp_path / "second.dat").touch()

    with patch("modelaudit.integrations.license_checker.find_license_files", wraps=find_license_files) as discover:
        results = scan_model_directory_or_file(str(tmp_path), skip_file_types=False, cache_enabled=False)
    discover.assert_called_once_with(str(tmp_path))
    for generate in (generate_sbom, generate_sbom_pydantic):
        sbom = json.loads(generate([str(tmp_path)], results))
        properties = {item["name"]: _properties(item) for item in sbom["components"]}
        assert properties["first.dat"].get("license_files_found") == "1"
        assert properties["second.dat"].get("license_files_found") == "1"


def test_single_dataset_notice_requires_more_than_100_kib_on_disk(tmp_path: Path) -> None:
    dataset = tmp_path / "embeddings.npy"
    metadata: dict[str, Any] = {"file_metadata": {str(dataset): {"license_info": []}}}
    dataset.write_bytes(bytes(100 * 1024))
    assert check_commercial_use_warnings(metadata) == []

    with dataset.open("ab") as stream:
        stream.write(b"\x00")
    (notice,) = check_commercial_use_warnings(metadata)
    assert "Datasets with unspecified licenses" in notice["message"]
    assert notice["details"]["files"] == [str(dataset)]

    dataset.unlink()
    assert check_commercial_use_warnings(metadata) == []


def test_pickle_rights_notices_and_sbom_dataset_roles(tmp_path: Path) -> None:
    dataset = tmp_path / "data.csv"
    dataset.write_text("name,age\nAlice,25\nBob,30")
    model = tmp_path / "model.pkl"
    model.write_bytes(b"cposix\nsystem\n(S'false'\ntR.")
    rows = tmp_path / "training.pkl"
    rows.write_bytes(pickle.dumps([{"text": "training example"}]))

    results = scan_model_directory_or_file(str(tmp_path), cache_enabled=False)

    notices = {issue.message: issue for issue in results.issues if issue.type == "license_warning"}
    datasets = notices["Datasets with unspecified licenses detected (1 file). Verify data usage rights."]
    pickles = notices[
        ".pkl files with unspecified licenses detected (2 files). Verify usage rights for any data they contain."
    ]
    assert datasets.details["files"] == [str(dataset)]
    assert datasets.details["total_count"] == 1
    assert pickles.severity.value == datasets.severity.value == "info"
    assert set(pickles.details["files"]) == {str(model), str(rows)}
    assert pickles.details["total_count"] == 2
    assert any("REDUCE" in issue.message and "posix.system" in issue.message for issue in results.issues)
    assert results.file_metadata[str(rows)].is_dataset is True

    sbom = json.loads(generate_sbom([str(tmp_path)], results))
    properties = {item["name"]: _properties(item) for item in sbom["components"]}
    assert properties[dataset.name]["ml:is_dataset"] == properties[rows.name]["ml:is_dataset"] == "true"
    assert properties[model.name]["ml:is_model"] == "true"
    assert "ml:is_dataset" not in properties[model.name]
    assert int(properties[model.name]["risk_score"]) >= 5
