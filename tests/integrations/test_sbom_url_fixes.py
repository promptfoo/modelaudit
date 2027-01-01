"""Tests for SBOM generation fixes with HuggingFace URLs and downloaded content.

This module tests the fix for FileNotFoundError when generating SBOMs for content
downloaded from URLs (HuggingFace, cloud storage, etc.).
"""

import hashlib
import io
import json
import os
import sys
import time
import zipfile
from collections import ChainMap, UserDict, UserString
from collections.abc import Iterator
from contextlib import nullcontext
from pathlib import Path
from types import MappingProxyType, ModuleType, SimpleNamespace
from typing import Any
from unittest.mock import Mock, patch

import pytest
from click.testing import CliRunner

from modelaudit.cli import cli
from modelaudit.integrations.sbom_generator import generate_sbom, generate_sbom_pydantic
from modelaudit.models import (
    AssetModel,
    FileHashesModel,
    FileMetadataModel,
    LicenseInfoModel,
    ModelAuditResultModel,
    create_initial_audit_result,
)
from modelaudit.scanners.base import Issue, IssueSeverity
from tests.helpers.file_creators import create_malicious_pickle, create_mock_pytorch_zip
from tests.helpers.file_creators import (
    write_hf_cachedir_tag as _write_hf_cachedir_tag,
)

_PICKLED_NONE_SHA256 = "9c298d589a2158eb513cb52191144518a2acab2cb0c04f1df14fca0f712fa4a1"


def _scan_result(
    files_scanned: int = 1, *, issues: list[Issue] | None = None, assets: list[AssetModel] | None = None
) -> ModelAuditResultModel:
    result = create_initial_audit_result()
    result.files_scanned = files_scanned
    result.issues = issues or []
    result.assets = assets or []
    return result


def _write_hf_download_metadata(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(
            [
                "a" * 40,
                "b" * 64,
                "1710000000.0",
            ]
        ),
        encoding="utf-8",
    )


class TestSBOMURLFixes:
    """Test SBOM generation with URLs and downloaded content."""

    @pytest.mark.parametrize("legacy", [False, True], ids=["pydantic", "legacy"])
    def test_sbom_preserves_member_hash_paths(self, tmp_path: Path, legacy: bool) -> None:
        model_path = tmp_path / "model.pt"
        model_path.write_bytes(b"outer")
        secret_path = "https://user:password@storage.example/payload.pkl?token=member-secret"
        member_identity = json.dumps({"occurrence": 1, "path": [secret_path]}, sort_keys=True, separators=(",", ":"))
        scan_result = _scan_result(
            assets=[AssetModel(path=str(model_path), type="pytorch", size=model_path.stat().st_size)]
        )
        scan_result.file_metadata[str(model_path)] = FileMetadataModel(
            file_size=model_path.stat().st_size,
            member_file_hashes={
                member_identity: {
                    "file_hashes": {"sha256": "a" * 64},
                    "path_segments": [secret_path],
                    "logical_path": secret_path,
                    "occurrence": 1,
                }
            },
        )

        if legacy:
            sbom_json = generate_sbom([str(model_path)], scan_result.model_dump(mode="python"))
        else:
            sbom_json = generate_sbom_pydantic([str(model_path)], scan_result)

        assert "password" in sbom_json
        assert "member-secret" in sbom_json
        assert "token=" in sbom_json

    def test_distinct_sources_keep_stable_component_refs(self) -> None:
        paths = [
            "https://storage.example/model.pkl?revision=first&token=secret-one",
            "https://storage.example/model.pkl?revision=second&token=secret-two",
        ]

        scan_result = _scan_result(
            issues=[
                Issue(
                    message="Critical remote model",
                    severity=IssueSeverity.CRITICAL,
                    location=paths[0],
                    timestamp=time.time(),
                )
            ]
        )
        first_sbom = json.loads(generate_sbom_pydantic(paths, scan_result))
        second_sbom = json.loads(generate_sbom_pydantic(reversed(paths), scan_result))

        def risk_by_ref(sbom: dict[str, Any]) -> dict[str, str]:
            components = sbom["components"]
            assert isinstance(components, list)
            return _component_property_values(components, "risk_score")

        first_risks = risk_by_ref(first_sbom)
        second_risks = risk_by_ref(second_sbom)
        assert first_risks == second_risks
        assert len(first_risks) == 2
        assert set(first_risks.values()) == {"0", "5"}
        assert set(first_risks) == set(paths)
        assert "secret-one" in json.dumps(first_sbom)
        assert "secret-two" in json.dumps(first_sbom)

    @pytest.mark.parametrize("legacy_generator", [False, True])
    def test_credential_only_distinct_sources_keep_unique_refs(self, legacy_generator: bool) -> None:
        paths = [
            "https://storage.example/model.pkl?token=secret-one",
            "https://storage.example/model.pkl?token=secret-two",
        ]
        scan_result = _scan_result(
            files_scanned=2,
            issues=[
                Issue(
                    message="Critical remote model",
                    severity=IssueSeverity.CRITICAL,
                    location=paths[0],
                    timestamp=time.time(),
                )
            ],
        )

        def risk_by_ref(input_paths: Any) -> tuple[dict[str, str], str]:
            if legacy_generator:
                sbom_json = generate_sbom(input_paths, scan_result.model_dump(mode="python"))
            else:
                sbom_json = generate_sbom_pydantic(input_paths, scan_result)
            components = json.loads(sbom_json)["components"]
            return (
                _component_property_values(components, "risk_score"),
                sbom_json,
            )

        first_risks, first_sbom_json = risk_by_ref(paths)
        second_risks, _ = risk_by_ref(reversed(paths))

        assert first_risks == second_risks
        assert set(first_risks) == set(paths)
        assert set(first_risks.values()) == {"0", "5"}
        for path in paths:
            assert path in first_sbom_json
            assert hashlib.sha256(path.encode()).hexdigest() not in first_sbom_json

    @pytest.mark.parametrize("legacy_generator", [False, True])
    def test_safe_schemeless_provenance_has_stable_risk_attribution(self, legacy_generator: bool) -> None:
        safe_path = "bucket/model.pkl?revision=v1"
        signed_path = f"{safe_path}&token=source-secret"
        result = _scan_result(
            files_scanned=2,
            issues=[Issue(message="critical", severity=IssueSeverity.CRITICAL, location=signed_path)],
        )

        def risks(input_paths: Any) -> dict[str, str]:
            return _sbom_property_values(input_paths, result, legacy_generator, "risk_score")

        assert (
            risks([safe_path, signed_path])
            == risks([signed_path, safe_path])
            == {
                safe_path: "0",
                signed_path: "5",
            }
        )

    @pytest.mark.parametrize("legacy_generator", [False, True])
    def test_repeated_identical_sources_emit_one_component(
        self,
        tmp_path: Path,
        legacy_generator: bool,
    ) -> None:
        model_path = tmp_path / "model.pkl"
        model_path.write_bytes(b"model")
        result = _scan_result(files_scanned=1)

        if legacy_generator:
            sbom_json = generate_sbom([str(model_path), str(model_path)], result.model_dump(mode="python"))
        else:
            sbom_json = generate_sbom_pydantic([str(model_path), str(model_path)], result)

        assert [component["bom-ref"] for component in json.loads(sbom_json)["components"]] == [str(model_path)]

    @pytest.mark.parametrize("legacy_generator", [False, True])
    def test_generated_component_refs_do_not_collide_with_literal_refs(
        self,
        tmp_path: Path,
        legacy_generator: bool,
    ) -> None:
        first = f"{tmp_path}/model.pkl?token=first-secret"
        second = f"{tmp_path}/model.pkl?token=second-secret"
        literal = tmp_path / "model.pkl#modelaudit-component-2"
        literal.write_bytes(b"model")
        paths = [first, second, str(literal)]
        result = _scan_result(files_scanned=3)

        def refs(input_paths: Any) -> set[str]:
            if legacy_generator:
                sbom_json = generate_sbom(input_paths, result.model_dump(mode="python"))
            else:
                sbom_json = generate_sbom_pydantic(input_paths, result)
            return {component["bom-ref"] for component in json.loads(sbom_json)["components"]}

        first_refs = refs(paths)
        assert first_refs == refs(reversed(paths))
        assert len(first_refs) == 3
        assert all(not reference.startswith("BomRef.") for reference in first_refs)

    @pytest.mark.parametrize("legacy_generator", [False, True])
    def test_literal_component_ref_is_preserved_with_signed_sources(
        self,
        tmp_path: Path,
        legacy_generator: bool,
    ) -> None:
        literal = tmp_path / "model.pkl"
        literal.write_bytes(b"literal model")
        signed = f"{literal}?token=source-secret"
        result = _scan_result(
            files_scanned=2,
            issues=[Issue(message="critical", severity=IssueSeverity.CRITICAL, location=signed)],
        )

        if legacy_generator:
            sbom_json = generate_sbom([signed, str(literal)], result.model_dump(mode="python"))
        else:
            sbom_json = generate_sbom_pydantic([signed, str(literal)], result)
        components = {component["bom-ref"]: component for component in json.loads(sbom_json)["components"]}

        assert set(components) == {
            str(literal),
            signed,
        }
        assert (
            next(prop["value"] for prop in components[str(literal)]["properties"] if prop["name"] == "risk_score")
            == "0"
        )
        assert next(prop["value"] for prop in components[signed]["properties"] if prop["name"] == "risk_score") == "5"

    @pytest.mark.parametrize("legacy_generator", [False, True])
    def test_equal_risk_sources_keep_metadata_identity(self, legacy_generator: bool) -> None:
        first = "https://storage.example/model.pkl?token=first-secret"
        second = "https://storage.example/model.pkl?token=second-secret"
        result = _scan_result(files_scanned=2)
        result.file_metadata = {
            first: FileMetadataModel(file_size=10, license="MIT"),
            second: FileMetadataModel(file_size=20, license="Apache-2.0"),
        }

        def sizes(input_paths: Any) -> dict[str, str]:
            return _sbom_property_values(input_paths, result, legacy_generator, "size")

        assert sizes([first, second]) == sizes([second, first])

    def test_existing_local_assignment_paths_remain_distinct(self, tmp_path: Path) -> None:
        first_path = tmp_path / "token=alpha" / "a.bin"
        second_path = tmp_path / "token=beta" / "b.bin"
        first_path.parent.mkdir()
        second_path.parent.mkdir()
        first_path.write_bytes(b"same content")
        second_path.write_bytes(b"same content")

        sbom = json.loads(
            generate_sbom_pydantic(
                [str(first_path), str(second_path)],
                _scan_result(files_scanned=2),
            )
        )

        assert {component["name"] for component in sbom["components"]} == {"a.bin", "b.bin"}
        assert {component["bom-ref"] for component in sbom["components"]} == {
            str(first_path),
            str(second_path),
        }

    def test_local_model_components_keep_paths_sizes_and_distinct_hashes(self, tmp_path: Path) -> None:
        model_dir = tmp_path / "download"
        model_dir.mkdir()
        first = model_dir / "模型.onnx"
        second = tmp_path / "local weights.safetensors"
        # FIPS 180 SHA-256 examples. The second input spans multiple reads.
        first.write_bytes(b"abc")
        second.write_bytes(b"a" * 1_000_000)
        (model_dir / "config.json").write_text("{}", encoding="utf-8")
        (model_dir / "tokenizer.json").write_text("{}", encoding="utf-8")

        document = json.loads(generate_sbom_pydantic([str(model_dir), str(second)], _scan_result(files_scanned=4)))

        assert document["bomFormat"] == "CycloneDX"
        assert document["specVersion"] == "1.6"
        components = {entry["name"]: entry for entry in document["components"]}
        assert len(document["components"]) == 4
        assert components.keys() == {first.name, second.name, "config.json", "tokenizer.json"}
        for path, size, digest in (
            (first, "3", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (second, "1000000", "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
        ):
            component = components[path.name]
            assert component["bom-ref"] == str(path)
            assert component["type"] == "machine-learning-model"
            assert {"name": "size", "value": size} in component["properties"]
            assert component["hashes"] == [{"alg": "SHA-256", "content": digest}]

    @pytest.mark.parametrize(
        ("source", "downloader", "filename"),
        [
            ("https://huggingface.co/test/model/resolve/main/model.bin", "download_file_from_hf", "model.bin"),
            ("s3://bucket/weights.pkl", "download_from_cloud", "model.pkl"),
        ],
    )
    def test_cli_sbom_hashes_downloaded_file_before_cleanup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str, downloader: str, filename: str
    ) -> None:
        staged: list[Path] = []

        def download(url: str, *, cache_dir: Path | None, **_kwargs: Any) -> Path:
            assert url == source
            path = (cache_dir or tmp_path) / filename
            path.write_bytes(b"\x80\x04N.")
            staged.append(path)
            return path

        monkeypatch.setattr(f"modelaudit.cli.{downloader}", download)
        output = tmp_path / "sbom.json"
        result = CliRunner().invoke(
            cli, ["scan", "--no-cache", "--quiet", "--format", "json", "--sbom", str(output), source]
        )

        assert result.exit_code == 0, result.output
        (path,) = staged
        (component,) = json.loads(output.read_text(encoding="utf-8"))["components"]
        assert component["bom-ref"] == str(path)
        assert component["name"] == filename
        assert component["type"] == "machine-learning-model"
        assert component.get("hashes") == [{"alg": "SHA-256", "content": _PICKLED_NONE_SHA256}]
        assert not path.exists()

    def test_cli_sbom_inventories_downloaded_repository(self, tmp_path: Path) -> None:
        def download(_repo: str, *, cache_dir: Path, **_kwargs: Any) -> Path:
            (cache_dir / "model.bin").write_bytes(b"\x80\x04N.")
            (cache_dir / "config.json").write_text("{}", encoding="utf-8")
            return cache_dir

        output = tmp_path / "sbom.json"
        with patch("modelaudit.cli.download_model", side_effect=download):
            result = CliRunner().invoke(
                cli, ["scan", "--no-cache", "--quiet", "--format", "json", "--sbom", str(output), "hf://test/model"]
            )

        assert result.exit_code == 0, result.output
        components = json.loads(output.read_text(encoding="utf-8"))["components"]
        assert len(components) == 2
        assert {component["name"]: component.get("hashes") for component in components} == {
            "config.json": [
                {"alg": "SHA-256", "content": "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"}
            ],
            "model.bin": [{"alg": "SHA-256", "content": _PICKLED_NONE_SHA256}],
        }

    def test_cli_non_streaming_sbom_uses_scanned_local_dir_assets(self, tmp_path: Path) -> None:
        """Directory SBOMs must reflect scanned assets, not an independent tree walk."""
        model_dir = tmp_path / "downloaded-model"
        model_dir.mkdir()
        model_path = model_dir / "model.pkl"
        model_path.write_bytes(b"\x80\x04}\x94.")

        download_root = model_dir / ".cache" / "huggingface" / "download"
        benign_sidecar = download_root / "model.pkl.metadata"
        _write_hf_download_metadata(benign_sidecar)
        malicious_sidecar = download_root / "payload.pkl.metadata"
        create_malicious_pickle(malicious_sidecar)
        cachedir_tag = model_dir / ".cache" / "huggingface" / "CACHEDIR.TAG"
        _write_hf_cachedir_tag(cachedir_tag)

        sbom_output = tmp_path / "model.sbom.json"
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "scan",
                "--no-cache",
                "--quiet",
                "--sbom",
                str(sbom_output),
                str(model_dir),
            ],
        )

        assert result.exit_code == 1, f"CLI failed unexpectedly: {result.output}\n{result.exception}"
        sbom_data = json.loads(sbom_output.read_text(encoding="utf-8"))
        component_refs = {component["bom-ref"] for component in sbom_data["components"]}

        assert str(model_path) in component_refs
        assert str(malicious_sidecar) in component_refs
        assert str(benign_sidecar) not in component_refs
        assert str(cachedir_tag) not in component_refs

    def test_cli_non_streaming_sbom_uses_empty_scanned_asset_set(self, tmp_path: Path) -> None:
        """Empty directory inventories must not fall back to walking skipped HF sidecars."""
        model_dir = tmp_path / "downloaded-model"
        cachedir_tag = model_dir / ".cache" / "huggingface" / "CACHEDIR.TAG"
        _write_hf_cachedir_tag(cachedir_tag)

        sbom_output = tmp_path / "empty.sbom.json"
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "scan",
                "--no-cache",
                "--quiet",
                "--sbom",
                str(sbom_output),
                str(model_dir),
            ],
        )

        assert result.exit_code == 2, f"CLI returned an unexpected result: {result.output}\n{result.exception}"
        sbom_data = json.loads(sbom_output.read_text(encoding="utf-8"))

        assert sbom_data.get("components", []) == []
        assert str(cachedir_tag) not in json.dumps(sbom_data)

    def test_failed_acquisition_reports_an_error_without_claiming_downloaded_bytes(self, tmp_path: Path) -> None:
        output = tmp_path / "sbom.json"
        with patch("modelaudit.cli.download_model", side_effect=RuntimeError("model download interrupted")):
            result = CliRunner().invoke(
                cli,
                ["scan", "--no-cache", "--quiet", "--format", "json", "--sbom", str(output), "hf://test/failing-model"],
            )

        assert result.exit_code == 2
        report = json.loads(result.stdout)
        assert report["has_errors"]
        assert report["files_scanned"] == 0
        assert "model download interrupted" in result.stdout
        components = json.loads(output.read_text(encoding="utf-8"))["components"]
        assert not any(component.get("hashes") for component in components)


@pytest.mark.parametrize("legacy", [False, True], ids=["typed", "legacy"])
@pytest.mark.parametrize("reverse", [False, True], ids=["forward", "reverse"])
def test_sbom_directory_overlap_reserves_literal_component_refs(tmp_path: Path, legacy: bool, reverse: bool) -> None:
    model = tmp_path / "model.pkl"
    literal = tmp_path / "model.pkl#modelaudit-component-2"
    model.write_bytes(b"model")
    literal.write_bytes(b"literal")
    paths = [str(tmp_path), str(model), str(literal)]
    if reverse:
        paths.reverse()
    result = _scan_result(files_scanned=2)
    output = generate_sbom(paths, result.model_dump(mode="python")) if legacy else generate_sbom_pydantic(paths, result)
    refs = [component["bom-ref"] for component in json.loads(output)["components"]]
    assert len(refs) == len(set(refs)) == 4
    assert set(refs) == {
        str(model),
        str(literal),
        f"{model}#modelaudit-component-3",
        f"{literal}#modelaudit-component-2",
    }


@pytest.mark.parametrize("legacy", [False, True], ids=["typed", "legacy"])
@pytest.mark.parametrize("content_hashes", [False, True], ids=["unhashed", "hashed"])
def test_oversized_source_refs_preserve_risk_and_content_identity(legacy: bool, content_hashes: bool) -> None:
    from modelaudit.models import FileHashesModel

    prefix = "https://storage.example/" + "x" * (256 * 1024)
    first, second = f"{prefix}/a.pkl", f"{prefix}/b.pkl"
    result = _scan_result(
        files_scanned=2,
        issues=[Issue(message="Critical model", severity=IssueSeverity.CRITICAL, location=second)],
    )
    result.file_metadata = {
        first: FileMetadataModel(file_size=1, file_hashes=FileHashesModel(sha256="a" * 64) if content_hashes else None),
        second: FileMetadataModel(
            file_size=2, file_hashes=FileHashesModel(sha256="b" * 64) if content_hashes else None
        ),
    }
    identifiers = [
        f"modelaudit-source:{path[:256]}...<source sha256:{hashlib.sha256(path.encode()).hexdigest()}>"
        for path in [first, second]
    ]
    names = [os.path.basename(identifier) for identifier in identifiers]
    expected = {
        name + (f"#modelaudit-content-sha256-{letter * 64}" if content_hashes else ""): values
        for name, letter, values in zip(
            identifiers, ["a", "b"], [{"risk_score": "0", "size": "1"}, {"risk_score": "5", "size": "2"}], strict=True
        )
    }
    for paths in ([first, second], [second, first]):
        output = (
            generate_sbom(paths, result.model_dump(mode="python")) if legacy else generate_sbom_pydantic(paths, result)
        )
        components = json.loads(output)["components"]
        assert {component["name"] for component in components} == set(names)
        assert {
            component["bom-ref"]: {
                prop["name"]: prop["value"]
                for prop in component["properties"]
                if prop["name"] in {"risk_score", "size"}
            }
            for component in components
        } == expected
    from modelaudit.integrations.source_serialization import serialize_source_value

    saved = ModelAuditResultModel.model_validate(serialize_source_value(result.model_dump()))
    output = (
        generate_sbom(saved.file_metadata, saved.model_dump())
        if legacy
        else generate_sbom_pydantic(saved.file_metadata, saved)
    )
    components = json.loads(output)["components"]
    assert len(components) == 2
    assert {
        (
            next(p["value"] for p in c["properties"] if p["name"] == "size"),
            next(p["value"] for p in c["properties"] if p["name"] == "risk_score"),
            tuple(h["content"] for h in c.get("hashes", [])),
        )
        for c in components
    } == {("1", "0", ("a" * 64,) if content_hashes else ()), ("2", "5", ("b" * 64,) if content_hashes else ())}


def test_legacy_sbom_scores_only_exact_severity_strings() -> None:
    path = "https://example.test/model.pkl"
    severities = ["critical", "CRITICAL", IssueSeverity.CRITICAL, {}, None]
    issues = [{"location": path, "severity": severity} for severity in severities]

    components = json.loads(generate_sbom([path], {"issues": issues}))["components"]

    assert _component_property_values(components, "risk_score") == {path: "5"}


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("case", ["missing", "copyright", "members", "serializer", "licenses", "mapping"])
def test_sbom_entrypoint_metadata_contracts(legacy: bool, case: str) -> None:
    from pydantic import field_serializer

    class SerializedMetadata(FileMetadataModel):
        @field_serializer("license")
        def serialize_license(self, value: str | None) -> str:
            return "Apache-2.0"

    class SerializedMapping(FileMetadataModel):
        def get(self, key: str, default: Any = None) -> Any:
            return self.model_dump(mode="json").get(key, default)

    path = "https://models.example/model.pkl"
    result = _scan_result()
    metadata: dict[str, FileMetadataModel] = {
        "copyright": FileMetadataModel(copyright_notices=[{"holder": ""}, {"holder": "Example"}]),
        "members": FileMetadataModel(member_file_hashes={"weights": {"file_size": 1}}),
        "serializer": SerializedMetadata(license="MIT"),
        "mapping": SerializedMapping(ml_context={"framework": "example", "confidence": 0.0}),
        "licenses": FileMetadataModel(
            license="MIT",
            license_info=[{"spdx_id": "MIT", "name": "Ignored"}, {"name": "Apache-2.0"}, {"name": "MIT"}],
        ),
    }
    if case != "missing":
        result.file_metadata[path] = metadata[case]
    output = generate_sbom([path], result) if legacy else generate_sbom_pydantic([path], result)
    component: dict[str, Any] = json.loads(output)["components"][0]
    props = {prop["name"]: prop["value"] for prop in component["properties"]}
    if case == "missing":
        assert props.get("security:scanned") == ("true" if legacy else None)
    elif case == "copyright":
        assert props["copyright_holders"] == (", Example" if legacy else "Example")
    elif case == "serializer":
        assert component["licenses"] == [{"expression": "Apache-2.0" if legacy else "MIT"}]
    elif case == "mapping":
        assert props["ml:framework"] == "example"
        assert props["ml:confidence_score"] == "0.0"
    elif case == "licenses":
        assert component["licenses"] == [{"expression": "MIT OR Apache-2.0"}]
    else:
        record = json.loads(props["modelaudit:member_file_hashes"])["weights"]
        assert record["file_size"] == 1
        assert record["path_segments"] == []
        assert ("file_hashes" in record) is legacy
        assert ("hash_complete" in record) is legacy


def _sbom_for_generator(generator: str, paths: list[str], result: ModelAuditResultModel, tmp_path: Path) -> str:
    from modelaudit.cli import _ScanPathState, _write_scan_sbom

    if generator == "legacy":
        return generate_sbom(paths, result.model_dump(mode="python"))
    if generator == "pydantic":
        return generate_sbom_pydantic(paths, result)
    target = tmp_path / "scan.sbom.json"
    _write_scan_sbom(str(target), result, paths, _ScanPathState(), scan_and_delete=True)
    return target.read_text()


def _component_property_values(components: list[dict[str, Any]], property_name: str) -> dict[str, str]:
    return {
        component["bom-ref"]: next(prop["value"] for prop in component["properties"] if prop["name"] == property_name)
        for component in components
    }


def _sbom_property_values(
    input_paths: Any, result: ModelAuditResultModel, legacy_generator: bool, property_name: str
) -> dict[str, str]:
    if legacy_generator:
        sbom_json = generate_sbom(input_paths, result.model_dump(mode="python"))
    else:
        sbom_json = generate_sbom_pydantic(input_paths, result)
    return _component_property_values(json.loads(sbom_json)["components"], property_name)


@pytest.mark.parametrize(
    "source",
    [
        "https://bucket.s3.amazonaws.com/model.pkl?X-Amz-Signature=synthetic",
        "stream://https://bucket.s3.amazonaws.com/model.pkl?X-Amz-Signature=synthetic",
        "https://bucket.s3.amazonaws.com/model.pkl%3Ftoken%3Dsynthetic",
        "https://bucket.s3.amazonaws.com/model.pkl%253Ftoken%253Dsynthetic",
        "stream://https://bucket.s3.amazonaws.com/model.pkl%3Ftoken%3Dsynthetic",
    ],
)
def test_cli_signed_stream_sbom_preserves_model_classification(source: str, tmp_path: Path) -> None:
    result = create_initial_audit_result()
    result.assets = [AssetModel(path=source, type="pickle", size=3)]
    output = _sbom_for_generator("cli", [source], result, tmp_path)
    assert json.loads(output)["components"][0]["type"] == "machine-learning-model"


@pytest.mark.skipif(os.name == "nt", reason="Windows filenames cannot contain a question mark")
def test_sbom_local_query_filename_keeps_literal_classification(tmp_path: Path) -> None:
    from modelaudit.integrations.sbom_generator import generate_sbom_pydantic

    path = tmp_path / "model.pkl?version=1"
    path.write_bytes(b"model")
    bom = json.loads(generate_sbom_pydantic([str(path)], create_initial_audit_result()))
    assert bom["components"][0]["type"] == "file"


@pytest.mark.parametrize("generator", ["legacy", "pydantic", "cli"])
@pytest.mark.parametrize("relative", [False, True])
@pytest.mark.parametrize(
    "name, expected",
    [
        ("session=training/model.pkl", "machine-learning-model"),
        ("token=public/model.zip", "container"),
        ("password=x/data.json", "data"),
        pytest.param(
            "session=training/model.pkl?version=1",
            "file",
            marks=pytest.mark.skipif(os.name == "nt", reason="Windows filenames cannot contain a question mark"),
        ),
    ],
)
def test_sbom_deleted_local_paths_keep_literal_classification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, generator: str, relative: bool, name: str, expected: str
) -> None:
    monkeypatch.chdir(tmp_path)
    path = Path(name) if relative else tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"model")
    path.unlink()
    result = create_initial_audit_result()
    result.assets = [AssetModel(path=str(path), type="pickle", size=5, is_streamed=True)]
    result.file_metadata[str(path)] = FileMetadataModel(file_size=5, scanner="pickle")
    output = _sbom_for_generator(generator, [str(path)], result, tmp_path)
    assert json.loads(output)["components"][0]["type"] == expected


@pytest.mark.parametrize("generator", ["legacy", "pydantic", "cli"])
def test_sbom_public_source_types_preserve_cli_boundary(tmp_path: Path, generator: str) -> None:
    cli_types = {
        "s3://bucket/model.pkl?token=synthetic": "machine-learning-model",
        "stream://https://bucket.s3.amazonaws.com/model.zip%3Ftoken%3Dsynthetic": "container",
        "https://example.test/model.json?token=synthetic": "data",
        "https://user:synthetic@bucket.s3.amazonaws.com/model.pkl%3Ftoken%3Dsynthetic": "file",
        "https://huggingface.co/org/model/resolve/main/model.pkl?token=synthetic": "machine-learning-model",
        "hf://org/model/model.pkl%3Ftoken%3Dsynthetic": "file",
        "https://user:synthetic@example.jfrog.io/artifactory/repo/model.zip?token=synthetic": "container",
        "models:/Example/1/model.pkl?token=synthetic": "file",
    }
    result = create_initial_audit_result()
    result.assets = [AssetModel(path=source, type="pickle", size=3, is_streamed=True) for source in cli_types]
    output = _sbom_for_generator(generator, list(cli_types), result, tmp_path)

    # Public generators classify literal inputs. The CLI classifies normalized sources but reports raw references.
    components = json.loads(output)["components"]
    expected = cli_types if generator == "cli" else dict.fromkeys(cli_types, "file")
    assert len(components) == len(expected)
    assert {component["bom-ref"]: component["type"] for component in components} == expected


@pytest.mark.skipif(os.name == "nt", reason="Windows filenames cannot contain a question mark")
@pytest.mark.parametrize("generator", ["legacy", "pydantic", "cli"])
def test_sbom_directory_owner_risk_uses_historical_finding_location(tmp_path: Path, generator: str) -> None:
    from modelaudit.core import scan_model_directory_or_file

    root = tmp_path / "owner?revision=main"
    root.mkdir()
    (root / "metadata.json").write_text(
        json.dumps({"version": "0.1.0", "type": "orbax_checkpoint", "restore_fn": "lambda x: eval(x.decode())"})
    )
    scanned = scan_model_directory_or_file(str(root), cache_enabled=False)
    result = ModelAuditResultModel.model_validate_json(scanned.model_dump_json())
    output = _sbom_for_generator(generator, [str(root)], result, tmp_path)
    components = json.loads(output)["components"]
    assert components
    # The owner and child findings historically associate only the child with this component.
    assert all(
        next(prop["value"] for prop in c["properties"] if prop["name"] == "risk_score") == "5" for c in components
    )


@pytest.mark.parametrize("generator", ["legacy", "pydantic", "cli"])
def test_sbom_risk_preserves_direct_api_and_cli_source_boundary(tmp_path: Path, generator: str) -> None:
    source = "s3://bucket/model.pkl?token=synthetic"
    result = create_initial_audit_result()
    result.issues = [
        Issue(message="Existing finding", severity=IssueSeverity.CRITICAL, location="s3://bucket/model.pkl")
    ]
    output = _sbom_for_generator(generator, [source], result, tmp_path)
    component = json.loads(output)["components"][0]
    assert next(prop["value"] for prop in component["properties"] if prop["name"] == "risk_score") == (
        "5" if generator == "cli" else "0"
    )


def _scan_sbom_stream(payload: bytes, source: str) -> ModelAuditResultModel:
    from modelaudit.core import scan_model_directory_or_file

    filesystem = Mock()
    filesystem.info.return_value = {"size": len(payload)}
    filesystem.open.side_effect = lambda *args, **kwargs: io.BytesIO(payload)
    with patch("fsspec.filesystem", return_value=filesystem):
        return scan_model_directory_or_file("stream://" + source, cache_scan_results=False)


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize(
    "payload, expected_risk",
    [(b"cos\nsystem\n(S'printf sample'\ntR.", "10"), (b"\x80\x04N.", "0"), (b"", "2"), (b"\x80\x04", "4")],
    ids=["malicious", "benign", "empty", "incomplete"],
)
def test_sbom_emitted_stream_paths_keep_producer_type_and_risk(
    payload: bytes, expected_risk: str, legacy: bool
) -> None:
    source = "https://bucket.s3.amazonaws.com/model.pkl?token=synthetic"
    scanned = _scan_sbom_stream(payload, source)
    aggregate = create_initial_audit_result()
    aggregate.aggregate_scan_result(scanned.model_dump())
    aggregate.finalize_statistics()
    aggregate.deduplicate_issues()
    result = ModelAuditResultModel.model_validate_json(aggregate.model_dump_json())
    paths = [asset.path for asset in result.assets]
    output = generate_sbom(paths, result.model_dump()) if legacy else generate_sbom_pydantic(paths, result)
    component = json.loads(output)["components"][0]
    assert component["type"] == "machine-learning-model"
    assert next(prop["value"] for prop in component["properties"] if prop["name"] == "risk_score") == expected_risk
    assert component.get("hashes", []) == (
        [{"alg": "SHA-256", "content": hashlib.sha256(payload).hexdigest()}] if payload else []
    )


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("second_malicious", [False, True])
def test_sbom_stream_variants_keep_historical_logical_risk_after_deduplication(
    legacy: bool, second_malicious: bool
) -> None:
    malicious = b"cos\nsystem\n(S'printf sample'\ntR."
    aggregate = create_initial_audit_result()
    for index, payload in enumerate([malicious, malicious if second_malicious else b"\x80\x04N."]):
        source = f"https://bucket.s3.amazonaws.com/model.pkl?versionId={index}"
        aggregate.aggregate_scan_result(_scan_sbom_stream(payload, source).model_dump())
    aggregate.finalize_statistics()
    aggregate.deduplicate_issues()
    result = ModelAuditResultModel.model_validate_json(aggregate.model_dump_json())
    paths = [asset.path for asset in result.assets]
    output = generate_sbom(paths, result.model_dump()) if legacy else generate_sbom_pydantic(paths, result)
    components = json.loads(output)["components"]
    assert components
    # Query variants historically share a logical source score, even when their bytes differ.
    assert all(component["type"] == "machine-learning-model" for component in components)
    assert all(
        next(prop["value"] for prop in component["properties"] if prop["name"] == "risk_score") == "10"
        for component in components
    )


def test_cli_auto_stream_sbom_preserves_producer_component_semantics(tmp_path: Path) -> None:
    payloads = {"malicious": b"cos\nsystem\n(S'printf sample'\ntR.", "benign": b"\x80\x04N."}
    sources = [f"https://bucket.s3.amazonaws.com/model.pkl?versionId={kind}" for kind in payloads]

    def payload_for(path: str) -> bytes:
        return payloads["benign" if "versionId=benign" in path else "malicious"]

    filesystem = Mock()
    filesystem.info.side_effect = lambda path: {"size": len(payload_for(path))}
    filesystem.open.side_effect = lambda path, *args, **kwargs: io.BytesIO(payload_for(path))
    trigger = tmp_path / "large.pkl"
    # Only auto-detection needs a >10 GiB input. The size check and SBOM hash read the real file.
    trigger.write_bytes(b"x" * 1025)
    sbom = tmp_path / "scan.sbom.json"
    with (
        patch(
            "modelaudit.utils.helpers.auto_defaults.detect_file_size",
            side_effect=lambda path: 10 * 1024**3 + 1 if path == str(trigger) else 0,
        ),
        patch("fsspec.filesystem", return_value=filesystem),
    ):
        invocation = CliRunner().invoke(
            cli,
            ["scan", str(trigger), *sources, "--quiet", "--no-cache", "--max-size", "1KB", "--sbom", str(sbom)],
        )
    assert invocation.exit_code == 2  # The local file activates streaming, then exceeds the scan limit.
    remote = [
        component
        for component in json.loads(sbom.read_text())["components"]
        if component["bom-ref"].startswith("https:")
    ]
    assert len(remote) == 2
    assert {component["bom-ref"]: component["hashes"][0]["content"] for component in remote} == {
        sources[0]: "08d6b7a2f9b70e033a2dc0f5aabe6d0714ffdf1636f23538de27c7847b2d4a0d",
        sources[1]: _PICKLED_NONE_SHA256,
    }
    assert all(component["type"] == "machine-learning-model" for component in remote)
    assert all(
        next(prop["value"] for prop in component["properties"] if prop["name"] == "risk_score") == "10"
        for component in remote
    )


@pytest.mark.parametrize("legacy", [False, True])
def test_sbom_emitted_stream_error_paths_keep_producer_type(legacy: bool) -> None:
    from modelaudit.core import scan_model_directory_or_file

    filesystem = Mock()
    filesystem.info.side_effect = OSError("synthetic transport error")
    with patch("fsspec.filesystem", return_value=filesystem):
        scanned = scan_model_directory_or_file(
            "stream://https://bucket.s3.amazonaws.com/model.pkl?token=synthetic", cache_scan_results=False
        )
    result = ModelAuditResultModel.model_validate_json(scanned.model_dump_json())
    paths = [asset.path for asset in result.assets]
    output = generate_sbom(paths, result.model_dump()) if legacy else generate_sbom_pydantic(paths, result)
    component = json.loads(output)["components"][0]
    assert component["type"] == "machine-learning-model"
    assert next(prop["value"] for prop in component["properties"] if prop["name"] == "risk_score") == "0"
    assert not component.get("hashes")


@pytest.mark.parametrize("legacy", [False, True])
def test_sbom_emitted_huggingface_metadata_paths_keep_producer_type_and_risk(legacy: bool) -> None:
    with patch("modelaudit.cli.download_model", side_effect=RuntimeError("403 Forbidden: gated model")):
        invocation = CliRunner().invoke(
            cli,
            [
                "scan",
                "--quiet",
                "--no-cache",
                "--format",
                "json",
                "https://huggingface.co/synthetic/model.pkl?token=synthetic",
            ],
        )
    assert invocation.exit_code == 2
    result = ModelAuditResultModel.model_validate_json(invocation.output[invocation.output.index("{") :])
    paths = result.file_metadata.keys()
    output = generate_sbom(paths, result.model_dump()) if legacy else generate_sbom_pydantic(paths, result)
    component = json.loads(output)["components"][0]
    assert component["type"] == "machine-learning-model"
    assert next(prop["value"] for prop in component["properties"] if prop["name"] == "risk_score") == "1"


def _refuse_mlflow_acquisition(monkeypatch: pytest.MonkeyPatch) -> None:
    module = ModuleType("mlflow")
    module.__dict__["artifacts"] = SimpleNamespace(
        get_artifact_repository=Mock(side_effect=RuntimeError("synthetic unavailable repository"))
    )
    monkeypatch.setitem(sys.modules, "mlflow", module)
    monkeypatch.setenv("MODELAUDIT_MLFLOW_ALLOWED_ARTIFACT_URIS", "")


@pytest.mark.parametrize(
    "artifact",
    [
        "access_token={token}&version=actual",
        "access_token={token};version=actual",
        "access_token={token}/model.pkl",
        "access_token='{token}'/model.pkl",
        "access_token={token}%26version%3Dactual",
    ],
)
def test_cli_mlflow_sbom_classifies_source_before_display_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, artifact: str
) -> None:
    _refuse_mlflow_acquisition(monkeypatch)
    source = "models:/PublicModel/1/" + artifact.format(token="x" * 700)
    sbom = tmp_path / "scan.sbom.json"
    invocation = CliRunner().invoke(
        cli, ["scan", source, "--quiet", "--no-cache", "--max-size", "1KB", "--sbom", str(sbom)]
    )
    assert invocation.exit_code == 2
    component = json.loads(sbom.read_text())["components"][0]
    assert component["type"] == "file"
    assert next(prop["value"] for prop in component["properties"] if prop["name"] == "risk_score") == "1"
    assert len(component["name"]) <= 512
    assert len(component["bom-ref"]) <= 512


def test_cli_mlflow_sbom_keeps_sources_with_the_same_bounded_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _refuse_mlflow_acquisition(monkeypatch)
    prefix = "models:/PublicModel/1/access_token=" + "x" * 700
    sources = [prefix + tail for tail in ["&version=actual", "&revision=actual"]]
    exports = []
    for index, paths in enumerate([sources, list(reversed(sources))]):
        sbom = tmp_path / f"scan-{index}.sbom.json"
        invocation = CliRunner().invoke(
            cli, ["scan", *paths, "--quiet", "--no-cache", "--max-size", "1KB", "--sbom", str(sbom)]
        )
        assert invocation.exit_code == 2
        components = json.loads(sbom.read_text())["components"]
        assert len(components) == len({component["bom-ref"] for component in components}) == 2
        assert all(len(component["name"]) <= 512 for component in components)
        assert all(
            next(prop["value"] for prop in c["properties"] if prop["name"] == "risk_score") == "1" for c in components
        )
        exports.append(components)
    assert exports[0] == exports[1]


@pytest.mark.parametrize("legacy", [False, True])
def test_mlflow_direct_sbom_keeps_literal_input_association(monkeypatch: pytest.MonkeyPatch, legacy: bool) -> None:
    from modelaudit.integrations.mlflow import scan_mlflow_model

    _refuse_mlflow_acquisition(monkeypatch)
    source = "models:/PublicModel/1?code=" + "x" * 700 + "&version=actual"
    result = scan_mlflow_model(source, max_file_size=1)
    output = generate_sbom([source], result.model_dump()) if legacy else generate_sbom_pydantic([source], result)
    component = json.loads(output)["components"][0]
    assert next(prop["value"] for prop in component["properties"] if prop["name"] == "risk_score") == "0"


@pytest.mark.parametrize("legacy", [False, True])
def test_mlflow_emitted_finding_paths_keep_original_sbom_association(
    monkeypatch: pytest.MonkeyPatch, legacy: bool
) -> None:
    from modelaudit.integrations.mlflow import scan_mlflow_model

    _refuse_mlflow_acquisition(monkeypatch)
    source = "models:/PublicModel/1/access_token=" + "x" * 700 + "&version=actual"
    scanned = scan_mlflow_model(source, max_file_size=1)
    result = ModelAuditResultModel.model_validate_json(scanned.model_dump_json())
    paths = [issue.location for issue in result.issues if issue.location]
    output = generate_sbom(paths, result.model_dump()) if legacy else generate_sbom_pydantic(paths, result)
    component = json.loads(output)["components"][0]
    assert next(prop["value"] for prop in component["properties"] if prop["name"] == "risk_score") == "1"


@pytest.mark.parametrize("legacy", [False, True])
def test_mlflow_saved_result_keeps_colliding_source_previews(monkeypatch: pytest.MonkeyPatch, legacy: bool) -> None:
    _refuse_mlflow_acquisition(monkeypatch)
    prefix = "models:/PublicModel/1/access_token=" + "x" * 700
    sources = [prefix + tail for tail in ["&version=actual", "&revision=actual"]]
    exports = []
    for inputs in [sources, list(reversed(sources)), sources + sources]:
        invocation = CliRunner().invoke(
            cli, ["scan", *inputs, "--quiet", "--no-cache", "--max-size", "1MB", "--format", "json"]
        )
        assert invocation.exit_code == 2
        result = ModelAuditResultModel.model_validate_json(invocation.output[invocation.output.index("{") :])
        paths = [issue.location for issue in result.issues if issue.location]
        assert len(paths) == len(set(paths)) == 2
        assert all(len(path) <= 512 for path in paths)
        output = generate_sbom(paths, result.model_dump()) if legacy else generate_sbom_pydantic(paths, result)
        components = json.loads(output)["components"]
        assert len(components) == len({component["bom-ref"] for component in components}) == 2
        assert all(
            next(prop["value"] for prop in c["properties"] if prop["name"] == "risk_score") == "1" for c in components
        )
        exports.append(components)
        result.issues[0].severity = IssueSeverity.CRITICAL
        output = generate_sbom(paths, result.model_dump()) if legacy else generate_sbom_pydantic(paths, result)
        risk_by_path = _component_property_values(json.loads(output)["components"], "risk_score")
        assert risk_by_path == {paths[0]: "5", paths[1]: "1"}
    assert exports[0] == exports[1] == exports[2]


def test_mlflow_source_preview_cannot_alias_a_literal_uri(monkeypatch: pytest.MonkeyPatch) -> None:
    from modelaudit.integrations.mlflow import scan_mlflow_model

    _refuse_mlflow_acquisition(monkeypatch)
    source = "models:/PublicModel/1/access_token=" + "x" * 700 + "&version=actual"
    marker = "#modelaudit-source-sha256-"
    literal = source[: 512 - len(marker) - 64] + marker + hashlib.sha256(source.encode()).hexdigest()
    locations = []
    for uri in [source, literal, literal.replace("modelaudit", "model\u200baudit")]:
        result = scan_mlflow_model(uri, max_file_size=1)
        location = result.issues[0].location
        assert location is not None and len(location) <= 512
        assert location == result.checks[0].location
        locations.append(location)
    assert len(set(locations)) == 3


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("scanner_backed", [False, True], ids=["fallback", "complete"])
def test_sbom_saved_oversized_streams_keep_source_associations(legacy: bool, scanner_backed: bool) -> None:
    from modelaudit.cli import _format_scan_output

    records = [
        ("malicious", b"cos\nsystem\n(S'printf sample'\ntR.", "10" if scanner_backed else "6"),
        ("benign", b"\x80\x04N.", "0" if scanner_backed else "3"),
    ]
    exports = []
    for ordered in [records, list(reversed(records)), records + records]:
        aggregate = create_initial_audit_result()
        for name, payload, _risk in ordered:
            source = f"https://bucket.s3.amazonaws.com/{name}.pkl?token=" + "x" * (256 * 1024)
            # Exercise the historical incomplete fallback explicitly; do not
            # depend on version-specific pathlib error suppression to select it.
            scanner_support = (
                nullcontext()
                if scanner_backed
                else patch(
                    "modelaudit.scanners.pickle_scanner.PickleScanner.scan_stream", side_effect=OSError("unavailable")
                )
            )
            with scanner_support:
                scanned = _scan_sbom_stream(payload, source)
            assert scanned.success is scanner_backed
            if scanner_backed:
                if name == "malicious":
                    assert {issue.message for issue in scanned.issues if issue.severity == IssueSeverity.CRITICAL} == {
                        "Found REDUCE opcode invoking dangerous global: os.system",
                        "Raw pickle content references dangerous helper: os.system",
                    }
                else:
                    assert scanned.issues == []
            else:
                assert any("Streaming analysis incomplete" in issue.message for issue in scanned.issues)
            aggregate.aggregate_scan_result(scanned.model_dump())
        aggregate.finalize_statistics()
        aggregate.deduplicate_issues()
        exported = _format_scan_output(aggregate, [], output_format="json", verbose=True)
        saved = ModelAuditResultModel.model_validate_json(exported)
        paths = [asset.path for asset in saved.assets]
        assert len(set(paths)) == 2
        assert set(paths) == set(saved.file_metadata)
        assert all(len(path) <= 256 * 1024 for path in paths)
        output = generate_sbom(paths, saved.model_dump()) if legacy else generate_sbom_pydantic(paths, saved)
        components = json.loads(output)["components"]
        assert len(components) == len({c["bom-ref"] for c in components}) == 2
        # Keep both complete and incomplete source associations through export.
        assert {
            (
                c["type"],
                next(p["value"] for p in c["properties"] if p["name"] == "size"),
                next(p["value"] for p in c["properties"] if p["name"] == "risk_score"),
            )
            for c in components
        } == {("machine-learning-model", str(len(payload)), risk) for _name, payload, risk in records}
        if scanner_backed:
            assert {tuple((h["alg"], h["content"]) for h in c["hashes"]) for c in components} == {
                (("SHA-256", hashlib.sha256(payload).hexdigest()),) for _name, payload, _risk in records
            }
        else:
            assert all(not c.get("hashes") for c in components)
        exports.append(components)
    assert exports[0] == exports[1] == exports[2]


@pytest.mark.parametrize("legacy", [False, True])
def test_sbom_scores_accumulate_and_cap_independently_by_source(legacy: bool) -> None:
    a, b = "s3://example/a.pkl", "s3://example/b.pkl"
    issues = [
        Issue(message="test", location=path, severity=severity)
        for path, severity in [
            (a, IssueSeverity.CRITICAL),
            (b, IssueSeverity.WARNING),
            (a, IssueSeverity.WARNING),
            (b, IssueSeverity.INFO),
            (a, IssueSeverity.CRITICAL),
        ]
    ]
    result = _scan_result(files_scanned=2, issues=issues)
    text = generate_sbom([a, b], result.model_dump()) if legacy else generate_sbom_pydantic([a, b], result)
    assert _component_property_values(json.loads(text)["components"], "risk_score") == {a: "10", b: "3"}


@pytest.mark.parametrize("legacy", [False, True])
def test_sbom_scores_findings_located_inside_the_file(tmp_path: Path, legacy: bool) -> None:
    from modelaudit.core import scan_model_directory_or_file

    malicious = tmp_path / "malicious.pkl"
    malicious.write_bytes(b"\x80\x04\x8c\x05posix\x8c\x06system\x93\x8c\x07echo hi\x85R.")
    scanned = scan_model_directory_or_file(str(malicious), cache_enabled=False)
    (finding,) = scanned.issues
    assert finding.severity == IssueSeverity.CRITICAL
    assert finding.location == f"{malicious} (pos 28)"
    assert _sbom_property_values([str(malicious)], scanned, legacy, "risk_score") == {str(malicious): "5"}

    signed = "https://bucket.s3.amazonaws.com/model.pkl?token=synthetic"
    scanned = _scan_sbom_stream(malicious.read_bytes(), signed)
    scores = {signed: "5", "https://bucket.s3.amazonaws.com/model.pkl (pos 28)": "0"}
    assert _sbom_property_values(list(scores), scanned, legacy, "risk_score") == scores

    bundle = tmp_path / "bundle.zip"
    with zipfile.ZipFile(bundle, "w") as z:
        z.write(malicious, "weights.pkl")
        z.writestr("entry.py", "eval('1+1')")
    outer = tmp_path / "outer.mar"
    with zipfile.ZipFile(outer, "w") as z:
        z.writestr("MAR-INF/MANIFEST.json", '{"model":{"handler":"handler.py","serializedFile":"bundle.zip"}}')
        z.writestr("handler.py", "def handle(data, context): return data")
        z.write(bundle, bundle.name)
    checkpoint = create_mock_pytorch_zip(tmp_path / "m.pt", malicious=True)
    Path(finding.location).write_bytes(b"benign")
    scanned = scan_model_directory_or_file(str(tmp_path), cache_enabled=False)
    # Supply literal member names without creating filenames containing colons on Windows.
    members = [f"{bundle}:weights.pkl", f"{bundle}:entry.py", f"{checkpoint}:data.pkl", f"{outer}:bundle.zip"]
    scores = {str(malicious): "5", finding.location: "0", str(bundle): "7", str(checkpoint): "5", str(outer): "10"}
    scores.update(dict.fromkeys(members, "0"))
    assert _sbom_property_values([str(tmp_path), *members], scanned, legacy, "risk_score") == scores

    # The names of other files can start with the name of this one.
    archive, bare, other = "s3://example/a.zip", "s3://example/model", "s3://example/model (1).pkl"
    locations = [f"{archive}:data.pkl (pos 3)", f"{archive} (nested raw pickle at pos 9) (pos 4)", f"{other} (pos 1)"]
    result = _scan_result(
        files_scanned=3,
        issues=[Issue(message="test", location=location, severity=IssueSeverity.WARNING) for location in locations],
    )
    assert _sbom_property_values([archive, bare, other], result, legacy, "risk_score") == {
        archive: "4",
        bare: "0",
        other: "2",
    }


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("suffix", [" (copy)", ":member.pkl"])
def test_sbom_scores_only_the_most_specific_source(legacy: bool, suffix: str) -> None:
    source = "s3://example/model.pkl"
    other = source + suffix
    unrelated = "s3://example/other.pkl"
    # Each finding has its own source even if the displayed locations are identical.
    issues = [
        Issue(message="test", location=location, severity=severity, details=details)
        for location, severity, details in [
            (other, IssueSeverity.CRITICAL, {}),
            (other + " (pos 3)", IssueSeverity.WARNING, {}),
            (source + " (pos 7)", IssueSeverity.INFO, {}),
            (other, IssueSeverity.CRITICAL, {"archive_entry": "stale", "pickle_source": source}),
            (other + ":entry.py", IssueSeverity.INFO, {"archive_entry": "entry.py", "pickle_source": source}),
            (other, IssueSeverity.INFO, {"pickle_source": unrelated}),
        ]
    ]
    scores = {source: "6", other: "9", unrelated: "0"}
    assert _sbom_property_values(list(scores), _scan_result(issues=issues), legacy, "risk_score") == scores


@pytest.mark.parametrize("legacy", [False, True])
def test_sbom_distinguishes_overlapping_directory_entries(tmp_path: Path, legacy: bool) -> None:
    source = tmp_path / "model.pkl"
    source.touch()
    other = tmp_path / "model.pkl (copy)"
    other.touch()
    result = _scan_result(issues=[Issue(message="copy", location=str(other), severity=IssueSeverity.CRITICAL)])
    assert _sbom_property_values([str(tmp_path)], result, legacy, "risk_score") == {str(source): "0", str(other): "5"}


def test_legacy_sbom_exports_indexed_license_and_ml_context_values() -> None:
    class WrappedFields(dict[str, Any]):
        def __getitem__(self, key: str) -> Any:
            return super().__getitem__(key)["value"]

    path = "s3://models/model.onnx"
    metadata = {
        "license_info": [WrappedFields(spdx_id={"value": "MIT"}), WrappedFields(name={"value": "Apache-2.0"})],
        "ml_context": WrappedFields(framework={"value": "torch"}, model_type={"value": "LLM"}, confidence={"value": 0}),
    }
    components = json.loads(generate_sbom([path], {"file_metadata": {path: metadata}}))["components"]
    assert components[0]["licenses"] == [{"expression": "MIT OR Apache-2.0"}]
    assert _component_property_values(components, "ml:framework") == {path: "torch"}
    assert _component_property_values(components, "ml:model_type") == {path: "LLM"}
    assert _component_property_values(components, "ml:confidence_score") == {path: "0"}


def test_typed_license_lookup_resolves_evidence_before_scoring_the_next_component() -> None:
    first, second = "s3://example/a.pkl", "s3://example/b.pkl"
    report = _scan_result(issues=[Issue(message="test", severity=IssueSeverity.CRITICAL, location="pending")])

    class DeferredLicenses(list[LicenseInfoModel]):
        def __len__(self) -> int:
            if not super().__len__():
                self.append(LicenseInfoModel(spdx_id="MIT"))
                report.issues[0].location = second
            return super().__len__()

    report.file_metadata[first] = FileMetadataModel().model_copy(update={"license_info": DeferredLicenses()})
    components = json.loads(generate_sbom_pydantic([first, second], report))["components"]
    assert next(c for c in components if c["bom-ref"] == first)["licenses"] == [{"expression": "MIT"}]
    assert _component_property_values(components, "risk_score")[second] == "5"


def test_legacy_sbom_resolves_size_proxy_before_reading_hashes() -> None:
    path = "s3://example/model.pkl"
    metadata: dict[str, Any] = {}

    class SizeProxy:
        # A lazy proxy loads the file metadata on the first isinstance check.
        def __getattribute__(self, name: str) -> Any:
            if name == "__class__":
                metadata["file_hashes"] = {"sha256": "a" * 64}
                return int
            return super().__getattribute__(name)

        def __str__(self) -> str:
            return "9"

    metadata["file_size"] = SizeProxy()
    component = json.loads(generate_sbom([path], {"file_metadata": {path: metadata}}))["components"][0]
    assert component["hashes"] == [{"alg": "SHA-256", "content": "a" * 64}]


def test_legacy_sbom_reads_license_info_before_rendering_license() -> None:
    class LazyMetadata(dict[str, Any]):
        def get(self, key: str, default: Any = None) -> Any:
            if key == "license_info":
                self["license"].data = "MIT"
            return super().get(key, default)

    path = "s3://example/model.pkl"
    metadata = LazyMetadata(license=UserString(""), license_info=[{"spdx_id": "Apache-2.0"}])
    component = json.loads(generate_sbom([path], {"file_metadata": {path: metadata}}))["components"][0]
    assert component["licenses"] == [{"expression": "MIT OR Apache-2.0"}]


def test_legacy_sbom_scores_mapping_issues() -> None:
    a, b = "s3://example/a.pkl", "s3://example/b.pkl"
    issues = [
        MappingProxyType({"location": a, "severity": "critical"}),
        UserDict({"location": b, "severity": "warning"}),
        ChainMap({"location": b}, {"severity": "info"}),
    ]
    components = json.loads(generate_sbom([a, b], {"issues": issues}))["components"]
    assert _component_property_values(components, "risk_score") == {a: "5", b: "3"}


@pytest.mark.parametrize("wrap", [dict, MappingProxyType, UserDict, ChainMap])
def test_legacy_sbom_uses_producer_locations_from_mapping_issues(wrap: Any) -> None:
    raw, producer = "s3://example/model.pkl?version=1", "s3://example/model.pkl"
    issue = {
        "location": raw,
        "severity": "critical",
        "finding_identity": {"producer": "stream", "fields": {"location": producer}},
    }
    untrusted = {
        "location": raw,
        "severity": "warning",
        "finding_identity": {"producer": "unknown", "fields": {"location": producer}},
    }
    report = {
        "issues": [wrap(issue), wrap(untrusted)],
        "file_metadata": {raw: {"source_identity": {"producer": "stream", "path": producer}}},
    }
    components = json.loads(generate_sbom([raw], report))["components"]
    assert _component_property_values(components, "risk_score") == {raw: "5"}
    assert issue["location"] == raw


def test_legacy_sbom_renders_recorded_size_before_scoring() -> None:
    path = "s3://example/model.pkl"
    issue = {"location": "pending", "severity": "critical"}

    class DeferredSize(int):
        def __str__(self) -> str:
            issue["location"] = path
            return super().__str__()

    report = {"issues": [MappingProxyType(issue)], "file_metadata": {path: {"file_size": DeferredSize(23)}}}
    components = json.loads(generate_sbom([path], report))["components"]
    assert _component_property_values(components, "risk_score") == {path: "5"}


def test_legacy_sbom_indexes_locations_after_enumerating_sources() -> None:
    staged, final = "s3://example/staged.pkl", "s3://example/final.pkl"
    issue = {"location": staged, "severity": "critical"}

    def sources() -> Iterator[str]:
        yield staged
        issue["location"] = final
        yield final

    report = {"issues": [MappingProxyType(issue)]}
    components = json.loads(generate_sbom(sources(), report))["components"]
    assert _component_property_values(components, "risk_score") == {staged: "0", final: "5"}


def test_legacy_sbom_skips_lazy_issues_when_no_components_exist(tmp_path: Path) -> None:
    class UnusedIssue(dict[str, str]):
        def get(self, *args: Any, **kwargs: Any) -> Any:
            raise AssertionError("Empty directories should not trigger issue scoring")

    report = {"issues": [UnusedIssue()]}
    assert not json.loads(generate_sbom([str(tmp_path)], report)).get("components")


def test_typed_sbom_scores_each_component_after_resolving_its_metadata() -> None:
    first, second = "s3://example/a.bin", "s3://example/b.bin"
    report = _scan_result(
        issues=[
            Issue(message="first", severity=IssueSeverity.CRITICAL, location=first),
            Issue(message="second", severity=IssueSeverity.WARNING, location="staged"),
        ]
    )

    class LazyMetadata(FileMetadataModel):
        def get(self, key: str, default: Any = None) -> Any:
            if key == "source_identity":
                report.issues[1].location = second
            return super().get(key, default)

    report.file_metadata[second] = LazyMetadata()
    components = json.loads(generate_sbom_pydantic([first, second], report))["components"]
    assert _component_property_values(components, "risk_score") == {first: "5", second: "2"}


def test_legacy_sbom_scores_string_wrappers_without_hashing_them() -> None:
    class Label(str):
        def __eq__(self, other: object) -> bool:
            return super().__eq__(other)

        def __str__(self) -> str:
            return f"label: {super().__str__()}"

    path = "s3://example/model.pkl"
    issues = [
        UserDict({"location": UserString(path), "severity": Label("critical")}),
        MappingProxyType({"location": Label(path), "severity": UserString("warning")}),
        {"location": path, "severity": Label("info")},
        {"location": path, "severity": IssueSeverity.CRITICAL},
    ]
    components = json.loads(generate_sbom([path], {"issues": issues}))["components"]
    assert _component_property_values(components, "risk_score") == {path: "8"}


@pytest.mark.parametrize("oversized", [False, True])
def test_sbom_uses_text_of_unhashable_producer_path(oversized: bool) -> None:
    class ProducerPath(str):
        def __eq__(self, other: object) -> bool:
            return super().__eq__(other)

    source = "s3://example/" + ("x" * (256 * 1024) if oversized else "model") + ".pkl"
    path = "s3://example/original.pkl"
    if oversized:
        # Oversized source ordering also looks up the producer's score.
        result = _scan_result(issues=[Issue(message="test", location=path, severity=IssueSeverity.CRITICAL)])
        output = generate_sbom_pydantic([source], result, _classification_paths={source: ProducerPath(path)})
    else:
        metadata = {"source_identity": {"producer": "stream", "path": ProducerPath(path)}}
        issues = [MappingProxyType({"location": path, "severity": "critical"})]
        output = generate_sbom([source], {"issues": issues, "file_metadata": {source: metadata}})
    (component,) = json.loads(output)["components"]
    assert next(p["value"] for p in component["properties"] if p["name"] == "risk_score") == "5"


def test_legacy_sbom_accepts_iterables_without_truth_values() -> None:
    class Records(list[dict[str, str]]):
        def __bool__(self) -> bool:
            raise ValueError("Ambiguous truth value")

    path = "s3://example/model.pkl"
    report = {
        "assets": Records([{"type": "streaming", "path": path}]),
        "file_metadata": {path: {"license_info": Records([{"spdx_id": "MIT"}, {"spdx_id": "Apache-2.0"}])}},
        "issues": [MappingProxyType({"location": path, "severity": "critical"})],
    }
    components = json.loads(generate_sbom([path], report))["components"]
    assert _component_property_values(components, "risk_score") == {path: "5"}
    assert components[0]["licenses"] == [{"expression": "MIT OR Apache-2.0"}]


def test_legacy_sbom_respects_location_and_severity_equality() -> None:
    class Folded(str):
        def __eq__(self, other: object) -> bool:
            return isinstance(other, str) and self.casefold() == other.casefold()

        def __ne__(self, other: object) -> bool:
            return not self == other

    path = "s3://example/model.pkl"
    issues = [
        UserDict({"location": Folded(path.upper()), "severity": "critical"}),
        MappingProxyType({"location": path, "severity": Folded("WARNING")}),
        {"location": path, "severity": "info"},
    ]
    components = json.loads(generate_sbom([path], {"issues": issues}))["components"]
    assert _component_property_values(components, "risk_score") == {path: "8"}


def test_legacy_sbom_skips_on_explicit_location_inequality() -> None:
    class Different(str):
        def __eq__(self, other: object) -> bool:
            raise AssertionError("The provider defines location matching through inequality")

        def __ne__(self, other: object) -> bool:
            return True

    path = "s3://example/model.pkl"
    issues = [{"location": Different(path), "severity": "critical"}]
    components = json.loads(generate_sbom([path], {"issues": issues}))["components"]
    assert _component_property_values(components, "risk_score") == {path: "0"}


def test_legacy_sbom_skips_unrelated_severity_comparisons() -> None:
    class UnrelatedSeverity:
        def __eq__(self, other: object) -> bool:
            raise AssertionError("Severity should only be checked for a matching component")

    path = "s3://example/model.pkl"
    issues = [UserDict({"location": "other", "severity": UnrelatedSeverity()})]
    components = json.loads(generate_sbom([path], {"issues": issues}))["components"]
    assert _component_property_values(components, "risk_score") == {path: "0"}


def test_legacy_sbom_source_can_match_an_issue_without_a_location() -> None:
    class DefaultSource(str):
        def __ne__(self, other: object) -> bool:
            return other is not None and super().__ne__(other)

    path = "s3://example/model.pkl"
    metadata = {"source_identity": {"producer": "stream", "path": DefaultSource(path)}}
    issues = [UserDict({"severity": "critical"}), {"location": None, "severity": "info"}]
    report = {"file_metadata": {path: metadata}, "issues": issues}
    components = json.loads(generate_sbom([path], report))["components"]
    assert _component_property_values(components, "risk_score") == {path: "6"}


def test_legacy_sbom_treats_false_metadata_as_absent() -> None:
    class MissingMetadata(dict[str, Any]):
        def __bool__(self) -> bool:
            return False

    path, other = "s3://example/original.pkl", "s3://example/other.pkl"
    meta = MissingMetadata(source_identity={"producer": "stream", "path": other}, file_size=456)
    report = {
        "file_metadata": {path: meta},
        "issues": [MappingProxyType({"location": path, "severity": "critical"})],
    }
    components = json.loads(generate_sbom([path], report))["components"]
    assert _component_property_values(components, "risk_score") == {path: "5"}
    assert _component_property_values(components, "size") == {path: "0"}


def test_legacy_sbom_reads_locations_after_each_metadata_lookup() -> None:
    a, b = "s3://example/a.pkl", "s3://example/b.pkl"
    warning = {"location": "staged", "severity": "warning"}

    class DeferredMetadata:
        def model_dump(self) -> dict[str, Any]:
            warning["location"] = b
            return {}

    report = {
        "file_metadata": {b: DeferredMetadata()},
        "issues": [{"location": a, "severity": "critical"}, MappingProxyType(warning)],
    }
    components = json.loads(generate_sbom([a, b], report))["components"]
    assert _component_property_values(components, "risk_score") == {a: "5", b: "2"}


def test_legacy_sbom_uses_explicitly_serialized_metadata_even_when_false() -> None:
    class SerializedMetadata(dict[str, Any]):
        def __bool__(self) -> bool:
            return False

    class Metadata:
        def model_dump(self) -> dict[str, Any]:
            return SerializedMetadata(license="MIT", file_size=37)

    path = "s3://example/model.pkl"
    report = {"file_metadata": {path: Metadata()}}
    components = json.loads(generate_sbom([path], report))["components"]
    assert _component_property_values(components, "size") == {path: "37"}
    assert components[0]["licenses"] == [{"expression": "MIT"}]


def test_legacy_sbom_keeps_producer_identity_and_digest_from_wrapped_typed_metadata() -> None:
    source, producer = "s3://example/raw.xyz", "s3://example/original.pkl"

    class Metadata:
        def model_dump(self) -> FileMetadataModel:
            return FileMetadataModel(
                file_size=42,
                file_hashes=FileHashesModel(sha256=_PICKLED_NONE_SHA256),
                source_identity={"producer": "stream", "path": producer},
                license="MIT",
            )

    issue = MappingProxyType({"location": producer, "severity": "critical"})
    report = {"file_metadata": {source: Metadata()}, "issues": [issue]}
    components = json.loads(generate_sbom([source], report))["components"]
    assert _component_property_values(components, "risk_score") == {source: "5"}
    assert _component_property_values(components, "size") == {source: "42"}
    assert components[0]["hashes"] == [{"alg": "SHA-256", "content": _PICKLED_NONE_SHA256}]
    assert components[0]["type"] == "machine-learning-model"
    assert "licenses" not in components[0]


def test_typed_sbom_false_metadata_only_contributes_identity_and_digest() -> None:
    class Missing(FileMetadataModel):
        def __bool__(self) -> bool:
            return False

    path = "s3://example/model.xyz"
    result = _scan_result()
    result.file_metadata[path] = Missing(is_model=True, license="MIT", file_size=78)
    (component,) = json.loads(generate_sbom_pydantic([path], result))["components"]
    props = {prop["name"]: prop["value"] for prop in component["properties"]}
    assert props == {"size": "78", "risk_score": "0"}
    assert component["type"] == "file"
    assert "licenses" not in component


def test_typed_sbom_rechecks_metadata_after_exporting_license() -> None:
    from pydantic import field_validator

    class Queue(list[LicenseInfoModel]):
        def __iter__(self) -> Iterator[LicenseInfoModel]:
            while self:
                yield self.pop()

    class Metadata(FileMetadataModel):
        @field_validator("license_info")
        @classmethod
        def defer(cls, values: list[LicenseInfoModel]) -> list[LicenseInfoModel]:
            return Queue(values)

        def __bool__(self) -> bool:
            return bool(self.license_info)

    path = "s3://example/a.xyz"
    report = _scan_result()
    report.file_metadata[path] = Metadata(is_model=True, license_info=[LicenseInfoModel(spdx_id="MIT")])
    (component,) = json.loads(generate_sbom_pydantic([path], report))["components"]
    assert component["licenses"] == [{"expression": "MIT"}]
    assert "security:scanned" not in {prop["name"] for prop in component["properties"]}
    assert component["type"] == "file"


def test_legacy_sbom_reads_license_before_properties_from_shared_iterator() -> None:
    path = "s3://example/model.pkl"
    records = iter([{"spdx_id": "MIT", "holder": "Example"}])
    report = {"file_metadata": {path: {"license_info": records, "copyright_notices": records}}}
    component = json.loads(generate_sbom([path], report))["components"][0]
    assert component["licenses"] == [{"expression": "MIT"}]


def test_legacy_sbom_resolves_recorded_metadata_before_scoring() -> None:
    path, producer = "s3://example/model.pkl", "s3://example/original.pkl"

    class LazyMetadata(dict[str, Any]):
        def get(self, key: str, default: Any = None) -> Any:
            if key == "file_size":
                self["source_identity"] = {"producer": "stream", "path": producer}
            return super().get(key, default)

    issue = MappingProxyType({"location": producer, "severity": "critical"})
    report = {"file_metadata": {path: LazyMetadata(file_size=5)}, "issues": [issue]}
    components = json.loads(generate_sbom([path], report))["components"]
    assert _component_property_values(components, "risk_score") == {path: "5"}


@pytest.mark.parametrize("legacy", [False, True])
def test_sbom_retains_stream_evidence_for_opaque_parent(legacy: bool) -> None:
    path = "stage\x00/asset.pkl"
    report = create_initial_audit_result()
    report.assets = [AssetModel(path=path, type="pickle", size=15, is_streamed=True)]
    report.issues = [Issue(message="unsafe", severity=IssueSeverity.CRITICAL, location=path)]
    report.file_metadata[path] = FileMetadataModel(file_size=15, file_hashes=FileHashesModel(sha256="a" * 64))
    output = generate_sbom([path], report.model_dump()) if legacy else generate_sbom_pydantic([path], report)
    components = json.loads(output)["components"]
    assert _component_property_values(components, "risk_score") == {path: "5"}
    assert _component_property_values(components, "size") == {path: "15"}
    assert components[0]["hashes"] == [{"alg": "SHA-256", "content": "a" * 64}]


def test_sbom_explicit_overrides_do_not_require_source_equality() -> None:
    class Label(str):
        __hash__ = str.__hash__

        def __eq__(self, other: object) -> bool:
            return type(other) is str and super().__eq__(other)

    source = Label("s3://example/staged.pkl")
    path = "s3://example/original.pkl"
    report = _scan_result(issues=[Issue(message="test", location=path, severity=IssueSeverity.CRITICAL)])
    output = generate_sbom_pydantic(
        [source], report, _classification_paths={source: path}, _reported_paths={source: path}
    )
    (component,) = json.loads(output)["components"]
    assert component["name"] == "original.pkl"
    assert next(p["value"] for p in component["properties"] if p["name"] == "risk_score") == "5"


@pytest.mark.parametrize("deferred", ["classification", "reported"])
def test_sbom_resolves_explicit_paths_before_digest_and_score(deferred: str) -> None:
    source = "s3://example/staged.pkl"
    path = "s3://example/original.pkl"
    report = _scan_result(issues=[Issue(message="test", location=source, severity=IssueSeverity.CRITICAL)])
    metadata = FileMetadataModel()
    report.file_metadata[source] = metadata

    class DeferredPaths(dict[str, str]):
        def get(self, key: str, default: Any = None) -> Any:
            report.issues[0].location = path
            metadata.file_size = 15
            metadata.file_hashes = FileHashesModel(sha256="a" * 64)
            return super().get(key, default)

    labels = {source: path}
    output = generate_sbom_pydantic(
        [source],
        report,
        _classification_paths=DeferredPaths(labels) if deferred == "classification" else labels,
        _reported_paths=DeferredPaths(labels) if deferred == "reported" else labels,
    )
    (component,) = json.loads(output)["components"]
    props = {prop["name"]: prop["value"] for prop in component["properties"]}
    assert props["risk_score"] == "5"
    assert props["size"] == "15"
    assert component["hashes"] == [{"alg": "SHA-256", "content": "a" * 64}]


@pytest.mark.parametrize(("attribute", "ready"), [("file_size", 2), ("file_hashes", 3)])
def test_legacy_sbom_resolves_typed_digest_before_scoring(attribute: str, ready: int) -> None:
    source, producer = "s3://example/stage.tmp", "s3://example/model.pkl"
    reads = 0

    class DeferredRecord(FileMetadataModel):
        def __getattribute__(self, key: str) -> Any:
            nonlocal reads
            if key == attribute:
                reads += 1
                if reads == ready:
                    self.source_identity = {"producer": "stream", "path": producer}
                    self.file_hashes = FileHashesModel(sha256=_PICKLED_NONE_SHA256)
            return super().__getattribute__(key)

    class Provider:
        def model_dump(self) -> FileMetadataModel:
            return DeferredRecord(file_size=42, file_hashes=FileHashesModel(sha256="a" * 64))

    issue = MappingProxyType({"location": producer, "severity": "critical"})
    report = {"issues": [issue], "file_metadata": {source: Provider()}}
    components = json.loads(generate_sbom([source], report))["components"]
    assert _component_property_values(components, "risk_score") == {source: "5"}
    assert components[0]["hashes"] == [{"alg": "SHA-256", "content": _PICKLED_NONE_SHA256}]


def test_typed_sbom_retains_custom_report_license_and_serialized_fields() -> None:
    from pydantic import BaseModel, ConfigDict, Field, create_model

    class PluginMetadata(BaseModel):
        model_config = ConfigDict(serialize_by_alias=True)
        license: str | None = None
        license_info: list[LicenseInfoModel]
        weights: bool = Field(default=True, serialization_alias="is_model")

        def get(self, key: str, default: Any = None) -> Any:
            return self.model_dump().get(key, default)

    report_type = create_model(
        "PluginReport", __base__=ModelAuditResultModel, file_metadata=(dict[str, PluginMetadata], ...)
    )
    path = "s3://example/weights.aux"
    report = report_type.model_validate(
        {**_scan_result().model_dump(), "file_metadata": {path: {"license_info": [{"spdx_id": "BSD-2-Clause"}]}}}
    )
    (component,) = json.loads(generate_sbom_pydantic([path], report))["components"]
    assert component["type"] == "machine-learning-model"
    assert component["licenses"] == [{"expression": "BSD-2-Clause"}]
    assert {"name": "ml:is_model", "value": "true"} in component["properties"]


def test_typed_sbom_uses_attribute_licenses_for_mapping_metadata() -> None:
    from pydantic import InstanceOf, create_model

    class Metadata(dict[str, Any]):
        license = None
        license_info = (LicenseInfoModel(spdx_id="BSD-2-Clause"),)

        def model_dump(self) -> dict[str, Any]:
            return {"is_model": self["weights"]}

    report_type = create_model(
        "PluginReport",
        __base__=ModelAuditResultModel,
        file_metadata=(dict[str, InstanceOf[Metadata]], ...),
    )
    path = "s3://example/weights.aux"
    report = report_type.model_validate(
        {**_scan_result().model_dump(), "file_metadata": {path: Metadata(weights=True)}}
    )
    (component,) = json.loads(generate_sbom_pydantic([path], report))["components"]
    assert component["type"] == "machine-learning-model"
    assert component["licenses"] == [{"expression": "BSD-2-Clause"}]


def test_typed_sbom_reads_context_attributes_on_mapping_backed_plugins() -> None:
    from pydantic import InstanceOf, create_model

    class Context(dict[str, Any]):
        @property
        def framework(self) -> str:
            return str(self["backend"])

        @property
        def confidence(self) -> float:
            return float(self["probability"])

    metadata = create_model("PluginMetadata", __base__=FileMetadataModel, ml_context=(InstanceOf[Context], ...))
    path = "s3://example/model.pt"
    report = _scan_result()
    report.file_metadata[path] = metadata.model_validate({"ml_context": Context(backend="torch", probability=0.0)})
    components = json.loads(generate_sbom_pydantic([path], report))["components"]
    assert _component_property_values(components, "ml:framework") == {path: "torch"}
    assert _component_property_values(components, "ml:confidence_score") == {path: "0.0"}
