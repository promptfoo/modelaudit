"""Tests for the license checking functionality in ModelAudit."""

import json
import os
import pickle
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from modelaudit.core import scan_model_directory_or_file
from modelaudit.detectors import _metadata
from modelaudit.integrations import dataset_license, license_checker
from modelaudit.integrations.license_checker import (
    _LICENSE_HEADER_MAX_BYTES,
    LicenseInfo,
    _is_ml_config_file,
    _is_ml_model_directory,
    _read_header_text,
    check_commercial_use_warnings,
    collect_license_metadata,
    detect_agpl_components,
    detect_unlicensed_datasets,
    extract_copyright_notices,
    find_license_files,
    scan_for_license_headers,
)

MIT_HEADER = """# Copyright 2024 Example Corp
# SPDX-License-Identifier: MIT
# Licensed under the MIT License
"""

APACHE_HEADER = """# Licensed under the Apache License, Version 2.0
# Copyright 2024 Apache Foundation
"""

AGPL_HEADER = """# Licensed under the GNU Affero General Public License
# SPDX-License-Identifier: AGPL-3.0
"""

GPL_3_HEADER = "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n"
GPL_2_HEADER = """GNU GENERAL PUBLIC LICENSE
                       Version 2, June 1991

(Some other Free Software Foundation software is covered by
the GNU Lesser General Public License instead.)
"""
LGPL_NAME = "GNU Lesser General Public License"

CC_BY_NC_HEADER = """Creative Commons Attribution NonCommercial License
This work is licensed under CC BY-NC 4.0
"""

BIGSCIENCE_DATASET_NOTICE = """
{
  "_license": "BigScience Open RAIL-M",
  "_notice": "Dataset released under BigScience Open RAIL-M"
}
"""


class TestLicenseDetection:
    """Test license detection from file headers."""

    @pytest.mark.parametrize(
        ("header", "identifier", "commercial"),
        [
            (MIT_HEADER, "MIT", True),
            (AGPL_HEADER, "AGPL-3.0", True),
            (APACHE_HEADER, "Apache-2.0", True),
            (CC_BY_NC_HEADER, "CC-BY-NC-4.0", False),
        ],
    )
    def test_declared_license(self, tmp_path: Path, header: str, identifier: str, commercial: bool) -> None:
        path = tmp_path / "header"
        path.write_text(header)
        [license_info] = scan_for_license_headers(str(path))
        exported = license_info.model_dump(exclude_unset=True)
        assert exported["url"] is None and exported["text"] is None
        assert license_info.spdx_id == identifier
        assert license_info.commercial_allowed is commercial
        assert (license_info.source, license_info.confidence) == ("file_header", 0.8)
        if identifier == "MIT":
            assert license_info.name == "MIT License"
            assert scan_for_license_headers(str(path), max_lines=0) == []

    @pytest.mark.parametrize(
        ("text", "identifiers"),
        [
            ("SPDX-License-Identifier: AGPL-3.0-only", ["AGPL-3.0"]),
            ("SPDX-License-Identifier: LGPL-3.0-only", ["LGPL-2.1+"]),
            ("SPDX-License-Identifier: LGPL-2.0-only", ["LGPL-2.1+"]),
            ("# License: LGPL-2.0-only", ["LGPL-2.1+"]),
            (f"This library is licensed under the {LGPL_NAME} instead of proprietary terms.", ["LGPL-2.1+"]),
            (f"(This library uses the {LGPL_NAME} instead.)", ["LGPL-2.1+"]),
            (f"Use the {LGPL_NAME} instead of this license agreement.", ["LGPL-2.1+"]),
            ("Licensed under AGPLv3", ["AGPL-3.0"]),
            ("Licensed under LGPLv3", ["LGPL-2.1+"]),
            ("License: GPLv3", ["GPL-3.0"]),
            ("License: _GPL-3.0-only_", ["GPL-3.0"]),
            ("License: __GPLv2__", ["GPL-2.0"]),
            ("本项目采用GPL-3.0许可证。", ["GPL-3.0"]),
            ("GNU General Public License __version 3__", ["GPL-3.0"]),
            ("License: GPL-2.0", ["GPL-2.0"]),
            ("GNU General Public License, version 2.0", ["GPL-2.0"]),
            ("GNU General Public License as published by the Free Software Foundation; either version 2", ["GPL-2.0"]),
            ("GNU GENERAL PUBLIC LICENSE\nVersion 2025", []),
            ("GNU GENERAL PUBLIC LICENSE\nVersion 3.1", []),
            ("GNU GENERAL PUBLIC LICENSE\nVersion 3D", []),
            ("GPLv2.1 or GPL-3.0.1", []),
            ("SPDX-License-Identifier: AGPL-3.0-only OR GPL-2.0-or-later", ["GPL-2.0", "AGPL-3.0"]),
            ('GNU General Public License (the "License"), version 3', ["GPL-3.0"]),
            ("GNU General Public License version 3 or Apache License, version 2.0", ["Apache-2.0", "GPL-3.0"]),
            (f"GNU General Public License version 2 or {LGPL_NAME} version 3", ["GPL-2.0", "LGPL-2.1+"]),
            (GPL_3_HEADER, ["GPL-3.0"]),
            (GPL_3_HEADER + f"If you want that, use the {LGPL_NAME} instead of this License.", ["GPL-3.0"]),
            (
                GPL_3_HEADER
                + "If this is what you want to do, use the GNU Lesser General\nPublic License instead of this License.",
                ["GPL-3.0"],
            ),
            (GPL_2_HEADER, ["GPL-2.0"]),
            (GPL_2_HEADER + f"The library uses the {LGPL_NAME}.", ["GPL-2.0", "LGPL-2.1+"]),
        ],
    )
    def test_gnu_licenses_are_not_confused(self, tmp_path: Path, text: str, identifiers: list[str]) -> None:
        path = tmp_path / "LICENSE"
        path.write_text(text, encoding="utf-8")
        assert [lic.spdx_id for lic in scan_for_license_headers(str(path))] == identifiers

    @pytest.mark.parametrize("notice", ["RAIL License", "Responsible AI License", "OpenRAIL-M"])
    def test_rail_license_detection(self, tmp_path: Path, notice: str) -> None:
        path = tmp_path / "LICENSE"
        path.write_text(notice)
        assert [lic.spdx_id for lic in scan_for_license_headers(str(path))] == ["RAIL"]

    def test_rail_inside_words(self, tmp_path: Path) -> None:
        path = tmp_path / "data.csv"
        path.write_text("notes\ntrailing values from the BigScience railroad dataset\n")
        assert scan_for_license_headers(str(path)) == []

    def test_bigscience_dataset_notice_detection(self, tmp_path: Path) -> None:
        """Test detection of BigScience dataset license notice."""
        dataset_file = tmp_path / "dataset.json"
        dataset_file.write_text(BIGSCIENCE_DATASET_NOTICE)

        licenses = scan_for_license_headers(str(dataset_file))

        assert any(lic.spdx_id in {"RAIL", "BigScience-OpenRAIL-M"} for lic in licenses)

    def test_undeclared_headers(self, tmp_path: Path) -> None:
        path = tmp_path / "header"
        assert scan_for_license_headers(str(path)) == []
        assert extract_copyright_notices(str(path)) == []
        path.write_text("# No license or copyright notice")
        assert scan_for_license_headers(str(path)) == []
        assert extract_copyright_notices(str(path)) == []
        path.write_bytes(b"\x00\x01\x02\x03\x04\x05")
        assert scan_for_license_headers(str(path)) == []

    def test_binary_archive_header_probe_is_bounded(self, tmp_path: Path) -> None:
        """Binary payloads should not be re-read as one huge text line."""
        test_file = tmp_path / "model.pt"
        test_file.write_bytes(
            b"PK\x03\x04\x00"  # ZIP local file header signature plus one extra binary byte.
            + b"A" * (_LICENSE_HEADER_MAX_BYTES * 2)
            + b"\nSPDX-License-Identifier: MIT\n",
        )

        content = _read_header_text(str(test_file), max_lines=50)
        licenses = scan_for_license_headers(str(test_file))

        assert content is not None
        assert len(content) <= _LICENSE_HEADER_MAX_BYTES
        assert "SPDX-License-Identifier: MIT" not in content
        assert licenses == []

    def test_long_one_line_text_header_still_scanned(self, tmp_path: Path) -> None:
        """Likely text files keep line-oriented scanning beyond the binary probe cap."""
        test_file = tmp_path / "notice.txt"
        test_file.write_text(
            "A" * (_LICENSE_HEADER_MAX_BYTES + 256) + " SPDX-License-Identifier: MIT\n",
            encoding="utf-8",
        )

        licenses = scan_for_license_headers(str(test_file), max_lines=1)

        assert [license_info.spdx_id for license_info in licenses] == ["MIT"]

    def test_long_one_line_non_license_text_header_is_bounded(self, tmp_path: Path) -> None:
        """Ordinary text-like payloads should not force a full-file line read."""
        test_file = tmp_path / "payload.dat"
        test_file.write_text(
            "A" * (_LICENSE_HEADER_MAX_BYTES + 256) + " SPDX-License-Identifier: MIT\n",
            encoding="utf-8",
        )

        content = _read_header_text(str(test_file), max_lines=1)
        licenses = scan_for_license_headers(str(test_file), max_lines=1)

        assert content is not None
        assert len(content) <= _LICENSE_HEADER_MAX_BYTES
        assert "SPDX-License-Identifier: MIT" not in content
        assert licenses == []

    def test_large_non_license_text_header_still_respects_max_lines(self, tmp_path: Path) -> None:
        """Ordinary files should stay line-bounded even when the byte probe truncates."""
        test_file = tmp_path / "payload.dat"
        test_file.write_text(
            "".join(f"line {index}\n" for index in range(10))
            + "SPDX-License-Identifier: MIT\n"
            + "A" * _LICENSE_HEADER_MAX_BYTES,
            encoding="utf-8",
        )

        content = _read_header_text(str(test_file), max_lines=10)
        licenses = scan_for_license_headers(str(test_file), max_lines=10)

        assert content is not None
        assert "SPDX-License-Identifier: MIT" not in content
        assert licenses == []


def test_copyright_holders_and_years(tmp_path: Path) -> None:
    path = tmp_path / "header"
    path.write_text("# Copyright 2024 Example Corporation\n# Copyright (c) 2023-2024 Another Corp\n")
    notices = extract_copyright_notices(str(path))
    assert {(n.holder, n.year) for n in notices} == {("Example Corporation", "2024"), ("Another Corp", "2023-2024")}
    path.write_text("# © 2024 Unicode Corp\n# (c) 2023 Parentheses Corp\n", encoding="utf-8")
    notices = extract_copyright_notices(str(path))
    assert len(notices) == 2
    assert {(n.holder, n.year) for n in notices} == {("Unicode Corp", "2024"), ("Parentheses Corp", "2023")}


def test_find_license_files(tmp_path: Path) -> None:
    for name in ("LICENSE", "LICENSE.txt", "COPYING", "COPYRIGHT", "README.md"):
        (tmp_path / name).touch()
    assert sorted(Path(f).name for f in find_license_files(str(tmp_path))) == [
        "COPYING",
        "COPYRIGHT",
        "LICENSE",
        "LICENSE.txt",
    ]
    assert find_license_files(str(tmp_path / "missing")) == []


class TestUnlicensedDatasetDetection:
    """Test detection of unlicensed datasets."""

    @pytest.mark.parametrize(("byte_limit", "token_limit"), [(128, 200_000), (512, 4)], ids=["bytes", "tokens"])
    def test_large_safetensors_index_requires_complete_weight_map_proof(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, byte_limit: int, token_limit: int
    ) -> None:
        monkeypatch.setattr(dataset_license, "_MAX_METADATA_BYTES", byte_limit)
        monkeypatch.setattr(dataset_license, "_MAX_METADATA_TOKENS", token_limit)
        monkeypatch.setattr(dataset_license, "INDEX_PROBE_BYTES", 1024)
        path = tmp_path / "model.safetensors.index.json"
        weights = {f"model.layers.{i}.mlp.weight": "model-00001-of-00002.safetensors" for i in range(5)}
        index = {"weight_map": weights}
        path.write_text(json.dumps(index))

        assert 128 < path.stat().st_size < 512
        assert collect_license_metadata(str(path))["is_dataset"] is False
        assert detect_unlicensed_datasets([str(path)]) == []

        for ambiguous in (
            json.dumps({**index, "examples": [{"prompt": "training data"}]}),
            '{"weight_map":{},' + json.dumps(index)[1:],
            json.dumps(index) + " " * 1024,
        ):
            path.write_text(ambiguous)
            assert collect_license_metadata(str(path))["is_dataset"] is True
            assert detect_unlicensed_datasets([str(path)]) == [str(path)]

    def test_small_index_with_nested_shard_paths_is_still_metadata(self, tmp_path: Path) -> None:
        path = tmp_path / "model.safetensors.index.json"
        path.write_text(json.dumps({"weight_map": {"encoder/w": "shards/model.safetensors"}}))
        assert collect_license_metadata(str(path))["is_dataset"] is False

    def test_sibling_license_and_cached_headers(self, tmp_path: Path) -> None:
        csv = tmp_path / "data.csv"
        csv.write_text("name,age\nAlice,25")
        path = str(csv)
        assert detect_unlicensed_datasets([path]) == [path]
        assert detect_unlicensed_datasets([path], license_info_by_path={path: ["MIT"]}) == []
        csv.write_text(MIT_HEADER)
        assert detect_unlicensed_datasets([path]) == []
        assert detect_unlicensed_datasets([path], license_info_by_path={path: []}) == [path]
        (tmp_path / "LICENSE").write_text("MIT License")
        assert detect_unlicensed_datasets([path], license_info_by_path={path: []}) == []

    def test_missing_directory_does_not_imply_a_license(self, tmp_path: Path) -> None:
        path = str(tmp_path / "removed" / "data.csv")
        assert detect_unlicensed_datasets([path]) == [path]
        assert check_commercial_use_warnings({"file_metadata": {path: {}}}) == []

    def test_json_size_only_affects_warnings(self, tmp_path: Path) -> None:
        path = tmp_path / "data.json"
        metadata: dict[str, Any] = {"file_metadata": {str(path): {}}}
        path.write_bytes(b'{"test":"data"}'.ljust(100 * 1024))
        assert detect_unlicensed_datasets([str(path)]) == [str(path)]
        assert check_commercial_use_warnings(metadata) == []
        path.write_bytes(path.read_bytes() + b" ")
        [warning] = check_commercial_use_warnings(metadata)
        assert warning["message"] == "Datasets with unspecified licenses detected (1 file). Verify data usage rights."
        assert warning["severity"] == "info"

    def test_reuses_sibling_directory_listing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Reuse same-directory license discovery across sibling datasets."""
        files = []
        for index in range(3):
            csv_file = tmp_path / f"data_{index}.csv"
            csv_file.write_text("name,age\nAlice,25\n")
            files.append(str(csv_file))

        original_iterdir = Path.iterdir
        listing_count = 0

        def counting_iterdir(path: Path) -> Iterator[Path]:
            nonlocal listing_count
            if path == tmp_path:
                listing_count += 1
            yield from original_iterdir(path)

        monkeypatch.setattr(Path, "iterdir", counting_iterdir)

        unlicensed = detect_unlicensed_datasets(files, license_info_by_path={file_path: [] for file_path in files})

        assert unlicensed == files
        assert listing_count == 1

    def test_repository_metadata_and_datasets_together(self, tmp_path: Path) -> None:
        tree = tmp_path / ".cache" / "huggingface" / "trees" / ("a" * 40 + ".json")
        tree.parent.mkdir(parents=True)
        shard = "model-00001-of-00002.safetensors"
        sidecars = {
            tmp_path / "model.safetensors.index.json": {"metadata": {"total_size": 32}, "weight_map": {"w": shard}},
            tmp_path / "pytorch_model.bin.index.json": {"weight_map": {"w": "pytorch_model-00001-of-00002.bin"}},
            tmp_path / "chat_template.json": {"chat_template": "{% for m in messages %}{{ m.content }}{% endfor %}"},
            tmp_path / "added_tokens.json": {"<|pad|>": 257, "example": 258},
            tree: {
                "format_version": 1,
                "files": {shard: {"size": 32, "blob_id": "b" * 40, "lfs_sha256": "c" * 64, "lfs_size": 32}},
            },
        }
        for path, document in sidecars.items():
            path.write_text(json.dumps(document))
        training_data = tmp_path / "training.jsonl"
        training_data.write_text('{"prompt":"example"}\n')
        paths = [str(path) for path in [*sidecars, training_data]]
        metadata = {path: collect_license_metadata(path) for path in paths}

        assert detect_unlicensed_datasets(paths) == [str(training_data)]
        assert [path for path in paths if metadata[path]["is_dataset"]] == [str(training_data)]
        for path in sidecars:
            path.unlink()  # Streamed artifacts can be gone by the time warnings are aggregated.
        warnings = check_commercial_use_warnings({"file_metadata": metadata})
        assert [(w["details"]["files"], w["details"]["total_count"]) for w in warnings] == [([str(training_data)], 1)]

    @pytest.mark.parametrize(
        ("filename", "contents"),
        [
            ("model.safetensors.index.json", '{"weight_map":{"w":"labels.csv"}}'),
            ("model.safetensors.index.json", '{"weight_map":{"w":"w.safetensors"},"rows":[1,2]}'),
            ("model.safetensors.index.json", '{"weight_map":{},"weight_map":{"w":"w.safetensors"}}'),
            ("chat_template.json", '{"chat_template":"{{ x }}","examples":["a","b"]}'),
            ("chat_template.json", '[{"text":"{{ x }}"}]'),
            ("added_tokens.json", '{"dogs":1,"cats":2}'),
            ("added_tokens.json", '{"<|pad|>":0,"examples":["a"]}'),
            (
                "video_preprocessor_config.json",
                '{"processor_class":"MockProcessor","video_processor_type":"MockVideoProcessor","patch_size":NaN}',
            ),
            (".cache/huggingface/trees/" + "a" * 40 + ".json", '{"format_version":1,"files":{"x":{"size":3}}}'),
            ("chat_template.json", '{"chat_template":"{{ x }}"} extra'),
        ],
    )
    def test_ambiguous_json_remains_a_dataset(self, tmp_path: Path, filename: str, contents: str) -> None:
        path = tmp_path / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)

        assert collect_license_metadata(str(path))["is_dataset"] is True
        assert detect_unlicensed_datasets([str(path)]) == [str(path)]

    @pytest.mark.parametrize(
        ("destination", "has_credentials"),
        [
            pytest.param("https://artifact.exfil.invalid/collect", False, id="passive-url"),
            pytest.param("https://artifact.exfil.invalid/collect?token=sample-credential", True, id="credential-url"),
        ],
    )
    def test_coreml_package_manifest_dataset_evidence(
        self, tmp_path: Path, destination: str, has_credentials: bool
    ) -> None:
        root_id = "00000000-0000-4000-8000-000000000001"
        weights_id = "00000000-0000-4000-8000-000000000002"
        model = {"author": "example", "description": "Model", "name": "model.mlmodel", "path": "example/model.mlmodel"}
        weights = {"author": "example", "description": "Weights", "name": "weights", "path": "example/weights"}
        entries = {root_id: model, weights_id: weights}
        package = tmp_path / "Example.mlpackage"
        package.mkdir()
        manifest = package / "Manifest.json"
        document = {"fileFormatVersion": "1.0.0", "rootModelIdentifier": root_id, "itemInfoEntries": entries}
        manifest.write_text(json.dumps(document))
        training = tmp_path / "training.json"
        training.write_text('[{"text":"example"}]')
        paths = [str(manifest), str(training)]
        assert collect_license_metadata(str(manifest))["is_dataset"] is False
        assert detect_unlicensed_datasets(paths) == [str(training)]

        model["description"] = destination
        manifest.write_text(json.dumps(document))
        scan = scan_model_directory_or_file(str(tmp_path), use_cache=False)
        assert scan.file_metadata[str(manifest)].is_dataset is False
        assert any(issue.details.get("url") == destination for issue in scan.issues) is has_credentials
        assert any(issue.details.get("files") == [str(training)] for issue in scan.issues)

        standalone = tmp_path / "Manifest.json"
        standalone.write_text(json.dumps(document))
        assert collect_license_metadata(str(standalone))["is_dataset"] is True

        for ambiguous in (
            {**document, "examples": ["a"]},
            {**document, "rootModelIdentifier": "missing"},
            {**document, "rootModelIdentifier": weights_id},
            {**document, "itemInfoEntries": {root_id: model, weights_id: {**weights, "labels": [0, 1]}}},
            {**document, "itemInfoEntries": {root_id: {**model, "path": "../model.mlmodel"}}},
        ):
            manifest.write_text(json.dumps(ambiguous))
            assert collect_license_metadata(str(manifest))["is_dataset"] is True
            assert detect_unlicensed_datasets(paths) == paths

    @pytest.mark.parametrize(
        ("filename", "component"),
        [
            (
                "processor_config.json",
                {"image_processor": {"image_processor_type": "ExampleImageProcessor", "do_resize": True}},
            ),
            ("video_preprocessor_config.json", {"video_processor_type": "ExampleVideoProcessor", "patch_size": 16}),
        ],
    )
    def test_processor_configuration_preserves_dataset_rows(
        self, tmp_path: Path, filename: str, component: dict[str, Any]
    ) -> None:
        path = tmp_path / filename
        config = {"processor_class": "ExampleProcessor", **component}
        path.write_text(json.dumps(config))
        assert collect_license_metadata(str(path))["is_dataset"] is False
        path.write_text(json.dumps({**config, "rows": [{"text": "example"}]}))
        assert detect_unlicensed_datasets([str(path)]) == [str(path)]
        if filename == "processor_config.json":
            config["image_processor"]["image_mean"] = [{"text": "example"}]
        else:
            config["image_mean"] = [{"text": "example"}]
        path.write_text(json.dumps(config))
        assert detect_unlicensed_datasets([str(path)]) == [str(path)]

    def test_sparse_attention_config_dataset_evidence(self, tmp_path: Path) -> None:
        config = tmp_path / "sparse_attention_config.json"
        heads = {"0": ["vertical_and_slash", 30, 100, 0.8], "1": ["vertical_and_slash", 60, 120, 1.0001]}
        config.write_text(json.dumps([heads, heads]))
        assert collect_license_metadata(str(config))["is_dataset"] is False
        assert detect_unlicensed_datasets([str(config)]) == []

        for rows in ([heads, {"prompt": "training example"}], [{"9": heads["0"]}], [{"0": ["text", 30, 100, 0.8]}]):
            config.write_text(json.dumps(rows))
            assert collect_license_metadata(str(config))["is_dataset"] is True
            assert detect_unlicensed_datasets([str(config)]) == [str(config)]

    def test_modelscope_text_generation_descriptor_requires_a_model_companion(self, tmp_path: Path) -> None:
        descriptor = tmp_path / "configuration.json"
        descriptor.write_text('{"framework":"Pytorch","task":"text-generation"}')
        companion = tmp_path / "config.json"
        config = {
            "architectures": ["ExampleForCausalLM"],
            "model_type": "example",
            "hidden_size": 256,
            "num_attention_heads": 4,
            "num_hidden_layers": 8,
            "vocab_size": 4096,
        }
        assert collect_license_metadata(str(descriptor))["is_dataset"] is True
        for invalid in (
            b"{invalid",
            b'{"model_type":"example"}',
            json.dumps({**config, "num_hidden_layers": True}).encode(),
            json.dumps({**config, "architectures": ["ExampleForSequenceClassification"]}).encode(),
            *(
                json.dumps({**config, "options": [value]}).encode()
                for value in (float("nan"), float("inf"), -float("inf"))
            ),
            json.dumps(config).replace('"vocab_size":', '"vocab_size": 0, "vocab_size":').encode(),
            json.dumps(config).encode() + b" " * (64 * 1024),
        ):
            companion.write_bytes(invalid)
            assert detect_unlicensed_datasets([str(descriptor)]) == [str(descriptor)]

        companion.write_text(json.dumps(config))
        training = tmp_path / "training.jsonl"
        training.write_text('{"prompt":"input","completion":"output"}\n')
        assert collect_license_metadata(str(descriptor))["is_dataset"] is False
        assert detect_unlicensed_datasets([str(descriptor), str(training)]) == [str(training)]

        for content in (
            '{"framework":"Pytorch","task":"text-generation","rows":[]}',
            '[{"framework":"Pytorch","task":"text-generation"}]',
            '{"task":"classification","framework":"pytorch"}',
            '{"task":"classification","task":"text-generation","framework":"pytorch"}',
        ):
            descriptor.write_text(content)
            assert collect_license_metadata(str(descriptor))["is_dataset"] is True
            assert detect_unlicensed_datasets([str(descriptor)]) == [str(descriptor)]

    def test_modelscope_descriptor_does_not_follow_a_companion_symlink(self, tmp_path: Path) -> None:
        model_dir = tmp_path / "model"
        model_dir.mkdir()
        descriptor = model_dir / "configuration.json"
        descriptor.write_text('{"framework":"pytorch","task":"text-generation"}')
        external = tmp_path / "external.json"
        external.write_text(
            '{"model_type":"example","architectures":["ExampleForCausalLM"],"hidden_size":64,'
            '"num_attention_heads":4,"num_hidden_layers":2,"vocab_size":128}'
        )
        try:
            (model_dir / "config.json").symlink_to(external)
        except OSError as exc:
            pytest.skip(f"Cannot create a symlink here: {exc}")
        assert collect_license_metadata(str(descriptor))["is_dataset"] is True
        assert detect_unlicensed_datasets([str(descriptor)]) == [str(descriptor)]

    def test_modelscope_companion_modified_during_read_is_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        companion = tmp_path / "config.json"
        original = b'{"model_type":"valid"}'
        companion.write_bytes(original)
        actual_lstat = Path.lstat
        checks = 0

        def changing_lstat(path: Path) -> os.stat_result:
            nonlocal checks
            if path == companion:
                checks += 1
                if checks == 2:
                    before = actual_lstat(path)
                    path.write_bytes(original.replace(b"valid", b"other"))
                    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 2_000_000_000))
            return actual_lstat(path)

        monkeypatch.setattr(Path, "lstat", changing_lstat)
        assert dataset_license._read_metadata_bytes(companion, 1024, follow_symlinks=False) is None

    def test_modelopt_quant_config_dataset_evidence(self, tmp_path: Path) -> None:
        config = tmp_path / "hf_quant_config.json"
        producer = {"name": "modelopt", "version": "1.2.3"}
        quant = {
            "quant_algo": "MIXED_PRECISION",
            "kv_cache_quant_algo": "FP8",
            "quantized_layers": {"model.layers.0.proj": {"quant_algo": "NVFP4", "group_size": 16}},
            "exclude_modules": ["head*"],
        }
        config.write_text(json.dumps({"producer": producer, "quantization": quant}))
        assert collect_license_metadata(str(config))["is_dataset"] is False
        assert detect_unlicensed_datasets([str(config)]) == []

        for document in (
            {"producer": producer, "quantization": quant, "examples": [{"prompt": "training example"}]},
            {
                "producer": producer,
                "quantization": {**quant, "quantized_layers": {"model.proj": {"example": "training text"}}},
            },
            {"producer": producer, "quantization": {**quant, "exclude_modules": [{"prompt": "training example"}]}},
        ):
            config.write_text(json.dumps(document))
            assert collect_license_metadata(str(config))["is_dataset"] is True
            assert detect_unlicensed_datasets([str(config)]) == [str(config)]

    def test_ml_model_directory_skip(self, tmp_path: Path) -> None:
        """Test that ML model files in model directories are skipped."""
        # Create ML model directory
        (tmp_path / "config.json").write_text('{"model_type": "gpt2"}')
        (tmp_path / "pytorch_model.bin").write_bytes(b"model weights")
        # This would normally be flagged outside an ML model directory.
        (tmp_path / "data.pkl").write_bytes(
            b"some data",
        )

        file_paths = [str(f) for f in tmp_path.glob("*")]
        unlicensed = detect_unlicensed_datasets(file_paths)

        assert len(unlicensed) == 0  # PKL file should be skipped in ML model dir


class TestMLDirectoryDetection:
    """Test ML model directory detection."""

    def test_weight_and_config_names(self) -> None:
        for name in ("config.json", "pytorch_model.bin", "tokenizer_config.json", "model.safetensors"):
            assert _is_ml_model_directory([name])
        assert not _is_ml_model_directory(["data.csv", "analysis.py", "README.md"])
        assert not _is_ml_model_directory(["model-01.bin"])
        assert not _is_ml_model_directory(["encoder_config.json"])
        assert _is_ml_model_directory(["weights/MODEL-01.BIN", "encoder_config.json"])

    def test_is_ml_config_file(self) -> None:
        assert _is_ml_config_file("config.json") is True
        assert _is_ml_config_file("tokenizer_config.json") is True
        assert _is_ml_config_file("model.json") is True
        assert _is_ml_config_file("generation_config.json") is True

        # Sentence-transformers config files
        assert _is_ml_config_file("special_tokens_map.json") is True
        assert _is_ml_config_file("config_sentence_transformers.json") is True
        assert _is_ml_config_file("sentence_bert_config.json") is True
        assert _is_ml_config_file("data_config.json") is True
        assert _is_ml_config_file("modules.json") is True

        assert _is_ml_config_file("data.json") is False
        assert _is_ml_config_file("analysis.json") is False
        assert _is_ml_config_file("config.txt") is False


def _license_results(file_path: str, **license_info: object) -> dict[str, object]:
    return {"file_metadata": {file_path: {"license_info": [license_info]}}}


class TestCommercialUseWarnings:
    """Test commercial use warnings."""

    def test_file_metadata_proxy(self, tmp_path: Path) -> None:
        # Simulate a nested DictProxy without starting a multiprocessing manager.
        path = str(tmp_path / "book.csv")
        metadata = {path: {"license_info": [{"commercial_allowed": False}]}}
        proxy = SimpleNamespace(keys=metadata.keys, items=metadata.items)
        [warning] = check_commercial_use_warnings({"file_metadata": proxy}, strict=True)
        assert warning["severity"] == "error"
        assert warning["details"]["files"] == [path]
        metadata[path]["license_info"].clear()
        assert check_commercial_use_warnings({"file_metadata": proxy}) == []

    def test_agpl_detection(self, tmp_path: Path) -> None:
        path = str(tmp_path / "component.py")
        metadata = {"license_info": [{"spdx_id": None}, {"spdx_id": "AGPL-1.0"}, {"spdx_id": "AGPL-3.0"}]}
        assert detect_agpl_components({"file_metadata": {path: metadata}}) == [path]

    def test_strict_agpl_reports_network_and_copyleft_obligations(self) -> None:
        paths = [f"component-{i}.py" for i in range(6)]
        license_info = LicenseInfo(spdx_id="AGPL-3.0", name="AGPL", commercial_allowed=True, source="file_header")
        metadata = {path: {"license_info": [license_info, license_info]} for path in paths}
        agpl, copyleft, deprecated = check_commercial_use_warnings({"file_metadata": metadata}, strict=True)
        assert (agpl["type"], agpl["severity"]) == ("license_warning", "warning")
        assert "network use restrictions" in agpl["message"]
        assert agpl["details"] == {
            "files": paths[:5],
            "total_count": 6,
            "license_type": "AGPL",
            "impact": "Requires source code disclosure for network services",
        }
        assert copyleft["severity"] == "info"
        assert "Strong copyleft" in copyleft["message"]
        assert deprecated["severity"] == "error"
        assert deprecated["message"] == "Deprecated licenses detected (6 files)."

    def test_noncommercial_dataset(self, tmp_path: Path) -> None:
        results = _license_results(str(tmp_path / "data.csv"), spdx_id="CC-BY-NC-4.0", commercial_allowed=False)
        [warning] = check_commercial_use_warnings(results)
        assert warning["severity"] == "warning"
        assert "Non-commercial" in warning["message"] and "cannot be used commercially" in warning["message"]

    def test_permissive_license(self) -> None:
        results = _license_results("mit.py", spdx_id="MIT", commercial_allowed=True)
        assert detect_agpl_components(results) == []
        assert check_commercial_use_warnings(results) == []


class TestSpdxLicenseChecks:
    @pytest.mark.parametrize("strict", [False, True])
    @pytest.mark.parametrize(
        ("header", "expected_ids", "noncommercial"),
        [
            ("CC-BY-4.0", ["CC-BY-4.0"], False),
            ("Creative Commons Attribution 4.0 International", ["CC-BY-4.0"], False),
            ("Creative Commons Attribution-ShareAlike 4.0", ["CC-BY-SA-4.0"], False),
            ("Creative Commons Attribution-NonCommercial 4.0", ["CC-BY-NC-4.0"], True),
            ("CC-BY-NC-4.0", ["CC-BY-NC-4.0"], True),
            ("Creative Commons Attribution-ShareAlike 4.0 or CC-BY-4.0", ["CC-BY-4.0", "CC-BY-SA-4.0"], False),
        ],
    )
    def test_creative_commons_declarations(
        self, tmp_path: Path, header: str, expected_ids: list[str], noncommercial: bool, strict: bool
    ) -> None:
        path = tmp_path / "LICENSE"
        path.write_text(header)
        metadata = collect_license_metadata(str(path))

        assert [license_info["spdx_id"] for license_info in metadata["license_info"]] == expected_ids
        warnings = check_commercial_use_warnings({"file_metadata": {str(path): metadata}}, strict=strict)
        if noncommercial:
            assert len(warnings) == 1
            assert "Non-commercial" in warnings[0]["message"]
            assert warnings[0]["severity"] == ("error" if strict else "warning")
            assert warnings[0]["details"]["files"] == [str(path)]
        else:
            assert warnings == []

    def test_pickle_license_warning_from_legacy_dataset_flag(self, tmp_path: Path) -> None:
        path = tmp_path / "checkpoint.PKL"
        path.write_bytes(b"x" * (100 * 1024 + 1))
        warnings = check_commercial_use_warnings({"file_metadata": {str(path): {"is_dataset": True}}})

        assert len(warnings) == 1
        assert warnings[0]["message"].startswith(".pkl files with unspecified licenses")
        assert warnings[0]["severity"] == "info"
        assert warnings[0]["details"]["files"] == [str(path)]

    @pytest.mark.parametrize("strict", [False, True])
    def test_deprecated_identifiers_count_each_file_once(self, tmp_path: Path, strict: bool) -> None:
        paths = [str(tmp_path / name) for name in ("first.py", "second.py")]
        metadata = {"license_info": [{"spdx_id": "GPL-2.0"}, {"spdx_id": "AGPL-1.0"}]}
        warnings = license_checker.check_spdx_license_issues(
            {"file_metadata": dict.fromkeys(paths, metadata)}, strict=strict
        )

        assert len(warnings) == 1
        assert warnings[0]["message"] == "Deprecated licenses detected (2 files)."
        assert warnings[0]["details"] == {"files": paths, "total_count": 2}
        assert warnings[0]["severity"] == ("error" if strict else "warning")


class TestLicenseMetadataCollection:
    """Test license metadata collection."""

    def test_collect_license_metadata_basic(self, tmp_path):
        """Test basic license metadata collection."""
        test_file = tmp_path / "test.py"
        content = """# Copyright 2024 Test Corp
# SPDX-License-Identifier: MIT

def test_function():
    pass
"""
        test_file.write_text(content)

        metadata = collect_license_metadata(str(test_file))

        assert metadata["is_dataset"] is False
        assert metadata["is_model"] is False
        assert len(metadata["license_info"]) == 1
        assert metadata["license_info"][0]["spdx_id"] == "MIT"
        assert len(metadata["copyright_notices"]) == 1
        assert metadata["copyright_notices"][0]["holder"] == "Test Corp"

    def test_collect_license_metadata_dataset(self, tmp_path):
        """Test license metadata for dataset file."""
        test_file = tmp_path / "data.csv"
        content = """# Licensed under CC-BY-4.0
name,age
Alice,25
Bob,30
"""
        test_file.write_text(content)

        metadata = collect_license_metadata(str(test_file))

        assert metadata["is_dataset"] is True
        assert metadata["is_model"] is False

    def test_collect_license_metadata_model(self, tmp_path: Path) -> None:
        """Test license metadata for model file."""
        test_file = tmp_path / "model.pkl"
        test_file.write_bytes(b"dummy model content")

        metadata = collect_license_metadata(str(test_file))

        assert metadata["is_dataset"] is None
        assert metadata["is_model"] is True

    @pytest.mark.parametrize("protocol", range(6))
    def test_pickled_examples_keep_dataset_role(self, tmp_path: Path, protocol: int) -> None:
        path = tmp_path / "artifact.PKL"
        path.write_bytes(pickle.dumps([{"text": "example", "label": 1}], protocol=protocol))

        assert collect_license_metadata(str(path))["is_dataset"] is True

    def test_numeric_feature_records_keep_dataset_role(self, tmp_path: Path) -> None:
        path = tmp_path / "examples.pkl"
        features = [3.0, 7.0]
        path.write_bytes(pickle.dumps([{"features": features, "target": 0}, {"features": features, "target": 1}]))
        assert collect_license_metadata(str(path))["is_dataset"] is True

    @pytest.mark.parametrize(
        "payload",
        [
            pickle.dumps({"text": "classifier metadata"}),
            pickle.dumps([{"name": "classifier", "depth": 3}]),
            pickle.dumps([{"text": "example"}, {"model": "state"}]),
            pickle.dumps([{"text": "example"}, {"question": "q", "answer": "a"}]),
            pickle.dumps([{"text": ["nested content"]}]),
            pickle.dumps([{"features": ["named estimator"], "label": 1}]),
            pickle.dumps([{"text": "example", "model": complex(1, 2)}]),
            pickle.dumps([{"text": "example"}])[:-1],
            pickle.dumps([{"text": "word " * 1000}], protocol=0),
            pickle.dumps([{"text": "example"}]) + pickle.dumps(None),
        ],
    )
    def test_unknown_pickles_keep_qualified_notice(self, tmp_path: Path, payload: bytes) -> None:
        path = tmp_path / "training.pkl"
        path.write_bytes(payload)

        assert collect_license_metadata(str(path))["is_dataset"] is None

    def test_batched_pickled_rows_and_probe_limits(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        path = tmp_path / "artifact.pkl"
        path.write_bytes(pickle.dumps([{"text": f"row {i}", "label": i % 2} for i in range(16_000)]))
        assert collect_license_metadata(str(path))["is_dataset"] is True

        monkeypatch.setattr(dataset_license, "_MAX_METADATA_BYTES", 1024)
        assert collect_license_metadata(str(path))["is_dataset"] is None

    def test_pickle_opcode_budget_keeps_role_unknown(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        path = tmp_path / "examples.pkl"
        path.write_bytes(pickle.dumps([{"text": "sample"}]))
        monkeypatch.setattr(_metadata, "_MAX_DATASET_PICKLE_OPS", 5)

        assert collect_license_metadata(str(path))["is_dataset"] is None

    def test_collect_license_metadata_reuses_lowered_header(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Reuse one lowercase view across the shared metadata collectors."""

        class TrackingStr(str):
            lower_calls = 0

            def lower(self) -> str:
                self.lower_calls += 1
                return super().lower()

        test_file = tmp_path / "header.py"
        test_file.write_text("placeholder")
        content = TrackingStr("# SPDX-License-Identifier: MIT\n# Copyright 2024 Test Corp\n")
        monkeypatch.setattr(license_checker, "_read_header_text", lambda *_args, **_kwargs: content)

        metadata = collect_license_metadata(str(test_file))

        assert content.lower_calls == 1
        assert metadata["license_info"][0]["spdx_id"] == "MIT"
        assert metadata["copyright_notices"][0]["holder"] == "Test Corp"

    def test_collect_license_metadata_reuses_nearby_license_cache(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Repeated same-directory metadata scans should reuse nearby-license discovery."""
        first_file = tmp_path / "first.pkl"
        second_file = tmp_path / "second.pkl"
        first_file.write_bytes(b"first")
        second_file.write_bytes(b"second")
        calls = 0

        def fake_find_license_files(directory: str) -> list[str]:
            nonlocal calls
            calls += 1
            return [str(Path(directory) / "LICENSE")]

        monkeypatch.setattr("modelaudit.integrations.license_checker.find_license_files", fake_find_license_files)
        nearby_license_cache: dict[str, list[str]] = {}

        first_metadata = collect_license_metadata(str(first_file), nearby_license_cache=nearby_license_cache)
        second_metadata = collect_license_metadata(str(second_file), nearby_license_cache=nearby_license_cache)

        assert calls == 1
        assert first_metadata["license_files_nearby"] == second_metadata["license_files_nearby"]


class TestIntegration:
    """Integration tests for license checking with core scanning."""

    def test_license_warnings_in_scan_results(self, tmp_path: Path) -> None:
        """Test that license warnings appear in scan results."""
        from modelaudit.core import scan_model_directory_or_file

        # Create a file with non-commercial license
        test_file = tmp_path / "nc_dataset.csv"
        content = """# Creative Commons Attribution NonCommercial
# CC BY-NC 4.0
name,value
test,data
"""
        # Make it large enough to trigger warning
        content += "\n".join([f"item{i},value{i}" for i in range(1000)])
        test_file.write_text(content)

        results = scan_model_directory_or_file(str(test_file))

        # Should have license warning
        license_issues = [
            issue for issue in results.get("issues", []) if getattr(issue, "type", None) == "license_warning"
        ]

        assert len(license_issues) == 1
        assert "Non-commercial" in license_issues[0].message

    def test_ml_model_directory_no_false_positives(self, tmp_path):
        """Test that ML model directories don't generate false positive license warnings."""
        from modelaudit.core import scan_model_directory_or_file

        # Create ML model directory
        model_dir = tmp_path / "gpt2_model"
        model_dir.mkdir()

        config = {"model_type": "gpt2", "architectures": ["GPT2LMHeadModel"]}
        (model_dir / "config.json").write_text(json.dumps(config))
        (model_dir / "tokenizer_config.json").write_text(
            '{"tokenizer_class": "GPT2Tokenizer"}',
        )
        (model_dir / "pytorch_model.bin").write_bytes(b"dummy model weights")

        results = scan_model_directory_or_file(str(model_dir))

        # Should not have license warnings for config files
        license_issues = [
            issue
            for issue in results.get("issues", [])
            if getattr(issue, "type", None) == "license_warning"
            and "unspecified licenses" in getattr(issue, "message", "")
        ]

        assert len(license_issues) == 0


class TestEdgeCases:
    """Test edge cases and error handling."""

    def test_no_metadata_or_paths(self) -> None:
        assert check_commercial_use_warnings({}) == []
        assert check_commercial_use_warnings({"issues": []}) == []
        assert detect_unlicensed_datasets([]) == []
        assert not _is_ml_model_directory([])
