"""CLI regressions for legitimate model files and their malicious counterparts."""

import json
import os
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from modelaudit.cli import cli
from tests.helpers.file_creators import create_malicious_pickle


def _scan_in_fresh_process(path: Path, encoding: str = "utf-8") -> tuple[str, dict[str, Any]]:
    # Keep framework imports used for writing fixtures isolated from the scanner process.
    report_path = path.parent / "report.json"
    result = subprocess.run(
        [sys.executable, "-m", "modelaudit", "scan", str(path), "--format", "json", "--output", str(report_path)],
        check=False,
        capture_output=True,
        encoding=encoding,
        env={**os.environ, "PROMPTFOO_DISABLE_TELEMETRY": "1", "NO_ANALYTICS": "1", "PYTHONIOENCODING": encoding},
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["files_scanned"] >= 1
    assert all(issue["severity"] not in {"warning", "critical"} for issue in report["issues"])
    return result.stdout, report


def _scan_issues(path: Path, expected_exit: int) -> list[dict[str, Any]]:
    result = CliRunner().invoke(cli, ["scan", str(path), "--format", "json"])
    assert result.exit_code == expected_exit, result.output
    report = json.loads(result.stdout)
    assert report["files_scanned"] == 1
    issues: list[dict[str, Any]] = report["issues"]
    return issues


def _write_gpt2_weights(directory: Path) -> None:
    import numpy as np

    rng = np.random.default_rng(42)
    shapes = {
        "h.0.mlp.c_fc.weight": (8, 32),
        "h.0.mlp.c_proj.weight": (32, 8),
        "h.1.attn.c_attn.weight": (8, 24),
        "h.1.attn.c_proj.weight": (8, 8),
        "wte.weight": (12_000, 8),
    }
    weights = {name: rng.normal(scale=0.02, size=shape).astype(np.float32) for name, shape in shapes.items()}

    if find_spec("safetensors") is not None:
        from safetensors.numpy import save_file

        save_file(weights, directory / "model.safetensors")

    if find_spec("torch") is not None:
        import torch

        torch.save({name: torch.from_numpy(array) for name, array in weights.items()}, directory / "pytorch_model.bin")

    if find_spec("h5py") is not None:
        import h5py

        with h5py.File(directory / "tf_model.h5", "w") as model:
            layer = model.create_group("model_weights/transformer/h_0/mlp/c_fc")
            layer.create_dataset("kernel:0", data=weights["h.0.mlp.c_fc.weight"])
            layer.create_dataset("bias:0", data=np.zeros(32, dtype=np.float32))
            optimizer = model.create_group("optimizer_weights")
            optimizer.create_dataset("iteration:0", data=[500])
            optimizer.create_dataset("learning_rate:0", data=[0.001])


class TestFalsePositiveFixes:
    def test_comprehensive_gpt2_model_scan(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        model_dir = tmp_path / "gpt2_model"
        model_dir.mkdir()
        config = {
            "_name_or_path": "openai-community/gpt2",
            "model_type": "gpt2",
            "architectures": ["GPT2LMHeadModel"],
            "model_input_names": ["input_ids", "attention_mask"],
            "vocab_size": 12_000,
            "n_positions": 128,
            "n_embd": 8,
            "n_layer": 4,
            "n_head": 4,
            "transformers_version": "4.35.0",
            "torch_dtype": "float32",
        }
        tokenizer = {
            "tokenizer_class": "GPT2Tokenizer",
            "model_input_names": ["input_ids", "attention_mask"],
            "special_tokens_map": {"pad_token": "<|endoftext|>"},
            "model_max_length": 1024,
            "added_tokens_decoder": {"50256": {"content": "<|endoftext|>"}},
        }
        (model_dir / "config.json").write_text(json.dumps(config), encoding="utf-8")
        (model_dir / "tokenizer_config.json").write_text(json.dumps(tokenizer), encoding="utf-8")
        _write_gpt2_weights(model_dir)
        expected_paths = set(model_dir.iterdir())

        monkeypatch.setenv("PYTHONIOENCODING", "cp1252")
        stdout, report = _scan_in_fresh_process(model_dir)

        assert "─" in stdout
        assert expected_paths <= {Path(asset["path"]) for asset in report["assets"]}

    def test_bert_config_is_clean(self, tmp_path: Path) -> None:
        path = tmp_path / "bert_config.json"
        config = {
            "_name_or_path": "bert-base-uncased",
            "model_type": "bert",
            "transformers_version": "4.21.0",
            "architectures": ["BertForSequenceClassification"],
            "model_input_names": ["input_ids", "attention_mask", "token_type_ids"],
            "torch_dtype": "float32",
            "hidden_size": 768,
            "num_attention_heads": 12,
        }
        path.write_text(json.dumps(config), encoding="utf-8")

        issues = _scan_issues(path, 0)

        assert all(issue["severity"] not in {"warning", "critical"} for issue in issues)

    def test_bert_model_no_false_positive_executables(self, tmp_path: Path) -> None:
        torch = pytest.importorskip("torch")
        path = tmp_path / "bert-base-uncased-pytorch_model.bin"
        # A PE signature at the start of referenced storage must be treated as tensor bytes.
        storage = bytearray(1024)
        storage[:2] = b"MZ"
        storage[60:64] = (512).to_bytes(4, "little")
        storage[512:516] = b"PE\x00\x00"
        tensor = torch.frombuffer(storage, dtype=torch.float32).reshape(16, 16)
        torch.save({"embeddings.word_embeddings.weight": tensor}, path)

        _, report = _scan_in_fresh_process(path)

        assert any(asset["type"] == "pytorch_zip" and Path(asset["path"]) == path for asset in report["assets"])
        assert any(
            check["name"] == "Executable File Detection" and check["status"] == "passed" for check in report["checks"]
        )

    def test_renamed_windows_executable_is_detected(self, tmp_path: Path) -> None:
        path = tmp_path / "malicious_model.bin"
        path.write_bytes(b"MZ" + b"\x90\x00" * 30 + b"This program cannot be run in DOS mode" + bytes(100))

        issues = _scan_issues(path, 1)

        assert any("Windows executable" in issue["message"] for issue in issues)

    def test_pickle_command_is_critical(self, tmp_path: Path) -> None:
        path = create_malicious_pickle(tmp_path / "evil.pickle")
        issues = _scan_issues(path, 1)
        assert any(issue["severity"] == "critical" and "system" in issue["message"] for issue in issues)

    def test_keras_lambda_eval_is_detected(self, tmp_path: Path) -> None:
        h5py = pytest.importorskip("h5py")
        path = tmp_path / "evil_model.h5"
        layer = {"class_name": "Lambda", "config": {"function": "lambda x: eval(x)"}}
        with h5py.File(path, "w") as model:
            model.attrs["model_config"] = json.dumps({"class_name": "Sequential", "config": {"layers": [layer]}})

        issues = _scan_issues(path, 1)

        assert any(
            issue["severity"] in {"warning", "critical"} and "lambda" in issue["message"].lower() for issue in issues
        )

    def test_real_cli_scan_survives_legacy_cp1252_output_encoding(self, tmp_path: Path) -> None:
        model_dir = tmp_path / "gpt2_model"
        model_dir.mkdir()
        (model_dir / "config.json").write_text(
            '{"model_type": "gpt2", "architectures": ["GPT2LMHeadModel"]}', encoding="utf-8"
        )

        stdout, report = _scan_in_fresh_process(model_dir, encoding="cp1252")

        assert "\\u2500" in stdout
        assert report["issues"] == []
