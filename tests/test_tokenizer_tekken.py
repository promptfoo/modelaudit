"""Static ownership and privacy checks for streaming audio tokenizer JSON."""

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from modelaudit.core import determine_exit_code, scan_model_directory_or_file
from modelaudit.utils.file import detection
from modelaudit.utils.tokenizer import is_tokenizer_artifact


def _tokenizer() -> dict[str, Any]:
    return {
        "config": {
            "version": "v7",
            "pattern": ".",
            "num_vocab_tokens": 2,
            "default_vocab_size": 3,
            "default_num_special_tokens": 1,
        },
        "vocab": [
            {"rank": 0, "token_bytes": "YQ==", "token_str": "a"},
            {"rank": 1, "token_bytes": "/w==", "token_str": None},
        ],
        "special_tokens": [{"rank": 0, "token_str": "<s>", "is_control": True}],
        "audio": {
            "sampling_rate": 8000,
            "frame_rate": 6.25,
            "audio_encoding_config": {"num_mel_bins": 64, "hop_length": 80, "window_size": 200},
            "transcription_delay_ms": 250,
            "streaming_look_ahead_ms": 1.5,
            "streaming_look_back_ms": 5.5,
            "streaming_n_left_pad_tokens": 8,
            "transcription_format": "streaming",
        },
    }


@pytest.mark.parametrize("name", ["tekken.json", "v7.tekken.json"])
def test_audio_tokenizer_checks_entries_beyond_routing_limit(
    tmp_path: Path, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    path = tmp_path / name
    data = _tokenizer()
    if name.startswith("v7"):
        data = dict(reversed(data.items()))
    path.write_text(json.dumps(data))
    assert detection.is_huggingface_tokenizer_json_file(path)
    result = scan_model_directory_or_file(str(path), cache_enabled=False)
    analysis = result.file_metadata[str(path)]["analysis"]
    assert analysis["scanner"] == "tokenizer_privacy"
    assert analysis["status"] == "unverified"
    assert not analysis["failed_checks"]
    assert determine_exit_code(result) == 0
    assert [c.details["entries_examined"] for c in result.checks if c.name == "Tokenizer Privacy"] == [3]


def test_audio_tokenizer_checks_both_sections(tmp_path: Path) -> None:
    path = tmp_path / "tekken.json"
    data = _tokenizer()
    token = "example@example.org"
    data["vocab"][0].update(token_bytes=base64.b64encode(token.encode()).decode(), token_str=token)
    data["special_tokens"][0]["token_str"] = token
    path.write_text(json.dumps(data))
    result = scan_model_directory_or_file(str(tmp_path), cache_enabled=False)
    assert determine_exit_code(result) == 1
    check = next(c for c in result.checks if c.details.get("indicator") == "email")
    assert check.details["entries_examined"] == 3
    assert {example["source"] for example in check.details["examples"]} == {"vocab", "special_tokens"}


@pytest.mark.parametrize("failure", ["mismatch", "limit"])
def test_audio_tokenizer_ownership_does_not_prove_coverage(tmp_path: Path, failure: str) -> None:
    path = tmp_path / "tekken.json"
    data = _tokenizer()
    if failure == "mismatch":
        data["vocab"][0]["token_str"] = "different"
    path.write_text(json.dumps(data))
    assert is_tokenizer_artifact(path)
    result = scan_model_directory_or_file(
        str(path), cache_enabled=False, max_file_read_size=64 if failure == "limit" else 0
    )
    assert determine_exit_code(result) == 2
    assert result.file_metadata[str(path)]["analysis"]["status"] == "partial"
    assert not any("entries_examined" in c.details for c in result.checks)


@pytest.mark.parametrize(
    ("original", "replacement"),
    [
        ('"v7"', '"v8"'),
        ('"rank": 0', '"rank": 0.5'),
        ('"num_vocab_tokens": 2', '"num_vocab_tokens": 1.5'),
        ('"hop_length": 80', '"hop_length": 80.5'),
        ('"sampling_rate": 8000', '"sampling_rate": 2.5'),
        ('"frame_rate": 6.25', '"frame_rate": 1e2'),
        ('"frame_rate": 6.25', '"frame_rate": -1'),
        ('"frame_rate": 6.25', '"frame_rate": true'),
        ('"frame_rate": 6.25', '"frame_rate": 3, "frame_rate": 4'),
        ('"num_mel_bins": 64, ', ""),
        ('"audio": {', '"audio": {"orbax": {},'),
        ('"audio_encoding_config": {', '"audio_encoding_config": {"learner": {},'),
        ('"streaming"', '"{{ unsafe() }}"'),
        ('"pattern": "."', r'"pattern": "\u007b\u007b unsafe() }}"'),
        ('"audio": {', '"chat_template": "{{ unsafe() }}", "audio": {'),
    ],
)
def test_audio_schema_is_closed(tmp_path: Path, original: str, replacement: str) -> None:
    path = tmp_path / "tekken.json"
    body = json.dumps(_tokenizer())
    assert original in body
    path.write_text(body.replace(original, replacement, 1))
    assert not detection.is_huggingface_tokenizer_json_file(path)
    assert not is_tokenizer_artifact(path)


def test_audio_requires_complete_bounded_input(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "tekken.json"
    body = json.dumps(_tokenizer())
    for malformed in (body[:-1], body + "{}", body + " garbage"):
        path.write_text(malformed)
        assert not is_tokenizer_artifact(path)
    path.write_text(body)
    monkeypatch.setattr(detection, "TOKENIZER_JSON_EOF_PROOF_READ_BYTES", len(body) - 1)
    assert not is_tokenizer_artifact(path)


def test_audio_with_graph_preserves_model_checks(tmp_path: Path) -> None:
    path = tmp_path / "tekken.json"
    data = _tokenizer()
    data.update(
        nodes=[{"op": "Custom", "name": "load", "attrs": {"library": "../lib.so"}}], arg_nodes=[0], heads=[[0, 0, 0]]
    )
    path.write_text(json.dumps(data))
    assert not is_tokenizer_artifact(path)
    result = scan_model_directory_or_file(str(path), cache_enabled=False)
    assert any(issue.details.get("attribute") == "library" for issue in result.issues)


def test_excluded_tokenizer_scanner_leaves_no_coverage(tmp_path: Path) -> None:
    path = tmp_path / "tekken.json"
    path.write_text(json.dumps(_tokenizer()))
    result = scan_model_directory_or_file(str(path), cache_enabled=False, scanners=["mxnet"])
    assert result.file_metadata[str(path)]["analysis"]["status"] == "none"
    assert not any("entries_examined" in c.details for c in result.checks)


def test_audio_with_jax_identity_preserves_checkpoint_checks(tmp_path: Path) -> None:
    path = tmp_path / "tekken.json"
    data = _tokenizer()
    data.update(framework="jax", payload="jax.experimental.host_callback.call(os.system, 'id')")
    path.write_text(json.dumps(data))
    assert not is_tokenizer_artifact(path)
    result = scan_model_directory_or_file(str(path), cache_enabled=False)
    assert result.file_metadata[str(path)]["analysis"]["scanner"] == "jax_checkpoint"
    assert any(
        check.name == "JSON Pattern Security Check" and check.status.value == "failed" for check in result.checks
    )
