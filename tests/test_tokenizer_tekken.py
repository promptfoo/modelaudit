"""Static ownership and privacy checks for streaming audio tokenizer JSON."""

import base64
import gzip
import json
from pathlib import Path
from typing import Any

import pytest

from modelaudit.core import (
    _hf_cache_alias_route,
    determine_exit_code,
    scan_model_directory_or_file,
    scan_model_streaming,
)
from modelaudit.utils.file import detection
from modelaudit.utils.tokenizer import is_tokenizer_artifact, read_tokenizer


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


def test_legacy_tekken_decodes_text_and_byte_only_tokens(tmp_path: Path) -> None:
    data = _tokenizer()
    path = tmp_path / "tekken.json"
    path.write_text(json.dumps({"config": data["config"], "vocab": data["vocab"]}))
    entries: list[tuple[str, str]] = []
    read_tokenizer(path, lambda text, section: entries.append((text, section)))
    assert entries == [("a", "vocab"), (r"\xff", "vocab")]


@pytest.mark.usefixtures("requires_symlinks")
@pytest.mark.parametrize("name", ["tekken.json", "v7.tekken.json"])
@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize("case", ["trusted", "outside", "graph", "jax"])
def test_audio_tokenizer_cache_alias_requires_a_trusted_blob(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, streaming: bool, case: str
) -> None:
    monkeypatch.setenv("HF_HOME", str(tmp_path))
    repo = tmp_path / "hub" / "models--test--model"
    snapshot = repo / "snapshots" / ("a" * 40)
    snapshot.mkdir(parents=True)
    (repo / "blobs").mkdir()
    trusted = case != "outside"
    blob = (repo / "blobs" if trusted else tmp_path) / ("b" * 40)
    data = _tokenizer()
    token = "sample@example.org"
    data["vocab"][0].update(token_bytes=base64.b64encode(token.encode()).decode(), token_str=token)
    if case == "graph":
        data.update(
            nodes=[{"op": "Custom", "name": "load", "attrs": {"library": "../lib.so"}}],
            arg_nodes=[0],
            heads=[[0, 0, 0]],
        )
    elif case == "jax":
        data.update(framework="jax", payload="jax.experimental.host_callback.call(os.system, 'id')")
    blob.write_text(json.dumps(data))
    alias = snapshot / name
    alias.symlink_to(Path("../../blobs") / blob.name if trusted else blob)
    if streaming:
        result = scan_model_streaming(
            iter([(alias, False)]), scan_root=str(snapshot), delete_after_scan=False, cache_enabled=False
        )
    else:
        result = scan_model_directory_or_file(str(snapshot), cache_enabled=False)
    emails = [c for c in result.checks if c.details.get("indicator") == "email"]
    if case == "graph":
        assert not emails
        assert any(issue.details.get("attribute") == "library" for issue in result.issues)
    elif case == "jax":
        assert not emails
        assert any(c.name == "JSON Pattern Security Check" and c.status.value == "failed" for c in result.checks)
    elif trusted:
        assert determine_exit_code(result) == 1
        assert len(emails) == 1 and emails[0].location == str(alias)
        assert emails[0].details["examples"] == [{"token": token, "source": "vocab"}]
    else:
        assert not emails
        assert any(issue.details.get("resolved_path") == str(blob) for issue in result.issues)


@pytest.mark.usefixtures("requires_symlinks")
def test_tekken_alias_retargeted_after_discovery_is_rejected(tmp_path: Path) -> None:
    snapshot = tmp_path / "snapshots" / ("a" * 40)
    snapshot.mkdir(parents=True)
    discovered = tmp_path / "original"
    discovered.touch()
    replacement = tmp_path / "replacement"
    replacement.write_text(json.dumps(_tokenizer()))
    alias = snapshot / "tekken.json"
    alias.symlink_to(replacement)
    with pytest.raises(OSError, match="tokenizer alias changed"):
        _hf_cache_alias_route(alias, tmp_path, discovered)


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


@pytest.mark.parametrize("name", ["tekken.json", "v7.tekken.json"])
@pytest.mark.parametrize("layers", [1, 2])
@pytest.mark.parametrize("case", ["email", "benign", "graph", "near_match"])
def test_compressed_tekken_preserves_privacy_and_content_routes(
    tmp_path: Path, name: str, layers: int, case: str
) -> None:
    data = _tokenizer()
    token = "sample@example.org" if case != "benign" else "hello"
    data["vocab"][0].update(token_bytes=base64.b64encode(token.encode()).decode(), token_str=token)
    if case == "graph":
        data.update(
            nodes=[{"op": "Custom", "name": "load", "attrs": {"library": "../lib.so"}}],
            arg_nodes=[0],
            heads=[[0, 0, 0]],
        )
    elif case == "near_match":
        del data["config"]["num_vocab_tokens"]
    payload = json.dumps(data).encode()
    for _ in range(layers):
        payload = gzip.compress(payload, mtime=0)
    path = tmp_path / (name + ".gz" * layers)
    path.write_bytes(payload)

    result = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert result.success
    emails = [check for check in result.checks if check.details.get("indicator") == "email"]
    assert len(emails) == int(case == "email")
    if case == "email":
        assert emails[0].details["examples"] == [{"token": token, "source": "vocab"}]
        assert (emails[0].location or "").startswith(str(path))
    if case in {"email", "benign"}:
        assert [
            check.details["entries_examined"] for check in result.checks if "entries_examined" in check.details
        ] == [3]
    else:
        assert not any("entries_examined" in check.details for check in result.checks)
    if case == "graph":
        assert any(issue.details.get("attribute") == "library" for issue in result.issues)
    assert determine_exit_code(result) == int(case in {"email", "graph"})


@pytest.mark.usefixtures("requires_symlinks")
@pytest.mark.parametrize("name", ["tekken.json", "v7.tekken.json"])
@pytest.mark.parametrize("layers", [1, 2])
@pytest.mark.parametrize("streaming", [False, True])
def test_compressed_tekken_cache_alias_preserves_privacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, layers: int, streaming: bool
) -> None:
    monkeypatch.setenv("HF_HOME", str(tmp_path))
    repo = tmp_path / "hub" / "models--test--model"
    snapshot = repo / "snapshots" / ("a" * 40)
    snapshot.mkdir(parents=True)
    (repo / "blobs").mkdir()
    data = _tokenizer()
    token = "sample@example.org"
    data["vocab"][0].update(token_bytes=base64.b64encode(token.encode()).decode(), token_str=token)
    payload = json.dumps(data).encode()
    for _ in range(layers):
        payload = gzip.compress(payload, mtime=0)
    blob = repo / "blobs" / ("b" * 40)
    blob.write_bytes(payload)
    alias = snapshot / (name + ".gz" * layers)
    alias.symlink_to(Path("../../blobs") / blob.name)

    if streaming:
        result = scan_model_streaming(
            iter([(alias, False)]), scan_root=str(snapshot), delete_after_scan=False, cache_enabled=False
        )
    else:
        result = scan_model_directory_or_file(str(snapshot), cache_enabled=False)

    assert result.success
    assert determine_exit_code(result) == 1
    emails = [check for check in result.checks if check.details.get("indicator") == "email"]
    assert len(emails) == 1
    assert emails[0].details["examples"] == [{"token": token, "source": "vocab"}]
    assert (emails[0].location or "").startswith(str(alias))
