import json
from pathlib import Path

import pytest

from modelaudit.utils import tokenizer
from modelaudit.utils.tokenizer import is_tokenizer_artifact, read_tokenizer


def test_extract_json_token_data_only(tmp_path: Path) -> None:
    path = tmp_path / "tokenizer.json"
    data = {
        "chat_template": "supplementary inspection",
        "decoder": {"vocab": {"decoy": 0}},
        "model": {
            "vocab": {"al": 0, "##ice": 1, "▁word": 2},
            "continuing_subword_prefix": "##",
            "merges": ["al ##ice", ["alice", "##@example.org"]],
        },
        "added_tokens": [{"content": "追加", "id": 3}],
    }
    path.write_text(json.dumps(data), encoding="utf-8-sig")
    assert is_tokenizer_artifact(path)
    result = read_tokenizer(path)
    assert result.tokens == ["al", "##ice", "▁word"]
    assert result.merges == ["alice", "alice@example.org"]
    assert result.added_tokens == ["追加"]
    assert result.size == path.stat().st_size


def test_unigram_reference_arbitrary_name(tmp_path: Path) -> None:
    path = tmp_path / "reference.json"
    path.write_text('{"model":{"vocab":[["▁test",-4.5],["词",-2]]}}', encoding="utf-8")
    assert not is_tokenizer_artifact(path)
    assert read_tokenizer(path).tokens == ["▁test", "词"]


@pytest.mark.parametrize("score", ["", "\t-0.56e-3"])
def test_sentencepiece_vocab_exports(tmp_path: Path, score: str) -> None:
    path = tmp_path / "pieces.vocab"
    path.write_bytes(f"<unk>{score}\r\n▁word{score}\r\n\u2028{score}".encode())
    assert is_tokenizer_artifact(path)
    assert read_tokenizer(path).tokens == ["<unk>", "▁word", "\u2028"]


@pytest.mark.parametrize(
    ("name", "payload"),
    [
        ("tokenizer.json", b'{"decoder":{"model":{"vocab":{}}}}'),
        ("pieces.vocab", b"PK\x03\x04\x00"),
        ("other.model", b"plain text"),
    ],
)
def test_probe_rejects_other_formats(tmp_path: Path, name: str, payload: bytes) -> None:
    path = tmp_path / name
    path.write_bytes(payload)
    assert not is_tokenizer_artifact(path)


@pytest.mark.parametrize(
    ("name", "prefix", "content"),
    [
        ("tokenizer.json", b" " * tokenizer._PROBE_BYTES, b'{"model":{"vocab":{"alice@example.org":0}}}'),
        ("pieces.vocab", b"\n" * tokenizer._PROBE_BYTES, b"alice@example.org"),
        ("pieces.vocab", b"\n" * (tokenizer._PROBE_BYTES - 1), "▁alice@example.org".encode()),
    ],
    ids=["json-whitespace", "vocab-blank-rows", "vocab-partial-utf8"],
)
def test_incomplete_probe_retains_candidate(tmp_path: Path, name: str, prefix: bytes, content: bytes) -> None:
    path = tmp_path / name
    path.write_bytes(prefix + content)
    assert is_tokenizer_artifact(path)
    assert read_tokenizer(path).tokens[0].endswith("alice@example.org")


def test_large_json_probe_requires_model_vocabulary(tmp_path: Path) -> None:
    path = tmp_path / "tokenizer.json"
    prefix = '{"framework":"jax","model":{"params":{"vocab":2}},"padding":"' + " " * tokenizer._PROBE_BYTES
    path.write_text(prefix + '"}', encoding="utf-8")
    assert not is_tokenizer_artifact(path)
    path.write_text(
        '{"padding":"' + " " * tokenizer._PROBE_BYTES + r'","\u006dodel":{"\u0076ocab":{"词":0}}}', encoding="utf-8"
    )
    assert is_tokenizer_artifact(path)
    assert read_tokenizer(path).tokens == ["词"]


@pytest.mark.parametrize(
    ("suffix", "payload"),
    [
        ("json", b'{"model":{"vocab":{"hello":0},"vocab":{"world":1}}}'),
        ("json", b'{"model":{"vocab":{"hello":0},"merges":[["a"]]}}'),
        ("json", b'{"model":{"vocab":{"hello":0}},"added_tokens":[{"content":null}]}'),
        ("json", b'{"model":{"vocab":[["hello",-0.3],["bad"]]}}'),
        ("json", b'{"model":{"vocab":{"\\ud800":0}}}'),
        ("json", b'{"padding":' + 1000 * b"[" + 1000 * b"]" + b"}"),
        ("vocab", b"<unk>\t0\nabc\tNaN"),
        ("vocab", b"<unk>\t0\n\xff\t-1"),
        ("model", b"\x0a\x08\x0a"),
    ],
)
def test_incomplete_vocabulary_is_rejected(tmp_path: Path, suffix: str, payload: bytes) -> None:
    path = tmp_path / f"reference.{suffix}"
    path.write_bytes(payload)
    with pytest.raises(ValueError):
        read_tokenizer(path)


def test_piece_and_section_limits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "tokenizer.json"
    path.write_text('{"model":{"vocab":{"a":0,"b":1},"merges":[["é","词"]]}}', encoding="utf-8")
    monkeypatch.setattr(tokenizer, "_MAX_PIECE_BYTES", 5)
    assert read_tokenizer(path).merges == ["é词"]
    monkeypatch.setattr(tokenizer, "_MAX_PIECE_BYTES", 4)
    with pytest.raises(ValueError, match="exceeds 4 bytes"):
        read_tokenizer(path)
    monkeypatch.setattr(tokenizer, "_MAX_SECTION_ENTRIES", 1)
    with pytest.raises(ValueError, match="section exceeds"):
        read_tokenizer(path)


def test_read_bound_and_regular_file(tmp_path: Path) -> None:
    path = tmp_path / "input.vocab"
    path.write_bytes(b"first\nsecond")
    with pytest.raises(ValueError, match="read limit"):
        read_tokenizer(path, max_file_read_size=6)
    with pytest.raises(ValueError, match="regular file"):
        read_tokenizer(tmp_path)


@pytest.mark.parametrize(("suffix", "width"), [("🦊", 4), (r"\ud83E\uDD8A", 4), ("词", 2), (r"\u8bcd", 2)])
def test_wide_json_text_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: str, width: int) -> None:
    path = tmp_path / "tokenizer.json"
    template = '{"model":{"vocab":{"hello":0}},"padding":"' + "x" * 128
    path.write_text(template + suffix + '"}', encoding="utf-8")
    budget = path.stat().st_size * width
    monkeypatch.setattr(tokenizer, "_MAX_JSON_BYTES", budget)
    assert read_tokenizer(path).tokens == ["hello"]
    monkeypatch.setattr(tokenizer, "_MAX_JSON_BYTES", budget - 1)
    with pytest.raises(ValueError, match="decoded JSON text limit"):
        read_tokenizer(path)
