import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from modelaudit.scanners.tokenizer_privacy_scanner import TokenizerPrivacyScanner
from modelaudit.utils import tokenizer
from modelaudit.utils.tokenizer import is_tokenizer_artifact


def _read(path: Path, section: str = "vocab", limit: int = 0) -> list[str]:
    entries: list[str] = []

    def collect(token: str, source: str) -> None:
        if source == section:
            entries.append(token)

    tokenizer.read_tokenizer(path, collect, limit)
    return entries


def test_json_reference_with_subword_prefix(tmp_path: Path) -> None:
    path = tmp_path / "reference.json"
    path.write_text(
        '{"model":{"vocab":{"al":0,"##ice":1},"continuing_subword_prefix":"##","merges":["al ##ice"]}}',
        encoding="utf-8-sig",
    )
    assert not is_tokenizer_artifact(path)
    assert _read(path, "merges") == ["alice"]


@pytest.mark.parametrize("score", ["", "\t-0.56e-3"])
def test_sentencepiece_vocab_exports(tmp_path: Path, score: str) -> None:
    path = tmp_path / "pieces.vocab"
    path.write_bytes(f"<unk>{score}\r\n▁word{score}\r\n\u2028{score}".encode())
    assert _read(path) == ["<unk>", "▁word", "\u2028"]


@pytest.mark.parametrize("padding", [tokenizer._PROBE_BYTES, tokenizer._PROBE_BYTES - 1])
def test_vocab_probe_accepts_blank_rows_and_partial_utf8(tmp_path: Path, padding: int) -> None:
    path = tmp_path / "pieces.vocab"
    path.write_bytes(b"\n" * padding + "▁alice@example.org".encode())
    assert is_tokenizer_artifact(path)
    assert _read(path) == ["▁alice@example.org"]


def test_json_probe_requires_root_model_vocabulary(tmp_path: Path) -> None:
    path = tmp_path / "tokenizer.json"
    padding = " " * tokenizer._PROBE_BYTES
    path.write_text(padding + '{"model":{"params":{"vocab":2}},"decoder":{"model":{"vocab":{}}}}')
    assert not is_tokenizer_artifact(path)
    path.write_text(padding + r'{"\u006dodel":{"\u0076ocab":[["词",-2]]}}', encoding="utf-8-sig")
    assert is_tokenizer_artifact(path)
    assert _read(path) == ["词"]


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
        _read(path)


def test_piece_and_section_limits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "tokenizer.json"
    path.write_text('{"model":{"vocab":{"a":0,"b":1},"merges":[["é","词"]]}}', encoding="utf-8")
    monkeypatch.setattr(tokenizer, "_MAX_PIECE_BYTES", 5)
    assert _read(path, "merges") == ["é词"]
    monkeypatch.setattr(tokenizer, "_MAX_PIECE_BYTES", 4)
    with pytest.raises(ValueError, match="exceeds 4 bytes"):
        _read(path)
    monkeypatch.setattr(tokenizer, "_MAX_SECTION_ENTRIES", 1)
    with pytest.raises(ValueError, match="section exceeds"):
        _read(path)


def test_read_bound_and_regular_file(tmp_path: Path) -> None:
    path = tmp_path / "input.vocab"
    path.write_bytes(b"first\nsecond")
    with pytest.raises(ValueError, match="read limit"):
        _read(path, limit=6)
    with pytest.raises(ValueError, match="regular file"):
        _read(tmp_path)


@pytest.mark.parametrize(("suffix", "width"), [("🦊", 4), (r"\ud83E\uDD8A", 4), ("词", 2), (r"\u8bcd", 2)])
def test_wide_json_text_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: str, width: int) -> None:
    path = tmp_path / "tokenizer.json"
    path.write_text('{"model":{"vocab":{"hello":0}},"padding":"' + suffix + '"}', encoding="utf-8")
    budget = path.stat().st_size * width
    monkeypatch.setattr(tokenizer, "_MAX_JSON_BYTES", budget)
    assert _read(path) == ["hello"]
    monkeypatch.setattr(tokenizer, "_MAX_JSON_BYTES", budget - 1)
    with pytest.raises(ValueError, match="decoded JSON text limit"):
        _read(path)


def test_json_budget_precedes_decode_and_counts_only_structure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "tokenizer.json"
    prefix = '{"model":{"vocab":{"word":0}},"extra":'
    monkeypatch.setattr(tokenizer, "_MAX_JSON_WORKING_BYTES", 4096)
    path.write_text(prefix + '"' + ":{[,}" * 50 + '"}')
    assert _read(path) == ["word"]
    decode = Mock(side_effect=MemoryError)
    monkeypatch.setattr(tokenizer, "_unique_keys", decode)
    for extra in ({str(i): 0 for i in range(12)}, [[0, 1]] * 12):
        path.write_text(prefix + json.dumps(extra) + "}")
        with pytest.raises(ValueError, match="JSON object/value limit"):
            _read(path)
    decode.assert_not_called()
    path.write_text(prefix + "0}")
    result = TokenizerPrivacyScanner().scan(str(path))
    assert not result.success and result.metadata["analysis_incomplete"]
    assert "Insufficient memory" in result.checks[-1].details["error"]
