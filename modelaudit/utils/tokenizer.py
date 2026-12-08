"""Bounded static vocabulary extraction from tokenizer data."""

import codecs
import json
import math
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from typing import Any, BinaryIO

from ._path_hardening import _file_stat_matches
from .file.detection import (
    _classify_sentencepiece_model_proto_stream,
    _hf_tokenizer_stream_has_structural_route_key,
    is_sentencepiece_model_proto_file,
)
from .helpers.json_limits import validate_json_structural_limits

_MAX_JSON_BYTES = 128 * 1024 * 1024
_NON_BMP = re.compile(rb"[\xf0-\xf4]|\\u[dD][89aAbB]")
_MAX_VOCAB_BYTES = 32 * 1024 * 1024
_MAX_SECTION_ENTRIES = 512 * 1024
_MAX_PIECE_BYTES = 4096
_PROBE_BYTES = 64 * 1024
_MODEL_SUFFIXES = {".model", ".proto", ""}


@dataclass
class TokenizerVocabulary:
    tokens: list[str]
    merges: list[str] = field(default_factory=list)
    added_tokens: list[str] = field(default_factory=list)
    size: int = 0


@contextmanager
def _open_tokenizer(path: Path) -> Iterator[tuple[BinaryIO, int]]:
    expected = path.stat()
    if not stat.S_ISREG(expected.st_mode):
        raise ValueError("Tokenizer must be a regular file")

    def opener(name: str, flags: int) -> int:
        return os.open(name, flags | getattr(os, "O_NONBLOCK", 0))

    with open(path, "rb", opener=opener) as stream:
        before = os.fstat(stream.fileno())
        if not _file_stat_matches(before, expected, cross_view=True):
            raise ValueError("Tokenizer file changed before inspection")
        yield stream, before.st_size
        if not _file_stat_matches(before, os.fstat(stream.fileno())) or not _file_stat_matches(
            before, path.stat(), cross_view=True
        ):
            raise ValueError("Tokenizer file changed during inspection")


def is_tokenizer_artifact(path: str | Path) -> bool:
    """Identify candidates for additional privacy inspection, independently of primary format ownership."""
    file_path = Path(path)
    suffix = file_path.suffix.lower()
    if suffix in _MODEL_SUFFIXES:
        return is_sentencepiece_model_proto_file(file_path)
    if suffix != ".vocab" and file_path.name.lower() != "tokenizer.json":
        return False
    try:
        with _open_tokenizer(file_path) as (stream, size):
            sample = stream.read(min(size, _PROBE_BYTES)).removeprefix(codecs.BOM_UTF8)
            if suffix == ".json":
                content = sample.lstrip(b" \t\n\r")
                if content and not content.startswith(b"{"):
                    return False
                stream.seek(0)
                return _hf_tokenizer_stream_has_structural_route_key(
                    stream, frozenset({"vocab"}), parent_path=("model",), read_limit=_MAX_JSON_BYTES + 1
                )
        line, sep, _ = sample.lstrip(b"\r\n").partition(b"\n")
        if not line:
            return size > _PROBE_BYTES
        if b"\x00" in line:
            return False
        decoder = codecs.getincrementaldecoder("utf-8")()
        decoder.decode(line, final=bool(sep) or size <= _PROBE_BYTES)
        return True
    except (OSError, ValueError):
        return False


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("Duplicate JSON key in tokenizer")
    return value


def _bounded_integer(text: str) -> int:
    if len(text) > 32:
        raise ValueError("Oversized integer in tokenizer JSON")
    return int(text)


def _load_json(payload: bytes) -> dict[str, Any]:
    # A single non-BMP code point can widen the entire JSON document or a
    # decoded string to four bytes per character. Account for literal UTF-8
    # and escaped surrogate pairs before allocating either representation.
    size = len(payload)
    if size > _MAX_JSON_BYTES // 4 and (not payload.isascii() or b"\\u" in payload):
        width = 4 if _NON_BMP.search(payload) else 2
        if width * size > _MAX_JSON_BYTES:
            raise ValueError(f"Tokenizer exceeds {_MAX_JSON_BYTES}-byte decoded JSON text limit")
    validate_json_structural_limits(payload, 2 * 1024 * 1024, "Tokenizer")
    data = json.loads(payload.decode("utf-8-sig"), object_pairs_hook=_unique_keys, parse_int=_bounded_integer)
    if not isinstance(data, dict):
        raise ValueError("Expected a tokenizer JSON object")
    return data


def _token(text: object) -> str:
    if not isinstance(text, str):
        raise ValueError("Expected a tokenizer string")
    if len(text) > _MAX_PIECE_BYTES or len(text.encode("utf-8")) > _MAX_PIECE_BYTES:
        raise ValueError(f"Tokenizer entry exceeds {_MAX_PIECE_BYTES} bytes")
    return text


def _check_count(count: int) -> None:
    if count > _MAX_SECTION_ENTRIES:
        raise ValueError(f"Tokenizer section exceeds {_MAX_SECTION_ENTRIES} entries")


def _vocab_tokens(vocab: object) -> list[str]:
    if not isinstance(vocab, (dict, list)):
        raise ValueError("Expected a model.vocab mapping or Unigram list")
    _check_count(len(vocab))
    if isinstance(vocab, dict):
        if any(type(value) is not int or value < 0 for value in vocab.values()):
            raise ValueError("Expected integer identifiers in model.vocab")
        return [_token(key) for key in vocab]
    tokens = []
    for entry in vocab:
        if (
            not isinstance(entry, list)
            or len(entry) != 2
            or type(entry[1]) not in (int, float)
            or not math.isfinite(entry[1])
        ):
            raise ValueError("Expected [piece, score] entries in Unigram model.vocab")
        tokens.append(_token(entry[0]))
    return tokens


def _merge_text(entry: object, prefix: str) -> str:
    if isinstance(entry, str):
        left, sep, right = _token(entry).partition(" ")
        if not sep:
            raise ValueError("Expected space-separated merge tokens")
    elif isinstance(entry, list) and len(entry) == 2:
        left, right = _token(entry[0]), _token(entry[1])
    else:
        raise ValueError("Expected a pair of merge tokens")
    return _token(left + right.removeprefix(prefix))


def _json_vocabulary(payload: bytes) -> TokenizerVocabulary:
    data = _load_json(payload)
    model = data.get("model")
    if not isinstance(model, dict):
        raise ValueError("Missing tokenizer model object")
    tokens = _vocab_tokens(model.get("vocab"))
    merges = model.get("merges", [])
    added = data.get("added_tokens", [])
    if not isinstance(merges, list) or not isinstance(added, list):
        raise ValueError("Expected merges and added_tokens arrays")
    _check_count(len(merges))
    _check_count(len(added))
    prefix = _token(model.get("continuing_subword_prefix") or "")
    return TokenizerVocabulary(
        tokens=tokens,
        merges=[_merge_text(entry, prefix) for entry in merges],
        added_tokens=[_token(entry.get("content") if isinstance(entry, dict) else entry) for entry in added],
        size=len(payload),
    )


def _text_vocabulary(payload: bytes) -> TokenizerVocabulary:
    tokens: list[str] = []
    scored: bool | None = None
    for raw in BytesIO(payload.removeprefix(codecs.BOM_UTF8)):
        line = raw.removesuffix(b"\n").removesuffix(b"\r")
        if not line:
            continue
        _check_count(len(tokens) + 1)
        if len(line) > _MAX_PIECE_BYTES + 64 or b"\x00" in line:
            raise ValueError("Invalid or oversized SentencePiece vocabulary row")
        piece, sep, score = line.rpartition(b"\t")
        if scored is None:
            scored = bool(sep)
        if scored != bool(sep) or (scored and (not piece or not math.isfinite(float(score)))):
            raise ValueError("Invalid SentencePiece vocabulary scores")
        tokens.append(_token((piece if scored else line).decode("utf-8")))
    return TokenizerVocabulary(tokens=tokens, size=len(payload))


def read_tokenizer(path: str | Path, *, max_file_read_size: int = 0) -> TokenizerVocabulary:
    """Read a local target or audit reference. Reject incomplete extraction."""
    file_path = Path(path)
    suffix = file_path.suffix.lower()
    limit = _MAX_JSON_BYTES if suffix == ".json" else _MAX_VOCAB_BYTES
    if max_file_read_size > 0:
        limit = min(limit, max_file_read_size)
    with _open_tokenizer(file_path) as (stream, size):
        if size > limit:
            raise ValueError(f"Tokenizer exceeds {limit}-byte read limit")
        payload = stream.read(size)
        if len(payload) != size:
            raise ValueError("Incomplete tokenizer file")
    if suffix == ".json":
        vocab = _json_vocabulary(payload)
    elif suffix == ".vocab":
        vocab = _text_vocabulary(payload)
    elif suffix in _MODEL_SUFFIXES:
        vocab = TokenizerVocabulary(tokens=[], size=size)
        route = _classify_sentencepiece_model_proto_stream(
            BytesIO(payload), size, max_decoded_piece_text_bytes=size, on_piece=vocab.tokens.append
        )
        if route != "strong":
            raise ValueError("Invalid or unsupported SentencePiece model")
    else:
        raise ValueError("Unsupported tokenizer extension")
    if not vocab.tokens and not vocab.added_tokens and not vocab.merges:
        raise ValueError("Empty tokenizer vocabulary")
    return vocab
