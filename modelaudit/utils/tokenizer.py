"""Bounded static vocabulary extraction from tokenizer data."""

import base64
import codecs
import json
import math
import os
import re
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from typing import Any, BinaryIO

from ..scanner_registry_metadata import TEKKEN_V7_FILENAMES
from ._path_hardening import _file_stat_matches
from .file.detection import (
    _classify_sentencepiece_model_proto_stream,
    _hf_tokenizer_stream_has_structural_route_key,
    is_huggingface_tokenizer_json_file,
    is_sentencepiece_model_proto_file,
)
from .helpers.json_limits import validate_json_structural_limits

_MAX_JSON_BYTES = 128 * 1024 * 1024
_MAX_JSON_WORKING_BYTES = 256 * 1024 * 1024
_NON_BMP = re.compile(rb"[\xf0-\xf4]|\\u[dD][89aAbB]")
_MAX_VOCAB_BYTES = 32 * 1024 * 1024
_MAX_SECTION_ENTRIES = 512 * 1024
_MAX_PIECE_BYTES = 4096
_PROBE_BYTES = 64 * 1024
_MODEL_SUFFIXES = {".model", ".proto", ""}


_Visitor = Callable[[str, str], None]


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
    if file_path.name.lower() in TEKKEN_V7_FILENAMES:
        return is_huggingface_tokenizer_json_file(file_path)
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
        codecs.utf_8_decode(line, "strict", bool(sep) or size <= _PROBE_BYTES)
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


def _token(text: object) -> str:
    if not isinstance(text, str):
        raise ValueError("Expected a tokenizer string")
    if len(text) > _MAX_PIECE_BYTES or len(text.encode("utf-8")) > _MAX_PIECE_BYTES:
        raise ValueError(f"Tokenizer entry exceeds {_MAX_PIECE_BYTES} bytes")
    return text


def _check_count(count: int) -> None:
    if count > _MAX_SECTION_ENTRIES:
        raise ValueError(f"Tokenizer section exceeds {_MAX_SECTION_ENTRIES} entries")


def _unigram_piece(entry: object) -> str:
    if isinstance(entry, list) and len(entry) == 2:
        piece, score = entry
        if type(score) in (int, float) and math.isfinite(score):
            return _token(piece)
    raise ValueError("Expected [piece, score] entries in Unigram model.vocab")


def _merge_text(entry: object, prefix: str) -> str:
    if isinstance(entry, str):
        entry = _token(entry).split(" ", 1)
    if not isinstance(entry, list) or len(entry) != 2:
        raise ValueError("Expected a pair of merge tokens")
    left, right = _token(entry[0]), _token(entry[1])
    return _token(left + right.removeprefix(prefix))


def _tekken_vocabulary(data: dict[str, Any], visit: _Visitor) -> None:
    vocab = data.get("vocab")
    special = data.get("special_tokens", [])
    if not isinstance(vocab, list) or not vocab or not isinstance(special, list):
        raise ValueError("Expected Tekken vocabulary arrays")
    _check_count(max(len(vocab), len(special)))
    for entry in vocab:
        if not isinstance(entry, dict):
            raise ValueError("Invalid Tekken vocabulary entry")
        raw = base64.b64decode(_token(entry.get("token_bytes")), validate=True)
        text = entry.get("token_str")
        if text is not None and _token(text).encode("utf-8") != raw:
            raise ValueError("Inconsistent Tekken token bytes and text")
        # Byte pieces can split a UTF-8 character and have no token_str.
        visit(_token(raw.decode("utf-8", errors="backslashreplace")), "vocab")
    for entry in special:
        visit(_token(entry.get("token_str") if isinstance(entry, dict) else None), "special_tokens")


def _json_vocabulary(payload: bytes, visit: _Visitor, *, tekken: bool = False) -> None:
    # A single non-BMP character (literal or escaped) can widen the whole decoded string.
    size = len(payload)
    width = 1
    if not payload.isascii() or b"\\u" in payload:
        width = 4 if _NON_BMP.search(payload) else 2
    if width * size > _MAX_JSON_BYTES:
        raise ValueError(f"Tokenizer exceeds {_MAX_JSON_BYTES}-byte decoded JSON text limit")
    # Budget the input, decoded document and copied strings. Allow 96 bytes per
    # structural value and another 192 per field for keys, pairs and dict slots.
    remaining = _MAX_JSON_WORKING_BYTES - size * (1 + 2 * width)
    validate_json_structural_limits(payload, min(2 * 1024 * 1024, remaining // 96), "Tokenizer", field_weight=2)
    try:
        data = json.loads(payload.decode("utf-8-sig"), object_pairs_hook=_unique_keys, parse_int=_bounded_integer)
    except MemoryError as exc:
        raise ValueError("Insufficient memory to decode tokenizer JSON") from exc
    if tekken and isinstance(data, dict):
        _tekken_vocabulary(data, visit)
        return
    if not isinstance(data, dict) or not isinstance(model := data.get("model"), dict):
        raise ValueError("Missing tokenizer model object")
    vocab = model.get("vocab")
    if not isinstance(vocab, (dict, list)):
        raise ValueError("Expected a model.vocab mapping or Unigram list")
    merges = model.get("merges", [])
    added = data.get("added_tokens", [])
    if not isinstance(merges, list) or not isinstance(added, list):
        raise ValueError("Expected merges and added_tokens arrays")
    _check_count(max(len(vocab), len(merges), len(added)))
    if isinstance(vocab, dict) and any(type(value) is not int or value < 0 for value in vocab.values()):
        raise ValueError("Expected integer identifiers in model.vocab")
    piece = _token if isinstance(vocab, dict) else _unigram_piece
    prefix = _token(model.get("continuing_subword_prefix") or "")
    if not (vocab or added or merges):
        raise ValueError("Empty tokenizer vocabulary")
    for item in vocab:
        visit(piece(item), "vocab")
    for entry in added:
        visit(_token(entry.get("content") if isinstance(entry, dict) else entry), "added_tokens")
    for entry in merges:
        visit(_merge_text(entry, prefix), "merges")


def _text_vocabulary(payload: bytes, visit: _Visitor) -> None:
    count = 0
    scored: bool | None = None
    for raw in BytesIO(payload.removeprefix(codecs.BOM_UTF8)):
        line = raw.removesuffix(b"\n").removesuffix(b"\r")
        if not line:
            continue
        count += 1
        _check_count(count)
        if len(line) > _MAX_PIECE_BYTES + 64 or b"\x00" in line:
            raise ValueError("Invalid or oversized SentencePiece vocabulary row")
        piece, sep, score = line.rpartition(b"\t")
        if scored is None:
            scored = bool(sep)
        if scored != bool(sep) or (scored and (not piece or not math.isfinite(float(score)))):
            raise ValueError("Invalid SentencePiece vocabulary scores")
        visit(_token((piece if scored else line).decode("utf-8")), "vocab")
    if not count:
        raise ValueError("Empty tokenizer vocabulary")


def read_tokenizer(path: str | Path, visit: _Visitor, max_file_read_size: int = 0) -> int:
    """Visit entries and return bytes read. Discard collected entries if validation fails."""
    file_path = Path(path)
    suffix = file_path.suffix.lower()
    limit = _MAX_JSON_BYTES if suffix == ".json" else _MAX_VOCAB_BYTES
    if max_file_read_size > 0:
        limit = min(limit, max_file_read_size)
    with _open_tokenizer(file_path) as (stream, size):
        if size > limit:
            raise ValueError(f"Tokenizer exceeds {limit}-byte read limit")
        tekken = file_path.name.lower() in TEKKEN_V7_FILENAMES
        if tekken and not is_huggingface_tokenizer_json_file(file_path):
            raise ValueError("Incomplete or unsupported Tekken tokenizer schema")
        payload = stream.read(size)
        if len(payload) != size:
            raise ValueError("Incomplete tokenizer file")
    if suffix == ".json":
        _json_vocabulary(payload, visit, tekken=tekken)
    elif suffix == ".vocab":
        _text_vocabulary(payload, visit)
    elif suffix in _MODEL_SUFFIXES:
        route = _classify_sentencepiece_model_proto_stream(
            BytesIO(payload), size, max_decoded_piece_text_bytes=size, on_piece=lambda piece: visit(piece, "vocab")
        )
        if route != "strong":
            raise ValueError("Invalid or unsupported SentencePiece model")
    else:
        raise ValueError("Unsupported tokenizer extension")
    return size
