"""Vocabulary similarity and paired membership auditing over local tokenizer files."""

import hashlib
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from itertools import chain
from pathlib import Path

from .tokenizer import read_tokenizer

TOKENIZER_AUDIT_CHECK = "Tokenizer Vocabulary Audit"

_References = tuple[set[bytes], set[bytes] | None, set[bytes]]
_Snapshots = dict[tuple[tuple[Path, ...], int], _References | str]
_snapshots: ContextVar[_Snapshots | None] = ContextVar("tokenizer_audit_snapshots", default=None)


@contextmanager
def tokenizer_audit_scope() -> Iterator[None]:
    """Share a single reference snapshot across targets in a directory or archive."""
    if _snapshots.get() is not None:
        yield
        return
    token = _snapshots.set({})
    try:
        yield
    finally:
        _snapshots.reset(token)


def token_key(token: str) -> bytes:
    # Bound memory when comparing three large vocabularies, including streamed
    # ModelProto pieces. Keep the original spellings for finding evidence.
    return hashlib.blake2b(token.encode("utf-8"), digest_size=16).digest()


def _reference_keys(path: str | Path, limit: int) -> set[bytes]:
    try:
        vocabulary = read_tokenizer(path, max_file_read_size=limit)
    except (OSError, ValueError) as exc:
        raise ValueError(f"Could not read reference tokenizer {path}: {exc}") from exc
    if not vocabulary.tokens and not vocabulary.added_tokens:
        raise ValueError(f"Reference tokenizer {path} has an empty vocabulary")
    return {token_key(token) for token in chain(vocabulary.tokens, vocabulary.added_tokens)}


def _prepare_references(paths: tuple[Path, ...], limit: int) -> _References:
    member = _reference_keys(paths[0], limit)
    if len(paths) == 1:
        return member, None, set()
    if paths[0] == paths[1]:
        return set(), set(), member
    nonmember = _reference_keys(paths[1], limit)
    shared = member & nonmember
    for vocabulary in (member, nonmember):
        vocabulary.difference_update(shared)
    return member, nonmember, shared


def _references(paths: tuple[Path, ...], limit: int) -> _References:
    snapshots = _snapshots.get()
    if snapshots is None:
        return _prepare_references(paths, limit)
    key = (paths, limit)
    if key not in snapshots:
        try:
            snapshots[key] = _prepare_references(paths, limit)
        except ValueError as exc:
            # Cache failure text without retaining traceback frames or input buffers.
            snapshots[key] = str(exc)
    snapshot = snapshots[key]
    if isinstance(snapshot, str):
        raise ValueError(snapshot)
    return snapshot


def _jaccard(target: set[bytes], reference: set[bytes]) -> tuple[float, int]:
    overlap = len(target.intersection(reference))
    union = len(target) + len(reference) - overlap
    score = overlap / union if union else 0.0
    return score, overlap


def membership_audit(target: set[bytes], references: object, limit: int) -> tuple[str, dict[str, str | float | int]]:
    """Compute vocabulary similarity or the score of arXiv:2510.05699 §4.2 with one shadow pair."""
    if isinstance(references, (str, Path)):
        references = (references,)
    if (
        not isinstance(references, (tuple, list))
        or len(references) not in (1, 2)
        or not all(isinstance(ref, (str, Path)) for ref in references)
    ):
        raise ValueError("tokenizer_audit requires one or two local reference tokenizer paths")
    if not target:
        raise ValueError("Target tokenizer has an empty vocabulary")
    paths = tuple(Path(reference) for reference in references)
    member, nonmember, shared = _references(paths, limit)
    if nonmember is None:
        score, overlap = _jaccard(target, member)
        message = (
            f"Vocabulary similarity {score:.6g} includes common tokens. "
            "Supply a matched control for a comparative membership signal."
        )
        return message, {
            "method": "vocabulary_overlap",
            "score": score,
            "reference": str(references[0]),
            "target_tokens": len(target),
            "reference_tokens": len(member),
            "shared_tokens": overlap,
        }
    target = target.difference(shared)
    member_jaccard, member_overlap = _jaccard(target, member)
    nonmember_jaccard, nonmember_overlap = _jaccard(target, nonmember)
    score = (member_jaccard - nonmember_jaccard + 1) / 2
    if not member and not nonmember:
        interpretation = "references have identical vocabularies"
    elif member_jaccard == nonmember_jaccard:
        interpretation = "equal similarity to both references"
    elif member_jaccard > nonmember_jaccard:
        interpretation = "closer to the member reference"
    else:
        interpretation = "closer to the nonmember reference"
    return f"Paired vocabulary overlap score {score:.8g} ({interpretation})", {
        "method": "paired_vocabulary_overlap",
        "score": score,
        "member_reference": str(references[0]),
        "nonmember_reference": str(references[1]),
        "member_jaccard": member_jaccard,
        "nonmember_jaccard": nonmember_jaccard,
        "member_overlap": member_overlap,
        "nonmember_overlap": nonmember_overlap,
        "shared_reference_tokens": len(shared),
        "filtered_target_tokens": len(target),
        "filtered_member_tokens": len(member),
        "filtered_nonmember_tokens": len(nonmember),
    }
