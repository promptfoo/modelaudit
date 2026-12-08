"""Vocabulary similarity and paired membership auditing over local tokenizer files."""

import hashlib
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from functools import partial
from pathlib import Path

from .tokenizer import read_tokenizer

TOKENIZER_AUDIT_CHECK = "Tokenizer Vocabulary Audit"

_References = tuple[set[bytes], set[bytes] | None, set[bytes]]
_Snapshots = dict[tuple[tuple[Path, ...], int], _References | str]
_snapshots: ContextVar[_Snapshots] = ContextVar("tokenizer_audit_snapshots")


@contextmanager
def tokenizer_audit_scope() -> Iterator[None]:
    """Share a single reference snapshot across targets in a directory or archive."""
    if _snapshots.get(None) is not None:
        yield
        return
    token = _snapshots.set({})
    try:
        yield
    finally:
        _snapshots.reset(token)


def record_token(keys: set[bytes], token: str, source: str) -> None:
    # Fixed-size keys bound memory for streamed ModelProto pieces. Merges are rules, not vocabulary.
    if source != "merges":
        keys.add(hashlib.blake2b(token.encode("utf-8"), digest_size=16).digest())


def _prepare_references(paths: tuple[Path, ...], limit: int) -> _References | str:
    # Cache failure text without retaining traceback frames or input buffers.
    vocabularies = []
    for path in dict.fromkeys(paths):
        keys: set[bytes] = set()
        try:
            read_tokenizer(path, partial(record_token, keys), limit)
        except (OSError, ValueError) as exc:
            return f"Could not read reference tokenizer {path}: {exc}"
        if not keys:
            return f"Reference tokenizer {path} has an empty vocabulary"
        vocabularies.append(keys)
    if len(paths) == 1:
        return vocabularies[0], None, set()
    if paths[0] == paths[1]:
        return set(), set(), vocabularies[0]
    member, nonmember = vocabularies
    shared = member & nonmember
    member -= shared
    nonmember -= shared
    return member, nonmember, shared


def _jaccard(target: set[bytes], reference: set[bytes]) -> tuple[float, int]:
    overlap = len(target.intersection(reference))
    union = len(target) + len(reference) - overlap
    return overlap / union if union else 0.0, overlap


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
    snapshots = _snapshots.get({})
    key = (paths, limit)
    if key not in snapshots:
        snapshots[key] = _prepare_references(paths, limit)
    snapshot = snapshots[key]
    if isinstance(snapshot, str):
        raise ValueError(snapshot)
    member, nonmember, shared = snapshot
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
