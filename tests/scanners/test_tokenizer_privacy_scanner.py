import json
import zipfile
from collections import Counter
from pathlib import Path

import pytest

from modelaudit.scanners.base import CheckStatus, IssueSeverity
from modelaudit.scanners.sentencepiece_scanner import SentencePieceScanner
from modelaudit.scanners.tokenizer_privacy_scanner import TokenizerPrivacyScanner
from modelaudit.scanners.zip_scanner import ZipScanner
from modelaudit.utils import tokenizer_audit
from modelaudit.utils.tokenizer import TokenizerVocabulary, read_tokenizer
from modelaudit.utils.tokenizer_audit import TOKENIZER_AUDIT_CHECK


def test_indicators_cover_vocabulary_added_tokens_and_reconstructed_merges(tmp_path: Path) -> None:
    path = tmp_path / "tokenizer.json"
    identifier = "ResearchCohortTrialPatientIdentifier204701"
    key = "AKIA" + "A3" * 8
    path.write_text(
        json.dumps(
            {
                "model": {
                    "vocab": {"▁401-27-3058": 0, identifier: 1},
                    "merges": ["alex@ cohort.test", ["Ġsam@", "cohort.test"]],
                },
                "added_tokens": [{"content": "##" + key}],
            }
        )
    )
    result = TokenizerPrivacyScanner().scan(str(path))
    assert result.success
    assert result.bytes_scanned == path.stat().st_size
    issues = {issue.details["indicator"]: issue for issue in result.issues}
    assert {name: issue.severity for name, issue in issues.items()} == {
        "email": IssueSeverity.WARNING,
        "ssn": IssueSeverity.WARNING,
        "credential": IssueSeverity.WARNING,
        "long_token": IssueSeverity.INFO,
    }
    assert issues["email"].details["examples"] == [
        {"source": "merges", "token": "alex@cohort.test"},
        {"source": "merges", "token": "Ġsam@cohort.test"},
    ]
    assert issues["credential"].details["examples"] == [{"source": "added_tokens", "token": "##" + key}]
    assert issues["ssn"].details["examples"] == [{"source": "vocab", "token": "▁401-27-3058"}]
    assert all(check.name != TOKENIZER_AUDIT_CHECK for check in result.checks)


def test_near_matches_and_unrelated_metadata_do_not_trigger_findings(tmp_path: Path) -> None:
    path = tmp_path / "tokenizer.json"
    pieces = [
        "alex@",
        "cohort.test",
        "alex@cohort",
        "401-00-3058",
        "9401-27-30589",
        "AKIA" + "B" * 15,
        "_" * 64,
        "a" * 64,
        "▁immunohistochemistry",
        ".translatesAutoresizingMaskIntoConstraints",
        "<unk>",
    ]
    path.write_text(
        json.dumps(
            {
                "model": {"type": "Unigram", "vocab": [[piece, -1.0] for piece in pieces]},
                "description": "alex@cohort.test",
            }
        )
    )
    result = TokenizerPrivacyScanner().scan(str(path))
    assert result.success and not result.issues
    check = next(c for c in result.checks if c.name == "Tokenizer Privacy")
    assert check.details["entries_examined"] == len(pieces)


def test_examples_bounded_while_late_indicators_are_counted(tmp_path: Path) -> None:
    path = tmp_path / "sample.vocab"
    tokens = [f"user{i}@cohort.test" for i in range(20)] + ["401-27-3058"]
    path.write_text("".join(f"{token}\t-1\n" for token in tokens))
    issues = {i.details["indicator"]: i for i in TokenizerPrivacyScanner().scan(str(path)).issues}
    assert issues["email"].details["count"] == 20
    assert len(issues["email"].details["examples"]) == 5
    assert issues["ssn"].details["count"] == 1


def test_single_reference_measures_raw_vocabulary_similarity(tmp_path: Path) -> None:
    target, ref = tmp_path / "target.vocab", tmp_path / "ref.vocab"
    target.write_text("alpha\ncommon\n")
    ref.write_text("beta\ncommon\n")
    result = TokenizerPrivacyScanner({"tokenizer_audit": str(ref)}).scan(str(target))
    assert result.success and not result.issues
    audit = next(check for check in result.checks if check.name == TOKENIZER_AUDIT_CHECK)
    assert "includes common tokens" in audit.message
    assert audit.details == {
        "method": "vocabulary_overlap",
        "score": pytest.approx(1 / 3),
        "reference": str(ref),
        "target_tokens": 2,
        "reference_tokens": 2,
        "shared_tokens": 1,
    }


def test_paired_score_removes_shared_tokens_and_uses_distinct_vocabulary(tmp_path: Path) -> None:
    member, nonmember = tmp_path / "member.vocab", tmp_path / "nonmember.vocab"
    member.write_text("common\nalpha\nbeta\nextra\n")
    nonmember.write_text("common\nalphabeta\n")
    target = tmp_path / "tokenizer.json"
    target.write_text(
        json.dumps(
            {
                "model": {"vocab": {"common": 0, "alpha": 1}, "merges": [["alpha", "beta"]]},
                "added_tokens": [{"content": "alpha"}, {"content": "beta"}],
            }
        )
    )
    result = TokenizerPrivacyScanner({"tokenizer_audit": (member, nonmember)}).scan(str(target))
    assert result.success and not result.issues
    audit = next(check for check in result.checks if check.name == TOKENIZER_AUDIT_CHECK)
    assert audit.location == str(target)
    assert audit.details["shared_reference_tokens"] == 1
    assert audit.details["filtered_target_tokens"] == 2
    assert audit.details["member_jaccard"] == pytest.approx(2 / 3)
    assert audit.details["nonmember_jaccard"] == 0
    assert audit.details["score"] == pytest.approx(5 / 6)
    reverse = TokenizerPrivacyScanner({"tokenizer_audit": (nonmember, member)}).scan(str(target))
    audit = next(check for check in reverse.checks if check.name == TOKENIZER_AUDIT_CHECK)
    assert audit.details["score"] == pytest.approx(1 / 6)


def test_identical_references_produce_explicit_neutral_score(tmp_path: Path) -> None:
    target = tmp_path / "shared.vocab"
    target.write_text("common\n")
    result = TokenizerPrivacyScanner({"tokenizer_audit": (target, target)}).scan(str(target))
    audit = next(check for check in result.checks if check.name == TOKENIZER_AUDIT_CHECK)
    assert audit.details["score"] == 0.5
    assert "identical vocabularies" in audit.message


def test_unreadable_reference_keeps_existing_indicators_without_partial_score(tmp_path: Path) -> None:
    target = tmp_path / "sample.vocab"
    target.write_text("alex@cohort.test\t-1\n")
    missing = tmp_path / "CVE-2025-12345.json"
    result = TokenizerPrivacyScanner({"tokenizer_audit": (target, missing)}).scan(str(target))
    assert not result.success and result.metadata["analysis_incomplete"]
    assert any(issue.details.get("indicator") == "email" for issue in result.issues)
    audit = next(check for check in result.checks if check.name == TOKENIZER_AUDIT_CHECK)
    assert audit.status == CheckStatus.FAILED
    assert audit.details["scan_outcome_reason"] == "tokenizer_audit_incomplete"
    assert "score" not in audit.details
    assert missing.name not in audit.message
    assert str(missing) in audit.details["error"]


def test_sentencepiece_streaming_privacy_and_binary_references(tmp_path: Path) -> None:
    original = Path(__file__).parents[1] / "assets/samples/sentencepiece/custom_unknown_disabled_specials.model"
    target = tmp_path / "tokenizer.model"
    # Replace one eight-byte piece while preserving all ModelProto field lengths.
    target.write_bytes(original.read_bytes().replace("▁token".encode(), b"a@b.test"))
    config = {"tokenizer_audit": (target, original)}
    result = SentencePieceScanner(config).scan(str(target))
    assert result.success
    assert any(
        c.name == "SentencePiece Vocabulary Validation" and c.status == CheckStatus.PASSED for c in result.checks
    )
    assert any(issue.details.get("indicator") == "email" for issue in result.issues)
    audit = next(check for check in result.checks if check.name == TOKENIZER_AUDIT_CHECK)
    assert audit.details["score"] == 1
    assert audit.details["filtered_target_tokens"] == 1


@pytest.mark.parametrize("empty_target", [True, False])
def test_audit_requires_an_unfiltered_vocabulary(tmp_path: Path, empty_target: bool) -> None:
    empty = tmp_path / "tokenizer.json"
    empty.write_text(json.dumps({"model": {"vocab": {}, "merges": ["alex@ cohort.test"]}}))
    other = tmp_path / "ref.vocab"
    other.write_text("alpha\n")
    target, reference = (empty, other) if empty_target else (other, empty)
    result = TokenizerPrivacyScanner({"tokenizer_audit": str(reference)}).scan(str(target))
    assert not result.success
    audit = next(c for c in result.checks if c.name == TOKENIZER_AUDIT_CHECK)
    assert "empty vocabulary" in audit.details["error"]
    assert "score" not in audit.details
    if empty_target:
        assert any(issue.details.get("indicator") == "email" for issue in result.issues)


def test_archive_audit_reuses_references_for_members_and_reloads_on_next_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    member, control = tmp_path / "member.vocab", tmp_path / "control.vocab"
    member.write_text("alpha\n")
    control.write_text("beta\n")
    loads: Counter[Path] = Counter()

    def observed_read(path: str | Path, *, max_file_read_size: int = 0) -> TokenizerVocabulary:
        loads[Path(path)] += 1
        return read_tokenizer(path, max_file_read_size=max_file_read_size)

    monkeypatch.setattr(tokenizer_audit, "read_tokenizer", observed_read)
    target = tmp_path / "release.zip"
    with zipfile.ZipFile(target, "w") as archive:
        for ordinal in range(6):
            archive.writestr(f"{ordinal}.vocab", "alpha\n")
    scanner = ZipScanner({"tokenizer_audit": (str(member), str(control))})
    result = scanner.scan(str(target))
    assert [c.details["score"] for c in result.checks if c.name == TOKENIZER_AUDIT_CHECK] == [1] * 6
    assert loads == {member: 1, control: 1}

    member.write_text("beta\n")
    result = scanner.scan(str(target))
    assert [c.details["score"] for c in result.checks if c.name == TOKENIZER_AUDIT_CHECK] == [0.5] * 6
    assert loads == {member: 2, control: 2}
