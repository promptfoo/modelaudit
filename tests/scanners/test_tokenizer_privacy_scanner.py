from pathlib import Path

import pytest

from modelaudit.scanners.base import Check, CheckStatus, IssueSeverity, ScanResult
from modelaudit.scanners.sentencepiece_scanner import SentencePieceScanner
from modelaudit.scanners.tokenizer_privacy_scanner import TokenizerPrivacyScanner
from modelaudit.utils.tokenizer_audit import TOKENIZER_AUDIT_CHECK
from tests.helpers.file_creators import write_hf_tokenizer_json


def _audit(result: ScanResult) -> Check:
    return next(check for check in result.checks if check.name == TOKENIZER_AUDIT_CHECK)


def test_indicators_cover_vocabulary_added_tokens_and_reconstructed_merges(tmp_path: Path) -> None:
    identifier = "ResearchCohortTrialPatientIdentifier204701"
    key = "AKIA" + "A3" * 8
    path = write_hf_tokenizer_json(
        tmp_path / "tokenizer.json",
        {
            "model": {
                "vocab": {"▁401-27-3058": 0, identifier: 1},
                "merges": ["alex@ cohort.test", ["Ġsam@", "cohort.test"]],
            },
            "added_tokens": [{"content": f"##{key}.{i}"} for i in range(8)],
        },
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
    assert issues["credential"].details["count"] == 8
    assert issues["credential"].details["examples"] == [
        {"source": "added_tokens", "token": f"##{key}.{i}"} for i in range(5)
    ]
    assert issues["ssn"].details["examples"] == [{"source": "vocab", "token": "▁401-27-3058"}]
    assert all(check.name != TOKENIZER_AUDIT_CHECK for check in result.checks)


def test_near_matches_and_unrelated_metadata_do_not_trigger_findings(tmp_path: Path) -> None:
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
    path = write_hf_tokenizer_json(
        tmp_path / "tokenizer.json",
        {
            "model": {"type": "Unigram", "vocab": [[piece, -1.0] for piece in pieces]},
            "description": "alex@cohort.test",
        },
    )
    result = TokenizerPrivacyScanner().scan(str(path))
    assert result.success and not result.issues
    check = next(c for c in result.checks if c.name == "Tokenizer Privacy")
    assert check.details["entries_examined"] == len(pieces)


def test_similarity_uses_distinct_vocabulary_and_paired_score_removes_shared_tokens(tmp_path: Path) -> None:
    member, nonmember = tmp_path / "member.vocab", tmp_path / "nonmember.vocab"
    member.write_text("common\nalpha\nbeta\nextra\n")
    nonmember.write_text("common\nalphabeta\n")
    target = write_hf_tokenizer_json(
        tmp_path / "tokenizer.json",
        {
            "model": {"vocab": {"common": 0, "alpha": 1}, "merges": [["alpha", "beta"]]},
            "added_tokens": [{"content": "alpha"}, {"content": "beta"}],
        },
    )

    def score(references: str | tuple[Path, Path]) -> Check:
        result = TokenizerPrivacyScanner({"tokenizer_audit": references}).scan(str(target))
        assert result.success and not result.issues
        return _audit(result)

    single = score(str(nonmember))
    assert "includes common tokens" in single.message
    assert single.details == {
        "method": "vocabulary_overlap",
        "score": 0.25,
        "reference": str(nonmember),
        "target_tokens": 3,
        "reference_tokens": 2,
        "shared_tokens": 1,
    }
    audit = score((member, nonmember))
    assert audit.location == str(target)
    assert audit.details["shared_reference_tokens"] == 1
    assert audit.details["filtered_target_tokens"] == 2
    assert audit.details["member_jaccard"] == pytest.approx(2 / 3)
    assert audit.details["nonmember_jaccard"] == 0
    assert audit.details["score"] == pytest.approx(5 / 6)
    assert score((nonmember, member)).details["score"] == pytest.approx(1 / 6)
    neutral = score((target, target))
    assert neutral.details["score"] == 0.5
    assert "identical vocabularies" in neutral.message


def test_unreadable_reference_keeps_existing_indicators_without_partial_score(tmp_path: Path) -> None:
    target = tmp_path / "sample.vocab"
    target.write_text("alex@cohort.test\t-1\n")
    missing = tmp_path / "CVE-2025-12345.json"
    result = TokenizerPrivacyScanner({"tokenizer_audit": (target, missing)}).scan(str(target))
    assert not result.success and result.metadata["analysis_incomplete"]
    assert any(issue.details.get("indicator") == "email" for issue in result.issues)
    audit = _audit(result)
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
    result = SentencePieceScanner({"tokenizer_audit": (target, original)}).scan(str(target))
    assert result.success
    assert any(
        c.name == "SentencePiece Vocabulary Validation" and c.status == CheckStatus.PASSED for c in result.checks
    )
    assert any(issue.details.get("indicator") == "email" for issue in result.issues)
    audit = _audit(result)
    assert audit.details["score"] == 1
    assert audit.details["filtered_target_tokens"] == 1


@pytest.mark.parametrize("empty_target", [True, False])
def test_audit_requires_an_unfiltered_vocabulary(tmp_path: Path, empty_target: bool) -> None:
    empty = write_hf_tokenizer_json(
        tmp_path / "tokenizer.json", {"model": {"vocab": {}, "merges": ["alex@ cohort.test"]}}
    )
    other = tmp_path / "ref.vocab"
    other.write_text("alpha\n")
    target, reference = (empty, other) if empty_target else (other, empty)
    result = TokenizerPrivacyScanner({"tokenizer_audit": str(reference)}).scan(str(target))
    assert not result.success
    audit = _audit(result)
    assert "empty vocabulary" in audit.details["error"]
    assert "score" not in audit.details
    if empty_target:
        assert any(issue.details.get("indicator") == "email" for issue in result.issues)
