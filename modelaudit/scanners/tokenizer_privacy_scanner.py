"""Offline privacy checks for published tokenizer vocabularies and merge rules."""

import re
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import ClassVar

from ..detectors.secrets import SECRET_PATTERNS
from ..scanner_results import mark_inconclusive_scan_result
from ..utils.file.detection import detect_file_format
from ..utils.tokenizer import is_tokenizer_artifact, read_tokenizer
from ..utils.tokenizer_audit import TOKENIZER_AUDIT_CHECK, membership_audit, token_key
from .base import BaseScanner, IssueSeverity, ScanResult

_MAX_EXAMPLES = 5
_EMAIL = re.compile(
    r"(?<![a-z0-9._%+-])[a-z0-9_%+-](?:[a-z0-9._%+-]{0,62}[a-z0-9_%+-])?@"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![a-z0-9-])",
    re.ASCII | re.IGNORECASE,
)
_SSN = re.compile(r"(?<!\d)(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)", re.ASCII)
# Reuse distinctive provider signatures. Secret assignment and contextual
# patterns belong to the general secrets detector.
_PROVIDER_TYPES = {
    "AWS Access Key",
    "Google API Key",
    "OpenAI API Key",
    "OpenAI Project Key",
    "GitHub Personal Token",
    "GitHub OAuth Token",
    "GitHub Fine-grained PAT",
    "GitLab Personal Token",
    "Slack Token",
    "Stripe Secret Key",
    "Stripe Restricted Key",
    "NPM Token",
    "Square Access Token",
}
_CREDENTIAL = re.compile(
    "|".join(pattern for pattern, name in SECRET_PATTERNS if name in _PROVIDER_TYPES)
    + r"|hf_[a-zA-Z0-9]{34}|sk-proj-[a-zA-Z0-9_-]{48,}"
)
_INDICATORS = {
    "email": ("email address patterns", IssueSeverity.WARNING),
    "ssn": ("US Social Security number patterns", IssueSeverity.WARNING),
    "credential": ("provider credential patterns", IssueSeverity.WARNING),
    "long_token": ("unusually long, varied tokens", IssueSeverity.INFO),
}


def _indicators(token: str) -> Iterator[str]:
    if "@" in token and _EMAIL.search(token):
        yield "email"
    if len(token) >= 11 and "-" in token and _SSN.search(token):
        yield "ssn"
    if len(token) >= 20 and _CREDENTIAL.search(token):
        yield "credential"
    elif len(token) >= 32:
        letters_and_digits = [char.lower() for char in token if char.isalnum()]
        min_length = 32 if any(char.isdecimal() for char in token) else 48
        if len(letters_and_digits) >= min_length and len(set(letters_and_digits)) >= 12:
            yield "long_token"


def _entry_count(count: int) -> str:
    return f"{count} tokenizer {'entry' if count == 1 else 'entries'}"


def _incomplete(result: ScanResult, path: str, name: str, reason: str, error: Exception) -> None:
    mark_inconclusive_scan_result(result, reason)
    result.add_check(
        name=name,
        passed=False,
        message=f"{name} incomplete. See the error in the check details.",
        severity=IssueSeverity.INFO,
        location=path,
        details={"analysis_incomplete": True, "scan_outcome_reason": reason, "error": str(error)},
    )


class TokenizerPrivacyAnalysis:
    """Collect bounded privacy evidence while traversing a tokenizer's entries."""

    def __init__(self, scanner: BaseScanner) -> None:
        self.scanner = scanner
        self.entries = 0
        self.counts: Counter[str] = Counter()
        self.examples: dict[str, list[dict[str, str]]] = {}
        self.references = scanner.config.get("tokenizer_audit")
        self.target: set[bytes] = set()

    def inspect(self, token: str, source: str = "vocab") -> None:
        if self.entries % 4096 == 0:
            self.scanner.check_interrupted()
        self.entries += 1
        if self.references is not None and source != "merges":
            self.target.add(token_key(token))
        for indicator in _indicators(token):
            self.counts[indicator] += 1
            examples = self.examples.setdefault(indicator, [])
            if len(examples) < _MAX_EXAMPLES:
                examples.append({"token": token, "source": source})

    def report(self, result: ScanResult, path: str) -> bool:
        if not self.counts:
            result.add_check(
                name="Tokenizer Privacy",
                passed=True,
                message=f"Checked {_entry_count(self.entries)} for privacy indicators",
                location=path,
                details={"entries_examined": self.entries},
            )
        for indicator, count in self.counts.items():
            description, severity = _INDICATORS[indicator]
            result.add_check(
                name=f"Tokenizer Privacy ({indicator})",
                passed=False,
                message=f"Found {description} in {_entry_count(count)}",
                severity=severity,
                location=path,
                details={
                    "indicator": indicator,
                    "count": count,
                    "entries_examined": self.entries,
                    "examples": self.examples[indicator],
                },
                why="Published tokenizer entries are directly readable. Review their provenance before release.",
            )
        if self.references is not None:
            try:
                message, details = membership_audit(self.target, self.references, self.scanner.max_file_read_size)
            except (OSError, ValueError) as exc:
                _incomplete(result, path, TOKENIZER_AUDIT_CHECK, "tokenizer_audit_incomplete", exc)
                return False
            result.add_check(
                name=TOKENIZER_AUDIT_CHECK,
                passed=True,
                message=message,
                severity=IssueSeverity.INFO,
                location=path,
                details=details,
                why="These exploratory dataset-level scores depend on the reference vocabularies you supply.",
            )
        return True


class TokenizerPrivacyScanner(BaseScanner):
    name = "tokenizer_privacy"
    description = "Checks tokenizer vocabularies and merges for privacy indicators"
    supported_extensions: ClassVar[list[str]] = [".json", ".vocab"]

    @classmethod
    def can_handle(cls, path: str) -> bool:
        if not is_tokenizer_artifact(path):
            return False
        # Extension-based callers can encounter printable checkpoints (including protocol-0 pickle).
        if Path(path).suffix.lower() == ".vocab":
            try:
                return detect_file_format(path) == "unknown"
            except OSError:
                return False
        return True

    def scan(self, path: str) -> ScanResult:
        result = self._create_scan_result_after_preflight(path)
        if not result.success:
            return result

        analysis = TokenizerPrivacyAnalysis(self)
        try:
            vocabulary = read_tokenizer(path, max_file_read_size=self.max_file_read_size)
            result.bytes_scanned = vocabulary.size
            for token in vocabulary.tokens:
                analysis.inspect(token)
            for token in vocabulary.added_tokens:
                analysis.inspect(token, "added_tokens")
            for token in vocabulary.merges:
                analysis.inspect(token, "merges")
            del vocabulary
            complete = analysis.report(result, path)
        except (OSError, ValueError) as exc:
            _incomplete(result, path, "Tokenizer Privacy", "tokenizer_privacy_incomplete", exc)
            complete = False
        result.finish(success=complete and not result.has_errors)
        return result
