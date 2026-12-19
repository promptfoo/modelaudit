"""Scanner for model metadata files (README, model cards, documentation)."""

import logging
import math
import re
from collections import Counter
from pathlib import Path
from typing import ClassVar

from ..core_results import mark_operational_scan_error
from ..detectors.network_comm import iter_credential_urls
from ..scanner_results import mark_inconclusive_scan_result, scan_result_has_inconclusive_outcome
from ._read_errors import ReadFailure
from .base import BaseScanner, IssueSeverity, ScanResult

logger = logging.getLogger(__name__)

_METADATA_READ_FAILED_REASON = "metadata_read_failed"
_METADATA_TIMEOUT_REASON = "scan_timeout"
_REDACTED_SECRET_PREVIEW = "<redacted>"
_PLACEHOLDERS = ("example", "placeholder", "your_", "xxx", "****", "token_here", "sample", "test")
# Provider-specific formats are strong signals even for low-entropy keys.
_PROVIDER_PATTERNS = (
    (r"ghp_[A-Za-z0-9]{36}", "GitHub personal access token"),
    (r"gho_[A-Za-z0-9]{36}", "GitHub OAuth token"),
    (r"ghu_[A-Za-z0-9]{36}", "GitHub user token"),
    (r"ghs_[A-Za-z0-9]{36}", "GitHub server token"),
    (r"ghr_[A-Za-z0-9]{36}", "GitHub refresh token"),
    (r"sk-[A-Za-z0-9]{48}", "OpenAI API key"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
    (r"xox[baprs]-[0-9a-zA-Z]{10,48}", "Slack token"),
)
_GENERIC_PATTERNS = (
    (r"Bearer\s+[A-Za-z0-9._-]{20,}", "Bearer token"),
    (
        r'(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*["\']([A-Za-z0-9._-]{16,})["\']',
        "API key assignment",
    ),
)


def _entropy(text: str) -> float:
    entropy = 0.0
    for count in Counter(text).values():
        probability = count / len(text)
        entropy -= probability * math.log2(probability)
    return entropy


class MetadataScanner(BaseScanner):
    """Scanner for model documentation files looking for security issues."""

    name = "metadata"
    description = "Scans model documentation files for security issues"
    supported_extensions: ClassVar[list[str]] = [".md", ".markdown", ".rst", ".txt", ".yml", ".yaml"]
    _read_failure = ReadFailure(
        _METADATA_READ_FAILED_REASON, "Metadata File Read", "Unable to load metadata document for analysis: {error!s}"
    )

    @classmethod
    def can_handle(cls, path: str) -> bool:
        name = Path(path).name.lower()
        return name.startswith("readme.") or name in {
            "readme",
            "model_card.md",
            "modelcard.md",
            "model_card",
            "model_card.txt",
            "model-index.yml",
            "model-index.yaml",
        }

    def scan(self, path: str) -> ScanResult:
        """Scan metadata file for security issues."""
        result = self._run_preflight_checks(path, on_unreadable=self._read_failure)
        if not result.success or result.has_errors:
            return result

        self._start_scan_timer()
        p = Path(path)
        file_size = self.get_file_size(path)
        result.metadata["file_size"] = file_size

        try:
            self.current_file_path = path
            self._check_timeout()

            # MetadataScanner only handles text/documentation files
            self._scan_text_metadata(path, result)
            self._check_timeout()

        except TimeoutError as e:
            mark_inconclusive_scan_result(result, _METADATA_TIMEOUT_REASON)
            mark_operational_scan_error(result, _METADATA_TIMEOUT_REASON)
            result.add_check(
                name="Metadata Scan Timeout",
                passed=False,
                message=f"Scan timed out: {e!s}",
                severity=IssueSeverity.INFO,
                location=path,
                details={
                    "timeout_seconds": self.timeout,
                    "analysis_incomplete": True,
                    "scan_outcome_reason": _METADATA_TIMEOUT_REASON,
                },
                why="Metadata scanning exceeded the configured timeout before all checks completed",
            )
        except Exception as e:
            logger.warning(f"Error scanning metadata file {path}: {e}")
            result.add_check(
                name="Metadata Scan Error",
                passed=False,
                message=f"Failed to scan metadata file: {e}",
                severity=IssueSeverity.WARNING,
                location=path,
                details={"error": str(e)},
                why="Failed to process metadata file during scanning",
            )

        result.bytes_scanned = file_size if p.exists() else 0
        result.finish(success=not scan_result_has_inconclusive_outcome(result))
        return result

    def _scan_text_metadata(self, file_path: str, result: ScanResult) -> None:
        """Scan text metadata files (README, model cards) for security issues."""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            self._check_timeout()

            # Check for exposed credentials in text
            self._check_exposed_secrets_in_text(content, file_path, result)
            for url in iter_credential_urls(content):
                self._check_timeout()
                result.add_check(
                    name="Metadata URL Credential Check",
                    passed=False,
                    message="Credential material found in a documentation URL",
                    severity=IssueSeverity.WARNING,
                    location=file_path,
                    details={"url": url},
                )

        except TimeoutError:
            raise
        except (OSError, UnicodeError) as e:
            self._read_failure.record(result, file_path, e)
        except Exception as e:
            result.add_check(
                name="file_error",
                passed=False,
                message=f"Error reading text metadata file: {e}",
                severity=IssueSeverity.WARNING,
                location=file_path,
                details={"error": str(e)},
                why="File access errors may indicate permission issues or tampering",
            )

    def _check_exposed_secrets_in_text(self, content: str, file_path: str, result: ScanResult) -> None:
        for pattern, description in _PROVIDER_PATTERNS + _GENERIC_PATTERNS:
            self._check_timeout()
            check_entropy = (pattern, description) in _GENERIC_PATTERNS
            for match in re.finditer(pattern, content, re.IGNORECASE):
                self._check_timeout()
                matched_text = match.group()
                lowered = matched_text.lower()
                if any(placeholder in lowered for placeholder in _PLACEHOLDERS):
                    continue

                secret = match.group(1) if match.lastindex else matched_text
                if "Bearer" in matched_text and " " in matched_text:
                    secret = matched_text.split(" ", 1)[1].strip()

                details: dict[str, object] = {
                    "pattern_description": description,
                    "match_preview": _REDACTED_SECRET_PREVIEW,
                }
                if check_entropy:
                    entropy = _entropy(secret)
                    if entropy < 4.0 or len(secret) < 16:
                        continue
                    details["entropy"] = round(entropy, 2)
                details["length"] = len(secret)
                result.add_check(
                    name="exposed_secret",
                    passed=False,
                    message=f"Potential exposed secret in text metadata: {description}",
                    severity=IssueSeverity.INFO,
                    location=file_path,
                    details=details,
                    why="Exposed secrets in documentation can lead to unauthorized access",
                )
