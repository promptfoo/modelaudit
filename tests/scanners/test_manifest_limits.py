from pathlib import Path

import pytest

from modelaudit.cache import get_cache_manager, reset_cache_manager
from modelaudit.core import determine_exit_code, scan_model_directory_or_file
from modelaudit.scanners.base import INCONCLUSIVE_SCAN_OUTCOME, CheckStatus, IssueSeverity
from modelaudit.scanners.manifest_scanner import ManifestScanner
from tests.cache_lifecycle import IsolatedCacheManager


@pytest.mark.parametrize(
    ("patterns", "reason"),
    [([], "manifest_read_failed"), (["blocked"], "manifest_blacklist_read_failed")],
)
def test_manifest_growth_after_preflight_exceeds_byte_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, patterns: list[str], reason: str
) -> None:
    path = tmp_path / "config.json"
    payload = '{"model_type":"café"}\r\n'.encode()
    path.write_bytes(payload)
    scanner = ManifestScanner({"max_file_read_size": len(payload), "blacklist_patterns": patterns})
    control = scanner.scan(str(path))
    assert control.success and control.metadata["model_info"]["model_type"] == "café"

    read = scanner._read_manifest_text

    def grow_then_read(filename: str) -> str:
        path.write_bytes(payload + b" ")
        return read(filename)

    monkeypatch.setattr(scanner, "_read_manifest_text", grow_then_read)
    result = scanner.scan(str(path))
    assert not result.success and result.bytes_scanned == 0
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["operational_error_reason"] == reason
    assert "model_info" not in result.metadata
    assert any(
        check.status == CheckStatus.FAILED
        and check.severity == IssueSeverity.INFO
        and f"{len(payload)}-byte read limit" in check.message
        for check in result.checks
    )


def test_manifest_growth_during_read_rejects_valid_prefix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "config.json"
    path.write_bytes(b"{}")
    opened = path.stat()
    path.write_bytes(b"{} " * 256)
    monkeypatch.setattr("os.fstat", lambda _fd: opened)

    with pytest.raises(OSError, match="Manifest size changed during read"):
        ManifestScanner()._read_manifest_text(str(path))


def test_manifest_read_ceiling_applies_without_a_global_file_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "config.json"
    path.write_bytes(b'{"model_type":"bert"}' + b" " * 128)
    monkeypatch.setattr("modelaudit.scanners.manifest_scanner._MAX_MANIFEST_BYTES", 64)
    cache_dir = tmp_path / "cache"
    with IsolatedCacheManager(reset_cache_manager):
        result = scan_model_directory_or_file(
            str(path), max_file_read_size=0, cache_enabled=True, cache_dir=str(cache_dir), min_cache_file_size=0
        )
        assert not result.success and determine_exit_code(result) == 2
        assert result.file_metadata[str(path)]["operational_error_reason"] == "manifest_read_failed"
        assert any("64-byte read limit" in check.message for check in result.checks)
        assert get_cache_manager(str(cache_dir), enabled=True).get_stats()["total_entries"] == 0


def test_manifest_ini_keeps_interpolation_and_checks_resolved_values(tmp_path: Path) -> None:
    path = tmp_path / "model_config.ini"
    content = (
        "[DEFAULT]\nseed=0123456789abcdef\npart=%(SEED)s\n"
        "[network]\nchecksum=%(part)s%(seed)s\nprogress=100%%\n"
        "[override]\nseed=changed\n"
    )
    path.write_text(content, encoding="utf-8")
    scanner = ManifestScanner()
    parsed = scanner._parse_ini_file(content)
    assert parsed["DEFAULT"]["part"] == "%(SEED)s"
    assert parsed["override"]["part"] == "changed"
    assert parsed["network"]["progress"] == "100%"
    result = scanner.scan(str(path))
    assert result.success
    assert any(
        check.name == "Weak Hash Detection"
        and check.status == CheckStatus.FAILED
        and check.details["key"] == "network.checksum"
        and check.details["algorithm"] == "MD5"
        for check in result.checks
    )


@pytest.mark.parametrize(
    ("suffix", "content"),
    [
        ("ini", "[network]\na=" + "x" * 128 + "\nb=%(a)s%(a)s\n"),
        ("cfg", "[network]\na=\nb=" + "%(a)s" * 6 + "\nc=" + "%(b)s" * 6 + "\n"),
        ("config", "[DEFAULT]\na=\nb=\nc=\n" + "".join(f"[s{i}]\n" for i in range(12))),
    ],
)
def test_manifest_ini_budgets_expansion_before_scanning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: str, content: str
) -> None:
    monkeypatch.setattr("modelaudit.scanners.manifest_scanner._MAX_INI_ITEMS", 32)
    monkeypatch.setattr("modelaudit.scanners.manifest_scanner._MAX_MANIFEST_BYTES", 1024)
    path = tmp_path / f"model_config.{suffix}"
    path.write_text(content, encoding="utf-8")
    result = ManifestScanner().scan(str(path))
    assert not result.success and result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "manifest_ini_limit_exceeded" in result.metadata["scan_outcome_reasons"]
    assert any(
        check.name == "INI Manifest Coverage"
        and check.status == CheckStatus.FAILED
        and "size or interpolation limit" in check.message
        for check in result.checks
    )
    cache_dir = tmp_path / "cache"
    with IsolatedCacheManager(reset_cache_manager):
        aggregate = scan_model_directory_or_file(
            str(path), cache_enabled=True, cache_dir=str(cache_dir), min_cache_file_size=0
        )
        assert determine_exit_code(aggregate) == 2
        assert get_cache_manager(str(cache_dir), enabled=True).get_stats()["total_entries"] == 0
    blocked = scan_model_directory_or_file(str(path), blacklist_patterns=["a="], cache_scan_results=False)
    assert determine_exit_code(blocked) == 1
    assert any(issue.rule_code == "S1001" for issue in blocked.issues)


@pytest.mark.parametrize("value", ["bare %", "%(missing)s", "%(x)s"])
def test_manifest_ini_rejects_invalid_or_cyclic_references(tmp_path: Path, value: str) -> None:
    path = tmp_path / "model_config.cfg"
    path.write_text(f"[network]\nx={value}\n", encoding="utf-8")
    result = ManifestScanner().scan(str(path))
    assert not result.success and result.metadata["scan_outcome_reasons"] == ["manifest_parse_failed"]
