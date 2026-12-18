import bz2
import gzip
import hashlib
import lzma
import zlib
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pytest

# Skip if joblib is not available before importing it
pytest.importorskip("joblib")

import joblib

from modelaudit.scanners.joblib_scanner import JoblibScanner
from tests.helpers.file_creators import SystemCommandPayload

_ASSETS_DIR = Path(__file__).resolve().parents[1] / "assets"


def test_compressed_numpy_joblib_reports_original_hashes_at_the_decompression_limit(tmp_path: Path) -> None:
    path = tmp_path / "arrays.joblib"
    joblib.dump([np.arange(5), np.zeros((3, 2))], path, compress=3)
    outer = path.read_bytes()
    inner = zlib.decompress(outer)

    result = JoblibScanner({"max_decompressed_size": len(inner)}).scan(str(path))

    assert result.success is True
    assert result.bytes_scanned == len(inner)
    assert result.metadata["file_hashes"] == {"sha256": hashlib.sha256(outer).hexdigest()}
    (member,) = result.metadata["member_file_hashes"].values()
    assert member["path_segments"] == ["decompressed.pkl"]
    assert member["file_size"] == len(inner)
    assert member["file_hashes"] == {"sha256": hashlib.sha256(inner).hexdigest()}


def test_real_compressed_joblib_reports_malicious_reduce_after_numpy_arrays(tmp_path: Path) -> None:
    path = tmp_path / "arrays.joblib"
    joblib.dump([np.arange(5), np.zeros((3, 2)), SystemCommandPayload("echo owned")], path, compress=3)

    result = JoblibScanner().scan(str(path))

    assert result.success is False
    assert any(
        issue.severity.value == "critical"
        and issue.details.get("associated_global") in {"os.system", "posix.system", "nt.system"}
        for issue in result.issues
    )
    assert "trusted_incomplete_tail" not in result.metadata


def test_joblib_metadata_extraction_ignores_deserialization_opt_in(tmp_path: Path) -> None:
    path = tmp_path / "model.joblib"
    joblib.dump({"a": np.arange(5)}, path, compress=3)

    with patch.object(joblib, "load") as load:
        metadata = JoblibScanner({"allow_metadata_deserialization": True}).extract_metadata(str(path))

    load.assert_not_called()
    assert metadata["deserialization_skipped"] is True
    assert metadata["allow_metadata_deserialization_ignored"] is True
    assert "object_type" not in metadata


@pytest.mark.parametrize(
    ("config", "budget"),
    [
        ({}, 64),
        ({"max_file_read_size": 128}, 128),
        ({"max_file_size": 128}, 128),
        ({"max_file_read_size": 0, "max_decompressed_size": 128}, 128),
        ({"max_file_size": 0}, 64),
        ({"max_file_size": 0, "max_decompressed_size": 128}, 128),
        ({"max_file_size": 0, "max_file_read_size": 32, "max_decompressed_size": 128}, 32),
        ({"max_file_read_size": 128, "max_file_size": 256, "max_decompressed_size": 512}, 128),
        ({"max_file_size": 128, "max_decompressed_size": 256}, 128),
    ],
)
def test_joblib_decompression_respects_the_applicable_file_budget(
    config: dict[str, int], budget: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(JoblibScanner, "default_max_file_read_size", 64)
    scanner = JoblibScanner(config)
    assert scanner._safe_decompress(zlib.compress(b"A" * budget)) == b"A" * budget
    with pytest.raises(ValueError, match="Decompressed size too large"):
        scanner._safe_decompress(zlib.compress(b"A" * (budget + 1)))


@pytest.mark.parametrize("invalid_value", [0, -1, True, 1.5, "1"])
def test_joblib_invalid_decompressed_cap_uses_read_budget(invalid_value: object) -> None:
    scanner = JoblibScanner({"max_file_read_size": 128, "max_decompressed_size": invalid_value})

    assert scanner._safe_decompress(zlib.compress(b"A" * 128)) == b"A" * 128
    with pytest.raises(ValueError, match="Decompressed size too large"):
        scanner._safe_decompress(zlib.compress(b"A" * 129))


@pytest.mark.parametrize(
    "compress",
    [zlib.compress, gzip.compress, bz2.compress, lzma.compress],
    ids=["zlib", "gzip", "bz2", "lzma"],
)
def test_joblib_decompression_cap_is_exact_for_all_supported_codecs(
    compress: Callable[[bytes], bytes],
) -> None:
    scanner = JoblibScanner({"max_decompressed_size": 128, "max_decompression_ratio": 1000.0})

    assert scanner._safe_decompress(compress(b"A" * 128)) == b"A" * 128
    with pytest.raises(ValueError, match=r"Decompressed size too large: 129 bytes \(max: 128\)"):
        scanner._safe_decompress(compress(b"A" * 129))


@pytest.mark.parametrize("derive_from_default", [False, True])
def test_joblib_reads_deferred_decompression_limit(tmp_path: Path, derive_from_default: bool) -> None:
    class Limits(dict[str, object]):
        def get(self, key: str, default: object = None) -> object:
            if key == "max_file_size" and not derive_from_default:
                self.setdefault("max_decompressed_size", 64)
            if key == "max_decompressed_size" and derive_from_default and isinstance(default, int):
                return default // 16
            return super().get(key, default)

    path = tmp_path / "bounded.joblib"
    joblib.dump("x" * 128, path, compress=3)
    result = JoblibScanner(Limits(max_file_read_size=1024)).scan(str(path))
    assert not result.success
    assert result.metadata["operational_error_reason"] == "joblib_wrapper_decode_failed"
    assert any(issue.rule_code == "S902" and "65 bytes (max: 64)" in issue.message for issue in result.issues)


def test_joblib_scanner_fails_before_large_decompression_allocation(tmp_path: Path) -> None:
    path = tmp_path / "oversized.joblib"
    path.write_bytes(zlib.compress(b"A" * 4096))
    result = JoblibScanner({"max_decompressed_size": 128, "max_decompression_ratio": 1000.0}).scan(str(path))

    assert result.success is False
    assert result.metadata["operational_error_reason"] == "joblib_wrapper_decode_failed"
    (failure,) = [issue for issue in result.issues if issue.rule_code == "S902"]
    assert failure.severity.value == "info"
    assert "129 bytes (max: 128)" in failure.message
    (check,) = [c for c in result.checks if c.name == "Compression Bomb Detection"]
    assert check.status.value == "failed" and check.rule_code == "S902"


def test_joblib_scanner_marks_incomplete_pickle_inconclusive_without_dangerous_findings(tmp_path: Path) -> None:
    path = tmp_path / "truncated.joblib"
    path.write_bytes(b"\x80\x04}q\x00")

    result = JoblibScanner().scan(str(path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == "inconclusive"
    assert result.metadata["analysis_incomplete"] is True
    parse_issue = next(
        issue for issue in result.issues if issue.message == "Pickle parsing failed before full scan completion"
    )
    assert parse_issue.severity.value == "info"
    assert parse_issue.details.get("category") == "parse_error"
    assert parse_issue.details.get("failure_reason") == "unknown_opcode_or_format_error"
    assert not any(issue.severity.value in {"warning", "critical"} for issue in result.issues)


def test_joblib_scanner_preserves_pickle_rule_codes_on_embedded_pickle() -> None:
    supply_chain_path = _ASSETS_DIR / "exploits" / "exploit4_supply_chain_attack.pkl"
    decode_chain_path = _ASSETS_DIR / "samples" / "pickles" / "decode_exec_chain.pkl"

    supply_chain_result = JoblibScanner().scan(str(supply_chain_path))
    decode_chain_result = JoblibScanner().scan(str(decode_chain_path))

    assert any(issue.rule_code == "S201" for issue in supply_chain_result.issues)
    assert any(
        issue.rule_code == "S604" and issue.details.get("legacy_rule_aliases") == ["S104"]
        for issue in decode_chain_result.issues
    )


@pytest.mark.parametrize(
    ("method", "reason", "name"),
    [
        ("_safe_decompress", "joblib_decompression_failed", "Joblib Decompression"),
        ("_read_file_safely", "joblib_scan_failed", "Joblib File Scan"),
    ],
)
def test_internal_joblib_errors_keep_phase_and_severity(tmp_path: Path, method: str, reason: str, name: str) -> None:
    path = tmp_path / "weights.joblib"
    path.write_bytes(zlib.compress(b"\x80\x04]."))
    scanner = JoblibScanner()
    with patch.object(scanner, method, side_effect=RuntimeError("scanner failure")):
        result = scanner.scan(str(path))
    assert not result.success and result.metadata["operational_error"]
    assert result.metadata["operational_error_reason"] == reason
    (check,) = [c for c in result.checks if c.name == name]
    assert check.rule_code == "S902"
    assert check.severity and check.severity.value == "critical"
    assert check.details == {"exception": "scanner failure", "exception_type": "RuntimeError"}
