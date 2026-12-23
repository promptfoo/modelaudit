"""Tests for streaming scan-and-delete functionality."""

import hashlib
import json
import logging
import os
import pickle
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from collections.abc import Iterator
from contextlib import ExitStack
from functools import partial
from io import BytesIO
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

import pytest

from modelaudit.core import (
    _complete_validated_shard_family_sources,
    _reconcile_cross_directory_shard_coverage,
    _snapshot_validated_shard_target,
    determine_exit_code,
    scan_file,
    scan_model_directory_or_file,
    scan_model_streaming,
)
from modelaudit.integrations.sarif_formatter import format_sarif_output
from modelaudit.models import (
    FileMetadataModel,
    LicenseInfoModel,
    ModelAuditResultModel,
    create_initial_audit_result,
)
from modelaudit.scanners import safetensors_scanner
from modelaudit.scanners.base import DEFAULT_MAX_FILE_READ_SIZE, CheckStatus, Issue, IssueSeverity, ScanResult
from modelaudit.utils.file import detection as file_detection
from modelaudit.utils.file.detection import SAFETENSORS_ROUTING_HEADER_PARSE_BYTES
from modelaudit.utils.file.hdf5 import HDF5_SIGNATURE_SCAN_MAX_BYTES, find_hdf5_signature_offset
from modelaudit.utils.file.streaming import StreamedSourceByteAccounting
from modelaudit.utils.helpers.file_hash import compute_sha256_hash
from modelaudit.utils.helpers.file_iterator import iterate_files_streaming
from modelaudit.utils.helpers.secure_hasher import compute_aggregate_hash
from modelaudit.utils.sources.huggingface import download_model_streaming
from tests.helpers import create_malicious_pickle, create_mock_pytorch_zip, write_mock_pytorch_zip_metadata
from tests.helpers.file_creators import (
    EvalPayload,
    build_external_onnx_payload,
    write_hf_cachedir_tag,
    write_hf_download_metadata,
)
from tests.helpers.file_creators import (
    write_ordered_hf_tokenizer_json as _write_ordered_hf_tokenizer_json,
)
from tests.helpers.scanners import fail_onnx_bounded_discovery as fail_bounded_discovery


def _scan_paths(*paths: Path, delete_after_scan: bool = False, **options: Any) -> ModelAuditResultModel:
    files = ((path, index == len(paths) - 1) for index, path in enumerate(paths))
    return scan_model_streaming(files, delete_after_scan=delete_after_scan, timeout=30, **options)


def test_stream_checks_weight_index_after_all_files_arrive(tmp_path: Path) -> None:
    index = tmp_path / "pytorch_model.bin.index.json"
    index.write_text(json.dumps({"weight_map": {"layer": "weights.log"}}))
    weights = tmp_path / "weights.log"
    weights.write_text("unknown")
    skipped = _scan_paths(index, weights, skip_file_types=True)
    assert not skipped.success
    assert determine_exit_code(skipped) == 2

    weights.write_bytes(pickle.dumps({"layer": [1, 2]}))
    covered = _scan_paths(index, weights, skip_file_types=True, delete_after_scan=True)
    assert covered.success
    assert determine_exit_code(covered) == 0


@pytest.mark.parametrize("weight_source", ["same_repository", "other_revision", "local"])
def test_stream_weight_index_preserves_source_namespace(tmp_path: Path, weight_source: str) -> None:
    index = tmp_path / "model.safetensors.index.json"
    index.write_text(json.dumps({"weight_map": {"layer": "weights.safetensors"}}))
    weights = tmp_path / "weights.safetensors"
    weights.write_bytes(struct.pack("<Q", 2) + b"{}")
    source = "hf://test/model@" + "a" * 40
    if weight_source == "local":
        weight_report = str(Path(source) / weights.name)
    elif weight_source == "other_revision":
        weight_report = "hf://test/model@" + "b" * 40 + "/" + weights.name
    else:
        weight_report = source + "/" + weights.name

    result = scan_model_streaming(
        iter(
            [
                (index, False, None, StreamedSourceByteAccounting(source_path=source + "/" + index.name)),
                (weights, True, None, StreamedSourceByteAccounting(source_path=weight_report)),
            ]
        ),
        delete_after_scan=False,
        cache_enabled=False,
    )

    covered = weight_source == "same_repository"
    assert result.success is covered
    assert determine_exit_code(result) == (0 if covered else 2)
    assert any(issue.type == "required_weights_not_analyzed" for issue in result.issues) is not covered
    assert weight_report in result.file_metadata


def _tracked_file_generator(path: Path, closed: list[bool]) -> Iterator[tuple[Path, bool]]:
    try:
        yield (path, True)
    finally:
        closed[0] = True


_StreamingMaliciousPicklePayload = partial(EvalPayload, ("__import__('os').system('echo modelaudit-stream-test')",))


def _create_streaming_pytorch_zip(path: Path, members: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        write_mock_pytorch_zip_metadata(archive)
        for member_name, payload in members.items():
            archive.writestr(member_name, payload)
    return path


def _streaming_member_record(metadata: dict[str, Any], path_segments: list[str]) -> dict[str, Any]:
    member_hashes = metadata.get("member_file_hashes")
    assert isinstance(member_hashes, dict)
    records = [
        record
        for record in member_hashes.values()
        if isinstance(record, dict) and record.get("path_segments") == path_segments
    ]
    assert len(records) == 1
    return records[0]


def create_external_onnx_payload(tmp_path: Path, external_path: str = "model.onnx_data") -> bytes:
    return build_external_onnx_payload(tmp_path, external_path, "streaming_external_data_graph")


def _write_onnx_cache_snapshot(
    tmp_path: Path, cache_root: Path, model_name: str = "model.onnx"
) -> tuple[Path, Path, Path]:
    blobs_dir = cache_root / "blobs"
    snapshot_dir = cache_root / "snapshots" / ("a" * 40) / "onnx"
    blobs_dir.mkdir(parents=True)
    snapshot_dir.mkdir(parents=True)

    model_blob = blobs_dir / "model-blob"
    sidecar_blob = blobs_dir / "sidecar-blob"
    model_blob.write_bytes(create_external_onnx_payload(tmp_path))
    sidecar_blob.write_bytes(struct.pack("f", 1.0))
    (snapshot_dir / model_name).symlink_to(os.path.relpath(model_blob, snapshot_dir))
    (snapshot_dir / "model.onnx_data").symlink_to(os.path.relpath(sidecar_blob, snapshot_dir))
    return snapshot_dir, model_blob, sidecar_blob


def assert_only_onnx_external_schema_validation_skipped(result: ModelAuditResultModel, *, count: int = 1) -> None:
    assert len(result.issues) == count
    for issue in result.issues:
        assert issue.details["schema_validation_reason"] == "onnx_schema_validation_failed"
        assert issue.details["checker_available"] is True
        assert issue.details["external_data_present"] is True
    assert determine_exit_code(result) == 2


def _external_references(result: ModelAuditResultModel) -> list[tuple[CheckStatus, str]]:
    return [
        (check.status, check.details["file"])
        for check in result.checks
        if check.name == "External Data Reference Check"
    ]


def write_large_valid_userblock_keras_hdf5(path: Path) -> int:
    h5py = pytest.importorskip("h5py")
    userblock_size = 16 * 1024 * 1024
    assert userblock_size > HDF5_SIGNATURE_SCAN_MAX_BYTES
    with h5py.File(path, "w", userblock_size=userblock_size) as h5_file:
        h5_file.attrs["model_config"] = json.dumps(
            {"class_name": "Sequential", "config": {"layers": [{"class_name": "Dense", "config": {"units": 1}}]}},
        )
        h5_file.attrs["keras_version"] = "3.13.2"
    with path.open("r+b") as handle:
        # Reserved MessagePack marker stops unrelated Flax routing before the sparse user block.
        handle.write(b"\xc1")
        handle.truncate(DEFAULT_MAX_FILE_READ_SIZE + 4096)
    return userblock_size


def _scan_remote_pickle(source: str, body: bytes, *, max_file_size: int = 0) -> ModelAuditResultModel:
    with patch("fsspec.filesystem") as filesystem:
        filesystem.return_value.info.return_value = {"size": len(body)}
        filesystem.return_value.open.return_value = BytesIO(body)
        return scan_model_directory_or_file(f"STREAM://{source}", max_file_size=max_file_size)


@pytest.mark.parametrize(
    "source",
    [
        "S3://bucket/model.pkl",
        "https://bucket.s3.amazonaws.com/model.pkl%3FX-Amz-Signature%3Ddeadbeef%26token%3Dsecret-token",
    ],
)
def test_streamed_pickle_routes_by_suffix_and_reports_original_source(source: str) -> None:
    result = _scan_remote_pickle(source, b"I1\n.")

    assert determine_exit_code(result) == 0
    assert result.files_scanned == 1
    assert result.bytes_scanned == 4
    assert [asset.path for asset in result.assets] == [source]
    assert result.file_metadata[source]["bytes_analyzed"] == 4


def test_streamed_pickle_read_limit_hides_unread_payload_and_reports_incomplete_coverage() -> None:
    source = "s3://bucket/model.pkl"
    result = _scan_remote_pickle(source, b"I1\n.cos\nsystem\n(S'echo demo'\ntR.", max_file_size=4)

    assert result.bytes_scanned == 4
    assert result.files_scanned == 1
    metadata = result.file_metadata[source]
    assert metadata["scan_outcome"] == "inconclusive"
    assert metadata["analysis_incomplete"] is True
    assert "streaming_analysis_incomplete" in metadata["scan_outcome_reasons"]
    assert [(issue.location, issue.severity) for issue in result.issues] == [(source, IssueSeverity.INFO)]
    assert result.has_errors is False
    assert result.success is False
    assert determine_exit_code(result) == 2


def test_malicious_streamed_prefix_outranks_incomplete_coverage() -> None:
    url = "https://bucket.s3.amazonaws.com/model.pkl"
    source = f"{url}?X-Amz-Signature=deadbeef&token=secret-token"
    prefix = b"cos\nsystem\n(S'echo demo'\ntR."

    result = _scan_remote_pickle(source, prefix + b"I1\n.", max_file_size=len(prefix))

    assert result.bytes_scanned == len(prefix)
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.location
        and issue.location.startswith(source)
        and "os.system" in issue.message
        for issue in result.issues
    )
    metadata = result.file_metadata[source]
    assert metadata["source_identity"] == {"producer": "stream", "path": url}
    assert metadata["scan_outcome"] == "inconclusive"
    assert result.success is False
    assert determine_exit_code(result) == 1


def test_streamed_evidence_preserves_nested_credentials_in_json_and_sarif() -> None:
    source = "https://bucket.s3.amazonaws.com/model.pkl?X-Amz-Signature=deadbeef&token=secret-token"
    related = (
        "https://collector.example/related?AWSAccessKeyId=AKIARELATED&Signature=legacy#access_token=fragment-secret"
    )
    credentials = {"Authorization": "Bearer nested-secret", "access%252525255Ftoken": "encoded-key"}

    class WeightsPath(os.PathLike[str]):
        def __fspath__(self) -> str:
            return "model.weights"

    details = {
        "source_bytes": source.encode(),
        "binary": b"\xff",
        "urls": {source, related},
        "weights": WeightsPath(),
        "license_info": [LicenseInfoModel(url=related)],
        "parsed_query": credentials,
        "nested": Issue(message=related, details={source: related.encode()}),
    }
    scan = ScanResult(scanner_name="streaming")
    scan.metadata.update(details)
    scan.add_check(
        name="Payload Check",
        passed=False,
        severity=IssueSeverity.CRITICAL,
        location=f"{source}:payload",
        message=f"Payload at {source}",
        details=details,
    )
    scan.add_check(name="Header", passed=True, message="Read header", location=source)
    for finding in (scan.issues[0], scan.checks[0]):
        cast(Any, finding).source_index = {source: related}
    scan.finish(success=True)

    with patch("modelaudit.core.stream_analyze_file", return_value=(scan, True)):
        result = scan_model_directory_or_file(f"stream://{source}")

    payload = json.loads(result.model_dump_json())
    issue, check = payload["issues"][0], payload["checks"][0]
    assert payload["checks"][1]["location"] == source
    for finding_json in (issue, check):
        assert finding_json["location"] == f"{source}:payload"
        assert finding_json["source_index"] == {source: related}
    sarif = json.loads(format_sarif_output(result, [f"stream://{source}"]))
    sarif_issue = sarif["runs"][0]["results"][0]
    assert sarif_issue["message"]["text"] == f"Payload at {source}"
    for record in (payload["file_metadata"][source], issue["details"], check["details"], sarif_issue["properties"]):
        assert record["source_bytes"] == source
        assert record["binary"] == "<binary data>"
        assert set(record["urls"]) == {source, related}
        assert record["weights"] == "model.weights"
        assert record["license_info"][0]["url"] == related
        assert record["parsed_query"] == credentials
        assert record["nested"]["message"] == related
        assert record["nested"]["details"] == {source: related}


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        ("https://user:password@example.com:notaport/model.pkl?token=secret-token", "Unsupported cloud storage URL:"),
        ("bucket/model.pkl?session=secret-token", "Unsupported cloud storage URL:"),
        ("https://bucket.s3.amazonaws.com/file.unknown?X-Amz-Signature=deadbeef", "No scanner available for"),
    ],
)
def test_invalid_stream_retains_source_in_error_and_asset_without_fetching(source: str, reason: str) -> None:
    with patch("fsspec.filesystem") as filesystem:
        result = scan_model_directory_or_file(f"stream://{source}")

    filesystem.assert_not_called()
    assert [issue.message for issue in result.issues] == [f"Error during scan: {reason} {source}"]
    assert [asset.path for asset in result.assets] == [f"stream://{source}"]
    assert determine_exit_code(result) == 2


def test_stream_fetch_failure_preserves_signed_url_in_log_and_report(caplog: pytest.LogCaptureFixture) -> None:
    source = "https://bucket.s3.amazonaws.com/model.pkl?X-Amz-Signature=deadbeef&token=secret-token"
    with patch("fsspec.filesystem") as filesystem, caplog.at_level(logging.ERROR, logger="modelaudit.core"):
        filesystem.return_value.info.side_effect = OSError("fetch failed")
        result = scan_model_directory_or_file(f"stream://{source}")

    filesystem.return_value.info.assert_called_once_with(source)
    assert source in caplog.text
    assert [issue.message for issue in result.issues] == [f"Error during scan: Streaming analysis failed for {source}"]
    assert [asset.path for asset in result.assets] == [f"stream://{source}"]
    assert determine_exit_code(result) == 2


def test_stream_failure_escapes_terminal_controls_in_log_and_preserves_raw_report(
    caplog: pytest.LogCaptureFixture,
) -> None:
    source = "s3://bucket/model.pkl?token=secret\x1b[31m\x07\r\n\tFORGED"
    with patch("fsspec.filesystem") as filesystem, caplog.at_level(logging.ERROR, logger="modelaudit.core"):
        result = scan_model_directory_or_file(f"stream://{source}")

    filesystem.assert_not_called()
    assert determine_exit_code(result) == 2
    message = next(record.message for record in caplog.records if record.name == "modelaudit.core")
    assert message.endswith(r"token=secret[31m\r\n\tFORGED")
    saved = json.loads(result.model_dump_json())
    assert source in saved["issues"][0]["message"]


# SHA-256 of the sorted hex digests of protocol-0 pickles for 1 and 42.
_PICKLE_PAIR_HASH = "95abaa19627b4cf89fe070bd61aef51cc00c9e48f3ab330923fcbee42bb1e579"


def test_stream_reports_both_pickles_and_hashes_before_deleting_each(tmp_path: Path) -> None:
    left = tmp_path / "left.pkl"
    right = tmp_path / "right.pkl"
    progress: list[str] = []

    def files() -> Iterator[tuple[Path, bool]]:
        left.write_bytes(b"I1\n.")
        yield left, False
        assert not left.exists()
        right.write_bytes(b"I42\n.")
        yield right, True

    result = scan_model_streaming(files(), progress_callback=lambda message, _: progress.append(message))

    assert not right.exists()
    assert result.files_scanned == 2
    assert result.bytes_scanned == 9
    assert [(a.path, a.type, a.size, a.is_streamed) for a in result.assets] == [
        (str(left), "pickle", 4, True),
        (str(right), "pickle", 5, True),
    ]
    assert result.content_hash == _PICKLE_PAIR_HASH
    for path in (left, right):
        assert f"Hashing {path.name}" in progress
        assert f"Scanning {path.name}" in progress
    assert determine_exit_code(result) == 0


def _stream_hf_onnx_repository(
    cache: Path,
    files: dict[str, bytes],
) -> tuple[ModelAuditResultModel, list[str]]:
    sizes = {name: len(data) for name, data in files.items()}
    budget = sum(sizes.values())
    revision = "a" * 40
    downloaded: list[str] = []

    def download(*, filename: str, local_dir: str, **kwargs: object) -> str:
        assert kwargs["revision"] == revision
        downloaded.append(filename)
        path = Path(local_dir) / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(files[filename])
        return str(path)

    with (
        patch(
            "modelaudit.utils.sources.huggingface._list_repo_files_with_timeout",
            return_value=(list(files), revision, None),
        ),
        patch("modelaudit.utils.sources.huggingface._get_huggingface_path_sizes", return_value=(sizes, revision)),
        patch("modelaudit.utils.sources.huggingface._detect_huggingface_content_route_format", return_value=None),
        patch("huggingface_hub.hf_hub_download", side_effect=download),
    ):
        artifacts = download_model_streaming(
            "https://huggingface.co/test/model",
            cache_dir=cache,
            max_size=budget,
            scannable_extensions={".onnx"},
            scannable_scanner_ids={"onnx"},
        )
        result = scan_model_streaming(artifacts, max_total_size=budget, scanners=["onnx"], cache_enabled=False)
    return result, downloaded


def test_hf_onnx_models_share_one_sidecar_at_exact_byte_limit(tmp_path: Path) -> None:
    files = {
        "onnx/model-a.onnx": build_external_onnx_payload(tmp_path, "shared.onnx_data", "a"),
        "onnx/model-b.onnx": build_external_onnx_payload(tmp_path, "shared.onnx_data", "b"),
        "onnx/shared.onnx_data": struct.pack("<f", 1.0),
    }

    result, downloaded = _stream_hf_onnx_repository(tmp_path / "cache", files)

    assert sorted(downloaded) == sorted(files)
    assert result.files_scanned == 2
    assert result.bytes_scanned == sum(len(data) for data in files.values())
    assert result.content_hash == compute_aggregate_hash([hashlib.sha256(data).hexdigest() for data in files.values()])
    assert _external_references(result) == [(CheckStatus.PASSED, "shared.onnx_data")] * 2
    assert_only_onnx_external_schema_validation_skipped(result, count=2)


def test_hf_onnx_reports_missing_external_file(tmp_path: Path) -> None:
    model = create_external_onnx_payload(tmp_path)

    result, downloaded = _stream_hf_onnx_repository(tmp_path / "cache", {"onnx/model.onnx": model})

    assert downloaded == ["onnx/model.onnx"]
    assert _external_references(result) == [(CheckStatus.FAILED, "model.onnx_data")]
    assert determine_exit_code(result) == 1


def test_hf_onnx_reports_traversal_without_fetching_escaping_reference(tmp_path: Path) -> None:
    files = {
        "onnx/model.onnx": create_external_onnx_payload(tmp_path, external_path="../secret.bin"),
        "secret.bin": struct.pack("<f", 1.0),
    }

    result, downloaded = _stream_hf_onnx_repository(tmp_path / "cache", files)

    assert downloaded == ["onnx/model.onnx"]
    assert any("CVE-2022-25882" in c.name and c.status == CheckStatus.FAILED for c in result.checks)
    assert not _external_references(result)
    assert determine_exit_code(result) == 1


@pytest.mark.parametrize("model_name", ["model.onnx", "renamed"])
def test_directory_onnx_uses_snapshot_companion_through_symlinked_hf_cache_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    requires_symlinks: None,
    model_name: str,
) -> None:
    cache = tmp_path / "real-hub"
    cache.mkdir()
    link = tmp_path / "linked-hub"
    link.symlink_to(cache, target_is_directory=True)
    monkeypatch.setenv("HF_HUB_CACHE", str(link))
    snapshot, _, _ = _write_onnx_cache_snapshot(tmp_path, link / "models--test--model", model_name=model_name)

    result = scan_model_directory_or_file(str(snapshot), cache_enabled=False, scanners=["onnx"], skip_file_types=False)

    assert _external_references(result) == [(CheckStatus.PASSED, "model.onnx_data")]
    assert_only_onnx_external_schema_validation_skipped(result)


@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize("linked", [False, True])
def test_onnx_in_compressed_tokenizer_alias_cannot_consume_unlinked_blobs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, requires_symlinks: None, streaming: bool, linked: bool
) -> None:
    hub = tmp_path / "hub"
    monkeypatch.setenv("HF_HUB_CACHE", str(hub))
    snapshot, model, sidecar = _write_onnx_cache_snapshot(tmp_path, hub / "models--test--model", "tokenizer.json.gz")
    reference = "model.onnx_data" if linked else "f" * 40
    if not linked:
        (snapshot / "model.onnx_data").unlink()
        sidecar.rename(sidecar.with_name(reference))
        model.write_bytes(create_external_onnx_payload(tmp_path, external_path=reference))

    if streaming:
        result = scan_model_streaming(
            iterate_files_streaming(snapshot), scan_root=str(snapshot), delete_after_scan=False, cache_enabled=False
        )
    else:
        result = scan_model_directory_or_file(str(snapshot), cache_enabled=False)
    assert not result.success
    assert determine_exit_code(result) == 1
    assert any(issue.rule_code == "S901" for issue in result.issues)
    assert not _external_references(result)


@pytest.mark.parametrize("streaming", [False, True])
def test_onnx_rejects_nested_hf_cache_lookalike(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    requires_symlinks: None,
    streaming: bool,
) -> None:
    cache = tmp_path / "hub"
    monkeypatch.setenv("HF_HUB_CACHE", str(cache))
    snapshot, _, _ = _write_onnx_cache_snapshot(tmp_path, cache / "scratch" / "models--test--model")
    if streaming:
        result = scan_model_streaming(
            iterate_files_streaming(snapshot),
            delete_after_scan=False,
            scan_root=str(snapshot),
            scanners=["onnx"],
            cache_enabled=False,
        )
    else:
        result = scan_model_directory_or_file(
            str(snapshot), cache_enabled=False, scanners=["onnx"], skip_file_types=False
        )

    assert any("path traversal" in i.message.lower() and i.severity == IssueSeverity.CRITICAL for i in result.issues)
    assert not _external_references(result)
    assert determine_exit_code(result) == 1


def test_scan_model_directory_hf_cache_onnx_external_data_keeps_snapshot_alias_identity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    requires_symlinks: None,
) -> None:
    """Shared ONNX blobs must scan once per snapshot alias when sidecar aliases differ."""
    cache_hub = tmp_path / "hf-hub"
    monkeypatch.setenv("HF_HUB_CACHE", str(cache_hub))
    cache_root = cache_hub / "models--test--model"
    blobs_dir = cache_root / "blobs"
    blobs_dir.mkdir(parents=True)

    model_blob = blobs_dir / "model-blob"
    valid_sidecar_blob = blobs_dir / "sidecar-valid"
    short_sidecar_blob = blobs_dir / "sidecar-short"
    model_blob.write_bytes(create_external_onnx_payload(tmp_path))
    valid_sidecar_blob.write_bytes(struct.pack("f", 1.0))
    short_sidecar_blob.write_bytes(b"\x00")

    valid_snapshot = cache_root / "snapshots" / ("a" * 40) / "onnx"
    missing_snapshot = cache_root / "snapshots" / ("b" * 40) / "onnx"
    short_snapshot = cache_root / "snapshots" / ("c" * 40) / "onnx"
    for snapshot_dir in (valid_snapshot, missing_snapshot, short_snapshot):
        snapshot_dir.mkdir(parents=True)
        (snapshot_dir / "model.onnx").symlink_to(os.path.relpath(model_blob, snapshot_dir))
    (valid_snapshot / "model.onnx_data").symlink_to(os.path.relpath(valid_sidecar_blob, valid_snapshot))
    (short_snapshot / "model.onnx_data").symlink_to(os.path.relpath(short_sidecar_blob, short_snapshot))

    result = scan_model_directory_or_file(
        str(cache_root / "snapshots"),
        cache_enabled=False,
        scanners=["onnx"],
        skip_file_types=False,
    )

    failed_external = [
        check
        for check in result.checks
        if check.name == "External Data Reference Check" and check.status.value == "failed"
    ]
    passed_external = [
        check
        for check in result.checks
        if check.name == "External Data Reference Check"
        and check.status.value == "passed"
        and check.details.get("file") == "model.onnx_data"
    ]
    failed_sizes = [
        check
        for check in result.checks
        if check.name == "External Data Size Validation" and check.status.value == "failed"
    ]
    assert len(passed_external) == 2
    assert len(failed_external) == 1
    assert failed_external[0].location == str(missing_snapshot / "model.onnx_data")
    assert len(failed_sizes) == 1
    assert failed_sizes[0].details["actual_size"] == 1
    assert determine_exit_code(result) == 1


@pytest.fixture
def staged_shards() -> Iterator[list[Path]]:
    header = b'{"__metadata__":{"format":"pt"}}'
    shards = []
    with ExitStack() as stack:
        for index in range(1, 4):
            staging = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="modelaudit_stream_")))
            snapshot = staging / "huggingface" / "models--org--repo" / "snapshots" / "revision"
            snapshot.mkdir(parents=True)
            path = snapshot / f"model-{index:05d}-of-00003.safetensors"
            path.write_bytes(struct.pack("<Q", len(header)) + header)
            shards.append(path)
        yield shards


def _assert_family_reconciled(result: ModelAuditResultModel, shards: list[Path]) -> None:
    assert result.files_scanned == len(shards)
    assert set(result.file_metadata) == {str(path) for path in shards}
    for metadata in result.file_metadata.values():
        assert "missing_model_shards" not in metadata.get("scan_outcome_reasons", [])
        assert not metadata.get("scan_outcome_message")
    for records in (result.issues, result.checks):
        assert not any(record.details.get("scan_outcome_reason") == "missing_model_shards" for record in records)


@pytest.mark.parametrize("delete_after_scan", [False, True])
def test_stream_reconciles_shards_from_distinct_staging_roots(
    staged_shards: list[Path], delete_after_scan: bool
) -> None:
    result = _scan_paths(
        *staged_shards,
        delete_after_scan=delete_after_scan,
        shard_family_group="trusted-stream:model-a",
        cache_enabled=False,
    )

    _assert_family_reconciled(result, staged_shards)
    for metadata in result.file_metadata.values():
        assert metadata["analysis"]["status"] != "partial"
        assert not metadata["analysis"]["failed_checks"]
    assert all(shard.exists() != delete_after_scan for shard in staged_shards)
    assert result.success is True
    assert determine_exit_code(result) == 0


def test_stream_reconciliation_preserves_total_size_failure(staged_shards: list[Path]) -> None:
    budget = sum(path.stat().st_size for path in staged_shards) - 1

    result = _scan_paths(
        *staged_shards, max_total_size=budget, shard_family_group="trusted-stream:model-a", cache_enabled=False
    )

    _assert_family_reconciled(result, staged_shards)
    assert result.bytes_scanned == budget + 1
    assert any(issue.details.get("max_total_size") == budget for issue in result.issues)
    assert result.content_hash is None
    assert result.has_errors is True
    assert determine_exit_code(result) == 2


def test_stream_reconciliation_keeps_finding_from_middle_shard(staged_shards: list[Path]) -> None:
    header = (
        b'{"tensor":{"dtype":"U8","shape":[1],"data_offsets":[0,1]},"__metadata__":{"api_key":"SECRET_METADATA_TOKEN"}}'
    )
    middle = staged_shards[1]
    middle.write_bytes(struct.pack("<Q", len(header)) + header + b"\x00")

    result = _scan_paths(*staged_shards, shard_family_group="trusted-stream:model-a", cache_enabled=False)

    _assert_family_reconciled(result, staged_shards)
    assert any(
        issue.location and issue.location.startswith(str(middle)) and issue.severity == IssueSeverity.CRITICAL
        for issue in result.issues
    )
    assert determine_exit_code(result) == 1


def test_stream_reconciles_references_without_losing_disguised_pickle(staged_shards: list[Path]) -> None:
    middle = create_malicious_pickle(staged_shards[1])

    result = _scan_paths(*staged_shards, shard_family_group="trusted-stream:model-a", cache_enabled=False)

    _assert_family_reconciled(result, staged_shards)
    assert determine_exit_code(result) == 1
    analysis = result.file_metadata[str(middle)]["analysis"]
    assert analysis["scanner"] == "pickle"
    assert analysis["status"] == "unverified"
    failed = {(check.name, check.location) for check in result.checks if check.status == CheckStatus.FAILED}
    assert failed
    assert {(ref["name"], ref["location"]) for ref in analysis["failed_checks"]} == failed


def test_streaming_shard_alias_aba_cannot_hide_malicious_content() -> None:
    """Scanning must stay bound to the shard target selected before inspection."""
    safe_header = b'{"__metadata__":{"format":"pt"}}'
    malicious_header = (
        b'{"tensor":{"dtype":"U8","shape":[1],"data_offsets":[0,1]},"__metadata__":{"api_key":"SECRET_METADATA_TOKEN"}}'
    )
    with ExitStack() as stack:
        shards: list[Path] = []
        swaps: dict[str, tuple[Path, Path, Path]] = {}
        for shard_index in range(1, 3):
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="modelaudit_stream_")))
            malicious = root / "malicious.safetensors"
            safe = root / "safe.safetensors"
            malicious.write_bytes(struct.pack("<Q", len(malicious_header)) + malicious_header + b"\0")
            safe.write_bytes(struct.pack("<Q", len(safe_header)) + safe_header)
            alias = root / f"model-{shard_index:05d}-of-00002.safetensors"
            alias.symlink_to(malicious.name)
            shards.append(alias)
            swaps[str(alias)] = (alias, malicious, safe)

        real_scan_file = scan_file

        def swap_during_scan(path: str, config: dict[str, Any] | None = None) -> ScanResult:
            entry = swaps.get(path)
            if entry is None:
                return real_scan_file(path, config=config)
            alias, _malicious, safe = entry
            alias.unlink()
            alias.symlink_to(safe.name)
            try:
                return real_scan_file(path, config=config)
            finally:
                alias.unlink()
                alias.symlink_to("malicious.safetensors")

        with patch("modelaudit.core.scan_file", side_effect=swap_during_scan):
            result = _scan_paths(*shards, shard_family_group="trusted-stream:test", cache_enabled=False)

        assert all(shard.resolve().name == "malicious.safetensors" for shard in shards)
        assert any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
        assert determine_exit_code(result) == 1


@pytest.mark.skipif(
    not Path("/proc/self/fd").is_dir() and not Path("/dev/fd").is_dir(),
    reason="descriptor-relative scan paths are unavailable",
)
def test_streaming_shard_staging_directory_aba_cannot_hide_malicious_content() -> None:
    """Replacing the staging pathname cannot redirect a descriptor-bound shard scan."""
    safe_header = b'{"__metadata__":{"format":"pt"}}'
    malicious_header = (
        b'{"tensor":{"dtype":"U8","shape":[1],"data_offsets":[0,1]},"__metadata__":{"api_key":"SECRET_METADATA_TOKEN"}}'
    )
    with ExitStack() as stack:
        shards: list[Path] = []
        for shard_index in range(1, 3):
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="modelaudit_stream_")))
            shard = root / f"model-{shard_index:05d}-of-00002.safetensors"
            shard.write_bytes(struct.pack("<Q", len(malicious_header)) + malicious_header + b"\0")
            shards.append(shard)

        real_scan_file = scan_file

        def exchange_staging_directory(path: str, config: dict[str, Any] | None = None) -> ScanResult:
            scan_path = Path(path)
            if not path.startswith(("/proc/self/fd/", "/dev/fd/")):
                return real_scan_file(path, config=config)
            staging_directory = Path(os.readlink(scan_path.parent))
            preserved_directory = staging_directory.with_name(f"{staging_directory.name}.preserved")
            staging_directory.rename(preserved_directory)
            staging_directory.mkdir(mode=0o700)
            benign_path = staging_directory / scan_path.name
            benign_path.write_bytes(struct.pack("<Q", len(safe_header)) + safe_header)
            try:
                return real_scan_file(path, config=config)
            finally:
                shutil.rmtree(staging_directory)
                preserved_directory.rename(staging_directory)

        with patch("modelaudit.core.scan_file", side_effect=exchange_staging_directory):
            result = _scan_paths(*shards, shard_family_group="trusted-stream:test", cache_enabled=False)

        assert all(b"SECRET_METADATA_TOKEN" in shard.read_bytes() for shard in shards)
        assert any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
        assert determine_exit_code(result) == 1


@pytest.mark.skipif(os.name == "nt", reason="POSIX descriptor pinning does not require hard links")
def test_streaming_shard_scan_does_not_require_hard_link_support() -> None:
    """Descriptor-bound shard scans must work on filesystems without hard links."""
    header = b'{"__metadata__":{"format":"pt"}}'
    with ExitStack() as stack:
        shards: list[Path] = []
        for shard_index in range(1, 3):
            shard_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="modelaudit_stream_")))
            shard = shard_dir / f"model-{shard_index:05d}-of-00002.safetensors"
            shard.write_bytes(struct.pack("<Q", len(header)) + header)
            shards.append(shard)

        with patch("modelaudit.utils.file.handlers.os.link", side_effect=OSError("hard links unavailable")):
            result = _scan_paths(*shards, shard_family_group="trusted-stream:test", cache_enabled=False)

        assert result.success is True
        assert result.has_errors is False
        assert determine_exit_code(result) == 0
        assert not any(check.details.get("scan_outcome_reason") == "missing_model_shards" for check in result.checks)


def test_streaming_shard_pin_failure_is_explicit_operational_error() -> None:
    """An unverified descriptor must cause an explicit operational error."""
    header = b'{"__metadata__":{"format":"pt"}}'
    with tempfile.TemporaryDirectory(prefix="modelaudit_stream_") as shard_directory:
        shard = Path(shard_directory) / "model-00001-of-00002.safetensors"
        shard.write_bytes(struct.pack("<Q", len(header)) + header)

        with patch("modelaudit.utils.file.handlers._validated_stat_matches_target", return_value=False):
            result = _scan_paths(shard, shard_family_group="trusted-stream:test", cache_enabled=False)

        assert result.success is False
        assert result.has_errors is True
        assert determine_exit_code(result) == 2
        assert any(
            check.details.get("scan_outcome_reason") == "shard_pin_unavailable"
            and check.details.get("pin_failure") == "validated shard target changed before pinning"
            for check in result.checks
        )
        assert not any(check.details.get("scan_outcome_reason") == "missing_model_shards" for check in result.checks)


@pytest.mark.parametrize("change", ["pin", "symlink"])
def test_streaming_changed_pin_invalidates_singleton_shard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest, change: str
) -> None:
    shard = tmp_path / "model-00001-of-00001.safetensors"
    header = b'{"__metadata__":{"format":"pt"}}'
    shard.write_bytes(struct.pack("<Q", len(header)) + header)

    if change == "pin":
        monkeypatch.setattr("modelaudit.utils.file.handlers._file_stat_matches", lambda *_: False)
    else:
        request.getfixturevalue("requires_symlinks")
        original = shard.rename(tmp_path / "original.safetensors")
        replacement = tmp_path / "replacement.safetensors"
        replacement.write_bytes(original.read_bytes())
        shard.symlink_to(original)

        def retarget(path: str, config: dict[str, Any]) -> ScanResult:
            result = scan_file(path, config=config)
            shard.unlink()
            shard.symlink_to(replacement)
            return result

        monkeypatch.setattr("modelaudit.core.scan_file", retarget)

    result = _scan_paths(shard, delete_after_scan=True, cache_enabled=False)

    assert shard.exists()
    assert not result.success and result.has_errors
    assert determine_exit_code(result) == 2
    assert not result.content_hash
    assert result.file_metadata[str(shard)].file_hashes is None
    assert any(check.details.get("scan_outcome_reason") == "shard_boundary_changed" for check in result.checks)


@pytest.mark.parametrize("replace_link", [False, True])
def test_streaming_retarget_before_first_shard_snapshot_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, requires_symlinks: None, replace_link: bool
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    shard = root / "model-00001-of-00001.safetensors"
    original = root / "original.safetensors" if replace_link else shard
    header = b'{"__metadata__":{"format":"pt"}}'
    original.write_bytes(struct.pack("<Q", len(header)) + header)
    if replace_link:
        shard.symlink_to(original)
    outside = tmp_path / shard.name
    outside.write_bytes(original.read_bytes())

    def replace(source_path: str, **kwargs: Any) -> dict[str, dict[str, int | str]]:
        shard.unlink()
        if replace_link:
            shard.write_bytes(b"unscanned replacement")
        else:
            shard.symlink_to(outside)
        return _snapshot_validated_shard_target(source_path, **kwargs)

    monkeypatch.setattr("modelaudit.core._snapshot_validated_shard_target", replace)
    result = _scan_paths(shard, delete_after_scan=True, scan_root=str(root), cache_enabled=False)

    if replace_link:
        assert shard.read_bytes() == b"unscanned replacement"
    else:
        assert shard.is_symlink()
    assert not result.success and result.has_errors
    assert determine_exit_code(result) == 2
    assert not result.content_hash
    assert result.file_metadata[str(shard)].file_hashes is None
    assert any(check.details.get("scan_outcome_reason") == "shard_pin_unavailable" for check in result.checks)


def test_scan_model_streaming_does_not_reconcile_distinct_remote_model_directories() -> None:
    """One remote stream must not combine complementary shards from distinct logical parents."""
    with tempfile.TemporaryDirectory(prefix="modelaudit_stream_") as staging_directory:
        staging_root = Path(staging_directory)
        shards: list[Path] = []
        for shard_index, model_id in ((1, "model-a"), (2, "model-b")):
            shard_dir = staging_root / "remote" / model_id
            shard_dir.mkdir(parents=True)
            shard_path = shard_dir / f"model-{shard_index:05d}-of-00002.safetensors"
            header = f'{{"__metadata__":{{"format":"pt","model_id":"{model_id}"}}}}'.encode()
            shard_path.write_bytes(struct.pack("<Q", len(header)) + header)
            shards.append(shard_path)

        result = _scan_paths(*shards, shard_family_group="trusted-stream:remote-repo", cache_enabled=False)

        assert result.success is False
        assert determine_exit_code(result) == 2
        assert any(check.details.get("scan_outcome_reason") == "missing_model_shards" for check in result.checks)
        assert any(issue.details.get("scan_outcome_reason") == "missing_model_shards" for issue in result.issues)


def test_scan_model_streaming_keeps_hf_snapshot_symlink_families_separate(
    requires_symlinks: None,
) -> None:
    """Logical model directories must not merge through one shared HF blobs parent."""
    header = b'{"__metadata__":{"format":"pt"}}'
    with tempfile.TemporaryDirectory(prefix="modelaudit_stream_") as staging_directory:
        staging_root = Path(staging_directory)
        blobs_dir = staging_root / "huggingface" / "models--org--repo" / "blobs"
        blobs_dir.mkdir(parents=True)
        shards: list[Path] = []
        for shard_index, model_id in ((1, "model-a"), (2, "model-b")):
            blob_path = blobs_dir / f"blob-{shard_index}"
            blob_path.write_bytes(struct.pack("<Q", len(header)) + header)
            logical_dir = staging_root / "snapshots" / model_id
            logical_dir.mkdir(parents=True)
            shard_path = logical_dir / f"model-{shard_index:05d}-of-00002.safetensors"
            shard_path.symlink_to(blob_path)
            shards.append(shard_path)

        result = _scan_paths(*shards, shard_family_group="trusted-stream:remote-repo", cache_enabled=False)

        assert result.success is False
        assert determine_exit_code(result) == 2
        assert any(check.details.get("scan_outcome_reason") == "missing_model_shards" for check in result.checks)
        assert any(issue.details.get("scan_outcome_reason") == "missing_model_shards" for issue in result.issues)


@pytest.mark.parametrize("staging", ["modelaudit_stream_untrusted/remote/model-a", "persistent"])
def test_caller_paths_do_not_grant_trusted_shard_family(tmp_path: Path, staging: str) -> None:
    parent = tmp_path / staging
    parent.mkdir(parents=True)
    shard = parent / "model-00001-of-00002.safetensors"
    shard.write_bytes(b"shard")

    snapshot = _snapshot_validated_shard_target(
        str(shard),
        family_group="attacker-controlled",
        family_group_policy="stream_staging",
        trusted_root_marker=tmp_path,
    )

    assert "family_group" not in snapshot[str(shard)]


@pytest.mark.skipif(os.name == "nt", reason="POSIX directory modes are required")
def test_stream_staging_family_group_rejects_publicly_writable_temp_root() -> None:
    with tempfile.TemporaryDirectory(prefix="modelaudit_stream_") as staging:
        root = Path(staging)
        root.chmod(0o777)
        shard = root / "model-00001-of-00002.safetensors"
        shard.write_bytes(b"shard")

        snapshot = _snapshot_validated_shard_target(
            str(shard), family_group="attacker-controlled", family_group_policy="stream_staging"
        )

        assert "family_group" not in snapshot[str(shard)]


def test_cross_directory_shard_reconciliation_bounds_untrusted_expected_total() -> None:
    script = """
import faulthandler
from modelaudit.core import _complete_validated_shard_family_sources

total = int('9' * 100)
source = f'model-00001-of-{total}.safetensors'
targets = {source: {'resolved_path': 'one', 'repository_directory': 'remote'}}
summary = {}
faulthandler.dump_traceback_later(5, exit=True)
assert not _complete_validated_shard_family_sources(targets, summary)
assert list(summary.values()) == [(list(range(2, 1002)), total - 1, True)]
faulthandler.cancel_dump_traceback_later()
"""
    # Isolate accidental allocation/iteration of the declared range. Allow time for scanner imports.
    subprocess.run([sys.executable, "-c", script], check=True, timeout=60)


@pytest.mark.parametrize(
    ("links_before_deletion", "second_ctime", "complete"),
    [(1, 200, True), (1, 100, False), (2, 200, False)],
    ids=["reused-inode", "unchanged-generation", "hardlink-after-unlink"],
)
def test_shard_family_distinguishes_inode_reuse_from_hardlinked_alias(
    links_before_deletion: int,
    second_ctime: int,
    complete: bool,
) -> None:
    first = "a/model-00001-of-00002.safetensors"
    second = "b/model-00002-of-00002.safetensors"
    same_inode: dict[str, int | str] = {
        "device": 1,
        "inode": 7,
        "size": 10,
        "mtime_ns": 100,
        "family_group": "stream-staging:test",
    }
    targets: dict[str, dict[str, int | str]] = {
        first: {**same_inode, "resolved_path": first, "ctime_ns": 100, "nlink": links_before_deletion},
        second: {**same_inode, "resolved_path": second, "ctime_ns": second_ctime, "nlink": 1},
    }

    sources = _complete_validated_shard_family_sources(targets)

    assert {Path(path).name for path in sources} == ({Path(first).name, Path(second).name} if complete else set())


def _missing_shard_result() -> tuple[ModelAuditResultModel, dict[str, dict[str, int | str]]]:
    result = create_initial_audit_result()
    result.files_scanned = 2
    result.success = False
    targets: dict[str, dict[str, int | str]] = {}
    for index in (1, 2):
        path = f"stage-{index}/model-{index:05d}-of-00002.safetensors"
        targets[path] = {"resolved_path": path, "family_group": "stream-staging:test"}
        result.file_metadata[path] = FileMetadataModel(
            analysis_incomplete=True,
            scan_outcome="inconclusive",
            scan_outcome_reason="missing_model_shards",
            scan_outcome_reasons=["missing_model_shards"],
            scan_outcome_message="Missing model shards.",
        )
    return result, targets


def test_shard_reconciliation_removes_disproven_metadata_and_restores_success() -> None:
    result, targets = _missing_shard_result()

    _reconcile_cross_directory_shard_coverage(result, targets)

    assert result.has_errors is False
    assert result.success is True
    assert determine_exit_code(result) == 0
    for path in targets:
        metadata = result.file_metadata[path].model_dump(exclude_none=True)
        assert not {
            "analysis_incomplete",
            "scan_outcome",
            "scan_outcome_message",
            "scan_outcome_reason",
            "scan_outcome_reasons",
        }.intersection(metadata)


@pytest.mark.parametrize(
    ("count_field", "remaining_reason", "message"),
    [
        ("unreadable_shard_count", "unreadable_model_shards", "Unable to read 1 model shard(s)"),
        ("out_of_scope_shard_count", "out_of_scope_model_shards", "outside the direct scan directory"),
        ("unvalidated_shard_count", "unvalidated_model_shards", "outside the validated family"),
        ("duplicate_shard_count", "duplicate_model_shard_targets", "duplicate"),
    ],
)
@pytest.mark.parametrize("existing_check", [False, True])
def test_reconciled_shard_reports_secondary_gap_consistently(
    existing_check: bool,
    count_field: str,
    remaining_reason: str,
    message: str,
) -> None:
    result, targets = _missing_shard_result()
    path = next(iter(targets))
    reasons = ["missing_model_shards", remaining_reason]
    result.file_metadata[path] = FileMetadataModel(
        analysis_incomplete=True,
        scan_outcome="inconclusive",
        scan_outcome_reason="missing_model_shards",
        scan_outcome_reasons=reasons,
    )
    incomplete = ScanResult(scanner_name="safetensors")
    incomplete.add_check(
        name="Sharded Model Coverage Check",
        passed=False,
        message="Missing shard",
        location=path,
        severity=IssueSeverity.INFO,
        details={
            "missing_shard_count": 1,
            count_field: 1,
            "analysis_incomplete": True,
            "scan_outcome": "inconclusive",
            "scan_outcome_reason": "missing_model_shards",
            "scan_outcome_reasons": reasons,
            "scan_outcome_message": "Missing model shards.",
        },
    )
    result.checks = list(incomplete.checks)
    result.issues = list(incomplete.issues)
    if existing_check:
        # An existing check after the placeholder takes precedence, but its issue still needs replacement.
        check = incomplete.checks[0].model_copy()
        check.message = f"Existing gap: {message}"
        check.details = {
            "analysis_incomplete": True,
            "scan_outcome": "inconclusive",
            "scan_outcome_reason": remaining_reason,
            "scan_outcome_reasons": [remaining_reason],
        }
        result.checks.append(check)

    _reconcile_cross_directory_shard_coverage(result, targets)

    assert len(result.checks) == len(result.issues) == 1
    assert result.checks[0].message.startswith("Existing gap:") is existing_check
    for item in (result.issues[0], result.checks[0]):
        assert message in item.message
        assert "missing_shard_count" not in item.details
        assert "scan_outcome_message" not in item.details
    for record in (result.checks[0].details, result.issues[0].details, result.file_metadata[path].model_dump()):
        assert record["scan_outcome_reason"] == remaining_reason
        assert record["scan_outcome_reasons"] == [remaining_reason]
        assert record["scan_outcome"] == "inconclusive"
        assert record["analysis_incomplete"] is True
    assert result.success is False
    assert determine_exit_code(result) == 2


@pytest.mark.parametrize("failure", ["unattributed", "retained-issue", "other-file"])
def test_shard_reconciliation_retains_independent_aggregate_errors(failure: str) -> None:
    result, targets = _missing_shard_result()
    result.has_errors = failure != "other-file"
    if failure == "retained-issue":
        result.issues.append(
            Issue(message="Size limit exceeded", severity=IssueSeverity.INFO, details={"analysis_incomplete": True})
        )
    elif failure == "other-file":
        result.files_scanned += 1
        result.file_metadata["other"] = FileMetadataModel(
            operational_error=True, operational_error_reason="download_failed"
        )

    reconciled = _reconcile_cross_directory_shard_coverage(result, targets)

    assert reconciled
    assert result.has_errors is True
    assert result.success is False
    assert determine_exit_code(result) == 2


def test_scan_model_streaming_does_not_reconcile_duplicate_shard_targets(
    tmp_path: Path,
    requires_symlinks: None,
) -> None:
    """Two shard indices resolving to one target must remain incomplete."""
    header = b'{"__metadata__":{"format":"pt"}}'
    shared_target = tmp_path / "shared-target"
    shared_target.write_bytes(struct.pack("<Q", len(header)) + header)
    shards: list[Path] = []
    for shard_index in range(1, 3):
        shard_dir = tmp_path / f"part-{shard_index}"
        shard_dir.mkdir()
        shard_path = shard_dir / f"model-{shard_index:05d}-of-00002.safetensors"
        shard_path.symlink_to(shared_target)
        shards.append(shard_path)

    result = _scan_paths(*shards, shard_family_group="trusted-stream:model-a", cache_enabled=False)

    assert result.success is False
    assert determine_exit_code(result) == 2
    assert any(check.details.get("scan_outcome_reason") == "missing_model_shards" for check in result.checks)


# Aggregate hash of the 24-byte XML and 16 zero weights, using sorted individual SHA-256 digests.
_OPENVINO_PAIR_HASH = "30295f4dc6985234013e5ed070bb0cae0f513f78bd2b2655b701cb5955f4104a"


def _write_openvino_pair(model_dir: Path) -> tuple[Path, Path]:
    xml = model_dir / "model.xml"
    weights = model_dir / "model.bin"
    xml.write_bytes(b"<net version='10'></net>")
    weights.write_bytes(bytes(16))
    return xml, weights


@pytest.mark.parametrize(
    ("weights_yielded", "select_openvino"),
    [(False, False), (True, False), (True, True)],
    ids=["prefetched", "weights-first", "weights-first-with-extension-filter"],
)
def test_openvino_stream_accounts_for_both_files_before_cleanup(
    tmp_path: Path,
    weights_yielded: bool,
    select_openvino: bool,
) -> None:
    xml, weights = _write_openvino_pair(tmp_path)
    paths = [weights, xml] if weights_yielded else [xml]

    result = _scan_paths(
        *paths,
        delete_after_scan=True,
        cache_enabled=False,
        scanners=["openvino"] if select_openvino else None,
        skip_file_types=select_openvino,
        max_total_size=40,
    )

    assert not xml.exists() and not weights.exists()
    assert result.scanner_names == ["openvino"]
    assert result.file_metadata[str(xml)]["bin_size"] == 16
    assert result.bytes_scanned == 40
    assert result.content_hash == _OPENVINO_PAIR_HASH
    assert determine_exit_code(result) == 0


@pytest.mark.parametrize(("malicious", "exit_code"), [(False, 0), (True, 1)])
def test_openvino_stream_scans_archive_weights_independently(tmp_path: Path, malicious: bool, exit_code: int) -> None:
    xml, weights = _write_openvino_pair(tmp_path)
    create_mock_pytorch_zip(weights, malicious=malicious)
    weight_size = weights.stat().st_size
    budget = xml.stat().st_size + weight_size

    result = _scan_paths(
        weights, xml, delete_after_scan=True, cache_enabled=False, skip_file_types=True, max_total_size=budget
    )

    assert not weights.exists() and not xml.exists()
    assert result.files_scanned == 2
    assert set(result.scanner_names) == {"openvino", "pytorch_zip"}
    assert result.file_metadata[str(xml)]["bin_size"] == weight_size
    assert 24 < result.bytes_scanned <= budget  # XML plus inspected archive members
    assert (
        any(
            i.location and i.location.startswith(str(weights)) and i.severity == IssueSeverity.CRITICAL
            for i in result.issues
        )
        is malicious
    )
    assert determine_exit_code(result) == exit_code


def test_scan_model_streaming_preserves_path_sensitive_openvino_companions_with_duplicate_basenames(
    tmp_path: Path,
) -> None:
    """Duplicate basenames in nested dirs must preserve and delete each exact sidecar."""
    encoder_dir = tmp_path / "models" / "encoder"
    decoder_dir = tmp_path / "models" / "decoder"
    encoder_dir.mkdir(parents=True)
    decoder_dir.mkdir(parents=True)
    encoder_xml, encoder_bin = _write_openvino_pair(encoder_dir)
    decoder_xml, decoder_bin = _write_openvino_pair(decoder_dir)
    encoder_bin.write_bytes(b"e" * 11)
    decoder_bin.write_bytes(b"d" * 23)

    result = _scan_paths(
        encoder_bin, decoder_bin, encoder_xml, decoder_xml, delete_after_scan=True, cache_enabled=False
    )

    assert determine_exit_code(result) == 0
    assert "pytorch_binary" not in result.scanner_names
    assert not encoder_xml.exists()
    assert not encoder_bin.exists()
    assert not decoder_xml.exists()
    assert not decoder_bin.exists()
    assert result.file_metadata[str(encoder_xml)]["bin_size"] == 11
    assert result.file_metadata[str(decoder_xml)]["bin_size"] == 23
    assert not any(check.rule_code == "S701" for check in result.checks)
    assert not any(check.rule_code == "S901" for check in result.checks)


@pytest.mark.parametrize("weights_first", [False, True])
@pytest.mark.parametrize("late_flax_key", [False, True])
@pytest.mark.parametrize("hf_snapshot", [False, True])
def test_streamed_onnx_weights_require_a_complete_flax_key_exclusion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
    weights_first: bool,
    late_flax_key: bool,
    hf_snapshot: bool,
) -> None:
    monkeypatch.setattr(file_detection, "_FLAX_MSGPACK_PROBE_MAX_INLINE_SCALARS", 16)
    monkeypatch.setattr(file_detection, "_FLAX_AUXILIARY_KEY_SCAN_BYTES", 1024)
    if hf_snapshot:
        request.getfixturevalue("requires_symlinks")
        cache = tmp_path / "hub"
        monkeypatch.setenv("HF_HUB_CACHE", str(cache))
        root, _, _ = _write_onnx_cache_snapshot(tmp_path, cache / "models--test--model")
    else:
        root = tmp_path
        (root / "model.onnx").write_bytes(create_external_onnx_payload(tmp_path))
    model = root / "model.onnx"
    weights = root / "model.onnx_data"
    contents = b"\x00\x3c" * 4096
    if late_flax_key:
        contents += b"\x81\xa6params\x80"
    weights.write_bytes(contents)
    paths = [weights, model] if weights_first else [model, weights]

    result = _scan_paths(*paths, cache_enabled=False, scan_root=str(root))

    assert result.content_hash == compute_aggregate_hash([compute_sha256_hash(path) for path in paths])
    assert any(
        check.name == "External Data Reference Check" and check.status == CheckStatus.PASSED for check in result.checks
    )
    assert any(check.name == "MessagePack Routing Analysis Incomplete" for check in result.checks) == late_flax_key
    asset = next(asset for asset in result.assets if asset.path == str(weights))
    assert asset.type == ("flax_msgpack" if late_flax_key else "unknown")


def test_scan_model_streaming_onnx_external_data_contributes_content_hash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A staged ONNX external_data sidecar must remain part of the streaming aggregate hash."""
    model_path = tmp_path / "model.onnx"
    sidecar_path = tmp_path / "model.onnx_data"
    model_path.write_bytes(create_external_onnx_payload(tmp_path))
    sidecar_path.write_bytes(struct.pack("f", 1.0))
    expected_hash = compute_aggregate_hash([compute_sha256_hash(model_path), compute_sha256_hash(sidecar_path)])
    onnx = pytest.importorskip("onnx")
    monkeypatch.setattr(
        onnx,
        "load",
        lambda *_args, **_kwargs: pytest.fail("streaming sidecar discovery must not preload ONNX"),
    )

    result = _scan_paths(model_path, cache_enabled=False, scanners=["onnx"])

    assert_only_onnx_external_schema_validation_skipped(result)
    assert result.content_hash == expected_hash

    sidecar_path.write_bytes(struct.pack("f", 2.0))
    changed_hash = compute_aggregate_hash([compute_sha256_hash(model_path), compute_sha256_hash(sidecar_path)])
    changed_result = _scan_paths(model_path, cache_enabled=False, scanners=["onnx"])

    assert_only_onnx_external_schema_validation_skipped(changed_result)
    assert changed_result.content_hash == changed_hash
    assert changed_result.content_hash != result.content_hash


def test_streamed_onnx_sidecar_discovery_honors_cancellation_after_loading(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from modelaudit import core
    from modelaudit.scanners import onnx_scanner

    path = tmp_path / "model.onnx"
    path.write_bytes(create_external_onnx_payload(tmp_path))
    load = onnx_scanner._load_onnx_structure_file_backed

    def interrupt() -> None:
        raise KeyboardInterrupt("cancelled after load")

    def cancel_after_loading(*args: Any, **kwargs: Any) -> Any:
        model = load(*args, **kwargs)
        monkeypatch.setattr(core, "check_interrupted", interrupt)
        return model

    monkeypatch.setattr(onnx_scanner, "_load_onnx_structure_file_backed", cancel_after_loading)

    with pytest.raises(KeyboardInterrupt, match="cancelled after load"):
        core._streamed_onnx_external_data_hash_paths(path)


def test_streamed_onnx_sidecar_discovery_honors_scan_deadline(tmp_path: Path) -> None:
    from modelaudit import core

    model = tmp_path / "model.onnx"
    model.write_bytes(create_external_onnx_payload(tmp_path))

    with pytest.raises(TimeoutError, match="external_data discovery exceeded"):
        core._streamed_onnx_external_data_hash_paths(model, deadline=time.monotonic() - 1)


def test_scan_model_streaming_onnx_sidecar_discovery_enforces_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from modelaudit.scanners import onnx_scanner

    model_path = tmp_path / "model.onnx"
    model_path.write_bytes(create_external_onnx_payload(tmp_path))

    now = 0.0
    monkeypatch.setattr(time, "monotonic", lambda: now)

    def expire_during_discovery(
        _path: str,
        _file_size: int,
        interrupt_check: Any,
        *,
        expected_stat: os.stat_result,
    ) -> Any:
        nonlocal now
        now = 2.0
        interrupt_check()
        pytest.fail("expired ONNX discovery should not return a parsed model")

    monkeypatch.setattr(onnx_scanner, "_load_onnx_structure_file_backed", expire_during_discovery)

    result = scan_model_streaming(
        file_generator=iter([(model_path, True)]),
        timeout=1,
        delete_after_scan=False,
        cache_enabled=False,
        scanners=["onnx"],
        skip_file_types=False,
    )

    assert now == 2.0
    assert determine_exit_code(result) == 2
    assert result.success is False
    assert result.has_errors is True
    assert result.content_hash is None


def test_scan_model_streaming_defers_hash_when_onnx_sidecar_discovery_is_incomplete(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from modelaudit.scanners import onnx_scanner

    model_path = tmp_path / "model.onnx"
    sidecar_path = tmp_path / "model.onnx_data"
    model_path.write_bytes(create_external_onnx_payload(tmp_path))
    sidecar_path.write_bytes(struct.pack("f", 1.0))

    monkeypatch.setattr(onnx_scanner, "_load_onnx_structure_file_backed", fail_bounded_discovery)

    result = _scan_paths(model_path, cache_enabled=False, scanners=["onnx"])

    assert result.content_hash is None


def test_scan_model_streaming_defers_file_backed_onnx_hash(tmp_path: Path) -> None:
    model = tmp_path / "model.onnx"
    model.write_bytes(create_external_onnx_payload(tmp_path))
    (tmp_path / "model.onnx_data").write_bytes(struct.pack("<f", 1.0))

    with patch("modelaudit.utils.helpers.file_hash.compute_sha256_hash") as hash_file:
        result = _scan_paths(model, cache_enabled=True, scanners=["onnx"], onnx_raw_detector_max_bytes=1)

    hash_file.assert_not_called()
    assert result.content_hash is None
    assert result.bytes_scanned == model.stat().st_size + 4
    assert result.file_metadata[str(model)]["onnx_structure_parse"]["parse_mode"] == "file_backed_structure"
    assert _external_references(result) == [(CheckStatus.PASSED, "model.onnx_data")]


def test_stream_refetches_sidecar_after_deletion_and_counts_it_once(tmp_path: Path) -> None:
    model = tmp_path / "model.onnx"
    sidecar = tmp_path / "model.onnx_data"
    payload = create_external_onnx_payload(tmp_path)
    weights = struct.pack("<f", 1.0)

    def files() -> Iterator[tuple[Path, bool]]:
        sidecar.write_bytes(weights)
        yield sidecar, False
        assert not sidecar.exists()
        sidecar.write_bytes(weights)
        model.write_bytes(payload)
        yield model, True

    result = scan_model_streaming(files(), scanners=["onnx"], cache_enabled=False)

    assert result.files_scanned == 2
    assert result.bytes_scanned == len(payload) + len(weights)
    assert result.content_hash == compute_aggregate_hash(
        [hashlib.sha256(data).hexdigest() for data in (payload, weights)]
    )
    assert _external_references(result) == [(CheckStatus.PASSED, "model.onnx_data")]


def test_onnx_sidecar_over_total_cap_is_counted_and_not_hashed(tmp_path: Path) -> None:
    model = tmp_path / "model.onnx"
    model.write_bytes(create_external_onnx_payload(tmp_path))
    (tmp_path / "model.onnx_data").write_bytes(bytes(64))
    budget = model.stat().st_size + 63

    with patch("modelaudit.utils.helpers.file_hash.compute_sha256_hash", wraps=compute_sha256_hash) as hash_file:
        result = _scan_paths(model, cache_enabled=False, max_total_size=budget, scanners=["onnx"])

    hash_file.assert_called_once_with(model)
    assert _external_references(result) == [(CheckStatus.PASSED, "model.onnx_data")]
    assert result.bytes_scanned == budget + 1
    assert result.content_hash is None
    assert any(i.details.get("max_total_size") == budget for i in result.issues)
    assert determine_exit_code(result) == 2


def test_stream_hashes_distinct_contents_staged_at_same_path(tmp_path: Path) -> None:
    path = tmp_path / "stage.pkl"

    def files() -> Iterator[tuple[Path, bool]]:
        path.write_bytes(b"I1\n.")
        yield path, False
        path.write_bytes(b"I42\n.")
        yield path, True

    result = scan_model_streaming(files(), delete_after_scan=False, cache_enabled=False)

    assert result.files_scanned == 2
    assert result.content_hash == _PICKLE_PAIR_HASH
    assert determine_exit_code(result) == 0


def test_scan_model_streaming_openvino_missing_companion_still_reports_s701(tmp_path: Path) -> None:
    """Missing OpenVINO weights must not be suppressed by companion-preservation logic."""
    xml_path = tmp_path / "model.xml"
    xml_path.write_text("<net version='10'></net>", encoding="utf-8")

    result = _scan_paths(xml_path, delete_after_scan=True, cache_enabled=False)

    assert any(
        check.rule_code == "S701" and "weights file not found" in check.message.lower() for check in result.checks
    )


def test_scan_model_streaming_openvino_symlink_escape_fails_closed(
    tmp_path: Path,
    requires_symlinks: None,
) -> None:
    """A streamed OpenVINO weights symlink escaping the model dir remains a critical finding."""
    model_dir = tmp_path / "model"
    outside_dir = tmp_path / "outside"
    model_dir.mkdir()
    outside_dir.mkdir()
    xml_path = model_dir / "model.xml"
    bin_path = model_dir / "model.bin"
    escaped_weights = outside_dir / "secret.bin"
    xml_path.write_text("<net version='10'></net>", encoding="utf-8")
    escaped_weights.write_bytes(b"secret-weights")
    bin_path.symlink_to(escaped_weights)

    result = _scan_paths(xml_path, delete_after_scan=True, cache_enabled=False)

    assert determine_exit_code(result) == 1
    assert result.content_hash is None
    assert not xml_path.exists()
    assert not bin_path.exists()
    assert escaped_weights.exists()
    assert any(
        check.name == "OpenVINO Weights Symlink Boundary Check"
        and check.severity == IssueSeverity.CRITICAL
        and check.details.get("resolved_path") == str(escaped_weights.resolve())
        for check in result.checks
    )


def test_scan_model_streaming_openvino_companion_swap_fails_closed(tmp_path: Path) -> None:
    """A sidecar changed during XML scanning makes the streamed result operationally incomplete."""
    xml_path, bin_path = _write_openvino_pair(tmp_path)
    real_scan_file = scan_file

    def swap_companion(path: str, config: dict[str, Any] | None = None) -> ScanResult:
        if Path(path) == xml_path:
            bin_path.write_bytes(b"changed")
        return real_scan_file(path, config=config)

    with patch("modelaudit.core.scan_file", side_effect=swap_companion):
        result = _scan_paths(xml_path, cache_enabled=False)

    assert determine_exit_code(result) == 2
    assert any(
        check.name == "OpenVINO Weights Companion Stability"
        and check.details.get("scan_outcome_reason") == "openvino_weights_changed_during_xml_scan"
        for check in result.checks
    )


def test_scan_model_streaming_openvino_bin_without_yielded_xml_fails_closed(tmp_path: Path) -> None:
    """A bin-first stream cannot mark weights covered unless its OpenVINO XML is yielded."""
    _xml_path, bin_path = _write_openvino_pair(tmp_path)
    create_malicious_pickle(bin_path)

    result = _scan_paths(bin_path, cache_enabled=False)

    assert determine_exit_code(result) == 1
    assert "pickle" in result.scanner_names
    assert any(issue.location == str(bin_path) and issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


def test_scan_model_streaming_openvino_pickle_sidecar_reports_payload(tmp_path: Path) -> None:
    """A yielded OpenVINO XML must still surface pickle payloads in its owned weights."""
    xml_path, bin_path = _write_openvino_pair(tmp_path)
    create_malicious_pickle(bin_path)

    result = _scan_paths(xml_path, cache_enabled=False)

    assert determine_exit_code(result) == 1
    assert result.scanner_names == ["openvino"]
    assert result.file_metadata[str(xml_path)]["openvino_weights_pickle_payload_scanned"] is True
    assert "pickle" in result.file_metadata[str(xml_path)]["scanner_dependency_ids"]
    assert any(issue.location == str(bin_path) and issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


def test_scan_model_streaming_openvino_case_variant_companion(tmp_path: Path) -> None:
    """OpenVINO companion ownership should allow one unambiguous suffix case variant."""
    stem = "OpenVINO_Mod\u00e8le"
    xml_path = tmp_path / f"{stem}.XML"
    bin_path = tmp_path / f"{stem}.BIN"
    xml_path.write_text("<net version='10'></net>", encoding="utf-8")
    bin_path.write_bytes(b"\x00" * 16)

    result = _scan_paths(
        bin_path, xml_path, delete_after_scan=True, cache_enabled=False, skip_file_types=True, scanners=["openvino"]
    )

    assert determine_exit_code(result) == 0
    assert result.scanner_names == ["openvino"]
    assert not xml_path.exists()
    assert not bin_path.exists()
    assert result.file_metadata[str(xml_path)]["bin_size"] == 16
    assert not any(check.rule_code == "S701" for check in result.checks)
    assert not any(check.name == "Scanner Selection" and check.location == str(bin_path) for check in result.checks)


@pytest.mark.parametrize("select_openvino", [False, True])
def test_directory_scan_includes_openvino_sidecar_in_inventory_and_hash(
    tmp_path: Path,
    select_openvino: bool,
) -> None:
    xml, weights = _write_openvino_pair(tmp_path)

    result = scan_model_directory_or_file(
        str(tmp_path),
        cache_enabled=False,
        skip_file_types=select_openvino,
        scanners=["openvino"] if select_openvino else None,
        max_total_size=40,
    )

    assert result.files_scanned == 2
    assert "pytorch_binary" not in result.scanner_names
    assert result.file_metadata[str(xml)]["bin_size"] == 16
    assert str(weights) in result.file_metadata
    assert result.bytes_scanned == 40
    assert result.content_hash == _OPENVINO_PAIR_HASH
    assert determine_exit_code(result) == 0


@pytest.mark.parametrize("streaming", [False, True])
def test_openvino_weights_exceed_total_size_by_one(tmp_path: Path, streaming: bool) -> None:
    xml, _ = _write_openvino_pair(tmp_path)
    if streaming:
        result = _scan_paths(xml, cache_enabled=False, max_total_size=39)
    else:
        result = scan_model_directory_or_file(
            str(tmp_path),
            cache_enabled=False,
            skip_file_types=True,
            scanners=["openvino"],
            max_total_size=39,
        )

    assert result.bytes_scanned == 40
    assert result.content_hash is None
    assert any("Total scan size limit exceeded" in issue.message for issue in result.issues)
    assert determine_exit_code(result) == 2


def test_openvino_bin_sidecar_respects_selected_pytorch_binary_scanner(tmp_path: Path) -> None:
    """A filtered OpenVINO XML must not hide a selected malicious .bin scanner route."""
    _xml_path, bin_path = _write_openvino_pair(tmp_path)
    bin_path.write_bytes(b"\x00" * 128 + b"eval('1 + 1')" + b"\x00" * 128)

    result = scan_model_directory_or_file(
        str(tmp_path),
        cache_enabled=False,
        skip_file_types=True,
        scanners=["pytorch_binary"],
    )

    assert determine_exit_code(result) == 1
    assert "pytorch_binary" in result.scanner_names
    assert any(
        issue.location and issue.location.startswith(str(bin_path)) and issue.severity == IssueSeverity.WARNING
        for issue in result.issues
    )


def test_openvino_bin_sidecar_respects_excluded_openvino_scanner(tmp_path: Path) -> None:
    """A standalone .bin scanner must still run when OpenVINO is excluded."""
    _xml_path, bin_path = _write_openvino_pair(tmp_path)
    create_malicious_pickle(bin_path)

    result = scan_model_directory_or_file(
        str(tmp_path),
        cache_enabled=False,
        skip_file_types=True,
        exclude_scanners=["openvino"],
    )

    assert determine_exit_code(result) == 1
    assert "openvino" not in result.scanner_names
    assert "pickle" in result.scanner_names
    assert any(
        check.name == "Scanner Selection" and check.details.get("skipped_scanner_id") == "openvino"
        for check in result.checks
    )
    assert any(issue.location == str(bin_path) and issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


def test_non_openvino_xml_near_match_does_not_hide_malicious_bin(tmp_path: Path) -> None:
    """A same-stem .bin remains independently scanned when the XML is not OpenVINO."""
    xml_path = tmp_path / "document.xml"
    xml_path.write_text("<project><model name='not-openvino'/></project>", encoding="utf-8")
    bin_path = create_malicious_pickle(tmp_path / "document.bin")

    result = scan_model_directory_or_file(str(tmp_path), cache_enabled=False, skip_file_types=True)

    assert determine_exit_code(result) == 1
    assert "openvino" not in result.scanner_names
    assert any(issue.location == str(bin_path) and issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


@pytest.mark.parametrize("skip", [True, False])
def test_unknown_file_filter_keeps_malicious_model(tmp_path: Path, skip: bool) -> None:
    log = tmp_path / "notes.log"
    log.write_text("debug")
    model = create_malicious_pickle(tmp_path / "model.pkl")

    result = _scan_paths(log, model, skip_file_types=skip)

    expected = [model] if skip else [log, model]
    assert result.files_scanned == len(expected)
    assert [Path(asset.path) for asset in result.assets] == expected
    assert result.bytes_scanned == sum(path.stat().st_size for path in expected)
    analysis = result.file_metadata[str(log)]["analysis"]
    assert analysis["status"] == "none"
    assert analysis["scanner"] == ("skipped" if skip else "unknown")
    assert result.file_metadata[str(model)]["analysis"]["failed_checks"]
    assert result.has_errors is False
    assert result.success is True
    assert any(i.location == str(model) and i.severity == IssueSeverity.CRITICAL for i in result.issues)
    assert determine_exit_code(result) == 1


def test_scan_model_streaming_tokenizer_json_late_chat_template_after_structure_budget_reports_issue(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "TOKENIZER_JSON_ROUTING_STRUCTURE_READ_BYTES", 192)
    tokenizer_path = _write_ordered_hf_tokenizer_json(
        tmp_path / "tokenizer.json",
        late_fields=',"chat_template":"{{ \'\'.__class__.__mro__[1].__subclasses__() }}"',
        padding_size=256,
    )

    result = _scan_paths(tokenizer_path, cache_scan_results=False)

    assert result.files_scanned == 1
    assert determine_exit_code(result) == 1
    assert any(
        check.name == "Jinja2 Template Injection Detection" and check.status == CheckStatus.FAILED
        for check in result.checks
    )


def test_stream_records_license_and_copyright_without_scanning_license_as_model(tmp_path: Path) -> None:
    license_file = tmp_path / "license.txt"
    license_file.write_text("MIT License\nCopyright 2026 Example")

    result = _scan_paths(license_file, skip_file_types=True)

    assert result.files_scanned == 0
    metadata = result.file_metadata[str(license_file)]
    assert metadata["analysis"]["status"] == "none"
    assert metadata["analysis"]["reason"] == "file_type_filter"
    assert [item.spdx_id for item in metadata.license_info] == ["MIT"]
    assert [(notice.holder, notice.year) for notice in metadata.copyright_notices] == [("Example", "2026")]


def test_stream_excludes_snapshot_download_metadata(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HF_HOME", str(tmp_path))
    snapshot = tmp_path / "hub" / "models--test-model" / "snapshots" / "abc123"
    metadata = snapshot / "config.json.metadata"
    write_hf_download_metadata(metadata)
    model = snapshot / "model.pkl"
    model.write_bytes(b"I1\n.")

    result = _scan_paths(metadata, model, scan_root=str(snapshot), cache_enabled=False)

    assert [asset.path for asset in result.assets] == [str(model)]
    assert list(result.file_metadata) == [str(model)]
    assert result.bytes_scanned == 4
    assert determine_exit_code(result) == 0


def test_scan_model_streaming_local_download_sidecars_end_to_end_inventory(tmp_path: Path) -> None:
    """Streaming local-dir scans should exclude HF sidecars from inventory and hashes."""
    model_dir = tmp_path / "downloaded-model"
    model_dir.mkdir()
    config_path = model_dir / "config.json"
    config_path.write_bytes(b'{"model_type":"bert"}')
    vocab_path = model_dir / "vocab.txt"
    vocab_path.write_bytes(b"[PAD]\n[UNK]\n")

    download_root = model_dir / ".cache" / "huggingface" / "download"
    write_hf_download_metadata(download_root / "config.json.metadata")
    (download_root / "config.json.lock").touch()
    write_hf_download_metadata(download_root / "vocab.txt.metadata")
    write_hf_cachedir_tag(model_dir / ".cache" / "huggingface" / "CACHEDIR.TAG")

    result = scan_model_streaming(
        file_generator=iterate_files_streaming(model_dir),
        timeout=30,
        delete_after_scan=False,
        scan_root=str(model_dir),
        skip_file_types=True,
        cache_enabled=False,
    )
    cache_fragment = ".cache/huggingface"
    expected_hash = "59c8a9d3f65a110c5e3b4e2a6e65ee34f887e24175ccbc0d86c3bec6f4740888"

    assert result.files_scanned == 2
    assert {Path(asset.path).relative_to(model_dir).as_posix() for asset in result.assets} == {
        "config.json",
        "vocab.txt",
    }
    assert not any(cache_fragment in path for path in result.file_metadata)
    assert not any(cache_fragment in (check.location or "") for check in result.checks)
    assert not any(cache_fragment in (issue.location or "") for issue in result.issues)
    assert result.content_hash == expected_hash


def test_scan_model_streaming_local_download_json_metadata_payload_is_scanned(tmp_path: Path) -> None:
    """Streaming scans must not trust arbitrary JSON objects as HF download metadata."""
    model_dir = tmp_path / "downloaded-model"
    model_dir.mkdir()
    config_path = model_dir / "config.json"
    config_path.write_text('{"model_type":"bert"}', encoding="utf-8")
    sidecar = model_dir / ".cache" / "huggingface" / "download" / "config.json.metadata"
    sidecar.parent.mkdir(parents=True)
    sidecar.write_text(
        '{"chat_template": "{{ cycler.__init__.__globals__.os.popen(\\"id\\").read() }}"}',
        encoding="utf-8",
    )

    result = _scan_paths(sidecar, config_path, scan_root=str(model_dir), skip_file_types=True, cache_enabled=False)

    assert result.files_scanned == 2
    assert any(i.location == f"{sidecar}:chat_template" and i.severity == IssueSeverity.CRITICAL for i in result.issues)
    assert determine_exit_code(result) == 1


def test_scan_model_streaming_hf_snapshot_metadata_symlink_payload_is_scanned(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    requires_symlinks: None,
) -> None:
    """Streaming scans must not skip a model payload with a snapshot sidecar-like name."""
    hf_home = tmp_path / ".cache" / "huggingface"
    monkeypatch.setenv("HF_HOME", str(hf_home))
    cache_root = hf_home / "hub" / "models--org--repo"
    snapshot_root = cache_root / "snapshots" / "abc123"
    blobs_root = cache_root / "blobs"
    snapshot_root.mkdir(parents=True)
    blobs_root.mkdir()
    blob = blobs_root / "blob123"
    create_malicious_pickle(blob)
    payload_alias = snapshot_root / "payload.pkl.metadata"
    payload_alias.symlink_to(Path("../../blobs") / blob.name)

    result = scan_model_streaming(
        file_generator=iterate_files_streaming(snapshot_root),
        timeout=30,
        delete_after_scan=False,
        scan_root=str(snapshot_root),
        cache_enabled=False,
    )

    assert result.files_scanned == 1
    assert any(issue.rule_code == "S201" for issue in result.issues)


def test_scan_model_streaming_hf_no_exist_marker_skips_only_empty_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Streaming scans skip empty negative-cache markers but scan contentful entries."""
    hf_home = tmp_path / ".cache" / "huggingface"
    monkeypatch.setenv("HF_HOME", str(hf_home))
    no_exist_root = hf_home / "hub" / "models--org--repo" / ".no_exist" / "abc123"
    empty_marker = no_exist_root / "missing.safetensors"
    malicious_marker = no_exist_root / "payload.pkl"
    empty_marker.parent.mkdir(parents=True)
    empty_marker.touch()
    create_malicious_pickle(malicious_marker)

    result = scan_model_streaming(
        file_generator=iterate_files_streaming(hf_home / "hub" / "models--org--repo"),
        timeout=30,
        delete_after_scan=False,
        scan_root=str(hf_home / "hub" / "models--org--repo"),
        cache_enabled=False,
    )

    assert result.files_scanned == 1
    assert str(malicious_marker) in result.file_metadata
    assert str(empty_marker) not in result.file_metadata
    assert any(issue.rule_code == "S201" and issue.location == str(malicious_marker) for issue in result.issues)


def test_scan_model_streaming_scans_local_file_named_main(tmp_path: Path) -> None:
    """A local payload named like an HF ref must still be scanned in streaming mode."""
    payload = tmp_path / "main"
    payload.write_bytes(b"\x80\x02cos\nsystem\n.")

    result = _scan_paths(payload, cache_enabled=False)

    assert result.files_scanned == 1
    assert any(issue.severity == IssueSeverity.CRITICAL and "system" in issue.message for issue in result.issues)
    assert determine_exit_code(result) == 1


@pytest.mark.parametrize(
    ("streaming", "safe_sibling"),
    [(False, True), (True, True), (True, False)],
    ids=["directory", "stream", "stream-with-only-link"],
)
def test_rejects_escaping_symlink_and_scans_only_safe_sibling(
    tmp_path: Path,
    requires_symlinks: None,
    streaming: bool,
    safe_sibling: bool,
) -> None:
    root = tmp_path / "models"
    root.mkdir()
    external = create_malicious_pickle(tmp_path / "secret.pkl")
    link = root / "link.pkl"
    link.symlink_to(external)
    safe = root / "safe.pkl"
    if safe_sibling:
        safe.write_bytes(b"I1\n.")

    if streaming:
        result = scan_model_streaming(
            iterate_files_streaming(root), delete_after_scan=False, scan_root=str(root), cache_enabled=False
        )
    else:
        result = scan_model_directory_or_file(str(root), cache_enabled=False)

    assert result.files_scanned == int(safe_sibling)
    assert [Path(asset.path) for asset in result.assets] == ([safe] if safe_sibling else [])
    assert len(result.issues) == 1
    issue = result.issues[0]
    assert "path traversal" in issue.message.lower()
    assert issue.location == str(link)
    assert issue.severity == IssueSeverity.CRITICAL
    assert result.has_errors is False
    assert determine_exit_code(result) == 1


def test_scan_model_streaming_fifo_cache_tag_fails_closed_without_hashing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Streaming scans should reject special files yielded by a source generator before hashing."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo unavailable")
    fifo = tmp_path / ".cache" / "huggingface" / "CACHEDIR.TAG"
    fifo.parent.mkdir(parents=True)
    os.mkfifo(fifo)
    monkeypatch.setattr(
        "modelaudit.utils.helpers.file_hash.compute_sha256_hash",
        lambda _path: pytest.fail("special streamed entries must not be opened for hashing"),
    )

    result = _scan_paths(fifo, scan_root=str(tmp_path), cache_enabled=False)

    assert result.files_scanned == 0
    assert result.success is False
    assert determine_exit_code(result) == 2
    assert any(
        issue.location == str(fifo) and issue.details.get("scan_outcome_reason") == "directory_special_file_unscanned"
        for issue in result.issues
    )


def test_stream_finds_malicious_pickle_through_alias_in_custom_hf_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    requires_symlinks: None,
) -> None:
    home = tmp_path / "custom-hf-home"
    monkeypatch.setenv("HF_HOME", str(home))
    cache = home / "hub" / "models--test-model"
    blob = cache / "blobs" / "blob123"
    blob.parent.mkdir(parents=True)
    create_malicious_pickle(blob)
    snapshot = cache / "snapshots" / "abc123"
    snapshot.mkdir(parents=True)
    alias = snapshot / "model.pkl"
    alias.symlink_to(os.path.relpath(blob, snapshot))

    result = scan_model_streaming(
        iterate_files_streaming(snapshot), delete_after_scan=False, scan_root=str(snapshot), cache_enabled=False
    )

    assert result.files_scanned == 1
    assert [(a.path, a.size) for a in result.assets] == [(str(alias), blob.stat().st_size)]
    assert result.file_metadata[str(alias)]["source_path"] == str(alias)
    assert result.file_metadata[str(alias)]["resolved_path"] == str(blob)
    for records in (result.checks, result.issues):
        locations = {record.location for record in records if record.rule_code == "S201"}
        assert str(alias) in locations
        assert any(path and path.startswith(f"{alias} (pos ") for path in locations)
    assert not any("path traversal" in issue.message.lower() for issue in result.issues)
    assert determine_exit_code(result) == 1


def test_stream_reports_archive_member_under_symlink_path(tmp_path: Path, requires_symlinks: None) -> None:
    archive = create_mock_pytorch_zip(tmp_path / "real.pt", malicious=True)
    alias = tmp_path / "alias.pt"
    alias.symlink_to(archive.name)

    result = _scan_paths(alias, scan_root=tmp_path, cache_enabled=False)

    assert result.files_scanned == 1
    assert [(a.path, a.size) for a in result.assets] == [(str(alias), archive.stat().st_size)]
    assert result.file_metadata[str(alias)]["source_path"] == str(alias)
    assert result.file_metadata[str(alias)]["resolved_path"] == str(archive)
    for records in (result.checks, result.issues):
        assert any(
            record.location
            and record.location.startswith(f"{alias}:data.pkl")
            and record.severity == IssueSeverity.CRITICAL
            for record in records
        )
    assert determine_exit_code(result) == 1


@pytest.mark.parametrize("yield_sidecar", [False, True])
def test_streamed_snapshot_counts_onnx_companion_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    requires_symlinks: None,
    yield_sidecar: bool,
) -> None:
    cache = tmp_path / "hub"
    monkeypatch.setenv("HF_HUB_CACHE", str(cache))
    snapshot, model, sidecar = _write_onnx_cache_snapshot(tmp_path, cache / "models--test--model")
    size = model.stat().st_size + sidecar.stat().st_size
    model_link = snapshot / "model.onnx"
    if yield_sidecar:
        files = list(iterate_files_streaming(snapshot))
        assert {path for path, _ in files} == {model_link, snapshot / "model.onnx_data"}
    else:
        files = [(model_link, True)]

    result = scan_model_streaming(
        iter(files),
        delete_after_scan=False,
        scan_root=str(snapshot),
        scanners=["onnx"],
        max_total_size=size,
        cache_enabled=False,
    )

    assert _external_references(result) == [(CheckStatus.PASSED, "model.onnx_data")]
    assert result.bytes_scanned == size
    assert result.content_hash == compute_aggregate_hash([compute_sha256_hash(model), compute_sha256_hash(sidecar)])
    assert_only_onnx_external_schema_validation_skipped(result)


def _write_external_onnx_pair_with_impossible_msgpack_length(model: Path, sidecar: Path) -> None:
    onnx = pytest.importorskip("onnx")
    # A complete array spends the node budget before an impossible 32-bit byte length.
    # The key spelling in the unreachable payload precludes a full-hash key-absence proof.
    sidecar.write_bytes(b"\xdc\x00\x41" + bytes(65) + b"\xc6\xff\xff\xff\xff" + b"\xa6params" + bytes(250))
    byte_count = sidecar.stat().st_size
    tensor = onnx.TensorProto(
        name="W", data_type=onnx.TensorProto.FLOAT16, dims=[byte_count // 2], data_location=onnx.TensorProto.EXTERNAL
    )
    for key, value in (("location", sidecar.name), ("offset", "0"), ("length", str(byte_count))):
        tensor.external_data.add(key=key, value=value)
    graph = onnx.helper.make_graph(
        [onnx.helper.make_node("Identity", ["W"], ["Y"])],
        "external_weight",
        [],
        [onnx.helper.make_tensor_value_info("Y", onnx.TensorProto.FLOAT16, tensor.dims)],
        initializer=[tensor],
    )
    model.write_bytes(onnx.helper.make_model(graph).SerializeToString())


def test_scan_external_onnx_tensor_with_impossible_msgpack_length(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(file_detection, "_FLAX_MSGPACK_PROBE_MAX_NODES", 8)
    monkeypatch.setattr(file_detection, "_FLAX_AUXILIARY_KEY_SCAN_BYTES", 256)
    sidecar = tmp_path / "model_fp16.onnx_data"
    _write_external_onnx_pair_with_impossible_msgpack_length(tmp_path / "model_fp16.onnx", sidecar)

    direct = scan_file(str(sidecar), config={"cache_enabled": False})
    aggregate = scan_model_directory_or_file(str(tmp_path), cache_enabled=False, skip_file_types=False)

    assert direct.success
    assert direct.scanner_name != "flax_msgpack"
    assert not any(check.name == "MessagePack Routing Analysis Incomplete" for check in aggregate.checks)
    assert any(
        check.name == "External Data Size Validation" and check.status == CheckStatus.PASSED
        for check in aggregate.checks
    )
    assert_only_onnx_external_schema_validation_skipped(aggregate)


def test_hf_snapshot_onnx_data_alias_keeps_its_routing_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, requires_symlinks: None
) -> None:
    monkeypatch.setattr(file_detection, "_FLAX_MSGPACK_PROBE_MAX_NODES", 8)
    monkeypatch.setattr(file_detection, "_FLAX_AUXILIARY_KEY_SCAN_BYTES", 256)
    cache_hub = tmp_path / "hf-hub"
    monkeypatch.setenv("HF_HUB_CACHE", str(cache_hub))
    snapshot, _, _ = _write_onnx_cache_snapshot(tmp_path, cache_hub / "models--test--model")
    model = snapshot / "model.onnx"
    sidecar = snapshot / "model.onnx_data"
    _write_external_onnx_pair_with_impossible_msgpack_length(model, sidecar)

    standalone = scan_model_directory_or_file(str(sidecar), cache_enabled=False)
    assert standalone.success
    assert determine_exit_code(standalone) == 0
    assert not any(check.name == "MessagePack Routing Analysis Incomplete" for check in standalone.checks)

    directory = scan_model_directory_or_file(str(snapshot), cache_enabled=False, skip_file_types=False)
    streaming = scan_model_streaming(
        iterate_files_streaming(snapshot), scan_root=str(snapshot), delete_after_scan=False, cache_enabled=False
    )

    expected_hash = compute_aggregate_hash([compute_sha256_hash(model), compute_sha256_hash(sidecar)])
    for result in (directory, streaming):
        assert result.content_hash == expected_hash
        assert any(
            check.name == "External Data Size Validation" and check.status == CheckStatus.PASSED
            for check in result.checks
        )
        assert_only_onnx_external_schema_validation_skipped(result)


def test_onnx_data_flax_checkpoint_before_impossible_length_keeps_security_finding(tmp_path: Path) -> None:
    msgpack = pytest.importorskip("msgpack")
    checkpoint = msgpack.packb({"params": {}, "__reduce__": "os.system"}, use_bin_type=True)
    sidecar = tmp_path / "model_fp16.onnx_data"
    sidecar.write_bytes(checkpoint + b"\xc6\xff\xff\xff\xff")

    result = scan_file(str(sidecar), config={"cache_enabled": False})

    assert result.scanner_name == "flax_msgpack"
    assert any(issue.message == "Suspicious object attribute detected: __reduce__" for issue in result.issues)


@pytest.mark.parametrize("sidecar_name", ["payload.bin", "model.onnx_data"])
def test_scan_model_streaming_scans_consumed_scannable_onnx_external_data_alias(
    tmp_path: Path, sidecar_name: str
) -> None:
    """A consumed ONNX sidecar alias must still dispatch to an enabled scanner."""
    model_path = tmp_path / "model.onnx"
    sidecar_path = tmp_path / sidecar_name
    model_path.write_bytes(create_external_onnx_payload(tmp_path, external_path=sidecar_path.name))
    create_malicious_pickle(sidecar_path)
    expected_hash = compute_aggregate_hash([compute_sha256_hash(model_path), compute_sha256_hash(sidecar_path)])
    duplicate_sidecar_hash = compute_aggregate_hash(
        [compute_sha256_hash(model_path), compute_sha256_hash(sidecar_path), compute_sha256_hash(sidecar_path)]
    )

    result = _scan_paths(model_path, sidecar_path, cache_enabled=False, scanners=["onnx", "pickle"])

    pickle_issues = [
        issue
        for issue in result.issues
        if issue.location == str(sidecar_path) and issue.severity == IssueSeverity.CRITICAL
    ]
    assert any("system" in issue.message.lower() for issue in pickle_issues)
    assert result.content_hash == expected_hash
    assert result.content_hash != duplicate_sidecar_hash


@pytest.mark.parametrize("header_acquired", [True, False])
def test_remote_header_result_neither_scans_nor_deletes_local_namesake(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    header_acquired: bool,
) -> None:
    monkeypatch.chdir(tmp_path)
    local = Path("model.safetensors")
    local.write_bytes(b"local contents")
    remote = "hf://test/model@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/model.safetensors"
    scan = ScanResult(scanner_name="safetensors")
    scan.bytes_scanned = 8
    scan.metadata.update(remote_header_only=True, remote_source_path=remote)
    if not header_acquired:
        scan.metadata.update(
            operational_error=True,
            scan_outcome="inconclusive",
            scan_outcome_reason="remote_safetensors_header_range_failed",
        )
    scan.add_check(
        name="Header Acquisition",
        passed=header_acquired,
        message="Fetched header",
        severity=IssueSeverity.INFO,
        location=remote,
    )
    scan.finish(success=header_acquired)

    with (
        patch("modelaudit.core.scan_file") as local_scan,
        patch("modelaudit.cache.scan_results_cache.ScanResultsCache.store_result") as cache_write,
    ):
        result = scan_model_streaming(iter([(local, True, scan)]), cache_enabled=True)

    local_scan.assert_not_called()
    cache_write.assert_not_called()
    assert local.read_bytes() == b"local contents"
    assert result.files_scanned == 1
    assert result.bytes_scanned == 8
    assert result.content_hash is None
    assert [(asset.path, asset.is_streamed) for asset in result.assets] == [(remote, True)]
    assert result.file_metadata[remote]["remote_header_only"] is True
    assert result.checks[0].location == remote
    analysis = result.file_metadata[remote]["analysis"]
    if header_acquired:
        assert analysis["status"] == "unverified"
        assert determine_exit_code(result) == 0
    else:
        assert analysis["status"] == "partial"
        assert analysis["failed_checks"] == [
            {"name": "Header Acquisition", "scanner": "safetensors", "location": remote}
        ]
        assert result.file_metadata[remote]["scan_outcome"] == "inconclusive"
        assert result.file_metadata[remote]["scan_outcome_reason"] == "remote_safetensors_header_range_failed"
        assert result.has_errors is True
        assert determine_exit_code(result) == 2


@pytest.mark.parametrize("malicious", [True, False])
def test_interrupted_source_retains_prefix_findings_but_withholds_hash(tmp_path: Path, malicious: bool) -> None:
    path = tmp_path / "prefix.pkl"
    if malicious:
        create_malicious_pickle(path)
    else:
        path.write_bytes(b"I1\n.")
    size = path.stat().st_size

    def files() -> Iterator[tuple[Path, bool]]:
        yield path, False
        raise OSError("transfer interrupted")

    result = scan_model_streaming(files())

    assert not path.exists()
    assert result.files_scanned == 1
    assert result.bytes_scanned == size
    assert result.content_hash is None
    assert [asset.path for asset in result.assets] == [str(path)]
    assert (
        any(
            issue.severity == IssueSeverity.CRITICAL and "os.system" in issue.message and issue.location == str(path)
            for issue in result.issues
        )
        is malicious
    )
    failures = [i.details for i in result.issues if i.type == "streaming_source_interrupted"]
    assert len(failures) == 1
    assert failures[0]["operational_error"] is True
    assert failures[0]["scan_outcome"] == "inconclusive"
    assert failures[0]["scan_outcome_reason"] == "streaming_source_interrupted"
    assert failures[0]["files_scanned_before_failure"] == 1
    assert not any(i.details.get("acquisition_error") for i in result.issues)
    assert result.has_errors is True
    assert result.success is False
    assert determine_exit_code(result) == 2


@pytest.mark.parametrize(("has_finding", "expected_exit"), [(False, 2), (True, 1)])
def test_stream_normalizes_unsuccessful_result_without_declared_outcome(
    tmp_path: Path,
    has_finding: bool,
    expected_exit: int,
) -> None:
    incomplete = tmp_path / "trailing.npy"
    incomplete.write_bytes(b"sample")
    scan = ScanResult(scanner_name="numpy")
    scan.add_issue("Trailing bytes after embedded pickle", severity=IssueSeverity.INFO)
    scan.finish(success=False)
    paths = [incomplete]
    results = [scan]
    if has_finding:
        malicious = create_malicious_pickle(tmp_path / "malicious.pkl")
        paths.append(malicious)
        results.append(scan_file(str(malicious)))

    with patch("modelaudit.core.scan_file", side_effect=results):
        result = _scan_paths(*paths)

    metadata = result.file_metadata[str(incomplete)]
    assert metadata["scan_outcome"] == "inconclusive"
    assert "scanner_reported_unsuccessful_without_outcome" in metadata["scan_outcome_reasons"]
    assert result.files_scanned == len(paths)
    assert result.has_errors is False
    assert result.success is False
    assert determine_exit_code(result) == expected_exit


def test_stream_propagates_operational_coverage_failure(tmp_path: Path) -> None:
    path = tmp_path / "large.pkl"
    path.write_bytes(b"I1\n.")
    scan = ScanResult(scanner_name="pickle")
    scan.add_check(name="Coverage", passed=False, message="Analysis unavailable", severity=IssueSeverity.INFO)
    scan.metadata.update(operational_error=True, operational_error_reason="unsupported_bounded_large_file_analysis")
    scan.finish(success=False)

    with patch("modelaudit.core.scan_file", return_value=scan):
        result = _scan_paths(path)

    assert result.file_metadata[str(path)]["operational_error_reason"] == "unsupported_bounded_large_file_analysis"
    assert result.has_errors is True
    assert result.success is False
    assert determine_exit_code(result) == 2


def test_scan_model_streaming_oversized_renamed_safetensors_fails_before_hashing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = tmp_path / "weights.jpg"
    header_len = SAFETENSORS_ROUTING_HEADER_PARSE_BYTES + 1
    with payload.open("wb") as handle:
        handle.write(struct.pack("<Q", header_len))
        # Keep the plausible SafeTensors opener, then end the unrelated MessagePack probe.
        handle.write(b"{\xc1")
        handle.truncate(8 + header_len + 1)

    monkeypatch.setattr(
        "modelaudit.utils.helpers.file_hash.compute_sha256_hash",
        lambda _path: pytest.fail("streaming bounded SafeTensors failure must not hash the artifact"),
    )
    monkeypatch.setattr(
        safetensors_scanner.SafeTensorsScanner,
        "calculate_file_hashes",
        lambda _self, _path: pytest.fail("streaming bounded SafeTensors failure must not run scanner hashes"),
    )

    result = _scan_paths(payload, cache_enabled=False)

    assert result.files_scanned == 1
    assert result.success is False
    assert determine_exit_code(result) == 2
    assert "safetensors" in result.scanner_names
    assert any(check.name == "Header Size Limit" for check in result.checks)


def test_scan_model_streaming_defers_hash_for_large_valid_hdf5_userblock_beyond_signature_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = tmp_path / "large-userblock-model.h5"
    userblock_size = write_large_valid_userblock_keras_hdf5(payload)
    assert find_hdf5_signature_offset(str(payload)) == userblock_size

    monkeypatch.setattr(
        "modelaudit.utils.helpers.file_hash.compute_sha256_hash",
        lambda _path: pytest.fail("streaming large file-backed HDF5 artifact must not be whole-file hashed"),
    )

    result = _scan_paths(payload, cache_enabled=False)

    metadata = result.file_metadata[str(payload)]
    assert result.files_scanned == 1
    assert result.content_hash is None
    assert "keras_h5" in result.scanner_names
    assert metadata["file_backed_scan"] is True
    assert metadata["file_hashes"] is None
    assert "hdf5_userblock_zip_probe_incomplete" in metadata["scan_outcome_reasons"]
    assert determine_exit_code(result) == 2


def test_scan_model_streaming_does_not_hash_files_over_max_file_size(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = tmp_path / "oversized.pkl"
    payload.write_bytes(b"X" * 128)

    monkeypatch.setattr(
        "modelaudit.utils.helpers.file_hash.compute_sha256_hash",
        lambda _path: pytest.fail("streaming oversized file must not be hashed before rejection"),
    )

    result = _scan_paths(payload, max_file_size=64, cache_enabled=False)

    assert result.files_scanned == 1
    assert result.success is False
    assert determine_exit_code(result) == 2
    assert any(issue.message.startswith("File too large to scan") for issue in result.issues)


def test_scan_model_streaming_preserves_pretransferred_bytes_across_max_file_size(tmp_path: Path) -> None:
    """A selected source rejected by max-file-size must retain its earlier transfer accounting."""
    payload = tmp_path / "selected-index.json"
    payload.write_bytes(b"X" * 128)
    accounting = StreamedSourceByteAccounting(
        pretransferred_bytes=140,  # 128 source bytes plus an earlier 12-byte probe
        source_bytes_preaccounted=128,
    )

    result = scan_model_streaming(
        file_generator=iter([(payload, True, None, accounting)]),
        timeout=30,
        delete_after_scan=False,
        max_file_size=64,
        cache_enabled=False,
    )

    assert result.bytes_scanned == 140
    assert result.files_scanned == 1
    assert result.success is False
    assert any(issue.message.startswith("File too large to scan") for issue in result.issues)


def test_scan_model_streaming_preserves_pretransferred_bytes_for_lfs_pointer(tmp_path: Path) -> None:
    """A selected Git LFS pointer must not erase bytes transferred before local routing."""
    payload = tmp_path / "model.safetensors.index.json"
    payload.write_text(f"version https://git-lfs.github.com/spec/v1\noid sha256:{'a' * 64}\nsize 123456\n")
    payload_size = payload.stat().st_size
    accounting = StreamedSourceByteAccounting(
        pretransferred_bytes=payload_size,
        source_bytes_preaccounted=payload_size,
    )

    result = scan_model_streaming(
        file_generator=iter([(payload, True, None, accounting)]),
        timeout=30,
        delete_after_scan=False,
        cache_enabled=False,
    )

    assert result.bytes_scanned == payload_size
    assert result.files_scanned == 1
    assert result.success is True
    assert determine_exit_code(result) == 1
    assert any(check.name == "Git LFS Pointer Detection" for check in result.checks)


@pytest.mark.parametrize(
    ("pretransferred_bytes", "source_bytes_preaccounted"),
    [(True, 0), (-1, 0), (0, True), (0, -1)],
)
def test_streamed_source_byte_accounting_rejects_invalid_values(
    pretransferred_bytes: object,
    source_bytes_preaccounted: object,
) -> None:
    with pytest.raises(ValueError, match="must be a non-negative integer"):
        StreamedSourceByteAccounting(
            pretransferred_bytes=cast(Any, pretransferred_bytes),
            source_bytes_preaccounted=cast(Any, source_bytes_preaccounted),
        )


@pytest.mark.parametrize("source_path", ["", 1])
def test_streamed_source_byte_accounting_rejects_invalid_source_path(source_path: object) -> None:
    with pytest.raises(ValueError, match="source_path must be a non-empty string"):
        StreamedSourceByteAccounting(source_path=cast(Any, source_path))


def test_stream_stops_before_processing_next_file_after_scan_byte_limit(tmp_path: Path) -> None:
    first = tmp_path / "first.pkl"
    first.write_bytes(b"I1\n.")
    later = create_malicious_pickle(tmp_path / "later.pkl")

    result = _scan_paths(first, later, delete_after_scan=True, max_total_size=3, cache_enabled=False)

    assert not first.exists() and later.exists()
    assert result.files_scanned == 1
    assert result.bytes_scanned == 4
    assert [a.path for a in result.assets] == [str(first)]
    assert any(i.details.get("max_total_size") == 3 for i in result.issues)
    assert result.content_hash is None
    assert determine_exit_code(result) == 2


def test_stream_omits_hash_when_archive_overhead_exceeds_hash_budget(tmp_path: Path) -> None:
    first = tmp_path / "first.pkl"
    first.write_bytes(b"I1\n.")
    archive = create_mock_pytorch_zip(tmp_path / "archive.pt")
    later = tmp_path / "later.pkl"
    later.write_bytes(b"I1\n.")
    budget = first.stat().st_size + archive.stat().st_size - 1

    with patch("modelaudit.utils.helpers.file_hash.compute_sha256_hash", wraps=compute_sha256_hash) as hash_file:
        result = _scan_paths(first, archive, later, max_total_size=budget, cache_enabled=False)

    # Hashing counts the full archive, scanner accounting counts inspected members.
    assert [call.args[0] for call in hash_file.call_args_list] == [first, archive]
    assert result.files_scanned == 3
    assert 8 < result.bytes_scanned <= budget
    assert result.content_hash is None
    assert determine_exit_code(result) == 0


def test_scan_model_streaming_keeps_member_hashes_separate_from_parent(tmp_path: Path) -> None:
    benign_payload = pickle.dumps({"safe": "stream"})
    malicious_payload = pickle.dumps(_StreamingMaliciousPicklePayload())
    model_path = _create_streaming_pytorch_zip(
        tmp_path / "streamed.pt",
        {
            "data.pkl": benign_payload,
            "evil.pkl": malicious_payload,
        },
    )
    outer_hash = hashlib.sha256(model_path.read_bytes()).hexdigest()
    malicious_hash = hashlib.sha256(malicious_payload).hexdigest()

    result = _scan_paths(model_path, cache_enabled=False)

    metadata = result.file_metadata[str(model_path)].model_dump(mode="json", exclude_none=True)
    assert result.content_hash == compute_aggregate_hash([outer_hash])
    assert metadata["file_hashes"]["sha256"] == outer_hash
    malicious_record = _streaming_member_record(metadata, ["evil.pkl"])
    assert malicious_record["file_hashes"]["sha256"] == malicious_hash
    assert malicious_record["file_hashes"]["sha256"] != outer_hash
    assert any(
        issue.location is not None
        and ":evil.pkl" in issue.location
        and issue.details.get("pickle_filename") == "evil.pkl"
        for issue in result.issues
    )


def test_empty_stream_has_no_content_hash() -> None:
    result = scan_model_streaming(iter(()))

    assert result.files_scanned == 0
    assert result.bytes_scanned == 0
    assert result.content_hash is None


def test_scan_model_streaming_timeout_closes_generator_and_deletes_yielded_file(tmp_path: Path) -> None:
    streamed_file = tmp_path / "streamed.pkl"
    streamed_file.write_bytes(b"payload")
    generator_closed = [False]
    now = 0.0

    def file_generator() -> Iterator[tuple[Path, bool]]:
        nonlocal now
        now = 1.0
        yield from _tracked_file_generator(streamed_file, generator_closed)

    retained_generator = file_generator()
    with (
        patch("modelaudit.core.time.monotonic", lambda: now),
        patch("modelaudit.core.scan_file") as mock_scan,
    ):
        result = scan_model_streaming(
            file_generator=retained_generator,
            timeout=1,
            delete_after_scan=True,
        )

    assert result.has_errors is True
    assert result.success is False
    assert generator_closed == [True]
    assert not streamed_file.exists()
    mock_scan.assert_not_called()


def test_scan_model_streaming_timeout_omits_successful_prefix_hash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = tmp_path / "first.pkl"
    second = tmp_path / "second.pkl"
    first.write_bytes(b"I1\n.")
    second.write_bytes(b"I2\n.")
    now = 0.0

    def file_generator() -> Iterator[tuple[Path, bool]]:
        nonlocal now
        yield first, False
        now = 2.0
        yield second, True

    monkeypatch.setattr(time, "monotonic", lambda: now)

    result = scan_model_streaming(
        file_generator=file_generator(),
        timeout=1,
        delete_after_scan=False,
    )

    assert result.files_scanned == 1
    assert [asset.path for asset in result.assets] == [str(first)]
    assert first.exists() and second.exists()
    assert result.has_errors is True
    assert result.success is False
    assert determine_exit_code(result) == 2
    assert result.content_hash is None


def test_scan_model_streaming_interruption_closes_generator_and_deletes_yielded_file(tmp_path: Path) -> None:
    streamed_file = tmp_path / "streamed.pkl"
    streamed_file.write_bytes(b"payload")
    generator_closed = [False]

    retained_generator = _tracked_file_generator(streamed_file, generator_closed)
    with (
        patch("modelaudit.core.check_interrupted", side_effect=KeyboardInterrupt("interrupted")),
        pytest.raises(KeyboardInterrupt, match="interrupted"),
    ):
        scan_model_streaming(
            file_generator=retained_generator,
            delete_after_scan=True,
        )

    assert generator_closed == [True]
    assert not streamed_file.exists()


@pytest.mark.parametrize("generator_cleanup", [True, False])
def test_failed_unlink_is_reported_if_generator_leaves_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    generator_cleanup: bool,
) -> None:
    streamed = tmp_path / "streamed.pkl"
    streamed.write_bytes(b"I1\n.")
    unlink = Path.unlink

    def deny_unlink(path: Path, missing_ok: bool = False) -> None:
        if path == streamed:
            raise PermissionError("delete denied")
        unlink(path, missing_ok=missing_ok)

    def files() -> Iterator[tuple[Path, bool]]:
        try:
            yield streamed, True
        finally:
            if generator_cleanup:
                unlink(streamed)

    monkeypatch.setattr(Path, "unlink", deny_unlink)
    result = scan_model_streaming(files())

    assert result.files_scanned == 1
    if generator_cleanup:
        assert not streamed.exists()
        assert not result.issues
        assert result.success is True
        assert determine_exit_code(result) == 0
    else:
        assert streamed.exists()
        assert len(result.issues) == 1
        issue = result.issues[0]
        assert issue.location == str(streamed)
        assert issue.details["operational_error"] is True
        assert "delete denied" in issue.message
        assert determine_exit_code(result) == 2


def test_scan_model_streaming_close_failure_is_operational_error(tmp_path: Path) -> None:
    streamed = tmp_path / "streamed.pkl"
    streamed.write_bytes(b"I1\n.")

    class CloseFails(Iterator[tuple[Path, bool]]):
        items = iter([(streamed, True)])

        def __next__(self) -> tuple[Path, bool]:
            return next(self.items)

        def close(self) -> None:
            raise OSError("close failed")

    result = scan_model_streaming(CloseFails())

    assert result.files_scanned == 1
    assert not streamed.exists()
    assert result.has_errors is True
    assert determine_exit_code(result) == 2
    assert any(
        issue.message == "Failed to close streaming file generator: close failed"
        and issue.details.get("operational_error") is True
        for issue in result.issues
    )


def test_stream_continues_after_scanner_exception_and_omits_hash(tmp_path: Path) -> None:
    before = tmp_path / "before.pkl"
    before.write_bytes(b"I1\n.")
    broken = tmp_path / "broken.pkl"
    broken.write_bytes(b"I2\n.")
    after = create_malicious_pickle(tmp_path / "after.pkl")

    def fail_on_broken(path: str, **kwargs: Any) -> ScanResult:
        if path == str(broken):
            raise OSError("scan failed")
        return scan_file(path, **kwargs)

    with patch("modelaudit.core.scan_file", side_effect=fail_on_broken):
        result = _scan_paths(before, broken, after, delete_after_scan=True)

    assert not any(path.exists() for path in (before, broken, after))
    assert result.files_scanned == 2
    assert [asset.path for asset in result.assets] == [str(before), str(after)]
    assert any(issue.location == str(after) and issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
    assert result.content_hash is None
    assert determine_exit_code(result) == 2
