"""Call-graph regressions for constructor-default instance aliases."""

from __future__ import annotations

import ast
import pickle
import py_compile
import shlex
import subprocess
import sys
import time
from collections.abc import Callable
from importlib.util import find_spec
from pathlib import Path

import pytest
from pickle_test_helpers import (
    _global_operand,
    _has_critical_call_graph_finding,
    _text_operand,
    _tuple_payload_operands,
)

from modelaudit_picklescan import SafetyVerdict, call_graph, scan_bytes
from modelaudit_picklescan.api import _RUST_EXTENSION_MODULE
from modelaudit_picklescan.call_graph import _calls_for_function, _find_sink_path

pytestmark = pytest.mark.skipif(
    find_spec(_RUST_EXTENSION_MODULE) is None,
    reason="Rust picklescan extension is not built",
)


def _credential_process(marker: Path, marker_content: str) -> str:
    credential_json = '{"Version":1,"AccessKeyId":"A","SecretAccessKey":"S","AccountId":"1"}'
    script = (
        f"printf {shlex.quote(marker_content)} > {shlex.quote(str(marker))}; printf '%s' {shlex.quote(credential_json)}"
    )
    return f"/bin/sh -c {shlex.quote(script)}"


def _botocore_process_provider_operand() -> bytes:
    return _process_provider_operand(module_name="botocore.credentials", class_name="ProcessProvider")


def _botocore_process_provider_rce_payload(marker: Path) -> tuple[bytes, str]:
    marker_content = "owned-by-botocore-process-provider"
    credential_process = _credential_process(marker, marker_content)
    payload = b"".join(
        [
            b"\x80\x04",
            _global_operand("botocore.credentials", "ProcessProvider._retrieve_credentials_using"),
            _tuple_payload_operands(
                [
                    _botocore_process_provider_operand(),
                    _text_operand(credential_process),
                ]
            ),
            b"R.",
        ]
    )
    return payload, marker_content


def _aiobotocore_process_provider_operand() -> bytes:
    return _process_provider_operand(module_name="aiobotocore.credentials", class_name="AioProcessProvider")


def _aiobotocore_anyio_backend_rce_payload(marker: Path) -> tuple[bytes, str]:
    marker_content = "owned-by-aiobotocore-anyio"
    credential_process = _credential_process(marker, marker_content)
    payload = b"".join(
        [
            b"\x80\x04",
            _global_operand("anyio._backends._asyncio", "AsyncIOBackend.run"),
            _tuple_payload_operands(
                [
                    _global_operand("aiobotocore.credentials", "AioProcessProvider._retrieve_credentials_using"),
                    _tuple_payload_operands(
                        [
                            _aiobotocore_process_provider_operand(),
                            _text_operand(credential_process),
                        ]
                    ),
                    b"}",
                    b"}",
                ]
            ),
            b"R.",
        ]
    )
    return payload, marker_content


def _assert_pickle_payload_executes_in_subprocess(
    payload: bytes, marker: Path, marker_content: str, tmp_path: Path
) -> None:
    payload_path = tmp_path / "payload.pkl"
    payload_path.write_bytes(payload)
    process = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import pickle, pathlib, sys; pickle.loads(pathlib.Path(sys.argv[1]).read_bytes())",
            str(payload_path),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 5
    while process.poll() is None and time.monotonic() < deadline:
        if marker.exists() and marker.read_text() == marker_content:
            break
        time.sleep(0.01)

    if process.poll() is None:
        process.terminate()
    try:
        _, stderr = process.communicate(timeout=1)
    except subprocess.TimeoutExpired:
        process.kill()
        _, stderr = process.communicate()

    assert marker.exists(), f"pickle payload did not execute: {stderr.strip()}"
    assert marker.read_text() == marker_content


def test_constructor_aliases_respect_argument_alignment_and_class_boundaries() -> None:
    body = ast.parse(
        "import os\n"
        "class Sink: pass\n"
        "class C:\n"
        "    def __init__(self, required, call=os.system, /, *, another, store=Sink.write, save=pkg.mod.Sink2.write):\n"
        "        self.z = self.a = call\n"
        "        self.required = required\n"
        "        self.local = store\n"
        "        self.external: object = save\n"
    ).body
    scope = call_graph._ClassScope.from_module("pkg.mod", tuple(body), False)
    assert list(call_graph._collect_class_instance_default_aliases(scope, {"pkg.mod.Sink", "pkg.mod.C"}).items()) == [
        ("C.a", "os.system"),
        ("C.z", "os.system"),
        ("C.external", "pkg.mod.Sink2.write"),
    ]


@pytest.mark.skipif(find_spec("botocore") is None, reason="botocore is unavailable")
def test_call_graph_resolves_constructor_default_instance_aliases() -> None:
    calls = _calls_for_function("botocore.credentials.ProcessProvider._retrieve_credentials_using")
    assert calls is not None
    assert "botocore.credentials.ProcessProvider._popen" in calls

    path = _find_sink_path("botocore.credentials.ProcessProvider._retrieve_credentials_using")
    assert path is not None
    assert path[-1] == "subprocess.Popen"


@pytest.mark.skipif(find_spec("aiobotocore") is None, reason="aiobotocore is unavailable")
def test_call_graph_resolves_super_forwarded_constructor_default_instance_aliases() -> None:
    calls = _calls_for_function("aiobotocore.credentials.AioProcessProvider._retrieve_credentials_using")
    assert calls is not None
    assert "aiobotocore.credentials.AioProcessProvider._popen" in calls

    path = _find_sink_path("aiobotocore.credentials.AioProcessProvider._retrieve_credentials_using")
    assert path is not None
    assert path[-1] == "asyncio.create_subprocess_exec"


def _assert_botocore_process_provider_rce(tmp_path: Path) -> None:
    marker = tmp_path / "botocore_process_provider_rce_marker"
    control_payload = b"\x80\x04" + _botocore_process_provider_operand() + b"."
    payload, marker_content = _botocore_process_provider_rce_payload(marker)

    control_report = scan_bytes(control_payload, source="botocore-process-provider-control.pkl")
    assert control_report.verdict == SafetyVerdict.CLEAN, str(
        {
            "report": control_report.to_dict(),
            "runtime": sys.version,
            "executable": sys.executable,
            "modules": {
                name: {
                    "loaded": name in sys.modules,
                    "origin": (
                        vars(sys.modules[name]).get("__file__") if type(sys.modules.get(name)) is type(sys) else None
                    ),
                }
                for name in (
                    "modelaudit_picklescan",
                    "modelaudit_picklescan.api",
                    _RUST_EXTENSION_MODULE,
                    "botocore",
                    "botocore.credentials",
                )
            },
        }
    )

    assert not marker.exists()
    pickle.loads(control_payload)
    assert not marker.exists()

    report = scan_bytes(payload, source="botocore-process-provider-rce.pkl")
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert _has_critical_call_graph_finding(
        report,
        "botocore.credentials",
        "ProcessProvider._retrieve_credentials_using",
        "subprocess.Popen",
    )

    assert not marker.exists()
    pickle.loads(payload)
    assert marker.read_text() == marker_content


def _run_process_provider_check(
    tmp_path: Path, check: Callable[[Path], None], *, warm_module: str | None = None
) -> None:
    test_file = Path(__file__).resolve()
    source_dir = test_file.parents[1] / "src"
    isolated_python = [sys.executable, "-I", "-B", "-X", f"pycache_prefix={tmp_path / 'bytecode'}"]
    script = (
        "import runpy, sys\n"
        "from pathlib import Path\n"
        f"sys.path[:0] = {[str(source_dir), str(test_file.parent)]!r}\n"
        f"namespace = runpy.run_path({str(test_file)!r})\n"
        # Only the harness imports need these paths. Scan using the isolated interpreter search path.
        "del sys.path[:2]\n"
        "assert 'botocore.credentials' not in sys.modules and 'aiobotocore.credentials' not in sys.modules\n"
        f"namespace[{check.__name__!r}](Path(sys.argv[1]))\n"
    )
    command = [*isolated_python, "-c", script, str(tmp_path)]
    if warm_module is not None:
        # A previous scan in the worker may already have imported the provider.
        warm_parent = (
            f"import {warm_module}\nimport subprocess, sys\nsys.exit(subprocess.call(sys.argv[1:], timeout=90))\n"
        )
        command = [*isolated_python, "-c", warm_parent, *command]
    result = subprocess.run(
        command, cwd=tmp_path, capture_output=True, text=True, timeout=120 if warm_module else 90, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="proof uses POSIX shell")
@pytest.mark.skipif(find_spec("botocore") is None, reason="botocore is unavailable")
def test_scan_bytes_blocks_botocore_process_provider_rce(tmp_path: Path) -> None:
    _run_process_provider_check(tmp_path, _assert_botocore_process_provider_rce, warm_module="botocore.credentials")


def _assert_process_provider_source_cache_isolated(tmp_path: Path) -> None:
    source = tmp_path / "cache_control.py"
    source.write_text("value = 7\n", encoding="utf-8")
    cache_dir = tmp_path / "__pycache__"
    cache_dir.mkdir()
    shared_cache = cache_dir / f"cache_control.{sys.implementation.cache_tag}.pyc"
    selected_cache = call_graph._source_cache_path(source)
    assert selected_cache is not None
    selected_cache.parent.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(tmp_path))

    with call_graph.shared_source_sensitive_caches():
        generation = call_graph._begin_shared_source_report()
        assert generation is not None
        call_graph._track_shared_source_candidates(("cache_control",))
        metadata = call_graph.shared_source_fingerprint_metadata()
        assert metadata is not None and metadata["reusable"]
        # Model another worker populating the shared cache while this child scans.
        py_compile.compile(str(source), cfile=str(shared_cache), doraise=True)
        assert shared_cache.is_file()
        call_graph._ensure_shared_source_snapshot_stable(generation)
        # Mutations to the child's own import candidate must still fail closed.
        py_compile.compile(str(source), cfile=str(selected_cache), doraise=True)
        with pytest.raises(call_graph._CallGraphAnalysisLimitError, match="source changed"):
            call_graph._ensure_shared_source_snapshot_stable(generation)


def test_process_provider_check_isolates_shared_bytecode_cache(tmp_path: Path) -> None:
    _run_process_provider_check(tmp_path, _assert_process_provider_source_cache_isolated)


def _assert_aiobotocore_anyio_backend_rce(tmp_path: Path) -> None:
    marker = tmp_path / "aiobotocore_anyio_backend_rce_marker"
    control_payload = b"\x80\x04" + _aiobotocore_process_provider_operand() + b"."
    payload, marker_content = _aiobotocore_anyio_backend_rce_payload(marker)

    control_report = scan_bytes(control_payload, source="aiobotocore-process-provider-control.pkl")
    assert control_report.verdict == SafetyVerdict.CLEAN, control_report.to_dict()

    assert not marker.exists()
    pickle.loads(control_payload)
    assert not marker.exists()

    report = scan_bytes(payload, source="aiobotocore-anyio-backend-rce.pkl")
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert _has_critical_call_graph_finding(
        report,
        "aiobotocore.credentials",
        "AioProcessProvider._retrieve_credentials_using",
        "asyncio.create_subprocess_exec",
    )

    assert not marker.exists()
    _assert_pickle_payload_executes_in_subprocess(payload, marker, marker_content, tmp_path)


@pytest.mark.skipif(find_spec("aiobotocore") is None, reason="aiobotocore is unavailable")
@pytest.mark.skipif(find_spec("anyio") is None, reason="anyio is unavailable")
@pytest.mark.skipif(sys.platform == "win32", reason="proof uses POSIX shell")
def test_scan_bytes_blocks_aiobotocore_anyio_backend_rce(tmp_path: Path) -> None:
    _run_process_provider_check(tmp_path, _assert_aiobotocore_anyio_backend_rce, warm_module="aiobotocore.credentials")


def _process_provider_operand(*, module_name: str, class_name: str) -> bytes:
    return b"".join(
        [
            _global_operand(module_name, class_name),
            _tuple_payload_operands(
                [
                    _text_operand("default"),
                    _global_operand("builtins", "dict"),
                ]
            ),
            b"R",
        ]
    )
