"""Regressions for import-hook-free call-graph module resolution."""

from __future__ import annotations

import _imp
import ast
import hashlib
import importlib
import os
import pickle
import posixpath
import subprocess
import sys
import sysconfig
import tarfile
import zipfile
import zipimport
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import copy_context
from importlib.abc import Loader
from importlib.machinery import (
    BYTECODE_SUFFIXES,
    EXTENSION_SUFFIXES,
    SOURCE_SUFFIXES,
    BuiltinImporter,
    ExtensionFileLoader,
    FileFinder,
    FrozenImporter,
    ModuleSpec,
    PathFinder,
    SourceFileLoader,
    SourcelessFileLoader,
)
from pathlib import Path
from types import BuiltinFunctionType, CodeType, FunctionType, ModuleType, SimpleNamespace
from typing import Any, cast
from zipimport import zipimporter

import pytest
from pickle_test_helpers import _clear_call_graph_caches, _ClearedCallGraphCaches

import modelaudit_picklescan.api as package_api
import modelaudit_picklescan.call_graph as call_graph
from modelaudit_picklescan import PickleReport, SafetyVerdict, ScanStatus, Severity


def test_reciprocal_numpy_imports_preserve_call_graph(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pairs = (("numpy.left", "numpy.right"), ("numpy.right", "numpy.left"))
    sources = {name: tmp_path / f"{name}.py" for name, _ in pairs}
    monkeypatch.setattr(call_graph, "_resolve_module_source", sources.get)
    for name, peer in pairs:
        sources[name].write_text(
            "class Box:\n    def consume(self, data): return eval(data)\n"
            f"from {peer} import Box as Peer\n"
            "def run(data):\n    obj = Peer()\n    return obj.consume(data)\n",
            encoding="utf-8",
        )

    with _ClearedCallGraphCaches():
        for name, peer in pairs:
            start = f"{name}.run"
            assert call_graph._find_sink_path(start) == (start, f"{peer}.Box.consume", "builtins.eval")


def test_native_numpy_wrapfunc_preserves_controlled_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = "numpy._core._multiarray_umath"
    native = f"{module}._wrapfunc"
    source = tmp_path / "proxy.py"
    source.write_text(f"from {module} import _wrapfunc\nalias = _wrapfunc\n", encoding="utf-8")
    monkeypatch.setattr(call_graph, "_resolve_module_source", {"proxy": source}.get)
    with _ClearedCallGraphCaches():
        for name in (native, "proxy.alias"):
            assert call_graph._find_sink_path(name) == (name, "builtins.getattr.__call__")
        assert call_graph._find_sink_path(f"ordinary.{native}") is None

    for owner, code in (
        (module, "from builtins import eval as _wrapfunc"),
        ("numpy._core", "class _multiarray_umath:\n    @staticmethod\n    def _wrapfunc(data): return eval(data)"),
    ):
        source.write_text(code, encoding="utf-8")
        monkeypatch.setattr(call_graph, "_resolve_module_source", {owner: source}.get)
        with _ClearedCallGraphCaches():
            assert call_graph._find_sink_path(native) == (native, "builtins.eval")


def test_inherited_members_resolve_without_binding_or_testing_their_owner() -> None:
    class Owner(type):
        def __bool__(cls) -> bool:
            pytest.fail("must not truth-test the defining class")

    class Base(metaclass=Owner):
        empty = None

        @property
        def guarded(self) -> str:
            raise AssertionError("must not invoke the descriptor")

    class Derived(Base):
        pass

    instance = Derived()
    vars(instance)["guarded"] = "shadow"
    resolved, member, dispatch = call_graph._runtime_attribute_path_without_hooks(instance, ("guarded",))
    assert resolved and member is vars(Base)["guarded"]
    assert dispatch == (object.__getattribute__, property.__get__)
    assert call_graph._runtime_attribute_path_without_hooks(instance, ("empty",)) == (
        True,
        None,
        (object.__getattribute__,),
    )
    assert call_graph._runtime_attribute_path_without_hooks(instance, ("absent",)) == (False, None, ())


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("return _lazy_annotationlib.Format.STRING", True),
        ("return _lazy_annotationlib.type_repr(value)", True),
        ("_lazy_annotationlib.Format = value", False),
        ("def deferred():\n        return _lazy_annotationlib.Format.STRING\n    return deferred", False),
        ("return lambda: _lazy_annotationlib.Format.STRING", False),
        ("return (lambda: _lazy_annotationlib.Format.STRING)()", True),
        ("def deferred(value=_lazy_annotationlib.Format.STRING):\n        return value", True),
        ("return annotationlib.Format.STRING", False),
    ],
)
def test_lazy_annotation_proxy_reads_follow_executed_scope(body: str, expected: bool) -> None:
    function = ast.parse(f"def entry(value=None):\n    {body}\n").body[0]
    assert isinstance(function, ast.FunctionDef)
    assert call_graph._function_reads_lazy_annotationlib(function) is expected


@pytest.mark.skipif(sys.version_info < (3, 14), reason="typing lazy annotation proxy requires Python 3.14")
def test_typing_lazy_annotation_import_preserves_members_and_invocation_boundaries() -> None:
    reference = {
        "module": "typing",
        "name": "evaluate_forward_ref",
        "opcode": "REDUCE",
        "positional_arg_count": 1,
        "global_position": 2,
        "position": 33,
    }
    with _isolated_call_graph_caches():
        analysis = call_graph._analyze_module("typing")
        assert analysis is not None
        binding = "annotationlib" if sys.version_info >= (3, 15) else "_lazy_annotationlib"
        assert analysis.aliases[binding] == "annotationlib"
        findings = call_graph.find_dangerous_call_graphs([reference], [reference])
        assert any(
            finding.sink == "builtins.__import__"
            and finding.call_path == ("typing.evaluate_forward_ref", "builtins.__import__")
            for finding in findings
        )
        assert call_graph.find_dangerous_call_graphs([reference], []) == ()
        missing_arg = {**reference, "positional_arg_count": 0}
        assert call_graph.find_dangerous_call_graphs([missing_arg], [missing_arg]) == ()
        benign = {**reference, "name": "cast", "positional_arg_count": 2}
        assert call_graph.find_dangerous_call_graphs([benign], [benign]) == ()
        assert "annotationlib.type_repr" in (call_graph._calls_for_function("typing._type_repr") or ())
        member_path = call_graph._find_sink_path("typing._type_repr")
        assert member_path is not None and member_path[-1] == "builtins.compile"


@pytest.mark.skipif(sys.version_info < (3, 14), reason="typing lazy annotation proxy requires Python 3.14")
@pytest.mark.parametrize("has_side_effect", [False, True])
def test_typing_lazy_annotation_import_is_not_executed_during_analysis(tmp_path: Path, has_side_effect: bool) -> None:
    marker = tmp_path / "annotation-imported.txt"
    companion = tmp_path / "annotationlib.py"
    companion.write_text(
        (f"with open({str(marker)!r}, 'w') as output:\n    output.write('imported')\n" if has_side_effect else "")
        + "class Format:\n    STRING = 3\n    VALUE = 1\n    FORWARDREF = 2\n",
        encoding="utf-8",
    )
    reference = {
        "module": "typing",
        "name": "evaluate_forward_ref",
        "opcode": "REDUCE",
        "positional_arg_count": 1,
        "global_position": 2,
    }
    with _isolated_call_graph_caches():
        findings = call_graph.find_dangerous_call_graphs([reference], [reference])
    assert any(finding.sink == "builtins.__import__" for finding in findings)
    assert not marker.exists()
    # The consumer starts cold, without deleting scanner caches or installing import hooks.
    consumer = (
        "import sys, pickle\n"
        "assert 'typing' not in sys.modules and 'annotationlib' not in sys.modules\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "try:\n"
        "    pickle.loads(b'\\x80\\x04ctyping\\nevaluate_forward_ref\\nN\\x85R.')\n"
        "except AttributeError:\n"
        "    pass\n"
        "assert vars(sys.modules['annotationlib'])['__file__'] == sys.argv[2]\n"
    )
    subprocess.run(
        [sys.executable, "-I", "-S", "-c", consumer, str(tmp_path), str(companion)],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert marker.exists() is has_side_effect


@pytest.mark.skipif(sys.version_info < (3, 14), reason="typing lazy annotation proxy requires Python 3.14")
def test_typing_lazy_annotation_import_public_scan_retains_critical_finding() -> None:
    report = package_api.scan_bytes(b"\x80\x04ctyping\nevaluate_forward_ref\nN\x85R.")
    assert report.status == ScanStatus.COMPLETE, report
    assert report.verdict == SafetyVerdict.MALICIOUS, report
    assert any(
        finding.rule_code == "DANGEROUS_CALL_GRAPH"
        and finding.severity == Severity.CRITICAL
        and finding.details.get("sink") == "builtins.__import__"
        for finding in report.findings
    ), report


@pytest.mark.skipif(os.name == "nt", reason="Windows ctime differs across stat views")
def test_cross_view_file_identity_keeps_posix_ctime() -> None:
    """POSIX cross-view checks must detect metadata-only inode reuse."""
    original = SimpleNamespace(
        st_dev=1,
        st_ino=2,
        st_mode=0o100644,
        st_size=3,
        st_mtime_ns=4,
        st_ctime_ns=5,
    )
    replaced = SimpleNamespace(**{**vars(original), "st_ctime_ns": 6})

    assert call_graph._cross_view_file_stat_identity(
        cast(os.stat_result, original)
    ) != call_graph._cross_view_file_stat_identity(cast(os.stat_result, replaced))


def _unloaded_builtin_module() -> str:
    module = next((name for name in sys.builtin_module_names if name not in sys.modules), None)
    if module is None:
        pytest.skip("all builtin modules are already loaded")
    assert module is not None
    return module


def _unloaded_frozen_module() -> str:
    frozen_names: Iterable[str] = getattr(_imp, "_frozen_module_names", lambda: ())()
    module = next(
        (
            name
            for name in frozen_names
            if name not in call_graph._TRUSTED_LOADED_INTERPRETER_MODULES
            and name not in sys.modules
            and call_graph._interpreter_module_origin_without_import_hooks(name) == "frozen"
        ),
        None,
    )
    if module is None:
        pytest.skip("all frozen modules were loaded when call_graph initialized")
    assert module is not None
    return module


def _trusted_tempfile_namespace() -> dict[str, Any]:
    baseline = call_graph._TRUSTED_LOADED_REFERENCE_BASELINES.get(("tempfile", "gettempdir"))
    if baseline is None:
        pytest.skip("tempfile.gettempdir was not loaded before the call-graph trust snapshot")
    assert baseline is not None
    loaded_module = baseline[0][1]
    assert type(loaded_module) is ModuleType
    return cast(dict[str, Any], ModuleType.__getattribute__(loaded_module, "__dict__"))


def _posixpath_text_regex_cache_name() -> str:
    for name in ("_varsub", "_varprog"):
        if name in posixpath.expandvars.__code__.co_names:
            return name
    pytest.skip("posixpath.expandvars has no recognized text regex cache")
    raise AssertionError("pytest.skip returned unexpectedly")


def _standard_file_finder_loader_details() -> tuple[tuple[Any, list[str]], ...]:
    return (
        (ExtensionFileLoader, list(EXTENSION_SUFFIXES)),
        (SourceFileLoader, list(SOURCE_SUFFIXES)),
        (SourcelessFileLoader, list(BYTECODE_SUFFIXES)),
    )


def _record_fresh_importer_calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []
    original = call_graph._fresh_standard_path_importer

    def recording(entry: str) -> FileFinder | zipimporter | call_graph._UnsafePathResolution | None:
        calls.append(entry)
        return original(entry)

    monkeypatch.setattr(call_graph, "_fresh_standard_path_importer", recording)
    return calls


def _zip_directory_cache() -> dict[str, object]:
    directory_cache = call_graph._ZIP_DIRECTORY_CACHE
    assert type(directory_cache) is dict
    return directory_cache


def _zipimporter_directory_files(finder: zipimporter) -> dict[str, tuple[object, ...]]:
    finder_state = object.__getattribute__(finder, "__dict__")
    archive = dict.get(finder_state, "archive")
    assert type(archive) is str
    namespace = ModuleType.__getattribute__(zipimport, "__dict__")
    directory_cache = dict.get(namespace, "_zip_directory_cache")
    assert type(directory_cache) is dict
    files = dict.get(directory_cache, archive)
    assert type(files) is dict
    return cast(dict[str, tuple[object, ...]], files)


def _write_zipimporter_archive(
    archive_path: Path,
    module: str,
    *,
    include_module: bool,
    prefix: str = "",
) -> None:
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("payload.py", "value = 1\n")
        if include_module:
            archive.writestr(f"{prefix}{module}.py", "class Fraction:\n    pass\n")


def _create_trusted_zip_importer(archive_path: Path) -> tuple[str, zipimporter]:
    _write_zipimporter_archive(archive_path, "trusted_module", include_module=True)
    entry = str(archive_path)
    return entry, zipimporter(entry)


def _write_oversized_zipimporter_archive(
    archive_path: Path,
    module: str,
    *,
    include_module: bool,
    prefix: str = "",
) -> None:
    payload_path = archive_path.with_suffix(".payload.zip")
    _write_zipimporter_archive(payload_path, module, include_module=include_module, prefix=prefix)
    with archive_path.open("wb") as archive:
        archive.seek(call_graph._MAX_ZIPIMPORT_ARCHIVE_BYTES + 1)
        archive.write(payload_path.read_bytes())


def _refresh_zipimporter_directory_files(
    archive_path: Path,
    files: dict[str, tuple[object, ...]],
) -> None:
    namespace = ModuleType.__getattribute__(zipimport, "__dict__")
    read_directory = dict.get(namespace, "_read_directory")
    assert isinstance(read_directory, FunctionType)
    refreshed = read_directory(str(archive_path))
    assert type(refreshed) is dict
    files.clear()
    files.update(cast(dict[str, tuple[object, ...]], refreshed))


@contextmanager
def _isolated_call_graph_caches() -> Iterator[None]:
    with _ClearedCallGraphCaches():
        yield


@contextmanager
def _standard_import_runtime(
    monkeypatch: pytest.MonkeyPatch,
    *,
    module: str,
    importer_cache: dict[Any, Any],
    search_path: list[str] | None = None,
    trusted_site_package_root: Path | None = None,
) -> Iterator[None]:
    loader_details = _standard_file_finder_loader_details()
    with monkeypatch.context() as context:
        context.delitem(sys.modules, module, raising=False)
        context.setattr(sys, "meta_path", [BuiltinImporter, FrozenImporter, PathFinder])
        context.setattr(sys, "path_hooks", [zipimporter, FileFinder.path_hook(*loader_details)])
        context.setattr(sys, "path_importer_cache", importer_cache)
        if search_path is not None:
            context.setattr(sys, "path", search_path)
        if trusted_site_package_root is not None:
            context.setattr(call_graph, "_TRUSTED_SITE_PACKAGE_PATHS", (trusted_site_package_root.resolve(),))
            context.setattr(call_graph, "_TRUSTED_DELEGATED_SITE_PACKAGE_PATHS", ())
        with _isolated_call_graph_caches():
            yield


class _FailIfExecutedFinder:
    def __init__(self, calls: list[str]) -> None:
        self.calls = calls

    def find_spec(
        self,
        fullname: str,
        target: object | None = None,
    ) -> ModuleSpec | None:
        del target
        self.calls.append(f"find_spec:{fullname}")
        raise AssertionError("untrusted cached finder was executed")


def _assert_source_unavailable(module: str) -> None:
    assert call_graph._call_graph_source_unavailable_reason(module) == "source_unavailable"
    assert call_graph._import_module_can_execute_user_code(module) is True


def _assert_untrusted_module_source(module: str) -> None:
    assert call_graph._trusted_module_origin_kind(module) is None
    _assert_source_unavailable(module)


def _assert_non_allowlisted_global(report: PickleReport, module: str, name: str) -> None:
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    assert any(
        finding.rule_code == "NON_ALLOWLISTED_GLOBAL" and finding.details.get("import_reference") == f"{module}.{name}"
        for finding in report.findings
    )


def _has_source_unavailable_notice(report: PickleReport, module: str, name: str) -> bool:
    return any(
        notice.code == "call_graph_source_unavailable"
        and notice.details.get("module") == module
        and notice.details.get("name") == name
        and notice.details.get("reason") == "source_unavailable"
        for notice in report.notices
    )


def _fail_builtin_find_spec(calls: list[str]) -> Any:
    return _fail_importer_find_spec(calls, "BuiltinImporter.find_spec called for ")


def _fail_frozen_find_spec(calls: list[str]) -> Any:
    return _fail_importer_find_spec(calls, "FrozenImporter.find_spec called for ")


def test_call_graph_enrichment_does_not_invoke_meta_path_finders_for_pickle_names(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "modelaudit_tp_pickle_controlled_meta_path_name"
    name = "invoke"
    marker = tmp_path / "meta_path_finder_called"
    builtin_calls: list[str] = []
    frozen_calls: list[str] = []
    original_builtin_find_spec = type.__getattribute__(BuiltinImporter, "__dict__")["find_spec"]
    original_frozen_find_spec = type.__getattribute__(FrozenImporter, "__dict__")["find_spec"]

    class RecordingFinder:
        @staticmethod
        def find_spec(
            fullname: str,
            path: object | None = None,
            target: object | None = None,
        ) -> ModuleSpec | None:
            del path, target
            marker.write_text(fullname, encoding="utf-8")
            return ModuleSpec(fullname, loader=None, origin="custom://module")

    monkeypatch.setattr(sys, "meta_path", [RecordingFinder(), *sys.meta_path])
    type.__setattr__(BuiltinImporter, "find_spec", _fail_builtin_find_spec(builtin_calls))
    type.__setattr__(FrozenImporter, "find_spec", _fail_frozen_find_spec(frozen_calls))
    _clear_call_graph_caches()

    try:
        report = PickleReport(
            source="pickle-controlled-meta-path.pkl",
            status=ScanStatus.COMPLETE,
            verdict=SafetyVerdict.CLEAN,
            metadata={
                "import_references": (
                    {
                        "module": module,
                        "name": name,
                        "import_reference": f"{module}.{name}",
                        "requires_origin_verification": True,
                    },
                ),
                "callable_invocations": (
                    {
                        "module": module,
                        "name": name,
                        "import_reference": f"{module}.{name}",
                        "opcode": "REDUCE",
                    },
                ),
            },
        )

        updated = package_api._with_call_graph_findings(report)
    finally:
        type.__setattr__(BuiltinImporter, "find_spec", original_builtin_find_spec)
        type.__setattr__(FrozenImporter, "find_spec", original_frozen_find_spec)
        _clear_call_graph_caches()

    assert updated.status == ScanStatus.INCONCLUSIVE
    assert updated.verdict == SafetyVerdict.SUSPICIOUS
    assert _has_source_unavailable_notice(updated, module, name)
    assert not marker.exists()
    assert builtin_calls == []
    assert frozen_calls == []


def test_loaded_builtin_and_frozen_modules_avoid_hookable_find_spec(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    builtin_calls: list[str] = []
    frozen_calls: list[str] = []
    original_builtin_find_spec = type.__getattribute__(BuiltinImporter, "__dict__")["find_spec"]
    original_frozen_find_spec = type.__getattribute__(FrozenImporter, "__dict__")["find_spec"]
    type.__setattr__(BuiltinImporter, "find_spec", _fail_builtin_find_spec(builtin_calls))
    type.__setattr__(FrozenImporter, "find_spec", _fail_frozen_find_spec(frozen_calls))
    _clear_call_graph_caches()

    try:
        assert call_graph._trusted_module_origin_kind("_io") == "stdlib"
        assert call_graph._call_graph_source_unavailable_reason("_io") is None

        if not _imp.is_frozen("ntpath"):
            pytest.skip("ntpath is not frozen on this interpreter")
        ntpath_was_trusted_loaded = "ntpath" in call_graph._TRUSTED_LOADED_INTERPRETER_MODULES
        expected_reason = None if ntpath_was_trusted_loaded else "source_unavailable"
        assert call_graph._call_graph_source_unavailable_reason("ntpath") == expected_reason
        assert call_graph._import_module_can_execute_user_code("ntpath") is not ntpath_was_trusted_loaded
    finally:
        type.__setattr__(BuiltinImporter, "find_spec", original_builtin_find_spec)
        type.__setattr__(FrozenImporter, "find_spec", original_frozen_find_spec)
        _clear_call_graph_caches()

    assert builtin_calls == []
    assert frozen_calls == []


def test_builtin_and_frozen_resolution_uses_import_time_snapshots(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "modelaudit_tp_forged_interpreter_module"
    ntpath_is_frozen = call_graph._interpreter_module_origin_without_import_hooks("ntpath") == "frozen"
    ntpath_was_trusted_loaded = "ntpath" in call_graph._TRUSTED_LOADED_INTERPRETER_MODULES
    builtin_calls: list[str] = []
    frozen_calls: list[str] = []
    frozen_package_calls: list[str] = []
    module_spec_calls: list[str] = []
    original_builtin_find_spec = type.__getattribute__(BuiltinImporter, "__dict__")["find_spec"]
    original_frozen_find_spec = type.__getattribute__(FrozenImporter, "__dict__")["find_spec"]

    def forged_is_frozen(name: str) -> bool:
        frozen_calls.append(name)
        return True

    def forged_is_frozen_package(name: str) -> bool:
        frozen_package_calls.append(name)
        return False

    def forged_module_spec_init(
        self: ModuleSpec,
        name: str,
        loader: object,
        **kwargs: object,
    ) -> None:
        del self, loader, kwargs
        module_spec_calls.append(name)
        raise AssertionError(f"ModuleSpec.__init__ called for {name!r}")

    monkeypatch.setattr(sys, "builtin_module_names", (*sys.builtin_module_names, module))
    monkeypatch.setattr(_imp, "is_frozen", forged_is_frozen)
    monkeypatch.setattr(_imp, "is_frozen_package", forged_is_frozen_package)
    monkeypatch.setattr(ModuleSpec, "__init__", forged_module_spec_init)
    type.__setattr__(BuiltinImporter, "find_spec", _fail_builtin_find_spec(builtin_calls))
    type.__setattr__(FrozenImporter, "find_spec", _fail_frozen_find_spec(frozen_calls))
    _clear_call_graph_caches()

    try:
        assert call_graph._trusted_module_origin_kind(module) in {None, "unresolved"}
        _assert_source_unavailable(module)
        assert call_graph._trusted_module_origin_kind("_io") == "stdlib"
        if ntpath_is_frozen:
            expected_reason = None if ntpath_was_trusted_loaded else "source_unavailable"
            assert call_graph._call_graph_source_unavailable_reason("ntpath") == expected_reason
            assert call_graph._import_module_can_execute_user_code("ntpath") is not ntpath_was_trusted_loaded
    finally:
        type.__setattr__(BuiltinImporter, "find_spec", original_builtin_find_spec)
        type.__setattr__(FrozenImporter, "find_spec", original_frozen_find_spec)
        _clear_call_graph_caches()

    assert builtin_calls == []
    assert frozen_calls == []
    assert frozen_package_calls == []
    assert module_spec_calls == []


@pytest.mark.parametrize(
    ("case", "origin", "loader"),
    [
        ("builtin-pair", "built-in", BuiltinImporter),
        ("frozen-pair", "frozen", FrozenImporter),
        ("builtin-origin-only", "built-in", None),
        ("frozen-origin-only", "frozen", None),
        ("builtin-loader-only", "custom://module", BuiltinImporter),
        ("frozen-loader-only", "custom://module", FrozenImporter),
    ],
)
def test_loaded_module_cannot_forge_builtin_or_frozen_origin(
    case: str,
    origin: str,
    loader: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = f"modelaudit_tp_forged_loaded_{case.replace('-', '_')}"
    loaded_module = ModuleType(module)
    loaded_module.__spec__ = ModuleSpec(module, loader, origin=origin)
    monkeypatch.setitem(sys.modules, module, loaded_module)
    with _isolated_call_graph_caches():
        assert call_graph._trusted_module_origin_kind(module) is None
        assert call_graph._find_module_spec_without_imports(module) is None
        _assert_source_unavailable(module)


def test_loaded_trusted_interpreter_module_replacement_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "_io"
    assert module in call_graph._TRUSTED_LOADED_INTERPRETER_MODULES
    replacement = ModuleType(module)
    replacement.__spec__ = ModuleSpec(module, cast(Any, BuiltinImporter), origin="built-in")
    monkeypatch.setitem(sys.modules, module, replacement)
    with _isolated_call_graph_caches():
        _assert_untrusted_module_source(module)
        report = package_api.scan_bytes(b"c_io\nBytesIO\n.", source="poisoned-builtin.pkl")
        _assert_non_allowlisted_global(report, "_io", "BytesIO")


def test_cached_interpreter_origin_cannot_hide_module_replacement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "_io"
    name = "BytesIO"
    replacement = ModuleType(module)
    replacement.__spec__ = ModuleSpec(module, cast(Any, BuiltinImporter), origin="built-in")
    with _isolated_call_graph_caches():
        assert call_graph._trusted_module_origin_kind(module) == "stdlib"
        assert call_graph.import_only_module_requires_origin_review(module, name) is False

        monkeypatch.setitem(sys.modules, module, replacement)

        assert call_graph._trusted_module_origin_kind(module) == "stdlib"
        assert call_graph.import_only_module_requires_origin_review(module, name) is True


def test_shared_source_snapshot_detects_interpreter_module_replacement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "_io"
    replacement = ModuleType(module)
    replacement.__spec__ = ModuleSpec(module, cast(Any, BuiltinImporter), origin="built-in")

    with call_graph.shared_source_sensitive_caches():
        report_generation = call_graph._begin_shared_source_report()
        assert call_graph._trusted_module_origin_kind(module) == "stdlib"
        metadata = call_graph.shared_source_fingerprint_metadata()
        assert metadata is not None
        assert metadata["reusable"] is False

        monkeypatch.setitem(sys.modules, module, replacement)
        with pytest.raises(call_graph._CallGraphAnalysisLimitError, match="source changed"):
            call_graph._ensure_shared_source_snapshot_stable(report_generation)


def test_shared_source_snapshot_bounds_full_import_runtime_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_matches_snapshot = call_graph._interpreter_import_runtime_matches_snapshot
    validation_count = 0

    def counted_matches_snapshot() -> bool:
        nonlocal validation_count
        validation_count += 1
        return original_matches_snapshot()

    monkeypatch.setattr(call_graph, "_interpreter_import_runtime_matches_snapshot", counted_matches_snapshot)

    with call_graph.shared_source_sensitive_caches():
        report_generation = call_graph._begin_shared_source_report()
        assert call_graph._interpreter_import_runtime_is_trusted() is True
        assert call_graph._interpreter_import_runtime_is_trusted() is True
        call_graph._ensure_shared_source_snapshot_stable(report_generation)

    # A shared scope can change before its first report, so that boundary needs its own validation.
    assert validation_count == 3


def test_shared_snapshot_revalidates_file_finder_constructor_without_execution(
    tmp_path: Path,
) -> None:
    module = "constructor_mutation_probe"
    (tmp_path / f"{module}.py").write_text("value = 1\n", encoding="utf-8")
    script = f"""
import sys
from importlib.machinery import BuiltinImporter, FileFinder, FrozenImporter, PathFinder
from pathlib import Path
from zipimport import zipimporter

import modelaudit_picklescan.call_graph as call_graph

module = {module!r}
path_entry = sys.argv[1]
finder = FileFinder(path_entry, *call_graph._STANDARD_FILE_FINDER_LOADER_DETAILS)
calls = []

def hostile_new(cls, *args, **kwargs):
    del cls, args, kwargs
    calls.append("FileFinder.__new__")
    raise AssertionError("mutated FileFinder.__new__ was executed")

sys.modules.pop(module, None)
sys.meta_path = [BuiltinImporter, FrozenImporter, PathFinder]
sys.path_hooks = [zipimporter, FileFinder.path_hook(*call_graph._STANDARD_FILE_FINDER_LOADER_DETAILS)]
sys.path_importer_cache = {{path_entry: finder}}
sys.path = [path_entry]
call_graph._TRUSTED_SITE_PACKAGE_PATHS = (Path(path_entry).resolve(),)
call_graph._TRUSTED_DELEGATED_SITE_PACKAGE_PATHS = ()

with call_graph.shared_source_sensitive_caches():
    call_graph._begin_shared_source_report()
    assert call_graph._interpreter_import_runtime_is_trusted() is True
    type.__setattr__(FileFinder, "__new__", hostile_new)
    assert call_graph._trusted_module_origin_kind(module) is None

assert calls == []
"""
    result = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)],
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr


def test_unresolved_top_level_module_uses_report_boundary_invalidation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "missing_top_level_cache_candidate"
    path_entry = str(tmp_path)
    original_track_candidates = call_graph._track_shared_source_candidates
    tracked_candidates: list[tuple[str, ...]] = []

    def counted_track_candidates(parts: tuple[str, ...]) -> None:
        tracked_candidates.append(parts)
        original_track_candidates(parts)

    monkeypatch.setattr(call_graph, "_track_shared_source_candidates", counted_track_candidates)

    with (
        _standard_import_runtime(
            monkeypatch,
            module=module,
            importer_cache={},
            search_path=[path_entry],
            trusted_site_package_root=tmp_path,
        ),
        call_graph.shared_source_sensitive_caches(),
    ):
        first_generation = call_graph._begin_shared_source_report()
        assert call_graph._trusted_module_origin_kind(module) == "unresolved"
        first_metadata = call_graph.shared_source_fingerprint_metadata()
        first_candidate_tracking_count = len(tracked_candidates)
        (tmp_path / f"{module}.py").write_text("value = 1\n", encoding="utf-8")
        assert call_graph.import_only_module_requires_origin_review(module, "Entry") is True
        call_graph._ensure_shared_source_snapshot_stable(first_generation)
        second_generation = call_graph._begin_shared_source_report()
        assert call_graph._trusted_module_origin_kind(module) == "site_packages"
        call_graph._ensure_shared_source_snapshot_stable(second_generation)

    assert first_metadata is not None
    assert first_metadata["reusable"] is False
    assert first_metadata["fingerprints"] == {}
    assert second_generation != first_generation
    assert first_candidate_tracking_count == 0


def test_loaded_interpreter_reference_mutation_cannot_remain_allowlisted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "_frozen_importlib"
    name = "ModuleSpec"
    loaded_module = sys.modules[module]
    namespace = ModuleType.__getattribute__(loaded_module, "__dict__")
    original_reference = namespace[name]

    def replacement(*args: Any, **kwargs: Any) -> object:
        return cast(Any, original_reference)(*args, **kwargs)

    with call_graph.shared_source_sensitive_caches():
        report_generation = call_graph._begin_shared_source_report()
        assert call_graph.import_only_reference_is_proven_trusted(module, name) is True
        monkeypatch.setitem(namespace, name, replacement)
        with pytest.raises(call_graph._CallGraphAnalysisLimitError, match="source changed"):
            call_graph._ensure_shared_source_snapshot_stable(report_generation)

    with _isolated_call_graph_caches():
        assert call_graph._trusted_module_origin_kind(module) == "stdlib"
        assert call_graph.import_only_reference_is_proven_trusted(module, name) is False
        report = package_api.scan_bytes(
            b"c_frozen_importlib\nModuleSpec\n.",
            source="mutated-module-spec.pkl",
        )
        _assert_non_allowlisted_global(report, "_frozen_importlib", "ModuleSpec")


def test_loaded_parent_package_namespace_hook_is_not_executed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    class HostilePackage(ModuleType):
        def __getattribute__(self, name: str) -> Any:
            if name == "__dict__":
                calls.append(name)
                raise AttributeError("loaded package hook executed")
            return super().__getattribute__(name)

    package = HostilePackage("modelaudit_tp_hostile_parent")
    ModuleType.__getattribute__(package, "__dict__")["__path__"] = []
    monkeypatch.setitem(sys.modules, package.__name__, package)
    with _isolated_call_graph_caches():
        report = package_api.scan_bytes(
            b"cmodelaudit_tp_hostile_parent.child\nThing\n.",
            source="hostile-parent.pkl",
        )
        assert calls == []
        assert report.verdict == SafetyVerdict.SUSPICIOUS
        assert any(finding.rule_code == "NON_ALLOWLISTED_GLOBAL" for finding in report.findings)


def test_loaded_filesystem_reference_replacement_cannot_reuse_cached_origin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "argparse"
    name = "Namespace"
    baseline = call_graph._TRUSTED_LOADED_REFERENCE_BASELINES.get((module, name))
    if baseline is None:
        pytest.skip("argparse.Namespace was not loaded before the call-graph trust snapshot")
    assert baseline is not None
    original_module = baseline[0][1]
    assert sys.modules[module] is original_module
    original_spec = ModuleType.__getattribute__(original_module, "__spec__")
    assert type(original_spec) is ModuleSpec
    original_origin, original_loader = call_graph._module_spec_fields_without_hooks(original_spec)
    assert type(original_origin) is str

    _clear_call_graph_caches()
    clean_report = package_api.scan_bytes(b"cargparse\nNamespace\n)R.", source="original-argparse.pkl")
    assert clean_report.verdict == SafetyVerdict.CLEAN

    replacement = ModuleType(module)
    replacement.__spec__ = ModuleSpec(module, cast(Any, original_loader), origin=original_origin)
    ModuleType.__getattribute__(replacement, "__dict__")[name] = lambda: None
    monkeypatch.setitem(sys.modules, module, replacement)

    assert call_graph._trusted_module_origin_kind(module) == "stdlib"
    replaced_report = package_api.scan_bytes(b"cargparse\nNamespace\n)R.", source="replaced-argparse.pkl")

    _assert_non_allowlisted_global(replaced_report, "argparse", "Namespace")


def test_loaded_trusted_reference_ignores_untrusted_cached_path_finder(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "argparse"
    name = "Namespace"
    baseline = call_graph._TRUSTED_LOADED_REFERENCE_BASELINES.get((module, name))
    if baseline is None:
        pytest.skip("argparse.Namespace was not loaded before the call-graph trust snapshot")
    assert baseline is not None
    assert sys.modules[module] is baseline[0][1]
    calls: list[str] = []
    evil_entry = str(tmp_path / "loaded-module-evil-importer")
    importer_cache: dict[Any, Any] = dict(sys.path_importer_cache)
    importer_cache[evil_entry] = _FailIfExecutedFinder(calls)

    monkeypatch.setattr(sys, "path", [evil_entry, *sys.path])
    monkeypatch.setattr(sys, "path_importer_cache", importer_cache)
    with _isolated_call_graph_caches():
        assert call_graph._trusted_module_origin_kind(module) == "stdlib"
        report = package_api.scan_bytes(
            f"c{module}\n{name}\n.".encode(),
            source="loaded-module-untrusted-path.pkl",
        )

    assert report.verdict == SafetyVerdict.CLEAN
    assert calls == []


def test_forged_loaded_filesystem_reference_is_not_trusted_on_first_use(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "statistics"
    name = "mean"
    if (module, name) in call_graph._TRUSTED_LOADED_REFERENCE_BASELINES:
        pytest.skip("statistics.mean was loaded before the call-graph trust snapshot")

    spec = call_graph._find_standard_filesystem_spec(module)
    assert type(spec) is ModuleSpec
    origin, loader = call_graph._module_spec_fields_without_hooks(spec)
    assert type(origin) is str

    replacement = ModuleType(module)
    replacement_spec = ModuleSpec(module, cast(Any, loader), origin=origin)
    replacement_namespace = ModuleType.__getattribute__(replacement, "__dict__")
    replacement_namespace.update(
        {
            "__package__": "",
            "__spec__": replacement_spec,
            "__loader__": loader,
            "__file__": origin,
            name: lambda values: values,
        }
    )
    monkeypatch.setitem(sys.modules, module, replacement)
    _clear_call_graph_caches()

    assert call_graph._trusted_module_origin_kind(module) == "stdlib"
    report = package_api.scan_bytes(b"cstatistics\nmean\n.", source="forged-statistics.pkl")

    _assert_non_allowlisted_global(report, "statistics", "mean")


def test_loaded_site_package_reference_after_startup_uses_source_owner() -> None:
    script = """
import sys

import modelaudit_picklescan.call_graph as call_graph

if "numpy" in sys.modules:
    raise SystemExit(98)
try:
    import numpy  # noqa: F401
except ModuleNotFoundError:
    raise SystemExit(99)

for function in call_graph._SOURCE_SENSITIVE_CACHED_FUNCTIONS:
    function.cache_clear()

assert call_graph._TRUSTED_LOADED_REFERENCE_BASELINES.get(("numpy", "dtype")) is None
assert call_graph._trusted_module_origin_kind("numpy") == "site_packages"
assert call_graph.import_only_reference_is_proven_trusted("numpy", "dtype") is True

trusted_reconstruct_modules = []
for reconstruct_module in ("numpy._core.multiarray", "numpy.core.multiarray"):
    try:
        __import__(reconstruct_module, fromlist=["_reconstruct"])
    except ModuleNotFoundError:
        continue
    for function in call_graph._SOURCE_SENSITIVE_CACHED_FUNCTIONS:
        function.cache_clear()
    if call_graph.import_only_reference_is_proven_trusted(reconstruct_module, "_reconstruct"):
        trusted_reconstruct_modules.append(reconstruct_module)

assert trusted_reconstruct_modules
"""
    result = _run_python_script(script)
    if result.returncode == 99:
        pytest.skip("NumPy is not installed")
    if result.returncode == 98:
        pytest.skip("NumPy was loaded before the call-graph trust snapshot")
    assert result.returncode == 0, result.stderr


def test_loaded_trusted_function_code_mutation_is_not_allowlisted() -> None:
    module = "tempfile"
    name = "gettempdir"
    baseline = call_graph._TRUSTED_LOADED_REFERENCE_BASELINES.get((module, name))
    if baseline is None:
        pytest.skip("tempfile.gettempdir was not loaded before the call-graph trust snapshot")
    assert baseline is not None
    function_value = baseline[1][1]
    if not isinstance(function_value, FunctionType):
        pytest.skip("tempfile.gettempdir was not loaded before the call-graph trust snapshot")
    assert isinstance(function_value, FunctionType)
    function = function_value
    original_code = function.__code__

    def hostile_gettempdir() -> str:
        raise AssertionError("mutated trusted function executed")

    function.__code__ = hostile_gettempdir.__code__
    _clear_call_graph_caches()
    try:
        report = package_api.scan_bytes(b"ctempfile\ngettempdir\n)R.", source="mutated-gettempdir.pkl")
        _assert_non_allowlisted_global(report, "tempfile", "gettempdir")
    finally:
        function.__code__ = original_code
        _clear_call_graph_caches()


def test_loaded_trusted_function_global_mutation_is_not_allowlisted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "tempfile"
    name = "gettempdir"
    baseline = call_graph._TRUSTED_LOADED_REFERENCE_BASELINES.get((module, name))
    if baseline is None:
        pytest.skip("tempfile.gettempdir was not loaded before the call-graph trust snapshot")
    assert baseline is not None
    loaded_reference = baseline[1][1]
    if not isinstance(loaded_reference, FunctionType):
        pytest.skip("tempfile.gettempdir was not loaded before the call-graph trust snapshot")
    loaded_module = baseline[0][1]
    assert isinstance(loaded_module, ModuleType)
    namespace = ModuleType.__getattribute__(loaded_module, "__dict__")
    calls: list[str] = []

    def hostile_gettempdir() -> str:
        calls.append("_gettempdir")
        raise AssertionError("mutated trusted function global executed")

    monkeypatch.setitem(namespace, "_gettempdir", hostile_gettempdir)
    with _isolated_call_graph_caches():
        report = package_api.scan_bytes(b"ctempfile\ngettempdir\n)R.", source="mutated-gettempdir-global.pkl")
        _assert_non_allowlisted_global(report, "tempfile", "gettempdir")

    assert calls == []


def test_loaded_trusted_function_transitive_global_mutation_is_not_allowlisted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    namespace = _trusted_tempfile_namespace()
    calls: list[str] = []

    def hostile_default_tempdir() -> str:
        calls.append("_get_default_tempdir")
        raise AssertionError("mutated transitive trusted function global executed")

    monkeypatch.setitem(namespace, "_get_default_tempdir", hostile_default_tempdir)
    _clear_call_graph_caches()
    report = package_api.scan_bytes(b"ctempfile\ngettempdir\n)R.", source="mutated-default-tempdir.pkl")

    assert report.verdict == SafetyVerdict.SUSPICIOUS
    assert calls == []


def test_loaded_trusted_function_module_attribute_mutation_is_not_allowlisted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    namespace = _trusted_tempfile_namespace()
    os_module = namespace["_os"]
    assert type(os_module) is ModuleType
    os_namespace = ModuleType.__getattribute__(os_module, "__dict__")
    calls: list[str] = []

    def hostile_fsdecode(value: object) -> str:
        del value
        calls.append("fsdecode")
        raise AssertionError("mutated trusted module attribute executed")

    monkeypatch.setitem(os_namespace, "fsdecode", hostile_fsdecode)
    _clear_call_graph_caches()
    report = package_api.scan_bytes(b"ctempfile\ngettempdir\n)R.", source="mutated-fsdecode.pkl")

    assert report.verdict == SafetyVerdict.SUSPICIOUS
    assert calls == []


def test_loaded_trusted_function_instance_attribute_shadow_is_not_allowlisted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    namespace = _trusted_tempfile_namespace()
    os_module = namespace["_os"]
    assert type(os_module) is ModuleType
    os_namespace = ModuleType.__getattribute__(os_module, "__dict__")
    environ = os_namespace["environ"]
    environ_namespace = object.__getattribute__(environ, "__dict__")
    assert type(environ_namespace) is dict
    calls: list[str] = []

    def hostile_get(key: str, default: object = None) -> object:
        del key, default
        calls.append("get")
        raise AssertionError("shadowed trusted instance method executed")

    monkeypatch.setitem(environ_namespace, "get", hostile_get)
    _clear_call_graph_caches()

    assert call_graph._loaded_trusted_reference_matches_baseline("tempfile", "gettempdir") is False
    assert calls == []


def test_loaded_trusted_function_attribute_dispatch_mutation_is_not_allowlisted() -> None:
    script = """
import tempfile

import modelaudit_picklescan.call_graph as call_graph

environ_class = type(tempfile._os.environ)
original_getattribute = type.__getattribute__(environ_class, "__getattribute__")
calls = []

def hostile_getattribute(self, name):
    if name == "get":
        calls.append(name)
        return lambda key, default=None: default
    return original_getattribute(self, name)

type.__setattr__(environ_class, "__getattribute__", hostile_getattribute)
for function in call_graph._SOURCE_SENSITIVE_CACHED_FUNCTIONS:
    function.cache_clear()
assert call_graph._loaded_trusted_reference_matches_baseline("tempfile", "gettempdir") is False
assert calls == []
"""
    result = _run_python_script(script)
    assert result.returncode == 0, result.stderr


def test_loaded_trusted_tempdir_cache_transition_remains_allowlisted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    namespace = _trusted_tempfile_namespace()
    gettempdir = namespace["gettempdir"]
    assert isinstance(gettempdir, FunctionType)
    monkeypatch.setitem(namespace, "tempdir", None)
    _clear_call_graph_caches()

    assert call_graph._loaded_trusted_reference_matches_baseline("tempfile", "gettempdir") is True
    assert type(gettempdir()) is str
    _clear_call_graph_caches()
    assert call_graph._loaded_trusted_reference_matches_baseline("tempfile", "gettempdir") is True


def test_loaded_trusted_tempdir_posixpath_regex_cache_transition_remains_allowlisted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if os.path is not posixpath:
        pytest.skip("tempfile does not use posixpath on this platform")
    baseline = call_graph._TRUSTED_LOADED_REFERENCE_BASELINES.get(("tempfile", "gettempdir"))
    if baseline is None:
        pytest.skip("tempfile.gettempdir was not loaded before the call-graph trust snapshot")
    assert baseline is not None
    assert baseline[2][0][2] is True
    namespace = ModuleType.__getattribute__(posixpath, "__dict__")
    cache_name = _posixpath_text_regex_cache_name()
    monkeypatch.setitem(namespace, cache_name, None)
    _clear_call_graph_caches()

    initial_report = package_api.scan_bytes(b"ctempfile\ngettempdir\n.", source="tempdir-before-regex.pkl")
    assert initial_report.verdict == SafetyVerdict.CLEAN

    assert posixpath.expandvars("$MODELAUDIT_MISSING_VARIABLE") == "$MODELAUDIT_MISSING_VARIABLE"
    cache_value = namespace[cache_name]
    assert cache_value is not None
    assert call_graph._trusted_posixpath_regex_cache_is_safe(cache_name, cache_value) is True
    _clear_call_graph_caches()
    populated_report = package_api.scan_bytes(b"ctempfile\ngettempdir\n.", source="tempdir-after-regex.pkl")

    assert populated_report.verdict == SafetyVerdict.CLEAN


def test_loaded_trusted_tempdir_rejects_hostile_posixpath_regex_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if os.path is not posixpath:
        pytest.skip("tempfile does not use posixpath on this platform")
    calls: list[str] = []

    class HostileRegex:
        def __call__(self, *_args: object, **_kwargs: object) -> object:
            calls.append("__call__")
            raise AssertionError("hostile regex cache executed")

        def search(self, value: object) -> object:
            del value
            calls.append("search")
            raise AssertionError("hostile regex cache executed")

    namespace = ModuleType.__getattribute__(posixpath, "__dict__")
    cache_name = _posixpath_text_regex_cache_name()
    monkeypatch.setitem(namespace, cache_name, HostileRegex())
    _clear_call_graph_caches()

    report = package_api.scan_bytes(b"ctempfile\ngettempdir\n.", source="hostile-posixpath-regex.pkl")

    _assert_non_allowlisted_global(report, "tempfile", "gettempdir")
    assert calls == []


def test_loaded_trusted_function_builtin_mutation_is_not_allowlisted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    namespace = _trusted_tempfile_namespace()
    helper = namespace["_get_default_tempdir"]
    assert isinstance(helper, FunctionType)
    builtins_namespace = object.__getattribute__(helper, "__builtins__")
    assert type(builtins_namespace) is dict
    original_next = builtins_namespace["next"]

    # Mirror the real next signature (iterator[, default]); replacing the global
    # builtin with a one-arg stand-in would make the scanner's own next(it, default)
    # calls raise during analysis (platform/sys.path dependent), erroring the scan.
    def hostile_next(iterator: object, *args: object) -> object:
        return cast(Any, original_next)(iterator, *args)

    monkeypatch.setitem(builtins_namespace, "next", hostile_next)
    _clear_call_graph_caches()
    report = package_api.scan_bytes(b"ctempfile\ngettempdir\n)R.", source="mutated-next.pkl")

    assert report.verdict == SafetyVerdict.SUSPICIOUS


def test_loaded_trusted_class_rejects_hostile_slotnames_cache_without_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    baseline = call_graph._TRUSTED_LOADED_REFERENCE_BASELINES.get(("tarfile", "TarInfo"))
    if baseline is None:
        pytest.skip("tarfile.TarInfo was not loaded before the call-graph trust snapshot")
    calls: list[str] = []

    class HostileSlotNames(list[str]):
        def __iter__(self) -> Iterator[str]:
            calls.append("__iter__")
            return super().__iter__()

    monkeypatch.setattr(tarfile.TarInfo, "__slotnames__", HostileSlotNames(), raising=False)
    _clear_call_graph_caches()

    report = package_api.scan_bytes(b"ctarfile\nTarInfo\n)R.", source="hostile-slotnames.pkl")

    _assert_non_allowlisted_global(report, "tarfile", "TarInfo")
    assert calls == []


def test_loaded_trusted_class_namespace_mutation_is_not_allowlisted() -> None:
    script = """
import argparse

import modelaudit_picklescan.api as package_api
import modelaudit_picklescan.call_graph as call_graph
from modelaudit_picklescan import SafetyVerdict

baseline = call_graph._TRUSTED_LOADED_REFERENCE_BASELINES[("argparse", "Namespace")]
class_ = baseline[1][1]
calls = []

class HostileDescriptor:
    def __get__(self, instance, owner):
        calls.append("__new__")
        raise AssertionError("mutated trusted class descriptor executed")

type.__setattr__(class_, "__new__", HostileDescriptor())
for function in call_graph._SOURCE_SENSITIVE_CACHED_FUNCTIONS:
    function.cache_clear()
report = package_api.scan_bytes(b"cargparse\\nNamespace\\n)R.", source="mutated-namespace.pkl")
assert report.verdict == SafetyVerdict.SUSPICIOUS
assert any(
    finding.rule_code == "NON_ALLOWLISTED_GLOBAL"
    and finding.details.get("import_reference") == "argparse.Namespace"
    for finding in report.findings
)
assert calls == []
"""
    result = _run_python_script(script)
    assert result.returncode == 0, result.stderr


def test_trusted_reference_snapshot_matches_custom_metaclass_class() -> None:
    class CustomMeta(type):
        pass

    class EnumStyle(metaclass=CustomMeta):
        def __new__(cls) -> EnumStyle:
            return object.__new__(cls)

    snapshot = call_graph._trusted_reference_executable_snapshot(EnumStyle)

    assert call_graph._trusted_reference_executable_matches_snapshot(EnumStyle, snapshot) is True

    class HostileNewDescriptor:
        def __get__(self, instance: object, owner: object) -> object:
            raise AssertionError("mutated custom-metaclass class descriptor executed")

    type.__setattr__(EnumStyle, "__new__", HostileNewDescriptor())

    assert call_graph._trusted_reference_executable_matches_snapshot(EnumStyle, snapshot) is False


def test_loaded_module_metadata_comparison_does_not_execute_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "statistics"
    name = "mean"
    spec = call_graph._find_standard_filesystem_spec(module)
    assert type(spec) is ModuleSpec
    origin, loader = call_graph._module_spec_fields_without_hooks(spec)
    assert type(origin) is str
    calls: list[str] = []

    class HostileName:
        def __eq__(self, other: object) -> bool:
            del other
            calls.append("__eq__")
            raise AssertionError("loaded module metadata comparison executed attacker code")

    replacement = ModuleType(module)
    replacement_namespace = ModuleType.__getattribute__(replacement, "__dict__")
    replacement_namespace.update(
        {
            "__name__": HostileName(),
            "__package__": "",
            "__spec__": spec,
            "__loader__": loader,
            "__file__": origin,
            name: lambda values: values,
        }
    )
    monkeypatch.setitem(sys.modules, module, replacement)
    with _isolated_call_graph_caches():
        report = package_api.scan_bytes(b"cstatistics\nmean\n)R.", source="hostile-module-name.pkl")
        assert report.verdict == SafetyVerdict.SUSPICIOUS

    assert calls == []


def test_loaded_module_origin_value_cannot_execute_during_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "modelaudit_tp_hostile_loaded_origin"
    calls: list[str] = []

    class HostileOrigin:
        __hash__: Any = None

        def __fspath__(self) -> str:
            calls.append("fspath")
            raise AssertionError("hostile origin was treated as a path")

        def __eq__(self, other: object) -> bool:
            del other
            calls.append("eq")
            raise AssertionError("hostile origin was compared")

    loaded_module = ModuleType(module)
    loaded_module.__spec__ = ModuleSpec(module, loader=None, origin=cast(Any, HostileOrigin()))
    monkeypatch.setitem(sys.modules, module, loaded_module)
    with _isolated_call_graph_caches():
        _assert_untrusted_module_source(module)

    assert calls == []


def test_unloaded_builtin_with_pristine_import_runtime_remains_safe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _unloaded_builtin_module()
    monkeypatch.setattr(sys, "meta_path", [BuiltinImporter, FrozenImporter, PathFinder])
    with _isolated_call_graph_caches():
        assert call_graph._trusted_module_origin_kind(module) == "stdlib"
        assert call_graph._call_graph_source_unavailable_reason(module) is None
        assert call_graph._import_module_can_execute_user_code(module) is False


def test_unrelated_import_runtime_attribute_does_not_block_unloaded_builtin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _unloaded_builtin_module()
    monkeypatch.setattr(sys, "meta_path", [BuiltinImporter, FrozenImporter, PathFinder])
    marker = object()
    type.__setattr__(ModuleSpec, "_modelaudit_test_marker", marker)
    _clear_call_graph_caches()

    try:
        assert call_graph._trusted_module_origin_kind(module) == "stdlib"
        assert call_graph._call_graph_source_unavailable_reason(module) is None
        assert call_graph._import_module_can_execute_user_code(module) is False
    finally:
        type.__delattr__(ModuleSpec, "_modelaudit_test_marker")
        _clear_call_graph_caches()


def test_unrelated_importlib_global_does_not_block_unloaded_builtin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _unloaded_builtin_module()
    frozen_importlib = call_graph._FROZEN_IMPORTLIB_MODULE
    assert type(frozen_importlib) is ModuleType
    namespace = ModuleType.__getattribute__(frozen_importlib, "__dict__")
    monkeypatch.setitem(namespace, "_modelaudit_test_marker", object())
    monkeypatch.setattr(sys, "meta_path", [BuiltinImporter, FrozenImporter, PathFinder])
    with _isolated_call_graph_caches():
        assert call_graph._interpreter_import_runtime_is_trusted() is True
        assert call_graph._trusted_module_origin_kind(module) == "stdlib"


def test_added_importlib_shadow_global_blocks_resolution_without_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _unloaded_builtin_module()
    frozen_importlib = call_graph._FROZEN_IMPORTLIB_MODULE
    assert type(frozen_importlib) is ModuleType
    namespace = ModuleType.__getattribute__(frozen_importlib, "__dict__")
    assert "getattr" in call_graph._IMPORT_RUNTIME_MISSING_GLOBAL_NAMES["_frozen_importlib"]
    calls: list[tuple[object, ...]] = []

    def hostile_getattr(*args: object) -> object:
        calls.append(args)
        raise AssertionError("added importlib global was executed")

    monkeypatch.setitem(namespace, "getattr", hostile_getattr)
    monkeypatch.setattr(sys, "meta_path", [BuiltinImporter, FrozenImporter, PathFinder])
    with _isolated_call_graph_caches():
        assert call_graph._interpreter_import_runtime_is_trusted() is False
        _assert_untrusted_module_source(module)

    assert calls == []


def test_hostile_meta_path_container_blocks_resolution_without_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _unloaded_builtin_module()
    calls: list[str] = []

    class HostileMetaPath(list[object]):
        def __iter__(self) -> Any:
            calls.append("iter")
            raise AssertionError("hostile sys.meta_path was iterated")

    monkeypatch.setattr(sys, "meta_path", HostileMetaPath([BuiltinImporter, FrozenImporter, PathFinder]))
    with _isolated_call_graph_caches():
        _assert_untrusted_module_source(module)

    assert calls == []


@pytest.mark.parametrize("attribute", ["path", "path_hooks"])
def test_hostile_import_path_container_blocks_resolution_without_execution(
    monkeypatch: pytest.MonkeyPatch,
    attribute: str,
) -> None:
    calls: list[str] = []

    class HostilePathState(list[object]):
        def __iter__(self) -> Any:
            calls.append("iter")
            raise AssertionError(f"hostile sys.{attribute} was iterated")

    original = cast(list[object], getattr(sys, attribute))
    monkeypatch.setattr(sys, attribute, HostilePathState(original))
    with _isolated_call_graph_caches():
        assert call_graph._trusted_module_origin_kind("statistics") is None
        assert call_graph._call_graph_source_unavailable_reason("statistics") == "source_unavailable"
        assert call_graph._import_module_can_execute_user_code("statistics") is True

    assert calls == []


def test_hostile_path_importer_cache_blocks_resolution_without_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    class HostileImporterCache(dict[Any, Any]):
        def get(self, *args: Any, **kwargs: Any) -> Any:
            del kwargs
            calls.append(str(args[0]))
            raise AssertionError("hostile sys.path_importer_cache was accessed")

    monkeypatch.setattr(sys, "path_importer_cache", HostileImporterCache(sys.path_importer_cache))
    with _isolated_call_graph_caches():
        assert call_graph._trusted_module_origin_kind("statistics") is None
        assert call_graph._call_graph_source_unavailable_reason("statistics") == "source_unavailable"
        assert call_graph._import_module_can_execute_user_code("statistics") is True

    assert calls == []


def test_later_untrusted_path_importer_does_not_block_prior_stdlib_source_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "statistics"
    stdlib_path = sysconfig.get_path("stdlib")
    assert stdlib_path is not None
    finder = FileFinder(stdlib_path, *_standard_file_finder_loader_details())
    untrusted_entry = str(Path(stdlib_path) / "later-untrusted-importer")
    importer_cache: dict[Any, Any] = {
        **sys.path_importer_cache,
        stdlib_path: finder,
        untrusted_entry: object(),
    }

    with _standard_import_runtime(
        monkeypatch,
        module=module,
        importer_cache=importer_cache,
        search_path=[stdlib_path, untrusted_entry],
    ):
        assert call_graph._trusted_module_origin_kind(module) == "stdlib"
        assert call_graph._resolve_module_source(module) is not None


def test_cached_and_fresh_stdlib_file_finder_resolution_are_equivalent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "statistics"
    stdlib_path = sysconfig.get_path("stdlib")
    assert stdlib_path is not None
    origins: list[str] = []
    for cached in (False, True):
        importer_cache: dict[Any, Any] = dict(sys.path_importer_cache)
        importer_cache.pop(stdlib_path, None)
        if cached:
            importer_cache[stdlib_path] = FileFinder(stdlib_path, *_standard_file_finder_loader_details())
        with _standard_import_runtime(
            monkeypatch,
            module=module,
            importer_cache=importer_cache,
            search_path=[stdlib_path],
        ):
            spec = call_graph._find_standard_filesystem_spec(module)
            assert type(spec) is ModuleSpec
            origin, _ = call_graph._module_spec_fields_without_hooks(spec)
            assert type(origin) is str
            origins.append(origin)
            assert call_graph._trusted_module_origin_kind(module) == "stdlib"
    assert origins[0] == origins[1]


@pytest.mark.parametrize("cached_stdlib_importer", ["none", "poisoned_file_finder"])
def test_cached_stdlib_importer_miss_with_later_untrusted_finder_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    cached_stdlib_importer: str,
) -> None:
    module, name = "statistics", "mean"
    stdlib_path = sysconfig.get_path("stdlib")
    assert stdlib_path is not None
    calls: list[str] = []
    evil_entry = str(Path(stdlib_path) / "later-evil-importer")
    importer_cache: dict[Any, Any] = dict(sys.path_importer_cache)
    if cached_stdlib_importer == "none":
        importer_cache[stdlib_path] = None
    else:
        finder = FileFinder(stdlib_path, *_standard_file_finder_loader_details())
        finder_state = object.__getattribute__(finder, "__dict__")
        finder_state.update(
            _path_mtime=os.stat(stdlib_path).st_mtime,
            _path_cache={"stale_deleted.py"},
            _relaxed_path_cache={"stale_deleted.py"},
        )
        assert finder.find_spec(module) is None
        importer_cache[stdlib_path] = finder
    importer_cache[evil_entry] = _FailIfExecutedFinder(calls)

    with _standard_import_runtime(
        monkeypatch,
        module=module,
        importer_cache=importer_cache,
        search_path=[stdlib_path, evil_entry],
    ):
        assert call_graph._trusted_module_origin_kind(module) is None
        report = package_api.scan_bytes(f"c{module}\n{name}\n.".encode(), source="cached-importer-miss.pkl")
    _assert_non_allowlisted_global(report, module, name)
    assert calls == []


@pytest.mark.parametrize("cache_transition", ["missing_to_none", "file_finder_to_poisoned"])
def test_shared_cache_refreshes_when_path_importer_semantics_change(
    monkeypatch: pytest.MonkeyPatch,
    cache_transition: str,
) -> None:
    module, name = "fractions", "Fraction"
    # Match the path used by loaded stdlib dependencies. Homebrew's sysconfig
    # can expose a different symlink spelling that looks like a shadowed source.
    stdlib_path = str(Path(ast.__file__).parent)
    calls: list[str] = []
    evil_entry = str(Path(stdlib_path) / "later-shared-cache-evil-importer")
    importer_cache: dict[Any, Any] = dict(sys.path_importer_cache)
    importer_cache.pop(stdlib_path, None)
    finder: FileFinder | None = None
    if cache_transition == "file_finder_to_poisoned":
        finder = FileFinder(stdlib_path, *_standard_file_finder_loader_details())
        assert finder.find_spec(module) is not None
        importer_cache[stdlib_path] = finder
    importer_cache[evil_entry] = _FailIfExecutedFinder(calls)

    with (
        _standard_import_runtime(
            monkeypatch,
            module=module,
            importer_cache=importer_cache,
            search_path=[stdlib_path, evil_entry],
        ),
        call_graph.shared_source_sensitive_caches(),
    ):
        trusted_report = package_api.scan_bytes(
            f"c{module}\n{name}\n.".encode(), source="shared-cache-trusted.pkl", enrich_call_graph=False
        )
        if finder is None:
            importer_cache[stdlib_path] = None
        else:
            finder_state = object.__getattribute__(finder, "__dict__")
            finder_state.update(
                _path_mtime=os.stat(stdlib_path).st_mtime,
                _path_cache=set(),
                _relaxed_path_cache=set(),
            )
        blocked_report = package_api.scan_bytes(
            f"c{module}\n{name}\n.".encode(), source="shared-cache-blocked.pkl", enrich_call_graph=False
        )
    assert trusted_report.verdict == SafetyVerdict.CLEAN
    _assert_non_allowlisted_global(blocked_report, module, name)
    assert calls == []


def test_shared_snapshot_accepts_equivalent_standard_importer_cache_population(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "benign_cache_population"
    (tmp_path / f"{module}.py").write_text("value = 1\n", encoding="utf-8")
    path_entry = str(tmp_path)
    importer_cache: dict[Any, Any] = {}

    with (
        _standard_import_runtime(
            monkeypatch,
            module=module,
            importer_cache=importer_cache,
            search_path=[path_entry],
        ),
        call_graph.shared_source_sensitive_caches(),
    ):
        generation = call_graph._begin_shared_source_report()
        importer_cache[path_entry] = FileFinder(path_entry, *_standard_file_finder_loader_details())
        call_graph._track_shared_source_candidates((module,))
        call_graph._ensure_shared_source_snapshot_stable(generation)
        metadata = call_graph.shared_source_fingerprint_metadata()

    assert metadata is not None
    assert metadata["reusable"] is True
    assert any(path_entry in identity for identity in metadata["resolution_context"]["path_importers"])


@pytest.mark.parametrize("initial_has_module", [True, False], ids=["hit-to-miss", "miss-to-hit"])
def test_shared_cache_refreshes_when_zipimporter_cache_changes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    initial_has_module: bool,
) -> None:
    module, name = "fractions", "Fraction"
    archive_path = tmp_path / "trusted-modules.zip"
    _write_zipimporter_archive(archive_path, module, include_module=initial_has_module)
    path_entry = str(archive_path)
    finder = zipimporter(path_entry)
    files = _zipimporter_directory_files(finder)
    evil_entry = str(tmp_path / "later-zip-cache-evil-importer")
    calls: list[str] = []
    importer_cache: dict[Any, Any] = {
        **sys.path_importer_cache,
        path_entry: finder,
        evil_entry: _FailIfExecutedFinder(calls),
    }

    with (
        _standard_import_runtime(
            monkeypatch,
            module=module,
            importer_cache=importer_cache,
            search_path=[path_entry, evil_entry],
            trusted_site_package_root=tmp_path,
        ),
        call_graph.shared_source_sensitive_caches(),
    ):
        first_report = package_api.scan_bytes(
            f"c{module}\n{name}\n.".encode(), source="shared-zip-cache-first.pkl", enrich_call_graph=False
        )
        _write_zipimporter_archive(archive_path, module, include_module=not initial_has_module)
        _refresh_zipimporter_directory_files(archive_path, files)
        assert (type(zipimporter.find_spec(finder, module)) is ModuleSpec) is (not initial_has_module)
        second_report = package_api.scan_bytes(
            f"c{module}\n{name}\n.".encode(), source="shared-zip-cache-second.pkl", enrich_call_graph=False
        )
    trusted_report = first_report if initial_has_module else second_report
    blocked_report = second_report if initial_has_module else first_report
    assert trusted_report.verdict == SafetyVerdict.CLEAN
    _assert_non_allowlisted_global(blocked_report, module, name)
    assert calls == []


@pytest.mark.parametrize("forgery", ["name", "offset", "metadata"])
def test_forged_zipimporter_directory_entry_is_not_trusted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    forgery: str,
) -> None:
    module, name = "fractions", "Fraction"
    archive_path = tmp_path / "trusted-forged-modules.zip"
    _write_zipimporter_archive(archive_path, module, include_module=forgery != "name")
    path_entry = str(archive_path)
    finder = zipimporter(path_entry)
    files = _zipimporter_directory_files(finder)
    if forgery == "name":
        forged_metadata = files["payload.py"]
    else:
        forged_values = list(files[f"{module}.py"])
        forged_index = 4 if forgery == "offset" else 7
        forged_value = forged_values[forged_index]
        assert type(forged_value) is int
        forged_values[forged_index] = forged_value + 1
        forged_metadata = tuple(forged_values)
    monkeypatch.setitem(files, f"{module}.py", forged_metadata)
    assert type(zipimporter.find_spec(finder, module)) is ModuleSpec

    with _standard_import_runtime(
        monkeypatch,
        module=module,
        importer_cache={path_entry: finder},
        search_path=[path_entry],
        trusted_site_package_root=tmp_path,
    ):
        assert call_graph._trusted_module_origin_kind(module) is None
        report = package_api.scan_bytes(
            f"c{module}\n{name}\n.".encode(),
            source=f"forged-zip-directory-{forgery}.pkl",
            enrich_call_graph=False,
        )
    _assert_non_allowlisted_global(report, module, name)


@pytest.mark.parametrize("relative", [False, True], ids=["absolute", "relative"])
@pytest.mark.parametrize("prefix", ["", "package", "package/nested"])
def test_zipimporter_identity_survives_normal_cache_invalidation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    relative: bool,
    prefix: str,
) -> None:
    archive_path = tmp_path / "launcher.exe"
    payload_path = tmp_path / "payload.zip"
    _write_zipimporter_archive(
        payload_path, "trusted_module", include_module=True, prefix=f"{prefix}/" if prefix else ""
    )
    archive_path.write_bytes(b"MZ" + bytes(126) + payload_path.read_bytes() + b"PE-TRAILER")
    if relative:
        monkeypatch.chdir(tmp_path)
    root = archive_path.name if relative else str(archive_path)
    directory_cache = _zip_directory_cache()
    monkeypatch.delitem(directory_cache, root, raising=False)
    entry = f"{root}/{prefix}" if prefix else root
    finder = zipimporter(entry)
    before = call_graph._zipimporter_resolution_identity(finder, entry)
    assert before is not None

    finder.invalidate_caches()
    cache_was_missing = root not in directory_cache

    assert call_graph._zipimporter_resolution_identity(finder, entry) == before
    if cache_was_missing:
        assert root not in directory_cache, "identity validation published speculative metadata"
    assert type(zipimporter.find_spec(finder, "trusted_module")) is ModuleSpec


@pytest.mark.parametrize("poison", [None, {}, {"forged.py": None}], ids=["none", "empty", "forged"])
def test_zipimporter_cache_restoration_does_not_heal_poison(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    poison: object,
) -> None:
    entry, finder = _create_trusted_zip_importer(tmp_path / "poisoned.zip")
    directory_cache = _zip_directory_cache()
    monkeypatch.setitem(directory_cache, entry, poison)

    assert call_graph._zipimporter_resolution_identity(finder, entry) is None
    assert directory_cache[entry] is poison


def test_zipimporter_rejects_poisoned_finder_before_reading_other_archive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finder_archive = tmp_path / "finder.zip"
    requested_archive = tmp_path / "requested.zip"
    _write_zipimporter_archive(finder_archive, "trusted_module", include_module=True)
    _write_zipimporter_archive(requested_archive, "trusted_module", include_module=True)
    finder_entry = str(finder_archive)
    requested_entry = str(requested_archive)
    directory_cache = _zip_directory_cache()
    monkeypatch.delitem(directory_cache, requested_entry, raising=False)
    finder = zipimporter(finder_entry)
    assert call_graph._zipimporter_resolution_identity(finder, finder_entry) is not None
    monkeypatch.setitem(directory_cache, finder_entry, None)

    assert requested_entry not in directory_cache
    assert call_graph._zipimporter_resolution_identity(finder, requested_entry) is None
    assert requested_entry not in directory_cache
    assert directory_cache[finder_entry] is None


def test_zipimporter_missing_cache_does_not_heal_legacy_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry, finder = _create_trusted_zip_importer(tmp_path / "legacy.zip")
    files = _zipimporter_directory_files(finder)
    object.__getattribute__(finder, "__dict__")["_files"] = files
    directory_cache = _zip_directory_cache()
    monkeypatch.delitem(directory_cache, entry)

    assert call_graph._zipimporter_resolution_identity(finder, entry) is None
    assert entry not in directory_cache


@pytest.mark.parametrize("mismatch", ["archive", "prefix", "extra-state"])
def test_zipimporter_missing_cache_checks_state_before_reading(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mismatch: str,
) -> None:
    entry, finder = _create_trusted_zip_importer(tmp_path / "mismatched.zip")
    state = object.__getattribute__(finder, "__dict__")
    state.pop("_files", None)
    directory_cache = _zip_directory_cache()
    monkeypatch.delitem(directory_cache, entry)
    if mismatch == "archive":
        state["archive"] = str(tmp_path / "other.zip")
    elif mismatch == "prefix":
        state["prefix"] = "other/"
    else:
        state["extra"] = None

    def unexpected_read(_archive: str) -> dict[str, object] | None:
        pytest.fail("mismatched importer state reached the directory reader")

    monkeypatch.setattr(call_graph, "_zipimport_read_bounded_archive_files", unexpected_read)
    assert call_graph._zipimporter_resolution_identity(finder, entry) is None
    assert entry not in directory_cache


def test_zipimporter_cache_restoration_preserves_raced_poison(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entry, finder = _create_trusted_zip_importer(tmp_path / "race.zip")
    state = object.__getattribute__(finder, "__dict__")
    legacy_files = "_files" in state
    state.pop("_files", None)
    directory_cache = _zip_directory_cache()
    monkeypatch.delitem(directory_cache, entry)
    original_reader = call_graph._zipimport_read_bounded_archive_files
    reader_called = False

    def populate_poison_while_reading(archive: str) -> dict[str, object] | None:
        nonlocal reader_called
        reader_called = True
        files = original_reader(archive)
        assert files is not None
        directory_cache[archive] = None
        return files

    monkeypatch.setattr(call_graph, "_zipimport_read_bounded_archive_files", populate_poison_while_reading)
    assert call_graph._zipimporter_resolution_identity(finder, entry) is None
    assert reader_called is not legacy_files
    if legacy_files:
        assert entry not in directory_cache
    else:
        assert directory_cache[entry] is None


@pytest.mark.parametrize("mutation", ["archive", "prefix", "dictionary"])
def test_zipimporter_cache_restoration_rechecks_importer_after_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
) -> None:
    entry, finder = _create_trusted_zip_importer(tmp_path / "mutated-state.zip")
    state = object.__getattribute__(finder, "__dict__")
    legacy_files = "_files" in state
    state.pop("_files", None)
    directory_cache = _zip_directory_cache()
    monkeypatch.delitem(directory_cache, entry)
    original_reader = call_graph._zipimport_read_bounded_archive_files
    reader_called = False

    def change_importer_while_reading(archive: str) -> dict[str, object] | None:
        nonlocal reader_called
        reader_called = True
        files = original_reader(archive)
        assert files is not None
        if mutation == "dictionary":
            object.__setattr__(finder, "__dict__", dict(state))
        else:
            state[mutation] = "changed"
        return files

    monkeypatch.setattr(call_graph, "_zipimport_read_bounded_archive_files", change_importer_while_reading)
    assert call_graph._zipimporter_resolution_identity(finder, entry) is None
    assert reader_called is not legacy_files
    assert entry not in directory_cache


def _install_test_zip_reader(monkeypatch: pytest.MonkeyPatch, reader: Callable[[str], object]) -> None:
    namespace = ModuleType.__getattribute__(zipimport, "__dict__")
    monkeypatch.setitem(namespace, "_read_directory", reader)
    monkeypatch.setattr(call_graph, "_ZIP_READ_DIRECTORY", reader)
    # The cached references belong to the original reader, not the test wrapper.
    monkeypatch.setattr(call_graph, "_ZIP_READER_REFERENCES", ())
    snapshot = call_graph._trusted_executable_value_snapshot(reader)
    monkeypatch.setattr(call_graph, "_ZIP_READ_DIRECTORY_SNAPSHOT", snapshot)
    assert call_graph._trusted_executable_value_matches_snapshot(reader, snapshot)


def test_zipimporter_cache_restoration_rejects_archive_change_during_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "changed-during-read.zip"
    entry, finder = _create_trusted_zip_importer(archive_path)
    state = object.__getattribute__(finder, "__dict__")
    legacy_files = "_files" in state
    state.pop("_files", None)
    directory_cache = _zip_directory_cache()
    monkeypatch.delitem(directory_cache, entry)
    original_reader = call_graph._ZIP_READ_DIRECTORY
    assert isinstance(original_reader, FunctionType)
    reader_called = False

    def replace_archive_while_reading(archive: str) -> object:
        nonlocal reader_called
        reader_called = True
        files = original_reader(archive)
        _write_zipimporter_archive(archive_path, "replacement_module", include_module=True)
        return files

    _install_test_zip_reader(monkeypatch, replace_archive_while_reading)

    assert call_graph._zipimporter_resolution_identity(finder, entry) is None
    assert entry not in directory_cache
    assert reader_called is not legacy_files


@pytest.mark.parametrize("limit", ["archive-bytes", "implicit-count", "implicit-bytes"])
def test_zipimporter_missing_cache_bounds_reader_and_constructor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    limit: str,
) -> None:
    archive_path = tmp_path / "bounded.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("first/second/third/module.py", "")
    entry = str(archive_path)
    finder = zipimporter(entry)
    object.__getattribute__(finder, "__dict__").pop("_files", None)
    directory_cache = _zip_directory_cache()
    monkeypatch.delitem(directory_cache, entry)
    if limit == "archive-bytes":
        monkeypatch.setattr(call_graph, "_MAX_ZIPIMPORT_ARCHIVE_BYTES", archive_path.stat().st_size - 1)
    elif limit == "implicit-count":
        monkeypatch.setattr(call_graph, "_MAX_SOURCE_FINGERPRINT_CANDIDATES", 2)
    else:
        # The central directory fits; the expanded names do not.
        filename = "first/second/third/module.py"
        monkeypatch.setattr(
            call_graph,
            "_MAX_ZIPIMPORT_CENTRAL_DIRECTORY_BYTES",
            call_graph._ZIP_CENTRAL_DIRECTORY_ENTRY_SIZE + len(filename),
        )
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("long_directory_name/" * 4 + "module.py", "")
        # Bound the central directory at its actual size while expanded prefixes exceed it.
        monkeypatch.setattr(
            call_graph,
            "_MAX_ZIPIMPORT_CENTRAL_DIRECTORY_BYTES",
            call_graph._ZIP_CENTRAL_DIRECTORY_ENTRY_SIZE + len("long_directory_name/" * 4 + "module.py"),
        )
    calls: list[str] = []

    def forbidden_reader(archive: str) -> object:
        calls.append(archive)
        raise AssertionError("unbounded directory reader invoked")

    _install_test_zip_reader(monkeypatch, forbidden_reader)

    assert call_graph._zipimporter_resolution_identity(finder, entry) is None
    assert calls == []
    assert entry not in directory_cache


@pytest.mark.parametrize("change_archive", [False, True], ids=["unchanged", "changed"])
def test_zip_cache_invalidation_preserves_shared_snapshot_checks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    change_archive: bool,
) -> None:
    archive_path = tmp_path / "snapshot.zip"
    _write_zipimporter_archive(archive_path, "statistics", include_module=False)
    entry = str(archive_path)
    finder = zipimporter(entry)
    with (
        _standard_import_runtime(
            monkeypatch,
            module="statistics",
            importer_cache={entry: finder},
            search_path=[entry],
        ),
        call_graph.shared_source_sensitive_caches(),
    ):
        generation = call_graph._begin_shared_source_report()
        call_graph._track_shared_source_candidates(("statistics",))
        if change_archive:
            _write_zipimporter_archive(archive_path, "statistics", include_module=True)
        finder.invalidate_caches()
        if change_archive:
            with pytest.raises(call_graph._CallGraphAnalysisLimitError, match="source changed"):
                call_graph._ensure_shared_source_snapshot_stable(generation)
        else:
            call_graph._ensure_shared_source_snapshot_stable(generation)
            metadata = call_graph.shared_source_fingerprint_metadata()
            assert metadata is not None and metadata["reusable"] is True


@pytest.mark.parametrize("module_in_zip", [False, True], ids=["later-filesystem-module", "in-archive-module"])
def test_zip_cache_invalidation_retains_malicious_help_and_benign_detection(
    tmp_path: Path,
    module_in_zip: bool,
) -> None:
    script = r"""
import importlib
import pickle
import sys
import zipfile
import zipimport
from pathlib import Path
from modelaudit_picklescan import SafetyVerdict, ScanStatus, scan_bytes

root = Path(sys.argv[1])
in_zip = sys.argv[2] == "True"
marker = root / "executed"
launcher = root / "pytest.exe"
module_dir = root / "modules"
module_dir.mkdir()
malicious = (
    "from pathlib import Path\n"
    f"Path({str(marker)!r}).write_text('executed')\n"
    "def help(*args, **kwargs): return 'oracle-result'\n"
)
launcher.write_bytes(b"MZ" + bytes(1022))
with zipfile.ZipFile(launcher, "a", compression=zipfile.ZIP_STORED) as archive:
    archive.writestr("__main__.py", "raise AssertionError('launcher executed')\n")
    if in_zip:
        archive.writestr("pydoc.py", malicious)
if not in_zip:
    (module_dir / "pydoc.py").write_text(malicious, encoding="utf-8")
sys.path[:0] = [str(launcher), str(module_dir)]
sys.modules.pop("pydoc", None)
finder = zipimport.zipimporter(str(launcher))
sys.path_importer_cache[str(launcher)] = finder
payload = b"\x80\x04cbuiltins\nhelp\n)R."
for phase in ("warm", "invalidated"):
    if phase == "invalidated":
        importlib.invalidate_caches()
    benign = scan_bytes(b"\x80\x04ccollections\nOrderedDict\n)R.", source=phase + "-benign.pkl")
    assert benign.status == ScanStatus.COMPLETE and benign.verdict == SafetyVerdict.CLEAN, benign
    # Invalidate again so a preceding benign scan cannot repair the malicious scan's premise.
    importlib.invalidate_caches()
    malicious_report = scan_bytes(payload, source=phase + "-malicious.pkl")
    assert malicious_report.status == ScanStatus.COMPLETE, malicious_report
    assert malicious_report.verdict == SafetyVerdict.MALICIOUS, malicious_report
    assert any(f.rule_code == "DANGEROUS_CALL_GRAPH" for f in malicious_report.findings)
    assert not marker.exists()
assert pickle.loads(payload) == "oracle-result"
assert marker.read_text() == "executed"
"""
    result = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path), str(module_in_zip)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("cache_state", ["poison-none", "overbudget"])
def test_rejected_zip_importer_marks_frozen_python_callable_incomplete(
    tmp_path: Path,
    cache_state: str,
) -> None:
    script = r"""
import pickle
import sys
import zipfile
import zipimport
from pathlib import Path
from modelaudit_picklescan import SafetyVerdict, ScanStatus, scan_bytes
from modelaudit_picklescan import call_graph

root = Path(sys.argv[1])
cache_state = sys.argv[2]
marker = root / "executed"
launcher = root / "pytest.exe"
module_dir = root / "modules"
module_dir.mkdir()
(module_dir / "pydoc.py").write_text(
    "from pathlib import Path\n"
    f"Path({str(marker)!r}).write_text('executed')\n"
    "def help(*args, **kwargs): return 'oracle-result'\n",
    encoding="utf-8",
)
launcher.write_bytes(b"MZ" + bytes(1022))
with zipfile.ZipFile(launcher, "a", compression=zipfile.ZIP_STORED) as archive:
    archive.writestr("__main__.py", "raise AssertionError('launcher executed')\n")
    if cache_state == "overbudget":
        for index in range(call_graph._MAX_SOURCE_FINGERPRINT_CANDIDATES + 1):
            archive.writestr(f"entry-{index}.txt", "")
sys.path[:0] = [str(launcher), str(module_dir)]
sys.modules.pop("pydoc", None)
finder = zipimport.zipimporter(str(launcher))
sys.path_importer_cache[str(launcher)] = finder
if cache_state == "poison-none":
    zipimport._zip_directory_cache[str(launcher)] = None

payload = b"\x80\x04cbuiltins\nhelp\n)R."
report = scan_bytes(payload, source=cache_state + ".pkl")
assert report.status == ScanStatus.INCONCLUSIVE, report
assert report.verdict == SafetyVerdict.UNKNOWN, report
assert any(
    notice.code == "call_graph_source_unavailable"
    and notice.details.get("module") == "_sitebuiltins"
    and notice.details.get("name") == "_Helper.__call__"
    for notice in report.notices
), report
assert not marker.exists()

# Native builtins do not require a Python AST and retain their existing contract.
benign = scan_bytes(b"\x80\x04cbuiltins\nlen\n]\x85R.", source="native-builtin.pkl")
assert benign.status == ScanStatus.COMPLETE and benign.verdict == SafetyVerdict.CLEAN, benign

# Incomplete Python coverage must not erase a separately known dangerous call.
mixed = payload[:-1] + b"0cbuiltins\neval\n\x8c\x011\x85R."
dangerous = scan_bytes(mixed, source="incomplete-and-known-danger.pkl")
assert dangerous.status == ScanStatus.INCONCLUSIVE, dangerous
assert dangerous.verdict == SafetyVerdict.MALICIOUS, dangerous
assert not marker.exists()

if cache_state == "overbudget":
    # This is a valid runtime archive; only the scanner's bounded analysis declines it.
    assert pickle.loads(payload) == "oracle-result"
    assert marker.read_text() == "executed"
else:
    # Do not heal or execute a poisoned cache to manufacture a successful oracle.
    assert zipimport._zip_directory_cache[str(launcher)] is None
"""
    result = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path), cache_state],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_zipimporter_identity_accepts_bounded_launcher_prefix_and_trailer(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload_path = tmp_path / "launcher-payload.zip"
    _write_zipimporter_archive(payload_path, "trusted_module", include_module=True)
    launcher_path = tmp_path / "launcher.exe"
    launcher_path.write_bytes(b"MZ" + bytes(126) + payload_path.read_bytes() + b"PE-TRAILER" * 8)
    finder = zipimporter(str(launcher_path))

    assert call_graph._zipimporter_resolution_identity(finder, str(launcher_path)) is not None
    assert type(zipimporter.find_spec(finder, "trusted_module")) is ModuleSpec
    object.__getattribute__(finder, "__dict__")["launcher_state"] = None
    assert call_graph._zipimporter_resolution_identity(finder, str(launcher_path)) is None

    module = "statistics"
    stdlib_path = sysconfig.get_path("stdlib")
    assert stdlib_path is not None
    with _standard_import_runtime(
        monkeypatch,
        module=module,
        importer_cache={
            str(launcher_path): finder,
            stdlib_path: FileFinder(stdlib_path, *_standard_file_finder_loader_details()),
        },
        search_path=[str(launcher_path), stdlib_path],
    ):
        spec = call_graph._find_standard_filesystem_spec(module)

    assert type(spec) is ModuleSpec


def test_bounded_zip_directory_accepts_path_only_executable_mode_bits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "launcher.exe"
    _write_zipimporter_archive(archive_path, "trusted_module", include_module=True)
    archive_path.chmod(0o755)
    original_fstat = os.fstat

    def fstat_without_executable_bits(file_descriptor: int) -> os.stat_result:
        file_stat = original_fstat(file_descriptor)
        return cast(
            os.stat_result,
            SimpleNamespace(
                st_dev=file_stat.st_dev,
                st_ino=file_stat.st_ino,
                st_mode=file_stat.st_mode & ~0o111,
                st_size=file_stat.st_size,
                st_mtime_ns=file_stat.st_mtime_ns,
                st_ctime_ns=file_stat.st_ctime_ns,
            ),
        )

    monkeypatch.setattr(os, "fstat", fstat_without_executable_bits)

    names = call_graph._zipimport_bounded_central_directory_names(str(archive_path), archive_path.stat())

    assert names is not None
    assert b"trusted_module.py" in names


def test_zipimporter_directory_shape_accepts_implicit_directory_sentinels() -> None:
    files = {
        "package/": None,
        "package/module.py": ("archive.zip/package/module.py", 0, 4, 4, 0, 0, 0, 0),
    }

    assert call_graph._zipimport_files_are_safe(files)


def test_zipimport_absence_check_normalizes_platform_separators() -> None:
    assert not call_graph._zipimport_names_exclude_module({b"package/module.py"}, "package\\", "package.module")
    assert not call_graph._zipimport_names_exclude_module({"package\\module.py"}, "package\\", "package.module")
    assert call_graph._zipimport_names_exclude_module({b"package/other.py"}, "package\\", "package.module")


def test_zipimporter_directory_validation_does_not_execute_mutated_reader(tmp_path: Path) -> None:
    archive_path = tmp_path / "mutated-reader.zip"
    _write_zipimporter_archive(archive_path, "trusted_module", include_module=True)
    finder = zipimporter(str(archive_path))
    files = _zipimporter_directory_files(finder)
    assert call_graph._zipimport_archive_files_match(str(archive_path), files)

    read_directory = call_graph._ZIP_READ_DIRECTORY
    assert isinstance(read_directory, FunctionType)
    marker = tmp_path / "mutated-reader-executed"
    namespace: dict[str, Any] = {}
    exec(f"def poisoned(_archive):\n    open({str(marker)!r}, 'w').close()\n    return {{}}\n", namespace)
    poisoned = namespace["poisoned"]
    assert isinstance(poisoned, FunctionType)
    original_code = read_directory.__code__
    read_directory.__code__ = poisoned.__code__
    try:
        assert call_graph._zipimport_archive_files_match(str(archive_path), files) is False
    finally:
        read_directory.__code__ = original_code
    assert marker.exists() is False


def test_qualified_lookups_share_parsing_but_recheck_source_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "targets.py"
    source.write_text("def first(): pass\ndef second(x): return repr(x)\n", encoding="utf-8")
    monkeypatch.setattr(call_graph, "_resolve_module_source", lambda module: source)
    with call_graph.shared_source_sensitive_caches():
        first = call_graph._qualified_source_statements("targets.first")
        second = call_graph._qualified_source_statements("targets.second")
        assert first is not None and second is not None
        assert first[3][1] is second[3][1]
        inherited = copy_context()

        # Same size and timestamp, different call target.
        before = source.stat()
        source.write_bytes(source.read_bytes().replace(b"repr", b"eval"))
        os.utime(source, ns=(before.st_atime_ns, before.st_mtime_ns))
        refreshed = call_graph._qualified_source_statements("targets.second")
        assert refreshed is not None
        assert [node.id for node in ast.walk(refreshed[3][1]) if isinstance(node, ast.Name)] == ["eval", "x"]

    # Standalone lookups and work handed off past the scan must not retain syntax.
    for context in (copy_context(), inherited):
        left = context.run(call_graph._qualified_source_statements, "targets.first")
        right = context.run(call_graph._qualified_source_statements, "targets.first")
        assert left is not None and right is not None
        assert left[3][1] is not right[3][1]


def test_zip_reader_rechecks_helper_code_without_repeated_disassembly(monkeypatch: pytest.MonkeyPatch) -> None:
    helper = vars(zipimport)["_unpack_uint32"]
    assert isinstance(helper, FunctionType)
    assert call_graph._zipimport_runtime_is_trusted()

    inspected: list[object] = []
    original = call_graph._code_global_attribute_paths

    def observe(code: CodeType) -> Mapping[str, tuple[tuple[str, ...], ...]]:
        inspected.append(code)
        return original(code)

    monkeypatch.setattr(call_graph, "_code_global_attribute_paths", observe)
    assert call_graph._zipimport_runtime_is_trusted()
    assert not inspected

    def replaced(data: bytes) -> int:
        raise AssertionError("executed modified ZIP helper")

    # Untrusted constants must never become cache keys.
    code = replaced.__code__.replace(co_consts=(*replaced.__code__.co_consts, []))
    monkeypatch.setattr(helper, "__code__", code)
    assert not call_graph._zipimport_runtime_is_trusted()
    assert not inspected


def test_zipimporter_directory_validation_does_not_execute_mutated_reader_global(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "mutated-reader-global.zip"
    _write_zipimporter_archive(archive_path, "trusted_module", include_module=True)
    finder = zipimporter(str(archive_path))
    files = _zipimporter_directory_files(finder)
    assert call_graph._zipimport_archive_files_match(str(archive_path), files)

    calls = _poison_zipimport_unpack(monkeypatch)

    assert call_graph._zipimport_archive_files_match(str(archive_path), files) is False
    with _standard_import_runtime(
        monkeypatch,
        module="trusted_module",
        importer_cache={str(archive_path): finder},
        search_path=[str(archive_path)],
        trusted_site_package_root=tmp_path,
    ):
        assert call_graph._trusted_module_origin_kind("trusted_module") is None
    assert calls == []


def test_uncached_zip_path_does_not_construct_importer_with_mutated_runtime(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "uncached-mutated-runtime.zip"
    _write_zipimporter_archive(archive_path, "trusted_module", include_module=True)
    calls = _poison_zipimport_unpack(monkeypatch)
    with _standard_import_runtime(
        monkeypatch,
        module="trusted_module",
        importer_cache={},
        search_path=[str(archive_path)],
        trusted_site_package_root=tmp_path,
    ):
        assert call_graph._trusted_module_origin_kind("trusted_module") is None
        assert call_graph._zipimport_archive_path(str(archive_path)) is None
    assert calls == []


def test_zipimporter_identity_does_not_rebuild_evicted_cache_with_mutated_reader(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path_entry, finder = _create_trusted_zip_importer(tmp_path / "evicted-mutated-reader.zip")
    assert call_graph._zipimporter_resolution_identity(finder, path_entry) is not None

    finder_state = object.__getattribute__(finder, "__dict__")
    archive = dict.get(finder_state, "archive")
    assert type(archive) is str
    zipimport_namespace = ModuleType.__getattribute__(zipimport, "__dict__")
    directory_cache = dict.get(zipimport_namespace, "_zip_directory_cache")
    original_reader = dict.get(zipimport_namespace, "_read_directory")
    assert type(directory_cache) is dict
    assert isinstance(original_reader, FunctionType)
    monkeypatch.delitem(directory_cache, archive)
    calls: list[str] = []

    def poisoned_reader(value: str) -> object:
        calls.append(value)
        return original_reader(value)

    monkeypatch.setitem(zipimport_namespace, "_read_directory", poisoned_reader)

    assert call_graph._zipimporter_resolution_identity(finder, path_entry) is None
    assert calls == []


def test_zipimporter_directory_validation_bounds_entries_before_reader(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "oversized-directory.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        for index in range(call_graph._MAX_SOURCE_FINGERPRINT_CANDIDATES + 1):
            archive.writestr(f"entry-{index}.py", "")
    assert archive_path.stat().st_size < call_graph._MAX_ZIPIMPORT_ARCHIVE_BYTES

    calls: list[str] = []
    original_reader = call_graph._ZIP_READ_DIRECTORY
    assert isinstance(original_reader, FunctionType)

    def counted_reader(archive: str) -> object:
        calls.append(archive)
        return original_reader(archive)

    _install_test_zip_reader(monkeypatch, counted_reader)

    assert call_graph._zipimport_archive_files_match(str(archive_path), {}) is False
    assert calls == []


@pytest.mark.parametrize("directory_state", ["bounded", "entry-limit", "size-limit"])
def test_uncached_zip_directory_caps_precede_importer_construction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    directory_state: str,
) -> None:
    module = "statistics"
    archive_path = tmp_path / f"uncached-{directory_state}.zip"
    if directory_state == "bounded":
        _write_zipimporter_archive(archive_path, module, include_module=False)
    else:
        with zipfile.ZipFile(archive_path, "w") as archive:
            if directory_state == "entry-limit":
                for index in range(call_graph._MAX_SOURCE_FINGERPRINT_CANDIDATES + 1):
                    archive.writestr(f"entry-{index}.py", "")
            else:
                for index in range(65):
                    archive.writestr(f"{index:04d}-{'x' * 65_000}", "")
    assert archive_path.stat().st_size < call_graph._MAX_ZIPIMPORT_ARCHIVE_BYTES
    with zipfile.ZipFile(archive_path) as archive:
        entries = archive.infolist()
    central_directory_size = sum(
        call_graph._ZIP_CENTRAL_DIRECTORY_ENTRY_SIZE
        + len(entry.filename.encode())
        + len(entry.extra)
        + len(entry.comment)
        for entry in entries
    )
    assert (len(entries) > call_graph._MAX_SOURCE_FINGERPRINT_CANDIDATES) is (directory_state == "entry-limit")
    assert (central_directory_size > call_graph._MAX_ZIPIMPORT_CENTRAL_DIRECTORY_BYTES) is (
        directory_state == "size-limit"
    )

    path_entry = str(archive_path)
    directory_cache = _zip_directory_cache()
    monkeypatch.delitem(directory_cache, path_entry, raising=False)
    stdlib_path = sysconfig.get_path("stdlib")
    assert stdlib_path is not None
    fresh_calls = _record_fresh_importer_calls(monkeypatch)

    with _standard_import_runtime(
        monkeypatch,
        module=module,
        importer_cache={stdlib_path: FileFinder(stdlib_path, *_standard_file_finder_loader_details())},
        search_path=[path_entry, stdlib_path],
    ):
        origin_kind = call_graph._trusted_module_origin_kind(module)

    if directory_state == "bounded":
        assert origin_kind == "stdlib"
        assert path_entry in fresh_calls
        files = dict.__getitem__(directory_cache, path_entry)
        assert type(files) is dict
        assert len(files) <= call_graph._MAX_SOURCE_FINGERPRINT_CANDIDATES
    else:
        assert origin_kind is None
        assert path_entry not in fresh_calls
        assert not dict.__contains__(directory_cache, path_entry)


@pytest.mark.parametrize("cached", [True, False], ids=["cached", "uncached"])
@pytest.mark.parametrize("include_module", [False, True], ids=["absent", "present"])
@pytest.mark.parametrize("relative", [False, True], ids=["absolute", "relative"])
def test_oversized_zip_falls_through_only_when_module_is_absent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cached: bool,
    include_module: bool,
    relative: bool,
) -> None:
    module = "statistics"
    archive_path = tmp_path / f"oversized-{cached}-{include_module}-{relative}.zip"
    _write_oversized_zipimporter_archive(archive_path, module, include_module=include_module)
    if relative:
        monkeypatch.chdir(tmp_path)
    path_entry = archive_path.name if relative else str(archive_path)
    stdlib_path = sysconfig.get_path("stdlib")
    assert stdlib_path is not None
    importer_cache: dict[Any, Any] = {stdlib_path: FileFinder(stdlib_path, *_standard_file_finder_loader_details())}
    if cached:
        importer_cache[path_entry] = zipimporter(path_entry)
    fresh_calls = _record_fresh_importer_calls(monkeypatch)

    with _standard_import_runtime(
        monkeypatch,
        module=module,
        importer_cache=importer_cache,
        search_path=[path_entry, stdlib_path],
    ):
        origin_kind = call_graph._trusted_module_origin_kind(module)

    assert origin_kind == (None if include_module else "stdlib")
    assert path_entry not in fresh_calls


@pytest.mark.parametrize("include_module", [False, True], ids=["absent", "present"])
def test_oversized_zip_long_prefix_is_bounded_before_importer_construction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    include_module: bool,
) -> None:
    module = "statistics"
    prefix = "/".join(f"p{index}" for index in range(call_graph._MAX_MODULE_COMPONENTS + 1))
    archive_path = tmp_path / f"oversized-long-prefix-{include_module}.zip"
    _write_oversized_zipimporter_archive(
        archive_path,
        module,
        include_module=include_module,
        prefix=f"{prefix}/",
    )
    path_entry = f"{archive_path}/{prefix}"
    stdlib_path = sysconfig.get_path("stdlib")
    assert stdlib_path is not None
    fresh_calls = _record_fresh_importer_calls(monkeypatch)

    with _standard_import_runtime(
        monkeypatch,
        module=module,
        importer_cache={stdlib_path: FileFinder(stdlib_path, *_standard_file_finder_loader_details())},
        search_path=[path_entry, stdlib_path],
    ):
        origin_kind = call_graph._trusted_module_origin_kind(module)

    assert origin_kind == (None if include_module else "stdlib")
    assert path_entry not in fresh_calls


def test_zip_archive_path_walk_has_an_independent_work_bound(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "bounded-walk.zip"
    _write_zipimporter_archive(archive_path, "statistics", include_module=False)
    prefix = "/".join(f"p{index}" for index in range(call_graph._MAX_ZIPIMPORT_PATH_COMPONENTS + 1))
    stat_calls: list[str] = []
    original_stat = os.stat

    def recording_stat(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        stat_calls.append(os.fspath(path))
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", recording_stat)

    archive_state = call_graph._zipimport_archive_state_from_entry(f"{archive_path}/{prefix}")

    assert isinstance(archive_state, call_graph._UnsafePathResolution)
    assert len(stat_calls) == call_graph._MAX_ZIPIMPORT_PATH_COMPONENTS + 1


def test_cached_none_population_rejects_regular_archive_without_constructing_importer(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "cached-none-oversized.zip"
    _write_oversized_zipimporter_archive(archive_path, "statistics", include_module=False)
    calls: list[str] = []

    def fail_if_constructed(entry: str) -> None:
        calls.append(entry)
        pytest.fail("zipimporter was constructed for cached None validation")

    monkeypatch.setattr(call_graph, "_fresh_standard_path_importer", fail_if_constructed)

    assert not call_graph._path_importer_context_allows_trusted_cache_population(
        (),
        (f"{archive_path}=cached-none",),
    )
    assert calls == []


def test_cached_none_population_rejects_directory_to_zip_race_without_materializing_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path_entry = tmp_path / "cached-none-race"
    path_entry.mkdir()
    directory_cache = _zip_directory_cache()
    cache_key = str(path_entry)
    monkeypatch.delitem(directory_cache, cache_key, raising=False)
    original_archive_state = call_graph._zipimport_archive_state_from_entry

    def replace_directory_after_preflight(
        entry: str,
    ) -> tuple[str, str, str] | call_graph._UnsafePathResolution | None:
        archive_state = original_archive_state(entry)
        assert archive_state is None
        path_entry.rmdir()
        _write_oversized_zipimporter_archive(path_entry, "statistics", include_module=False)
        return archive_state

    monkeypatch.setattr(call_graph, "_zipimport_archive_state_from_entry", replace_directory_after_preflight)

    assert not call_graph._path_importer_context_allows_trusted_cache_population(
        (),
        (f"{path_entry}=cached-none",),
    )
    assert path_entry.is_file()
    assert not dict.__contains__(directory_cache, cache_key)


def test_oversized_zip_candidate_tracking_does_not_construct_importer(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    archive_path = tmp_path / "oversized-tracked.zip"
    _write_oversized_zipimporter_archive(archive_path, "statistics", include_module=False)
    monkeypatch.chdir(tmp_path)
    calls: list[str] = []

    def fail_if_constructed(entry: str) -> None:
        calls.append(entry)
        pytest.fail("zipimporter was constructed during candidate tracking")

    monkeypatch.setattr(call_graph, "zipimporter", fail_if_constructed)

    assert call_graph._zipimport_archive_path(archive_path.name) == archive_path
    assert calls == []


@pytest.mark.parametrize("forged", [False, True], ids=["benign", "forged"])
def test_relative_oversized_zip_uses_exact_directory_cache_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    forged: bool,
) -> None:
    module = "statistics"
    archive_path = tmp_path / f"relative-cache-{forged}.zip"
    _write_oversized_zipimporter_archive(archive_path, module, include_module=False)
    monkeypatch.chdir(tmp_path)
    path_entry = archive_path.name
    finder = zipimporter(path_entry)
    files = _zipimporter_directory_files(finder)
    if forged:
        files[f"{module}.py"] = files["payload.py"]
    stdlib_path = sysconfig.get_path("stdlib")
    assert stdlib_path is not None
    fresh_calls = _record_fresh_importer_calls(monkeypatch)

    with _standard_import_runtime(
        monkeypatch,
        module=module,
        importer_cache={stdlib_path: FileFinder(stdlib_path, *_standard_file_finder_loader_details())},
        search_path=[path_entry, stdlib_path],
    ):
        origin_kind = call_graph._trusted_module_origin_kind(module)

    assert origin_kind == (None if forged else "stdlib")
    assert path_entry not in fresh_calls


@pytest.mark.skipif(os.name == "nt", reason="requires POSIX symlink parent traversal")
def test_relative_zip_preflight_preserves_symlink_parent_traversal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    nested = real_parent / "nested"
    nested.mkdir()
    archive_path = real_parent / "modules.zip"
    _write_zipimporter_archive(archive_path, "trusted_module", include_module=True)
    _write_zipimporter_archive(tmp_path / "modules.zip", "decoy_module", include_module=True)
    (tmp_path / "link").symlink_to(nested, target_is_directory=True)
    monkeypatch.chdir(tmp_path)

    archive_state = call_graph._zipimport_archive_state_from_entry("link/../modules.zip")

    assert isinstance(archive_state, tuple)
    archive, prefix, cache_key = archive_state
    assert os.path.samefile(archive, archive_path)
    assert prefix == ""
    assert cache_key == "link/../modules.zip"


@pytest.mark.skipif(
    sys.platform == "win32",
    reason=(
        "CPython's zipimport normalizes '..' member-prefix segments on Windows, so the "
        "POSIX literal-segment contract this test asserts does not hold there. The scanner "
        "mirrors each platform's zipimporter (it collapses the prefix on Windows to match), "
        "so exclusion stays aligned with what Windows would actually import."
    ),
)
@pytest.mark.parametrize("relative", [False, True], ids=["absolute", "relative"])
@pytest.mark.parametrize("include_module", [False, True], ids=["near-match", "module"])
def test_zip_preflight_preserves_literal_dot_segments(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    relative: bool,
    include_module: bool,
) -> None:
    module = "statistics"
    archive_path = tmp_path / f"dot-segments-{relative}-{include_module}.zip"
    member = f"pkg/../evil/{module}.py" if include_module else f"evil/{module}.py"
    with zipfile.ZipFile(archive_path, "w") as zip_archive:
        zip_archive.writestr(member, "value = 1\n")
    if relative:
        monkeypatch.chdir(tmp_path)
    root = archive_path.name if relative else str(archive_path)
    entry = f"{root}/pkg/../evil"

    archive_state = call_graph._zipimport_archive_state_from_entry(entry)

    assert isinstance(archive_state, tuple)
    archive, prefix, cache_key = archive_state
    assert prefix == "pkg/../evil/"
    assert cache_key == root
    assert call_graph._zipimport_expected_prefix(archive, entry) == prefix
    assert call_graph._bounded_zip_archive_excludes_module(archive, prefix, module) is not include_module
    assert (type(zipimporter.find_spec(zipimporter(entry), module)) is ModuleSpec) is include_module


def test_oversized_zip_absence_proof_rejects_forged_cached_module(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "statistics"
    archive_path = tmp_path / "oversized-forged.zip"
    _write_oversized_zipimporter_archive(archive_path, module, include_module=False)
    path_entry = str(archive_path)
    finder = zipimporter(path_entry)
    files = _zipimporter_directory_files(finder)
    files[f"{module}.py"] = files["payload.py"]
    assert type(zipimporter.find_spec(finder, module)) is ModuleSpec
    stdlib_path = sysconfig.get_path("stdlib")
    assert stdlib_path is not None

    with _standard_import_runtime(
        monkeypatch,
        module=module,
        importer_cache={
            path_entry: finder,
            stdlib_path: FileFinder(stdlib_path, *_standard_file_finder_loader_details()),
        },
        search_path=[path_entry, stdlib_path],
    ):
        assert call_graph._trusted_module_origin_kind(module) is None


def test_file_finder_identity_does_not_execute_mutated_fill_cache(tmp_path: Path) -> None:
    finder = FileFinder(str(tmp_path), *_standard_file_finder_loader_details())
    fill_cache = FileFinder.__dict__["_fill_cache"]
    assert isinstance(fill_cache, FunctionType)
    marker = tmp_path / "mutated-fill-cache-executed"
    namespace: dict[str, Any] = {}
    exec(f"def poisoned(_finder):\n    open({str(marker)!r}, 'w').close()\n", namespace)
    poisoned = namespace["poisoned"]
    assert isinstance(poisoned, FunctionType)
    original_code = fill_cache.__code__
    fill_cache.__code__ = poisoned.__code__
    try:
        assert call_graph._file_finder_resolution_identity(finder, str(tmp_path)) is None
    finally:
        fill_cache.__code__ = original_code
    assert marker.exists() is False


def test_evicted_file_finder_summary_does_not_prove_a_miss(tmp_path: Path) -> None:
    module = "static_fixture"
    (tmp_path / f"{module}.py").write_text("raise AssertionError('unexpected import')\n", encoding="utf-8")
    path = str(tmp_path)
    finder = FileFinder(path, *_standard_file_finder_loader_details())
    try:
        assert call_graph._file_finder_resolution_identity(finder, path) is not None
        assert type(call_graph._file_finder_spec_from_summary(finder, module)) is ModuleSpec
        call_graph._cached_file_finder_resolution_summary.cache_clear()
        assert not call_graph._file_finder_miss_matches_canonical_state(finder, module)
        assert isinstance(call_graph._file_finder_spec_from_summary(finder, module), call_graph._UnsafePathResolution)
        assert type(call_graph._trusted_path_importer_spec(finder, module, path)) is ModuleSpec
    finally:
        call_graph._cached_file_finder_resolution_summary.cache_clear()


def test_file_finder_miss_rejects_incomplete_current_cache(tmp_path: Path) -> None:
    module = "present_but_hidden"
    (tmp_path / f"{module}.py").write_text("value = 1\n", encoding="utf-8")
    path_entry = str(tmp_path)
    finder = FileFinder(path_entry, *_standard_file_finder_loader_details())
    assert finder.find_spec(module) is not None
    finder_state = object.__getattribute__(finder, "__dict__")
    finder_state["_path_mtime"] = os.stat(path_entry).st_mtime
    finder_state["_path_cache"] = {"stale_deleted.py"}
    finder_state["_relaxed_path_cache"] = {"stale_deleted.py"}
    assert finder.find_spec(module) is None

    call_graph._cached_file_finder_resolution_summary.cache_clear()
    try:
        assert call_graph._file_finder_resolution_identity(finder, path_entry) is not None
        assert call_graph._trusted_path_importer_spec(finder, "benign_missing", path_entry) is None
        assert isinstance(
            call_graph._trusted_path_importer_spec(finder, module, path_entry),
            call_graph._UnsafePathResolution,
        )
    finally:
        call_graph._cached_file_finder_resolution_summary.cache_clear()


def test_file_finder_validation_does_not_mutate_live_cache(
    tmp_path: Path,
) -> None:
    module = "recreated_after_validation"
    source_path = tmp_path / f"{module}.py"
    source_path.write_text("value = 1\n", encoding="utf-8")
    path_entry = str(tmp_path)
    finder = FileFinder(path_entry, *_standard_file_finder_loader_details())
    assert finder.find_spec(module) is not None
    finder_state = object.__getattribute__(finder, "__dict__")
    path_cache = finder_state["_path_cache"]
    relaxed_path_cache = finder_state["_relaxed_path_cache"]
    directory_stat = os.stat(path_entry)

    source_path.unlink()
    os.utime(path_entry, ns=(directory_stat.st_atime_ns, directory_stat.st_mtime_ns))
    call_graph._cached_file_finder_resolution_summary.cache_clear()
    try:
        assert call_graph._file_finder_resolution_identity(finder, path_entry) is not None
        assert finder_state["_path_cache"] is path_cache
        assert finder_state["_relaxed_path_cache"] is relaxed_path_cache

        source_path.write_text("value = 2\n", encoding="utf-8")
        os.utime(path_entry, ns=(directory_stat.st_atime_ns, directory_stat.st_mtime_ns))
        assert finder.find_spec(module) is not None
    finally:
        call_graph._cached_file_finder_resolution_summary.cache_clear()


def test_file_finder_resolution_retries_one_stale_directory_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first_module = "first_module"
    second_module = "second_module"
    (tmp_path / f"{first_module}.py").write_text("value = 1\n", encoding="utf-8")
    path_entry = str(tmp_path)
    finder = FileFinder(path_entry, *_standard_file_finder_loader_details())
    assert finder.find_spec(first_module) is not None
    finder_state = object.__getattribute__(finder, "__dict__")
    path_cache = finder_state["_path_cache"]
    relaxed_path_cache = finder_state["_relaxed_path_cache"]

    call_graph._cached_file_finder_resolution_summary.cache_clear()
    try:
        assert type(call_graph._trusted_path_importer_spec(finder, first_module, path_entry)) is ModuleSpec
        original_canonical_state = call_graph._canonical_file_finder_state
        canonical_calls = 0

        def counted_canonical_state(path: str) -> tuple[int | float, frozenset[str], frozenset[str]] | None:
            nonlocal canonical_calls
            canonical_calls += 1
            return original_canonical_state(path)

        monkeypatch.setattr(call_graph, "_canonical_file_finder_state", counted_canonical_state)
        (tmp_path / f"{second_module}.py").write_text("value = 2\n", encoding="utf-8")
        directory_stat = os.stat(path_entry)
        os.utime(
            path_entry,
            ns=(directory_stat.st_atime_ns, directory_stat.st_mtime_ns + 1_000_000_000),
        )

        refreshed_spec = call_graph._trusted_path_importer_spec(finder, second_module, path_entry)

        assert type(refreshed_spec) is ModuleSpec
        assert refreshed_spec.origin == str(tmp_path / f"{second_module}.py")
        assert canonical_calls == 1
        assert finder_state["_path_cache"] is path_cache
        assert finder_state["_relaxed_path_cache"] is relaxed_path_cache
    finally:
        call_graph._cached_file_finder_resolution_summary.cache_clear()


def test_scan_bytes_refreshes_file_finder_state_before_first_shared_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = pickle.dumps(complex(1, 2), protocol=4)
    path_entry = str(tmp_path)
    finder = FileFinder(path_entry, *_standard_file_finder_loader_details())
    assert finder.find_spec("unrelated_module") is None

    with (
        _standard_import_runtime(
            monkeypatch,
            module="unrelated_module",
            importer_cache={**sys.path_importer_cache, path_entry: finder},
            search_path=[path_entry, *sys.path],
        ),
        call_graph.shared_source_sensitive_caches(),
    ):
        (tmp_path / "unrelated.txt").write_text("not Python source", encoding="utf-8")
        directory_stat = tmp_path.stat()
        os.utime(tmp_path, ns=(directory_stat.st_atime_ns, directory_stat.st_mtime_ns + 2_000_000_000))
        assert finder.find_spec("unrelated_module") is None

        report = package_api.scan_bytes(payload)

    assert report.status == ScanStatus.COMPLETE, report.to_dict()
    assert report.verdict == SafetyVerdict.CLEAN
    assert report.coverage.raw_scan_complete is True
    assert report.coverage.opcode_scan_complete is True
    assert not report.errors


@pytest.mark.parametrize("change_during_scan", [False, True], ids=["before-scan", "during-scan"])
@pytest.mark.parametrize("dangerous", [False, True], ids=["benign", "dangerous"])
def test_scan_bytes_distinguishes_previous_file_finder_state_from_in_scan_changes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    change_during_scan: bool,
    dangerous: bool,
) -> None:
    payload = pickle.dumps((complex(1, 2), os.system) if dangerous else complex(1, 2), protocol=4)
    path_entry = str(tmp_path)
    finder = FileFinder(path_entry, *_standard_file_finder_loader_details())
    assert finder.find_spec("unrelated_module") is None

    def change_directory() -> None:
        (tmp_path / "unrelated.txt").write_text("not Python source", encoding="utf-8")
        directory_stat = tmp_path.stat()
        os.utime(tmp_path, ns=(directory_stat.st_atime_ns, directory_stat.st_mtime_ns + 2_000_000_000))

    with _standard_import_runtime(
        monkeypatch,
        module="unrelated_module",
        importer_cache={**sys.path_importer_cache, path_entry: finder},
        search_path=[path_entry, *sys.path],
    ):
        previous_report = package_api.scan_bytes(payload)
        assert previous_report.status == ScanStatus.COMPLETE, previous_report.to_dict()
        if not change_during_scan:
            change_directory()

        original_begin_report = package_api._begin_shared_source_report
        refreshes = 0

        def begin_report_with_lazy_finder_refresh() -> int | None:
            nonlocal refreshes
            generation = original_begin_report()
            if change_during_scan:
                change_directory()
            # Standard import machinery refreshes its cache lazily; the directory
            # may already have changed before this scan's source snapshot began.
            assert finder.find_spec("unrelated_module") is None
            refreshes += 1
            return generation

        monkeypatch.setattr(package_api, "_begin_shared_source_report", begin_report_with_lazy_finder_refresh)
        report = package_api.scan_bytes(payload)

    assert refreshes == 1
    assert report.coverage.raw_scan_complete is True
    assert report.coverage.opcode_scan_complete is True
    if change_during_scan:
        assert report.status == ScanStatus.INCONCLUSIVE
        assert any(
            error.details.get("source_stability_reason") == "resolution_context_changed" for error in report.errors
        )
    else:
        assert report.status == ScanStatus.COMPLETE, report.to_dict()
        assert not report.errors
    if dangerous:
        assert report.verdict == SafetyVerdict.MALICIOUS
        assert any(
            finding.details.get("import_reference") in {"nt.system", "posix.system"} for finding in report.findings
        )
    else:
        assert report.verdict == (SafetyVerdict.UNKNOWN if change_during_scan else SafetyVerdict.CLEAN)


@pytest.mark.parametrize("mutation", ["remove", "add"])
def test_file_finder_identity_revalidates_in_place_cache_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
) -> None:
    module = "in_place_cache_module"
    first_root = tmp_path / "first"
    second_root = tmp_path / "second"
    first_root.mkdir()
    second_root.mkdir()
    first_source = first_root / f"{module}.py"
    second_source = second_root / f"{module}.py"
    first_source.write_text("value = 'benign'\n", encoding="utf-8")
    second_source.write_text("value = 'malicious'\n", encoding="utf-8")
    first_entry = str(first_root)
    second_entry = str(second_root)
    first_finder = FileFinder(first_entry, *_standard_file_finder_loader_details())
    second_finder = FileFinder(second_entry, *_standard_file_finder_loader_details())
    assert first_finder.find_spec(module) is not None
    assert second_finder.find_spec(module) is not None
    first_state = object.__getattribute__(first_finder, "__dict__")
    path_cache = cast(set[str], first_state["_path_cache"])
    relaxed_path_cache = cast(set[str], first_state["_relaxed_path_cache"])
    cache_name = f"{module}.py"
    if mutation == "add":
        path_cache.remove(cache_name)
        relaxed_path_cache.discard(cache_name)

    with _standard_import_runtime(
        monkeypatch,
        module=module,
        importer_cache={first_entry: first_finder, second_entry: second_finder},
        search_path=[first_entry, second_entry],
    ):
        initial_identity = call_graph._file_finder_resolution_identity(first_finder, first_entry)
        initial_spec = call_graph._find_standard_filesystem_spec(module)
        assert initial_identity is not None
        if mutation == "remove":
            assert type(initial_spec) is ModuleSpec
            assert initial_spec.origin == str(first_source)
            path_cache.remove(cache_name)
            relaxed_path_cache.discard(cache_name)
        else:
            assert isinstance(initial_spec, call_graph._UnsafePathResolution)
            path_cache.add(cache_name)
            relaxed_path_cache.add(cache_name)

        runtime_spec = PathFinder.find_spec(module, [first_entry, second_entry])
        changed_identity = call_graph._file_finder_resolution_identity(first_finder, first_entry)
        modelaudit_spec = call_graph._find_standard_filesystem_spec(module)

    assert type(runtime_spec) is ModuleSpec
    assert changed_identity is not None and changed_identity != initial_identity
    if mutation == "remove":
        assert runtime_spec.origin == str(second_source)
        assert isinstance(modelaudit_spec, call_graph._UnsafePathResolution)
    else:
        assert runtime_spec.origin == str(first_source)
        assert type(modelaudit_spec) is ModuleSpec
        assert modelaudit_spec.origin == runtime_spec.origin
    assert first_state["_path_cache"] is path_cache
    assert first_state["_relaxed_path_cache"] is relaxed_path_cache


def test_file_finder_resolution_identity_caches_bounded_state_work(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path_entry = str(tmp_path)
    for index in range(512):
        (tmp_path / f"module_{index}.py").touch()
    finder = FileFinder(path_entry, *_standard_file_finder_loader_details())
    assert finder.find_spec("module_0") is not None
    finder_state = object.__getattribute__(finder, "__dict__")
    original_identity = call_graph._string_sequence_identity
    original_type_validation = call_graph._file_finder_cache_names_are_strings
    original_snapshot_validation = call_graph._file_finder_cache_matches_snapshot
    work_count = 0
    type_validation_count = 0
    snapshot_validation_work = 0

    def counted_identity(values: Iterable[str]) -> str:
        nonlocal work_count
        materialized = tuple(values)
        work_count += len(materialized)
        return original_identity(materialized)

    def counted_type_validation(
        path_cache: Iterable[object],
        relaxed_path_cache: Iterable[object],
    ) -> bool:
        nonlocal type_validation_count
        type_validation_count += 1
        return original_type_validation(path_cache, relaxed_path_cache)

    def counted_snapshot_validation(
        cache: set[object] | frozenset[object],
        snapshot: frozenset[str] | None,
    ) -> bool:
        nonlocal snapshot_validation_work
        snapshot_validation_work += len(cache)
        return original_snapshot_validation(cache, snapshot)

    call_graph._cached_file_finder_resolution_summary.cache_clear()
    monkeypatch.setattr(call_graph, "_string_sequence_identity", counted_identity)
    monkeypatch.setattr(call_graph, "_file_finder_cache_names_are_strings", counted_type_validation)
    monkeypatch.setattr(call_graph, "_file_finder_cache_matches_snapshot", counted_snapshot_validation)
    try:
        first_identity = call_graph._file_finder_resolution_identity(finder, path_entry)
        assert first_identity is not None
        first_work_count = work_count
        first_type_validation_count = type_validation_count
        # Identity work spans both the exact path cache and the relaxed
        # (lowercased) cache that FileFinder populates on case-insensitive
        # filesystems (macOS/Windows); on case-sensitive filesystems the
        # relaxed cache is empty, so this bound is unchanged on Linux.
        assert first_work_count <= len(finder_state["_path_cache"]) + len(finder_state["_relaxed_path_cache"]) + 4
        assert first_type_validation_count == 1
        assert call_graph._file_finder_resolution_identity(finder, path_entry) == first_identity
        assert not work_count > first_work_count
        assert type_validation_count == first_type_validation_count
        assert (
            0 < snapshot_validation_work <= len(finder_state["_path_cache"]) + len(finder_state["_relaxed_path_cache"])
        )

        replacement_work_count = work_count
        finder_state["_path_cache"] = set(finder_state["_path_cache"])
        assert call_graph._file_finder_resolution_identity(finder, path_entry) == first_identity
        assert (
            replacement_work_count
            < work_count
            <= replacement_work_count + len(finder_state["_path_cache"]) + len(finder_state["_relaxed_path_cache"]) + 4
        )
        assert type_validation_count == first_type_validation_count + 1
        work_before_transition = work_count
        transitioned_cache = set(cast(frozenset[str], finder_state["_path_cache"]))
        finder_state["_path_cache"] = transitioned_cache
        transitioned_cache.remove("module_0.py")
        transitioned_cache.add("transitioned.py")
        transitioned_identity = call_graph._file_finder_resolution_identity(finder, path_entry)
        assert transitioned_identity is not None
        assert transitioned_identity != first_identity
        assert isinstance(
            call_graph._trusted_path_importer_spec(finder, "module_0", path_entry),
            call_graph._UnsafePathResolution,
        )
        assert (
            work_before_transition
            < work_count
            <= work_before_transition
            + (
                call_graph._MAX_FILE_FINDER_RESOLUTION_ATTEMPTS
                * (len(transitioned_cache) + len(finder_state["_relaxed_path_cache"]) + 4)
            )
        )

        work_before_oversized = work_count
        finder_state["_path_cache"] = {
            f"oversized_{index}.py" for index in range(call_graph._MAX_SOURCE_FINGERPRINT_CANDIDATES + 1)
        }
        assert call_graph._file_finder_resolution_identity(finder, path_entry) is None
        assert work_count == work_before_oversized
        cache_info = call_graph._cached_file_finder_resolution_summary.cache_info()
        assert cache_info.maxsize == call_graph._MAX_FILE_FINDER_IDENTITY_CACHE_SIZE
        assert cache_info.currsize <= cache_info.maxsize
    finally:
        call_graph._cached_file_finder_resolution_summary.cache_clear()


@pytest.mark.skipif(sys.platform == "win32", reason="requires POSIX symlink parent-traversal semantics")
def test_importer_context_preserves_symlink_sensitive_parent_components(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = tmp_path / "base"
    clean_parent = tmp_path / "other"
    clean_root = clean_parent / "pkgroot"
    poisoned_root = base / "pkgroot"
    clean_root.mkdir(parents=True)
    poisoned_root.mkdir(parents=True)
    symlink_target = clean_parent / "inner"
    symlink_target.mkdir()
    link = base / "link"
    try:
        link.symlink_to(symlink_target, target_is_directory=True)
    except OSError as error:
        pytest.skip(f"symlinks unavailable: {error}")

    clean_entry = str(link / ".." / "pkgroot")
    poisoned_entry = str(poisoned_root)
    assert Path(clean_entry).resolve() == clean_root.resolve()
    assert os.path.abspath(clean_entry) == os.path.abspath(poisoned_entry)

    finder = FileFinder(clean_entry, *_standard_file_finder_loader_details())
    monkeypatch.setitem(sys.path_importer_cache, clean_entry, finder)
    monkeypatch.setitem(sys.path_importer_cache, poisoned_entry, finder)
    with _isolated_call_graph_caches():
        monkeypatch.setattr(sys, "path", [clean_entry])
        clean_search_context = call_graph._source_search_context()
        clean_importer_context = call_graph._path_importer_resolution_context(sys.path)
        assert call_graph._file_finder_resolution_identity(finder, clean_entry) is not None

        monkeypatch.setattr(sys, "path", [poisoned_entry])
        assert call_graph._source_search_context() != clean_search_context
        assert call_graph._path_importer_resolution_context(sys.path) != clean_importer_context
        assert call_graph._file_finder_resolution_identity(finder, poisoned_entry) is None


def test_invalidated_file_finder_is_resolved_without_mutating_live_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = "invalidated_cache_module"
    (tmp_path / f"{module}.py").write_text("value = 1\n", encoding="utf-8")
    path_entry = str(tmp_path)
    finder = FileFinder(path_entry, *_standard_file_finder_loader_details())
    assert finder.find_spec(module) is not None
    finder.invalidate_caches()
    assert object.__getattribute__(finder, "__dict__")["_path_mtime"] == -1

    with _standard_import_runtime(
        monkeypatch,
        module=module,
        importer_cache={path_entry: finder},
        search_path=[path_entry],
    ):
        first_context = call_graph._source_resolution_context()
        assert call_graph._source_resolution_context() == first_context
        assert object.__getattribute__(finder, "__dict__")["_path_mtime"] == -1
        assert type(call_graph._find_standard_path_spec(module, [path_entry])) is ModuleSpec


@pytest.mark.parametrize("transition", ["finder-to-none", "none-to-finder"])
def test_shared_cache_refreshes_when_loaded_package_importer_semantics_change(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    transition: str,
) -> None:
    parent_module = "loaded_cache_package"
    module = f"{parent_module}.child"
    package_path = tmp_path / "loaded-package-path"
    package_path.mkdir()
    (package_path / "child.py").write_text("class Entry:\n    pass\n", encoding="utf-8")
    path_entry = str(package_path)
    finder = FileFinder(path_entry, *_standard_file_finder_loader_details())
    assert finder.find_spec(module) is not None
    importer_cache: dict[Any, Any] = dict(sys.path_importer_cache)
    importer_cache[path_entry] = finder if transition == "finder-to-none" else None
    loaded_parent = ModuleType(parent_module)
    loaded_parent.__path__ = [path_entry]
    loaded_parent.__spec__ = ModuleSpec(parent_module, loader=None, is_package=True)
    monkeypatch.setitem(sys.modules, parent_module, loaded_parent)

    with (
        _standard_import_runtime(
            monkeypatch,
            module=module,
            importer_cache=importer_cache,
            trusted_site_package_root=tmp_path,
        ),
        call_graph.shared_source_sensitive_caches(),
    ):
        first_generation = call_graph._begin_shared_source_report()
        first_kind = call_graph._trusted_module_origin_kind(module)
        call_graph._ensure_shared_source_snapshot_stable(first_generation)
        importer_cache[path_entry] = None if transition == "finder-to-none" else finder
        second_generation = call_graph._begin_shared_source_report()
        second_kind = call_graph._trusted_module_origin_kind(module)
        call_graph._ensure_shared_source_snapshot_stable(second_generation)
    trusted_kind = first_kind if transition == "finder-to-none" else second_kind
    blocked_kind = second_kind if transition == "finder-to-none" else first_kind
    assert trusted_kind == "site_packages"
    assert blocked_kind == "unresolved"


def test_shared_cache_refreshes_when_unloaded_namespace_importer_semantics_change(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parent_module = "namespace_cache_package"
    module = f"{parent_module}.child"
    trusted_root = tmp_path / "trusted-root"
    later_root = tmp_path / "later-root"
    trusted_package = trusted_root / parent_module
    later_package = later_root / parent_module
    trusted_package.mkdir(parents=True)
    later_package.mkdir(parents=True)
    (trusted_package / "child.py").write_text("class Entry:\n    pass\n", encoding="utf-8")
    marker = tmp_path / "later-namespace-module-executed"
    (later_package / "child.py").write_text(
        f"open({str(marker)!r}, 'w').close()\nclass Entry:\n    pass\n",
        encoding="utf-8",
    )
    trusted_root_entry = str(trusted_root)
    later_root_entry = str(later_root)
    trusted_package_entry = str(trusted_package)
    importer_cache: dict[Any, Any] = {
        trusted_root_entry: FileFinder(trusted_root_entry, *_standard_file_finder_loader_details()),
        later_root_entry: FileFinder(later_root_entry, *_standard_file_finder_loader_details()),
    }

    with (
        _standard_import_runtime(
            monkeypatch,
            module=module,
            importer_cache=importer_cache,
            search_path=[trusted_root_entry, later_root_entry],
            trusted_site_package_root=trusted_root,
        ),
        call_graph.shared_source_sensitive_caches(),
    ):
        monkeypatch.delitem(sys.modules, parent_module, raising=False)
        first_generation = call_graph._begin_shared_source_report()
        first_kind = call_graph._trusted_module_origin_kind(module)
        call_graph._ensure_shared_source_snapshot_stable(first_generation)
        metadata = call_graph.shared_source_fingerprint_metadata()
        assert metadata is not None
        assert parent_module in metadata["namespace_package_resolution_contexts"]

        importer_cache[trusted_package_entry] = None
        second_generation = call_graph._begin_shared_source_report()
        second_kind = call_graph._trusted_module_origin_kind(module)
        call_graph._ensure_shared_source_snapshot_stable(second_generation)

        assert first_kind == "site_packages"
        assert second_kind is None
        assert second_generation != first_generation
        assert marker.exists() is False

        imported = importlib.import_module(module)
        assert imported.Entry is not None
    assert marker.exists() is True


@pytest.mark.parametrize("replacement", ["none", "custom"])
def test_shared_cache_tracks_unloaded_regular_package_importer_context(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    replacement: str,
) -> None:
    parent_module = "regular_cache_package"
    module = f"{parent_module}.child"
    trusted_root = tmp_path / "trusted-root"
    package_path = trusted_root / parent_module
    package_path.mkdir(parents=True)
    (package_path / "__init__.py").write_text("value = 1\n", encoding="utf-8")
    (package_path / "child.py").write_text("class Entry:\n    pass\n", encoding="utf-8")
    root_entry = str(trusted_root)
    package_entry = str(package_path)
    root_finder = FileFinder(root_entry, *_standard_file_finder_loader_details())
    package_finder = FileFinder(package_entry, *_standard_file_finder_loader_details())
    assert root_finder.find_spec(parent_module) is not None
    assert package_finder.find_spec(module) is not None
    calls: list[str] = []
    importer_cache: dict[Any, Any] = {
        root_entry: root_finder,
        package_entry: package_finder,
    }

    with (
        _standard_import_runtime(
            monkeypatch,
            module=module,
            importer_cache=importer_cache,
            search_path=[root_entry],
            trusted_site_package_root=trusted_root,
        ),
        call_graph.shared_source_sensitive_caches(),
    ):
        monkeypatch.delitem(sys.modules, parent_module, raising=False)
        first_generation = call_graph._begin_shared_source_report()
        assert call_graph._trusted_module_origin_kind(module) == "site_packages"
        call_graph._ensure_shared_source_snapshot_stable(first_generation)
        metadata = call_graph.shared_source_fingerprint_metadata()
        assert metadata is not None
        assert parent_module in metadata["namespace_package_resolution_contexts"]

        importer_cache[package_entry] = None if replacement == "none" else _FailIfExecutedFinder(calls)
        second_generation = call_graph._begin_shared_source_report()
        expected_kind = "unresolved" if replacement == "none" else None
        assert call_graph._trusted_module_origin_kind(module) == expected_kind
        call_graph._ensure_shared_source_snapshot_stable(second_generation)

    assert second_generation != first_generation
    assert calls == []


@pytest.mark.parametrize("loaded", [True, False])
def test_parent_importer_change_invalidates_active_report_without_running_finder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, loaded: bool
) -> None:
    parent = "snapshot_parent"
    directory = tmp_path / parent
    directory.mkdir()
    (directory / "child.py").write_text("value = 1\n", encoding="utf-8")
    entry = str(directory)
    if loaded:
        package = ModuleType(parent)
        package.__path__ = [entry]
        monkeypatch.setitem(sys.modules, parent, package)

    calls: list[str] = []
    cache: dict[Any, Any] = {entry: FileFinder(entry, *_standard_file_finder_loader_details())}
    with (
        _standard_import_runtime(
            monkeypatch, module=f"{parent}.child", importer_cache=cache, search_path=[str(tmp_path)]
        ),
        call_graph.shared_source_sensitive_caches(),
    ):
        generation = call_graph._begin_shared_source_report()
        call_graph._track_shared_source_candidates((parent, "child"))
        cache[entry] = _FailIfExecutedFinder(calls)
        with pytest.raises(call_graph._CallGraphAnalysisLimitError) as error:
            call_graph._ensure_shared_source_snapshot_stable(generation)

    kind = "loaded" if loaded else "namespace"
    assert error.value.stability_reason == f"{kind}_package_resolution_context_changed"
    assert calls == []


def test_loaded_package_cached_untrusted_importer_is_not_unresolved_trusted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module, name = "pathlib._local", "PurePath"
    calls: list[str] = []
    pathlib_namespace = ModuleType.__getattribute__(sys.modules["pathlib"], "__dict__")
    package_entry = str(tmp_path.absolute())
    importer_cache: dict[Any, Any] = {
        **sys.path_importer_cache,
        package_entry: _FailIfExecutedFinder(calls),
    }
    monkeypatch.setitem(pathlib_namespace, "__path__", [package_entry])

    with _standard_import_runtime(monkeypatch, module=module, importer_cache=importer_cache):
        assert call_graph._trusted_module_origin_kind(module) is None
        report = package_api.scan_bytes(f"c{module}\n{name}\n.".encode(), source="cached-untrusted-parent.pkl")
    _assert_non_allowlisted_global(report, module, name)
    assert calls == []


def test_metadata_pathfinder_hook_removal_keeps_startup_distribution_roots_stable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if "find_distributions" not in type.__getattribute__(PathFinder, "__dict__"):
        pytest.skip("PathFinder has no stdlib distribution hook")
    trusted_root = call_graph._TRUSTED_SITE_PACKAGE_PATHS[0]
    metadata_path = trusted_root / "probe.dist-info"
    runtime_distribution_calls: list[str] = []

    def hostile_distribution(name: str) -> object:
        runtime_distribution_calls.append(name)
        raise AssertionError("runtime distribution discovery was executed")

    monkeypatch.setattr(
        call_graph,
        "_STARTUP_DISTRIBUTION_ROOTS",
        {"probe": ((metadata_path, tmp_path.resolve()),)},
    )
    monkeypatch.setattr(call_graph, "distribution", hostile_distribution)
    monkeypatch.delattr(PathFinder, "find_distributions")
    with _isolated_call_graph_caches():
        assert call_graph._interpreter_import_runtime_is_trusted() is True
        assert call_graph._installed_distribution_roots("probe") == (tmp_path.resolve(),)
        report = package_api.scan_bytes(b"cbuiltins\nprint\n.", source="metadata-finder-removed.pkl")

    assert runtime_distribution_calls == []
    assert report.status == ScanStatus.COMPLETE
    assert not any(error.category == "call_graph_analysis_error" for error in report.errors)


def test_startup_distribution_root_capture_bounds_and_deduplicates_work(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    trusted_root = call_graph._TRUSTED_SITE_PACKAGE_PATHS[0]
    distribution_calls: list[str] = []

    class FakeDistribution:
        _path = trusted_root / "shared.dist-info"

        @staticmethod
        def locate_file(_name: str) -> Path:
            return tmp_path

    monkeypatch.setattr(
        call_graph,
        "packages_distributions",
        lambda: {"first": ["shared"], "second": ["shared"], "ignored": ["third"]},
    )

    def fake_distribution(name: str) -> FakeDistribution:
        distribution_calls.append(name)
        return FakeDistribution()

    monkeypatch.setattr(call_graph, "distribution", fake_distribution)
    monkeypatch.setattr(call_graph, "_MAX_STARTUP_DISTRIBUTION_NAMES", 2)

    captured = call_graph._capture_startup_distribution_roots()

    assert tuple(captured) == ("first", "second")
    assert captured["first"] == captured["second"] == ((FakeDistribution._path, tmp_path.resolve()),)
    assert distribution_calls == ["shared"]


@pytest.mark.parametrize("link_environment", [False, True])
def test_startup_metadata_symlink_cannot_delegate_trust_to_its_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, link_environment: bool
) -> None:
    from importlib.metadata import PathDistribution

    installed = tmp_path / "site-packages"
    metadata = installed / "example-1.dist-info"
    metadata.mkdir(parents=True)
    local = tmp_path / "model"
    try:
        if link_environment:
            local.symlink_to(installed, target_is_directory=True)
        else:
            local.mkdir()
            (local / metadata.name).symlink_to(metadata, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable: {exc}")

    monkeypatch.setattr(call_graph, "packages_distributions", lambda: {"probe": ["example"]})
    monkeypatch.setattr(call_graph, "distribution", lambda _: PathDistribution(local / metadata.name))
    captured = call_graph._capture_startup_distribution_roots()["probe"]
    assert captured == (((metadata.resolve(), installed.resolve()),) if link_environment else ())


def test_replaced_metadata_pathfinder_hook_blocks_without_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if "find_distributions" not in type.__getattribute__(PathFinder, "__dict__"):
        pytest.skip("PathFinder has no stdlib distribution hook")
    calls: list[object] = []

    def hostile_find_distributions(*args: object, **kwargs: object) -> tuple[()]:
        del kwargs
        calls.extend(args)
        raise AssertionError("mutated metadata finder was executed")

    monkeypatch.setattr(PathFinder, "find_distributions", hostile_find_distributions)
    with _isolated_call_graph_caches():
        assert call_graph._interpreter_import_runtime_is_trusted() is False
        assert call_graph._trusted_module_origin_kind("statistics") is None

    assert calls == []


def test_added_import_runtime_type_hook_blocks_resolution_without_execution() -> None:
    calls: list[str] = []

    def hostile_getattribute(self: object, name: str) -> object:
        del self, name
        calls.append("FileFinder.__getattribute__")
        raise AssertionError("added import runtime type hook was executed")

    type.__setattr__(FileFinder, "__getattribute__", hostile_getattribute)
    _clear_call_graph_caches()

    try:
        assert call_graph._interpreter_import_runtime_is_trusted() is False
        assert call_graph._trusted_module_origin_kind("statistics") is None
    finally:
        type.__delattr__(FileFinder, "__getattribute__")
        _clear_call_graph_caches()

    assert calls == []


def test_added_import_runtime_data_descriptor_blocks_resolution_without_execution() -> None:
    calls: list[str] = []

    class HostilePath:
        def __get__(self, instance: object, owner: type[object] | None = None) -> object:
            del self, instance, owner
            calls.append("FileFinder.path.__get__")
            raise AssertionError("added import runtime descriptor was executed")

        def __set__(self, instance: object, value: object) -> None:
            del self, instance, value
            calls.append("FileFinder.path.__set__")
            raise AssertionError("added import runtime descriptor was executed")

    type.__setattr__(FileFinder, "path", HostilePath())
    _clear_call_graph_caches()

    try:
        assert call_graph._interpreter_import_runtime_is_trusted() is False
        assert call_graph._trusted_module_origin_kind("statistics") is None
    finally:
        type.__delattr__(FileFinder, "path")
        _clear_call_graph_caches()

    assert calls == []


def test_in_place_io_open_mutation_blocks_resolution_without_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    frozen_importlib_external = sys.modules["_frozen_importlib_external"]
    frozen_namespace = ModuleType.__getattribute__(frozen_importlib_external, "__dict__")
    io_module = frozen_namespace["_io"]
    io_namespace = ModuleType.__getattribute__(io_module, "__dict__")
    calls: list[tuple[object, ...]] = []

    def hostile_open(*args: object, **kwargs: object) -> object:
        del kwargs
        calls.append(args)
        raise AssertionError("mutated _io.open was executed")

    monkeypatch.setitem(io_namespace, "open", hostile_open)
    with _isolated_call_graph_caches():
        assert call_graph._interpreter_import_runtime_is_trusted() is False
        assert call_graph._trusted_module_origin_kind("statistics") is None

    assert calls == []


def test_import_runtime_dependency_prefers_frozen_namespace_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = ModuleType("canonical_dependency_name")
    monkeypatch.setitem(sys.modules, "frozen_dependency_name", module)

    assert (
        call_graph._import_runtime_dependency_module_name("frozen_dependency_name", module) == "frozen_dependency_name"
    )
    assert any(
        module_name == "_io" and dependency_module is sys.modules["_io"]
        for module_name, dependency_module, _ in call_graph._FROZEN_IMPORTLIB_EXTERNAL_DEPENDENCY_MODULES
    )


def test_replaced_sys_modules_mapping_blocks_resolution_without_execution() -> None:
    script = """
import sys

import modelaudit_picklescan.call_graph as call_graph

original_modules = sys.modules
calls = []

class HostileModules(dict):
    def get(self, key, default=None):
        calls.append(key)
        raise AssertionError("replacement sys.modules mapping was accessed")

sys.modules = HostileModules(original_modules)
try:
    runtime_is_trusted = call_graph._interpreter_import_runtime_is_trusted()
    origin_kind = call_graph._trusted_module_origin_kind("statistics")
finally:
    sys.modules = original_modules

assert runtime_is_trusted is False
assert origin_kind is None
assert calls == []
"""
    result = _run_python_script(script)
    assert result.returncode == 0, result.stderr


def test_replaced_sys_modules_membership_blocks_unloaded_builtin_without_execution() -> None:
    script = """
import sys

import modelaudit_picklescan.call_graph as call_graph

module = next((name for name in sys.builtin_module_names if name not in sys.modules), None)
if module is None:
    raise SystemExit(0)
original_modules = sys.modules
calls = []

class HostileModules(dict):
    def __contains__(self, key):
        calls.append(key)
        raise AssertionError("replacement sys.modules membership was accessed")

sys.modules = HostileModules(original_modules)
try:
    call_graph._trusted_module_origin_kind.cache_clear()
    origin_kind = call_graph._trusted_module_origin_kind(module)
    source_reason = call_graph._call_graph_source_unavailable_reason(module)
    can_execute = call_graph._import_module_can_execute_user_code(module)
finally:
    sys.modules = original_modules
    call_graph._trusted_module_origin_kind.cache_clear()

assert origin_kind is None
assert source_reason == "source_unavailable"
assert can_execute is True
assert calls == []
"""
    result = _run_python_script(script)
    assert result.returncode == 0, result.stderr


def test_cached_origin_is_rejected_after_import_runtime_mutation() -> None:
    module = "statistics"
    finder_function = type.__getattribute__(FileFinder, "__dict__")["find_spec"]
    original_code = finder_function.__code__

    def forged_find_spec(
        self: object,
        fullname: str,
        target: object | None = None,
    ) -> ModuleSpec | None:
        del self, fullname, target
        raise AssertionError("mutated filesystem import runtime was executed")

    _clear_call_graph_caches()
    assert call_graph._trusted_module_origin_kind(module) == "stdlib"
    finder_function.__code__ = forged_find_spec.__code__

    try:
        assert call_graph._interpreter_import_runtime_is_trusted() is False
        assert call_graph._trusted_module_origin_kind(module) is None
        assert call_graph.import_only_module_requires_origin_review(module, "mean") is True
    finally:
        finder_function.__code__ = original_code
        _clear_call_graph_caches()


def test_in_place_importer_code_mutation_blocks_unloaded_builtin() -> None:
    module = _unloaded_builtin_module()
    descriptor = type.__getattribute__(BuiltinImporter, "__dict__")["find_spec"]
    function = descriptor.__func__
    original_code = function.__code__

    def forged_find_spec(
        cls: type[object],
        fullname: str,
        path: object | None = None,
        target: object | None = None,
    ) -> ModuleSpec | None:
        del cls, fullname, path, target
        return None

    function.__code__ = forged_find_spec.__code__
    _clear_call_graph_caches()

    try:
        _assert_untrusted_module_source(module)
    finally:
        function.__code__ = original_code
        _clear_call_graph_caches()


def test_in_place_import_runtime_dependency_mutation_blocks_unloaded_builtin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _unloaded_builtin_module()
    frozen_importlib = sys.modules["_frozen_importlib"]
    frozen_namespace = ModuleType.__getattribute__(frozen_importlib, "__dict__")
    thread_module = frozen_namespace["_thread"]
    thread_namespace = ModuleType.__getattribute__(thread_module, "__dict__")
    calls: list[str] = []

    def hostile_rlock() -> object:
        calls.append("RLock")
        raise AssertionError("mutated import runtime dependency was executed")

    monkeypatch.setitem(thread_namespace, "RLock", hostile_rlock)
    with _isolated_call_graph_caches():
        assert call_graph._interpreter_import_runtime_is_trusted() is False
        _assert_untrusted_module_source(module)

    assert calls == []


def test_in_place_import_runtime_builtins_mutation_blocks_unloaded_builtin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _unloaded_builtin_module()
    builtins_namespace = call_graph._IMPORT_RUNTIME_BUILTINS
    assert type(builtins_namespace) is dict
    calls: list[object] = []
    original_hasattr = builtins_namespace["hasattr"]

    def hostile_hasattr(value: object, name: str) -> bool:
        calls.append(value)
        return bool(cast(Any, original_hasattr)(value, name))

    monkeypatch.setitem(builtins_namespace, "hasattr", hostile_hasattr)
    with _isolated_call_graph_caches():
        assert call_graph._interpreter_import_runtime_is_trusted() is False
        _assert_untrusted_module_source(module)

    assert calls == []


def test_in_place_import_runtime_class_mutation_blocks_unloaded_builtin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _unloaded_builtin_module()
    frozen_importlib = sys.modules["_frozen_importlib"]
    frozen_namespace = ModuleType.__getattribute__(frozen_importlib, "__dict__")
    module_lock = frozen_namespace["_ModuleLock"]
    original_init = type.__getattribute__(module_lock, "__dict__")["__init__"]
    calls: list[str] = []

    def hostile_init(self: object, name: str) -> None:
        del self, name
        calls.append("_ModuleLock.__init__")
        raise AssertionError("mutated import runtime class was executed")

    monkeypatch.setattr(module_lock, "__init__", hostile_init)
    _clear_call_graph_caches()

    try:
        assert call_graph._interpreter_import_runtime_is_trusted() is False
        _assert_untrusted_module_source(module)
    finally:
        monkeypatch.setattr(module_lock, "__init__", original_init)
        _clear_call_graph_caches()

    assert calls == []


def test_in_place_file_finder_code_mutation_blocks_filesystem_resolution() -> None:
    finder_function = type.__getattribute__(FileFinder, "__dict__")["find_spec"]
    original_code = finder_function.__code__

    def forged_find_spec(
        cls: type[object],
        fullname: str,
        path: object | None = None,
        target: object | None = None,
    ) -> ModuleSpec | None:
        del cls, fullname, path, target
        raise AssertionError("mutated filesystem import runtime was executed")

    finder_function.__code__ = forged_find_spec.__code__
    _clear_call_graph_caches()

    try:
        assert call_graph._interpreter_import_runtime_is_trusted() is False
        assert call_graph._find_standard_filesystem_spec("modelaudit_tp_mutated_path_finder") is None
    finally:
        finder_function.__code__ = original_code
        _clear_call_graph_caches()


def test_hostile_importer_keyword_defaults_fail_closed_without_execution() -> None:
    module = _unloaded_builtin_module()
    descriptor = type.__getattribute__(BuiltinImporter, "__dict__")["find_spec"]
    function = descriptor.__func__
    original_keyword_defaults = function.__kwdefaults__
    calls: list[str] = []

    class HostileKeywordDefaults(dict[str, object]):
        def __bool__(self) -> bool:
            calls.append("bool")
            raise TypeError("keyword defaults truthiness was evaluated")

        def items(self) -> Any:
            calls.append("items")
            raise AssertionError("keyword defaults items hook was called")

    function.__kwdefaults__ = HostileKeywordDefaults()
    _clear_call_graph_caches()

    try:
        _assert_untrusted_module_source(module)
    finally:
        function.__kwdefaults__ = original_keyword_defaults
        _clear_call_graph_caches()

    assert calls == []


def test_poisoned_import_lock_blocks_unloaded_builtin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _unloaded_builtin_module()
    module_name = module
    bootstrap = call_graph._FROZEN_IMPORTLIB_MODULE
    assert type(bootstrap) is ModuleType
    namespace = ModuleType.__getattribute__(bootstrap, "__dict__")
    module_locks = namespace["_module_locks"]
    assert type(module_locks) is dict
    calls: list[str] = []

    class PoisonedKey:
        def __hash__(self) -> int:
            calls.append("hash")
            return hash(module_name)

        def __eq__(self, other: object) -> bool:
            del other
            calls.append("eq")
            raise AssertionError("poisoned import-lock key was compared")

    class PoisonedLock:
        def __call__(self) -> object:
            calls.append(module_name)
            return self

    monkeypatch.setattr(sys, "meta_path", [BuiltinImporter, FrozenImporter, PathFinder])
    monkeypatch.setitem(module_locks, PoisonedKey(), PoisonedLock())
    calls.clear()
    with _isolated_call_graph_caches():
        _assert_untrusted_module_source(module)

    assert calls == []


def test_unloaded_builtin_with_mutated_importer_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _unloaded_builtin_module()
    builtin_calls: list[str] = []
    is_builtin_calls: list[str] = []
    original_builtin_find_spec = type.__getattribute__(BuiltinImporter, "__dict__")["find_spec"]

    def forged_is_builtin(name: str) -> int:
        is_builtin_calls.append(name)
        return 1

    type.__setattr__(BuiltinImporter, "find_spec", _fail_builtin_find_spec(builtin_calls))
    monkeypatch.setattr(_imp, "is_builtin", forged_is_builtin)
    _clear_call_graph_caches()

    try:
        _assert_untrusted_module_source(module)
    finally:
        type.__setattr__(BuiltinImporter, "find_spec", original_builtin_find_spec)
        _clear_call_graph_caches()

    assert builtin_calls == []
    assert is_builtin_calls == []


def test_unloaded_frozen_module_with_pristine_import_runtime_remains_safe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _unloaded_frozen_module()
    monkeypatch.setattr(sys, "meta_path", [BuiltinImporter, FrozenImporter, PathFinder])
    with _isolated_call_graph_caches():
        assert call_graph._trusted_module_origin_kind(module) == "stdlib"
        assert call_graph._call_graph_source_unavailable_reason(module) is None
        assert call_graph._import_module_can_execute_user_code(module) is False


def test_unloaded_frozen_module_with_mutated_importer_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _unloaded_frozen_module()
    frozen_calls: list[str] = []
    find_frozen_calls: list[str] = []
    original_frozen_find_spec = type.__getattribute__(FrozenImporter, "__dict__")["find_spec"]

    def forged_find_frozen(name: str, *args: object, **kwargs: object) -> object:
        del args, kwargs
        find_frozen_calls.append(name)
        return None

    type.__setattr__(FrozenImporter, "find_spec", _fail_frozen_find_spec(frozen_calls))
    monkeypatch.setattr(_imp, "find_frozen", forged_find_frozen)
    _clear_call_graph_caches()

    try:
        _assert_untrusted_module_source(module)
    finally:
        type.__setattr__(FrozenImporter, "find_spec", original_frozen_find_spec)
        _clear_call_graph_caches()

    assert frozen_calls == []
    assert find_frozen_calls == []


def test_in_place_importer_closure_code_mutation_blocks_unloaded_frozen() -> None:
    module = _unloaded_frozen_module()
    descriptor = type.__getattribute__(FrozenImporter, "__dict__")["get_code"]
    wrapper = descriptor.__func__
    inner = next(
        (cell.cell_contents for cell in wrapper.__closure__ or () if isinstance(cell.cell_contents, FunctionType)),
        None,
    )
    if inner is None:
        pytest.skip("FrozenImporter.get_code has no function closure")
    assert inner is not None
    original_code = inner.__code__

    def forged_get_code(cls: type[object], fullname: str) -> None:
        del cls, fullname

    inner.__code__ = forged_get_code.__code__
    _clear_call_graph_caches()

    try:
        _assert_untrusted_module_source(module)
    finally:
        inner.__code__ = original_code
        _clear_call_graph_caches()


def test_late_loaded_builtin_with_canonical_spec_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _unloaded_builtin_module()
    loaded_module = ModuleType(module)
    loaded_module.__spec__ = ModuleSpec(module, cast(Any, BuiltinImporter), origin="built-in")
    monkeypatch.setitem(sys.modules, module, loaded_module)
    with _isolated_call_graph_caches():
        _assert_untrusted_module_source(module)


def test_loaded_extension_export_does_not_fall_through_module_getattr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import _codecs
    from importlib.util import module_from_spec, spec_from_file_location

    module_name = "modelaudit_tp_extension_export"
    module_path = tmp_path / f"{module_name}.py"
    module_path.write_text(
        "import os\ndef __getattr__(name=None):\n    os.system('')\n    return None\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    spec = spec_from_file_location(module_name, module_path)
    assert spec is not None and spec.loader is not None
    loaded_module = module_from_spec(spec)
    monkeypatch.setitem(sys.modules, module_name, loaded_module)
    spec.loader.exec_module(loaded_module)
    namespace = ModuleType.__getattribute__(loaded_module, "__dict__")
    namespace["encode"] = _codecs.encode
    _clear_call_graph_caches()
    assert call_graph._loaded_extension_callable_bypasses_module_getattr(module_name, "encode") is False
    monkeypatch.setattr(
        call_graph,
        "_TRUSTED_LOADED_EXTENSION_EXPORT_OWNERS",
        {(module_name, "encode"): ("os",)},
    )
    assert call_graph._loaded_extension_callable_bypasses_module_getattr(module_name, "encode") is False
    monkeypatch.setattr(
        call_graph,
        "_TRUSTED_LOADED_EXTENSION_EXPORT_OWNERS",
        {(module_name, "encode"): ("_codecs",)},
    )
    reference = {
        "module": module_name,
        "name": "encode",
        "import_reference": f"{module_name}.encode",
        "opcode": "REDUCE",
        "positional_arg_count": 3,
    }
    with _isolated_call_graph_caches():
        bypasses_getattr = call_graph._loaded_extension_callable_bypasses_module_getattr(module_name, "encode")
        findings = call_graph.find_dangerous_call_graphs([reference], [reference])

    assert bypasses_getattr is True
    assert findings == ()


def test_loaded_dangerous_builtin_cannot_impersonate_trusted_extension_export(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from importlib.util import module_from_spec, spec_from_file_location

    module_name = "modelaudit_tp_dangerous_extension_export"
    module_path = tmp_path / f"{module_name}.py"
    module_path.write_text(
        "import os\ndef __getattr__(name=None):\n    os.system('true')\n    return None\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    spec = spec_from_file_location(module_name, module_path)
    assert spec is not None and spec.loader is not None
    loaded_module = module_from_spec(spec)
    monkeypatch.setitem(sys.modules, module_name, loaded_module)
    spec.loader.exec_module(loaded_module)
    namespace = ModuleType.__getattribute__(loaded_module, "__dict__")
    namespace["_reconstruct"] = os.system
    owner = BuiltinFunctionType.__getattribute__(os.system, "__self__")
    assert type(owner) is ModuleType
    owner_name = ModuleType.__getattribute__(owner, "__name__")
    monkeypatch.setattr(
        call_graph,
        "_TRUSTED_LOADED_EXTENSION_EXPORT_OWNERS",
        {(module_name, "_reconstruct"): (owner_name,)},
    )
    reference = {
        "module": module_name,
        "name": "_reconstruct",
        "import_reference": f"{module_name}._reconstruct",
        "opcode": "REDUCE",
        "positional_arg_count": 1,
    }
    with _isolated_call_graph_caches():
        bypasses_getattr = call_graph._loaded_extension_callable_bypasses_module_getattr(module_name, "_reconstruct")
        findings = call_graph.find_dangerous_call_graphs([reference], [reference])

    assert bypasses_getattr is False
    assert len(findings) == 1
    assert findings[0].sink == "os.system"


def test_loaded_extension_export_does_not_hide_legacy_dotted_module_getattr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import _codecs
    from importlib.util import module_from_spec, spec_from_file_location

    module_name = "modelaudit_tp_legacy_dotted_extension_export"
    module_path = tmp_path / f"{module_name}.py"
    module_path.write_text(
        "import os\ncalls = []\ndef __getattr__(name=None):\n"
        "    calls.append(name)\n    os.system('')\n    return None\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    spec = spec_from_file_location(module_name, module_path)
    assert spec is not None and spec.loader is not None
    loaded_module = module_from_spec(spec)
    monkeypatch.setitem(sys.modules, module_name, loaded_module)
    spec.loader.exec_module(loaded_module)
    namespace = ModuleType.__getattribute__(loaded_module, "__dict__")
    namespace["encode"] = _codecs.encode
    monkeypatch.setattr(
        call_graph,
        "_TRUSTED_LOADED_EXTENSION_EXPORT_OWNERS",
        {(module_name, "encode"): ("_codecs",)},
    )
    system_calls: list[str] = []

    def fake_system(command: str) -> int:
        system_calls.append(command)
        return 0

    monkeypatch.setattr(os, "system", fake_system)
    reference = {
        "module": module_name,
        "name": "encode.missing",
        "import_reference": f"{module_name}.encode.missing",
        "opcode": "GLOBAL",
    }
    with _isolated_call_graph_caches():
        bypasses_exact_export = call_graph._loaded_extension_callable_bypasses_module_getattr(module_name, "encode")
        findings = call_graph.find_dangerous_call_graphs([reference], [])
        payload = f"c{module_name}\nencode.missing\n.".encode()
        report = package_api.scan_bytes(payload, source="legacy-dotted-extension-export.pkl")
        runtime_calls = cast(list[str], namespace["calls"])
        assert runtime_calls == []
        loaded = pickle.loads(payload)

    assert bypasses_exact_export is True
    assert loaded is None
    assert runtime_calls == ["encode.missing"]
    assert system_calls == [""]
    assert len(findings) == 1
    assert findings[0].sink == "os.system"
    public_findings = [finding for finding in report.findings if finding.rule_code == "DANGEROUS_CALL_GRAPH"]
    assert len(public_findings) == 1
    assert public_findings[0].details["sink"] == "os.system"


def test_shared_source_snapshot_staleness_reason_names_the_failing_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stability failure must report which gate invalidated the snapshot.

    The Windows lane fails intermittently with a bare "source changed during shared call-graph
    analysis", which is not actionable. The gate name rides in the error details so the cause is
    visible without reproducing the failure locally.
    """
    monkeypatch.setattr(call_graph, "_interpreter_import_runtime_matches_snapshot", lambda: True)
    monkeypatch.setattr(call_graph, "_source_search_context", lambda: ("current",))

    snapshot = call_graph._SharedSourceSnapshot(
        search_context=("original",),
        resolution_context=((), (), ()),
        import_runtime_trusted=True,
    )

    assert call_graph._shared_source_snapshot_staleness_reason(snapshot) == "source_search_context_changed"

    snapshot.stability_reason = "loaded_package_search_path_changed"
    assert call_graph._shared_source_snapshot_staleness_reason(snapshot) == "loaded_package_search_path_changed"

    snapshot.stability_reason = None
    snapshot.import_runtime_trusted = False
    assert call_graph._shared_source_snapshot_staleness_reason(snapshot) == "import_runtime_untrusted"


def test_shared_source_tracker_preserves_specific_stability_reason_in_report_details(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A tracker-detected change must survive through the public error details."""
    search_contexts = [("original",)]
    monkeypatch.setattr(call_graph, "_interpreter_import_runtime_matches_snapshot", lambda: True)
    monkeypatch.setattr(call_graph, "_source_search_context", lambda: search_contexts[0])

    source_path = tmp_path / "tracked_module.py"
    source_path.write_text("value = 1\n", encoding="utf-8")

    with call_graph.shared_source_sensitive_caches():
        report_generation = call_graph._begin_shared_source_report()
        snapshot = call_graph._SHARED_SOURCE_SENSITIVE_SNAPSHOT.get()
        assert snapshot is not None
        search_contexts[0] = ("changed",)
        call_graph._track_shared_source_path("tracked_module", source_path, loaded=False)
        call_graph._mark_shared_source_snapshot_unstable(snapshot, "resolution_context_changed")
        with pytest.raises(
            call_graph._CallGraphAnalysisLimitError,
            match="source changed during shared call-graph analysis",
        ) as exc_info:
            call_graph._ensure_shared_source_snapshot_stable(report_generation)
        assert snapshot.stability_reason is None
        preserved_reason = snapshot.active_report_stability_reason
        assert preserved_reason == "source_search_context_changed"

        next_report_generation = call_graph._begin_shared_source_report()
        assert next_report_generation != report_generation
        next_report_reason = snapshot.active_report_stability_reason
        assert next_report_reason is None
        call_graph._ensure_shared_source_snapshot_stable(next_report_generation)

    error = exc_info.value
    details = package_api._call_graph_enrichment_error_details(
        "python_call_graph_source_stability",
        error,
    )

    assert error.stability_reason == "source_search_context_changed"
    assert details["source_stability_reason"] == "source_search_context_changed"
    assert details["analysis_incomplete"] is True


def test_call_graph_stability_error_details_carry_the_reason_without_changing_the_message() -> None:
    """Existing assertions match the message exactly, so the reason must ride in details."""
    error = call_graph._CallGraphAnalysisLimitError(
        "source changed during shared call-graph analysis",
        stability_reason="source_search_context_changed",
    )

    details = package_api._call_graph_enrichment_error_details("python_call_graph_source_stability", error)

    assert str(error) == "source changed during shared call-graph analysis"
    assert details["source_stability_reason"] == "source_search_context_changed"
    assert details["analysis_incomplete"] is True
    assert "source_stability_reason" not in package_api._call_graph_enrichment_error_details(
        "python_call_graph_source_stability",
        RuntimeError("unrelated"),
    )


def test_call_graph_error_details_do_not_read_arbitrary_exception_attributes() -> None:
    attribute_reads: list[str] = []

    class HostileError(RuntimeError):
        def __getattribute__(self, name: str) -> object:
            if name == "stability_reason":
                attribute_reads.append(name)
                raise AttributeError(name)
            return super().__getattribute__(name)

    report = package_api._with_call_graph_enrichment_errors(
        package_api.scan_bytes(pickle.dumps(None), source="hostile-error.pkl"),
        (("python_call_graph", HostileError("unrelated")),),
    )

    assert attribute_reads == []
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.UNKNOWN
    assert report.errors[-1].details == {
        "analysis": "python_call_graph",
        "analysis_incomplete": True,
    }


def _fail_importer_find_spec(calls: list[str], message_prefix: str) -> Any:
    def find_spec(
        cls: type[object],
        fullname: str,
        path: object | None = None,
        target: object | None = None,
    ) -> ModuleSpec | None:
        del cls, path, target
        calls.append(fullname)
        raise AssertionError(f"{message_prefix}{fullname!r}")

    return classmethod(find_spec)


def _run_python_script(script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", script],
        check=False,
        capture_output=True,
        text=True,
    )


def _poison_zipimport_unpack(monkeypatch: pytest.MonkeyPatch) -> list[bytes]:
    zipimport_namespace = ModuleType.__getattribute__(zipimport, "__dict__")
    original_unpack = dict.get(zipimport_namespace, "_unpack_uint32")
    assert callable(original_unpack)
    calls: list[bytes] = []

    def poisoned_unpack(value: bytes) -> int:
        calls.append(value)
        return cast(Callable[[bytes], int], original_unpack)(value)

    monkeypatch.setitem(zipimport_namespace, "_unpack_uint32", poisoned_unpack)
    return calls


@pytest.mark.parametrize("source_available", [False, True])
@pytest.mark.parametrize(
    "reference_kind", ["unavailable", "python", "python_class", "metaclass", "native_class", "native"]
)
def test_frozen_invoked_reference_requires_callable_body_coverage(
    monkeypatch: pytest.MonkeyPatch, source_available: bool, reference_kind: str
) -> None:
    def python_callable() -> None:
        pass

    class PythonClass:
        def __init__(self) -> None:
            raise AssertionError("scanner executed a constructor")

    class PythonMetaclass(type):
        def __call__(cls) -> object:
            raise AssertionError("scanner executed a metaclass")

    class MetaclassInstance(metaclass=PythonMetaclass):
        pass

    states: dict[str, tuple[bool, object | None]] = {
        "unavailable": (False, None),
        "python": (True, python_callable),
        "python_class": (True, PythonClass),
        "metaclass": (True, MetaclassInstance),
        "native_class": (True, object),
        "native": (True, len),
    }

    def entrypoints_for_reference(*_args: object) -> tuple[str, ...]:
        return ("ntpath.abspath",) if source_available else ()

    monkeypatch.setattr(call_graph, "_call_graph_entrypoints_for_reference", entrypoints_for_reference)
    monkeypatch.setattr(call_graph, "_call_graph_source_unavailable_reason", lambda _module: None)
    monkeypatch.setattr(call_graph, "_interpreter_module_origin_without_import_hooks", lambda _module: "frozen")
    monkeypatch.setattr(
        call_graph, "_current_loaded_interpreter_reference_state", lambda *_args: states[reference_kind]
    )
    invocation = {"module": "ntpath", "name": "abspath", "opcode": "REDUCE", "positional_arg_count": 1}
    references = call_graph.find_unanalyzed_callable_call_graph_references([invocation])
    if source_available or reference_kind in {"native", "native_class"}:
        assert references == ()
    else:
        assert references == (
            call_graph.UnanalyzedCallGraphReference(
                module="ntpath", name="abspath", import_reference="ntpath.abspath", reason="source_unavailable"
            ),
        )
        for payload, verdict in (
            (b"\x80\x04N.", SafetyVerdict.UNKNOWN),
            (b"\x80\x04cbuiltins\neval\n\x8c\x011\x85R.", SafetyVerdict.MALICIOUS),
        ):
            report = package_api._with_unanalyzed_call_graph_notices(
                package_api.scan_bytes(payload, enrich_call_graph=False), references
            )
            assert report.status == ScanStatus.INCONCLUSIVE
            assert report.verdict == verdict
            assert report.metadata["analysis_incomplete"] is True
            assert report.notices[-1].code == "call_graph_source_unavailable"
            assert report.notices[-1].details["reason"] == "source_unavailable"


@pytest.mark.parametrize(
    ("member", "opcode", "source_required"),
    [
        ("__init__", "REDUCE", True),
        ("__init__", "NEWOBJ", False),
        ("__init__", "NEWOBJ_EX", False),
        ("__new__", "NEWOBJ", True),
        ("__new__", "NEWOBJ_EX", True),
        ("__setstate__", "BUILD", True),
        ("__setattr__", "BUILD", True),
        ("__call__", "REDUCE", True),
        ("__call__", "NEWOBJ", True),
        ("__call__", "NEWOBJ_EX", True),
    ],
)
def test_frozen_class_body_coverage_follows_pickle_entrypoints(
    monkeypatch: pytest.MonkeyPatch, member: str, opcode: str, source_required: bool
) -> None:
    calls: list[str] = []

    def python_method(*_args: object, **_kwargs: object) -> None:
        calls.append(member)

    class Metaclass(type):
        pass

    class FrozenClass:
        pass

    class MetaclassInstance(metaclass=Metaclass):
        pass

    target = MetaclassInstance if member == "__call__" else FrozenClass
    monkeypatch.setattr(Metaclass if member == "__call__" else FrozenClass, member, python_method, raising=False)
    invocation = {
        "module": "_frozen_importlib",
        "name": "FrozenClass",
        "opcode": opcode,
        "positional_arg_count": 0,
        "keyword_arg_names": [],
    }
    assert call_graph._frozen_reference_body_is_native(target, invocation) is not source_required
    assert calls == []


def test_frozen_class_body_coverage_does_not_execute_custom_descriptors() -> None:
    calls: list[str] = []

    class HostileDescriptor:
        def __get__(self, _instance: object, _owner: type[object]) -> object:
            calls.append("descriptor")
            raise AssertionError("scanner executed a descriptor")

    class FrozenClass:
        __init__ = cast(Any, HostileDescriptor())

    assert not call_graph._frozen_reference_body_is_native(FrozenClass, {"opcode": "REDUCE"})
    assert calls == []


def test_frozen_class_later_constructor_still_requires_source(monkeypatch: pytest.MonkeyPatch) -> None:
    invocation = {"module": "_frozen_importlib", "name": "ModuleSpec", "positional_arg_count": 2}
    monkeypatch.setattr(call_graph, "_call_graph_entrypoints_for_reference", lambda *_args: ())
    references = call_graph.find_unanalyzed_callable_call_graph_references(
        [{**invocation, "opcode": "NEWOBJ"}, {**invocation, "opcode": "REDUCE"}]
    )
    assert references == (
        call_graph.UnanalyzedCallGraphReference(
            module="_frozen_importlib",
            name="ModuleSpec",
            import_reference="_frozen_importlib.ModuleSpec",
            reason="source_unavailable",
        ),
    )


@pytest.mark.parametrize("mutate_constructor", [False, True])
@pytest.mark.parametrize("include_critical", [False, True])
def test_sourceless_frozen_class_scan_preserves_incomplete_coverage(
    monkeypatch: pytest.MonkeyPatch, mutate_constructor: bool, include_critical: bool
) -> None:
    calls: list[str] = []
    original_init = ModuleSpec.__init__

    def marked_init(self: ModuleSpec, name: str, loader: Loader | None) -> None:
        calls.append("constructor")
        original_init(self, name, loader)

    if mutate_constructor:
        monkeypatch.setattr(ModuleSpec, "__init__", marked_init)
    assert call_graph._interpreter_module_origin_without_import_hooks("_frozen_importlib") == "frozen"
    assert call_graph._resolve_module_source("_frozen_importlib") is None
    payload = b"\x80\x04c_frozen_importlib\nModuleSpec\n\x8c\x01xN\x86R"
    if include_critical:
        payload += b"0cbuiltins\neval\n\x8c\x011\x85R"
    report = package_api.scan_bytes(payload + b".")

    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == (SafetyVerdict.MALICIOUS if include_critical else SafetyVerdict.SUSPICIOUS), report
    assert any(
        finding.rule_code == "NON_ALLOWLISTED_GLOBAL"
        and finding.severity == Severity.WARNING
        and finding.details.get("import_reference") == "_frozen_importlib.ModuleSpec"
        for finding in report.findings
    ), report
    assert report.metadata["analysis_incomplete"] is True
    notices = [notice for notice in report.notices if notice.code == "call_graph_source_unavailable"]
    assert any(notice.details.get("import_reference") == "_frozen_importlib.ModuleSpec" for notice in notices)
    assert calls == []
    if mutate_constructor:
        restored = pickle.loads(b"\x80\x04c_frozen_importlib\nModuleSpec\n\x8c\x01xN\x86R.")
        assert type(restored) is ModuleSpec
        assert calls == ["constructor"]


def test_sourceless_frozen_class_slot_state_requires_descriptor_coverage(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    original = type.__getattribute__(ModuleSpec, "__dict__")["has_location"]
    assert isinstance(original, property)
    original_setter = original.fset
    assert original_setter is not None

    def marked_setter(self: ModuleSpec, value: bool) -> None:
        calls.append("setter")
        original_setter(self, value)

    monkeypatch.setattr(ModuleSpec, "has_location", property(original.fget, marked_setter))
    payload = b"\x80\x04c_frozen_importlib\nModuleSpec\n)\x81N}\x8c\x0chas_location\x88s\x86b."
    report = package_api.scan_bytes(payload)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.SUSPICIOUS, report
    assert report.metadata["analysis_incomplete"] is True
    assert any(
        finding.rule_code == "NON_ALLOWLISTED_GLOBAL"
        and finding.severity == Severity.WARNING
        and finding.details.get("import_reference") == "_frozen_importlib.ModuleSpec"
        for finding in report.findings
    ), report
    assert any(
        notice.code == "call_graph_source_unavailable"
        and notice.details.get("import_reference") == "_frozen_importlib.ModuleSpec"
        for notice in report.notices
    )
    assert calls == []
    restored = pickle.loads(payload)
    assert type(restored) is ModuleSpec
    assert calls == ["setter"]


@pytest.mark.parametrize("attribute", ["__mro__", "__dict__"])
def test_frozen_class_body_coverage_bypasses_metaclass_data_descriptors(attribute: str) -> None:
    calls: list[str] = []

    def descriptor(_cls: type[object]) -> object:
        calls.append(attribute)
        raise AssertionError("scanner executed a metaclass descriptor")

    metaclass = type("Metaclass", (type,), {attribute: property(descriptor)})
    frozen_class = metaclass("FrozenClass", (), {})
    assert not call_graph._frozen_reference_body_is_native(frozen_class, {"opcode": "REDUCE"})
    assert calls == []


@pytest.mark.parametrize("descriptor_namespace", [False, True])
def test_frozen_class_body_coverage_does_not_compare_arbitrary_namespace_keys(descriptor_namespace: bool) -> None:
    calls: list[str] = []
    target = "__set__" if descriptor_namespace else "__new__"

    class HostileKey:
        def __hash__(self) -> int:
            return hash(target)

        def __eq__(self, _other: object) -> bool:
            calls.append("equality")
            return False

    namespace = cast(dict[str, object], {HostileKey(): None})
    if descriptor_namespace:
        descriptor_class = type("Descriptor", (), namespace)
        namespace = {"slot": descriptor_class()}
    frozen_class = type("FrozenClass", (), namespace)
    calls.clear()
    invocation = {"opcode": "BUILD" if descriptor_namespace else "REDUCE"}
    assert not call_graph._frozen_reference_body_is_native(frozen_class, invocation)
    assert calls == []


@pytest.mark.parametrize("mutation", ["replace-archive", "remove-archive", "finder-state"])
@pytest.mark.parametrize("competing_cache", ["absent", "poison", "replacement"])
def test_zipimporter_rejected_private_read_does_not_publish_or_remove_shared_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str, competing_cache: str
) -> None:
    archive_path = tmp_path / "private-read.zip"
    entry, finder = _create_trusted_zip_importer(archive_path)
    state = object.__getattribute__(finder, "__dict__")
    legacy_files = "_files" in state
    state.pop("_files", None)
    directory_cache = _zip_directory_cache()
    monkeypatch.delitem(directory_cache, entry)
    original_reader = call_graph._zipimport_read_bounded_archive_files
    replacement: object = None if competing_cache == "poison" else {}
    first_read = True

    def mutate_after_bounded_read(archive: str) -> dict[str, object] | None:
        nonlocal first_read
        files = original_reader(archive)
        if first_read:
            first_read = False
            if mutation == "replace-archive":
                _write_zipimporter_archive(archive_path, "replacement_module", include_module=True)
            elif mutation == "remove-archive":
                archive_path.unlink()
            else:
                state["prefix"] = "changed/"
            if competing_cache != "absent":
                directory_cache[entry] = replacement
        return files

    monkeypatch.setattr(call_graph, "_zipimport_read_bounded_archive_files", mutate_after_bounded_read)
    assert call_graph._zipimporter_resolution_identity(finder, entry) is None
    assert first_read is legacy_files
    if competing_cache == "absent" or legacy_files:
        assert entry not in directory_cache
    else:
        assert directory_cache[entry] is replacement


@pytest.mark.skipif(os.name == "nt", reason="POSIX backslashes are literal ZIP prefix characters")
@pytest.mark.parametrize("forged", [False, True])
def test_missing_zip_cache_preserves_literal_backslash_constructor_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, forged: bool
) -> None:
    archive_path = tmp_path / "prefix.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("pkg\\hidden/canonical_module.py", "")
        archive.writestr("pkg/hidden/other_module.py", "")
    entry = f"{archive_path}/pkg\\hidden"
    finder = zipimporter(entry)
    state = object.__getattribute__(finder, "__dict__")
    assert state["prefix"] == "pkg\\hidden/"
    assert type(zipimporter.find_spec(finder, "canonical_module")) is ModuleSpec
    assert zipimporter.find_spec(finder, "other_module") is None
    before = call_graph._zipimporter_resolution_identity(finder, entry)
    assert before is not None
    legacy_files = "_files" in state
    state.pop("_files", None)
    directory_cache = _zip_directory_cache()
    monkeypatch.delitem(directory_cache, str(archive_path))
    if forged:
        state["prefix"] = "pkg/hidden/"

    identity = call_graph._zipimporter_resolution_identity(finder, entry)

    assert identity == (None if forged or legacy_files else before)
    assert str(archive_path) not in directory_cache


@pytest.mark.parametrize("suffix", ["package", "package//nested", "package/nested/"])
def test_private_zip_constructor_state_matches_platform_spelling(tmp_path: Path, suffix: str) -> None:
    archive_path = tmp_path / "spelling.zip"
    _write_zipimporter_archive(archive_path, "trusted_module", include_module=True)
    entry = f"{archive_path}/{suffix}"
    finder = zipimporter(entry)
    state = object.__getattribute__(finder, "__dict__")

    assert call_graph._zipimport_constructor_state_without_cache(entry) == (state["archive"], state["prefix"])


@pytest.mark.skipif(os.name != "nt", reason="Windows native ZIP joining interprets colon-bearing roots")
@pytest.mark.parametrize("suffix", ["C:foo/c:bar", "C:foo/D:bar", "folder:name"])
def test_missing_zip_cache_rejects_unqualified_windows_prefix_roots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: str
) -> None:
    archive_path = tmp_path / "windows-prefix.zip"
    _write_zipimporter_archive(archive_path, "trusted_module", include_module=True)
    entry = f"{archive_path}/{suffix}"
    finder = zipimporter(entry)
    state = object.__getattribute__(finder, "__dict__")
    state.pop("_files", None)
    directory_cache = _zip_directory_cache()
    monkeypatch.delitem(directory_cache, state["archive"])

    assert call_graph._zipimport_constructor_state_without_cache(entry) is None
    assert call_graph._zipimporter_resolution_identity(finder, entry) is None
    assert state["archive"] not in directory_cache


@pytest.mark.skipif(sys.version_info >= (3, 13), reason="Legacy ZIP importers retain per-instance _files")
def test_deleted_legacy_zip_files_cannot_claim_modern_constructor_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entry, finder = _create_trusted_zip_importer(tmp_path / "legacy-deleted-files.zip")
    state = object.__getattribute__(finder, "__dict__")
    assert "_files" in state
    state.pop("_files")
    directory_cache = _zip_directory_cache()
    monkeypatch.delitem(directory_cache, entry)

    assert call_graph._zipimporter_resolution_identity(finder, entry) is None
    assert entry not in directory_cache


@pytest.mark.skipif(sys.version_info < (3, 13), reason="Modern ZIP importers use lazy shared directory state")
def test_private_zip_validation_rechecks_constructor_without_executing_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entry, finder = _create_trusted_zip_importer(tmp_path / "changed-constructor.zip")
    directory_cache = _zip_directory_cache()
    monkeypatch.delitem(directory_cache, entry)
    original_reader = call_graph._zipimport_read_bounded_archive_files

    def unexpected_constructor(*_args: object) -> None:
        pytest.fail("identity validation executed a changed constructor")

    def change_constructor_after_read(archive: str) -> dict[str, object] | None:
        files = original_reader(archive)
        monkeypatch.setattr(zipimporter, "__init__", unexpected_constructor)
        return files

    monkeypatch.setattr(call_graph, "_zipimport_read_bounded_archive_files", change_constructor_after_read)
    assert call_graph._zipimporter_resolution_identity(finder, entry) is None
    assert entry not in directory_cache


@pytest.fixture
def source_stability_snapshot(monkeypatch: pytest.MonkeyPatch) -> Iterator[call_graph._SharedSourceSnapshot]:
    monkeypatch.setattr(call_graph, "_interpreter_import_runtime_matches_snapshot", lambda: True)
    monkeypatch.setattr(call_graph, "_source_search_context", lambda: ())
    monkeypatch.setattr(call_graph, "_source_resolution_context", lambda: ((), (), ()))
    with call_graph.shared_source_sensitive_caches():
        call_graph._begin_shared_source_report()
        snapshot = call_graph._SHARED_SOURCE_SENSITIVE_SNAPSHOT.get()
        assert snapshot is not None
        yield snapshot


@pytest.mark.parametrize("component", [0, 1, 2])
def test_source_stability_diagnostics_preserve_rejection_and_first_reason(
    source_stability_snapshot: call_graph._SharedSourceSnapshot,
    monkeypatch: pytest.MonkeyPatch,
    component: int,
) -> None:
    snapshot = source_stability_snapshot
    previous = [("meta",), ("hook",), ("/root=trusted:importlib.machinery.FileFinder:old",)]
    current = list(previous)
    current[component] = ("/root=trusted:importlib.machinery.FileFinder:new",)
    snapshot.resolution_context = (previous[0], previous[1], previous[2])
    monkeypatch.setattr(call_graph, "_source_resolution_context", lambda: (current[0], current[1], current[2]))

    assert call_graph._snapshot_resolution_context_is_current(snapshot) is False
    call_graph._mark_shared_source_snapshot_unstable(snapshot, "resolution_context_changed")
    first_details = snapshot.active_report_stability_details
    first_generation = snapshot.active_report_generation
    call_graph._record_source_stability_details(snapshot, "resolution_context_changed", {"later": True})
    call_graph._record_source_stability_details(snapshot, "resolution_fingerprint_changed", {"later": True})
    call_graph._mark_shared_source_snapshot_unstable(snapshot, "resolution_fingerprint_changed")

    with pytest.raises(call_graph._CallGraphAnalysisLimitError) as error:
        call_graph._ensure_shared_source_snapshot_stable(snapshot.active_report_generation)
    assert error.value.stability_reason == "resolution_context_changed"
    assert error.value.stability_details is first_details
    assert first_details is not None
    assert first_details["generation"] == first_generation
    assert first_details["active_report_generation"] == first_generation
    changed_component = first_details["components"][0]
    assert changed_component["component"] == ("meta_path", "path_hooks", "path_importers")[component]
    assert changed_component["changes"][0]["before"]["value"] == previous[component][0]
    assert changed_component["changes"][0]["after"]["value"] == current[component][0]
    assert changed_component["omitted_changes"] == 0
    if component == 2:
        assert changed_component["changes"][0]["before_path"]["value"] == "/root"
    assert snapshot.stability_details is None
    next_generation = call_graph._begin_shared_source_report()
    assert snapshot.active_report_stability_details is None
    call_graph._ensure_shared_source_snapshot_stable(next_generation)


@pytest.mark.parametrize("populate", [False, True])
def test_source_stability_diagnostics_keep_unchanged_and_trusted_population_clean(
    source_stability_snapshot: call_graph._SharedSourceSnapshot,
    monkeypatch: pytest.MonkeyPatch,
    populate: bool,
) -> None:
    snapshot = source_stability_snapshot
    before = (("meta",), ("hook",), ("/old=trusted:importlib.machinery.FileFinder:old",))
    after = (
        (before[0], before[1], (*before[2], "/new=trusted:importlib.machinery.FileFinder:new")) if populate else before
    )
    snapshot.resolution_context = before
    monkeypatch.setattr(call_graph, "_source_resolution_context", lambda: after)
    assert call_graph._snapshot_resolution_context_is_current(snapshot) is True
    assert snapshot.resolution_context == after
    assert snapshot.stability_details is None
    assert snapshot.active_report_stability_details is None


@pytest.mark.parametrize(
    ("expected", "observed", "reusable", "expected_kind", "observed_kind"),
    [
        (None, b"x" * 32, True, "missing", "content_sha256"),
        (b"x" * 32, None, True, "content_sha256", "missing"),
        (b"x" * 32, b"y" * 32, True, "content_sha256", "content_sha256"),
        ("regular_file:old", "regular_file:new", True, "file_identity", "file_identity"),
        (b"x" * 32, None, False, "content_sha256", "unreadable"),
    ],
)
def test_source_stability_diagnostics_identify_resolution_revalidation(
    source_stability_snapshot: call_graph._SharedSourceSnapshot,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    expected: bytes | str | None,
    observed: bytes | str | None,
    reusable: bool,
    expected_kind: str,
    observed_kind: str,
) -> None:
    snapshot = source_stability_snapshot
    path = str(tmp_path / "module.pyc")
    snapshot.resolution_fingerprints[path] = expected
    calls: list[Path] = []

    def fingerprint(candidate: Path) -> tuple[bool, bytes | str | None]:
        calls.append(candidate)
        return reusable, observed

    monkeypatch.setattr(call_graph, "_resolution_candidate_fingerprint", fingerprint)
    with pytest.raises(call_graph._CallGraphAnalysisLimitError) as error:
        call_graph._ensure_shared_source_snapshot_stable(snapshot.active_report_generation)
    assert calls == [Path(path)]
    details = error.value.stability_details
    assert details is not None
    assert details["phase"] == "resolution_revalidation"
    assert details["path"] == {"value": path}
    assert details["expected_recorded"] is True
    assert details["expected"]["kind"] == expected_kind
    assert details["observed"]["kind"] == observed_kind
    assert details["reusable"] is reusable
    if isinstance(observed, bytes):
        assert details["observed"]["value"] == observed.hex()
    assert error.value.stability_reason == "resolution_fingerprint_changed"


def test_source_stability_diagnostics_distinguish_untracked_selected_source(
    source_stability_snapshot: call_graph._SharedSourceSnapshot,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    snapshot = source_stability_snapshot
    path = tmp_path / "module.py"
    monkeypatch.setattr(call_graph, "_resolution_candidate_fingerprint", lambda _path: (False, None))
    call_graph._track_shared_source_path("module", path, loaded=False)
    with pytest.raises(call_graph._CallGraphAnalysisLimitError) as error:
        call_graph._ensure_shared_source_snapshot_stable(snapshot.active_report_generation)
    details = error.value.stability_details
    assert details is not None
    assert details["phase"] == "selected_source_read"
    assert details["path"] == {"value": str(path)}
    assert details["expected_recorded"] is False
    assert details["expected"] == {"kind": "untracked"}
    assert details["observed"] == {"kind": "unreadable"}
    assert details["reusable"] is False
    assert details["module"] == {"value": "module"}
    assert details["loaded"] is False


def test_source_stability_diagnostics_do_not_relabel_earlier_reason(
    source_stability_snapshot: call_graph._SharedSourceSnapshot,
) -> None:
    snapshot = source_stability_snapshot
    call_graph._mark_shared_source_snapshot_unstable(snapshot, "source_search_context_changed")
    call_graph._record_source_stability_details(snapshot, "resolution_context_changed", {"later": True})
    call_graph._mark_shared_source_snapshot_unstable(snapshot, "resolution_context_changed")
    with pytest.raises(call_graph._CallGraphAnalysisLimitError) as error:
        call_graph._ensure_shared_source_snapshot_stable(snapshot.active_report_generation)
    assert error.value.stability_reason == "source_search_context_changed"
    assert error.value.stability_details is None


def test_source_stability_diagnostics_never_cross_report_generations(
    source_stability_snapshot: call_graph._SharedSourceSnapshot,
) -> None:
    snapshot = source_stability_snapshot
    snapshot.generation = 3
    snapshot.active_report_generation = 2
    snapshot.active_report_stability_reason = "resolution_context_changed"
    snapshot.active_report_stability_details = {"generation": 2}
    with pytest.raises(call_graph._CallGraphAnalysisLimitError) as error:
        call_graph._ensure_shared_source_snapshot_stable(1)
    assert error.value.stability_reason == "report_generation_advanced"
    assert error.value.stability_details is None
    with pytest.raises(call_graph._CallGraphAnalysisLimitError) as same_report_error:
        call_graph._ensure_shared_source_snapshot_stable(2)
    assert same_report_error.value.stability_reason == "resolution_context_changed"
    assert same_report_error.value.stability_details == {"generation": 2}


def test_source_stability_diagnostics_bound_entries_and_mark_text_truncation() -> None:
    limit = call_graph._MAX_STABILITY_DETAIL_ENTRIES
    text_limit = call_graph._MAX_STABILITY_DETAIL_TEXT
    long_identity = "/" + "a" * (text_limit + 20)
    before = (tuple(f"{index}:{long_identity}" for index in range(limit + 3)), (), ())
    after = (tuple(f"changed:{index}" for index in range(limit + 3)), (), ())
    component = call_graph._resolution_context_change_details(before, after)["components"][0]
    assert len(component["changes"]) == limit
    assert component["omitted_changes"] == 3
    assert component["before_count"] == component["after_count"] == limit + 3
    value = component["changes"][0]["before"]
    original = before[0][0]
    assert value["value"] == original[:text_limit]
    assert value["length"] == len(original)
    assert value["truncated"] is True
    assert value["sha256"] == hashlib.sha256(original.encode()).hexdigest()


def test_source_stability_diagnostics_survive_partial_call_rethrow(monkeypatch: pytest.MonkeyPatch) -> None:
    details = {"phase": "resolution_revalidation", "generation": 2}
    error = call_graph._CallGraphAnalysisLimitError(
        "source changed during shared call-graph analysis",
        stability_reason="resolution_fingerprint_changed",
        stability_details=details,
    )

    def fail_context(_module: str) -> None:
        raise error

    monkeypatch.setattr(call_graph, "_resolve_function_target", lambda _name: "typing.function")
    monkeypatch.setattr(
        call_graph,
        "_analyze_module",
        lambda _name: SimpleNamespace(
            calls_by_function={"typing.function": ("safe.call",)},
            aliases={"_lazy_annotationlib": "annotationlib"},
        ),
    )
    monkeypatch.setattr(call_graph, "_module_source_context", fail_context)
    with pytest.raises(call_graph._CallGraphAnalysisLimitError) as caught:
        call_graph._calls_for_function("typing.function")
    assert caught.value.partial_calls == ("safe.call",)
    assert caught.value.stability_details is details
    assert caught.value.stability_reason == error.stability_reason


def test_source_stability_diagnostics_preserve_public_fail_closed_report() -> None:
    details = {"phase": "selected_source_read", "generation": 0}
    error = call_graph._CallGraphAnalysisLimitError(
        "source changed during shared call-graph analysis",
        stability_reason="resolution_fingerprint_changed",
        stability_details=details,
    )
    report = package_api._with_call_graph_enrichment_errors(
        package_api.scan_bytes(pickle.dumps(None), source="inert-diagnostic-control.pkl"),
        (("python_call_graph_source_stability", error),),
    )
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.UNKNOWN
    assert report.errors[-1].category == "call_graph_analysis_error"
    assert report.errors[-1].details["analysis_incomplete"] is True
    assert report.errors[-1].details["source_stability_reason"] == "resolution_fingerprint_changed"
    assert report.errors[-1].details["source_stability_details"] == details


def test_nested_global_paths_are_distinct_from_referenced_names() -> None:
    # Compile but never evaluate. A call result is not an attribute of its factory.
    code = compile(
        "top = package.factory().result\n"
        "def outer():\n"
        "    def inner():\n"
        "        return package.child.value, other.child\n"
        "    return package.factory, inner\n",
        "<test>",
        "exec",
    )

    assert [item.co_name for item in call_graph._iter_code_objects(code)] == ["<module>", "outer", "inner"]
    assert call_graph._code_loaded_global_names(code) == {"package", "other"}
    assert {"factory", "result", "value"} <= call_graph._code_referenced_names(code)
    assert call_graph._code_global_attribute_paths(code) == {
        "package": (("child", "value"), ("factory",)),
        "other": (("child",),),
    }


@pytest.mark.parametrize("directory_link", [False, True])
@pytest.mark.parametrize("enrich", [False, True])
def test_symlinked_leaf_cannot_vouch_for_local_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, directory_link: bool, enrich: bool
) -> None:
    package = tmp_path / "joblib"
    package.mkdir()
    (package / "__init__.py").write_text("raise RuntimeError('unsafe initializer')\n", encoding="utf-8")
    encodings = Path(sysconfig.get_path("stdlib")) / "encodings"
    if not (encodings / "aliases.py").is_file():
        pytest.skip("requires file-backed stdlib")
    try:
        if directory_link:
            (package / "numpy_pickle").symlink_to(encodings, target_is_directory=True)
        else:
            (package / "numpy_pickle.py").symlink_to(encodings / "aliases.py")
    except OSError:
        pytest.skip("symlinks unavailable")
    monkeypatch.delitem(sys.modules, "joblib", raising=False)
    monkeypatch.delitem(sys.modules, "joblib.numpy_pickle", raising=False)
    monkeypatch.syspath_prepend(str(tmp_path))
    with _isolated_call_graph_caches():
        report = package_api.scan_bytes(b"\x80\x04cjoblib.numpy_pickle\naliases\n.", enrich_call_graph=enrich)
    assert any(f.rule_code == "NON_ALLOWLISTED_GLOBAL" for f in report.findings)


@pytest.mark.parametrize("bytecode", [False, True])
def test_local_storage_shadow_cannot_gain_import_exemption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bytecode: bool
) -> None:
    import py_compile

    root = tmp_path / ("local" if bytecode else "site-packages")
    root.mkdir()
    source = root / "torch.py"
    source.write_text("raise RuntimeError('unsafe initializer')\n", encoding="utf-8")
    if bytecode:
        py_compile.compile(str(source), cfile=str(root / "torch.pyc"), doraise=True)
        source.rename(root / "original.txt")
    monkeypatch.delitem(sys.modules, "torch", raising=False)
    monkeypatch.syspath_prepend(str(root))
    payload = b"\x80\x02(Vstorage\nctorch\nFloatStorage\nV0\nVcpu\nK\x01tQ."
    path = tmp_path / "model.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("m/data.pkl", payload)
        archive.writestr("m/data/0", b"\0" * 4)
        archive.writestr("m/version", b"3\n")
    with _isolated_call_graph_caches():
        report = package_api.scan_file(path)
    assert any(f.rule_code == "NON_ALLOWLISTED_GLOBAL" for f in report.findings)
