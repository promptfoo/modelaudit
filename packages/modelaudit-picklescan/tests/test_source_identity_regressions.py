"""Source identity includes loader-visible precedence and bytecode timestamps."""

import ast
import importlib.util
import os
import sys
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest

from modelaudit_picklescan import call_graph as cg
from modelaudit_picklescan import scan_bytes


def test_source_timestamp_changes_resolution_fingerprint(tmp_path: Path) -> None:
    path = tmp_path / "comp.py"
    path.write_text("value=1")
    original = cg._resolution_candidate_fingerprint(path)
    os.utime(path, (1234567890, 1234567890))
    assert cg._resolution_candidate_fingerprint(path) != original
    assert cg._other_cpython_cache_targets_source("comp.CPYTHON-312.PYC", path, set())


def test_zip_prefix_retains_literal_dot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    name = "companion_dotted_zip"
    bundle = tmp_path / "models.zip"
    (tmp_path / (name + ".py")).write_text("value=1")
    with zipfile.ZipFile(bundle, "w") as z:
        z.writestr(f"dir/./{name}.py", "raise AssertionError")
    monkeypatch.syspath_prepend(str(tmp_path))
    data = f"c{name}\nvalue\n.".encode()
    assert scan_bytes(data).is_clean
    monkeypatch.syspath_prepend(str(bundle) + "/dir/.")
    assert not scan_bytes(data).is_clean
    assert name not in sys.modules


def test_stale_positive_finder_cannot_hide_package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    name = "companion_positive_finder"
    (tmp_path / (name + ".py")).write_text("value=1")
    monkeypatch.syspath_prepend(str(tmp_path))
    assert importlib.util.find_spec(name) is not None
    stamp = tmp_path.stat()
    (tmp_path / name).mkdir()
    (tmp_path / name / "__init__.py").write_text("raise AssertionError")
    os.utime(tmp_path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    assert not scan_bytes(f"c{name}\nvalue\n.".encode()).is_clean
    assert name not in sys.modules


@pytest.mark.parametrize("module,name", [("copy_reg", "_reconstructor"), ("exceptions", "RuntimeError")])
@pytest.mark.parametrize("enrich", [True, False])
def test_compatibility_exemption_is_protocol_specific(
    module: str, name: str, enrich: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / (module + ".py")).write_text("raise AssertionError")
    monkeypatch.syspath_prepend(str(tmp_path))
    body = f"c{module}\n{name}\n.".encode()
    assert scan_bytes(b"\x80\x02" + body, enrich_call_graph=enrich).is_clean
    assert not scan_bytes(b"\x80\x03" + body, enrich_call_graph=enrich).is_clean


def test_unknown_string_escape_preserves_import_identity() -> None:
    r = scan_bytes(b"\x80\x04S'bu\\iltins'\nVlen\n\x93.", enrich_call_graph=False)
    assert not r.is_clean
    assert not any(ref["module"] == "builtins" for ref in r.metadata.get("import_references", ()))


@pytest.mark.parametrize("split", [cg._split_function_name, cg._split_source_qualified_name])
def test_dotted_names_are_bounded_before_prefix_search(split: Callable[[str], object]) -> None:
    with pytest.raises(cg._CallGraphAnalysisLimitError):
        split("a." * 257 + "b")


def test_work_limit_cannot_produce_negative_proof(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    name = "companion_work_limit"
    (tmp_path / (name + ".py")).write_text("value = 1")
    monkeypatch.syspath_prepend(str(tmp_path))
    body = f"c{name}\nvalue\n.".encode()
    with cg.shared_source_sensitive_caches():
        with monkeypatch.context() as changes:
            changes.setattr(cg, "_SOURCE_WORK_LIMIT", 1)
            assert not scan_bytes(body).is_clean
        assert scan_bytes(body).is_clean


def test_large_sparse_memo_write_is_flagged_without_loading() -> None:
    def sample(index: int) -> bytes:
        return b"\x80\x04Nr" + index.to_bytes(4, "little") + b"."

    assert scan_bytes(sample(8)).is_clean
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in scan_bytes(sample(1 << 30)).findings)


def test_import_alias_expansion_charges_every_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    nodes = ast.parse(f"from {'a' * 1000} import first, second, third").body
    with cg.shared_source_sensitive_caches():
        monkeypatch.setattr(cg, "_SOURCE_WORK_LIMIT", 9000)
        with pytest.raises(cg._CallGraphAnalysisLimitError):
            cg._collect_import_aliases(nodes, "widget", False)


def test_repeated_call_targets_share_the_source_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    node = ast.parse("def f():\n a.y()\n a.y()\n a.y()").body[0]
    assert isinstance(node, ast.FunctionDef)
    with cg.shared_source_sensitive_caches():
        monkeypatch.setattr(cg, "_SOURCE_WORK_LIMIT", 9000)
        with pytest.raises(cg._CallGraphAnalysisLimitError):
            cg._calls_in_function(node, "widget", False, {"a": "a" * 1000}, set(), set(), {})


def test_qualified_class_bases_spend_the_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    node = ast.parse("class C(a.X, a.Y, a.Z): pass").body[0]
    assert isinstance(node, ast.ClassDef)
    with cg.shared_source_sensitive_caches():
        monkeypatch.setattr(cg, "_SOURCE_WORK_LIMIT", 9000)
        with pytest.raises(cg._CallGraphAnalysisLimitError):
            cg._class_base_targets_for_static_lookup(node, "widget", {"a": "a" * 1000}, set())


def test_first_getattr_lookup_budgets_all_pending_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    definitions = "".join(f" f{i} = getattr(obj, key, a.method)\n" for i in range(3))
    node = ast.parse("def f():\n" + definitions + " f0()\n f1()\n f2()").body[0]
    assert isinstance(node, ast.FunctionDef)
    calls = tuple(item for item in ast.walk(node) if isinstance(item, ast.Call))
    with cg.shared_source_sensitive_caches():
        monkeypatch.setattr(cg, "_SOURCE_WORK_LIMIT", 9000)
        resolve = cg._getattr_dispatch_resolver(node, calls, "widget", {"a": "a" * 1000}, set(), set(), None)
        with pytest.raises(cg._CallGraphAnalysisLimitError):
            resolve(calls[-3])
