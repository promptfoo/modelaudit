"""Preserve qualified helper findings in pickle literals, reducers and legacy aliases."""

import importlib
import pickle
from pathlib import Path

import pytest

from modelaudit.core import scan_file
from modelaudit.scanners.base import IssueSeverity


def _raw_helpers(tmp_path: Path, record: dict[str, str]) -> set[str]:
    path = tmp_path / "helpers.pkl"
    path.write_bytes(pickle.dumps(record))
    result = scan_file(str(path))
    assert result.bytes_scanned == path.stat().st_size
    return {
        issue.details["associated_global"]
        for issue in result.issues
        if issue.severity == IssueSeverity.CRITICAL and issue.rule_code == "S201"
    }


@pytest.mark.parametrize(
    ("code", "helpers"),
    [
        ("import os; os.system('id')", {"os.system"}),
        ("import nt; nt.system('id')", {"nt.system"}),
        ("import posix; posix.system('id')", {"posix.system"}),
        ("os.popen('id')", {"os.popen"}),
        ("os.spawnv(os.P_WAIT, 'echo', ['echo'])", {"os.spawn"}),
        ("subprocess.call(['id'])", {"subprocess.call"}),
        ("subprocess.run(['id'])", {"subprocess.run"}),
        ("subprocess.Popen(['id'])", {"subprocess.popen"}),
        ("commands.getoutput('id')", {"commands.getoutput"}),
        ("commands.getstatusoutput('id')", {"commands.getstatusoutput"}),
        (
            "import os\nimport subprocess\nos.system('ls')\nsubprocess.call(['whoami'])",
            {"os.system", "subprocess.call"},
        ),
        ("importlib.import_module('os')", {"importlib.import_module"}),
        ("from importlib.machinery import SourceFileLoader\nloader.load_module()", {"importlib.load_module"}),
        ("import importlib.util\nspec.loader.exec_module(module)", {"importlib"}),
        ("webbrowser.open('https://example.invalid')", {"webbrowser.open"}),
    ],
)
def test_embedded_code_reports_each_critical_pickle_helper(tmp_path: Path, code: str, helpers: set[str]) -> None:
    assert _raw_helpers(tmp_path, {"code": code}) >= helpers


@pytest.mark.parametrize("method", ["import_module", "reload", "find_loader", "load_module"])
def test_importlib_method_in_separate_literal(tmp_path: Path, method: str) -> None:
    assert f"importlib.{method}" in _raw_helpers(tmp_path, {"loader": "importlib", "method": method})


@pytest.mark.parametrize("method", ["open", "open_new", "open_new_tab"])
def test_webbrowser_method_in_separate_literal(tmp_path: Path, method: str) -> None:
    helpers = _raw_helpers(tmp_path, {"module": "webbrowser", "method": method})
    assert helpers & {"webbrowser.open", f"webbrowser.{method}"}


@pytest.mark.parametrize(
    "docs",
    ["This model uses neither importlib nor webbrowser", "# webbrowser.open('x')\n# importlib.import_module('os')"],
)
def test_documented_helpers_are_ignored(tmp_path: Path, docs: str) -> None:
    path = tmp_path / "comment.pkl"
    path.write_bytes(pickle.dumps({"documentation": docs}))
    result = scan_file(str(path))
    assert result.bytes_scanned == path.stat().st_size
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues)


def test_indirect_system_import_warns_about_embedded_code(tmp_path: Path) -> None:
    path = tmp_path / "indirect.pkl"
    path.write_bytes(pickle.dumps({"code": "from os import system\nsystem('id')"}))
    result = scan_file(str(path))
    assert any(
        issue.severity == IssueSeverity.WARNING
        and issue.details.get("pickle_rule_code") == "SUSPICIOUS_STRING"
        and issue.details.get("pattern") == "import statement"
        for issue in result.issues
    )


@pytest.mark.parametrize(
    ("module", "name", "argument"),
    [("importlib", "import_module", "os"), ("webbrowser", "open", "https://example.invalid")],
)
def test_pickle_reducer_identifies_the_invoked_helper(tmp_path: Path, module: str, name: str, argument: str) -> None:
    class Reducer:
        def __reduce__(self) -> tuple[object, tuple[str]]:
            return getattr(importlib.import_module(module), name), (argument,)

    path = tmp_path / "reducer.pkl"
    path.write_bytes(pickle.dumps(Reducer()))
    result = scan_file(str(path))
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("pickle_rule_code") == "DANGEROUS_CALL"
        and issue.details.get("import_reference") == f"{module}.{name}"
        for issue in result.issues
    )


@pytest.mark.parametrize("module", ["nt", "posix"])
def test_legacy_alias_artifact_identifies_the_system_global(module: str) -> None:
    path = Path(__file__).parent / "assets" / "pickles" / f"{module}_alias_attack.pkl"
    result = scan_file(str(path))
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("pickle_rule_code") == "DANGEROUS_GLOBAL"
        and issue.details.get("import_reference") == f"{module}.system"
        for issue in result.issues
    )
