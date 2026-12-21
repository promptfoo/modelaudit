"""In-memory validation and risk classification of model-supplied Python."""

import pickle
import tempfile
from importlib.util import cache_from_source
from pathlib import Path

import pytest

from modelaudit.scanners.base import IssueSeverity
from modelaudit.scanners.pickle_scanner import PickleScanner
from modelaudit.utils.helpers.code_validation import (
    extract_dangerous_constructs,
    is_code_potentially_dangerous,
    validate_python_syntax,
)


def test_model_source_is_validated_without_execution_or_file_operations(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected_access(*_args: object, **_kwargs: object) -> None:
        pytest.fail("Syntax validation must stay in memory")

    monkeypatch.setattr(tempfile, "NamedTemporaryFile", unexpected_access)
    monkeypatch.setattr(tempfile, "TemporaryDirectory", unexpected_access)
    monkeypatch.setattr(Path, "iterdir", unexpected_access)
    monkeypatch.setattr(Path, "unlink", unexpected_access)

    assert validate_python_syntax("raise RuntimeError('executed')", "model/payload.py") == (True, None)


def test_valid_and_invalid_source_leave_no_artifacts(tmp_path: Path) -> None:
    filename = str(tmp_path / "payload.py")
    assert validate_python_syntax("def transform(x):\n    return x + 1", filename) == (True, None)
    assert not list(tmp_path.iterdir())

    valid, error = validate_python_syntax("def broken(:\n    pass", filename)
    assert not valid
    assert error and "Syntax error at line 1" in error and "column" in error
    assert not list(tmp_path.iterdir())


def test_validation_preserves_existing_bytecode(tmp_path: Path) -> None:
    source = tmp_path / "payload.py"
    adjacent = source.with_suffix(".pyc")
    cached = Path(cache_from_source(str(source)))
    adjacent.write_bytes(b"adjacent")
    cached.parent.mkdir()
    cached.write_bytes(b"cache")

    assert validate_python_syntax("value = 1", str(source)) == (True, None)
    assert adjacent.read_bytes() == b"adjacent"
    assert cached.read_bytes() == b"cache"


@pytest.mark.parametrize("code", ["", None])
def test_missing_source_is_invalid(code: str | None) -> None:
    valid, error = validate_python_syntax(code)  # type: ignore[arg-type]
    assert not valid
    assert error and "invalid" in error


@pytest.mark.parametrize("code", ["return 'LAMBDA_VALIDATION_SECRET_C032'", "break", "continue", "nonlocal value"])
def test_compilation_rejects_semantic_errors_without_echoing_source(code: str) -> None:
    valid, error = validate_python_syntax(code)

    assert not valid
    assert error and "Syntax error" in error
    assert "LAMBDA_VALIDATION_SECRET_C032" not in error


def test_imports_and_calls_are_classified_by_operation() -> None:
    constructs = extract_dangerous_constructs(
        """
import os, subprocess
from sys import exit
from socket import socket
def transform(code):
    exec(compile(code, "<string>", "exec"))
    eval(code)
    __import__("os")
    with open("data") as stream:
        os.system(stream.read())
    subprocess.run(["echo"])
    subprocess.Popen(["echo"])
    popen("echo")
    socket.socket()
"""
    )
    assert set(constructs["imports"]) == {"os", "subprocess", "from sys", "from socket"}
    assert set(constructs["eval_exec"]) == {"exec", "compile", "eval", "__import__"}
    assert constructs["file_operations"] == ["open"]
    assert set(constructs["subprocess_operations"]) == {"os.system", "subprocess.run", "subprocess.Popen", "popen"}
    assert constructs["network_operations"] == ["socket.socket"]


@pytest.mark.parametrize(
    ("code", "names"),
    [
        ("lambda x: x + 1", []),
        ("lambda **values: values", ["**values"]),
        ("lambda *args, **kwargs: args", ["*args", "**kwargs"]),
        ("lambda x: (lambda *args: sum(args))", ["*args"]),
        ("map(lambda *args: sum(args), data)", ["*args"]),
    ],
)
def test_variadic_lambdas_are_found_in_nested_expressions(code: str, names: list[str]) -> None:
    assert extract_dangerous_constructs(code)["variadic_lambdas"] == names


def test_inert_or_unparseable_text_has_no_dangerous_constructs() -> None:
    source = 'def doc():\n    return "eval(1)".strip()'
    assert not any(extract_dangerous_constructs(source).values())
    assert not any(extract_dangerous_constructs("def broken(").values())
    dangerous, reason = is_code_potentially_dangerous(source, "low")
    assert not dangerous
    assert "No dangerous constructs" in reason


def test_thresholds_include_the_boundary_and_accumulate_risks() -> None:
    assert not is_code_potentially_dangerous("import os", "low")[0]
    assert is_code_potentially_dangerous("open('data')", "low")[0]
    assert not is_code_potentially_dangerous("open('data')", "medium")[0]
    assert is_code_potentially_dangerous("eval(x)")[0]
    assert not is_code_potentially_dangerous("eval(x)", "high")[0]
    assert is_code_potentially_dangerous("eval(x)\nexec(y)", "high")[0]


def test_diagnostics_identify_each_contributing_risk() -> None:
    dangerous, reason = is_code_potentially_dangerous(
        "import os\nos.system(x)\neval(x)\nsocket.connect(host)\nopen(path)\nf = lambda *xs, **ys: xs"
    )
    assert dangerous
    for detail in (
        "Dangerous imports: os",
        "Subprocess operations: os.system",
        "Dynamic code execution: eval",
        "Network operations: socket.connect",
        "File operations: open",
        "Variadic lambdas",
        "*xs",
        "**ys",
    ):
        assert detail in reason


def test_pickle_reports_commands_but_ignores_explanatory_eval_text(tmp_path: Path) -> None:
    path = tmp_path / "model.pkl"
    record = {
        "description": "Use eval() function to compute results",
        "formula": "eval(x + 2) where x is input",
        "actual_code": (
            "import os, subprocess\ndef run():\n    os.system('echo ok')\n    subprocess.call(['echo', 'ok'])"
        ),
    }
    path.write_bytes(pickle.dumps(record))

    result = PickleScanner().scan(str(path))

    assert {
        issue.details["associated_global"]
        for issue in result.issues
        if issue.rule_code == "S201" and issue.severity == IssueSeverity.CRITICAL
    } == {"os.system", "subprocess.call"}
    assert not any(issue.rule_code == "S104" and issue.details.get("pattern") == "eval(" for issue in result.issues)


@pytest.mark.parametrize(
    ("record", "helpers"),
    [
        (
            {
                "obfuscated": (
                    "exec(chr(95)+chr(95)+chr(105)+chr(109)+chr(112)+chr(111)+chr(114)+chr(116)+chr(95)+chr(95))"
                )
            },
            {("S104", "builtins.exec")},
        ),
        ({"code": "exec(compile('import os', '<string>', 'exec'))"}, {("S104", "builtins.exec")}),
        (
            {"code": """eval('__import__("os").system("ls")')"""},
            {("S104", "builtins.eval"), ("S106", "builtins.__import__")},
        ),
        ({"code": "__import__('subprocess').call(['echo', 'yes'])"}, {("S106", "builtins.__import__")}),
    ],
    ids=["chr", "compile", "nested-import", "import-and-call"],
)
def test_pickle_reports_dynamic_execution_helpers(
    tmp_path: Path, record: dict[str, str], helpers: set[tuple[str, str]]
) -> None:
    path = tmp_path / "model.pkl"
    path.write_bytes(pickle.dumps(record))

    result = PickleScanner().scan(str(path))

    assert helpers <= {
        (issue.rule_code, issue.details.get("associated_global"))
        for issue in result.issues
        if issue.severity == IssueSeverity.CRITICAL
    }


def test_pickle_identifies_hex_encoded_subprocess_import(tmp_path: Path) -> None:
    path = tmp_path / "model.pkl"
    record = {
        "safe": b"This is just regular text data, not code at all!".hex(),
        "dangerous": b"import subprocess; subprocess.call(['echo', 'hello'])".hex(),
    }
    path.write_bytes(pickle.dumps(record))

    result = PickleScanner().scan(str(path))

    (encoded,) = [issue for issue in result.issues if issue.rule_code == "S604"]
    assert encoded.severity == IssueSeverity.CRITICAL
    assert encoded.details["encoding"] == "hex"
    assert encoded.details["pattern"] == "subprocess"


def test_combined_calls_count_occurrences_and_preserve_diagnostic_order() -> None:
    source = "import os\nos.popen('unused')\nopen('a')\nfile('b')"
    dangerous, reason = is_code_potentially_dangerous(source, "high")
    assert dangerous
    assert reason == "Subprocess operations: os.popen; File operations: open, file; Dangerous imports: os"
