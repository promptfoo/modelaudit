"""Security findings for builtin and runpy references in pickle files."""

import pickle
from collections.abc import Callable
from pathlib import Path

import pytest

from modelaudit.scanner_results import IssueSeverity, ScanResult
from modelaudit.scanners.pickle_scanner import PickleScanner, is_suspicious_global

ScanPickle = Callable[[bytes], ScanResult]


@pytest.fixture
def scan_pickle(tmp_path: Path) -> ScanPickle:
    scanner = PickleScanner()
    path = tmp_path / "payload.pkl"

    def scan(payload: bytes) -> ScanResult:
        path.write_bytes(payload)
        return scanner.scan(str(path))

    return scan


def _global_reference(symbol: str) -> bytes:
    module, name = symbol.rsplit(".", 1)
    return b"\x80\x02c" + f"{module}\n{name}\n".encode() + b"q\x00."


def _assert_critical_operation(result: ScanResult, symbol: str, opcode: str, rule: str) -> None:
    module, name = symbol.rsplit(".", 1)
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.rule_code == rule
        and issue.details.get("associated_global") == symbol
        and issue.details.get("opcode") == opcode
        and issue.details.get("module") == module
        and issue.details.get("function") == name
        for issue in result.issues
    ), (symbol, opcode, rule)


@pytest.mark.parametrize(
    ("module", "rules"),
    [
        ("__builtin__", {"exec": "S104", "execfile": "S104", "compile": "S105", "__import__": "S106"}),
        ("__builtins__", {"eval": "S104"}),
        (
            "builtins",
            {
                "eval": "S104",
                "exec": "S104",
                "compile": "S105",
                "globals": "S115",
                "locals": "S115",
                "setattr": "S115",
                "getattr": "S115",
            },
        ),
        ("runpy", {"run_module": "S108", "run_path": "S108", "_run_module_as_main": "S108", "_run_code": "S108"}),
    ],
)
def test_protocol_two_global_reports_dangerous_reference(
    scan_pickle: ScanPickle, module: str, rules: dict[str, str]
) -> None:
    for name, rule in rules.items():
        symbol = f"{module}.{name}"
        result = scan_pickle(_global_reference(symbol))

        _assert_critical_operation(result, symbol, "GLOBAL", rule)


def test_reused_scanner_distinguishes_legacy_builtin_references(scan_pickle: ScanPickle) -> None:
    result = scan_pickle(_global_reference("__builtin__.len"))
    assert result.metadata["pickle_verdict"] == "clean"
    assert not result.issues

    result = scan_pickle(_global_reference("__builtin__.eval"))
    _assert_critical_operation(result, "__builtin__.eval", "GLOBAL", "S104")


def test_protocol_two_reports_both_decoder_and_builtin_references(scan_pickle: ScanPickle) -> None:
    result = scan_pickle(b"\x80\x02cbase64\nb64decode\nq\x00c__builtin__\neval\nq\x01.")

    _assert_critical_operation(result, "base64.b64decode", "GLOBAL", "S206")
    _assert_critical_operation(result, "__builtin__.eval", "GLOBAL", "S104")


@pytest.mark.parametrize(
    ("payload", "symbol", "rule"),
    [
        (b"\x80\x02crunpy\nrun_module\nq\x00(S'os'\ntq\x01Rq\x02.", "runpy.run_module", "S201"),
        (b"\x80\x02crunpy\nrun_module\np0\n(S'subprocess'\np1\ntp2\nRp3\n.", "runpy.run_module", "S201"),
        (
            b'\x80\x02cbuiltins\neval\nq\x00(S\'__import__("os").system("echo pwned")\'\ntq\x01Rq\x02.',
            "builtins.eval",
            "S104",
        ),
        (
            b"\x80\x02cbuiltins\ncompile\nq\x00(S'import os; os.system(\"cmd\")'\nS'<string>'\nS'exec'\ntq\x01Rq\x02.",
            "builtins.compile",
            "S105",
        ),
    ],
)
def test_protocol_two_reduce_reports_invoked_symbol(
    scan_pickle: ScanPickle, payload: bytes, symbol: str, rule: str
) -> None:
    result = scan_pickle(payload)

    _assert_critical_operation(result, symbol, "REDUCE", rule)


def test_protocol_two_reports_legacy_eval_and_import_in_argument(scan_pickle: ScanPickle) -> None:
    result = scan_pickle(
        b'\x80\x02c__builtin__\neval\np0\n(S\'__import__("os").system("echo pwned")\'\np1\ntp2\nRp3\n.'
    )

    _assert_critical_operation(result, "__builtin__.eval", "REDUCE", "S104")
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.rule_code == "S106"
        and issue.details.get("associated_global") == "builtins.__import__"
        for issue in result.issues
    )


@pytest.mark.parametrize(
    ("operand", "eval_opcode"),
    [
        (b"(cbuiltins\neval\np0\n", "GLOBAL"),
        (b"cbuiltins\neval\np0\n(", "REDUCE"),
    ],
)
def test_protocol_two_mark_position_determines_whether_eval_is_invoked(
    scan_pickle: ScanPickle, operand: bytes, eval_opcode: str
) -> None:
    # MARK before eval puts the callable inside the argument tuple of the outer REDUCE.
    args = b'S\'__import__("os").system("cmd")\'\np1\ncbuiltins\nglobals\np2\n(tp3\nRp4\ntp5\nRp6\n.'
    result = scan_pickle(b"\x80\x02" + operand + args)

    _assert_critical_operation(result, "builtins.globals", "REDUCE", "S115")
    _assert_critical_operation(result, "builtins.eval", eval_opcode, "S104")


@pytest.mark.parametrize(
    ("target", "arguments", "rule"),
    [
        (compile, ("print('attack')", "<string>", "exec"), "S105"),
        (eval, ("'dangerous'",), "S104"),
        (globals, (), "S115"),
        (locals, (), "S115"),
    ],
)
def test_runtime_pickle_reports_invoked_builtin(
    scan_pickle: ScanPickle, target: Callable[..., object], arguments: tuple[object, ...], rule: str
) -> None:
    class Payload:
        def __reduce__(self) -> tuple[Callable[..., object], tuple[object, ...]]:
            return target, arguments

    result = scan_pickle(pickle.dumps(Payload()))

    _assert_critical_operation(result, f"builtins.{target.__name__}", "REDUCE", rule)


@pytest.mark.parametrize("symbol", ["__main__.runpy", "globals.runpy"])
def test_protocol_two_identifies_untrusted_global_named_runpy(scan_pickle: ScanPickle, symbol: str) -> None:
    result = scan_pickle(_global_reference(symbol))

    assert any(
        issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL}
        and issue.details.get("associated_global") == symbol
        for issue in result.issues
    )


def test_invalid_pickle_preserves_raw_runpy_finding(scan_pickle: ScanPickle) -> None:
    result = scan_pickle(b"Some content with runpy module reference")

    assert any(
        issue.severity == IssueSeverity.CRITICAL and issue.details.get("associated_global") == "runpy"
        for issue in result.issues
    )


def test_builtin_aliases_preserve_symbol_policy() -> None:
    for module in ("builtins", "__builtin__", "__builtins__"):
        for name in ("eval", "exec", "compile", "__import__"):
            assert is_suspicious_global(module, name), (module, name)
        for name in ("len", "str", "int", "float", "list", "dict", "set", "tuple", "print", "abs", "min", "max"):
            assert not is_suspicious_global(module, name), (module, name)
    assert is_suspicious_global("__builtin__", "execfile")
    assert is_suspicious_global("__builtins__", "execfile")


def test_pickle_wildcard_policy_recognizes_module_boundaries() -> None:
    assert is_suspicious_global("runpy", "_TempModule")
    assert is_suspicious_global("importlib._bootstrap", "_find_and_load")
    assert not is_suspicious_global("runpy_utils", "run_module")
    assert is_suspicious_global("os", "exec")
    assert is_suspicious_global("subprocess", "call")
    assert is_suspicious_global("subprocess", "Popen")
    assert is_suspicious_global("sys", "exit")
    assert not is_suspicious_global("math", "sqrt")
