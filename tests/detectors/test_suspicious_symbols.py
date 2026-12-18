"""Tests for the suspicious_symbols module."""

import re

import pytest

from modelaudit.detectors import suspicious_symbols
from modelaudit.detectors.suspicious_symbols import (
    BINARY_CODE_PATTERNS,
    DANGEROUS_BUILTINS,
    DANGEROUS_OPCODES,
    SUSPICIOUS_CONFIG_PATTERNS,
    SUSPICIOUS_CONFIG_PROPERTIES,
    SUSPICIOUS_GLOBALS,
    SUSPICIOUS_LAYER_TYPES,
    SUSPICIOUS_OPS,
    SUSPICIOUS_STRING_PATTERNS,
    get_all_suspicious_patterns,
    validate_patterns,
)


def test_pickle_targets() -> None:
    # ["*"] does not block arbitrary members like the module-wide wildcard.
    for module in ("os", "subprocess", "sys", "socket"):
        assert SUSPICIOUS_GLOBALS[module] == "*"
    builtins = SUSPICIOUS_GLOBALS["builtins"]
    assert isinstance(builtins, list)
    assert {"eval", "exec", "compile", "open", "input", "__import__"} <= set(builtins)
    for functions in SUSPICIOUS_GLOBALS.values():
        if isinstance(functions, list):
            assert all(isinstance(name, str) and name for name in functions)
    assert {"eval", "exec", "__import__", "compile", "globals", "locals", "setattr", "getattr"} <= set(
        DANGEROUS_BUILTINS
    )
    assert {"REDUCE", "INST", "STACK_GLOBAL"} <= DANGEROUS_OPCODES


def test_native_code_and_mapping_markers() -> None:
    assert {
        b"ctypes.CDLL",
        b"ctypes.cdll",
        b"ctypes.windll",
        b"ctypes.WinDLL",
        b"cffi.FFI",
        b"ffi.dlopen",
        b"dlopen(",
        b"LoadLibrary",
        b"mmap.mmap",
        b"mmap(",
    } <= set(BINARY_CODE_PATTERNS)


def test_patterns_match_dangerous_code() -> None:
    for source in (
        "eval('malicious code')",
        "exec(dangerous_string)",
        "os.system('id')",
        "subprocess.call(['rm', 'file'])",
        "base64.b64decode(encoded_payload)",
        "import os",
        "__reduce__",
        "__reduce_ex__",
        "__setstate__",
        "__globals__",
        "__subclasses__",
        r"\x41\x42\x43",
        "getattr(os, 'system')('whoami')",
        "getattr(os,'popen')('id')",
        "getattr( os , 'spawn' )",
        "getattr(builtins, 'exec')(code)",
        "getattr(__builtins__, 'eval')('1+1')",
        "getattr(getattr(obj, 'os'), 'system')",
    ):
        assert any(re.search(pattern, source) for pattern in SUSPICIOUS_STRING_PATTERNS), source


def test_patterns_dont_match_safe_code() -> None:
    for source in (
        "torch.nn.Linear(10, 5)",
        "data.shape",
        "model.parameters()",
        "important_variable",
        "__version__",
        "__metadata__",
        "__schema__",
        "__name__",
        "__doc__",
    ):
        assert not any(re.search(pattern, source) for pattern in SUSPICIOUS_STRING_PATTERNS), source


def test_tensorflow_and_keras_targets() -> None:
    assert {"PyFunc", "ReadFile", "WriteFile", "ShellExecute", "LoadLibrary", "Save", "SaveV2"} <= SUSPICIOUS_OPS
    assert all(isinstance(op, str) and op for op in SUSPICIOUS_OPS)
    assert "arbitrary Python code" in SUSPICIOUS_LAYER_TYPES["Lambda"]
    for layer, description in SUSPICIOUS_LAYER_TYPES.items():
        assert isinstance(layer, str) and isinstance(description, str) and description


def test_configuration_patterns() -> None:
    assert {"eval", "exec", "function", "code"} <= set(SUSPICIOUS_CONFIG_PROPERTIES)
    for markers in (SUSPICIOUS_CONFIG_PROPERTIES, *SUSPICIOUS_CONFIG_PATTERNS.values()):
        assert all(isinstance(marker, str) and marker for marker in markers)
    assert {"url", "http", "endpoint", "webhook", "ftp", "socket"} <= set(SUSPICIOUS_CONFIG_PATTERNS["network_access"])
    assert {"file", "path", "save", "load", "write", "read"} <= set(SUSPICIOUS_CONFIG_PATTERNS["file_access"])
    assert {"exec", "eval", "shell", "system", "command", "subprocess"} <= set(SUSPICIOUS_CONFIG_PATTERNS["execution"])
    assert {"password", "secret", "credential", "api_key"} <= set(SUSPICIOUS_CONFIG_PATTERNS["credentials"])


def test_exported_pattern_categories() -> None:
    registry = get_all_suspicious_patterns()
    for category, (patterns, risk) in {
        "pickle_globals": (SUSPICIOUS_GLOBALS, "HIGH"),
        "pickle_strings": (SUSPICIOUS_STRING_PATTERNS, "MEDIUM-HIGH"),
        "dangerous_builtins": (DANGEROUS_BUILTINS, "HIGH"),
        "dangerous_opcodes": (sorted(DANGEROUS_OPCODES), "HIGH"),
        "tensorflow_ops": (SUSPICIOUS_OPS, "HIGH"),
        "tensorflow_dangerous_ops": (suspicious_symbols.TENSORFLOW_DANGEROUS_OPS, "CRITICAL"),
        "keras_layers": (SUSPICIOUS_LAYER_TYPES, "MEDIUM"),
        "config_properties": (SUSPICIOUS_CONFIG_PROPERTIES, "MEDIUM"),
        "manifest_patterns": (SUSPICIOUS_CONFIG_PATTERNS, "MEDIUM"),
        "metadata_strings": (suspicious_symbols.SUSPICIOUS_METADATA_PATTERNS, "MEDIUM"),
        "jinja2_ssti": (suspicious_symbols.JINJA2_SSTI_PATTERNS, "CRITICAL"),
        "cve_patterns": (suspicious_symbols.CVE_COMBINED_PATTERNS, "CRITICAL"),
        "cve_binary_signatures": (suspicious_symbols.CVE_BINARY_PATTERNS, "HIGH"),
    }.items():
        entry = registry[category]
        assert entry["patterns"] == patterns
        assert entry["risk_level"] == risk
        assert entry["description"].strip()


def test_validate_patterns() -> None:
    assert validate_patterns() == []


def test_validate_patterns_with_invalid_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(suspicious_symbols, "SUSPICIOUS_GLOBALS", {123: "*", "valid_module": 123})
    monkeypatch.setattr(suspicious_symbols, "DANGEROUS_BUILTINS", [123])
    monkeypatch.setattr(suspicious_symbols, "DANGEROUS_OPCODES", {123})
    monkeypatch.setattr(suspicious_symbols, "SUSPICIOUS_STRING_PATTERNS", ["["])
    monkeypatch.setattr(suspicious_symbols, "BINARY_CODE_PATTERNS", ["eval("])

    warnings = validate_patterns()
    assert any(w.startswith("Invalid regex pattern '['") for w in warnings)
    assert "Module name must be string: 123" in warnings
    assert "Functions must be '*' or list for module valid_module" in warnings
    assert "Builtin name must be string: 123" in warnings
    assert "Opcode name must be string: 123" in warnings
    assert "Binary code pattern must be bytes: 'eval('" in warnings


def test_validate_patterns_checks_newly_registered_cves(monkeypatch: pytest.MonkeyPatch) -> None:
    info = next(iter(suspicious_symbols.CVE_COMBINED_PATTERNS.values()))
    monkeypatch.setitem(suspicious_symbols.CVE_COMBINED_PATTERNS, "CVE-test", {**info, "patterns": ["["]})
    assert any(warning.startswith("Invalid regex pattern '['") for warning in validate_patterns())
