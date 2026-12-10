from __future__ import annotations

import base64
import binascii
import io
import pickle
import pickletools
from importlib.util import find_spec

import pytest
from pickle_test_helpers import _short_binunicode

from modelaudit_picklescan import SafetyVerdict, ScanOptions, ScanStatus, scan_bytes
from modelaudit_picklescan.api import _RUST_EXTENSION_MODULE

pytestmark = pytest.mark.skipif(
    find_spec(_RUST_EXTENSION_MODULE) is None, reason="Rust picklescan extension is not built"
)


def _binary_opcode_os_system_reduce_payload() -> bytes:
    return _short_binunicode(b"os") + _short_binunicode(b"system") + b"\x93" + _short_binunicode(b"true") + b"\x85R."


def _binary_opcode_stack_global_probe_decoy() -> bytes:
    return _short_binunicode(b"os") + _short_binunicode(b"system") + b"\x93Z"


def test_rust_parser_recognizes_every_pickletools_opcode() -> None:
    for opcode in pickletools.opcodes:
        if opcode.arg is pickletools.stringnl_noescape_pair:
            operand = b"builtins\nint\n"
        elif opcode.arg is pickletools.stringnl:
            operand = b"'x'\n"
        elif opcode.arg and opcode.arg.n == pickletools.UP_TO_NEWLINE:
            operand = b"1\n"
        else:
            operand = bytes(8)

        # Let the reference parser determine the operand width, then check the scanner reaches STOP.
        sample = io.BytesIO(opcode.code.encode("latin-1") + operand)
        next(pickletools.genops(sample))
        payload = sample.getvalue()[: sample.tell()]
        if opcode.name != "STOP":
            payload += b"."
        report = scan_bytes(payload)
        assert report.metadata["opcode_counts"] == {opcode.name: 1, "STOP": 1}, opcode.name


@pytest.mark.parametrize(
    "payload",
    [
        b"(dVx\nS'y'\ns.",
        b"B\x02\x00\x00\x00hi.",
        pickle.dumps({"x": 5}, protocol=4),
    ],
)
def test_rust_parser_fails_closed_at_every_truncation(payload: bytes) -> None:
    assert scan_bytes(payload).is_clean
    for end in range(len(payload)):
        prefix = payload[:end]
        report = scan_bytes(prefix)
        assert report.status in {ScanStatus.ERROR, ScanStatus.INCONCLUSIVE}, prefix
        assert report.verdict != SafetyVerdict.CLEAN, prefix
        assert report.coverage.opcode_scan_complete is False, prefix
        assert all(error.category in {"parse_error", "empty_input"} for error in report.errors), prefix


@pytest.mark.parametrize("reference", [b"cos\nsystem\n", b"\x80\x04\x8c\x02os\x94\x8c\x06system\x94\x93"])
@pytest.mark.parametrize(("tail", "rule_code"), [(b"", "DANGEROUS_GLOBAL"), (b")R", "DANGEROUS_CALL")])
def test_rust_parser_preserves_findings_before_missing_stop(reference: bytes, tail: bytes, rule_code: str) -> None:
    report = scan_bytes(reference + tail)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(notice.code == "parse_incomplete" for notice in report.notices)
    assert any(
        finding.rule_code == rule_code and finding.details.get("import_reference") == "os.system"
        for finding in report.findings
    )


@pytest.mark.parametrize(
    ("literal", "pattern"),
    [
        ('getattr (x, "system")', "getattr system"),
        ("getattr(x,'exec')", "getattr exec"),
        ('getattr(x, "eval")', "getattr eval"),
        ('getattr(x, "popen")', "getattr popen"),
        ('getattr(x, "spawn")', "getattr process call"),
        ('getattr(x, "call")', "getattr process call"),
        ('getattr(x, "run")', "getattr process call"),
        ('getattr ( getattr ( x, "y" ), "z" )', "nested getattr"),
        ("os.spawnlp(0, 'echo', 'echo')", "os.spawn*"),
        ("import os", "import statement"),
        ('__import__("os")', "__import__("),
        ("eval (1)", "eval("),
        ("exec (x)", "exec("),
    ],
)
def test_rust_policy_reports_execution_patterns_in_protocol0_text(literal: str, pattern: str) -> None:
    report = scan_bytes(pickle.dumps(literal, protocol=0))
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    assert any(
        finding.rule_code == "SUSPICIOUS_STRING" and finding.details.get("pattern") == pattern
        for finding in report.findings
    )


@pytest.mark.parametrize(
    "operands",
    [
        b"))",
        b"h\x01h\x02",
        b"j\x01\x00\x00\x00j\x02\x00\x00\x00",
        b"K\x01q\x00K\x02q\x01h\x00h\x01",
        b"\x97\x97",
        b"\x97\x98",
    ],
    ids=["tuples", "missing-memo", "missing-long-memo", "memoized-integers", "buffers", "readonly-buffer"],
)
def test_rust_policy_flags_unresolved_stack_globals(operands: bytes) -> None:
    report = scan_bytes(b"\x80\x05" + operands + b"\x93.")
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(finding.rule_code == "MALFORMED_STACK_GLOBAL" for finding in report.findings)


@pytest.mark.parametrize("reference", [b"\x82\x01", b"\x83\x01\x00", b"\x84\x01\x00\x00\x00"])
def test_rust_policy_keeps_extension_finding_at_opcode_limit(reference: bytes) -> None:
    report = scan_bytes(reference + b".", options=ScanOptions(max_opcodes=1))
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    assert any(finding.rule_code == "EXTENSION_REF" for finding in report.findings)
    assert any(notice.code == "opcode_budget" for notice in report.notices)


@pytest.mark.parametrize(
    "module,name",
    [
        ("builtins", "eval"),
        ("builtins", "exec"),
        ("builtins", "exit"),
        ("builtins", "filter"),
        ("builtins", "getattr"),
        ("builtins", "map"),
        ("builtins", "open"),
        ("builtins", "quit"),
        ("builtins", "__import__"),
        ("atexit", "register"),
        ("_functools", "partial"),
        ("_functools", "reduce"),
        ("_posixsubprocess", "fork_exec"),
        ("dataclasses", "_create_fn"),
        ("faulthandler", "_read_null"),
        ("faulthandler", "_sigabrt"),
        ("faulthandler", "_sigsegv"),
        ("builtins", "staticmethod"),
        ("os", "system"),
        ("posix", "system"),
        ("resource", "setrlimit"),
        ("subprocess", "Popen"),
        ("socket", "socket"),
        ("ctypes", "CDLL"),
        ("pickle", "loads"),
        ("mailcap", "findmatch"),
        ("concurrent.futures", "ProcessPoolExecutor.map"),
        ("concurrent.futures", "ProcessPoolExecutor.shutdown"),
        ("concurrent.futures", "ProcessPoolExecutor.submit"),
        ("concurrent.futures", "ThreadPoolExecutor.map"),
        ("concurrent.futures", "ThreadPoolExecutor.shutdown"),
        ("concurrent.futures", "ThreadPoolExecutor.submit"),
        ("contextlib", "ExitStack.__exit__"),
        ("contextlib", "ExitStack.callback"),
        ("contextlib", "ExitStack.close"),
        ("contextlib", "ExitStack.enter_context"),
        ("contextvars", "Context.run"),
        ("numpy", "load"),
        ("itertools", "accumulate"),
        ("itertools", "dropwhile"),
        ("itertools", "filterfalse"),
        ("itertools", "groupby"),
        ("itertools", "starmap"),
        ("itertools", "takewhile"),
        ("operator", "call"),
        ("pipes", "Template.copy"),
        ("pipes", "Template.open"),
        ("pipes", "Template.open_r"),
        ("pipes", "Template.open_w"),
        ("sched", "scheduler.enter"),
        ("sched", "scheduler.enterabs"),
        ("sched", "scheduler.run"),
        ("setuptools._distutils.spawn", "spawn"),
        ("site", "addpackage"),
        ("site", "addsitedir"),
        ("torch", "load"),
        ("types", "MethodType"),
        ("typing", "_eval_type"),
        ("typing", "get_type_hints"),
        ("unittest", "TestLoader.discover"),
        ("unittest", "TestLoader.loadTestsFromName"),
        ("unittest", "TestLoader.loadTestsFromNames"),
        ("unittest", "defaultTestLoader.discover"),
        ("unittest", "defaultTestLoader.loadTestsFromName"),
        ("unittest", "defaultTestLoader.loadTestsFromNames"),
        ("unittest.loader", "TestLoader.discover"),
        ("unittest.loader", "TestLoader.loadTestsFromName"),
        ("unittest.loader", "TestLoader.loadTestsFromNames"),
        ("unittest.loader", "defaultTestLoader.discover"),
        ("unittest.loader", "defaultTestLoader.loadTestsFromName"),
        ("unittest.loader", "defaultTestLoader.loadTestsFromNames"),
        ("unittest.mock", "MagicMock"),
        ("unittest.mock", "Mock"),
        ("unittest.mock", "_patch.__enter__"),
        ("unittest.mock", "_patch.start"),
        ("unittest.mock", "patch"),
        ("unittest.mock", "patch.dict"),
        ("unittest.mock", "patch.multiple"),
        ("uuid", "_ip_getnode"),
        ("weakref", "finalize"),
    ],
)
def test_rust_policy_detects_required_security_coverage(module: str, name: str) -> None:
    payload = f"c{module}\n{name}\n)R.".encode()

    report = scan_bytes(payload, source=f"{module}-{name}.pkl")

    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(
        finding.rule_code == "DANGEROUS_CALL" and finding.details.get("import_reference") == f"{module}.{name}"
        for finding in report.findings
    )


def test_base64_scan_keeps_late_call_before_invalid_persistent_id() -> None:
    # A second stream after a separator calls os.system before PERSID rejects the non-ASCII ID.
    streams = b"\x80\x04N.!" + b"cos\nsystem\n(Vtrue\ntRP\xff\n."
    literal = "é:" + base64.b64encode(streams).decode("ascii")
    report = scan_bytes(pickle.dumps(literal, protocol=4))
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert report.status == ScanStatus.INCONCLUSIVE
    assert any(notice.code == "nested_pickle_incomplete" for notice in report.notices)
    assert any(
        finding.rule_code == "DANGEROUS_CALL" and finding.details.get("import_reference") == "os.system"
        for finding in report.findings
    )


def _nested_blob_payloads(blob: bytes) -> list[bytes]:
    encoded = base64.b64encode(blob).decode("ascii")
    hex_string = binascii.hexlify(blob).decode("ascii")
    return [
        pickle.dumps({"blob": value}, protocol=4)
        for value in (blob, encoded, "prefix:" + encoded, hex_string, "prefix:" + hex_string)
    ]


@pytest.mark.parametrize(
    "payload",
    _nested_blob_payloads(_binary_opcode_os_system_reduce_payload()),
    ids=("raw-bytes", "base64-string", "prefixed-base64-string", "hex-string", "prefixed-hex-string"),
)
def test_rust_engine_detects_binary_opcode_nested_payload_without_proto(payload: bytes) -> None:
    report = scan_bytes(payload, source="binary-nested-without-proto.pkl")

    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(
        finding.rule_code == "DANGEROUS_CALL" and finding.details.get("import_reference") == "os.system"
        for finding in report.findings
    )


@pytest.mark.parametrize(
    "payload",
    _nested_blob_payloads(b"K\x00." * 80),
    ids=(
        "raw-scalar-pickle-fragments",
        "base64-scalar-pickle-fragments",
        "prefixed-base64-scalar-pickle-fragments",
        "hex-scalar-pickle-fragments",
        "prefixed-hex-scalar-pickle-fragments",
    ),
)
def test_rust_engine_ignores_data_only_scalar_pickle_near_matches(payload: bytes) -> None:
    report = scan_bytes(payload, source="scalar-fragment-near-match.pkl")

    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN
    assert not any(notice.code == "nested_probe_limit" for notice in report.notices)
    assert not any(finding.rule_code in {"S213", "S601", "S602"} for finding in report.findings)


def test_rust_engine_scans_past_invalid_nested_prefix_decoys() -> None:
    payload = pickle.dumps({"blob": (b"c" * 64) + b"\x80\x04" + _binary_opcode_os_system_reduce_payload()}, protocol=4)

    report = scan_bytes(payload, source="nested-invalid-prefix-decoys.pkl")

    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(
        finding.rule_code == "DANGEROUS_CALL" and finding.details.get("import_reference") == "os.system"
        for finding in report.findings
    )


def test_rust_engine_fails_closed_when_nested_probe_limit_is_exceeded() -> None:
    payload = pickle.dumps(
        {"blob": (_binary_opcode_stack_global_probe_decoy() * 64) + _binary_opcode_os_system_reduce_payload()},
        protocol=4,
    )

    report = scan_bytes(payload, source="nested-probe-limit.pkl")

    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.MALICIOUS
    probe_limit_finding = next(finding for finding in report.findings if finding.rule_code == "S213")
    probe_limit_notice = next(notice for notice in report.notices if notice.code == "nested_probe_limit")
    assert probe_limit_finding.message == "Nested pickle probe candidate limit exceeded"
    assert probe_limit_notice.message == "Nested pickle probe candidate limit exceeded"
    assert probe_limit_finding.details["analysis_incomplete"] is True
    assert probe_limit_notice.details["analysis_incomplete"] is True
