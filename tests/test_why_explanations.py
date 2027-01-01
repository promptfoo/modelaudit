"""Risk explanations across scanner output, rule context and symbol lookups."""

import json
import os
import pickle
from pathlib import Path

import click
import pytest

from modelaudit.cli import format_text_output
from modelaudit.config.explanations import (
    get_cve_2024_5480_explanation,
    get_cve_2025_32434_explanation,
    get_import_explanation,
    get_message_explanation,
    get_opcode_explanation,
    get_pattern_explanation,
    get_tf_op_explanation,
)
from modelaudit.core import scan_model_directory_or_file
from modelaudit.detectors.suspicious_symbols import SUSPICIOUS_OPS
from modelaudit.scanners.base import IssueSeverity, ScanResult
from tests.helpers.file_creators import SystemCommandPayload


def test_pickle_import_explanation_reaches_json_and_text(tmp_path: Path) -> None:
    model = tmp_path / "model.pkl"
    model.write_bytes(pickle.dumps(SystemCommandPayload("echo example")))
    result = scan_model_directory_or_file(str(model), cache_enabled=False)
    report = json.loads(result.model_dump_json(exclude_none=True))

    target = f"{os.system.__module__}.system"
    finding = next(issue for issue in report["issues"] if target in issue["message"])
    assert finding["severity"] == "critical"
    assert "system command" in finding["why"]
    output = " ".join(click.unstyle(format_text_output(report)).split())
    assert "CRITICAL SECURITY ISSUES FOUND" in output
    assert f"Why: {finding['why']}" in output


def test_explicit_why_wins_and_unrecognized_messages_omit_it() -> None:
    result = ScanResult("pickle")
    result.add_check("Limit", False, "File too large: 500MB", why="Deployment limit exceeded.")
    result.add_check("Unknown", False, "Unrecognized finding")

    explained, unknown = result.issues
    assert explained.why == "Deployment limit exceeded."
    assert unknown.why is None
    first, second = json.loads(result.to_json())["issues"]
    assert first["why"] == explained.why
    assert "why" not in second


@pytest.mark.parametrize(
    ("scanner", "message", "risk"),
    [
        ("Pickle", "Custom objects found", "pickle-based formats"),
        ("keras", "File too large: 500MB", "architectural reasons"),
        ("zip", "Archive entry would extract to ../../etc/passwd", "ML model deployments"),
        ("zip", "Maximum ZIP nesting depth exceeded", "zip bombs"),
        ("onnx", "Error scanning corrupted model", "corrupted files"),
        ("unknown", "File too large", "denial-of-service"),
    ],
)
def test_contextual_risk_reaches_the_serialized_issue(scanner: str, message: str, risk: str) -> None:
    result = ScanResult(scanner)
    result.add_check("Validation", False, message, severity=IssueSeverity.WARNING)
    (issue,) = json.loads(result.to_json())["issues"]
    assert issue["message"] == message
    assert risk.lower() in issue["why"].lower()


def test_compiled_custom_layer_adds_sandbox_risk_to_the_base_explanation() -> None:
    explanation = get_message_explanation("Custom layer: External", context="onnx")
    assert explanation is not None
    assert "untrusted code" in explanation
    assert "bypass the sandboxing" in explanation


def test_import_risks_use_the_most_specific_dotted_name() -> None:
    risks = {
        "os": "system commands",
        "subprocess": "arbitrary command execution",
        "eval": "arbitrary python code",
        "torch.compile": "runtime compilation",
        "torch.compile.__globals__": "runtime compilation",
        "torch._dynamo.optimize": "dynamo",
        "torch.storage._load_from_bytes": "raw bytes",
        "numpy.load": "object arrays",
        "torch.serialization.load": "nested pytorch",
        "torch.utils.collect_env.run": "subprocess",
        "torch.fx.experimental.symbolic_shapes.ShapeEnv.evaluate_guards_expression": "guard expressions",
    }
    for name, risk in risks.items():
        assert risk in (get_import_explanation(name) or "").lower(), name
    assert get_import_explanation("torch.compile_extra.__globals__") is None


def test_opcode_and_payload_pattern_risks_are_distinct() -> None:
    assert "__reduce__" in (get_opcode_explanation("REDUCE") or "")
    assert "execute code" in (get_opcode_explanation("INST") or "")
    assert "conceals malicious payloads" in (get_pattern_explanation("base64_payload") or "")
    assert get_opcode_explanation("base64_payload") is None


def test_suspicious_tf_operations_explain_the_relevant_risk() -> None:
    for operation in SUSPICIOUS_OPS:
        assert get_tf_op_explanation(operation), operation
    risks = {
        "PyFunc": "executes arbitrary Python code",
        "PyCall": "arbitrary code",
        "ExecuteOp": "code execution",
        "ShellExecute": "shell commands",
        "SystemConfig": "system configuration",
        "ReadFile": "exfiltrate secrets",
        "WriteFile": "overwrite files",
        "Save": "overwrite existing files",
        "SaveV2": "writing arbitrary files",
        "MergeV2Checkpoints": "overwrite",
        "DecodeRaw": "resource exhaustion",
        "DecodeJpeg": "exploit vulnerabilities",
        "DecodePng": "malformed inputs",
        "ParseTensor": "unsafe parsing",
    }
    for operation, risk in risks.items():
        assert risk in (get_tf_op_explanation(operation) or ""), operation
    assert get_tf_op_explanation("MatMul") is None


def test_message_risks_match_only_at_the_start_of_a_finding() -> None:
    risks = {
        "Maximum ZIP nesting depth": "zip bombs",
        "ZIP file contains too many entries": "zip bomb",
        "Archive entry": "path traversal",
        "Symlink": "path traversal",
        "File too small": "truncated",
        "Not a valid zip file": "malformed",
        "File too large": "denial-of-service",
        "Too many": "overwhelm",
        "Error scanning": "corrupted files",
        "Decompressed size too large": "compression bombs",
        "Custom objects found": "arbitrary python code",
        "External reference": "sensitive data",
        "Lambda layer": "arbitrary python code",
        "Custom layer": "untrusted code",
        "Module not installed": "supply chain",
        "Import error": "malicious modules",
        "Missing metadata": "tampered models",
        "Invalid metadata": "file tampering",
        "Unexpected metadata": "hidden payloads",
    }
    for prefix, risk in risks.items():
        explanation = get_message_explanation(prefix)
        assert risk in (explanation or "").lower(), prefix
        assert get_message_explanation(f"{prefix}: details") == explanation
    assert get_message_explanation("No error: File too large", context="pickle") is None


def test_cve_explanations_preserve_specific_and_default_lookups() -> None:
    """CVE helpers should preserve specific lookups and deterministic fallbacks."""
    pytorch_opcode_explanation = get_cve_2025_32434_explanation("dangerous_opcodes")
    assert "CVE-2025-32434" in pytorch_opcode_explanation
    assert "REDUCE" in pytorch_opcode_explanation

    pytorch_fallback_explanation = get_cve_2025_32434_explanation("unknown_issue_type")
    assert "legacy PyTorch TAR" in pytorch_fallback_explanation
    assert "2.6.0" in pytorch_fallback_explanation

    for kind in ("rpc_function_injection", "python_udf_exploit", "pytorch_version", "unknown"):
        rpc_explanation = get_cve_2024_5480_explanation(kind)
        assert "torch.distributed.rpc" in rpc_explanation
        assert "rejected" in rpc_explanation.lower()
        assert "CVSS" not in rpc_explanation and "2.2.3" not in rpc_explanation
