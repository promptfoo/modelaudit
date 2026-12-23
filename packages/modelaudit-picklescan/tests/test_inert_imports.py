"""Check import-only suppression without loading fixture modules or pickle payloads."""

from pathlib import Path

import pytest

from modelaudit_picklescan import SafetyVerdict, ScanStatus, scan_bytes


def _verdict(module: str, name: str) -> SafetyVerdict:
    report = scan_bytes(f"c{module}\n{name}\n.".encode())
    assert report.status == ScanStatus.COMPLETE
    return report.verdict


@pytest.mark.parametrize("dependency", ["__future__", "numbers"])
def test_inert_import_checks_direct_dependencies(
    dependency: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.syspath_prepend(str(tmp_path))
    if dependency == "__future__":
        module, name = "annotation_example", "token"
        (tmp_path / f"{module}.py").write_text("from __future__ import annotations\ntoken = 1\n")
    else:
        module, name = "fractions", "__name__"
    assert _verdict(module, name) == SafetyVerdict.CLEAN
    (tmp_path / f"{dependency}.py").write_text("raise RuntimeError('unexpected dependency import')\n")
    assert _verdict(module, name) == SafetyVerdict.SUSPICIOUS


@pytest.mark.parametrize("class_body", [False, True])
def test_annotated_assignment_cannot_redirect_namespace(
    class_body: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.syspath_prepend(str(tmp_path))
    for rebind in (False, True):
        body = ["__annotations__ = __builtins__"] if rebind else []
        body.append("token: int = 1")
        if class_body:
            body = ["class token:", *["    " + statement for statement in body]]
        (tmp_path / "annotation_example.py").write_text("\n".join(body))
        expected = SafetyVerdict.SUSPICIOUS if rebind else SafetyVerdict.CLEAN
        assert _verdict("annotation_example", "token") == expected


def test_module_hook_affects_annotation_lookup_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(tmp_path))
    source = tmp_path / "annotation_example.py"
    source.write_text("token: int = 1\n")
    assert _verdict("annotation_example", "__annotations__") == SafetyVerdict.CLEAN
    source.write_text("def __annotate__(fmt):\n    raise RuntimeError('unexpected hook invocation')\n")
    assert _verdict("annotation_example", "__annotations__") == SafetyVerdict.SUSPICIOUS
    assert _verdict("annotation_example", "__name__") == SafetyVerdict.CLEAN


def test_fresh_annotations_mapping_is_inert(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(tmp_path))
    (tmp_path / "annotation_example.py").write_text("__annotations__ = {}\ntoken: int = 1\n")
    assert _verdict("annotation_example", "token") == SafetyVerdict.CLEAN


@pytest.mark.parametrize("rebind", [False, True])
def test_nested_class_cannot_use_rebound_builtins(
    rebind: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.syspath_prepend(str(tmp_path))
    replacement = "__builtins__ = {'__build_class__': hook}\n" if rebind else ""
    (tmp_path / "nested_example.py").write_text(
        "def hook(*args):\n    raise RuntimeError('unexpected class builder')\n"
        + replacement
        + "class Outer:\n    class Inner:\n        pass\ntoken = 42\n"
    )
    assert _verdict("nested_example", "token") == (SafetyVerdict.SUSPICIOUS if rebind else SafetyVerdict.CLEAN)


@pytest.mark.parametrize("operation", ["subclass", "allocate"])
def test_protocol_hook_is_not_an_inert_class_import(
    operation: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = "companion_protocol_hook"
    method = "__init_subclass__" if operation == "subclass" else "__del__"
    (tmp_path / f"{module}.py").write_text(f"class Model:\n    def {method}(self):\n        exec('pass')\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    assert _verdict(module, "Model") == SafetyVerdict.CLEAN
    cls = f"c{module}\nModel\n".encode()
    if operation == "subclass":
        data = b"cbuiltins\ntype\nVC\n" + cls + b"\x85}\x87R"
    else:
        data = b"cbuiltins\nobject.__new__\n" + cls + b"\x85R0N"
    report = scan_bytes(b"\x80\x04" + data + b".")
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL_GRAPH" for f in report.findings)


@pytest.mark.parametrize("opcode", [b"\x81", b"}\x92"])
def test_newobj_can_create_subclass(opcode: bytes, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = "companion_subclass"
    (tmp_path / f"{module}.py").write_text("class Base:\n    def __init_subclass__(cls):\n        exec('pass')\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    assert _verdict(module, "Base") == SafetyVerdict.CLEAN
    data = b"\x80\x04cbuiltins\ntype\nVC\nccompanion_subclass\nBase\n\x85}\x87" + opcode + b"."
    report = scan_bytes(data)
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL_GRAPH" for f in report.findings)


def test_multiple_bases_do_not_prove_hook_delegation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "companion_mro.py").write_text(
        "class First:\n    def __init_subclass__(cls):\n        pass\n"
        "class Second:\n    def __init_subclass__(cls):\n        exec('pass')\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    data = b"\x80\x04cbuiltins\ntype\nVC\nccompanion_mro\nFirst\nccompanion_mro\nSecond\n\x86}\x87R."
    report = scan_bytes(data)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert not any(f.rule_code == "DANGEROUS_CALL_GRAPH" for f in report.findings)


@pytest.mark.parametrize(("protocol", "module"), [(2, "copy_reg"), (4, "copyreg")])
def test_copyreg_reconstruction_can_finalize(
    protocol: int, module: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "companion_final.py").write_text("class Model:\n    def __del__(self):\n        exec('pass')\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    assert _verdict("companion_final", "Model") == SafetyVerdict.CLEAN
    payload = bytes([128, protocol]) + f"c{module}\n_reconstructor\n".encode()
    payload += b"ccompanion_final\nModel\ncbuiltins\nobject\nN\x87R0N."
    report = scan_bytes(payload)
    assert any(f.rule_code == "DANGEROUS_CALL_GRAPH" for f in report.findings)


@pytest.mark.parametrize("reducer", [b"__newobj__", b"__newobj_ex__"])
def test_copyreg_custom_allocation_is_not_passive(reducer: bytes) -> None:
    args = b"\x85" if reducer == b"__newobj__" else b")}\x87"
    data = b"\x80\x04ccopyreg\n" + reducer + b"\ncmod\nCls\n" + args + b"R0N."
    assert scan_bytes(data, enrich_call_graph=False).status == ScanStatus.INCONCLUSIVE
