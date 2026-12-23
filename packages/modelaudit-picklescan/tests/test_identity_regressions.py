"""Scan symbolic operations only. Never deserialize these fixtures."""

import sys
from types import ModuleType

import pytest

from modelaudit_picklescan import SafetyVerdict, ScanStatus, scan_bytes


@pytest.mark.parametrize(
    ("body", "target"),
    [
        (b"cbuiltins\nlen.__self__.eval\n\x8c\x036*7\x85R", "eval"),
        (b"\x8c\x08builtins\x8c\x14abs.__self__.compile\x93)R", "compile"),
        (b"coperator\n__call__\ncbuiltins\nlen\n)\x86R", "call"),
        (b"(cbuiltins\ndict.get\ncbuiltins\n__getstate__\n)RVeval\noV6*7\n\x85R", "eval"),
        (b"cpathlib\nPosixPath.__base__.read_text\ncpathlib\nPosixPath\n)R\x85R", "Path.read_text"),
        (b"c__main__\n_builtins.abs\nK\x01\x85R", "_builtins.abs"),
        (b"ctypes\nLambdaType\n)R", "LambdaType"),
        (b"cbuiltins\ndict.get\ncbuiltins\n__getstate__\n)R\x8c\x04eval\x86R\x8c\x036*7\x85R", "eval"),
        (b"c_operator\ngetitem\ncbuiltins\n__getstate__\n)RVexec\n\x86Rq\x000h\x00)R", "exec"),
        (
            b"cheapq\nnlargest\nK\x01cpathlib\nPosixPath\nVmarker.txt\n\x85R\x85cpathlib\nPath.read_text\n\x87R",
            "Path.read_text",
        ),
        (b"ctypes\nFunctionType.__call__\n(cheapq\nnsmallest\nK\x01K\x01\x85cpathlib\nPath.unlink\ntR", "Path.unlink"),
    ],
)
def test_callable_identity(body: bytes, target: str) -> None:
    report = scan_bytes(b"\x80\x04" + body + b".")
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL" and f.details.get("name") == target for f in report.findings)


@pytest.mark.parametrize(
    "body",
    [
        b"ccollections\n_sys.modules\nVtypes\ncbuiltins\nlen.__self__\ns0ctypes\neval\nV6*7\n\x85R",
        b"cbuiltins\n__getstate__\n)Rq\x000h\x00(Vlen\nNu",
        b"cbuiltins\nhelp\n}Vattr\nNsb",
        b"cbuiltins\nint.__class__.__setattr__\ncpathlib\nPath\nVattr\nN\x87R",
        b"cbuiltins\nlist.__init__\ncwarnings\nfilters\n\x85R",
        b"cheapq\nnsmallest\nK\x01}ccopyreg\ndispatch_table\n\x86cbuiltins\ndict.clear\n\x87R",
        b"cbuiltins\ntuple.__getitem__\ncbuiltins\n__getstate__\n)R\x85K\x00\x86RVabs\ncpathlib\nPath.read_text\ns0cbuiltins\nabs\nK\x01\x85R",
        b"cbuiltins\ndict.get.__objclass__.clear\nccopyreg\ndispatch_table\n\x85R",
        b"ctyping\ncast\ncbuiltins\ndict\nccopyreg\ndispatch_table\n\x86RVentry\nNs",
        b"cbuiltins\nlist.pop\n]cbuiltins\n__getstate__\n)Ra\x85RVabs\nNs",
        b"cbuiltins\ndict.get\n}Vk\nccopyreg\ndispatch_table\nsVk\n\x86RVentry\nNs",
        b"cbuiltins\ndict.pop\n}Vk\nccopyreg\ndispatch_table\nsVk\n\x86RVentry\nNs",
        b"cbuiltins\ndict.setdefault\n}Vk\nccopyreg\ndispatch_table\nsVk\n\x86RVentry\nNs",
        b"cheapq\nnlargest\nK\x01]ccopyreg\ndispatch_table\nacbuiltins\ndict.clear\n\x87R",
        b"ccopyreg\n_extension_cache.__setitem__\nK\x01cpathlib\nPath.read_text\n\x86R",
        b"ccollections\ndefaultdict.update\ncbuiltins\n__getstate__\n)R}Vabs\ncpathlib\nPath.read_text\ns\x86R",
        b"cheapq\nnlargest\nK\x01ccopyreg\ndispatch_table\n\x85ccollections\ndefaultdict.clear\n\x87R",
        b"ccopyreg\ndispatch_table.__init__\n}\x85R",
    ],
)
def test_live_writes(body: bytes) -> None:
    report = scan_bytes(b"\x80\x04" + body + b".")
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.details.get("mutation_target") for f in report.findings)


def test_unresolved_lookup_is_incomplete_when_called() -> None:
    report = scan_bytes(b"\x80\x04cbuiltins\ndict.get\ncbuiltins\n__getstate__\n)Rcbuiltins\nstr\nK\x01\x85R\x86R)R.")
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.UNKNOWN
    assert any(n.code == "unresolved_dynamic_callable" for n in report.notices)


@pytest.mark.parametrize(
    "body",
    [
        b"cbuiltins\nlen.__self__.abs\nK\x01\x85R",
        b"cbuiltins\ndict.get\ncbuiltins\n__getstate__\n)RVabs\n\x86RK\x01\x85R",
        b"cheapq\nnlargest\nK\x01K\x01\x85cbuiltins\nabs\n\x87R",
        b"cbuiltins\nint.__class__.__call__\ncbuiltins\nlist\n\x85R",
        b"cbuiltins\nlist.__init__\n]\x85R",
        b"cheapq\nnsmallest\nK\x01}\x85cbuiltins\ndict.clear\n\x87R",
        b"cheapq\nnlargest\nK\x01]cpathlib\nPath.read_text\n\x87R",
        b"cheapq\nnlargest\nK\x01]K\x01acbuiltins\nabs\n\x87R",
        b"cbuiltins\ntuple.__getitem__\n}\x85K\x00\x86RVabs\nNs",
        b"}q\x000h\x00Vtypes\nNs",
    ],
)
def test_benign_identities(body: bytes) -> None:
    report = scan_bytes(b"\x80\x04" + body + b".")
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN


@pytest.mark.parametrize(
    "constructor", [b"ccollections\nnamedtuple.__class__\n", b"cbuiltins\ntype\nccollections\nnamedtuple\n\x85R"]
)
def test_function_constructor_alias(constructor: bytes) -> None:
    report = scan_bytes(b"\x80\x04" + constructor + b")R.")
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.details.get("sink") == "types.FunctionType" for f in report.findings)


def test_namespace_lookup_default_does_not_prove_identity() -> None:
    report = scan_bytes(
        b"\x80\x04cbuiltins\ndict.get\ncbuiltins\n__getstate__\n)RVmissing\ncpathlib\nPath.unlink\n\x87R)R."
    )
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict != SafetyVerdict.CLEAN


@pytest.mark.parametrize(
    "iterable", [b"(V6*7\nl", b"]V6*7\na", b"]q\x00h\x00(V6*7\ne0", b"]q\x00cheapq\nheappush\nh\x00V6*7\n\x86R0"]
)
def test_heap_key_obtained_from_namespace_on_list(iterable: bytes) -> None:
    key = b"cbuiltins\ndict.get\ncbuiltins\n__getstate__\n)RVeval\nq\x010h\x01\x86R"
    report = scan_bytes(b"\x80\x04cheapq\nnlargest\nK\x01" + iterable + key + b"\x87R.")
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL" and f.details.get("name") == "eval" for f in report.findings)


@pytest.mark.parametrize(
    "body",
    [
        b"cbuiltins\ndict.get\ncbuiltins\n__getstate__\n)RVmissing\n}\x87RVkey\nNs",
    ],
)
def test_unproven_mutation_receiver(body: bytes) -> None:
    report = scan_bytes(b"\x80\x04" + body + b".")
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.UNKNOWN
    assert any(n.code == "unresolved_dynamic_callable" for n in report.notices)


def test_loaded_compiler_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    module = ModuleType("compiler_alias")
    monkeypatch.setattr(module, "build", compile, raising=False)
    monkeypatch.setitem(sys.modules, module.__name__, module)
    report = scan_bytes(b"\x80\x04ccompiler_alias\nbuild\nV6*7\nVexample\nVeval\n\x87R.")
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.details.get("sink") == "builtins.compile" for f in report.findings)


def test_build_overrides_instance_dispatch() -> None:
    instance = b"\x80\x04cbuiltins\nException\n)R}Vappend\ncbuiltins\ndict.get\ncbuiltins\n__getstate__\n)RV"
    for name in (b"exec", b"len"):
        report = scan_bytes(instance + name + b"\n\x86RsbVhello\na.")
        assert report.is_clean == (name == b"len")


def test_inherited_descriptor_on_private_dict_is_clean() -> None:
    assert scan_bytes(b"\x80\x04ccollections\ndefaultdict.update\n}}\x86R.").is_clean


def test_inplace_list_result_is_a_live_callback_source() -> None:
    pair = b"\x80\x04cbuiltins\nlist.__iadd__\n]q\x00]\x86Rq\x010cbuiltins\nlist.clear\nh\x00\x85R0"
    key = b"cheapq\nnlargest\nK\x01h\x00cbuiltins\ndict.get\ncbuiltins\n__getstate__\n)RVeval\n\x86R\x87R."
    assert scan_bytes(pair + key).is_clean
    assert scan_bytes(pair + b"h\x01V6*7\na0" + key).verdict == SafetyVerdict.MALICIOUS


@pytest.mark.parametrize(
    ("method", "initial", "delta", "dangerous"),
    [(b"update", 0, 1, True), (b"subtract", 0, 1, True), (b"subtract", 1, 1, False), (b"update", 1, 0, True)],
)
@pytest.mark.parametrize("wrapped", [False, True])
def test_counter_arithmetic_changes_memoized_callable_index(
    method: bytes, initial: int, delta: int, dangerous: bool, wrapped: bool
) -> None:
    initial_map = b"}Vx\nK" + bytes([initial]) + b"s"
    # Read the initial count from the second map, then look up the new count
    # directly in the first map. The wrapper must not overwrite its fallback.
    destination = b"}" if wrapped else initial_map
    receiver = b"ccollections\nChainMap\nh\x00" + initial_map + b"\x86R" if wrapped else b"h\x00"
    payload = (
        b"\x80\x04"
        + destination
        + b"q\x000ccollections\nCounter."
        + method
        + b"\n"
        + receiver
        + b"}Vx\nK"
        + bytes([delta])
        + b"s\x86R0"
        b"coperator\ngetitem\ncbuiltins\nstr\ncpathlib\nPath.read_text\n\x86cbuiltins\ndict.get\nh\x00Vx\n\x86R\x86R"
        b"cpathlib\nPosixPath\nVmarker.txt\n\x85R\x85R."
    )
    report = scan_bytes(payload)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.CLEAN)


@pytest.mark.parametrize(
    ("items", "occupied"),
    [
        (b"\x8f", False),
        (b"(\x91", False),
        (b"(cpathlib\nPosixPath\nVmarker.txt\n\x85R\x91", True),
        (b"\x8fq\x00h\x00(cpathlib\nPosixPath\nVmarker.txt\n\x85R\x900", True),
    ],
)
def test_heap_key_requires_occupied_set(items: bytes, occupied: bool) -> None:
    report = scan_bytes(b"\x80\x04cheapq\nnlargest\nK\x01" + items + b"cpathlib\nPath.read_text\n\x87R.")
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == (SafetyVerdict.MALICIOUS if occupied else SafetyVerdict.CLEAN)


@pytest.mark.parametrize(("mutation", "preview"), [(b"", "set:set()"), (b"h\x00(K\x01\x900", "set")])
def test_malformed_global_preview_reflects_set_alias_mutation(mutation: bytes, preview: str) -> None:
    report = scan_bytes(b"\x80\x04\x8fq\x00" + mutation + b"Vsystem\n\x93.")
    finding = next(f for f in report.findings if f.rule_code == "MALFORMED_STACK_GLOBAL")
    assert finding.details["module_operand"] == preview


@pytest.mark.parametrize("op", [b"coperator\nior\n", b"cbuiltins\nset.__ior__\n"])
@pytest.mark.parametrize("occupied", [True, False])
def test_inplace_alias_and_length_preserve_heap_key_evidence(op: bytes, occupied: bool) -> None:
    mutate = b"(cpathlib\nPosixPath\nVmarker.txt\n\x85R\x90" if occupied else b""
    report = scan_bytes(
        b"\x80\x04\x8fq\x000" + op + b"h\x00\x8f\x86R" + mutate + b"0cbuiltins\nlen\nh\x00\x85R0"
        b"cheapq\nnlargest\nK\x01h\x00cpathlib\nPath.read_text\n\x87R."
    )
    assert report.verdict == (SafetyVerdict.MALICIOUS if occupied else SafetyVerdict.CLEAN)


@pytest.mark.parametrize("alias", [b"iadd", b"operator.iadd", b"operator.__iadd__.__call__"])
@pytest.mark.parametrize("populate", [True, False])
def test_operator_alias_updates_memoized_receiver(alias: bytes, populate: bool) -> None:
    module = b"operator" if alias == b"iadd" else b"fractions"
    rhs = b"cpathlib\nPath\nVunused\n\x85R\x85" if populate else b")"
    data = b"\x80\x04]q\x000V" + module + b"\nV" + alias + b"\n\x93h\x00" + rhs + b"\x86R0"
    data += b"cheapq\nnlargest\nK\x01h\x00cpathlib\nPath.read_text\n\x87R."
    report = scan_bytes(data, enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert any(f.rule_code == "DANGEROUS_CALL" and "read_text" in f.message for f in report.findings) == populate


@pytest.mark.parametrize("name", [b"_os.system", b"_os.system.__call__", b"_os.remove"])
def test_private_standard_library_alias_uses_original_policy(name: bytes) -> None:
    report = scan_bytes(b"\x80\x04crandom\n" + name + b"\nVunused\n\x85R.", enrich_call_graph=False)
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL" and f.details.get("module") == "os" for f in report.findings)


def test_unknown_module_alias_does_not_prove_dispatch() -> None:
    report = scan_bytes(b"\x80\x04cother\n_operator.iadd\n])\x86R.", enrich_call_graph=False)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert not any(f.rule_code == "DANGEROUS_CALL" for f in report.findings)


@pytest.mark.parametrize("protocol", [3, 4])
@pytest.mark.parametrize("enrich", [False, True])
def test_dotted_reexport_requires_protocol_four_and_retains_origin(protocol: int, enrich: bool) -> None:
    data = bytes([128, protocol]) + b"crandom\n_os.system\nVunused\n\x85R."
    report = scan_bytes(data, enrich_call_graph=enrich)
    origin = report.metadata["import_references"][0]
    assert (origin["module"], origin["name"], origin["position"]) == ("random", "_os.system", 2)
    if protocol < 4:
        assert report.status == ScanStatus.INCONCLUSIVE
        assert not any(
            f.rule_code in {"DANGEROUS_CALL", "DANGEROUS_GLOBAL", "DANGEROUS_CALL_GRAPH"} for f in report.findings
        )
    else:
        assert report.status == ScanStatus.COMPLETE
        call = report.metadata["callable_invocations"][0]
        assert (call["module"], call["name"], call["global_position"]) == ("os", "system", 2)
        if enrich:
            assert any(
                f.rule_code == "DANGEROUS_CALL_GRAPH" and f.details.get("module") == "random" for f in report.findings
            )


@pytest.mark.parametrize("first", [3, 4])
def test_reexport_binding_is_per_stream(first: int) -> None:
    body = b"crandom\n_os.system\nVunused\n\x85R."
    report = scan_bytes(bytes([128, first]) + body + bytes([128, 7 - first]) + body)
    resolved_position = 2 if first == 4 else len(body) + 4
    assert report.status == ScanStatus.INCONCLUSIVE
    assert any(f.rule_code == "DANGEROUS_CALL_GRAPH" and f.details.get("module") == "random" for f in report.findings)
    calls = [f.details.get("global_position") for f in report.findings if f.rule_code == "DANGEROUS_CALL"]
    assert calls == [resolved_position]
    assert {
        ref["position"] for ref in report.metadata["import_references"] if not ref.get("literal_dotted_import")
    } == {resolved_position}
