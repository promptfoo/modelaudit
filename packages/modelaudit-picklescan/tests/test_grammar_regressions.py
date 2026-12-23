import base64

import pytest

from modelaudit_picklescan import SafetyVerdict, ScanOptions, ScanStatus, scan_bytes

_CALL = b"\x93\x8c\x036*7\x85R."
_MEMO_PREFIX = b"\x80\x04\x8c\x03intq\x000\x8c\x04eval"
_MODULE = b"\x8c\x08builtins"


@pytest.mark.parametrize(
    ("put", "get"),
    [(b"p0\n", b"h\x00"), (b"p 0\n", b"h\x00"), (b"q\x00", b"g\t+00\r\n"), (b"p\v0_0\f\n", b"g -0\n")],
)
def test_text_memo_aliases_overwrite_and_read_binary_slots(put: bytes, get: bytes) -> None:
    report = scan_bytes(_MEMO_PREFIX + put + b"0" + _MODULE + get + _CALL)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.details.get("import_reference") == "builtins.eval" for f in report.findings)


def test_tail_overwrites_inherited_slot() -> None:
    payload = _MEMO_PREFIX + b"p 0\n0" + _MODULE + b"g 0\n" + _CALL
    report = scan_bytes(payload, options=ScanOptions(max_opcodes=5))
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "POST_BUDGET_GLOBAL" and f.details["name"] == "eval" for f in report.findings)


@pytest.mark.parametrize("operand", [b"p0__0", b"g-1", b"p0\x00junk", b"p9223372036854775808"])
def test_invalid_memo_operand_fails_closed(operand: bytes) -> None:
    report = scan_bytes(_MEMO_PREFIX + operand + b"\n0" + _MODULE + b"h\x00" + _CALL)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict != SafetyVerdict.CLEAN
    assert any(n.code == "unknown_memo_index" and n.details["analysis_incomplete"] for n in report.notices)


def _tuple_call(operand: bytes) -> bytes:
    names = b"\x8c\x03len" * 8 + b"\x8c\x04eval" + b"\x8c\x03len" * 2
    return b"\x80\x04" + _MODULE + b"coperator\ngetitem\n(" + names + b"t" + operand + b"\x86R" + _CALL


@pytest.mark.parametrize("operand", [b"I010\n", b"I +0010\t\n", b"I010\nq\x000h\x00"])
def test_ambiguous_int_cannot_prove_tuple_call_safe(operand: bytes) -> None:
    report = scan_bytes(_tuple_call(operand), enrich_call_graph=False)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.details.get("import_reference") == "builtins.eval" for f in report.findings)
    assert any(n.code == "ambiguous_legacy_int" and n.details["analysis_incomplete"] for n in report.notices)


def test_ambiguous_int_preserves_later_detection() -> None:
    report = scan_bytes(b"I020\n0cbuiltins\neval\n.")
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.details.get("import_reference") == "builtins.eval" for f in report.findings)


def test_unambiguous_tuple_index_still_detects_eval() -> None:
    report = scan_bytes(_tuple_call(b"I8\n"), enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.details.get("import_reference") == "builtins.eval" for f in report.findings)


@pytest.mark.parametrize("operand", [b"I10\n", b"I00\n", b"I01\n", b"I0007\n", b"L10L\n", b"K\x0a"])
def test_unambiguous_indices_and_decimal_memo_keys(operand: bytes) -> None:
    report = scan_bytes(_tuple_call(operand + b"p 010\n0h\x0a"), enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN


def _wrap(inner: bytes, encoding: str) -> bytes:
    if encoding == "direct":
        return inner
    if encoding == "follow_on":
        return b"N.\xff\x80\x04" + inner.removeprefix(b"\x80\x04")
    if encoding == "raw":
        return b"\x80\x04C" + bytes([len(inner)]) + inner + b"."
    token = base64.b64encode(inner) if encoding == "base64" else inner.hex().encode()
    return b"V" + token + b"\n."


@pytest.mark.parametrize("encoding", ["direct", "raw", "base64", "hex", "follow_on"])
@pytest.mark.parametrize(
    "inner",
    [
        _MODULE + b"\x8c\x04eval" + _CALL[:-1] + b"pbad\n.",
        b"\x80\x04" + _MODULE + b"p9223372036854775808\n\x8c\x04eval" + _CALL,
        _MEMO_PREFIX + b"p0\x00junk\np0\n0" + _MODULE + b"h\x00" + _CALL,
    ],
)
def test_unknown_write_does_not_hide_independent_calls(encoding: str, inner: bytes) -> None:
    report = scan_bytes(_wrap(inner, encoding))
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(
        f.rule_code == "DANGEROUS_CALL" and f.details["import_reference"] == "builtins.eval" for f in report.findings
    )


@pytest.mark.parametrize("encoding", ["base64", "hex"])
def test_encoded_memo_data_is_benign(encoding: str) -> None:
    report = scan_bytes(_wrap(b"\x80\x04" + _MODULE + b"p 0\n0g0\n.", encoding))
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN


@pytest.mark.parametrize("limit", [5, 6, 100])
def test_unknown_memo_size_cannot_restore_a_stale_slot(limit: int) -> None:
    # MEMOIZE could overwrite slot 2, depending on whether PUT added a key.
    payload = b"\x80\x04\x8c\x04evalq\x020\x8c\x03intp9223372036854775808\n\x940" + _MODULE + b"h\x02" + _CALL
    report = scan_bytes(payload, options=ScanOptions(max_opcodes=limit))
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict != SafetyVerdict.CLEAN
    assert all(f.details.get("name") != "eval" for f in report.findings)


@pytest.mark.parametrize("limit", [2, 100])
def test_unknown_get_pushes_a_value_without_losing_prior_operands(limit: int) -> None:
    report = scan_bytes(b"\x80\x04" + _MODULE + b"gbad\n0\x8c\x04eval" + _CALL, options=ScanOptions(max_opcodes=limit))
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.details.get("name") == "eval" for f in report.findings)


def test_maximum_explicit_key_does_not_overflow_memoize() -> None:
    report = scan_bytes(b"\x80\x04" + _MODULE + b"p 9223372036854775807\n\x8c\x04eval\x940h\x01" + _CALL)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL" for f in report.findings)


@pytest.mark.parametrize("limit", [2, 5, 6, 100])
@pytest.mark.parametrize("write", [b"p0\x00junk\n", b"p9223372036854775808\n"])
def test_only_potential_aliases_invalidate_explicit_slots(limit: int, write: bytes) -> None:
    payload = b"\x80\x04\x8c\x04evalq\x000\x8c\x03int" + write + b"0" + _MODULE + b"h\x00" + _CALL
    report = scan_bytes(payload, options=ScanOptions(max_opcodes=limit))
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict != SafetyVerdict.CLEAN
    resolved_eval = any(f.details.get("name") == "eval" for f in report.findings)
    assert resolved_eval == (b"\x00" not in write)


def test_unknown_memo_size_resets_for_the_next_stream() -> None:
    report = scan_bytes(b"Npbad\n.\x80\x04\x8c\x04eval\x940" + _MODULE + b"h\x00" + _CALL)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL" for f in report.findings)


@pytest.mark.parametrize("limit", [2, 6, 7, 100])
@pytest.mark.parametrize("slot", [0, 200])
@pytest.mark.parametrize("name", [b"eval", b"str"])
def test_uncertain_memoize_preserves_unreachable_slots(limit: int, slot: int, name: bytes) -> None:
    # The unknown key means MEMOIZE could write slot 1 or 2, never 0 or 200.
    payload = (
        b"\x80\x04\x8c"
        + bytes([len(name)])
        + name
        + b"q"
        + bytes([slot])
        + b"0Np9223372036854775808\n\x940"
        + _MODULE
        + b"h"
        + bytes([slot])
        + _CALL
    )
    report = scan_bytes(payload, options=ScanOptions(max_opcodes=limit))
    assert report.status == ScanStatus.INCONCLUSIVE
    assert all(f.rule_code != "MALFORMED_STACK_GLOBAL" for f in report.findings)
    if name == b"eval":
        assert report.verdict == SafetyVerdict.MALICIOUS
        assert any(f.details.get("name") == "eval" for f in report.findings)
    else:
        assert report.verdict != SafetyVerdict.MALICIOUS


@pytest.mark.parametrize("write", [b"p0\n", b"p0\x00junk\n"])
def test_unknown_public_write_preserves_private_dictionary_alias(write: bytes) -> None:
    # Duplicate a class namespace and compute the key so literal warnings do not mask the alias loss.
    prefix = b"\x80\x04cbuiltins\ntype\n(VClass\n)}2"
    key = b"cbuiltins\nstr.join\n(V\n(V__\nVdel\nV__\nttR"
    report = scan_bytes(prefix + key + b"cpathlib\nPath.touch\ns0N" + write + b"0tR.")
    assert any(
        f.rule_code == "DYNAMIC_TYPE_CALLABLE_ATTRIBUTE"
        and f.details.get("callable_import_reference") == "pathlib.Path.touch"
        for f in report.findings
    )


@pytest.mark.parametrize("index", [b"I010\n", b"I-010\n"])
def test_converging_legacy_indices_are_not_malformed_globals(index: bytes) -> None:
    data = _tuple_call(index).replace(b"\x8c\x04eval", b"\x8c\x03len")
    assert scan_bytes(data, enrich_call_graph=False).is_clean


def test_legacy_decimal_candidate_can_also_be_dangerous() -> None:
    names = b"\x8c\x03len" * 10 + b"\x8c\x04eval"
    data = b"\x80\x04" + _MODULE + b"coperator\ngetitem\n(" + names + b"tI010\n\x86R" + _CALL
    r = scan_bytes(data, enrich_call_graph=False)
    assert r.status == ScanStatus.INCONCLUSIVE
    assert any(f.details.get("import_reference") == "builtins.eval" for f in r.findings)


@pytest.mark.parametrize("write", [b"p 0\n", b"p0\n", b"q\x00"])
@pytest.mark.parametrize("same", [False, True])
def test_future_completion_belongs_to_the_original_object(write: bytes, same: bool) -> None:
    create = b"cconcurrent.futures\nFuture\n)R"
    finish = b"cconcurrent.futures\nFuture.set_result\n"
    if same:
        setup = create + b"q\x00q\x010" + finish + b"h\x00"
    else:
        # Capture the other receiver before rebinding slot 1.
        setup = create + b"q\x000" + create + b"q\x010" + finish + b"h\x01h\x00q\x010"
    suffix = b"cconcurrent.futures\nFuture.add_done_callback\nh\x00cbuiltins\nhelp\n\x86R."
    data = b"\x80\x04" + setup + b"N\x86R0h\x01" + write + b"0" + suffix
    r = scan_bytes(data, enrich_call_graph=False)
    assert r.status == ScanStatus.COMPLETE
    assert any(call["name"] == "help" for call in r.metadata["callable_invocations"]) == same


def test_registered_callbacks_follow_future_aliases() -> None:
    p = b"\x80\x04cconcurrent.futures\nFuture\n)Rq\x00q\x010"
    p += b"cconcurrent.futures\nFuture.add_done_callback\nh\x01cbuiltins\nhelp\n\x86R0"
    p += b"cconcurrent.futures\nFuture.set_result\nh\x00N\x86R."
    r = scan_bytes(p, enrich_call_graph=False)
    assert r.status == ScanStatus.COMPLETE
    assert sum(c["name"] == "help" for c in r.metadata["callable_invocations"]) == 1


@pytest.mark.parametrize("names", [b"N" * 8 + b"\x8c\x04eval", b"N" * 10 + b"\x8c\x04eval"])
def test_one_viable_legacy_selection_preserves_dangerous_call(names: bytes) -> None:
    data = b"\x80\x04" + _MODULE + b"coperator\ngetitem\n(" + names + b"tI010\n\x86R" + _CALL
    r = scan_bytes(data, enrich_call_graph=False)
    assert r.status == ScanStatus.INCONCLUSIVE
    assert any(f.details.get("import_reference") == "builtins.eval" for f in r.findings)


@pytest.mark.parametrize("name", [b"len", b"eval"])
def test_nested_converging_legacy_indices(name: bytes) -> None:
    names = (b"\x8c" + bytes([len(name)]) + name + b"\x85") * 11
    data = b"\x80\x04" + _MODULE + b"coperator\ngetitem\n" * 2 + b"(" + names + b"tI010\n\x86RK\x00\x86R" + _CALL
    r = scan_bytes(data, enrich_call_graph=False)
    assert r.status == ScanStatus.COMPLETE
    if name == b"len":
        assert r.is_clean
    else:
        assert any(f.details.get("import_reference") == "builtins.eval" for f in r.findings)
