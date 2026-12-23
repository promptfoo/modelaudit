import pytest

from modelaudit_picklescan import SafetyVerdict, ScanStatus, scan_bytes

_GET = b"coperator\ngetitem\n"
_READ = b"cpathlib\nPath.read_text\n"
_CALL = b"cpathlib\nPosixPath\n\x8c\x0amarker.txt\x85R\x85R."
_TEE = b"citertools\ntee\ncbuiltins\niter\ncbuiltins\nhelp\nN\x86R"
_TUPLE = b"cbuiltins\ntuple\n"


@pytest.mark.parametrize(
    "selection",
    [
        _GET + b"(" + _READ + b"N" * 15 + b"tK\x00\x86R",
        _GET + _READ + b"\x85\x89\x86R",
        _GET + _READ + b"\x85K\x00\x86R",
        b"c_operator\ngetitem\nN" + _READ + b"\x86\x88\x86R",
        b"(" + _GET + _READ + b"\x85\x89o",
        b"(" + _READ + b"\x85\x89ioperator\ngetitem\n",
        b"cbuiltins\ntuple.__getitem__\ncoperator\nadd\nN\x85" + _READ + b"\x85\x86RI-1\n\x86R",
        # A tuple of (pattern, callable) pairs is also an indexable sequence.
        _GET + _GET + b"\x8c\x01x" + _READ + b"\x86\x85\x89\x86R\x88\x86R",
    ],
)
def test_selected_path_method_is_invoked(selection: bytes) -> None:
    report = scan_bytes(b"\x80\x04" + selection + _CALL)
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL" and "Path.read_text" in f.message for f in report.findings)


@pytest.mark.parametrize(
    ("container", "reason"),
    [
        (b"(" + _READ + b"N" * 16 + b"t", "tuple_items"),
        # The container fits, but wrapping it in getitem's arguments exceeds the depth limit.
        (_READ + b"N\x85\x85\x85\x86", "tuple_depth"),
    ],
)
def test_tuple_loss_is_inconclusive(container: bytes, reason: str) -> None:
    report = scan_bytes(b"\x80\x04" + _GET + container + b"K\x00\x86R" + _CALL)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL" and "Path.read_text" in f.message for f in report.findings)
    notice = next(n for n in report.notices if n.code == "tracked_state_budget")
    assert "resource bounds" in notice.message
    assert notice.details["reason"] == reason
    assert notice.details["analysis_incomplete"] is True
    assert notice.details[reason] > notice.details["max_" + reason]


def test_later_budget_loss_preserves_detection() -> None:
    report = scan_bytes(b"\x80\x04" + _READ + _CALL[:-1] + b"0(" + _READ + b"N" * 16 + b"t.")
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.MALICIOUS


def test_zero_argument_int_selects_first_item() -> None:
    report = scan_bytes(b"\x80\x04" + _GET + _READ + b"\x85cbuiltins\nint\n)R\x86R" + _CALL)
    assert report.status == ScanStatus.COMPLETE
    assert any(f.rule_code == "DANGEROUS_CALL" and "Path.read_text" in f.message for f in report.findings)


def test_computed_index_is_inconclusive() -> None:
    # The text operand exceeds the bounded conversion limit.
    index = b"cbuiltins\nint\nV" + b"0" * 65 + b"\n\x85R"
    report = scan_bytes(b"\x80\x04" + _GET + _READ + b"\x85" + index + b"\x86R" + _CALL)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict != SafetyVerdict.CLEAN
    assert any(n.code == "unresolved_tuple" and n.details["analysis_incomplete"] for n in report.notices)


def test_unselected_method_is_not_invoked() -> None:
    report = scan_bytes(b"\x80\x04" + _GET + _READ + b"cbuiltins\nstr\n\x86\x88\x86R)R.")
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN


@pytest.mark.parametrize(
    ("count", "index", "invoked"),
    [
        (b"\x85", b"I-1\n", True),
        (b"\x85", b"\x88", True),
        (b"\x88\x86", b"I-1\n", True),
        (b"\x88\x86", b"I-2\n", False),
        (b"\x89\x86", b"\x89", False),
        (b"cbuiltins\nint\nK\x02\x85R\x86", b"I-1\n", True),
    ],
)
def test_memoized_tee_selection(count: bytes, index: bytes, invoked: bool) -> None:
    payload = _TEE + count + b"Rq\x000cbuiltins\nnext\n" + _GET + b"h\x00" + index + b"\x86R\x85R."
    report = scan_bytes(b"\x80\x04" + payload, enrich_call_graph=False)
    calls = report.metadata["callable_invocations"]
    assert any(call["name"] == "help" for call in calls) is invoked


def test_last_tee_branch_exposes_help_call_graph() -> None:
    payload = b"\x80\x04cbuiltins\nnext\n" + _GET + _TEE + b"\x85RI-1\n\x86R\x85R."
    report = scan_bytes(payload)
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL_GRAPH" for f in report.findings)


def test_oversized_regex_lexicon_retains_callback() -> None:
    rule = b"\x8c\x01xcbuiltins\nhelp\n\x86"
    payload = b"\x80\x04cre\nScanner.scan\ncre\nScanner\n(" + rule * 17 + b"t\x85R\x8c\x01x\x86R."
    report = scan_bytes(payload, enrich_call_graph=False)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert any(call["name"] == "help" for call in report.metadata["callable_invocations"])


@pytest.mark.parametrize(
    ("prefix", "suffix"),
    [
        (_TUPLE, b"\x85R"),
        (_TUPLE, b"\x85\x81"),
        (_TUPLE, b"\x85}\x92"),
        (b"(" + _TUPLE, b"o"),
        (b"(", b"ibuiltins\ntuple\n"),
        (b"coperator\nadd\n", b")\x86R"),
        (b"coperator\nmul\n", b"K\x01\x86R"),
        (b"coperator\nconcat\n)", b"\x86R"),
    ],
)
@pytest.mark.parametrize("wrap_args", [False, True])
def test_identity_preserving_tuple_operations(prefix: bytes, suffix: bytes, wrap_args: bool) -> None:
    pair = _READ + b"cbuiltins\nstr\n\x86"
    for index, call in [(b"\x89", _CALL), (b"\x88", b")R.")]:
        args = pair + index + b"\x86" + suffix if wrap_args else pair + suffix + index + b"\x86"
        report = scan_bytes(b"\x80\x04" + _GET + prefix + args + b"R" + call, enrich_call_graph=False)
        assert report.status == ScanStatus.COMPLETE, report.notices
        if index == b"\x89":
            assert report.verdict == SafetyVerdict.MALICIOUS
            assert any(f.rule_code == "DANGEROUS_CALL" and "Path.read_text" in f.message for f in report.findings)
        else:
            assert report.verdict == SafetyVerdict.CLEAN


def test_wrapping_tee_preserves_but_does_not_consume_callback() -> None:
    wrapped = _TUPLE + _TEE + b"\x85R\x85R"
    report = scan_bytes(b"\x80\x04" + wrapped + b".")
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN
    report = scan_bytes(b"\x80\x04cbuiltins\nnext\n" + _GET + wrapped + b"I-1\n\x86R\x85R.")
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL_GRAPH" for f in report.findings)


def test_compact_tee_used_as_call_arguments_is_inconclusive() -> None:
    # next(*tee(iterator, 1)) consumes the branch without a getitem opcode.
    report = scan_bytes(b"\x80\x04cbuiltins\nnext\n" + _TEE + b"K\x01\x86RR.")
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict != SafetyVerdict.CLEAN
    assert any(n.code == "unresolved_tuple" and "argument tuple" in n.message for n in report.notices)


@pytest.mark.parametrize("wrap_args", [False, True])
def test_opaque_tuple_at_selection_is_inconclusive(wrap_args: bool) -> None:
    # tuple(iter(items)) preserves the elements but the iterator is opaque.
    index = b"\x89\x86"
    convert = b"\x85R\x85R"
    tail = index + convert if wrap_args else convert + index
    report = scan_bytes(b"\x80\x04" + _GET + _TUPLE + b"cbuiltins\niter\n" + _READ + b"\x85" + tail + b"R" + _CALL)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict != SafetyVerdict.CLEAN
    assert any(n.code == "unresolved_tuple" and n.details["analysis_incomplete"] for n in report.notices)


def test_nested_regex_sibling_preserves_method() -> None:
    sibling = b"\x8c\x01xcbuiltins\nstr\n\x86\x85\x85"
    report = scan_bytes(b"\x80\x04" + _GET + _READ + sibling + b"\x86K\x00\x86R" + _CALL)
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL" and "Path.read_text" in f.message for f in report.findings)


def test_nested_unmatched_action_preserves_regex_callback() -> None:
    rules = b"\x8c\x01xcbuiltins\nhelp\n\x86\x8c\x01zK\x00\x85\x85\x86\x86"
    report = scan_bytes(b"\x80\x04cre\nScanner.scan\ncre\nScanner\n" + rules + b"\x85R\x8c\x01x\x86R.")
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL_GRAPH" for f in report.findings)


def test_wide_inert_tuple_only_needs_coverage_when_selected() -> None:
    wide = b"(" + b"N" * 17 + b"t"
    report = scan_bytes(b"\x80\x04" + wide + b".")
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN
    report = scan_bytes(b"\x80\x04" + _GET + wide + b"K\x00\x86R.")
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.UNKNOWN


@pytest.mark.parametrize("index", [b"K\x01", b"I-1\n"])
def test_legacy_inst_consumes_only_the_selected_tee_branch(index: bytes) -> None:
    selection = _GET + _TEE + b"\x85R" + index + b"\x86R"
    stored = scan_bytes(b"\x80\x04" + selection + b".")
    consumed = scan_bytes(b"\x80\x04(" + selection + b"ibuiltins\nnext\n.")
    assert stored.status == consumed.status == ScanStatus.COMPLETE
    assert stored.verdict == SafetyVerdict.CLEAN
    assert consumed.verdict == SafetyVerdict.MALICIOUS
    assert any(call["name"] == "help" for call in consumed.metadata["callable_invocations"])


@pytest.mark.parametrize("items", [b"(K\x01l", b"]K\x01a", b"](K\x01e"])
def test_equivalent_list_selectors_stay_clean(items: bytes) -> None:
    report = scan_bytes(b"\x80\x04" + _GET + items + b"K\x00\x86R.")
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN


def test_large_or_deep_numeric_tuples_stay_clean() -> None:
    import pickle
    import random

    for data in (tuple(range(17)), (((((1,),),),),), random.Random(1).getstate()):
        report = scan_bytes(pickle.dumps(data, protocol=4))
        assert report.status == ScanStatus.COMPLETE
        assert report.verdict == SafetyVerdict.CLEAN


@pytest.mark.parametrize(
    "selector",
    [
        _GET + b"Nb",
        b"coperator\ngetitem.__call__\n",
        b"coperator\ngetitem.__call__.__call__\n",
        b"cbuiltins\ntuple.__getitem__.__call__\n",
    ],
)
def test_equivalent_selectors_retain_both_method_and_iterator(selector: bytes) -> None:
    pair = _READ + b"cbuiltins\nstr\n\x86"
    selected = scan_bytes(b"\x80\x04" + selector + pair + b"\x89\x86R" + _CALL, enrich_call_graph=False)
    skipped = scan_bytes(b"\x80\x04" + selector + pair + b"\x88\x86R)R.", enrich_call_graph=False)
    assert selected.status == skipped.status == ScanStatus.COMPLETE
    assert selected.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL" and "Path.read_text" in f.message for f in selected.findings)
    assert skipped.verdict == SafetyVerdict.CLEAN
    selection = selector + _TEE + b"\x85RI-1\n\x86R"
    stored = scan_bytes(b"\x80\x04" + selection + b".")
    consumed = scan_bytes(b"\x80\x04cbuiltins\nnext\n" + selection + b"\x85R.")
    assert stored.status == consumed.status == ScanStatus.COMPLETE
    assert stored.verdict == SafetyVerdict.CLEAN
    assert consumed.verdict == SafetyVerdict.MALICIOUS
    assert any(call["name"] == "help" for call in consumed.metadata["callable_invocations"])


@pytest.mark.parametrize("items", [b"(" + _READ + b"l", b"]" + _READ + b"a", b"](" + _READ + b"e"])
def test_equivalent_list_selectors_keep_protected_method(items: bytes) -> None:
    report = scan_bytes(b"\x80\x04" + _GET + items + b"\x89\x86R" + _CALL, enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL" and "Path.read_text" in f.message for f in report.findings)


_ITER = b"cbuiltins\niter\n"
_STOP = _ITER + b"cbuiltins\nstr\nV\n\x86R"
_NEVER_STOP = _ITER + b"cbuiltins\nstr\nN\x86R"
_HELP = _ITER + b"cbuiltins\nhelp\nN\x86R"
_NEXT = b"cbuiltins\nnext\n"


@pytest.mark.parametrize("method", [b"chain", b"chain.from_iterable"])
@pytest.mark.parametrize(
    ("inputs", "consume", "dangerous"),
    [
        (_STOP + _HELP, True, True),
        (_HELP + _STOP, True, True),
        (_STOP + _HELP, False, False),
        (_STOP + _STOP, True, False),
        (_NEVER_STOP + _HELP, True, False),
    ],
)
def test_chained_sentinel_iterator_reachability(method: bytes, inputs: bytes, consume: bool, dangerous: bool) -> None:
    args = inputs + (b"\x86" if method == b"chain" else b"\x86\x85")
    chain = b"citertools\n" + method + b"\n" + args + b"R"
    body = _NEXT + chain + b"N\x86R" if consume else chain
    report = scan_bytes(b"\x80\x04" + body + b".")
    assert report.verdict == (SafetyVerdict.MALICIOUS if dangerous else SafetyVerdict.CLEAN)


def test_exhausted_int_chain_reaches_next_callback_on_consumption() -> None:
    chain = b"citertools\nchain\n" + _ITER + b"cbuiltins\nint\nK\x00\x86R" + _HELP + b"\x86R"
    assert scan_bytes(b"\x80\x04" + chain + b".").is_clean
    # int() equals its sentinel, so the first pull reaches the second iterator.
    consumed = scan_bytes(b"\x80\x04" + _NEXT + chain + b"\x85R.")
    assert consumed.status == ScanStatus.COMPLETE
    assert consumed.verdict == SafetyVerdict.MALICIOUS
