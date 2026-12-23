from itertools import pairwise

import pytest

from modelaudit_picklescan import SafetyVerdict, ScanOptions, ScanStatus, scan_bytes


@pytest.mark.parametrize(
    "slots",
    [
        list(range(81)),
        list(reversed(range(81))),
        [(17 * i) % 81 for i in range(81)],
        [7] * 81,
        [i % 2 for i in range(81)],
    ],
)
def test_tuple_growth_follows_memo_values(slots: list[int]) -> None:
    payload = bytearray(b"\x80\x02})q" + bytes([slots[0]]))
    for previous, current in pairwise(slots):
        payload += b"0" + (b"h" + bytes([previous])) * 2 + b"\x86q" + bytes([current])
    payload += b"Ns."

    report = scan_bytes(bytes(payload))
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    finding = next(f for f in report.findings if f.rule_code == "PICKLE_EXPANSION")
    details = finding.details["findings"][0]
    assert "memo_growth_chain" in details["triggers"]
    assert details["memo_growth_steps"] == len(slots) - 1
    assert details["memo_slots_used"] == len(set(slots))


@pytest.mark.parametrize("tail", [False, True])
def test_memoize_after_sparse_writes(tail: bool) -> None:
    # Two occupied slots. MEMOIZE repeatedly replaces slot 2.
    prefix = b"\x80\x04)r\x00\x02\x00\x00p2\n"
    payload = prefix + b"0g2\nj\x02\x00\x00\x00\x86\x94" * 80 + b"."
    options = ScanOptions(max_opcodes=4, post_budget_scan_bytes=4096) if tail else ScanOptions()
    report = scan_bytes(payload, options=options)
    assert report.status == (ScanStatus.INCONCLUSIVE if tail else ScanStatus.COMPLETE)
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    finding = next(f for f in report.findings if f.rule_code == "PICKLE_EXPANSION")
    assert bool(finding.details.get("post_budget")) == tail
    assert "memo_growth_chain" in finding.details["findings"][0]["triggers"]
    assert finding.details["findings"][0]["memo_slots_used"] == 2


def test_reads_across_overwrite_are_not_repeated_aliases() -> None:
    # Pair the previous tuple with a fresh scalar, growing only linearly.
    payload = b"\x80\x02)q\x070" + b"h\x07Nq\x070h\x07\x86q\x070" * 80 + b"h\x07."
    report = scan_bytes(payload)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN
    assert not report.findings


def test_builder_before_alias_reads_does_not_expand_them() -> None:
    # Discard the fresh tuple and store the original value again.
    payload = b"\x80\x02Nq\x070" + b"N\x850h\x07h\x07q\x0700" * 80 + b"h\x07."
    report = scan_bytes(payload)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN
    assert not report.findings


@pytest.mark.parametrize(
    "step",
    [
        b"0h\x07q\x07h\x07\x86",  # Redundant write between reads.
        b"q\x080h\x07h\x08Nq\x070\x86",  # Overwrite after retrieving both aliases.
        b"0(h\x07\x85h\x07t",  # Unary wrapper and marked tuple.
        b"0(h\x07h\x07l",  # Marked list.
        b"0]q\x08h\x07ah\x07a0h\x08",  # Mutate an already memoized list.
        b"0](h\x07h\x07e",  # Batched append.
    ],
)
def test_growth_follows_builder_operands(step: bytes) -> None:
    report = scan_bytes(b"\x80\x02)q\x07" + (step + b"q\x07") * 80 + b".")
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    finding = next(f for f in report.findings if f.rule_code == "PICKLE_EXPANSION")
    assert finding.details["findings"][0]["memo_growth_steps"] == 80


@pytest.mark.parametrize(
    "payload",
    [
        b")q\x07" + b"0h\x07h\x070N\x86q\x07" * 80,  # Discarded second read.
        b"]" + b"K\x01q\x070h\x07h\x07\x86q\x07a" * 80,  # Independent pairs.
    ],
)
def test_linear_growth_stays_clean(payload: bytes) -> None:
    report = scan_bytes(b"\x80\x02" + payload + b".")
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN
    assert not report.findings


def test_budget_between_operands_preserves_growth_but_stop_resets_it() -> None:
    start = b"\x80\x02)q\x07"
    half = b"0h\x07h\x07\x86q\x07" * 40
    options = ScanOptions(max_opcodes=205, post_budget_scan_bytes=4096)
    report = scan_bytes(start + half + half + b".", options=options)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    finding = next(f for f in report.findings if f.rule_code == "PICKLE_EXPANSION")
    assert finding.details["post_budget"]
    assert finding.details["findings"][0]["memo_growth_steps"] == 80

    separate = scan_bytes((start + half + b".") * 2, options=options)
    assert separate.status == ScanStatus.INCONCLUSIVE
    assert separate.verdict == SafetyVerdict.UNKNOWN
    assert not separate.findings


@pytest.mark.parametrize("dense_tail", [False, True])
def test_budget_preserves_local_dup_density(dense_tail: bool) -> None:
    dense, padding = b"20" * 128, b"N0" * 800
    before, after = (padding, dense) if dense_tail else (dense, padding)
    report = scan_bytes(
        b"\x80\x02N" + before + after + b".",
        options=ScanOptions(max_opcodes=2 + len(before), post_budget_scan_bytes=4096),
    )
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    finding = next(f for f in report.findings if f.rule_code == "PICKLE_EXPANSION")
    assert bool(finding.details.get("post_budget")) == dense_tail
    assert "excessive_dup_usage" in finding.details["findings"][0]["triggers"]


@pytest.mark.parametrize("descending", [False, True])
@pytest.mark.parametrize("width", [2, 8])
def test_cumulative_growth_across_equal_dictionary_keys(descending: bool, width: int) -> None:
    payload = bytearray(b"\x80\x02}")
    for base in (0, 32):
        slots = list(range(base, base + 32))
        if descending:
            slots.reverse()
        payload += b")q" + bytes([slots[0]])
        for previous, current in pairwise(slots):
            payload += b"0(" + (b"h" + bytes([previous])) * width + b"tq" + bytes([current])
        payload += b"Ns"
    # No loader or framework proof should hash these keys.
    report = scan_bytes(bytes(payload) + b".", enrich_call_graph=False)
    # Wider memo reads also exceed the simulated value-copy allowance.
    assert report.status == (ScanStatus.INCONCLUSIVE if width == 8 else ScanStatus.COMPLETE)
    if width == 8:
        assert any(notice.code == "tracked_state_budget" for notice in report.notices)
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    finding = next(f for f in report.findings if f.rule_code == "PICKLE_EXPANSION")
    assert finding.details["findings"][0]["memo_growth_steps"] >= 31 * (1 if width == 2 else 3)
    assert "memo_growth_chain" in finding.details["findings"][0]["triggers"]


@pytest.mark.parametrize("padding", [b" ", b"\t+", b"0_"])
def test_decimal_memo_keys_keep_their_aliases(padding: bytes) -> None:
    payload = bytearray(b"\x80\x02)p" + padding + b"80\n")
    for index in reversed(range(80)):
        get = b"g" + padding + str(index + 1).encode() + b"\n"
        payload += b"0" + get * 2 + b"\x86p" + padding + str(index).encode() + b"\n"
    report = scan_bytes(bytes(payload) + b".")
    assert report.status == ScanStatus.COMPLETE
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings)


def test_unknown_text_index_cannot_return_clean() -> None:
    report = scan_bytes(b"\x80\x02Np1__0\n.")
    assert report.status == ScanStatus.INCONCLUSIVE
    assert not report.is_clean


@pytest.mark.parametrize("tail", [False, True])
def test_mutating_a_child_after_its_parent_was_memoized(tail: bool) -> None:
    payload = bytearray(b"\x80\x02]q\x00")
    for i in range(1, 81):
        child = bytes([i])
        payload += b"(]q" + child + b"h" + child + b"e0h" + child
    options = ScanOptions(max_opcodes=200) if tail else ScanOptions()
    report = scan_bytes(bytes(payload) + b"0h\x00.", options=options)
    assert report.status == (ScanStatus.INCONCLUSIVE if tail else ScanStatus.COMPLETE)
    finding = next(f for f in report.findings if f.rule_code == "PICKLE_EXPANSION")
    assert finding.details["findings"][0]["memo_growth_steps"] == 80


def test_recursive_list_is_not_repeatedly_expanded() -> None:
    assert scan_bytes(b"\x80\x02]q\x00h\x00a.").is_clean


@pytest.mark.parametrize("constructor", [b"cbuiltins\ntuple\n", b"\x8c\x08builtins\x8c\x05tuple\x93"])
def test_tuple_constructor_preserves_growth(constructor: bytes, monkeypatch: pytest.MonkeyPatch) -> None:
    from modelaudit_picklescan import api

    def reject_replay(_payload: bytes | None) -> bool:
        pytest.fail("an expansion finding must not initiate an optional reconstruction proof")

    monkeypatch.setattr(api, "_pickle_payload_has_only_safe_numpy_ndarray_reconstruction", reject_replay)
    payload = b"\x80\x04" + constructor + b"q\x010})q\x00"
    payload += b"0h\x01h\x00h\x00\x86\x85Rq\x00" * 80 + b"Ns."
    report = scan_bytes(payload)
    # The value simulator keeps the argument wrapper around summarized
    # inert data. Structural evidence must survive each constructor.
    assert report.status == ScanStatus.COMPLETE
    assert not any(n.code == "unresolved_tuple" for n in report.notices)
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings)


def test_budget_mixed_triggers_count_one_stream() -> None:
    payload = b"\x80\x02)q\x07" + b"0h\x07h\x07\x86q\x07" * 80 + b"20" * 128 + b"."
    report = scan_bytes(payload, options=ScanOptions(max_opcodes=203))
    assert report.status == ScanStatus.INCONCLUSIVE
    finding = next(f for f in report.findings if f.rule_code == "PICKLE_EXPANSION")
    assert finding.details["suspicious_streams"] == 1
    assert "more stream" not in finding.message
    assert {t for row in finding.details["findings"] for t in row["triggers"]} == {
        "memo_growth_chain",
        "excessive_dup_usage",
    }


def test_duplicate_only_key_expansion() -> None:
    key = b")" + b"2\x86" * 60
    report = scan_bytes(b"\x80\x02}" + (key + b"Ns") * 2 + b".", enrich_call_graph=False)
    assert report.status == ScanStatus.COMPLETE
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings)


def test_expansion_graph_limit_cannot_return_clean() -> None:
    # The live operand stack stays tiny even though the graph reaches its cap.
    assert scan_bytes(b"\x80\x02" + b"]0" * 65_537 + b"N.").is_clean
    report = scan_bytes(b"\x80\x02]" + b"]a" * 65_537 + b".")
    assert report.status == ScanStatus.INCONCLUSIVE
    assert any(n.code == "expansion_incomplete" for n in report.notices)
    assert not report.is_clean


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("depth", [17, 22, 25])
def test_pytorch_compatible_shared_keys(reverse: bool, depth: int) -> None:
    # Retain intermediate tuples in a list. The two final keys compare
    # equal but are distinct objects. Never deserialize the graph.
    for shared in (False, True):
        body = bytearray(b"\x80\x02]")
        keys = bytearray()
        for offset in (0, 100):
            slots = list(range(offset, offset + depth + 1))
            if reverse:
                slots.reverse()
            body += b")q" + bytes([slots[0]]) + b"a"
            for previous, current in pairwise(slots):
                get = b"h" + bytes([previous])
                body += get + (get if shared else b"N") + b"\x86q" + bytes([current]) + b"a"
            keys += b"h" + bytes([slots[-1]]) + b"Ns"
        report = scan_bytes(bytes(body + b"}" + keys + b"\x86."))
        assert report.status == ScanStatus.COMPLETE
        assert report.verdict == (SafetyVerdict.SUSPICIOUS if shared else SafetyVerdict.CLEAN)


@pytest.mark.parametrize("operation", [b"}(h\x00Nu", b"(h\x00Nd", b"\x8f(h\x00\x90", b"(h\x00\x91"])
def test_hash_positions_are_distinct_from_passive_values(operation: bytes) -> None:
    head = b"\x80\x04)q\x00" + b"0h\x00h\x00\x86q\x00" * 20 + b"0"
    assert scan_bytes(head + b"}(Nh\x00u.").is_clean
    report = scan_bytes(head + operation + b".")
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings)


@pytest.mark.parametrize("form", ["frozenset", "newobj_ex"])
@pytest.mark.parametrize("shared", [False, True])
def test_equality_work_survives_wrappers(form: str, shared: bool) -> None:
    # Build two separately allocated equal keys. Scan only, even in the control.
    keys = b""
    for _ in range(2):
        keys += b")q\x00"
        for _ in range(25):
            pair = b"h\x00" + (b"h\x00" if shared else b"N") + b"\x86"
            pair = b"(" + pair + b"\x91" if form == "frozenset" else b"cbuiltins\ntuple\n" + pair + b"\x85}\x92"
            keys += b"0" + pair + b"q\x00"
        keys += b"Ns"
    r = scan_bytes(b"\x80\x04}" + keys + b".", enrich_call_graph=False)
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in r.findings) == shared


@pytest.mark.parametrize("pairs", [b"\x85", b"q\x010]h\x01a"])
@pytest.mark.parametrize("key", [False, True])
def test_dict_from_pairs_distinguishes_keys_from_values(pairs: bytes, key: bool) -> None:
    head = b"\x80\x04)q\x00" + b"0h\x00h\x00\x86q\x00" * 25 + b"0cbuiltins\ndict\n"
    fields = b"h\x00N" if key else b"Nh\x00"
    r = scan_bytes(head + fields + b"\x86" + pairs + b"\x85R.", enrich_call_graph=False)
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in r.findings) == key


def test_linear_key_and_unrelated_alias_are_not_expansion() -> None:
    row = b"(" + b"N" * 256 + b"t"
    assert scan_bytes(b"\x80\x04Nq\x000h\x000}(" + row * 256 + b"tNs.", enrich_call_graph=False).is_clean


def test_wide_shallow_shared_lists_are_not_nested_amplification() -> None:
    payload = b"\x80\x04](](" + b"K\x01" * 256 + b"eq\x00" + b"h\x00" * 255 + b"e."
    assert scan_bytes(payload, enrich_call_graph=False).is_clean


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize(
    ("start", "end"),
    [
        (b"(cbuiltins\ntuple\n", b"o"),
        (b"(", b"ibuiltins\ntuple\n"),
        (b"cbuiltins\ntuple\n]", b"a\x85R"),
    ],
)
def test_legacy_and_iterable_tuple_constructors(start: bytes, end: bytes, reverse: bool) -> None:
    slots = list(range(26))
    if reverse:
        slots.reverse()
    payload = bytearray(b"\x80\x02})q" + bytes([slots[0]]))
    for previous, current in pairwise(slots):
        payload += b"0" + start + (b"h" + bytes([previous])) * 2 + b"\x86" + end + b"q" + bytes([current])
    report = scan_bytes(bytes(payload) + b"Ns.")
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings)


def test_single_memo_move_inside_large_linear_key() -> None:
    row = b"(" + b"N" * 256 + b"t"
    report = scan_bytes(b"\x80\x02}(" + row + b"q\x000h\x00" + row * 255 + b"tNs.")
    assert not any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings)


@pytest.mark.parametrize("rebound", [False, True])
def test_subsequent_stream_hashes_previously_shared_key(rebound: bool) -> None:
    first = b"\x80\x02)q\x07" + b"0h\x07h\x07\x86q\x07" * 25 + b"."
    second = b"\x80\x02}" + (b"Nq\x070" if rebound else b"") + b"h\x07Ns."
    report = scan_bytes(first + second)
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings) != rebound


def test_proof_rejects_amplified_keys_before_hashing() -> None:
    from modelaudit_picklescan.api import _abstract_dict_from_items

    key: object = None
    for _ in range(8):
        key = (key, key)
    with pytest.raises(ValueError):
        _abstract_dict_from_items([key, "value"])


@pytest.mark.parametrize("round_body", [b"h\x00h\x00N\x86\x86", b"(" + b"h\x00N\x86" * 8 + b"t"])
def test_shared_key_descendants_behind_distinct_parents(round_body: bytes) -> None:
    data = b"\x80\x04})q\x00" + (b"0" + round_body + b"q\x00") * 25 + b"Ns."
    report = scan_bytes(data, enrich_call_graph=False)
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings)


def test_repeating_a_frozenset_member_retains_only_one_child() -> None:
    data = b"\x80\x04}K\x01q\x00" + b"0(h\x00h\x00\x91q\x00" * 18 + b"Ns."
    assert scan_bytes(data, enrich_call_graph=False).is_clean


@pytest.mark.parametrize("start", [0, 1])
def test_implicit_memo_after_stop_checks_fresh_and_retained_numbering(start: int) -> None:
    data = b"\x80\x04Nq\x00.\x80\x04})\x94"
    for index in range(start, start + 25):
        data += b"0" + (b"h" + bytes([index])) * 2 + b"\x86\x94"
    report = scan_bytes(data + b"Ns.", enrich_call_graph=False)
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings)


@pytest.mark.parametrize(
    "start,end",
    [
        (b"cbuiltins\nhash\n", b"\x85R"),
        (b"(cbuiltins\nhash\n", b"o"),
        (b"(", b"ibuiltins\nhash\n"),
        (b"cbuiltins\ndict.fromkeys\n", b"\x85\x85R"),
        (b"cbuiltins\ndict.get\n}", b"\x86R"),
        (b"cbuiltins\ndict.__setitem__\n}", b"N\x87R"),
        (b"cbuiltins\ndict.setdefault\n}", b"N\x87R"),
        (b"coperator\nsetitem\n}", b"N\x87R"),
        (b"V_operator\nVgetitem\n\x93q\x000h\x00}", b"\x86R"),
        (b"cbuiltins\ngetattr\n}Vget\n\x86R", b"\x85R"),
        (b"cbuiltins\ngetattr\ncbuiltins\ndict\nVpop\n\x86R}", b"N\x87R"),
        (b"cbuiltins\ndict.update\n}]", b"N\x86a\x86R"),
    ],
)
@pytest.mark.parametrize("depth", [4, 30, 50])
def test_reducer_hashes_shared_key(start: bytes, end: bytes, depth: int) -> None:
    key = b"N" + b"2\x86" * depth
    report = scan_bytes(b"\x80\x04" + start + key + end + b".", enrich_call_graph=False)
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings) == (depth >= 30)


@pytest.mark.parametrize("name", [b"dict.get", b"dict.setdefault", b"dict.__setitem__"])
def test_large_alias_as_value_or_default_is_not_hashed(name: bytes) -> None:
    data = b"\x80\x04cbuiltins\n" + name + b"\n}K\x00N" + b"2\x86" * 30 + b"\x87R."
    assert not any(f.rule_code == "PICKLE_EXPANSION" for f in scan_bytes(data, enrich_call_graph=False).findings)


@pytest.mark.parametrize("levels", [3, 80])
@pytest.mark.parametrize("method", ["list", "call", "new"])
def test_constructed_sequence_preserves_key_growth(levels: int, method: str) -> None:
    payload = bytearray(b"\x80\x04Nq\x000")
    for i in range(levels):
        pair = (b"h" + bytes([i])) * 2
        if method == "list":
            cell = b"cbuiltins\ntuple\ncbuiltins\nlist\n)R(" + pair + b"e\x85R"
        elif method == "new":
            cell = b"cbuiltins\ntuple.__new__\ncbuiltins\ntuple\n" + pair + b"\x86\x86R"
        else:
            cell = b"cbuiltins\ntuple.__call__\n" + pair + b"\x86\x85R"
        payload += cell + b"q" + bytes([i + 1]) + b"0"
    report = scan_bytes(bytes(payload) + b"}h" + bytes([levels]) + b"Ns.")
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings) == (levels == 80)


@pytest.mark.parametrize("rounds", [3, 29])
def test_reversed_equal_descendants_still_share_growth(rounds: int) -> None:
    payload = bytearray(b"\x80\x04NN\x86q\x000NN\x86q\x010")
    for i in range(0, 2 * rounds, 2):
        for j in (0, 1):
            payload += bytes([104, i + j, 104, i + 1 - j, 134, 113, i + 2 + j, 48])
    report = scan_bytes(bytes(payload) + b"}h" + bytes([2 * rounds]) + b"Ns.")
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings) == (rounds == 29)


@pytest.mark.parametrize("levels", [1, 30])
@pytest.mark.parametrize(
    ("function", "before", "after", "hashes"),
    [
        (b"builtins\nhash.__call__.__call__", b"", b"\x85", True),
        (b"builtins\ndict.get.__call__.__call__", b"}", b"\x86", True),
        (b"builtins\ndict.get.__call__.__call__", b"}N", b"\x87", False),
        (b"builtins\nhash.__call__", b"", b"\x85", True),
        (b"builtins\ndict.get.__call__", b"}", b"\x86", True),
        (b"builtins\ndict.get.__call__", b"}N", b"\x87", False),
        (b"builtins\nfrozenset", b"", b"\x85\x85", True),
        (b"builtins\nset.update", b"\x8f", b"\x85\x86", True),
        (b"operator\ncontains", b")", b"\x86", False),
        (b"operator\ncontains", b"]", b"\x86", False),
        (b"fractions\noperator.contains.__call__.__self__", b"}", b"\x86", True),
        (b"fractions\noperator.contains.__call__.__self__", b"]", b"\x86", False),
        (b"fractions\noperator.contains", b"}", b"\x86", True),
        (b"operator\ncontains", b"}", b"\x86", True),
        (b"operator\ncontains", b"\x8f", b"\x86", True),
    ],
)
def test_hash_roles_for_shared_key(function: bytes, before: bytes, after: bytes, hashes: bool, levels: int) -> None:
    key = b"N" + b"2\x86" * levels
    report = scan_bytes(b"\x80\x04c" + function + b"\n" + before + key + after + b"R.")
    assert report.status is ScanStatus.COMPLETE
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings) == (levels == 30 and hashes)


@pytest.mark.parametrize(
    "protocol,receiver,path,expected",
    [
        (3, b"}", "operator.contains.__call__.__self__", False),
        (4, b"}", "operator.contains.__call__.__self__", True),
        (4, b"]Na", "operator.contains.__call__.__self__", False),
        (4, b"N\x85", "operator.contains.__call__.__self__", False),
        pytest.param(4, b"}", "operator.contains" + ".__call__" * 460, True, id="long-call"),
        (4, b"}", "operator.contains" + ".__call__" * 63, True),
    ],
)
def test_expansion_follows_export_binding_and_receiver(
    protocol: int, receiver: bytes, path: str, expected: bool
) -> None:
    payload = (
        bytes([128, protocol]) + b"cfractions\n" + path.encode() + b"\n" + receiver + b"N" + b"2\x86" * 30 + b"\x86R."
    )
    report = scan_bytes(payload, enrich_call_graph=False)
    assert any(f.rule_code == "PICKLE_EXPANSION" for f in report.findings) == expected
