import base64
import zipfile
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

import pytest

from modelaudit_picklescan import Finding, PickleReport, SafetyVerdict, ScanStatus, Severity, api, scan_bytes, scan_file

_RECONSTRUCT = b"cnumpy.core.multiarray\n_reconstruct\ncnumpy\nndarray\nK\x00\x85C\x01b\x87R"
_SHARED = b"N" + b"2\x86" * 12


@pytest.mark.parametrize(("start", "end"), [(b"(", b"d"), (b"}", b"s"), (b"}(", b"u")])
def test_framework_dictionary_proofs_bound_expanded_keys(start: bytes, end: bytes) -> None:
    for key, safe in ((_SHARED, False), (b"K\x01", True), (b"Vname\n", True)):
        mapping = start + key + b"N" + end
        assert api._pytorch_storage_keys_from_pickle_bytes(mapping + b".").parse_complete is safe
        assert (
            api._pickle_payload_has_only_safe_numpy_ndarray_reconstruction(mapping + b"0" + _RECONSTRUCT + b".") is safe
        )


def test_ordered_dict_and_codec_membership_do_not_hash_composite_values() -> None:
    payload = b"ccollections\nOrderedDict\n)R" + _SHARED + b"Ns."
    assert not api._pytorch_storage_keys_from_pickle_bytes(payload).parse_complete

    class Key(tuple[object, ...]):
        def __eq__(self, other: object) -> bool:
            pytest.fail("composite key reached equality comparison")

        def __hash__(self) -> int:
            pytest.fail("composite key reached hashing")

    assert not api._codecs_encode_args_are_safe(("x", Key()))
    with pytest.raises(ValueError, match="bounded scalar"):
        api._abstract_dict_from_items([Key(), None])


def test_state_walk_reuses_only_completed_visits_within_one_build() -> None:
    leaf: list[object] = []
    state: object = leaf
    for _ in range(16):
        state = (state, state)
    budget = [50]
    assert api._abstract_value_is_inert(state, budget)
    assert not api._abstract_value_is_inert(state, budget)
    leaf.append(state)
    assert not api._abstract_value_is_inert(state, [50])


def test_numpy_build_rechecks_mutated_memo_across_streams() -> None:
    dtype = b"cnumpy\ndtype\nVu4\n\x89\x88\x87R"
    first = _RECONSTRUCT + b"0" + dtype + b"]q\x00" + _SHARED + b"ab."
    second = dtype + b"h\x00"
    assert api._pickle_payload_has_only_safe_numpy_ndarray_reconstruction(first + second + b"Nab.")
    assert not api._pickle_payload_has_only_safe_numpy_ndarray_reconstruction(first + second + b"cbuiltins\nlist\nab.")


@pytest.mark.parametrize("decoded", [False, True])
def test_structural_fallback_inherits_depth_and_work(decoded: bool) -> None:
    value = b"c" * api._MAX_RAW_NESTED_PICKLE_CANDIDATES + b"\x8c\x01x."

    def probe(context: api._NestedProbe) -> bool:
        return api._literal_value_has_raw_nested_security_pickle(
            value, fail_closed_on_candidate_budget=not decoded, probe=context
        )

    assert not probe(api._NestedProbe())
    assert probe(api._NestedProbe(depth=api._MAX_NESTED_LITERAL_SCAN_DEPTH))
    # Enough for the initial candidates, but not the nested literal.
    assert probe(api._NestedProbe(remaining=[api._MAX_RAW_NESTED_PICKLE_CANDIDATES + 4]))


def test_zip_limits_inside_literal_inspection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "checkpoint.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", "3")
        archive.writestr("archive/data.pkl", b"(Vstorage\nctorch\nByteStorage\nV0\nVcpu\nK\x04tQ.")
        archive.writestr("archive/data/0", b"C\x01x.")
    assert "archive/data/0" not in scan_file(path).metadata["pickle_files"]
    with monkeypatch.context() as limited:
        limited.setattr(api, "_MAX_NESTED_PROBE_WORK", 2)
        report = scan_file(path)
        assert any(member["source"].endswith("archive/data/0") for member in report.metadata["member_reports"])
    original = api._NestedProbe.exhausted

    def expire(probe: api._NestedProbe) -> bool:
        if probe.depth and probe.deadline is not None:
            probe.deadline = 0
        return original(probe)

    monkeypatch.setattr(api._NestedProbe, "exhausted", expire)
    report = scan_file(path)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.UNKNOWN
    assert any(notice.code == "pytorch_zip_scan_timeout" for notice in report.notices)


def _storage_id(size: int) -> bytes:
    return b"(Vstorage\nctorch\nByteStorage\nV0\nVcpu\nI" + str(size).encode() + b"\ntQ"


def _checkpoint(path: Path, metadata: bytes, storage: bytes) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", "3")
        archive.writestr("archive/data.pkl", metadata)
        archive.writestr("archive/data/0", storage)


@pytest.mark.parametrize("key", [b"K\x01", b"K\x01\x85", b"K\x01" + b"\x85" * 26, _SHARED])
@pytest.mark.parametrize("reference_first", [False, True])
def test_key_rejection_cannot_hide_storage(tmp_path: Path, key: bytes, reference_first: bool) -> None:
    path = tmp_path / "model.pt"
    encoded = base64.b64encode(b"cposix\nsystem\n)R.")
    blob = b"C" + bytes([len(encoded)]) + encoded + b"."
    pid = _storage_id(len(blob))
    mapping = b"}" + key + (pid + b"s." if reference_first else b"NsVnext\n" + pid + b"s.")
    _checkpoint(path, mapping, blob)
    report = scan_file(path, enrich_call_graph=False)
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(
        f.rule_code == "DANGEROUS_CALL" and f.location and "archive/data/0" in f.location for f in report.findings
    )
    _checkpoint(path, mapping, bytes(len(blob)))
    benign = scan_file(path, enrich_call_graph=False)
    assert "archive/data/0" not in benign.metadata["pickle_files"]
    if key != _SHARED:
        assert benign.status == ScanStatus.COMPLETE
        assert benign.verdict == SafetyVerdict.CLEAN
    else:
        assert benign.status == ScanStatus.INCONCLUSIVE
        assert benign.verdict == SafetyVerdict.SUSPICIOUS
        assert any(n.code == "pytorch_zip_storage_reference_validation_failed" for n in benign.notices)


@pytest.mark.parametrize("referenced", [False, True])
@pytest.mark.parametrize("header", [b"", b"\x80\x04"])
def test_trailing_streams_do_not_depend_on_recursion_limit(header: bytes, tmp_path: Path, referenced: bool) -> None:
    path = tmp_path / "model.pt"
    blob = b"N." * 512 + header + b"cos\nsystem\n."
    _checkpoint(path, _storage_id(len(blob)) + b"." if referenced else b"N.", blob)
    report = scan_file(path)
    assert "archive/data/0" in report.metadata["pickle_files"]
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.location and "archive/data/0" in f.location for f in report.findings)


def test_prefix_recognizer_shares_work_and_deadline() -> None:
    noise = b"N." * 32 + b"!"
    assert not api._looks_like_proto0_or_1_pickle(noise, sample_is_prefix=False, probe=api._NestedProbe())
    assert api._looks_like_proto0_or_1_pickle(noise, sample_is_prefix=False, probe=api._NestedProbe(remaining=[2]))
    with pytest.raises(api._PytorchZipDeadlineExceeded):
        api._looks_like_proto0_or_1_pickle(noise, sample_is_prefix=False, probe=api._NestedProbe(deadline=0))


@pytest.mark.parametrize("scalar", [b"N.", b"I1\n."])
def test_deferred_padding_probe_keeps_member_budget(tmp_path: Path, scalar: bytes) -> None:
    path = tmp_path / "model.pt"
    blob = scalar + bytes(api._TRUSTED_STORAGE_PICKLE_PROBE_BYTES)
    _checkpoint(path, _storage_id(len(blob)) + b".", blob)
    with patch.object(api, "_probe_zip_entry", wraps=api._probe_zip_entry) as inspect:
        report = scan_file(path, enrich_call_graph=False)
    probes = [call.kwargs["probe"] for call in inspect.call_args_list if call.args[1].filename == "archive/data/0"]
    assert len(probes) >= 2
    assert all(probe is probes[0] for probe in probes)
    assert probes[0].remaining[0] < api._MAX_NESTED_PROBE_WORK
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN


@pytest.mark.parametrize("op", [b"p", b"g"])
def test_textual_memo_indices_are_bounded(op: bytes) -> None:
    payload = b"N" + op + str(2**65).encode() + b"\n0" + _RECONSTRUCT + b"."
    assert not api._pytorch_storage_keys_from_pickle_bytes(payload).parse_complete
    assert not api._pickle_payload_has_only_safe_numpy_ndarray_reconstruction(payload)
    assert not api._checkpoint_opcodes(payload)
    control = b"Np12345\n0g12345\n0" + _RECONSTRUCT + b"."
    assert api._pytorch_storage_keys_from_pickle_bytes(control).parse_complete
    assert api._pickle_payload_has_only_safe_numpy_ndarray_reconstruction(control)
    assert api._checkpoint_opcodes(control)


@pytest.mark.parametrize("field", [b"0", b"cpu"])
def test_storage_fields_are_bounded_before_partial_or_complete_id_lookup(field: bytes) -> None:
    long = b"1" * (api._PROOF_MAX_KEY_LENGTH + 1)
    for pid in (
        _storage_id(4),
        _storage_id(4).replace(b"I4\n", b""),
        b"P('storage', <class 'torch.ByteStorage'>, '0', 'cpu', 4)\n",
    ):
        assert api._pytorch_storage_keys_from_pickle_bytes(pid + b".").referenced_keys == {"0"}
        assert not api._pytorch_storage_keys_from_pickle_bytes(pid.replace(field, long) + b".").parse_complete


def _add_competing_members(z: zipfile.ZipFile, prefix: str) -> None:
    size = api._PICKLE_DISCOVERY_LONG_PROBE_BYTES - 6
    data = b"B" + size.to_bytes(4, "little") + bytes(size) + b"."
    for index in range(64):
        z.writestr(f"{prefix}/{index + 1}", data)


@pytest.mark.parametrize("reference_first", [False, True])
@pytest.mark.parametrize("encoded", [False, True])
def test_rejected_key_prioritizes_storage_without_granting_trust(
    tmp_path: Path, reference_first: bool, encoded: bool
) -> None:
    path = tmp_path / "checkpoint.pt"
    blob = b"cposix\nsystem\n)R."
    if encoded:
        value = base64.b64encode(blob)
        blob = b"C" + bytes([len(value)]) + value + b"."
    pid = _storage_id(len(blob))
    mapping = b"}" + _SHARED + (pid + b"s." if reference_first else b"NsVnext\n" + pid + b"s.")
    proof = api._pytorch_storage_keys_from_pickle_bytes(mapping)
    assert not proof.parse_complete and not proof.referenced_keys
    assert proof.unverified_keys == {"0"}
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", "3")
        archive.writestr("archive/data.pkl", mapping)
        _add_competing_members(archive, "archive/data")
        archive.writestr("archive/data/0", blob)
    report = scan_file(path, enrich_call_graph=False)
    assert "archive/data/0" in report.metadata["pickle_files"]
    assert report.status == ScanStatus.INCONCLUSIVE
    assert report.verdict == SafetyVerdict.MALICIOUS
    assert any(f.rule_code == "DANGEROUS_CALL" and "archive/data/0" in (f.location or "") for f in report.findings)
    assert any(n.code == "pytorch_zip_storage_reference_validation_failed" for n in report.notices)


@pytest.mark.parametrize("expanded", [False, True])
@pytest.mark.parametrize("dangerous", [False, True])
def test_integer_prefix_preserves_detection_at_window_boundary(tmp_path: Path, expanded: bool, dangerous: bool) -> None:
    path = tmp_path / "checkpoint.pt"
    prefix = (b"I" + b"1" * 61 + b"\n.") * 1024 if expanded else b"I1111111111111\n." * 256
    blob = prefix + (b"cposix\nsystem\n)R." if dangerous else b"N.")
    _checkpoint(path, _storage_id(len(blob)) + b".", blob)
    if not expanded:
        with zipfile.ZipFile(path, "a") as archive:
            # These unrelated members are eligible for the long discovery probe.
            for index in range(64):
                archive.writestr(f"archive/member{index}", b"N!" + bytes(api._PICKLE_DISCOVERY_LONG_PROBE_BYTES - 2))
    report = scan_file(path, enrich_call_graph=False)
    assert "archive/data/0" in report.metadata["pickle_files"]
    assert any(f.rule_code == "DANGEROUS_CALL" for f in report.findings) is dangerous
    assert (report.verdict == SafetyVerdict.MALICIOUS) is dangerous
    assert report.status == (ScanStatus.COMPLETE if expanded else ScanStatus.INCONCLUSIVE)


def _numpy_memo_reconstruction(write: bytes, get: bytes, slot: int, shape: bytes) -> bytes:
    return (
        b"\x80\x04cnumpy._core.multiarray\n_reconstruct\ncnumpy\nndarray\nK\x00\x85q"
        + bytes([slot])
        + b"0"
        + shape
        + write
        + b"0"
        + get
        + b"C\x01b\x87R."
    )


@pytest.mark.parametrize("slot", [0, 1])
@pytest.mark.parametrize("benign", [False, True])
def test_numpy_proof_normalizes_boolean_memo_operands(slot: int, benign: bool) -> None:
    # Overwrite the safe shape (0,) with either a safe tuple (1,) or the scalar 1.
    shape = b"K\x01\x85" if benign else b"K\x01"
    get = b"h" + bytes([slot])
    canonical = _numpy_memo_reconstruction(b"q" + bytes([slot]), get, slot, shape)
    padded = _numpy_memo_reconstruction(f"p0{slot}\n".encode(), get, slot, shape)
    padded_read = _numpy_memo_reconstruction(b"q" + bytes([slot]), f"g0{slot}\n".encode(), slot, shape)
    for payload in (canonical, padded, padded_read):
        assert api._pickle_payload_has_only_safe_numpy_ndarray_reconstruction(payload) is benign

    # Trust depends on installed NumPy. Equivalent operands must produce the
    # same enriched verdict, and an unsafe shape must never lose its warning.
    report = scan_bytes(padded)
    control = scan_bytes(canonical)
    assert (report.status, report.verdict) == (control.status, control.verdict)
    if find_spec("numpy") is None:
        assert report.status == ScanStatus.INCONCLUSIVE
        assert any(n.code == "call_graph_source_unavailable" for n in report.notices)
    else:
        assert report.status == ScanStatus.COMPLETE
    if not benign:
        assert report.verdict != SafetyVerdict.CLEAN
        assert any(f.rule_code == "NON_ALLOWLISTED_GLOBAL" for f in report.findings)


@pytest.mark.parametrize("write", [b"p-1\n", b"p9223372036854775808\n", b"p0\x00junk\n"])
def test_numpy_proof_rejects_unresolved_memo_write(write: bytes) -> None:
    payload = _numpy_memo_reconstruction(write, b"h\x00", 0, b"K\x01")
    assert not api._pickle_payload_has_only_safe_numpy_ndarray_reconstruction(payload)


def test_numpy_proof_keeps_int_boolean_distinct_from_memo_index() -> None:
    payload = _numpy_memo_reconstruction(b"p00\n", b"h\x00", 0, b"I01\n\x85")
    assert not api._pickle_payload_has_only_safe_numpy_ndarray_reconstruction(payload)


@pytest.mark.parametrize("prefix", [b"p00\n", b"g01\n0"])
def test_numpy_proof_rejects_empty_stack_or_unknown_memo(prefix: bytes) -> None:
    assert not api._pickle_payload_has_only_safe_numpy_ndarray_reconstruction(prefix + _RECONSTRUCT + b".")


def test_competing_expansions_do_not_starve_small_sibling(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "checkpoint.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", b"3\n")
        archive.writestr("archive/data.pkl", b"}" + _SHARED + b"Ns.")
        archive.writestr("archive/data/0", b"B\x00\x04\x00\x00" + bytes(1024) + b".")
        archive.writestr("archive/data/99", b"cposix\nsystem\nVtrue\n\x85R.")
    monkeypatch.setattr(api, "_MAX_PYTORCH_ZIP_PICKLE_DISCOVERY_PROBE_BYTES", 256)
    report = scan_file(path, enrich_call_graph=False)
    assert report.status is ScanStatus.INCONCLUSIVE
    assert any(f.location and "data/99" in f.location and f.rule_code == "DANGEROUS_CALL" for f in report.findings)


def test_expired_member_probe_stops_frame_walk() -> None:
    token = api._member_probe.set(api._NestedProbe(deadline=0))
    try:
        with pytest.raises(api._PytorchZipDeadlineExceeded):
            api._has_security_relevant_opcode_in_incomplete_frame(b"N" * 1024 + b".")
    finally:
        api._member_probe.reset(token)


def test_stack_validation_discards_output_and_checks_deadline() -> None:
    probe = api._NestedProbe()
    sink = api._ValidationSink(probe)
    written = sink.write("N")
    assert written == 1
    assert sink.tell() == 0
    probe.deadline = 0
    with pytest.raises(api._PytorchZipDeadlineExceeded):
        for _ in range(256):
            sink.write("N")


@pytest.mark.parametrize("key", [b"L18446744073709551616L\n", b"cbuiltins\nint\n"])
def test_ordinary_nontext_key_retains_storage_validation(tmp_path: Path, key: bytes) -> None:
    path = tmp_path / "ordinary.pt"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("archive/version", "3")
        z.writestr("archive/data.pkl", b"}" + key + _storage_id(4) + b"s.")
        z.writestr("archive/data/0", bytes(4))
    report = scan_file(path)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN


@pytest.mark.parametrize("other,valid", [(b"I-2\n", False), (b"I-3\n", True)])
def test_both_replays_bound_collisions_across_batches(other: bytes, valid: bool) -> None:
    mapping = b"}"
    for i in range(32):
        mapping += b"(" + b"".join(other if i & (1 << n) else b"I-1\n" for n in range(5)) + b"tNs"
    assert api._pytorch_storage_keys_from_pickle_bytes(mapping + b".").parse_complete is valid
    assert api._pickle_payload_has_only_safe_numpy_ndarray_reconstruction(mapping + b"0" + _RECONSTRUCT + b".") is valid


def test_observed_storage_expands_before_smaller_unreferenced_literals(tmp_path: Path) -> None:
    path = tmp_path / "competing.pt"
    size = api._PICKLE_DISCOVERY_LONG_PROBE_BYTES - 64
    literal = b"B" + size.to_bytes(4, "little") + bytes(size)
    blob = literal + b"0cposix\nsystem\n)R."
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", "3")
        archive.writestr("archive/data.pkl", b"}" + _SHARED + _storage_id(len(blob)) + b"s.")
        for i in range(65):
            archive.writestr(f"archive/data/{i + 1}", literal + b".")
        archive.writestr("archive/data/0", blob)
    report = scan_file(path, enrich_call_graph=False)
    assert report.status == ScanStatus.INCONCLUSIVE
    assert any(f.rule_code == "DANGEROUS_CALL" and "archive/data/0" in (f.location or "") for f in report.findings)


def test_frame_detection_inherits_expired_member_deadline() -> None:
    token = api._member_probe.set(api._NestedProbe(deadline=0))
    try:
        with pytest.raises(api._PytorchZipDeadlineExceeded):
            api._contains_pickle_frame_opcode(b"N.")
    finally:
        api._member_probe.reset(token)


def test_existing_proof_key_does_not_consume_collision_budget() -> None:
    import sys

    keys = api._ProofKeys()
    for i in range(16):
        keys.check(i * sys.hash_info.modulus)
    keys.check(0)
    with pytest.raises(ValueError, match="colliding"):
        keys.check(16 * sys.hash_info.modulus)


@pytest.mark.parametrize("shared", [False, True])
def test_proof_collision_limit_tracks_one_memoized_dictionary(shared: bool) -> None:
    import sys

    # Across separate dictionaries a one-entry bucket is cheap. Reusing a
    # memoized dictionary must charge SETITEM and SETITEMS together.
    mapping = b"}q\x000"
    for index in range(17):
        mapping += b"h\x00" if shared else b"}"
        key = b"L%dL\n" % (index * sys.hash_info.modulus)
        mapping += b"(" + key + b"Nu0" if index % 2 else key + b"Ns0"
    assert api._pytorch_storage_keys_from_pickle_bytes(mapping + b"N.").parse_complete is not shared
    assert api._pickle_payload_has_only_safe_numpy_ndarray_reconstruction(mapping + _RECONSTRUCT + b".") is not shared


@pytest.mark.parametrize("name", [b"long", b"unicode", b"list"])
@pytest.mark.parametrize("protocol", [2, 3])
def test_protocol_two_symbolic_builtin_keys(name: bytes, protocol: int) -> None:
    mapping = bytes([128, protocol]) + b"}c__builtin__\n" + name + b"\nNs"
    assert api._pytorch_storage_keys_from_pickle_bytes(mapping + b".").parse_complete is (protocol == 2)
    assert api._pickle_payload_has_only_safe_numpy_ndarray_reconstruction(mapping + b"0" + _RECONSTRUCT + b".") is (
        protocol == 2
    )


def test_rejected_key_retains_unverified_pid_from_complete_sibling() -> None:
    parsed = api._pytorch_storage_keys_from_pickle_bytes(b"}" + _SHARED + b"Ns." + _storage_id(4) + b".")
    assert not parsed.parse_complete
    assert not parsed.referenced_keys
    assert parsed.unverified_keys == {"0"}


@pytest.mark.parametrize("name", [b"long", b"unicode", b"list"])
def test_protocol_two_type_keys_preserve_checkpoint_verdict(tmp_path: Path, name: bytes) -> None:
    path = tmp_path / "types.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", "3")
        archive.writestr("archive/data.pkl", b"\x80\x02}c__builtin__\n" + name + b"\n" + _storage_id(4) + b"s.")
        archive.writestr("archive/data/0", bytes(4))
    report = scan_file(path)
    assert report.status == ScanStatus.COMPLETE
    assert report.verdict == SafetyVerdict.CLEAN


def test_repeated_tensor_definitions_share_one_replay() -> None:
    from modelaudit_picklescan._source_parser import scan_budget

    header = b"ctorch._utils\n_rebuild_tensor_v2\n"
    block = header + b")R0"
    payload = block * 12 + b"N."
    # Exercise every position even when the installed torch is trusted.
    ref = {"module": "torch._utils", "name": "_rebuild_tensor_v2"}
    positions = range(0, len(block) * 12, len(block))
    report = PickleReport(
        source="tensor.pkl",
        status=ScanStatus.COMPLETE,
        verdict=SafetyVerdict.SUSPICIOUS,
        findings=tuple(
            Finding("tensor", Severity.WARNING, rule_code="NON_ALLOWLISTED_GLOBAL", details={**ref, "position": pos})
            for pos in positions
        ),
        metadata={"callable_invocations": [{**ref, "global_position": pos} for pos in positions]},
    )
    with (
        patch.object(api, "_distribution_owns_module", return_value=True),
        patch.object(api, "import_only_reference_is_proven_trusted_for_pickle_invocation", return_value=True),
        patch.object(api, "_checkpoint_opcodes", wraps=api._checkpoint_opcodes) as replay,
    ):
        assert not api._ordinary_checkpoint_positions(report, payload, False)
        assert replay.call_count == 1
    call = b"(K\x00Qccollections\nOrderedDict\n)RtR0"
    valid = header + b"q\x00" + call
    assert api._checkpoint_tensor_positions(valid + b"h\x00" + call + b"N.") == {0}
    assert not api._checkpoint_tensor_positions(valid + b"h\x00)R.")
    with scan_budget(0), pytest.raises(TimeoutError):
        api._checkpoint_tensor_positions(valid + b"N.")
