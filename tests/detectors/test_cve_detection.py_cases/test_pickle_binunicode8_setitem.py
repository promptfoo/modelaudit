import pickle
import struct
from pathlib import Path
from unittest.mock import Mock

import pytest

from modelaudit.scanner_results import INCONCLUSIVE_SCAN_OUTCOME, Issue, IssueSeverity, ScanResult
from modelaudit.scanners import pickle_scanner
from modelaudit.scanners.pickle_scanner import PickleScanner
from tests._pickle_binunicode8_probe import _RebuildTensorProbe


def _binunicode8(value: str) -> bytes:
    encoded = value.encode("utf-8")
    return b"\x8d" + len(encoded).to_bytes(8, "little") + encoded


def _stack_global(module: str, name: str) -> bytes:
    return _binunicode8(module) + _binunicode8(name) + b"\x93"


CVE = "CVE-2026-24747"
PROBE_MODULE = _RebuildTensorProbe.__module__
REBUILD_GLOBAL = _stack_global(PROBE_MODULE, "_rebuild_tensor_probe")
REBUILD_RESULT = REBUILD_GLOBAL + b")R"
SYSTEM_GLOBAL = _stack_global("os", "system")
SYSTEM_RESULT = SYSTEM_GLOBAL + b")R"
ESCAPED_REBUILD = b"S'\\x74orch._utils'\nS'\\x5frebuild_tensor_v2'\n\x93)R"
KEY = _binunicode8("key")
VALUE = _binunicode8("value")
SETITEM = KEY + VALUE + b"s"
REBUILD_KEY = _binunicode8("_rebuild_tensor")


def _scan(tmp_path: Path, payload: bytes) -> ScanResult:
    path = tmp_path / "model.pkl"
    path.write_bytes(payload)
    return PickleScanner().scan(str(path))


def _analyze_without_metadata(payload: bytes) -> ScanResult:
    result = ScanResult(scanner_name="pickle")
    PickleScanner()._analyze_cve_patterns(payload, result)
    return result


def _issues(result: ScanResult) -> list[Issue]:
    return [issue for issue in result.issues if CVE in issue.message or CVE in str(issue.details)]


def _require_setitem(
    result: ScanResult,
    check_name: str,
    index: int,
    offset: int,
    incomplete: bool,
) -> Issue:
    [issue] = _issues(result)
    assert issue.rule_code == "S209"
    assert issue.severity == IssueSeverity.CRITICAL
    assert issue.details["cve_id"] == CVE
    assert issue.details["pickle_stream_index"] == index
    assert issue.details["pickle_stream_offset"] == offset
    assert issue.details["pickle_stream_parse_incomplete"] is incomplete
    assert any(check.name == f"{CVE} {check_name}" and check.rule_code == "S209" for check in result.checks)
    return issue


def _require_rebuild(result: ScanResult, *, index: int = 0, offset: int = 0, incomplete: bool = False) -> None:
    issue = _require_setitem(result, "Pattern Detection", index, offset, incomplete)
    assert "_rebuild_tensor" in issue.details["patterns_matched"]
    assert "SETITEM opcode" in issue.details["patterns_matched"]


def _require_system(result: ScanResult, *, index: int = 0, offset: int = 0, incomplete: bool = False) -> None:
    issue = _require_setitem(result, "SETITEM Abuse Detection", index, offset, incomplete)
    assert issue.details["associated_global"] == "os.system"
    assert issue.details["patterns_matched"] == ["os.system", "SETITEM opcode"]
    assert issue.details["pattern_type"] == "setitem_near_dangerous_global"
    assert "os.system" in issue.message


@pytest.mark.parametrize(
    ("update", "key"),
    [
        (SETITEM, "key"),
        (b"(" + KEY + VALUE + b"u", "key"),
        (b"}b" + SETITEM, "key"),
        (b"F1.25\n" + VALUE + b"s", 1.25),
        (b"G" + struct.pack(">d", 1.25) + VALUE + b"s", 1.25),
    ],
    ids=["setitem", "setitems", "after-build", "float-key", "binfloat-key"],
)
def test_setitem_mutates_rebuild_result(tmp_path: Path, update: bytes, key: str | float) -> None:
    payload = b"\x80\x04" + REBUILD_RESULT + update + b"."
    loaded = pickle.loads(payload)
    assert isinstance(loaded, _RebuildTensorProbe)
    assert loaded.values == {key: "value"}
    _require_rebuild(_scan(tmp_path, payload))


@pytest.mark.parametrize(
    "payload",
    [
        b"\x80\x04" + REBUILD_GLOBAL + b")}\x92" + SETITEM + b".",
        b"\x80\x02(" + REBUILD_GLOBAL + b"o" + SETITEM + b".",
        b"\x80\x02(i" + PROBE_MODULE.encode() + b"\n_rebuild_tensor_probe\n" + SETITEM + b".",
        b"\x80\x05" + REBUILD_RESULT + b"Popaque\n" + VALUE + b"s.",
        b"\x80\x05" + REBUILD_RESULT + b"\x82\x01" + VALUE + b"s.",
        b"\x80\x05" + REBUILD_RESULT + b"\x97" + VALUE + b"s.",
        b"\x80\x04" + REBUILD_RESULT + b"(N1" + SETITEM + b".",
    ],
    ids=["newobj-ex", "obj", "inst", "persistent-key", "extension-key", "buffer-key", "pop-mark"],
)
def test_stack_operations_preserve_rebuild_target(payload: bytes) -> None:
    _require_rebuild(_analyze_without_metadata(payload))


def test_setitem_target_survives_many_stack_operations(tmp_path: Path) -> None:
    payload = b"\x80\x04" + SYSTEM_RESULT + b"N0" * 40 + SETITEM + b"."
    _require_system(_scan(tmp_path, payload))


@pytest.mark.parametrize("updates", [b"h\x01h\x02s" * 64, b"(" + b"h\x01h\x02" * 64 + b"u"])
def test_unknown_target_classifies_memoized_documentation_once(monkeypatch: pytest.MonkeyPatch, updates: bytes) -> None:
    check = Mock(wraps=pickle_scanner._is_primarily_documentation)
    monkeypatch.setattr(pickle_scanner, "_is_primarily_documentation", check)
    # Slot zero belongs to a preceding stream. Replace slot two after repeated negative matches.
    doc = _binunicode8("# _rebuild_tensor\n" * 64)
    stream = b"h\x00" + SYSTEM_GLOBAL + b"q\x010" + doc + b"q\x020" + updates
    analysis = pickle_scanner._analyze_pickle_setitem_entries(stream + REBUILD_KEY + b"q\x020" + b"h\x01h\x02s")
    assert analysis.parse_incomplete and analysis.system and analysis.rebuild
    assert check.call_count == 2


def test_mixed_setitem_targets_keep_both_sources_in_one_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    analysis = Mock(wraps=pickle_scanner._analyze_pickle_setitem_entries)
    monkeypatch.setattr(pickle_scanner, "_analyze_pickle_setitem_entries", analysis)
    # Memoize the rebuild result, update the system result, then retrieve and update the rebuild result.
    payload = b"\x80\x04" + REBUILD_RESULT + b"\x94" + SYSTEM_RESULT + SETITEM + b"h\x00" + SETITEM + b"."
    result = _analyze_without_metadata(payload)
    _require_system(result)
    [attribution] = result.metadata["cve_attributions"]
    assert attribution["patterns_matched"] == ["_rebuild_tensor", "SETITEM opcode"]
    analysis.assert_called_once()


@pytest.mark.parametrize(
    "update",
    [
        REBUILD_KEY + SYSTEM_GLOBAL + b"s",
        b"(" + REBUILD_KEY + SYSTEM_GLOBAL + b"u",
        # A literal following a rebuild result must not mask a later system result.
        b"(" + REBUILD_RESULT + VALUE + KEY + SYSTEM_RESULT + b"u",
    ],
)
def test_unknown_target_promotes_both_sources_only_on_parse_error(update: bytes) -> None:
    prefix = pickle.dumps(None, protocol=4)
    payload = prefix + b"\x80\x04h\x01" + update
    assert not _issues(_analyze_without_metadata(payload + b"."))
    result = _analyze_without_metadata(payload)
    _require_system(result, index=1, offset=len(prefix), incomplete=True)
    [attribution] = result.metadata["cve_attributions"]
    assert attribution["patterns_matched"] == ["_rebuild_tensor", "SETITEM opcode"]


def test_later_unknown_system_entry_preserves_confirmed_rebuild_until_parse_error() -> None:
    prefix = b"\x80\x04" + REBUILD_RESULT + SETITEM + b"."
    payload = prefix + b"\x80\x04h\x01" + KEY + SYSTEM_GLOBAL + b"s"
    _require_rebuild(_analyze_without_metadata(payload + b"."))
    _require_system(_analyze_without_metadata(payload), index=1, offset=len(prefix), incomplete=True)


def test_escaped_globals_need_no_preexisting_opcode_or_import_metadata() -> None:
    update = b"S'key'\nS'value'\ns."
    _require_system(_analyze_without_metadata(b"S'\\x6f\\x73'\nS'\\x73ystem'\n\x93)R" + update))
    _require_rebuild(_analyze_without_metadata(ESCAPED_REBUILD + update))


@pytest.mark.parametrize(
    "mapping",
    [b"}", _stack_global("builtins", "dict") + b")R", _stack_global("collections", "OrderedDict") + b")R"],
    ids=["empty-dict", "dict-constructor", "ordered-dict"],
)
def test_rebuild_name_as_mapping_key_is_not_a_target(tmp_path: Path, mapping: bytes) -> None:
    entry = REBUILD_KEY + _binunicode8("ordinary value")
    payload = b"\x80\x04" + mapping + entry + b"s(" + entry + b"u."
    assert not _issues(_scan(tmp_path, payload))


@pytest.mark.parametrize("value", [_stack_global("torch._utils", "_rebuild_tensor_v2"), SYSTEM_GLOBAL])
def test_global_as_mapping_value_is_not_a_target(tmp_path: Path, value: bytes) -> None:
    payload = b"\x80\x04}" + KEY + value + b"s(" + _binunicode8("ordinary key") + value + b"u."
    assert not _issues(_scan(tmp_path, payload))


@pytest.mark.parametrize("payload", [b"\x80\x04}" + SETITEM + b".", b"\x80\x04]NaK\x00" + REBUILD_KEY + b"s."])
def test_ordinary_dict_and_list_updates(tmp_path: Path, payload: bytes) -> None:
    assert not _issues(_scan(tmp_path, payload))


def test_byte_literals_do_not_form_stack_global_names() -> None:
    operands = b"B\x02\x00\x00\x00osB\x06\x00\x00\x00system"
    payload = b"\x80\x04" + operands + b"\x93"
    assert pickle_scanner._pickle_opcode_summary(payload + b".")["dangerous_globals"] == []
    assert not _issues(_analyze_without_metadata(payload + b")R" + SETITEM + b"."))


def test_mixed_padding_preserves_later_rebuild_stream(tmp_path: Path) -> None:
    prefix = pickle.dumps({"safe": True}, protocol=4) + b"\x00\t\n\x0b\x0c\r "
    result = _scan(tmp_path, prefix + b"\x80\x04" + REBUILD_RESULT + SETITEM + b".")
    _require_rebuild(result, index=1, offset=len(prefix))


@pytest.mark.parametrize(("separator", "index"), [(b"Z", 1), (b"B", 2), (b"X", 2)])
def test_unrecognized_and_failed_stream_probes_have_distinct_indices(separator: bytes, index: int) -> None:
    prefix = pickle.dumps(None, protocol=4) + separator
    result = _analyze_without_metadata(prefix + ESCAPED_REBUILD + SETITEM + b".")
    _require_rebuild(result, index=index, offset=len(prefix))


def test_later_stream_recovers_after_multiple_failed_probes(tmp_path: Path) -> None:
    prefix = pickle.dumps(None, protocol=4) + b"ZBX"
    result = _scan(tmp_path, prefix + ESCAPED_REBUILD + SETITEM + b".")
    _require_rebuild(result, index=3, offset=len(prefix))


def test_protocol_zero_stream_without_separator(tmp_path: Path) -> None:
    prefix = pickle.dumps(None, protocol=4)
    result = _scan(tmp_path, prefix + b"N0ctorch._utils\n_rebuild_tensor_v2\n)R" + SETITEM + b".")
    _require_rebuild(result, index=1, offset=len(prefix))


@pytest.mark.parametrize("padding", [b"", b"\x00\n"])
def test_later_system_stream_uses_rust_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, padding: bytes
) -> None:
    def fail_opcode_summary(_payload: bytes) -> dict[str, object]:
        raise AssertionError("stream-scoped SETITEM analysis should use Rust metadata")

    monkeypatch.setattr(pickle_scanner, "_pickle_opcode_summary", fail_opcode_summary)
    prefix = pickle.dumps({"safe": True}, protocol=4) + padding
    result = _scan(tmp_path, prefix + b"\x80\x04" + SYSTEM_RESULT + SETITEM + b".")
    _require_system(result, index=1, offset=len(prefix))
    assert result.metadata.get("pickle_cve_raw_detector_skipped") is not True


def test_raw_text_after_complete_pickle_cannot_borrow_setitem_metadata(tmp_path: Path) -> None:
    payload = (
        pickle.dumps({"safe": "value"}, protocol=4)
        + b"_rebuild_tensor SETITEM storage_offset nbytes ordinary trailing text"
    )
    result = _scan(tmp_path, payload)
    assert not _issues(result)
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME


def test_tensor_metadata_mismatch_has_its_own_rule(tmp_path: Path) -> None:
    result = _scan(tmp_path, b"ctorch._utils\n_rebuild_tensor_v2\n(Vstorage_size\nVnbytes\ntR.")
    [issue] = _issues(result)
    assert issue.rule_code == "S207"
    assert "PyTorch tensor metadata mismatch indicators" in issue.details["patterns_matched"]
    assert issue.details["pickle_stream_index"] == issue.details["pickle_stream_offset"] == 0
    assert issue.details["pickle_stream_parse_incomplete"] is False
    assert any(check.name == f"{CVE} Pattern Detection" and check.rule_code == "S207" for check in result.checks)


def test_incomplete_update_distinguishes_dict_from_unknown_target(tmp_path: Path) -> None:
    update = REBUILD_KEY + VALUE + b"s"
    assert not _issues(_scan(tmp_path, b"\x80\x04}" + update))
    result = _scan(tmp_path, b"\x80\x04" + update)
    _require_rebuild(result, incomplete=True)
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME


@pytest.mark.parametrize("prefix", [b"]0", b"\x880", b"\x890", b"h\x000"])
def test_incomplete_later_stream_with_discarded_root_fails_closed(tmp_path: Path, prefix: bytes) -> None:
    first = pickle.dumps(None, protocol=4)
    result = _scan(tmp_path, first + prefix + SYSTEM_RESULT + SETITEM)
    _require_system(result, index=1, offset=len(first), incomplete=True)


@pytest.mark.parametrize(
    "target",
    [
        _stack_global("notos", "systematic") + b")R",
        _stack_global(PROBE_MODULE, "not_rebuild_tensor_probe") + b")R",
        _binunicode8("_rebuild_tensor documentation label"),
        REBUILD_GLOBAL,
        b"c" + PROBE_MODULE.encode() + b"\n_rebuild_tensor_probe\n",
    ],
    ids=["system-substring", "rebuild-substring", "literal-target", "stack-global", "global"],
)
def test_setitem_target_must_be_result_of_matching_call(tmp_path: Path, target: bytes) -> None:
    assert not _issues(_scan(tmp_path, b"\x80\x04" + target + SETITEM + b"."))


def test_benign_later_stream_dictionary_remains_clean(tmp_path: Path) -> None:
    first = pickle.dumps({"safe": True}, protocol=4)
    payload = first + b"\x00\n\x80\x04}" + REBUILD_KEY + _binunicode8("ordinary value") + b"s."
    result = _scan(tmp_path, payload)
    assert not _issues(result)
    assert result.metadata["pickle_cve_streams_analyzed"] == 2


@pytest.mark.parametrize(
    ("payload", "calls", "skipped"),
    [
        (pickle.dumps([None] * 2048, protocol=4), 0, True),
        (
            pickle.dumps(
                {
                    "framework": "pytorch",
                    "storage_type": "torch.storage",
                    "binary_metadata": b"\x93\\",
                    "safe": "value",
                },
                protocol=4,
            ),
            0,
            False,
        ),
        (b"\x80\x04}" + REBUILD_KEY + _binunicode8("ordinary value") + b"s.", 1, False),
    ],
    ids=["seedless", "unrelated-seed", "rebuild-key"],
)
def test_stack_passes_only_run_for_setitem_candidates(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, payload: bytes, calls: int, skipped: bool
) -> None:
    analysis = Mock(wraps=pickle_scanner._analyze_pickle_setitem_entries)
    monkeypatch.setattr(pickle_scanner, "_analyze_pickle_setitem_entries", analysis)
    result = _scan(tmp_path, payload)
    assert result.success is True
    assert not _issues(result)
    assert result.metadata.get("pickle_cve_raw_detector_skipped", False) is skipped
    assert analysis.call_count == calls


def test_pickle_cve_streams_reuses_reported_first_stream_extent(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = pickle.dumps({"safe": True}, protocol=4)
    probe = Mock(wraps=pickle_scanner._probe_pickle_stream)
    monkeypatch.setattr(pickle_scanner, "_probe_pickle_stream", probe)
    streams, limit_exceeded = pickle_scanner._pickle_cve_streams(payload, first_stream_extent=len(payload))
    assert streams == (pickle_scanner._PickleCveStream(payload, 0, False),)
    assert limit_exceeded is False
    probe.assert_not_called()


def test_pickle_cve_stream_limit_allows_exact_limit(tmp_path: Path) -> None:
    result = _scan(tmp_path, pickle.dumps(None, protocol=4) * 64)
    assert result.success is True
    assert result.metadata["pickle_cve_streams_analyzed"] == 64
    assert not any(check.name == "Pickle CVE Stream Coverage" for check in result.checks)


@pytest.mark.parametrize(
    "extra",
    [
        pickle.dumps(None, protocol=4),
        b"N0ctorch._utils\n_rebuild_tensor_v2\n)R" + SETITEM,
        b"h\x000N0ctorch._utils\n_rebuild_tensor_v2\n)R" + SETITEM,
    ],
    ids=["complete", "incomplete", "missing-memo"],
)
def test_pickle_cve_stream_limit_fails_closed(tmp_path: Path, extra: bytes) -> None:
    result = _scan(tmp_path, pickle.dumps(None, protocol=4) * 64 + extra)
    assert result.success is False
    assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
    assert "pickle_cve_stream_limit_exceeded" in result.metadata["scan_outcome_reasons"]
    assert result.metadata["pickle_cve_streams_analyzed"] == 64
    assert any(
        check.name == "Pickle CVE Stream Coverage"
        and check.rule_code == "S902"
        and check.details.get("max_streams") == 64
        and check.details.get("analysis_incomplete") is True
        for check in result.checks
    )
