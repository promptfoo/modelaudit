import re
import zipfile
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

import pytest

import modelaudit
from modelaudit.core import determine_exit_code, scan_model_directory_or_file
from modelaudit.scanner_results import IssueSeverity, ScanResult


def test_unrecognized_file_counts_and_completes_progress(tmp_path: Path) -> None:
    path = tmp_path / "weights.abc"
    path.write_bytes(b"unrecognized")
    progress: list[tuple[str, float]] = []
    result = scan_model_directory_or_file(
        str(path), progress_callback=lambda msg, percentage: progress.append((msg, percentage))
    )
    assert result.files_scanned == 1
    assert determine_exit_code(result) == 0
    assert not any("Unknown or unhandled format" in issue.message for issue in result.issues)
    assert any("Scanning file" in msg for msg, _ in progress)
    assert progress[-1][1] == 100


def test_missing_input_is_an_operational_failure(tmp_path: Path) -> None:
    result = scan_model_directory_or_file(str(tmp_path / "missing.pkl"))
    assert not result.success
    assert determine_exit_code(result) == 2
    assert any("not exist" in i.message.lower() for i in result.issues)


def test_mixed_directory_scan_reports_the_malformed_saved_model(tmp_path: Path) -> None:
    raw = tmp_path / "weights.pkl"
    raw.write_bytes(b"\x80\x02N.")
    packed = tmp_path / "weights.pt"
    with zipfile.ZipFile(packed, "w") as archive:
        archive.writestr("version", "3")
        archive.writestr("data.pkl", b"\x80\x02K\x01.")
    model = tmp_path / "model" / "saved_model.pb"
    model.parent.mkdir()
    model.write_bytes(b"tensorflow model content")
    progress: list[tuple[str, float]] = []

    result = scan_model_directory_or_file(
        str(tmp_path), progress_callback=lambda message, percent: progress.append((message, percent))
    )

    assert not result.has_errors
    assert determine_exit_code(result) == 1
    assert result.files_scanned == 3
    assert {Path(asset.path): asset.type for asset in result.assets} == {
        raw: "pickle",
        packed: "pytorch_zip",
        model: "tf_savedmodel",
    }
    assert any(
        issue.location == str(model) and issue.rule_code == "S1102" and issue.severity == IssueSeverity.CRITICAL
        for issue in result.issues
    )
    assert any("Scanning directory" in message for message, _ in progress)
    assert progress[-1][1] == 100


def test_directory_counts_unknown_files_and_scans_nested_weights(tmp_path: Path) -> None:
    raw = tmp_path / "weights.pkl"
    raw.write_bytes(b"I1\n.")
    data = tmp_path / "other.dat"
    data.write_bytes(b"unrecognized")
    weights = tmp_path / "subdir" / "weights.bin"
    weights.parent.mkdir()
    weights.write_bytes(b"test content 3")

    result = scan_model_directory_or_file(str(tmp_path))

    assert result.success
    assert result.files_scanned == 3
    assert {"pickle", "pytorch_binary"} <= set(result.scanner_names)
    assert {Path(asset.path): asset.type for asset in result.assets} == {
        raw: "pickle",
        data: "unknown",
        weights: "pytorch_binary",
    }
    assert not any("Unknown or unhandled format" in issue.message for issue in result.issues)


def test_file_size_budget_includes_equal_size_and_blocks_one_byte_over(tmp_path: Path) -> None:
    path = tmp_path / "weights.pkl"
    path.write_bytes(b"I1\n.")
    allowed = scan_model_directory_or_file(str(path), max_file_size=4, cache_enabled=False)
    assert determine_exit_code(allowed) == 0
    assert (allowed.files_scanned, allowed.bytes_scanned) == (1, 4)
    assert "pickle" in allowed.scanner_names

    blocked = scan_model_directory_or_file(str(path), max_file_size=3, cache_enabled=False)
    assert blocked.has_errors
    assert determine_exit_code(blocked) == 2
    assert (blocked.files_scanned, blocked.bytes_scanned) == (1, 0)
    assert blocked.file_metadata[str(path)].get("operational_error_reason") == "max_file_size_exceeded"
    assert [i.details.get("path") for i in blocked.issues if i.rule_code == "S904"] == [str(path)]


def test_total_size_budget_stops_after_first_overrun(tmp_path: Path) -> None:
    for number in (1, 2, 3):
        (tmp_path / f"{number}.pkl").write_bytes(f"I{number}\n.".encode())

    result = scan_model_directory_or_file(str(tmp_path), max_total_size=4, cache_enabled=False)

    assert not result.success
    assert determine_exit_code(result) == 2
    assert (result.files_scanned, result.bytes_scanned) == (2, 8)
    assert sum("Total scan size limit exceeded" in i.message for i in result.issues) == 1
    assert sum("terminated early due to total size limit" in i.message for i in result.issues) == 1


@pytest.mark.parametrize(
    ("option", "value"), [("timeout", 0), ("max_file_size", -1), ("chunk_size", 0), ("max_total_size", -1)]
)
def test_invalid_config_values(tmp_path: Path, option: str, value: int) -> None:
    path = tmp_path / "model.pkl"
    path.write_bytes(b"I1\n.")
    options: dict[str, Any] = {option: value}
    with pytest.raises(ValueError, match=option):
        scan_model_directory_or_file(str(path), **options)


def test_legacy_issues_merge_and_count_only_actionable_severities() -> None:
    parent = ScanResult(scanner_name="zip")
    parent.bytes_scanned = 13
    parent.add_issue("observed", severity=IssueSeverity.INFO)
    parent.add_issue("review", severity=IssueSeverity.WARNING)
    child = ScanResult(scanner_name="pickle")
    child.bytes_scanned = 29
    child.add_issue("traced", severity=IssueSeverity.DEBUG)
    child.add_issue("invoked", severity=IssueSeverity.CRITICAL)
    parent.merge(child)
    parent.finish(success=True)

    report = parent.to_dict()
    assert report["has_errors"]
    assert report["success"]
    assert report["bytes_scanned"] == 42
    assert [i["message"] for i in report["issues"]] == ["review", "invoked"]
    assert [(c["message"], c["status"]) for c in report["checks"]] == [
        ("observed", "passed"),
        ("review", "failed"),
        ("traced", "passed"),
        ("invoked", "failed"),
    ]


FINGERPRINTS = "call_graph_source_fingerprints"


def _source_snapshot(**fields: Any) -> dict[str, Any]:
    return {
        "reusable": True,
        "search_context": ["/tmp/src"],
        "resolution_context": {"meta_path": ["importlib.PathFinder"], "path_hooks": [], "path_importers": []},
        **fields,
    }


def _merge_snapshots(first: dict[str, Any], second: dict[str, Any]) -> dict[str, Any]:
    parent = ScanResult(scanner_name="pytorch_zip")
    parent._private_metadata[FINGERPRINTS] = first
    child = ScanResult(scanner_name="pickle")
    child._private_metadata[FINGERPRINTS] = second
    parent.merge(child)
    merged = parent.to_dict(include_private_metadata=True)["_private_metadata"][FINGERPRINTS]
    assert isinstance(merged, dict)
    return merged


def _read(fingerprint: str) -> dict[str, Any]:
    return {"read_limit": 1024, "require_complete": True, "fingerprint": fingerprint}


def test_nested_legacy_source_records_merge_into_private_cache_metadata() -> None:
    archive = ScanResult(scanner_name="pytorch_zip")
    for name, digest, read_digest in (("first", "1111", "aaaa"), ("second", "2222", "bbbb")):
        member = ScanResult(scanner_name="pickle")
        source = f"/tmp/src/{name}.py"
        member.metadata[FINGERPRINTS] = _source_snapshot(
            module_sources={name: source},
            fingerprints={source: digest},
            read_fingerprints={source: _read(read_digest)},
        )
        archive.merge(member)

    report = archive.to_dict()
    assert "_private_metadata" not in report
    assert FINGERPRINTS not in report["metadata"]
    fingerprints = archive.to_dict(include_private_metadata=True)["_private_metadata"][FINGERPRINTS]
    assert fingerprints["reusable"] is True
    assert fingerprints["module_sources"] == {"first": "/tmp/src/first.py", "second": "/tmp/src/second.py"}
    assert fingerprints["fingerprints"] == {"/tmp/src/first.py": "1111", "/tmp/src/second.py": "2222"}
    assert fingerprints["read_fingerprints"] == {
        "/tmp/src/first.py": _read("aaaa"),
        "/tmp/src/second.py": _read("bbbb"),
    }


@pytest.mark.parametrize(
    ("field", "key", "first", "second"),
    [
        ("fingerprints", "file.py", "1111", "2222"),
        ("read_fingerprints", "__pycache__", _read("1111"), _read("2222")),
        ("module_sources", "helper", "a.py", "b.py"),
        ("loaded_module_sources", "helper", "a.py", "b.py"),
        ("loaded_package_paths", "helper", ["a"], ["b"]),
        ("loaded_package_resolution_contexts", "helper", ["a=finder1"], ["a=finder2"]),
        ("namespace_package_resolution_contexts", "helper", {"search_path": ["a"]}, {"search_path": ["b"]}),
    ],
)
def test_conflicting_source_bindings_prevent_cache_reuse(field: str, key: str, first: object, second: object) -> None:
    result = _merge_snapshots(_source_snapshot(**{field: {key: first}}), _source_snapshot(**{field: {key: second}}))
    assert result["reusable"] is False
    assert result[field][key] == first


@pytest.mark.parametrize("changed", [{"search_context": ["other"]}, {"resolution_context": {}}, {"reusable": False}])
def test_incompatible_source_context_prevents_cache_reuse(changed: dict[str, object]) -> None:
    assert _merge_snapshots(_source_snapshot(), _source_snapshot(**changed))["reusable"] is False


def test_source_independent_member_keeps_siblings_dependencies() -> None:
    independent = {
        "reusable": True,
        "source_independent": True,
        "fingerprints": {},
        "read_fingerprints": {},
        "module_sources": {},
        "loaded_module_sources": {},
        "loaded_package_paths": {},
    }
    sensitive = _source_snapshot(module_sources={"helper": "helper.py"}, fingerprints={"helper.py": "1111"})
    assert _merge_snapshots(sensitive, independent) == sensitive
    assert _merge_snapshots(independent, sensitive) == sensitive
    critical = {**independent, "critical_references_covered": True}
    assert _merge_snapshots(independent, critical) == critical
    assert _merge_snapshots(critical, independent) == critical


def test_public_version_matches_installed_distribution() -> None:
    try:
        installed = version("modelaudit")
    except PackageNotFoundError:
        assert modelaudit.__version__ == "unknown"
        return
    assert modelaudit.__version__ == installed
    semver_pattern = (
        r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
        r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))"
        r"?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
    )
    assert re.fullmatch(semver_pattern, installed)


def test_conflict_between_legacy_and_private_source_snapshots() -> None:
    parent = ScanResult(scanner_name="pytorch_zip")
    child = ScanResult(scanner_name="pickle")
    legacy = _source_snapshot(read_fingerprints={"file.py": _read("first")})
    private = _source_snapshot(read_fingerprints={"file.py": _read("second"), "extra.py": _read("third")})
    child.metadata[FINGERPRINTS] = legacy
    child._private_metadata[FINGERPRINTS] = private

    parent.merge(child)
    legacy["read_fingerprints"]["file.py"]["fingerprint"] = "changed"
    private["read_fingerprints"]["extra.py"]["fingerprint"] = "changed"

    assert FINGERPRINTS not in parent.metadata
    merged = parent._private_metadata[FINGERPRINTS]
    assert merged["reusable"] is False
    assert merged["read_fingerprints"] == {"file.py": _read("first"), "extra.py": _read("third")}


def test_legacy_source_snapshot_precedes_updates_to_shared_metadata() -> None:
    parent = ScanResult(scanner_name="pytorch_zip")
    child = ScanResult(scanner_name="pickle")
    snapshot = {"reusable": False}
    parent.metadata["context"] = snapshot
    child.metadata[FINGERPRINTS] = snapshot
    child.metadata["context"] = {"reusable": True}

    parent.merge_member_result(child, "data.pkl")

    assert parent.metadata["context"]["reusable"] is True
    assert FINGERPRINTS not in parent.metadata
    assert parent._private_metadata[FINGERPRINTS]["reusable"] is False


def test_source_binding_uses_first_value_from_multi_value_mapping() -> None:
    class Snapshot(dict[str, Any]):
        def items(self) -> Any:
            yield from super().items()
            yield "fingerprints", {"file.py": "new"}

    first = Snapshot(_source_snapshot(fingerprints={"file.py": "original"}))
    merged = _merge_snapshots(first, _source_snapshot(fingerprints={"file.py": "new"}))
    assert merged["fingerprints"] == {"file.py": "original"}
    assert merged["reusable"] is False


@pytest.mark.parametrize("field", ["search_context", "resolution_context"])
def test_merged_source_context_is_the_value_that_was_compared(field: str) -> None:
    class Snapshot(dict[str, Any]):
        reads = 0

        def get(self, key: str, default: Any = None) -> Any:
            if key == field:
                self.reads += 1
                if self.reads > 1:
                    return ["changed"] if key == "search_context" else {"meta_path": ["changed"]}
            return super().get(key, default)

    first = Snapshot(_source_snapshot())
    merged = _merge_snapshots(first, _source_snapshot())
    assert merged["reusable"] is True
    assert merged[field] == first[field]


def test_legacy_source_can_disable_reuse_while_resolving_a_binding() -> None:
    class Snapshot(dict[str, Any]):
        def get(self, key: str, default: Any = None) -> Any:
            if key == "fingerprints":
                self["reusable"] = False
            return super().get(key, default)

    parent = ScanResult(scanner_name="pytorch_zip")
    parent._private_metadata[FINGERPRINTS] = _source_snapshot()
    child = ScanResult(scanner_name="pickle")
    child.metadata[FINGERPRINTS] = Snapshot(_source_snapshot())
    parent.merge(child)
    assert parent._private_metadata[FINGERPRINTS]["reusable"] is False
