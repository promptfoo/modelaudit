"""Tests for the metadata extractor functionality."""

import json
import os
import pickle
import pickletools
import struct
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import modelaudit.metadata_extractor as metadata_extractor_module
from modelaudit.utils import tensorflow_compat
from modelaudit.utils.tensorflow_compat import has_tensorflow_protobuf_stubs as _has_tf_protos


def _record_metadata_scans(monkeypatch: pytest.MonkeyPatch, *, file_size: int | None = None) -> list[str]:
    scanned_paths: list[str] = []

    class FakeScanner:
        name = "fake"

        def extract_metadata(self, file_path: str) -> dict[str, Any]:
            scanned_paths.append(file_path)
            size = Path(file_path).stat().st_size if file_size is None else file_size
            return {"format": "fake", "file_size": size}

    monkeypatch.setattr(
        metadata_extractor_module,
        "get_scanner_for_file",
        lambda _path, _config=None: FakeScanner(),
    )
    return scanned_paths


def _write_safetensors(path: Path, header: dict[str, Any], payload: bytes) -> None:
    header_json = json.dumps(header).encode("utf-8")
    path.write_bytes(struct.pack("<Q", len(header_json)) + header_json + payload)


def test_has_tensorflow_protobuf_stubs_fails_closed_on_probe_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Probe failures should return False instead of raising into scanner routing."""
    import modelaudit.protos

    monkeypatch.setattr(tensorflow_compat, "_HAS_PROTOBUF_STUBS", None)

    def _raise_probe_error() -> bool:
        raise RuntimeError("broken vendored protos")

    monkeypatch.setattr(modelaudit.protos, "_check_vendored_protos", _raise_probe_error)

    assert tensorflow_compat.has_tensorflow_protobuf_stubs() is False
    assert tensorflow_compat._HAS_PROTOBUF_STUBS is False


@pytest.mark.parametrize("table_limit", [1, 10, 12])
def test_cli_metadata_directory_table_limit(tmp_path: Path, table_limit: int) -> None:
    from click.testing import CliRunner

    from modelaudit.cli import cli

    for index in range(12):
        (tmp_path / f"model-{index}.safetensors").write_bytes(struct.pack("<Q", 2) + b"{}")

    result = CliRunner().invoke(cli, ["metadata", str(tmp_path), "--table-limit", str(table_limit)])

    assert result.exit_code == 0, result.output
    assert "Total Files: 12" in result.stdout
    assert result.stdout.count("(safetensors)") == table_limit
    if table_limit < 12:
        assert f"... and {12 - table_limit} more" in result.stdout
    else:
        assert "... and" not in result.stdout


def test_cli_metadata_directory_table_default_limit(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from modelaudit.cli import cli

    for index in range(12):
        (tmp_path / f"model-{index}.safetensors").write_bytes(struct.pack("<Q", 2) + b"{}")

    result = CliRunner().invoke(cli, ["metadata", str(tmp_path)])

    assert result.exit_code == 0, result.output
    assert result.stdout.count("(safetensors)") == 10
    assert "... and 2 more" in result.stdout


@pytest.mark.parametrize("table_limit", ["0", "-1", "10001"])
def test_cli_metadata_rejects_invalid_table_limit(tmp_path: Path, table_limit: str) -> None:
    from click.testing import CliRunner

    from modelaudit.cli import cli

    result = CliRunner().invoke(cli, ["metadata", str(tmp_path), "--table-limit", table_limit])

    assert result.exit_code == 2
    assert "Invalid value for '--table-limit'" in result.output


@pytest.mark.parametrize("output_format", ["json", "yaml"])
def test_cli_metadata_table_limit_preserves_structured_output(tmp_path: Path, output_format: str) -> None:
    from click.testing import CliRunner

    from modelaudit.cli import cli

    for index in range(3):
        (tmp_path / f"model-{index}.safetensors").write_bytes(struct.pack("<Q", 2) + b"{}")

    result = CliRunner().invoke(cli, ["metadata", str(tmp_path), "--format", output_format, "--table-limit", "1"])

    assert result.exit_code == 0, result.output
    if output_format == "json":
        metadata = json.loads(result.stdout)
    else:
        yaml = pytest.importorskip("yaml")
        metadata = yaml.safe_load(result.stdout)
    assert len(metadata["files"]) == 3
    assert metadata["summary"]["total_files"] == 3


def test_cli_metadata_numpy_statistics(tmp_path: Path) -> None:
    from click.testing import CliRunner

    from modelaudit.cli import cli

    np = pytest.importorskip("numpy")
    np.save(tmp_path / "NaN.npy", [1.0, np.nan, np.inf])
    np.save(tmp_path / "Infinity.npy", [-np.inf, np.inf])
    large = 2.0**127
    np.save(tmp_path / "single.npy", np.full(2, large, dtype=np.float32))
    np.save(tmp_path / "half.npy", np.tile(np.array([-1, 1], dtype=np.float16), 50_000))

    result = CliRunner().invoke(cli, ["metadata", str(tmp_path), "--format", "json"])
    assert result.exit_code == 0, result.output
    files = json.loads(result.stdout, parse_constant=pytest.fail)["files"]
    fields = ("min_value", "max_value", "mean_value", "std_value")
    stats = {entry["file"]: [entry[key] for key in fields] for entry in files}
    assert stats["NaN.npy"] == stats["Infinity.npy"] == [None] * 4
    assert stats["single.npy"] == [large, large, large, 0.0]
    assert stats["half.npy"] == [-1.0, 1.0, 0.0, 1.0]


@pytest.mark.parametrize("output_file", [False, True])
def test_cli_metadata_yaml_fallback_keeps_json_output_parseable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    output_file: bool,
) -> None:
    from click.testing import CliRunner

    from modelaudit.cli import cli

    target = tmp_path / "empty.safetensors"
    target.write_bytes(struct.pack("<Q", 2) + b"{}")
    # Exercise the command-level fallback; PyYAML is required for normal CLI startup.
    monkeypatch.setitem(sys.modules, "yaml", None)
    arguments = ["metadata", str(target), "--format", "yaml"]
    output_path = tmp_path / "metadata.json"
    if output_file:
        arguments.extend(["--output", str(output_path)])

    result = CliRunner().invoke(cli, arguments)

    assert result.exit_code == 0, result.output
    assert "PyYAML not installed, falling back to JSON" in result.stderr
    assert "Warning:" not in result.stdout
    metadata = json.loads(output_path.read_text() if output_file else result.stdout)
    assert metadata["file"] == target.name
    assert metadata["format"] == "safetensors"


class TestModelMetadataExtractor:
    """Test the ModelMetadataExtractor class."""

    def setup_method(self) -> None:
        self.extractor = metadata_extractor_module.ModelMetadataExtractor()

    def test_filter_security_metadata_reuses_lowered_keys(self) -> None:
        class CountingKey(str):
            lower_calls = 0

            def lower(self) -> str:
                self.lower_calls += 1
                return super().lower()

        key = CountingKey("risk_profile")

        assert self.extractor._filter_security_metadata({key: True}) == {"risk_profile": True}
        assert key.lower_calls == 1

    def test_extract_metadata_uses_scanner_helper_with_deserialization_config(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Metadata extraction should route through the helper-based scanner lookup."""
        target = tmp_path / "helper-routed.model"
        target.write_bytes(b"placeholder")
        helper_calls: list[tuple[str, dict[str, Any] | None]] = []

        class HelperSelectedScanner:
            def __init__(self) -> None:
                self.name = "helper_selected"

            def extract_metadata(self, file_path: str) -> dict[str, Any]:
                assert file_path == str(target)
                return {"file_size": 123}

        def fake_get_scanner_for_file(path: str, config: dict[str, Any] | None = None) -> HelperSelectedScanner:
            helper_calls.append((path, config))
            return HelperSelectedScanner()

        monkeypatch.setattr(metadata_extractor_module, "get_scanner_for_file", fake_get_scanner_for_file)

        metadata = self.extractor.extract(str(target), allow_deserialization=True)

        assert helper_calls == [(str(target), {"allow_metadata_deserialization": True})]
        assert metadata["format"] == "helper_selected"
        assert metadata["file"] == target.name
        assert metadata["path"] == str(target)
        assert metadata["file_size"] == 123

    def test_extract_metadata_unknown_format(self) -> None:
        """Test metadata extraction with unknown file format."""
        with tempfile.NamedTemporaryFile(suffix=".unknown") as tmp:
            tmp.write(b"some random data")
            tmp.flush()

            metadata = self.extractor.extract(tmp.name)

            assert metadata["format"] == "unknown"
            assert "error" in metadata
            assert metadata["file"] == Path(tmp.name).name

    def test_extract_metadata_basic(self, tmp_path: Path) -> None:
        """Test basic metadata extraction functionality."""
        # Create a simple safetensors file
        header = {"tensor1": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]}}

        st_file = tmp_path / "model.safetensors"
        _write_safetensors(st_file, header, b"\x00" * 16)  # Dummy tensor data

        metadata = self.extractor.extract(str(st_file))

        assert metadata["format"] == "safetensors"
        assert metadata["file_size"] > 0
        assert metadata["tensor_count"] == 1
        assert metadata["total_parameters"] == 4
        assert "tensors" in metadata

    def test_extract_directory_metadata(self, tmp_path: Path) -> None:
        """Test directory metadata extraction."""
        with tempfile.TemporaryDirectory(dir=tmp_path) as temp_dir:
            scan_root = Path(temp_dir)
            # Create multiple test files
            safetensors_file = scan_root / "model.safetensors"
            pkl_file = scan_root / "model.pkl"

            # Create safetensors file
            header = {"test": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}
            _write_safetensors(safetensors_file, header, b"\x00\x00\x00\x00")

            # Create pickle file (empty for simplicity)
            with pkl_file.open("wb") as f:
                pickle.dump({"test": "data"}, f)

            metadata = self.extractor.extract(str(scan_root))

            assert "directory" in metadata
            assert metadata["directory"] == str(scan_root)
            assert metadata["summary"]["total_files"] >= 2
            assert "safetensors" in metadata["summary"]["formats"]
            assert "pickle" in metadata["summary"]["formats"]

    def test_extract_directory_metadata_rejects_symlink_escape(
        self,
        tmp_path: Path,
        requires_symlinks: None,
    ) -> None:
        """Directory metadata extraction should not read symlinks outside the scan root."""
        scan_dir = tmp_path / "scan"
        scan_dir.mkdir()
        outside_dir = tmp_path / "outside"
        outside_dir.mkdir()
        outside_model = outside_dir / "secret.pkl"
        with outside_model.open("wb") as f:
            pickle.dump({"secret": "outside"}, f)

        escaped_link = scan_dir / "model.pkl"
        escaped_link.symlink_to(outside_model)

        metadata = self.extractor.extract(str(scan_dir))

        assert metadata["summary"]["total_files"] == 0
        assert metadata["files"] == [
            {
                "file": "model.pkl",
                "path": str(escaped_link),
                "error": "Path traversal outside metadata directory",
            }
        ]

    def test_extract_directory_metadata_allows_in_root_file_symlinks(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        requires_symlinks: None,
    ) -> None:
        """A symlink to a regular file inside the scan root should remain scannable."""
        scan_dir = tmp_path / "scan"
        scan_dir.mkdir()
        target = scan_dir / "target.fake"
        target.write_bytes(b"metadata")
        linked_model = scan_dir / "linked.fake"
        linked_model.symlink_to(target)
        scanned_paths = _record_metadata_scans(monkeypatch)

        metadata = self.extractor.extract(str(scan_dir))

        assert scanned_paths == [str(linked_model), str(target)]
        assert metadata["summary"]["total_files"] == 2
        assert metadata["summary"]["formats"] == {"fake": 2}
        assert all("error" not in file_metadata for file_metadata in metadata["files"])

    def test_extract_directory_metadata_stops_at_file_budget(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Directory metadata extraction should not scan beyond the aggregate file budget."""
        scan_dir = tmp_path / "scan"
        scan_dir.mkdir()
        for index in range(3):
            (scan_dir / f"model-{index}.fake").write_bytes(b"metadata")
        scanned_paths = _record_metadata_scans(monkeypatch)

        monkeypatch.setattr(metadata_extractor_module, "MAX_METADATA_DIRECTORY_FILES", 2)

        metadata = self.extractor.extract(str(scan_dir))

        assert len(scanned_paths) == 2
        assert metadata["summary"]["total_files"] == 2
        assert metadata["analysis_incomplete"] is True
        assert metadata["scan_outcome"] == "inconclusive"
        assert metadata["scan_outcome_reasons"] == [
            metadata_extractor_module.METADATA_DIRECTORY_BUDGET_REASON,
        ]
        assert metadata["budget_events"][0]["limit"] == "max_files"
        assert metadata["budget_events"][0]["files_considered"] == 2

    def test_extract_directory_metadata_stops_at_byte_budget(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Directory metadata extraction should not scan files that exceed the aggregate byte budget."""
        scan_dir = tmp_path / "scan"
        scan_dir.mkdir()
        first = scan_dir / "a.fake"
        second = scan_dir / "b.fake"
        first.write_bytes(b"123")
        second.write_bytes(b"4567")
        scanned_paths = _record_metadata_scans(monkeypatch)

        monkeypatch.setattr(metadata_extractor_module, "MAX_METADATA_DIRECTORY_BYTES", 5)

        metadata = self.extractor.extract(str(scan_dir))

        assert scanned_paths == [str(first)]
        assert metadata["summary"]["total_files"] == 1
        assert metadata["analysis_incomplete"] is True
        assert metadata["budget_events"][0]["limit"] == "max_bytes"
        assert metadata["budget_events"][0]["bytes_considered"] == 3
        assert metadata["budget_events"][0]["next_file_size"] == 4

    def test_extract_directory_metadata_counts_unstatable_entries_against_file_budget(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Broken links should not bypass the aggregate file budget."""
        scan_dir = tmp_path / "scan"
        scan_dir.mkdir()
        for index in range(3):
            (scan_dir / f"broken-{index}.fake").symlink_to(scan_dir / f"missing-{index}.fake")

        monkeypatch.setattr(metadata_extractor_module, "MAX_METADATA_DIRECTORY_FILES", 2)

        metadata = self.extractor.extract(str(scan_dir))

        assert metadata["analysis_incomplete"] is True
        assert metadata["budget_events"][0]["limit"] == "max_files"
        assert metadata["budget_events"][0]["files_considered"] == 2
        assert len(metadata["files"]) == 2

    def test_extract_directory_metadata_does_not_dispatch_named_pipes(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Special filesystem entries must not reach scanners that may block while opening them."""
        mkfifo = getattr(os, "mkfifo", None)
        if mkfifo is None:
            pytest.skip("named pipes are not supported on this platform")

        scan_dir = tmp_path / "scan"
        scan_dir.mkdir()
        named_pipe = scan_dir / "blocking.pkl"
        mkfifo(named_pipe)
        scanned_paths = _record_metadata_scans(monkeypatch, file_size=0)

        metadata = self.extractor.extract(str(scan_dir))

        assert scanned_paths == []
        assert metadata["summary"]["total_files"] == 0
        assert metadata["files"] == [
            {
                "file": named_pipe.name,
                "path": str(named_pipe),
                "error": metadata_extractor_module.NON_REGULAR_METADATA_ENTRY_ERROR,
            }
        ]

    def test_extract_directory_metadata_does_not_dispatch_symlinks_to_named_pipes(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        requires_symlinks: None,
    ) -> None:
        """Symlinks must not let special filesystem entries reach scanners."""
        mkfifo = getattr(os, "mkfifo", None)
        if mkfifo is None:
            pytest.skip("named pipes are not supported on this platform")

        scan_dir = tmp_path / "scan"
        scan_dir.mkdir()
        named_pipe = scan_dir / "target.pipe"
        mkfifo(named_pipe)
        linked_model = scan_dir / "blocking.pkl"
        linked_model.symlink_to(named_pipe)
        scanned_paths = _record_metadata_scans(monkeypatch, file_size=0)

        metadata = self.extractor.extract(str(scan_dir))

        assert scanned_paths == []
        assert metadata["summary"]["total_files"] == 0
        assert {file_metadata["file"]: file_metadata["error"] for file_metadata in metadata["files"]} == {
            linked_model.name: metadata_extractor_module.NON_REGULAR_METADATA_ENTRY_ERROR,
            named_pipe.name: metadata_extractor_module.NON_REGULAR_METADATA_ENTRY_ERROR,
        }

    def test_extract_directory_metadata_stops_at_depth_budget(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Directory metadata extraction should not scan files below the aggregate depth budget."""
        scan_dir = tmp_path / "scan"
        nested_dir = scan_dir / "level1" / "level2"
        nested_dir.mkdir(parents=True)
        nested_file = nested_dir / "deep.fake"
        nested_file.write_bytes(b"metadata")
        scanned_paths = _record_metadata_scans(monkeypatch)

        monkeypatch.setattr(metadata_extractor_module, "MAX_METADATA_DIRECTORY_DEPTH", 1)

        metadata = self.extractor.extract(str(scan_dir))

        assert scanned_paths == []
        assert metadata["summary"]["total_files"] == 0
        assert metadata["analysis_incomplete"] is True
        assert metadata["budget_events"][0]["limit"] == "max_depth"
        assert metadata["budget_events"][0]["max_depth"] == 1
        assert metadata["budget_events"][0]["observed_depth"] == 2

    def test_extract_directory_metadata_stops_at_empty_directory_entry_budget(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Empty directory trees should remain bounded."""
        scan_dir = tmp_path / "scan"
        scan_dir.mkdir()
        for index in range(3):
            (scan_dir / f"empty-{index}").mkdir()

        monkeypatch.setattr(metadata_extractor_module, "MAX_METADATA_DIRECTORY_ENTRIES", 2)

        metadata = self.extractor.extract(str(scan_dir))

        assert metadata["analysis_incomplete"] is True
        assert metadata["budget_events"][0]["limit"] == "max_entries"
        assert metadata["budget_events"][0]["entries_considered"] == 2

    def test_extract_directory_metadata_bounds_flat_directory_enumeration(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Flat directories should stop enumeration after the bounded sentinel."""
        scan_dir = tmp_path / "scan"
        scan_dir.mkdir()
        yielded_names: list[str] = []

        class FakeEntry:
            def __init__(self, name: str) -> None:
                self.name = name
                self.path = str(scan_dir / name)

            def is_dir(self, *, follow_symlinks: bool = True) -> bool:
                return False

            def is_symlink(self) -> bool:
                return False

            def is_file(self, *, follow_symlinks: bool = True) -> bool:
                return True

        def iter_entries() -> Iterator[FakeEntry]:
            for index in range(100):
                name = f"file-{index}.fake"
                yielded_names.append(name)
                yield FakeEntry(name)

        @contextmanager
        def fake_scandir(_directory: object) -> Iterator[Iterator[FakeEntry]]:
            yield iter_entries()

        monkeypatch.setattr(metadata_extractor_module, "MAX_METADATA_DIRECTORY_FILES", 2)
        extractor_os = SimpleNamespace(**(vars(os) | {"scandir": fake_scandir}))
        monkeypatch.setattr(metadata_extractor_module, "os", extractor_os)

        metadata = self.extractor.extract(str(scan_dir))

        assert yielded_names == ["file-0.fake", "file-1.fake", "file-2.fake"]
        assert metadata["analysis_incomplete"] is True
        assert metadata["budget_events"][0]["limit"] == "max_files"

    def test_extract_directory_metadata_in_budget_preserves_success(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """In-budget directory metadata extraction should not report incomplete coverage."""
        scan_dir = tmp_path / "scan"
        scan_dir.mkdir()
        files = [scan_dir / "a.fake", scan_dir / "b.fake"]
        for path in files:
            path.write_bytes(b"metadata")
        scanned_paths = _record_metadata_scans(monkeypatch)

        monkeypatch.setattr(metadata_extractor_module, "MAX_METADATA_DIRECTORY_FILES", 5)
        monkeypatch.setattr(metadata_extractor_module, "MAX_METADATA_DIRECTORY_BYTES", 100)

        metadata = self.extractor.extract(str(scan_dir))

        assert scanned_paths == [str(path) for path in files]
        assert metadata["summary"]["total_files"] == 2
        assert metadata["summary"]["formats"] == {"fake": 2}
        assert "scan_outcome" not in metadata
        assert "budget_events" not in metadata

    def test_security_only_filter(self, tmp_path: Path) -> None:
        """Test security-only metadata filtering."""
        header = {
            "tensor1": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
            "__metadata__": {"framework": "test", "version": "1.0", "api_key": "SECRET_METADATA_TOKEN"},
        }

        st_file = tmp_path / "model.safetensors"
        _write_safetensors(st_file, header, b"\x00\x00\x00\x00")

        # Test with security_only=True
        metadata = self.extractor.extract(str(st_file), security_only=True)
        full_metadata = self.extractor.extract(str(st_file), security_only=False)

        # Should contain basic info
        assert "file" in metadata
        assert "format" in metadata
        assert "file_size" in metadata

        # Should not contain raw attacker-controlled custom metadata in security-only output.
        assert "custom_metadata" not in metadata
        assert metadata["has_custom_metadata"] is True
        assert metadata["custom_metadata_entry_count"] == 3
        assert metadata["custom_metadata_valid"] is True
        assert metadata["custom_metadata_security_flags"] == ["credential_exposure"]
        assert "SECRET_METADATA_TOKEN" not in json.dumps(metadata, sort_keys=True)

        # Full metadata extraction remains unchanged.
        assert full_metadata["custom_metadata"]["api_key"] == "SECRET_METADATA_TOKEN"
        assert "custom_metadata_security_flags" not in full_metadata

    def test_security_only_directory_omits_custom_metadata_values(self, tmp_path: Path) -> None:
        """Directory security output should summarize custom metadata without exposing values."""
        metadata_owner = "private-training-team"
        metadata_source = "https://example.com/model.bin?download=private"
        header = {
            "tensor1": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
            "__metadata__": {"owner": metadata_owner, "source": metadata_source},
        }
        st_file = tmp_path / "model.safetensors"
        _write_safetensors(st_file, header, b"\x00\x00\x00\x00")

        metadata = self.extractor.extract(str(tmp_path), security_only=True)

        assert metadata["summary"]["total_files"] == 1
        assert len(metadata["files"]) == 1
        file_metadata = metadata["files"][0]
        assert "custom_metadata" not in file_metadata
        assert file_metadata["has_custom_metadata"] is True
        assert file_metadata["custom_metadata_entry_count"] == 2
        serialized = json.dumps(metadata, sort_keys=True)
        assert metadata_owner not in serialized
        assert metadata_source not in serialized

    @pytest.mark.parametrize(
        ("custom_metadata", "expected_type", "expected_invalid_value_count", "expected_flags"),
        [
            (None, "NoneType", None, []),
            ("<script>alert(1)</script>", "str", None, ["suspicious_pattern", "xss_html_injection"]),
            (["not-a-map"], "list", None, []),
            (["https://evil.example/payload"], "list", None, []),
            (["https://evil.example/payload?api_key=SECRET_METADATA_TOKEN"], "list", None, ["credential_exposure"]),
            ({"api_key": "SECRET_METADATA_TOKEN", "owner": 7}, None, 1, ["credential_exposure"]),
        ],
    )
    def test_security_only_reports_invalid_custom_metadata_without_values(
        self,
        tmp_path: Path,
        custom_metadata: Any,
        expected_type: str | None,
        expected_invalid_value_count: int | None,
        expected_flags: list[str],
    ) -> None:
        """Malformed custom metadata should fail closed without exposing its contents."""
        header = {
            "tensor1": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
            "__metadata__": custom_metadata,
        }
        st_file = tmp_path / "malformed-metadata.safetensors"
        _write_safetensors(st_file, header, b"\x00\x00\x00\x00")

        metadata = self.extractor.extract(str(st_file), security_only=True)

        assert "custom_metadata" not in metadata
        assert metadata["has_custom_metadata"] is True
        assert metadata["custom_metadata_valid"] is False
        assert metadata["custom_metadata_security_flags"] == expected_flags
        assert "SECRET_METADATA_TOKEN" not in json.dumps(metadata, sort_keys=True)
        if expected_type is not None:
            assert metadata["custom_metadata_type"] == expected_type
        else:
            assert "custom_metadata_type" not in metadata
        if expected_invalid_value_count is not None:
            assert metadata["custom_metadata_invalid_value_count"] == expected_invalid_value_count
        else:
            assert "custom_metadata_invalid_value_count" not in metadata

    def test_security_only_distinguishes_absent_and_empty_custom_metadata(self, tmp_path: Path) -> None:
        """An empty valid map is distinct from a file without custom metadata."""

        def write_model(path: Path, custom_metadata: dict[str, str] | None, *, include_metadata: bool) -> None:
            header: dict[str, Any] = {
                "tensor1": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
            }
            if include_metadata:
                header["__metadata__"] = custom_metadata
            _write_safetensors(path, header, b"\x00\x00\x00\x00")

        empty_file = tmp_path / "empty.safetensors"
        absent_file = tmp_path / "absent.safetensors"
        write_model(empty_file, {}, include_metadata=True)
        write_model(absent_file, None, include_metadata=False)

        empty_metadata = self.extractor.extract(str(empty_file), security_only=True)
        absent_metadata = self.extractor.extract(str(absent_file), security_only=True)

        assert empty_metadata["has_custom_metadata"] is True
        assert empty_metadata["custom_metadata_entry_count"] == 0
        assert empty_metadata["custom_metadata_valid"] is True
        assert empty_metadata["custom_metadata_security_flags"] == []
        assert "has_custom_metadata" not in absent_metadata
        assert "custom_metadata_valid" not in absent_metadata

    @pytest.mark.parametrize(
        "value",
        [
            "configuration=enabled",
            "versioning=enabled",
            "<div online=true>",
            "<span only=one>",
            "encoded with base64.urlsafe_b64encode",
            "serialized with pickle.dumps for documentation",
            "serialized with marshal.dumps for documentation",
        ],
    )
    def test_safetensors_security_summary_avoids_benign_injection_flags(self, value: str) -> None:
        from modelaudit.scanners.safetensors_scanner import SafeTensorsScanner

        summary = SafeTensorsScanner._summarize_custom_metadata({"description": value})

        assert summary["custom_metadata_security_flags"] == []

    @pytest.mark.parametrize(
        ("value", "expected_flag"),
        [
            ("<script src=https://evil.example/payload.js>", "xss_html_injection"),
            ("<div onclick=alert(1)>", "xss_html_injection"),
            ("<body onload=run()>", "xss_html_injection"),
            ("onclick=alert(1)", "xss_html_injection"),
            ("onload = run()", "xss_html_injection"),
            ("base64.b64decode(payload)", "code_injection"),
            ("pickle.loads(payload)", "code_injection"),
            ("marshal.loads(payload)", "code_injection"),
        ],
    )
    def test_safetensors_security_summary_preserves_executable_injection_flags(
        self,
        value: str,
        expected_flag: str,
    ) -> None:
        from modelaudit.scanners.safetensors_scanner import SafeTensorsScanner

        summary = SafeTensorsScanner._summarize_custom_metadata({"description": value})

        assert expected_flag in summary["custom_metadata_security_flags"]

    def test_safetensors_security_summary_handles_many_unclosed_script_markers(self) -> None:
        from modelaudit.scanners.safetensors_scanner import SafeTensorsScanner

        summary = SafeTensorsScanner._summarize_custom_metadata({"description": "<script" * 10_000})

        assert summary["custom_metadata_security_flags"] == ["suspicious_pattern", "unusually_long_value"]

    def test_format_table_single_file(self) -> None:
        """Test table formatting for single file."""
        from modelaudit.cli import _format_metadata_table

        metadata = {
            "file": "test.safetensors",
            "format": "safetensors",
            "file_size": 1024,
            "tensor_count": 2,
            "custom_metadata": {"framework": "pytorch"},
        }

        output = _format_metadata_table(metadata)

        assert "File: test.safetensors" in output
        assert "Format: safetensors" in output
        assert "Size: 1,024 bytes" in output
        assert "Tensor Count: 2" in output
        assert "framework: pytorch" in output

    def test_format_table_directory(self) -> None:
        """Test table formatting for directory."""
        from modelaudit.cli import _format_metadata_table

        metadata = {
            "directory": "/test/path",
            "summary": {"total_files": 3, "formats": {"safetensors": 2, "pickle": 1}},
            "files": [
                {"file": "model1.safetensors", "format": "safetensors"},
                {"file": "model2.pkl", "format": "pickle"},
            ],
        }

        output = _format_metadata_table(metadata)

        assert "Directory: /test/path" in output
        assert "Total Files: 3" in output
        assert "safetensors: 2" in output
        assert "pickle: 1" in output
        assert "model1.safetensors (safetensors)" in output
        assert "model2.pkl (pickle)" in output

    def test_format_table_directory_surfaces_safetensors_security_summary(self) -> None:
        from modelaudit.cli import _format_metadata_table

        metadata = {
            "directory": "/test/path",
            "summary": {"total_files": 1, "formats": {"safetensors": 1}},
            "files": [
                {
                    "file": "model.safetensors",
                    "format": "safetensors",
                    "has_custom_metadata": True,
                    "custom_metadata_entry_count": 2,
                    "custom_metadata_valid": True,
                    "custom_metadata_security_flags": ["credential_exposure"],
                }
            ],
        }

        output = _format_metadata_table(metadata)

        assert "model.safetensors (safetensors)" in output
        assert "Has Custom Metadata: True" in output
        assert "Custom Metadata Entry Count: 2" in output
        assert "Custom Metadata Valid: True" in output
        assert "Custom Metadata Security Flags: credential_exposure" in output

    def test_format_table_directory_surfaces_incomplete_budget_warning(self) -> None:
        """Default table output should disclose partial metadata extraction."""
        from modelaudit.cli import _format_metadata_table

        metadata = {
            "directory": "/test/path",
            "summary": {"total_files": 1, "formats": {"safetensors": 1}},
            "files": [{"file": "model.safetensors", "format": "safetensors"}],
            "analysis_incomplete": True,
            "budget_events": [{"limit": "max_files"}],
        }

        output = _format_metadata_table(metadata)

        assert "Warning: Metadata extraction is incomplete" in output
        assert "Budget exceeded: max_files" in output

    def test_format_table_directory_surfaces_file_errors(self) -> None:
        """Default table output should not disguise rejected filesystem entries as unknown formats."""
        from modelaudit.cli import _format_metadata_table

        metadata = {
            "directory": "/test/path",
            "summary": {"total_files": 0, "formats": {}},
            "files": [
                {
                    "file": "blocking.pkl",
                    "path": "/test/path/blocking.pkl",
                    "error": metadata_extractor_module.NON_REGULAR_METADATA_ENTRY_ERROR,
                }
            ],
        }

        output = _format_metadata_table(metadata)

        assert f"blocking.pkl (error: {metadata_extractor_module.NON_REGULAR_METADATA_ENTRY_ERROR})" in output

    def test_pickle_metadata_no_deserialization(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """Ensure pickle metadata extraction does not deserialize by default."""
        import pickle

        pkl_file = tmp_path / "test.pkl"
        with open(pkl_file, "wb") as f:
            pickle.dump({"a": 1}, f)

        import pickle as std_pickle

        def fail_load(*_args: Any, **_kwargs: Any) -> None:
            raise AssertionError("pickle.load should not be called during metadata extraction")

        monkeypatch.setattr(std_pickle, "load", fail_load, raising=True)

        metadata = self.extractor.extract(str(pkl_file))

        assert metadata.get("deserialization_skipped") is True
        assert metadata.get("safe_loading") is False

    def test_joblib_metadata_no_deserialization(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """Ensure joblib metadata extraction does not deserialize by default."""
        joblib_mod = pytest.importorskip("joblib")
        joblib_file = tmp_path / "model.joblib"
        joblib_mod.dump({"x": 1}, joblib_file)

        def fail_load(*_args: Any, **_kwargs: Any) -> None:
            raise AssertionError("joblib.load should not be called during metadata extraction")

        monkeypatch.setattr(joblib_mod, "load", fail_load, raising=True)

        metadata = self.extractor.extract(str(joblib_file))

        assert metadata.get("deserialization_skipped") is True
        assert metadata.get("reason") == "Unsafe in-process joblib deserialization is disabled for metadata extraction"

    def test_tf_savedmodel_metadata_no_deserialization(self, tmp_path: Path) -> None:
        """Ensure TensorFlow SavedModel metadata extraction does not deserialize by default."""
        if not _has_tf_protos():
            pytest.skip("TensorFlow protobuf stubs unavailable")

        saved_model_dir = tmp_path / "saved_model"
        saved_model_dir.mkdir()
        saved_model_pb = saved_model_dir / "saved_model.pb"
        saved_model_pb.write_bytes(b"")  # Minimal placeholder

        metadata = self.extractor.extract(str(saved_model_pb))

        assert metadata.get("deserialization_skipped") is True
        assert metadata.get("reason") == "Deserialization disabled for metadata extraction"

    def test_tf_savedmodel_metadata_signature_extraction_without_runtime_load(self, tmp_path: Path) -> None:
        """Ensure SavedModel metadata comes from protobuf parsing, not runtime loading."""
        if not _has_tf_protos():
            pytest.skip("TensorFlow protobuf stubs unavailable")

        from tensorflow.core.framework.types_pb2 import DataType
        from tensorflow.core.protobuf.saved_model_pb2 import SavedModel

        saved_model = SavedModel()
        meta_graph = saved_model.meta_graphs.add()
        meta_graph.meta_info_def.tags.append("serve")
        signature = meta_graph.signature_def["serving_default"]
        signature.method_name = "tensorflow/serving/predict"

        input_tensor = signature.inputs["input_tensor"]
        input_tensor.name = "serving_default_input:0"
        input_tensor.dtype = DataType.DT_FLOAT
        input_tensor.tensor_shape.dim.add().size = 1
        input_tensor.tensor_shape.dim.add().size = 4

        output_tensor = signature.outputs["output_tensor"]
        output_tensor.name = "StatefulPartitionedCall:0"
        output_tensor.dtype = DataType.DT_FLOAT
        output_tensor.tensor_shape.dim.add().size = 1
        output_tensor.tensor_shape.dim.add().size = 2

        saved_model_dir = tmp_path / "saved_model_runtime_free"
        saved_model_dir.mkdir()
        saved_model_pb = saved_model_dir / "saved_model.pb"
        saved_model_pb.write_bytes(saved_model.SerializeToString())

        metadata = self.extractor.extract(str(saved_model_pb), allow_deserialization=True)

        assert metadata["format"] == "tf_savedmodel"
        assert metadata.get("deserialization_skipped") is not True
        assert "extraction_error" not in metadata
        assert metadata.get("meta_graph_count") == 1
        assert metadata.get("signatures") == ["serving_default"]

        signature_details = metadata.get("signature_details", {})
        serving_sig = signature_details.get("serving_default", {})
        assert serving_sig.get("inputs") == ["input_tensor"]
        assert serving_sig.get("outputs") == ["output_tensor"]
        assert serving_sig.get("method_name") == "tensorflow/serving/predict"
        assert serving_sig.get("input_tensors", {}).get("input_tensor", {}).get("dtype") == "DT_FLOAT"

    def test_numpy_metadata_no_deserialization(self, tmp_path: Path) -> None:
        """Ensure NumPy metadata extraction uses allow_pickle=False by default."""
        np = pytest.importorskip("numpy")
        # Create a simple numeric .npy file
        arr = np.array([1.0, 2.0, 3.0], dtype=np.float32)
        npy_file = tmp_path / "test.npy"
        np.save(str(npy_file), arr)

        metadata = self.extractor.extract(str(npy_file))

        # Numeric arrays should extract fine without pickle
        assert metadata["format"] == "numpy"
        assert metadata.get("array_shape") == [3]
        assert metadata.get("array_dtype") == "float32"
        assert metadata.get("deserialization_skipped") is not True

    def test_numpy_object_array_blocked_without_deserialization(self, tmp_path: Path) -> None:
        """Ensure NumPy object arrays are blocked by default (require pickle)."""
        np = pytest.importorskip("numpy")
        # Create an object-dtype .npy file that requires pickle to load
        obj_arr = np.array([{"a": 1}, {"b": 2}], dtype=object)
        npy_file = tmp_path / "object_array.npy"
        np.save(str(npy_file), obj_arr, allow_pickle=True)

        metadata = self.extractor.extract(str(npy_file))

        # Should be blocked: object arrays require allow_pickle=True
        assert metadata.get("deserialization_skipped") is True
        assert "pickle" in metadata.get("reason", "").lower()

    def test_numpy_object_array_deserialization_opt_in_is_ignored(self, tmp_path: Path) -> None:
        """Ensure NumPy object-array metadata never performs unsafe deserialization."""
        np = pytest.importorskip("numpy")
        obj_arr = np.array([{"a": 1}, {"b": 2}], dtype=object)
        npy_file = tmp_path / "object_array.npy"
        np.save(str(npy_file), obj_arr, allow_pickle=True)

        metadata = self.extractor.extract(str(npy_file), allow_deserialization=True)
        security_metadata = self.extractor.extract(
            str(npy_file),
            security_only=True,
            allow_deserialization=True,
        )

        assert metadata.get("deserialization_skipped") is True
        assert metadata.get("allow_metadata_deserialization_ignored") is True
        assert metadata.get("array_dtype") == "object"
        assert metadata.get("contains_objects") is True
        assert security_metadata.get("deserialization_skipped") is True
        assert security_metadata.get("allow_metadata_deserialization_ignored") is True

    def test_xgboost_metadata_no_deserialization(self, tmp_path: Path) -> None:
        """Ensure XGBoost metadata extraction is blocked without deserialization flag."""
        # Create a minimal XGBoost JSON model
        xgb_model = {
            "version": [2, 0, 3],
            "learner": {"learner_model_param": {"num_features": "10"}},
        }
        model_file = tmp_path / "model.json"
        model_file.write_text(json.dumps(xgb_model))

        metadata = self.extractor.extract(str(model_file))

        # XGBoost extract_metadata should skip deserialization by default
        assert metadata.get("deserialization_skipped") is True
        assert metadata.get("reason") == "Deserialization disabled for metadata extraction"

    def test_metadata_extractor_setdefault_preserves_scanner_values(self, tmp_path: Path) -> None:
        """Ensure scanner metadata isn't overwritten by extractor's setdefault calls."""
        # Create a safetensors file - the scanner sets format to "safetensors"
        header = {"t": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}

        st_file = tmp_path / "model.safetensors"
        _write_safetensors(st_file, header, b"\x00\x00\x00\x00")

        metadata = self.extractor.extract(str(st_file))

        # Scanner-provided values must not be overwritten
        assert metadata["format"] == "safetensors"
        assert metadata["file"] == "model.safetensors"
        assert metadata["path"] == str(st_file)

    def test_security_only_includes_deserialization_keys(self) -> None:
        """Ensure security filter preserves deserialization-related keys."""
        metadata = {
            "file": "test.pkl",
            "format": "pickle",
            "file_size": 100,
            "deserialization_skipped": True,
            "allow_metadata_deserialization_ignored": True,
            "reason": "Deserialization disabled for metadata extraction",
            "dangerous_opcodes": ["REDUCE"],
            "has_dangerous_opcodes": True,
            "training_epochs": 50,
            "learning_rate": 0.001,
        }

        filtered = self.extractor._filter_security_metadata(metadata)

        assert filtered["deserialization_skipped"] is True
        assert filtered["allow_metadata_deserialization_ignored"] is True
        assert filtered["reason"] == "Deserialization disabled for metadata extraction"
        assert filtered["dangerous_opcodes"] == ["REDUCE"]
        assert filtered["has_dangerous_opcodes"] is True
        # Non-security keys should be filtered out
        assert "training_epochs" not in filtered
        assert "learning_rate" not in filtered

    def test_extract_metadata_handles_scanner_exception(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Ensure metadata extraction gracefully handles scanner exceptions."""
        # Create a safetensors file
        header = {"t": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}

        st_file = tmp_path / "broken.safetensors"
        _write_safetensors(st_file, header, b"\x00\x00\x00\x00")

        # Monkey-patch the scanner's extract_metadata to raise
        from modelaudit.scanners.safetensors_scanner import SafeTensorsScanner

        def broken_extract(self: Any, file_path: str) -> dict[str, Any]:
            raise RuntimeError("Simulated extraction failure")

        monkeypatch.setattr(SafeTensorsScanner, "extract_metadata", broken_extract)

        metadata = self.extractor.extract(str(st_file))

        # Should gracefully return error info, not crash
        assert "extraction_error" in metadata
        assert "Simulated extraction failure" in metadata["extraction_error"]
        assert metadata["file"] == "broken.safetensors"
        assert metadata["format"] == "safetensors"

    def test_extract_metadata_uses_instance_name_when_helper_scanner_extraction_fails(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Helper-selected scanners should still populate format from the instance on failure."""
        target = tmp_path / "instance-name-only.model"
        target.write_bytes(b"placeholder")

        class InstanceNamedScanner:
            def __init__(self) -> None:
                self.name = "instance_only_format"

            def extract_metadata(self, file_path: str) -> dict[str, Any]:
                raise RuntimeError(f"failed to read {Path(file_path).name}")

        def fake_get_scanner_for_file(path: str, config: dict[str, Any] | None = None) -> InstanceNamedScanner | None:
            assert path == str(target)
            assert config == {"allow_metadata_deserialization": False}
            return InstanceNamedScanner()

        monkeypatch.setattr(metadata_extractor_module, "get_scanner_for_file", fake_get_scanner_for_file)

        metadata = self.extractor.extract(str(target))

        assert metadata["format"] == "instance_only_format"
        assert metadata["file"] == target.name
        assert metadata["path"] == str(target)
        assert metadata["extraction_error"] == f"failed to read {target.name}"


class TestPickleDangerousOpcodes:
    """Test that pickle scanner detects NEWOBJ_EX and BUILD opcodes."""

    def test_pickle_detects_build_opcode(self, tmp_path: Path) -> None:
        """Ensure BUILD opcode is detected as dangerous."""
        from modelaudit.scanners.pickle_scanner import PickleScanner

        # Manually construct a pickle stream that contains BUILD opcode.
        # This creates: GLOBAL 'collections' 'OrderedDict' -> EMPTY_DICT -> BUILD -> STOP
        # Protocol 2 with BUILD (opcode 'b')
        pkl_data = (
            b"\x80\x02"  # PROTO 2
            b"c"  # GLOBAL
            b"collections\nOrderedDict\n"
            b")"  # EMPTY_TUPLE
            b"\x81"  # NEWOBJ
            b"}"  # EMPTY_DICT
            b"b"  # BUILD
            b"."  # STOP
        )

        pkl_file = tmp_path / "with_build.pkl"
        pkl_file.write_bytes(pkl_data)

        # Verify BUILD is in the pickle stream
        opcodes = list(pickletools.genops(pkl_data))
        opcode_names = [op[0].name for op in opcodes]
        assert "BUILD" in opcode_names

        scanner = PickleScanner({})
        metadata = scanner.extract_metadata(str(pkl_file))

        assert "BUILD" in metadata.get("dangerous_opcodes", [])
        assert metadata.get("has_dangerous_opcodes") is True

    def test_pickle_metadata_reports_reduce(self, tmp_path: Path) -> None:
        """Ensure REDUCE opcode is reported as dangerous in metadata."""
        from modelaudit.scanners.pickle_scanner import PickleScanner

        # __reduce__ triggers REDUCE opcode
        class ReduceClass:
            def __reduce__(self):
                return (list, ([1, 2, 3],))

        pkl_file = tmp_path / "with_reduce.pkl"
        with open(pkl_file, "wb") as f:
            pickle.dump(ReduceClass(), f)

        scanner = PickleScanner({})
        metadata = scanner.extract_metadata(str(pkl_file))

        assert "REDUCE" in metadata.get("dangerous_opcodes", [])
        assert metadata.get("has_dangerous_opcodes") is True

    @pytest.mark.parametrize(
        ("limit", "expected_error"),
        [
            (256, None),
            (64, "read limit exceeded"),
            (0, "must be greater than 0"),
            (-1, "must be greater than 0"),
        ],
    )
    def test_pickle_metadata_enforces_read_limit(
        self,
        tmp_path: Path,
        limit: int,
        expected_error: str | None,
    ) -> None:
        """Ensure pickle metadata extraction rejects oversized and invalid read limits."""
        from modelaudit.scanners.pickle_scanner import PickleScanner

        pkl_file = tmp_path / "oversized.pkl"
        pkl_file.write_bytes(b"x" * 128)

        scanner = PickleScanner({"max_metadata_pickle_read_size": limit})
        metadata = scanner.extract_metadata(str(pkl_file))

        if expected_error is None:
            assert "extraction_error" not in metadata
            assert metadata["pickle_size"] == 128
        else:
            assert "extraction_error" in metadata
            assert expected_error in metadata["extraction_error"]

    def test_pickle_metadata_caps_configured_read_limit_at_10_mib(self, tmp_path: Path) -> None:
        """Oversized caller-supplied limits should still be clamped to 10 MiB."""
        from modelaudit.scanners.pickle_scanner import PickleScanner

        pkl_file = tmp_path / "oversized-cap.pkl"
        with pkl_file.open("wb") as handle:
            handle.seek(10 * 1024 * 1024)
            handle.write(b"x")

        scanner = PickleScanner({"max_metadata_pickle_read_size": 20 * 1024 * 1024})
        metadata = scanner.extract_metadata(str(pkl_file))

        assert "extraction_error" in metadata
        assert "max: 10485760" in metadata["extraction_error"]

    def test_pickle_safe_data_no_dangerous_opcodes(self, tmp_path: Path) -> None:
        """Ensure simple data structures don't trigger dangerous opcode detection."""
        from modelaudit.scanners.pickle_scanner import PickleScanner

        simple_data = {"key": "value", "numbers": [1, 2, 3]}
        pkl_file = tmp_path / "safe.pkl"
        with open(pkl_file, "wb") as f:
            pickle.dump(simple_data, f, protocol=0)  # Protocol 0 for simplest opcodes

        scanner = PickleScanner({})
        metadata = scanner.extract_metadata(str(pkl_file))

        # Simple dict shouldn't have dangerous opcodes
        dangerous = metadata.get("dangerous_opcodes", [])
        # Filter out BUILD/GLOBAL which may appear even for simple data in higher protocols
        truly_dangerous = [op for op in dangerous if op in ("REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX")]
        assert len(truly_dangerous) == 0


class TestCLIMetadataCommand:
    """Test the CLI metadata command integration."""

    def test_cli_metadata_json_output(self, tmp_path: Path) -> None:
        """Test CLI metadata command with JSON output."""
        from click.testing import CliRunner

        from modelaudit.cli import cli

        # Create a safetensors file
        header = {"t": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}

        st_file = tmp_path / "test.safetensors"
        _write_safetensors(st_file, header, b"\x00" * 8)

        runner = CliRunner()
        result = runner.invoke(cli, ["metadata", str(st_file), "--format", "json"])

        assert result.exit_code == 0
        output = json.loads(result.output)
        assert output["format"] == "safetensors"
        assert output["file_size"] > 0

    def test_cli_metadata_security_only(self, tmp_path: Path) -> None:
        """Test CLI metadata command with security-only flag."""
        from click.testing import CliRunner

        from modelaudit.cli import cli

        metadata_owner = "training-team"
        metadata_source = "https://example.com/model.bin?download=1"
        header = {
            "t": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
            "__metadata__": {"owner": metadata_owner, "source": metadata_source},
        }

        st_file = tmp_path / "model.safetensors"
        _write_safetensors(st_file, header, b"\x00\x00\x00\x00")

        runner = CliRunner()
        result = runner.invoke(cli, ["metadata", str(st_file), "--format", "json", "--security-only"])

        assert result.exit_code == 0
        output = json.loads(result.output)
        assert "file" in output
        assert "format" in output
        assert "custom_metadata" not in output
        assert output["has_custom_metadata"] is True
        assert output["custom_metadata_entry_count"] == 2
        serialized = json.dumps(output, sort_keys=True)
        assert metadata_owner not in serialized
        assert metadata_source not in serialized

    def test_cli_metadata_security_only_directory_table_surfaces_redacted_flags(self, tmp_path: Path) -> None:
        """Directory table output should show redacted security signals without raw metadata."""
        from click.testing import CliRunner

        from modelaudit.cli import cli

        secret = "SECRET_METADATA_TOKEN"
        header = {
            "t": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
            "__metadata__": {"api_key": secret},
        }
        st_file = tmp_path / "model.safetensors"
        _write_safetensors(st_file, header, b"\x00\x00\x00\x00")

        result = CliRunner().invoke(cli, ["metadata", str(tmp_path), "--security-only"])

        assert result.exit_code == 0
        assert "model.safetensors (safetensors)" in result.output
        assert "Custom Metadata Valid: True" in result.output
        assert "Custom Metadata Security Flags: credential_exposure" in result.output
        assert secret not in result.output

    def test_cli_metadata_table_output(self, tmp_path: Path) -> None:
        """Test CLI metadata command with default table output."""
        from click.testing import CliRunner

        from modelaudit.cli import cli

        header = {"t": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}

        st_file = tmp_path / "model.safetensors"
        _write_safetensors(st_file, header, b"\x00\x00\x00\x00")

        runner = CliRunner()
        result = runner.invoke(cli, ["metadata", str(st_file)])

        assert result.exit_code == 0
        assert "Format: safetensors" in result.output


@pytest.mark.parametrize("security_only", [False, True])
@pytest.mark.parametrize("directory", [False, True])
def test_metadata_extraction_errors_survive_security_filter(
    tmp_path: Path,
    security_only: bool,
    directory: bool,
) -> None:
    target = tmp_path / "truncated.safetensors"
    target.write_bytes(struct.pack("<Q", 64) + b"{}")
    extractor = metadata_extractor_module.ModelMetadataExtractor()
    result = extractor.extract(str(tmp_path if directory else target), security_only=security_only)
    metadata = result["files"][0] if directory else result

    assert metadata["format"] == "safetensors"
    assert metadata["file"] == target.name
    assert metadata["path"] == str(target)
    assert metadata["extraction_error"] == "Invalid SafeTensors header length: 64"


@pytest.mark.parametrize("security_only", [False, True])
@pytest.mark.parametrize("directory", [False, True])
@pytest.mark.parametrize("output_format", ["json", "table"])
def test_cli_metadata_displays_extraction_errors(
    tmp_path: Path,
    security_only: bool,
    directory: bool,
    output_format: str,
) -> None:
    from click.testing import CliRunner

    from modelaudit.cli import cli

    target = tmp_path / "truncated.safetensors"
    target.write_bytes(struct.pack("<Q", 64) + b"{}")
    arguments = ["metadata", str(tmp_path if directory else target), "--format", output_format]
    if security_only:
        arguments.append("--security-only")

    result = CliRunner().invoke(cli, arguments)

    assert result.exit_code == 0, result.output
    assert "Invalid SafeTensors header length: 64" in result.output
    if output_format == "json":
        metadata = json.loads(result.output)
        if directory:
            metadata = metadata["files"][0]
        assert metadata["extraction_error"] == "Invalid SafeTensors header length: 64"
    elif directory:
        assert "truncated.safetensors (error: Invalid SafeTensors header length: 64)" in result.output


@pytest.mark.parametrize("security_only", [False, True])
@pytest.mark.parametrize("directory", [False, True])
@pytest.mark.parametrize("output_format", ["json", "table"])
def test_cli_metadata_displays_gguf_read_errors(
    tmp_path: Path,
    security_only: bool,
    directory: bool,
    output_format: str,
) -> None:
    from click.testing import CliRunner

    from modelaudit.cli import cli
    from tests.helpers import create_mock_gguf

    target = create_mock_gguf(tmp_path / "bounded.gguf")
    payload = bytearray(target.read_bytes())
    struct.pack_into("<Q", payload, 16, 100_001)
    target.write_bytes(payload)
    message = "File declares 100001 metadata keys, exceeding limit 100000"
    arguments = ["metadata", str(tmp_path if directory else target), "--format", output_format]
    if security_only:
        arguments.append("--security-only")

    result = CliRunner().invoke(cli, arguments)

    assert result.exit_code == 0, result.output
    assert message in result.output
    if output_format == "json":
        metadata = json.loads(result.output)
        if directory:
            metadata = metadata["files"][0]
        assert metadata["error_reading_metadata"] == message
        assert metadata["format"] == "gguf"
    elif directory:
        assert f"bounded.gguf (error: {message})" in result.output
