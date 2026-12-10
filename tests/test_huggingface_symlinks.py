"""Test HuggingFace cache symlink handling."""

import json
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

import modelaudit.core as core_module
from modelaudit.scanner_results import CheckStatus
from modelaudit.scanners.base import IssueSeverity


@pytest.mark.usefixtures("requires_symlinks")
class TestHuggingFaceSymlinks:
    """Test that HuggingFace cache symlinks are handled correctly."""

    @pytest.mark.parametrize(
        ("home", "repo"),
        [(".cache/huggingface", "models--test-model"), ("custom-hf-home", "models--org--model")],
    )
    def test_snapshot_links_only_allow_blobs_of_the_same_repository(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, home: str, repo: str
    ) -> None:
        hf_home = tmp_path / home
        monkeypatch.setenv("HF_HOME", str(hf_home))
        model = hf_home / "hub" / repo
        snapshot = model / "snapshots" / "abc123"
        snapshot.mkdir(parents=True)
        blobs = model / "blobs"
        blobs.mkdir()
        weights = (Path(__file__).parent / "assets/samples/safetensors/safe_model.safetensors").read_bytes()
        config = b'{"model_type": "bert"}'
        (blobs / "weights").write_bytes(weights)
        (blobs / "config").write_bytes(config)
        (snapshot / "model.safetensors").symlink_to(os.path.relpath(blobs / "weights", snapshot))
        (snapshot / "config.json").symlink_to(os.path.relpath(blobs / "config", snapshot))

        other = model.with_name(f"{repo}-other") / "blobs" / "weights"
        other.parent.mkdir(parents=True)
        other.write_bytes(b"cos\nsystem\n.")
        foreign = snapshot / "extra.bin"
        foreign.symlink_to(os.path.relpath(other, snapshot))

        report = core_module.scan_model_directory_or_file(str(snapshot), cache_enabled=False)

        assert report.files_scanned == 2
        assert report.bytes_scanned == len(weights) + len(config)
        (issue,) = report.issues
        assert "path traversal" in issue.message.lower()
        assert issue.severity == IssueSeverity.CRITICAL
        assert issue.location == str(foreign)
        assert issue.details["resolved_path"] == str(other.resolve())
        assert core_module.determine_exit_code(report) == 1

    @pytest.mark.parametrize(
        "windows_reparse",
        [
            pytest.param(False, id="test_hf_orbax_owner_symlink_blob_scanned_once"),
            pytest.param(True, id="test_hf_orbax_owner_reparse_blob_scanned_once"),
        ],
    )
    def test_hf_orbax_owner_blob_scanned_once(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        windows_reparse: bool,
    ) -> None:
        """Trusted HF owner aliases should not duplicate backing blob accounting or findings.

        Trusted HF owner aliases should accept Windows reparse-point classification.
        """
        hf_home = tmp_path / ".cache" / "huggingface"
        monkeypatch.setenv("HF_HOME", str(hf_home))
        cache_dir = hf_home / "hub" / "models--org--orbax"
        snapshots_dir = cache_dir / "snapshots" / "abc123"
        blobs_dir = cache_dir / "blobs"
        snapshots_dir.mkdir(parents=True)
        blobs_dir.mkdir(parents=True)

        metadata_blob = blobs_dir / "metadata-blob"
        metadata_payload = json.dumps(
            {"type": "orbax_checkpoint", "restore_fn": "os.system"},
            separators=(",", ":"),
        )
        metadata_blob.write_text(metadata_payload, encoding="utf-8")
        metadata_link = snapshots_dir / "metadata.json"
        os.symlink("../../blobs/metadata-blob", metadata_link)

        if windows_reparse:
            original_is_symlink = Path.is_symlink
            original_lstat = Path.lstat
            original_resolve = Path.resolve
            original_walk = os.walk
            original_unclassified_symlink_names = core_module._unclassified_symlink_names
            reparse_flag = getattr(core_module.stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
            monkeypatch.setattr(core_module.stat, "FILE_ATTRIBUTE_REPARSE_POINT", reparse_flag, raising=False)

            class _ReparseStat:
                st_file_attributes = reparse_flag

                def __init__(self, wrapped: os.stat_result) -> None:
                    self._wrapped = wrapped

                def __getattr__(self, name: str) -> Any:
                    return getattr(self._wrapped, name)

            def is_metadata_alias(candidate: Path) -> bool:
                return Path(os.path.abspath(candidate)) == metadata_link

            def is_symlink_without_windows_reparse(candidate: Path) -> bool:
                if is_metadata_alias(candidate):
                    return False
                return original_is_symlink(candidate)

            def lstat_with_reparse(candidate: Path) -> os.stat_result | _ReparseStat:
                candidate_stat = original_lstat(candidate)
                if is_metadata_alias(candidate):
                    return _ReparseStat(candidate_stat)
                return candidate_stat

            def resolve_reparse(candidate: Path, strict: bool = False) -> Path:
                if is_metadata_alias(candidate):
                    return metadata_blob
                return original_resolve(candidate, strict=strict)

            def walk_without_reparse_file(
                top: str,
                topdown: bool = True,
                onerror: Callable[[OSError], object] | None = None,
                followlinks: bool = False,
            ) -> Iterator[tuple[str, list[str], list[str]]]:
                if Path(os.path.abspath(top)) == snapshots_dir:
                    yield str(snapshots_dir), [], []
                    return
                yield from original_walk(top, topdown=topdown, onerror=onerror, followlinks=followlinks)

            def unclassified_without_reparse_file(root: str, dirs: list[str], files: list[str]) -> list[str]:
                if Path(os.path.abspath(root)) == snapshots_dir:
                    return []
                return original_unclassified_symlink_names(root, dirs, files)

            monkeypatch.setattr(Path, "is_symlink", is_symlink_without_windows_reparse)
            monkeypatch.setattr(Path, "lstat", lstat_with_reparse)
            monkeypatch.setattr(Path, "resolve", resolve_reparse)
            monkeypatch.setattr(os, "walk", walk_without_reparse_file)
            monkeypatch.setattr(core_module, "_unclassified_symlink_names", unclassified_without_reparse_file)

        results = core_module.scan_model_directory_or_file(str(snapshots_dir))

        restore_checks = [check for check in results.checks if check.name == "Orbax Restore Function Check"]
        assert results.files_scanned == 1
        assert results.bytes_scanned == metadata_blob.stat().st_size
        assert len(restore_checks) == 1
        assert restore_checks[0].status == CheckStatus.FAILED
        assert restore_checks[0].severity == IssueSeverity.CRITICAL
        assert restore_checks[0].location == str(metadata_link)
        assert restore_checks[0].details["restore_fn"] == "os.system"

    def test_malicious_symlink_outside_cache(self, tmp_path: Path) -> None:
        scan_dir = tmp_path / "scan_me"
        scan_dir.mkdir()
        outside = tmp_path / "outside.txt"
        outside.write_text("model notes")
        link = scan_dir / "bad_link.txt"
        link.symlink_to(outside)

        result = core_module.scan_model_directory_or_file(str(scan_dir), cache_enabled=False)

        assert result.files_scanned == 0
        traversal = [issue for issue in result.issues if "path traversal" in issue.message.lower()]
        assert [(issue.severity, issue.location) for issue in traversal] == [(IssueSeverity.CRITICAL, str(link))]

    def test_broken_symlink_warning(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Broken HuggingFace symlinks should produce a warning."""
        hf_home = tmp_path / ".cache" / "huggingface"
        monkeypatch.setenv("HF_HOME", str(hf_home))
        cache_root = hf_home / "hub" / "models--test"
        snapshots = cache_root / "snapshots" / "abc"
        snapshots.mkdir(parents=True)

        broken_link = snapshots / "model.bin"
        os.symlink("../../blobs/missing", broken_link)

        def lexical_resolve(path: Path, strict: bool = False) -> Path:
            del strict
            return Path(os.path.abspath(path))

        monkeypatch.setattr(Path, "resolve", lexical_resolve)

        def _raise(path: str) -> str:  # pragma: no cover - simulate error
            raise OSError("dangling link")

        monkeypatch.setattr(os, "readlink", _raise)

        results = core_module.scan_model_directory_or_file(str(snapshots))

        broken_issues = [i for i in results.issues if "broken symlink" in getattr(i, "message", "").lower()]
        assert len(broken_issues) == 1
        # Broken symlinks are informational (INFO or WARNING) - not security critical
        assert broken_issues[0].severity in (IssueSeverity.WARNING, IssueSeverity.INFO)
