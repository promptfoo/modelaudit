"""Scan downloaded artifacts and verify their lifetime on disk."""

import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from modelaudit.cli import cli
from modelaudit.core import scan_model_directory_or_file
from modelaudit.utils.repository_context import REPOSITORY_CURRENT_FILE_CONFIG_KEY, REPOSITORY_FILE_INVENTORY_CONFIG_KEY

HF_REPO = "hf://test/model"
HF_FILE = "https://huggingface.co/test/model/resolve/main/model.pkl"
CLOUD = "s3://bucket/model"
CLEAN = b"N."
UNSAFE = b"cos\nsystem\n(Vecho test\ntR."


def _write_model(root: Path, content: bytes) -> Path:
    path = root / "snapshot" / "model.pkl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


@pytest.mark.parametrize(
    ("source", "downloader", "custom"),
    [
        (HF_REPO, "download_model", False),
        (HF_REPO, "download_model", True),
        (HF_FILE, "download_file_from_hf", True),
        (CLOUD, "download_from_cloud", False),
    ],
)
def test_scan_keeps_artifact_under_selected_cache(
    source: str, downloader: str, custom: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    cache = tmp_path / "other" if custom else tmp_path / ".modelaudit" / "cache"
    options = ["--cache-dir", str(cache)] if custom else []

    def download(_url: str, *, cache_dir: Path, **_: object) -> Path:
        artifact = _write_model(cache_dir, CLEAN)
        return artifact if source == HF_FILE else artifact.parent

    with patch(f"modelaudit.cli.{downloader}", side_effect=download):
        result = CliRunner().invoke(cli, ["scan", "--format", "json", *options, source])

    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["success"] is True
    assert report["has_errors"] is False
    assert report["files_scanned"] == 1
    artifact = Path(report["assets"][0]["path"])
    assert artifact.is_relative_to(cache)
    assert artifact.read_bytes() == CLEAN
    assert not any(issue.get("type") == "huggingface_acquisition_error" for issue in report["issues"])


@pytest.mark.parametrize(
    ("source", "downloader", "size", "budget"),
    [
        (HF_REPO, "download_model", "2KB", 2048),
        (HF_FILE, "download_file_from_hf", "2KB", 2048),
        (HF_FILE, "download_file_from_hf", "0", 0),
    ],
)
def test_hf_no_cache_scans_then_removes_private_download(
    source: str, downloader: str, size: str, budget: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = tmp_path / "persistent"
    marker = _write_model(cache, CLEAN)
    staging = tmp_path / "temporary"
    staging.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(staging))

    def download(_url: str, *, cache_dir: Path, **_: object) -> Path:
        artifact = _write_model(cache_dir, UNSAFE)
        return artifact if source == HF_FILE else artifact.parent

    with patch(f"modelaudit.cli.{downloader}", side_effect=download) as fetch:
        result = CliRunner().invoke(
            cli,
            [
                "scan",
                "--no-cache",
                "--cache-dir",
                str(cache),
                "--max-size",
                size,
                "--timeout",
                "7",
                "--format",
                "json",
                source,
            ],
        )

    assert result.exit_code == 1, result.output
    report = json.loads(result.stdout)
    assert report["files_scanned"] == 1
    assert report["has_errors"] is False
    assert any(issue["rule_code"] == "S201" for issue in report["issues"])
    assert not any(issue.get("type") == "huggingface_acquisition_error" for issue in report["issues"])
    args = fetch.call_args.kwargs
    assert args["max_size"] == budget
    assert args["timeout_seconds"] == 7
    private = args["cache_dir"]
    assert private.parent == staging
    assert Path(report["assets"][0]["path"]).is_relative_to(private)
    assert not private.exists()
    assert marker.read_bytes() == CLEAN


def test_hf_file_under_stream_keeps_direct_file_context(tmp_path: Path) -> None:
    """--stream must not turn an explicit file into a repository-wide scan."""
    member = "weights/model.pkl"
    source = HF_FILE.replace("model.pkl", member)

    def download(_url: str, *, cache_dir: Path, repository_file_inventory: list[str], **_: object) -> Path:
        repository_file_inventory.extend([member, "README.md"])
        return _write_model(cache_dir, UNSAFE)

    with (
        patch("modelaudit.cli.download_file_from_hf", side_effect=download),
        patch("modelaudit.utils.sources.huggingface.download_model_streaming") as stream,
        patch("modelaudit.cli.scan_model_directory_or_file", wraps=scan_model_directory_or_file) as scan,
    ):
        result = CliRunner().invoke(cli, ["scan", "--stream", "--cache-dir", str(tmp_path), "--format", "json", source])

    assert result.exit_code == 1, result.output
    assert any(issue["rule_code"] == "S201" for issue in json.loads(result.stdout)["issues"])
    stream.assert_not_called()
    options = scan.call_args.kwargs
    assert options[REPOSITORY_CURRENT_FILE_CONFIG_KEY] == member
    assert options[REPOSITORY_FILE_INVENTORY_CONFIG_KEY] == (member, "README.md")
    provenance = options["_trusted_source_provenance"]
    assert (provenance.model_id, provenance.model_source) == ("test/model", "huggingface")


def test_failed_hf_download_releases_private_cache_and_suggests_disk_remedy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    def fail(_url: str, *, cache_dir: Path, **_: object) -> None:
        _write_model(cache_dir, b"partial")
        raise OSError("Insufficient disk space")

    with patch("modelaudit.cli.download_model", side_effect=fail) as fetch:
        result = CliRunner().invoke(cli, ["scan", "--format", "json", "--no-cache", HF_REPO])

    assert result.exit_code == 2, result.output
    assert json.loads(result.stdout)["files_scanned"] == 0
    assert "Insufficient disk space" in result.stderr
    assert "--cache-dir" in result.stderr
    private = fetch.call_args.kwargs["cache_dir"]
    assert private.parent == tmp_path
    assert not private.exists()


@pytest.mark.parametrize(("source", "file_download"), [("s3://bucket/model.pkl", True), ("gs://bucket/model", False)])
def test_cloud_no_cache_cleans_only_the_download(source: str, file_download: bool, tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    marker = _write_model(cache, CLEAN)
    artifact = _write_model(tmp_path, UNSAFE)
    target = artifact if file_download else artifact.parent
    with patch("modelaudit.cli.download_from_cloud", return_value=target) as fetch:
        result = CliRunner().invoke(cli, ["scan", "--format", "text", "--cache-dir", str(cache), "--no-cache", source])

    assert result.exit_code == 1, result.output
    assert "(CRITICAL)" in result.stdout
    assert "os.system" in result.stdout
    assert fetch.call_args.kwargs["cache_dir"] is None
    assert fetch.call_args.kwargs["use_cache"] is False
    assert not target.exists()
    assert artifact.parent.exists() is file_download
    assert marker.read_bytes() == CLEAN
