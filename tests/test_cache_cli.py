import time
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from modelaudit.cache import get_cache_manager
from modelaudit.cli import cli


def test_dry_runs_preserve_entries_and_cleanup_respects_age_and_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr("modelaudit.cache.cache_manager._global_cache_manager", None)
    cache_dir = str(tmp_path / "custom")
    old = tmp_path / "old.pkl"
    recent = tmp_path / "recent.pkl"
    old.write_bytes(b"N.")
    recent.write_bytes(b"I1\n.")
    default = get_cache_manager()
    custom = get_cache_manager(cache_dir)
    default.cached_scan(str(recent), lambda _: {"source": "default"})
    with patch("time.time", return_value=time.time() - 10 * 86400):
        custom.cached_scan(str(old), lambda _: {"source": "old"})
    custom.cached_scan(str(recent), lambda _: {"source": "recent"})

    runner = CliRunner()

    def run(*args: str) -> str:
        result = runner.invoke(cli, ["cache", *args, "--cache-dir", cache_dir])
        assert result.exit_code == 0, result.output
        return result.output

    assert "Total entries: 2" in run("stats")
    assert "Would clear 2" in run("clear", "--dry-run")
    assert "Would cleanup cache entries older than 7 days" in run("cleanup", "--dry-run", "--max-age", "7")
    # Reading an entry updates last_access. Check retention without refreshing the old entry.
    assert "Total entries: 2" in run("stats")
    assert "No old cache entries" in run("cleanup", "--max-age", "60")
    assert "Removed 1 old cache entries" in run("cleanup", "--max-age", "7")
    assert custom.get_cached_result(str(old)) is None
    cached = custom.get_cached_result(str(recent))
    assert cached is not None and cached["source"] == "recent"

    assert "Cleared 1 cache entries" in run("clear")
    stats = run("stats")
    assert "Total entries: 0" in stats and "Hit rate: 0.0%" in stats
    assert custom.get_cached_result(str(recent)) is None
    preview = runner.invoke(cli, ["cache", "clear", "--dry-run"])
    assert preview.exit_code == 0 and "Would clear 1" in preview.output
    cached = default.get_cached_result(str(recent))
    assert cached is not None and cached["source"] == "default"


@pytest.mark.parametrize(
    ("command", "error"),
    [
        ("stats", "Failed to get cache stats"),
        ("clear", "Failed to clear cache"),
        ("cleanup", "Failed to cleanup cache"),
    ],
)
def test_cache_commands_reject_a_regular_file(tmp_path: Path, command: str, error: str) -> None:
    path = tmp_path / "occupied"
    path.write_bytes(b"preserve")
    result = CliRunner().invoke(cli, ["cache", command, "--cache-dir", str(path)])
    assert result.exit_code == 1
    assert error in result.output
    assert path.read_bytes() == b"preserve"


def test_scan_command_has_cache_options() -> None:
    runner = CliRunner()
    result = runner.invoke(cli, ["--help"])
    assert result.exit_code == 0
    assert "cache clear" in result.output and "cache stats" in result.output
    result = runner.invoke(cli, ["scan", "--help"])
    assert result.exit_code == 0
    assert "--no-cache" in result.output and "--cache-dir" in result.output
    assert "defaults" in result.output.lower()
