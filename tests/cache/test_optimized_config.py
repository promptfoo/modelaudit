"""Tests for optimized cache configuration."""

from pathlib import Path

import pytest

from modelaudit.cache.optimized_config import (
    CACHE_SCHEMA_VERSION,
    CacheConfiguration,
    build_cache_version_context,
)
from modelaudit.cache.scan_results_cache import ScanResultsCache
from modelaudit.utils.helpers.cache_decorator import cached_scan


@pytest.mark.parametrize(
    "legacy_version",
    ["2.1", "2.2", "2.3", "2.6", "2.7", "2.8", "2.9", "2.10", "2.11", "2.12", "2.13", "2.14", "2.15", "2.16"],
)
def test_cache_schema_invalidates_legacy_scan_policies(tmp_path: Path, legacy_version: str) -> None:
    """Invalidate old scan policies, including missed findings from nested files and templates."""
    cache = ScanResultsCache(str(tmp_path / "cache"))
    path = tmp_path / "model.bst"
    path.write_bytes(b"binf" + bytes(4092))
    current = build_cache_version_context({"enable_xgb_loading": True})
    assert current["cache_schema_version"] == CACHE_SCHEMA_VERSION
    legacy = {**current, "cache_schema_version": legacy_version}
    old_key = cache.generate_cache_key(str(path), version_context=legacy)
    key = cache.generate_cache_key(str(path), version_context=current)
    assert key is not None and old_key is not None and old_key != key


def test_cache_schema_applies_even_with_custom_context(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = ScanResultsCache(str(tmp_path / "cache"))
    path = tmp_path / "model.bst"
    path.write_bytes(b"binf" + bytes(4092))
    custom = {"plugin": "custom"}
    current = cache.generate_cache_key(str(path), version_context=custom)
    monkeypatch.setattr("modelaudit.cache.scan_results_cache.CACHE_SCHEMA_VERSION", "legacy")
    old = cache.generate_cache_key(str(path), version_context=custom)
    assert current is not None and old is not None and current != old


class TestCacheConfiguration:
    """Tests for CacheConfiguration class."""

    def test_configured_size_bounds_are_inclusive(self) -> None:
        default = CacheConfiguration()
        custom = CacheConfiguration({"min_cache_file_size": 2048, "max_cache_file_size": 8192})
        for config, lower, upper in ((default, 1024, 100 * 1024 * 1024), (custom, 2048, 8192)):
            assert not config.should_cache_file(lower - 1)
            assert config.should_cache_file(lower)
            assert config.should_cache_file(upper)
            assert not config.should_cache_file(upper + 1)

    def test_extension_and_disabled_overrides(self) -> None:
        default = CacheConfiguration()
        for extension in (".TXT", ".json"):
            assert not default.should_cache_file(10 * 1024 - 1, extension)
            assert default.should_cache_file(10 * 1024, extension)
        assert not CacheConfiguration({"cache_enabled": False}).should_cache_file(10000)

    @pytest.mark.parametrize(
        ("enabled", "size", "expected"),
        [
            pytest.param(False, 10000, "none", id="disabled"),
            pytest.param(None, 5 * 1024 * 1024, "quick", id="medium"),
            pytest.param(None, 50 * 1024 * 1024, "content", id="large"),
        ],
    )
    def test_get_cache_strategy(self, enabled: bool | None, size: int, expected: str) -> None:
        config = CacheConfiguration({"cache_enabled": enabled} if enabled is not None else None)
        assert config.get_cache_strategy(size) == expected

    @pytest.mark.parametrize(
        ("size", "expected"),
        [pytest.param(100 * 1024, False, id="small"), pytest.param(100 * 1024 * 1024, True, id="large")],
    )
    def test_get_performance_hint(self, size: int, expected: bool) -> None:
        hints = CacheConfiguration().get_performance_hint(size)
        assert hints["use_batch_operations"] is expected
        assert hints["parallel_io_recommended"] is expected
        assert hints["memory_streaming_recommended"] is expected


def test_cache_settings_apply_after_mutation() -> None:
    config = CacheConfiguration({"cache_dir": "~/scan-cache", "content_hash_threshold": 4096})
    assert config.cache_dir == str(Path.home() / "scan-cache")
    assert config.get_cache_strategy(4096) == "quick"
    assert config.get_cache_strategy(4097) == "content"
    config.enabled = False
    assert config.get_cache_strategy(4096) == "none"


def test_cached_scan_skips_invalid_settings_without_path() -> None:
    @cached_scan()
    def scan(path: str | None = None, config: dict[str, object] | None = None) -> dict[str, bool]:
        return {"called": True}

    assert scan() == scan(config={"cache_dir": object()}) == {"called": True}
