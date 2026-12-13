"""Tests for optimized cache configuration."""

from pathlib import Path

import pytest

from modelaudit.cache.optimized_config import (
    CACHE_SCHEMA_VERSION,
    CacheConfiguration,
    build_cache_version_context,
)
from modelaudit.utils.helpers.cache_decorator import cached_scan


def test_cache_schema_invalidates_pre_whitelist_policy_entries() -> None:
    """Security-policy changes must not reuse cached pre-fix severities."""
    assert CACHE_SCHEMA_VERSION == "2.2"
    assert build_cache_version_context()["cache_schema_version"] == "2.2"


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
