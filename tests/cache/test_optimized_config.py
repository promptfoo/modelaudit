"""Tests for optimized cache configuration."""

from pathlib import Path

import pytest

from modelaudit.cache.optimized_config import (
    CACHE_SCHEMA_VERSION,
    CacheConfiguration,
    ConfigurationExtractor,
    build_cache_version_context,
)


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


class TestConfigurationExtractor:
    """Tests for ConfigurationExtractor class."""

    def test_extract_reuses_only_matching_cache_settings(self, tmp_path: Path) -> None:
        extractor = ConfigurationExtractor()
        config, path = extractor.extract_fast((), {})
        assert path is None
        assert config is not None and config.enabled and config.cache_dir is None
        config, path = extractor.extract_fast(("first.pkl",), {})
        assert path == "first.pkl" and config is not None and config.enabled
        settings = {"cache_dir": str(tmp_path), "cache_enabled": True}
        first, path = extractor.extract_fast(("first.pkl", settings), {})
        assert path == "first.pkl"
        assert first is not None and first.enabled and first.cache_dir == str(tmp_path)
        reused, path = extractor.extract_fast((), {"path": "second.pkl", "config": settings})
        assert path == "second.pkl"
        assert reused is first
        settings["cache_enabled"] = False
        disabled, _ = extractor.extract_fast(("first.pkl", settings), {})
        assert disabled is not None and not disabled.enabled

    def test_extraction_prunes_expired_settings_and_paths(self, monkeypatch: pytest.MonkeyPatch) -> None:
        now = 100.0
        monkeypatch.setattr("modelaudit.cache.optimized_config.time.monotonic", lambda: now)
        extractor = ConfigurationExtractor()
        for i in range(25):
            extractor.extract_fast(("file.pkl", {"timeout": i}), {})
        now += extractor._cache_expiry + 1
        fresh, _ = extractor.extract_fast(("fresh.pkl", {}), {})
        assert len(extractor._config_cache) == len(extractor._result_cache) == 1
        assert extractor.extract_fast(("fresh.pkl", {}), {})[0] is fresh
