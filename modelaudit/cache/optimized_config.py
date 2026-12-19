"""Optimized configuration handling for cache operations."""

import json
from dataclasses import fields, is_dataclass
from enum import Enum
from pathlib import Path
from typing import Any

CACHE_SCHEMA_VERSION = "2.19-split"

_CACHE_ONLY_CONFIG_KEYS = frozenset(
    {
        "cache_dir",
        "cache_enabled",
        "content_hash_threshold",
        "max_cache_file_size",
        "min_cache_file_size",
        "use_cache",
    }
)
_RUNTIME_ONLY_CONFIG_KEYS = frozenset(
    {
        "_archive_nested_scan_callback",
        "enable_progress",
        "format",
        "output",
        "progress_callback",
        "quiet",
        "show_progress",
        "verbose",
    }
)


def _extract_config_and_path(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """Read scan(path, config) or scanner.scan(path), including keyword arguments."""
    if args and hasattr(args[0], "__dict__") and hasattr(args[0], "config"):
        config = getattr(args[0], "config", {})
        file_path = args[1] if len(args) > 1 else kwargs.get("path")
    else:
        file_path = args[0] if args else kwargs.get("path")
        config = args[1] if len(args) > 1 else kwargs.get("config")
    return config if isinstance(config, dict) else {}, file_path


def _serialize_fingerprint_value(value: Any) -> str:
    """Serialize a normalized value into a stable string fingerprint."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _normalize_fingerprint_value(value: Any) -> Any:
    """Normalize arbitrary values into stable, JSON-serializable structures."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value

    if isinstance(value, Enum):
        return value.value

    if isinstance(value, Path):
        return str(value)

    if isinstance(value, dict):
        return {
            str(key): _normalize_fingerprint_value(item)
            for key, item in sorted(value.items(), key=lambda item: str(item[0]))
        }

    if isinstance(value, (list, tuple)):
        return [_normalize_fingerprint_value(item) for item in value]

    if isinstance(value, (set, frozenset)):
        normalized_items = [_normalize_fingerprint_value(item) for item in value]
        return sorted(normalized_items, key=_serialize_fingerprint_value)

    if is_dataclass(value):
        normalized = {
            "__type__": f"{value.__class__.__module__}.{value.__class__.__qualname__}",
        }
        for field in fields(value):
            if field.name == "token":
                continue
            normalized[field.name] = _normalize_fingerprint_value(getattr(value, field.name))
        return normalized

    for method in ("model_dump", "to_dict"):
        if hasattr(value, method):
            try:
                return _normalize_fingerprint_value(getattr(value, method)())
            except Exception:
                pass

    return repr(value)


def normalize_material_scan_config(config: dict[str, Any] | None) -> dict[str, Any]:
    """Return the subset of scan config that can materially change findings."""
    raw_config = config if isinstance(config, dict) else {}
    normalized: dict[str, Any] = {}

    for key, value in sorted(raw_config.items(), key=lambda item: str(item[0])):
        key_str = str(key)
        if key_str in _CACHE_ONLY_CONFIG_KEYS or key_str in _RUNTIME_ONLY_CONFIG_KEYS:
            continue
        normalized[key_str] = _normalize_fingerprint_value(value)

    return normalized


def _get_rule_config_snapshot() -> dict[str, Any]:
    """Capture the active rule configuration that affects emitted findings."""
    try:
        from ..config.rule_config import get_config

        rule_config = get_config()
        return {
            "ignore": {
                pattern: sorted(codes)
                for pattern, codes in sorted(rule_config.ignore.items(), key=lambda item: item[0])
            },
            "options": _normalize_fingerprint_value(rule_config.options),
            "severity": {
                code: getattr(level, "value", str(level))
                for code, level in sorted(rule_config.severity.items(), key=lambda item: item[0])
            },
            "suppress": sorted(rule_config.suppress),
        }
    except Exception:
        return {"ignore": {}, "options": {}, "severity": {}, "suppress": []}


def build_cache_version_context(
    config: dict[str, Any] | None = None,
    *,
    normalized_scan_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a stable cache-version context for a scan."""
    scan_config = (
        normalized_scan_config if normalized_scan_config is not None else normalize_material_scan_config(config)
    )
    return {
        "cache_schema_version": CACHE_SCHEMA_VERSION,
        "rule_config": _get_rule_config_snapshot(),
        "scan_config": scan_config,
    }


class CacheConfiguration:
    """Snapshot cache settings and the material scan config for one invocation."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        settings = config if isinstance(config, dict) else {}
        cache_dir = settings.get("cache_dir")
        self.enabled = settings.get("cache_enabled", settings.get("use_cache", True))
        self.cache_dir = str(Path(cache_dir).expanduser()) if cache_dir else None
        self.use_content_hash_threshold = settings.get("content_hash_threshold", 10 * 1024 * 1024)
        self.max_file_size = settings.get("max_cache_file_size", 100 * 1024 * 1024)
        self.min_file_size = settings.get("min_cache_file_size", 1024)
        self._normalized_scan_config = normalize_material_scan_config(settings)

    def get_version_context(self) -> dict[str, Any]:
        """Return the stable cache-version context for the current scan config."""
        return build_cache_version_context(normalized_scan_config=self._normalized_scan_config)

    def should_cache_file(self, file_size: int, file_ext: str = "") -> bool:
        """Apply inclusive size limits and skip small text files."""
        if not self.enabled or file_size < self.min_file_size or file_size > self.max_file_size:
            return False
        return not (file_ext.lower() in {".txt", ".md", ".json", ".yaml", ".yml"} and file_size < 10 * 1024)

    def get_cache_strategy(self, file_size: int, file_ext: str = "") -> str:
        """Choose a quick metadata key or content hash for eligible files."""
        if not self.should_cache_file(file_size, file_ext):
            return "none"
        return "content" if file_size > self.use_content_hash_threshold else "quick"

    def get_performance_hint(self, file_size: int) -> dict[str, Any]:
        """Get performance hints for cache operations."""
        return {
            "use_batch_operations": file_size > 1024 * 1024,  # 1MB
            "parallel_io_recommended": file_size > 10 * 1024 * 1024,  # 10MB
            "memory_streaming_recommended": file_size > 50 * 1024 * 1024,  # 50MB
        }
