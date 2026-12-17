"""Automatic default configuration utilities for CLI behavior."""

import os
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_AWS_REGION_HOST_PART = r"[a-z][a-z0-9]*(?:-[a-z0-9]+)+-\d"
_AWS_S3_DNS_SUFFIX = (
    r"(?:amazonaws\.com(?:\.cn)?|amazonaws\.eu|c2s\.ic\.gov|sc2s\.sgov\.gov|cloud\.adc-e\.uk|csp\.hci\.ic\.gov)"
)
_S3_REGION = rf"(?:[.-]{_AWS_REGION_HOST_PART}|\.dualstack\.{_AWS_REGION_HOST_PART})"
_S3_HOST = rf"s3{_S3_REGION}?\.{_AWS_S3_DNS_SUFFIX}"
_S3_FIPS_HOST = rf"s3-fips{_S3_REGION}\.{_AWS_S3_DNS_SUFFIX}"
_S3_PATH_STYLE_HTTPS_HOST_RE = re.compile(rf"^{_S3_HOST}$")
_S3_VIRTUAL_HOSTED_HTTPS_HOST_RE = re.compile(rf"^.+\.{_S3_HOST}$")
_S3_FIPS_PATH_STYLE_HTTPS_HOST_RE = re.compile(rf"^{_S3_FIPS_HOST}$")
_S3_FIPS_VIRTUAL_HOSTED_HTTPS_HOST_RE = re.compile(rf"^.+\.{_S3_FIPS_HOST}$")
_S3_ACCELERATE_VIRTUAL_HOSTED_HTTPS_HOST_RE = re.compile(r"^.+\.s3-accelerate(?:\.dualstack)?\.amazonaws\.com$")


def _is_s3_https_host(hostname: str) -> bool:
    return bool(
        _S3_PATH_STYLE_HTTPS_HOST_RE.fullmatch(hostname)
        or _S3_VIRTUAL_HOSTED_HTTPS_HOST_RE.fullmatch(hostname)
        or _S3_FIPS_PATH_STYLE_HTTPS_HOST_RE.fullmatch(hostname)
        or _S3_FIPS_VIRTUAL_HOSTED_HTTPS_HOST_RE.fullmatch(hostname)
        or _S3_ACCELERATE_VIRTUAL_HOSTED_HTTPS_HOST_RE.fullmatch(hostname)
    )


def _is_gcs_https_host(hostname: str) -> bool:
    return hostname in {"storage.googleapis.com", "storage.cloud.google.com"} or hostname.endswith(
        ".storage.googleapis.com"
    )


def _is_r2_https_host(hostname: str) -> bool:
    return hostname.endswith(".r2.cloudflarestorage.com")


def detect_input_type(path: str) -> str:
    """Classify a path for CLI defaults, without resolving or downloading remote inputs."""
    hostname = scheme = ""
    valid_https = False
    try:
        parsed = urlparse(path)
        hostname = (parsed.hostname or "").casefold().rstrip(".")
        scheme = parsed.scheme.casefold()
        valid_https = (
            scheme == "https" and parsed.username is None and parsed.password is None and parsed.port in {None, 443}
        )
    except ValueError:
        # A malformed authority or port must not select an HTTPS cloud provider.
        pass
    if scheme in {"s3", "r2"} or (valid_https and (_is_s3_https_host(hostname) or _is_r2_https_host(hostname))):
        return "cloud_s3"
    if scheme in {"gs", "gcs"} or (valid_https and _is_gcs_https_host(hostname)):
        return "cloud_gcs"
    if scheme == "az" or (valid_https and hostname.endswith(".blob.core.windows.net")):
        return "cloud_azure"
    if path.startswith(("hf://", "https://huggingface.co/", "https://hf.co/")):
        return "huggingface"
    if (hostname == "pytorch.org" and "/hub/" in path) or path.startswith("pytorch.org/hub/"):
        return "pytorch_hub"
    if path.startswith("models:/"):
        return "mlflow"
    if hostname.endswith(".jfrog.io") or hostname == "jfrog.io" or "/artifactory/" in path:
        return "jfrog"

    return "local_directory" if os.path.isdir(path) else "local_file"


def detect_file_size(path: str) -> int:
    """Detect file size in bytes. Returns 0 if not a local file or can't determine size."""
    try:
        if os.path.isfile(path):
            return os.path.getsize(path)
        elif os.path.isdir(path):
            # Rough estimate of directory size
            total_size = 0
            for root, _dirs, files in os.walk(path):
                for file in files:
                    try:
                        file_path = os.path.join(root, file)
                        total_size += os.path.getsize(file_path)
                    except OSError:
                        continue
            return total_size
    except OSError:
        return 0
    return 0


def detect_tty_capabilities() -> dict[str, bool]:
    """Detect terminal capabilities for UI decisions."""
    return {
        "is_tty": sys.stdout.isatty(),
        "colors_supported": sys.stdout.isatty() and not os.getenv("NO_COLOR"),
        "spinner_supported": sys.stdout.isatty(),
    }


def detect_ci_environment() -> bool:
    """Detect if running in CI environment."""
    ci_indicators = [
        "CI",
        "CONTINUOUS_INTEGRATION",
        "BUILD_NUMBER",
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "JENKINS_URL",
        "TRAVIS",
        "CIRCLECI",
        "BUILDKITE",
    ]
    return any(os.getenv(var) for var in ci_indicators)


def generate_auto_defaults(paths: list[str]) -> dict[str, Any]:
    """Choose CLI defaults based on source, size, terminal and CI environment."""
    if not paths:
        return {}

    sources = {detect_input_type(path) for path in paths}
    max_size = max(detect_file_size(path) for path in paths)
    tty = detect_tty_capabilities()
    is_ci = detect_ci_environment()
    has_cloud = bool(sources & {"cloud_s3", "cloud_gcs", "cloud_azure"})
    use_cache = has_cloud or bool(sources & {"huggingface", "pytorch_hub", "mlflow", "jfrog"})

    defaults = {
        "show_progress": not is_ci and tty["is_tty"] and (use_cache or max_size > 100 * 1024**2),
        "large_model_support": max_size > 1024**3,
        "use_cache": use_cache,
        "selective_download": has_cloud or bool(sources & {"huggingface", "jfrog"}),
        "stream_analysis": max_size > 10 * 1024**3,
        "skip_non_model_files": "local_directory" not in sources,
        "timeout": _calculate_auto_timeout(has_cloud, max_size),
        "max_file_size": 50 * 1024**3 if has_cloud else 0,  # Bound cloud downloads only.
        "format": "json" if is_ci else "text",
        "colors": tty["colors_supported"] and not is_ci,
        "verbose": False,
    }
    if use_cache:
        defaults["cache_dir"] = str(Path.home() / ".modelaudit" / "cache")

    return defaults


def _calculate_auto_timeout(has_cloud: bool, max_size: int) -> int:
    """Allow extra time for cloud downloads and large models."""
    timeout = 7200 if has_cloud else 3600
    if max_size > 10 * 1024**3:
        return timeout * 3
    if max_size > 1024**3:
        return int(timeout * 1.5)
    return timeout


def apply_auto_overrides(user_args: dict[str, Any], auto_defaults: dict[str, Any]) -> dict[str, Any]:
    """Honor explicit False and zero values, and discard the cache path when disabled."""
    config = auto_defaults | {k: v for k, v in user_args.items() if v is not None}
    if not config.get("use_cache", True):
        config.pop("cache_dir", None)

    return config


def parse_size_string(size_str: str) -> int:
    """Parse bytes or a size with binary units, e.g. 1.5KB or 10GB."""
    if not size_str:
        return 0

    size_str = size_str.upper().strip()

    # Handle raw numbers (assume bytes)
    if size_str.isdigit():
        return int(size_str)

    # Try longer suffixes before the trailing B.
    for unit, power in (("TB", 4), ("GB", 3), ("MB", 2), ("KB", 1), ("B", 0)):
        if size_str.endswith(unit):
            try:
                return int(float(size_str[: -len(unit)]) * 1024**power)
            except ValueError:
                break
    raise ValueError(f"Invalid size format: {size_str}. Use format like '10GB', '500MB', etc.")
