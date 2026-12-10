"""Tests for CLI automatic-default configuration."""

from pathlib import Path

import pytest

from modelaudit.utils.auto_defaults import (
    apply_auto_overrides,
    detect_file_size,
    detect_input_type,
    generate_auto_defaults,
    parse_size_string,
)


def test_detect_input_type_cloud():
    """Test detection of cloud storage types."""
    assert detect_input_type("s3://bucket/model.pt") == "cloud_s3"
    assert detect_input_type("R2://bucket/model.pt") == "cloud_s3"
    assert detect_input_type("https://bucket.s3.us-west-2.amazonaws.com/model.pt") == "cloud_s3"
    assert detect_input_type("https://s3.us-west-2.amazonaws.com/bucket/model.pt") == "cloud_s3"
    assert detect_input_type("https://bucket.account.r2.cloudflarestorage.com/model.pt") == "cloud_s3"
    assert detect_input_type("gs://bucket/model.pt") == "cloud_gcs"
    assert detect_input_type("https://bucket.storage.googleapis.com/model.pt") == "cloud_gcs"
    assert detect_input_type("https://storage.cloud.google.com/bucket/model.pt") == "cloud_gcs"
    assert detect_input_type("az://container/model.pt") == "cloud_azure"
    assert detect_input_type("https://account.blob.core.windows.net/container") == "cloud_azure"
    assert detect_input_type("AZ://container/model.pt") == "cloud_azure"
    assert detect_input_type("https://bucket.s3.amazonaws.com./model.pt") == "cloud_s3"
    assert detect_input_type("https://storage.googleapis.com./bucket/model.pt") == "cloud_gcs"
    assert detect_input_type("https://bucket.s3.cn-north-1.amazonaws.com.cn/model.pt") == "cloud_s3"
    assert detect_input_type("https://s3.us-iso-east-1.c2s.ic.gov/bucket/model.pt") == "cloud_s3"
    assert detect_input_type("https://bucket.s3.eusc-de-east-1.amazonaws.eu/model.pt") == "cloud_s3"
    assert detect_input_type("https://bucket.s3-fips.us-east-1.amazonaws.com/model.pt") == "cloud_s3"
    assert detect_input_type("https://s3-fips.us-east-1.amazonaws.com/bucket/model.pt") == "cloud_s3"
    assert detect_input_type("https://bucket.s3-accelerate.amazonaws.com/model.pt") == "cloud_s3"
    assert detect_input_type("https://bucket.s3-accelerate.dualstack.amazonaws.com/model.pt") == "cloud_s3"


@pytest.mark.parametrize(
    "url",
    [
        "https://bucket.s3.us-west-2.amazonaws.com.evil.test/model.pt",
        "https://bucket.s3-fips.us-east-1.amazonaws.com.evil.test/model.pt",
        "https://bucket.s3-accelerate.amazonaws.com.evil.test/model.pt",
        "https://storage.googleapis.com.evil.test/bucket/model.pt",
        "https://bucket.storage.googleapis.com.evil.test/model.pt",
        "https://account.r2.cloudflarestorage.com.evil.test/bucket/model.pt",
    ],
)
def test_detect_input_type_rejects_cloud_host_suffix_tricks(url: str) -> None:
    assert detect_input_type(url) == "local_file"


@pytest.mark.parametrize(
    "url",
    [
        "ftp://bucket.s3.amazonaws.com/model.pt",
        "file://storage.googleapis.com/bucket/model.pt",
        "ssh://account.blob.core.windows.net/container/model.pt",
        "ftp://account.r2.cloudflarestorage.com/bucket/model.pt",
    ],
)
def test_detect_input_type_requires_https_for_provider_hostnames(url: str) -> None:
    assert detect_input_type(url) == "local_file"


@pytest.mark.parametrize(
    "url",
    [
        "https://user@bucket.s3.amazonaws.com/model.pt",
        "https://bucket.s3.amazonaws.com:444/model.pt",
        "https://storage.googleapis.com:not-a-port/bucket/model.pt",
        "https://account.blob.core.windows.net:8443/container/model.pt",
    ],
)
def test_detect_input_type_rejects_ambiguous_https_authorities(url: str) -> None:
    assert detect_input_type(url) == "local_file"


def test_detect_input_type_registries():
    """Test detection of model registry types."""
    assert detect_input_type("hf://user/model") == "huggingface"
    assert detect_input_type("https://huggingface.co/user/model") == "huggingface"
    assert detect_input_type("models:/model/v1") == "mlflow"
    assert detect_input_type("pytorch.org/hub/pytorch_vision_resnet") == "pytorch_hub"
    assert detect_input_type("https://company.jfrog.io/artifactory/repo/model.pt") == "jfrog"


def test_local_file_and_directory_defaults(tmp_path: Path) -> None:
    model = tmp_path / "weights.pt"
    model.write_bytes(b"data")
    (tmp_path / "subdir").mkdir()
    (tmp_path / "subdir" / "notes.txt").write_bytes(b"abc")

    assert detect_input_type(str(model)) == "local_file"
    assert detect_file_size(str(model)) == 4
    defaults = generate_auto_defaults([str(model)])
    assert defaults["skip_non_model_files"]
    assert not defaults["use_cache"]
    assert not defaults["selective_download"]
    assert not defaults["large_model_support"]
    assert not defaults["show_progress"]

    assert detect_input_type(str(tmp_path)) == "local_directory"
    assert detect_file_size(str(tmp_path)) == 7
    assert not generate_auto_defaults([str(tmp_path)])["skip_non_model_files"]


@pytest.mark.parametrize(
    ("source", "file_limit", "timeout"),
    [
        ("s3://bucket/models/", 50 * 1024**3, 7200),
        ("https://storage.cloud.google.com/bucket/model.pkl", 50 * 1024**3, 7200),
        ("az://container/model.pt", 50 * 1024**3, 7200),
        ("hf://user/model", 0, 3600),
        ("https://company.jfrog.io/artifactory/repo/model.pt", 0, 3600),
    ],
)
def test_remote_defaults_cache_selected_downloads(source: str, file_limit: int, timeout: int) -> None:
    defaults = generate_auto_defaults([source])
    assert defaults["use_cache"]
    assert defaults["selective_download"]
    assert defaults["max_file_size"] == file_limit
    assert defaults["timeout"] == timeout


@pytest.mark.parametrize(("extra", "stream", "timeout"), [(0, False, 10_800), (1, True, 21_600)])
def test_auto_streaming_starts_above_ten_gibibytes_in_mixed_scans(
    monkeypatch: pytest.MonkeyPatch, extra: int, stream: bool, timeout: int
) -> None:
    sizes = {"s3://bucket/model.pkl": 0, "large.bin": 10 * 1024**3 + extra}
    monkeypatch.setattr("modelaudit.utils.helpers.auto_defaults.detect_file_size", sizes.__getitem__)
    defaults = generate_auto_defaults(list(sizes))
    assert defaults["stream_analysis"] is stream
    assert defaults["timeout"] == timeout


def test_explicit_overrides_keep_zero_and_disable_the_automatic_cache_directory() -> None:
    defaults = generate_auto_defaults(["s3://bucket/model.pkl"])
    effective = apply_auto_overrides({"use_cache": False, "max_file_size": 0, "timeout": None}, defaults)
    assert effective["max_file_size"] == 0
    assert not effective["use_cache"]
    assert "cache_dir" not in effective
    assert effective["timeout"] == 7200
    assert "cache_dir" in defaults


def test_parse_size_string() -> None:
    assert parse_size_string("100") == 100
    assert parse_size_string("1B") == 1
    assert parse_size_string(" 1.5kb ") == 1536
    assert parse_size_string("5MB") == 5 * 1024**2
    assert parse_size_string("2GB") == 2 * 1024**3
    assert parse_size_string("1TB") == 1024**4
    with pytest.raises(ValueError, match="Invalid size format"):
        parse_size_string("invalid")
