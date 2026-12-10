"""Cloud-provider evidence in model text."""

import pytest

from modelaudit.detectors.network_comm import NetworkCommDetector


@pytest.mark.parametrize(
    ("url", "provider"),
    [
        ("s3://my-bucket/path/to/model.bin", "s3"),
        ("https://my-bucket.s3.amazonaws.com/path/file.pt", "s3"),
        ("https://s3.amazonaws.com/mybucket/model.bin", "s3"),
        ("https://s3.eu-central-1.amazonaws.com/bucket/weights.bin", "s3"),
        ("gs://gcp-ml-models/weights.safetensors", "gcs"),
        ("https://storage.googleapis.com/my-bucket/model.bin", "gcs"),
        ("https://storage.cloud.google.com/bucket/weights.pt", "gcs"),
        ("https://myaccount.blob.core.windows.net/container/model.bin", "azure"),
        ("az://my-container/model.bin", "azure"),
        ("wasbs://container@account.blob.core.windows.net/path/model.bin", "azure"),
        ("wasb://container@account.blob.core.windows.net/model.bin", "azure"),
        ("abfss://container@account.dfs.core.windows.net/model.bin", "azure"),
        ("abfs://container@account.dfs.core.windows.net/weights.pt", "azure"),
        ("https://huggingface.co/meta-llama/Llama-2-7b", "huggingface"),
        ("https://huggingface.co/bert-base/uncased/resolve/main/model.bin", "huggingface"),
    ],
)
def test_cloud_references_report_the_provider_once(url: str, provider: str) -> None:
    findings = NetworkCommDetector().scan(url.encode(), context="test.json")
    (cloud,) = [row for row in findings if row["type"] == "cloud_storage_url"]
    assert cloud["provider"] == provider
    assert cloud["severity"] == "INFO"


def test_duplicate_sources_do_not_mask_distinct_risks_or_misclassify_other_hosts() -> None:
    content = b"""[
        "s3://malware-bucket/evil-model.bin", "s3://malware-bucket/evil-model.bin",
        "gs://bucket/model.bin", "az://container/weights.pt",
        "https://pytorch.org/docs", "https://tensorflow.org/guide",
        "https://github.com/user/repo", "http://localhost:8080/api",
        "https://storage.googleapis.com.example.net/bucket/model.bin"
    ]"""
    findings = NetworkCommDetector().scan(content, context="config.json")
    cloud = [item for item in findings if item["type"] == "cloud_storage_url"]
    assert len(cloud) == 3
    assert {(row["url"], row["provider"], row["severity"]) for row in cloud} == {
        ("s3://malware-bucket/evil-model.bin", "s3", "WARNING"),
        ("gs://bucket/model.bin", "gcs", "INFO"),
        ("az://container/weights.pt", "azure", "INFO"),
    }
