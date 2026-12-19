import pytest

from modelaudit.utils.sources.pytorch_hub import is_cleartext_pytorch_hub_url, is_pytorch_hub_url


class TestPytorchHubURLDetection:
    def test_valid_urls(self) -> None:
        valid = [
            "https://pytorch.org/hub/pytorch_vision_resnet/",
            "https://pytorch.org/hub/ultralytics_yolov5/",
            "HTTPS://PYTORCH.ORG/hub/pytorch_vision_resnet/",
        ]
        for url in valid:
            assert is_pytorch_hub_url(url)

    def test_invalid_urls(self) -> None:
        invalid = [
            "https://example.com/model",
            "pytorch.org/hub/model",  # missing scheme
            "",
        ]
        for url in invalid:
            assert not is_pytorch_hub_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://pytorch.org/hub/pytorch_vision_resnet/",
        "HTTP://PYTORCH.ORG/hub/pytorch_vision_resnet/",
    ],
)
def test_rejects_cleartext_pytorch_hub_urls(url: str) -> None:
    assert not is_pytorch_hub_url(url)
    assert is_cleartext_pytorch_hub_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://pytorch.org.evil.example/hub/pytorch_vision_resnet/",
        "http://pytorch.org@evil.example/hub/pytorch_vision_resnet/",
        "http://example.com/hub/pytorch_vision_resnet/",
    ],
)
def test_cleartext_pytorch_hub_detection_rejects_hostname_near_matches(url: str) -> None:
    assert not is_cleartext_pytorch_hub_url(url)
