"""Retry call compatibility after retiring diagnostic masking."""

from collections.abc import Callable
from unittest.mock import Mock

import pytest

from modelaudit.utils.helpers.retry import RetryError, exponential_backoff, retry_cloud_operation, retry_with_backoff


@pytest.mark.parametrize(
    "operation",
    [
        lambda: exponential_backoff(lambda: 17, max_retries=0, sanitize_error=str)(),
        lambda: retry_with_backoff(max_retries=0, sanitize_error=str)(lambda: 17)(),
        lambda: retry_cloud_operation(lambda: 17, max_retries=0, sanitize_error=str),
    ],
)
def test_retry_accepts_retired_sanitizer_keyword(operation: Callable[[], int]) -> None:
    assert operation() == 17


@pytest.mark.parametrize("control", ["\r", "\n", "\t", "\r\n"])
def test_retry_logs_one_line_and_retains_raw_exception(control: str, caplog: pytest.LogCaptureFixture) -> None:
    error = OSError(f"token=synthetic-secret{control}FORGED")
    operation = Mock(side_effect=error)
    with caplog.at_level("DEBUG", logger="modelaudit.utils.helpers.retry"), pytest.raises(RetryError) as raised:
        exponential_backoff(operation, max_retries=1, base_delay=0, jitter=False)()
    assert operation.call_count == 2
    assert raised.value.last_error is error
    messages = [record.message for record in caplog.records if record.name == "modelaudit.utils.helpers.retry"]
    assert len(messages) == 1
    assert messages[0].startswith("Attempt 1 failed for ") and len(messages[0].splitlines()) == 1
    assert control + "FORGED" not in messages[0]
    assert "synthetic-secret" in messages[0]


def test_retry_exclusion_takes_precedence_over_retryable_base() -> None:
    class UnsafeDestination(OSError):
        pass

    operation = Mock(side_effect=UnsafeDestination())
    wrapped = retry_with_backoff(base_delay=0, retry_on=(OSError,), do_not_retry_on=(UnsafeDestination,))(operation)
    with pytest.raises(UnsafeDestination):
        wrapped()
    operation.assert_called_once()


def test_cloud_retry_handles_transport_errors_only(monkeypatch: pytest.MonkeyPatch) -> None:
    import requests

    monkeypatch.setattr("modelaudit.utils.helpers.retry.time.sleep", lambda _: None)
    operation = Mock(side_effect=[requests.HTTPError(), TimeoutError(), "ok"])
    assert retry_cloud_operation(operation, max_retries=2) == "ok"
    invalid = Mock(side_effect=ValueError())
    with pytest.raises(ValueError):
        retry_cloud_operation(invalid)
    invalid.assert_called_once()
