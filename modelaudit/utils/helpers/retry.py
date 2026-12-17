"""Retry logic utilities for robust cloud operations."""

import functools
import logging
import random
import time
from collections.abc import Callable
from typing import Any, TypeVar

import click

from .evidence import format_terminal_text

logger = logging.getLogger(__name__)

# The retired sanitizer keyword stays accepted so existing retry calls keep working.

T = TypeVar("T")


class RetryError(Exception):
    """Raised when all retry attempts fail."""

    def __init__(self, message: str, last_error: Exception | None = None):
        super().__init__(message)
        self.last_error = last_error


def exponential_backoff(
    func: Callable[..., T],
    max_retries: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 60.0,
    exponential_base: float = 2.0,
    jitter: bool = True,
    retry_on: tuple[type[Exception], ...] | None = None,
    do_not_retry_on: tuple[type[Exception], ...] | None = None,
    verbose: bool = False,
    sanitize_error: Callable[[Exception], object] | None = None,
) -> Callable[..., T]:
    """Retry up to max_retries after the first failure. Exclusions take priority.

    Delays grow exponentially up to max_delay, then optional jitter scales
    each delay by a random factor between 0.5 and 1.5.
    """

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> T:
        last_exception = None

        for attempt in range(max_retries + 1):
            try:
                return func(*args, **kwargs)
            except Exception as e:
                if (do_not_retry_on and isinstance(e, do_not_retry_on)) or (retry_on and not isinstance(e, retry_on)):
                    raise
                last_exception = e
                if attempt == max_retries:
                    break

                delay = min(base_delay * exponential_base**attempt, max_delay)
                if jitter:
                    delay *= 0.5 + random.random()

                logger.debug(
                    f"Attempt {attempt + 1} failed for {getattr(func, '__name__', 'unknown')}: "
                    f"{format_terminal_text(str(e))}. "
                    f"Retrying in {delay:.1f} seconds..."
                )

                if verbose:
                    click.echo(
                        f"⚠️  Connection failed (attempt {attempt + 1}/{max_retries + 1}). "
                        f"Retrying in {delay:.1f} seconds..."
                    )

                time.sleep(delay)

        # All retries exhausted
        raise RetryError(
            f"Failed after {max_retries + 1} attempts: {getattr(func, '__name__', 'unknown')}",
            last_error=last_exception,
        )

    return wrapper


def retry_with_backoff(
    max_retries: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 60.0,
    exponential_base: float = 2.0,
    jitter: bool = True,
    retry_on: tuple[type[Exception], ...] | None = None,
    do_not_retry_on: tuple[type[Exception], ...] | None = None,
    verbose: bool = False,
    sanitize_error: Callable[[Exception], object] | None = None,
) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """Configure exponential_backoff for use as a decorator."""

    def decorator(func: Callable[..., T]) -> Callable[..., T]:
        return exponential_backoff(
            func,
            max_retries=max_retries,
            base_delay=base_delay,
            max_delay=max_delay,
            exponential_base=exponential_base,
            jitter=jitter,
            retry_on=retry_on,
            do_not_retry_on=do_not_retry_on,
            verbose=verbose,
        )

    return decorator


def retry_cloud_operation(
    func: Callable[..., T],
    *args: Any,
    max_retries: int = 3,
    verbose: bool = False,
    sanitize_error: Callable[[Exception], object] | None = None,
    **kwargs: Any,
) -> T:
    """Retry network and filesystem failures, forwarding other exceptions."""
    # ConnectionError, TimeoutError, requests' transport errors and fsspec's
    # FSTimeoutError all inherit OSError. No optional imports are needed.
    wrapped = exponential_backoff(func, max_retries=max_retries, retry_on=(OSError,), verbose=verbose)
    return wrapped(*args, **kwargs)
