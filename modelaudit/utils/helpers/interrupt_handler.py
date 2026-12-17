"""Cooperative cancellation for scans, including work dispatched to threads.

The first SIGINT or SIGTERM sets an event that scanners check at safe points.
A second interrupt forces termination, even if a scanner has stopped responding.
"""

import logging
import os
import signal
import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from types import FrameType

logger = logging.getLogger("modelaudit.interrupt")


class InterruptHandler:
    """Share an interrupt request across the workers of an active scan."""

    def __init__(self) -> None:
        self._interrupted = threading.Event()
        self._active = False

    def _signal_handler(self, signum: int, frame: FrameType | None) -> None:
        if self.is_interrupted():
            logger.warning("Second interrupt received - forcing immediate termination")
            os._exit(130)
        else:
            logger.debug("Interrupt signal %s received, initiating graceful shutdown", signum)
            logger.debug("Press Ctrl+C again to force immediate termination")
            self._interrupted.set()

    def is_interrupted(self) -> bool:
        return self._interrupted.is_set()

    def reset(self) -> None:
        self._interrupted.clear()

    def check_interrupted(self) -> None:
        """Raise at a point where the calling scanner can safely stop."""
        if self.is_interrupted():
            raise KeyboardInterrupt("Scan interrupted by user")

    @contextmanager
    def install_handlers(self, *, reset: bool = False) -> Iterator[None]:
        """Only the outermost scan owns the signal handlers and interrupt state."""
        if self._active:
            yield
            return

        # Python only allows the main thread to install signal handlers.
        # Workers observe the shared event and never need a signal-handler lock.
        if reset:
            self.reset()
        previous_int = signal.signal(signal.SIGINT, self._signal_handler)
        previous_term = None
        try:
            with suppress(AttributeError, ValueError):
                previous_term = signal.signal(signal.SIGTERM, self._signal_handler)
            self._active = True
            logger.debug("Interrupt handlers installed")
            yield
        finally:
            self._active = False
            if previous_term is not None:
                with suppress(AttributeError, ValueError):
                    signal.signal(signal.SIGTERM, previous_term)
            if previous_int is not None:
                signal.signal(signal.SIGINT, previous_int)
            logger.debug("Interrupt handlers restored")


_interrupt_handler = InterruptHandler()


def get_interrupt_handler() -> InterruptHandler:
    return _interrupt_handler


def check_interrupted() -> None:
    """Raise KeyboardInterrupt if the active scan was interrupted."""
    _interrupt_handler.check_interrupted()


def is_interrupted() -> bool:
    return _interrupt_handler.is_interrupted()


def reset_interrupt() -> None:
    _interrupt_handler.reset()


@contextmanager
def interruptible_scan() -> Iterator[InterruptHandler]:
    """Start a fresh cancellation scope, or join the active scan if nested."""
    handler = get_interrupt_handler()
    with handler.install_handlers(reset=True):
        yield handler
