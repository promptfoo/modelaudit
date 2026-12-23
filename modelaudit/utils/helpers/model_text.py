"""Parse model text without importing compiler helpers from the caller's project."""

import ast
import sys
import time
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
from functools import wraps
from typing import TYPE_CHECKING, ParamSpec, TypeVar

from modelaudit.scanner_results import SCAN_DEADLINE, IssueSeverity, ScanResult, mark_inconclusive_scan_result

if TYPE_CHECKING:
    from modelaudit_picklescan.companion import TextParser


class ParserUnavailable(SyntaxError):
    """Unable to validate syntax. Never use this to prove text is inert."""


@dataclass
class _Budget:
    deadline: float
    # Bound requests independently of the cumulative serialized byte budget.
    remaining: int = 512
    worker: "TextParser | None" = None
    unavailable: bool = False

    def __post_init__(self) -> None:
        self.deadline = min(self.deadline, SCAN_DEADLINE.get())

    def close(self) -> None:
        if self.worker is not None:
            self.worker.close()


_budget: ContextVar[_Budget | None] = ContextVar("model_text_budget", default=None)
_P = ParamSpec("_P")


def bounded_parsing(scan: Callable[_P, ScanResult]) -> Callable[_P, ScanResult]:
    """Share a worker allowance and deadline within a parent scan."""

    @wraps(scan)
    def run(*args: _P.args, **kwargs: _P.kwargs) -> ScanResult:
        if _budget.get() is not None:
            return scan(*args, **kwargs)
        timeout = kwargs.get("timeout") or getattr(args[0], "timeout", 10)
        budget = _Budget(time.monotonic() + (timeout if isinstance(timeout, (int, float)) else 10))
        token = _budget.set(budget)
        try:
            result = scan(*args, **kwargs)
            if budget.unavailable:
                reason = "isolated_model_parser_unavailable"
                mark_inconclusive_scan_result(result, reason)
                result.add_check(
                    name="Model text inspection",
                    passed=False,
                    severity=IssueSeverity.INFO,
                    message="Isolated model text inspection was incomplete",
                    details={"analysis_incomplete": True, "scan_outcome_reason": reason},
                )
                result.finish(success=False)
            return result
        finally:
            _budget.reset(token)
            budget.close()

    return run


_T = TypeVar("_T")


def bounded_detector(incomplete: Callable[[], _T]) -> Callable[[Callable[_P, list[_T]]], Callable[_P, list[_T]]]:
    """Direct detector calls need the same shared budget and explicit failure as parent scans."""

    def decorate(scan: Callable[_P, list[_T]]) -> Callable[_P, list[_T]]:
        @wraps(scan)
        def run(*args: _P.args, **kwargs: _P.kwargs) -> list[_T]:
            if _budget.get() is not None:
                return scan(*args, **kwargs)
            budget = _Budget(time.monotonic() + 10)
            token = _budget.set(budget)
            try:
                findings = scan(*args, **kwargs)
                if budget.unavailable:
                    findings.append(incomplete())
                return findings
            finally:
                _budget.reset(token)
                budget.close()

        return run

    return decorate


def parse_model_text(text: str, *, validate: bool = False, filename: str = "<model text>") -> ast.Module:
    digits = sys.get_int_max_str_digits()
    if text.isascii() and "\\N" not in text and (len(text) <= 4300 or 0 < digits <= 4300):
        tree = ast.parse(text, filename=filename)
        if validate:
            compile(tree, filename, "exec", dont_inherit=True)
        return tree
    budget = _budget.get() or _Budget(time.monotonic() + 10)
    if budget.unavailable or not budget.remaining or time.monotonic() >= budget.deadline:
        budget.unavailable = True
        raise ParserUnavailable("source inspection budget exhausted")
    budget.remaining -= 1
    try:
        from modelaudit_picklescan import companion
    except ImportError as exc:
        budget.unavailable = True
        raise ParserUnavailable("isolated parser unavailable") from exc
    try:
        if _budget.get() is None:
            return companion.parse_once(text, filename, validate=validate, deadline=budget.deadline)
        if budget.worker is None:
            budget.worker = companion.TextParser(budget.deadline)
        return budget.worker.parse(text, filename, validate=validate)
    except companion.InvalidSource:
        raise
    except Exception as exc:
        budget.unavailable = True
        raise ParserUnavailable("isolated parser failed") from exc


def parse_model_expression(text: str) -> ast.expr:
    body = parse_model_text(text).body
    if len(body) != 1 or not isinstance(body[0], ast.Expr):
        raise SyntaxError("expected a single expression")
    return body[0].value
