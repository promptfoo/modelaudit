"""Share PyTorch package analysis work across files and nested archives in one scan."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from modelaudit.detectors._jit_builtins import _BuiltinWork


@dataclass
class PackageImports:
    """Direct sibling imports and dangerous exports from one package archive."""

    reads: set[tuple[str, str, str]] = field(default_factory=set)
    exports: set[tuple[str, str, str]] = field(default_factory=set)


@dataclass
class _PackageBudget:
    work: _BuiltinWork | None = None


_BUDGET: ContextVar[_PackageBudget | None] = ContextVar("torch_package_work", default=None)


@contextmanager
def package_work_scope() -> Iterator[None]:
    if _BUDGET.get() is not None:
        yield
        return
    token = _BUDGET.set(_PackageBudget())
    try:
        yield
    finally:
        _BUDGET.reset(token)


def package_work() -> _BuiltinWork:
    # Avoid loading the detectors on ordinary file and archive scans.
    from modelaudit.detectors._jit_builtins import _DangerousBuiltinCallVisitor

    budget = _BUDGET.get() or _PackageBudget()
    if budget.work is None:
        budget.work = _DangerousBuiltinCallVisitor.new_work()
    return budget.work
