"""Share PyTorch package analysis work across files and nested archives in one scan."""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from enum import Enum, auto
from importlib.util import resolve_name
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from modelaudit.detectors._jit_builtins import _BuiltinWork


class PeerRisk(Enum):
    CALLBACK = auto()
    LOOKUP = auto()
    CONTAINER = auto()
    LAZY = auto()
    KEY = auto()
    PROPERTY = auto()


CALLBACK_BUILTINS = {
    **dict.fromkeys(("map", "filter"), PeerRisk.LAZY),
    **dict.fromkeys(("min", "max", "sorted"), PeerRisk.KEY),
}
PEER_HELPERS = {
    "getattr": PeerRisk.LOOKUP,
    "property": PeerRisk.PROPERTY,
    **CALLBACK_BUILTINS,
    **dict.fromkeys(("list", "tuple", "set", "dict"), PeerRisk.CONTAINER),
}


@dataclass
class PeerUses:
    """Local evidence for matching imported helpers, collected before aliases change."""

    replaced: ast.alias | None = None
    keys: dict[ast.Call, set[str]] = field(default_factory=dict)
    getters: set[ast.Call] = field(default_factory=set)
    risks: set[tuple[ast.expr, PeerRisk]] = field(default_factory=set)
    exposed_method: bool = False
    callback_reads: int = 0


_Value = str | frozenset[str] | PeerRisk


@dataclass(eq=False, slots=True)
class _Slot:
    # Strings name peer modules. Frozen sets describe the builtin namespace.
    values: set[_Value] = field(default_factory=set)
    copies: set[_Slot] = field(default_factory=set)
    attributes: dict[str, _Slot] = field(default_factory=dict)
    read: bool = False
    risks: set[PeerRisk] = field(default_factory=set)
    lookups: list[tuple[_Slot, _Slot]] = field(default_factory=list)


@dataclass
class PackageImports:
    """Connect exact imports, reexports and attribute reads within one archive root."""

    _modules: dict[tuple[str, str], _Slot] = field(default_factory=dict)

    def record(
        self,
        member: str,
        nodes: list[tuple[ast.AST, bool]],
        reads: set[str],
        uses: PeerUses,
        exports: Iterator[tuple[str, frozenset[str] | PeerRisk]],
        reserve: Callable[[int], bool],
    ) -> bool:
        """Return whether new import evidence reaches a read. Never load peer code."""
        root, _, path = member.partition("/")
        package = path.rpartition("/")[0].replace("/", ".")
        absolute = path.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
        pending: list[tuple[_Slot, _Value]] = []

        def namespace(module: str) -> _Slot:
            return self._modules.setdefault((root, module), _Slot())

        def symbol(module: str, name: str) -> _Slot:
            owner = namespace(module)
            if name not in owner.attributes:
                owner.attributes[name] = slot = _Slot()
                # Replay earlier wildcard sources for this new name only.
                if owner.values and reserve(len(owner.values)):
                    projection = _Slot(attributes={name: slot})
                    pending.extend((projection, value) for value in owner.values)
            return owner.attributes[name]

        def connect(source: _Slot, target: _Slot) -> bool:
            if target not in source.copies:
                if not reserve(1 + len(source.values)):
                    return False
                source.copies.add(target)
                pending.extend((target, value) for value in source.values)
            return True

        # Importing a child exposes it on its parent, including namespace
        # packages without __init__.py. Charge each materialized path prefix.
        child = absolute
        while "." in child:
            if not reserve(len(child)):
                return False
            parent, _, name = child.rpartition(".")
            pending.append((symbol(parent, name), child))
            child = parent
        pending.extend((symbol(absolute, name), value) for name, value in exports)

        # Private local slots distinguish imports read in this module from
        # its own builtin aliases, which the ordinary visitor already tracks.
        local: dict[str, _Slot] = {}
        attributes: dict[ast.AST, _Slot] = {}

        def binding(name: str) -> _Slot:
            return local.setdefault(name, _Slot(read=name in reads))

        def reference(node: ast.expr) -> _Slot | None:
            return binding(node.id) if isinstance(node, ast.Name) else attributes.get(node)

        def alias_to(source: _Slot, name: str, exported: bool) -> bool:
            return connect(source, binding(name)) and (not exported or connect(source, symbol(absolute, name)))

        if not any(isinstance(stmt, (ast.Import, ast.ImportFrom)) for stmt, _ in nodes):
            nodes = []
        unread: set[ast.alias] = set()
        # A private, unused import cannot feed a sibling method's local.
        # Keep partial imports, captured frames and all implicit reads.
        if not any(isinstance(stmt, ast.Attribute) and stmt.attr == "f_locals" for stmt, _ in nodes):
            for stmt, top_level in nodes:
                if (
                    top_level
                    and isinstance(stmt, ast.FunctionDef)
                    and not stmt.decorator_list
                    and stmt.name not in reads
                ):
                    match stmt.body:
                        case [ast.Import(names=[alias])] | [ast.ImportFrom(names=[alias])]:
                            unread.add(alias)
        # Children precede parents here. Each attribute path is built once.
        for stmt, exported in reversed(nodes):
            if uses.exposed_method:
                if isinstance(stmt, ast.Call):
                    uses.risks.add((stmt.func, PeerRisk.PROPERTY))
                elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    uses.risks.update((d, PeerRisk.PROPERTY) for d in stmt.decorator_list)
            if isinstance(stmt, ast.Attribute) and isinstance(stmt.ctx, ast.Load):
                if owner := reference(stmt.value):
                    attributes[stmt] = owner.attributes.setdefault(stmt.attr, _Slot(read=True))
            elif isinstance(stmt, ast.Call) and len(stmt.args) >= 2:
                key = stmt.args[1]
                keys = (
                    {key.value} if isinstance(key, ast.Constant) and isinstance(key.value, str) else uses.keys.get(stmt)
                )
                if not keys or not (owner := reference(stmt.args[0])):
                    continue
                attributes[stmt] = result = _Slot(read=True)
                projection = _Slot(attributes=dict.fromkeys(keys, result))
                if stmt in uses.getters or (isinstance(stmt.func, ast.Name) and stmt.func.id == "getattr"):
                    if not connect(owner, projection):
                        return False
                elif getter := reference(stmt.func):
                    # Delay the read until the imported callee resolves to getattr.
                    getter.lookups.append((owner, projection))
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                if stmt.value is None or (source := reference(stmt.value)) is None:
                    continue
                if isinstance(stmt, ast.NamedExpr):
                    attributes[stmt] = source
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for target in targets:
                    if isinstance(target, ast.Name) and not alias_to(source, target.id, exported):
                        return False
            elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                module = ""
                if isinstance(stmt, ast.ImportFrom):
                    module = stmt.module or ""
                    if stmt.level:
                        if not reserve(len(package) + stmt.level):
                            return False
                        try:
                            module = resolve_name("." * stmt.level + module, package)
                        except ImportError:
                            continue
                for alias in stmt.names:
                    if alias in unread:
                        continue
                    if alias.name == "*":
                        # __all__ can expose even private names. Project local
                        # reads and any names requested by downstream peers.
                        if exported:
                            pending.append((namespace(absolute), module))
                        if not reserve(len(reads)):
                            return False
                        for name in reads:
                            if not connect(symbol(module, name), binding(name)):
                                return False
                        continue
                    name = alias.asname or alias.name.partition(".")[0]
                    if isinstance(stmt, ast.Import):
                        source = _Slot(values={alias.name if alias.asname else name})
                    else:
                        source = symbol(module, alias.name)
                    if alias is uses.replaced:
                        # A cyclic importer can still see the initial export.
                        if not connect(source, symbol(absolute, name)):
                            return False
                    elif not alias_to(source, name, exported):
                        return False

        for callee, risk in uses.risks:
            if slot := reference(callee):
                slot.risks.add(risk)

        matched = False
        # Each slot/value pair is published once. New edges also receive
        # earlier values via connect(), so reexports can precede their source.
        while pending:
            slot, value = pending.pop()
            if value in slot.values:
                continue
            if not reserve(1 + len(slot.copies) + len(slot.attributes)):
                return matched
            slot.values.add(value)
            pending.extend((target, value) for target in slot.copies)
            if isinstance(value, PeerRisk):
                matched |= slot.read if value is PeerRisk.CALLBACK else value in slot.risks
                if value is PeerRisk.LOOKUP:
                    for owner, projection in slot.lookups:
                        if not connect(owner, projection):
                            return matched
            elif isinstance(value, frozenset):
                for name, projected in slot.attributes.items():
                    if name in value:
                        pending.append((projected, PeerRisk.CALLBACK))
                    elif name in PEER_HELPERS:
                        pending.append((projected, PEER_HELPERS[name]))
            else:
                for name, projected in slot.attributes.items():
                    if not connect(symbol(value, name), projected):
                        return matched
        return matched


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
