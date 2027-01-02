"""Share PyTorch package analysis work across files and nested archives in one scan."""

from __future__ import annotations

import ast
from collections import defaultdict
from collections.abc import Callable, Collection, Iterator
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
    RETURNED = auto()
    LOOKUP = auto()
    OBJECT = auto()
    NAMESPACE = auto()
    CONTAINER = auto()
    CALL = auto()
    REDUCE = auto()
    PARTIAL = auto()
    LAZY = auto()
    KEY = auto()
    PROPERTY = auto()


CALLBACK_BUILTINS = {
    **dict.fromkeys(("map", "filter"), PeerRisk.LAZY),
    **dict.fromkeys(("min", "max", "sorted"), PeerRisk.KEY),
}
PEER_INVOKERS = {
    "operator.call": PeerRisk.CALL,
    "functools.partial": PeerRisk.PARTIAL,
    "functools.reduce": PeerRisk.REDUCE,
}
PEER_HELPERS = {
    "getattr": PeerRisk.LOOKUP,
    "object": PeerRisk.OBJECT,
    "vars": PeerRisk.NAMESPACE,
    "property": PeerRisk.PROPERTY,
    **CALLBACK_BUILTINS,
    **dict.fromkeys(
        ("list", "tuple", "set", "dict", "iter", "next", "reversed", "enumerate", "zip", "staticmethod"),
        PeerRisk.CONTAINER,
    ),
}


@dataclass(eq=False, slots=True)
class _Slot:
    # Strings name peer modules. Frozen sets describe the builtin namespace.
    reader: _Slot | None = None
    values: set[_Value] = field(default_factory=set)
    results: set[_Slot] = field(default_factory=set)
    copies: set[_Slot] = field(default_factory=set)
    attributes: dict[str, _Slot] = field(default_factory=dict)
    risks: set[PeerRisk] = field(default_factory=set)
    # Some links are enabled only by a particular helper or a circular import.
    when: dict[PeerRisk | str, list[tuple[_Slot, _Slot]]] = field(default_factory=lambda: defaultdict(list))


PeerBinding = PeerRisk | frozenset[str]


@dataclass(eq=False, slots=True)
class _Wildcard:
    module: str
    waiting: list[_Slot] = field(default_factory=list)
    lookup: Callable[[str], bool | PeerBinding | None] | None = None


def _public(name: str) -> bool:
    return not name.startswith("_")


@dataclass(frozen=True, slots=True)
class PeerAttribute:
    name: str
    value: PeerBinding | PeerAttribute | None = None


@dataclass(frozen=True, slots=True)
class PeerFactory:
    result: PeerRisk | PeerAttribute | PeerFactory = PeerRisk.RETURNED


# A function carries the slot of its defining namespace through reexports.
PeerExport = PeerBinding | _Slot | PeerFactory | PeerAttribute
_Value = str | _Wildcard | PeerExport | tuple[_Slot, str, PeerExport]


@dataclass
class PeerUses:
    """Build local edges while the visitor still knows the aliases at each use."""

    reads: set[str]
    star_filter: Callable[[str], bool] | None = _public
    fallback: Callable[[str], PeerBinding | None] | None = None
    replaced: ast.alias | None = None
    exposed_method: bool = False
    callback_reads: int = 0
    function_globals: _Slot = field(default_factory=_Slot)
    helpers: set[tuple[_Slot, PeerRisk]] = field(default_factory=set)
    namespaces: set[_Slot] = field(default_factory=set)
    slots: dict[ast.AST | str, _Slot] = field(default_factory=lambda: defaultdict(_Slot))
    partial: dict[ast.stmt, set[tuple[str, PeerExport]]] = field(default_factory=lambda: defaultdict(set))
    aliases: set[tuple[ast.AST, str, bool]] = field(default_factory=set)

    def slot(self, node: ast.AST | str) -> _Slot:
        while isinstance(node, (ast.NamedExpr, ast.Await)):
            node = node.target if isinstance(node, ast.NamedExpr) else node.value
        return self.slots[node.id if isinstance(node, ast.Name) else node]

    def partial_callback(self, node: ast.Call) -> None:
        result = _Slot(values={PeerRisk.RETURNED})
        self.slot(node.func).when[PeerRisk.PARTIAL].append((result, self.slot(node)))

    def project(
        self,
        result: ast.expr,
        owner: ast.expr,
        keys: set[str] | None,
        callee: ast.expr | None = None,
        builtins: frozenset[str] | None = None,
    ) -> None:
        # vars returns the namespace itself. Attribute and item reads select a
        # member from that same namespace, even after saving it in a local.
        target = self.slot(result)
        if keys is not None:
            target.risks.add(PeerRisk.CALLBACK)
            target = _Slot(attributes=dict.fromkeys(keys, target))
        if callee is None:
            self.slot(owner).copies.add(target)
        else:
            source = _Slot(values={builtins}) if builtins else self.slot(owner)
            guard = PeerRisk.LOOKUP if keys is not None else PeerRisk.NAMESPACE
            self.slot(callee).when[guard].append((source, target))


@dataclass
class PackageImports:
    """Connect exact imports, reexports and attribute reads within one archive root."""

    members: Collection[str] | None = None
    has_peers: bool = True
    _modules: dict[tuple[str, str], _Slot] = field(default_factory=lambda: defaultdict(_Slot))
    _loads: dict[tuple[str, str], _Slot] = field(default_factory=lambda: defaultdict(_Slot))
    _stars: dict[tuple[str, str], _Wildcard] = field(default_factory=dict)

    def record(
        self,
        member: str,
        nodes: list[tuple[ast.AST, bool]],
        uses: PeerUses,
        exports: set[tuple[str, PeerExport]],
        reserve: Callable[[int], bool],
    ) -> bool:
        """Return whether new import evidence reaches a read. Never load peer code."""
        root, _, path = member.partition("/")
        package = path.rpartition("/")[0].replace("/", ".")
        absolute = path.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
        star = self._stars.setdefault((root, absolute), _Wildcard(absolute))
        star.lookup = uses.star_filter or (lambda _: True)
        pending: list[tuple[_Slot, _Value]] = [(slot, star) for slot in star.waiting]
        star.waiting.clear()

        def symbol(module: str, name: str) -> _Slot:
            owner = self._modules[root, module]
            if name not in owner.attributes:
                owner.attributes[name] = slot = _Slot(reader=self._loads[root, module])
                # Replay earlier wildcard sources for this new name only.
                if owner.values and reserve(len(owner.values)):
                    projection = _Slot(attributes={name: slot})
                    pending.extend((projection, value) for value in owner.values)
            return owner.attributes[name]

        def connect(source: _Slot, target: _Slot) -> None:
            if target not in source.copies and reserve(1 + len(source.values)):
                source.copies.add(target)
                pending.extend((target, value) for value in source.values)

        # Importing a child exposes it on its parent, including namespace
        # packages without __init__.py. Charge each materialized path prefix.
        child = absolute
        while "." in child:
            if not reserve(len(child)):
                return False
            parent, _, name = child.rpartition(".")
            pending.append((symbol(parent, name), child))
            child = parent
        if uses.fallback:
            # Module __getattr__ provides missing attributes, including ones
            # requested by a peer scanned before the defining module.
            pending.append((self._modules[root, absolute], _Wildcard(absolute, lookup=uses.fallback)))
        for name, export in exports:
            pending.append((symbol(absolute, name), export))
            if export is uses.function_globals:
                pending.append((uses.slot(name), export))
        for name in uses.reads:
            uses.slot(name).risks.add(PeerRisk.CALLBACK)

        def bind(source: _Slot, name: str, exported: bool) -> None:
            connect(source, uses.slot(name))
            if exported:
                connect(source, symbol(absolute, name))

        for expr, name, exported in uses.aliases:
            bind(uses.slot(expr), name, exported)

        # Only suppress an unused, function-local import when no frame is exposed.
        unread: set[ast.alias] = set()
        if not any(isinstance(n, ast.Attribute) and n.attr == "f_locals" for n, _ in nodes):
            for stmt, top_level in nodes:
                match stmt:
                    case ast.FunctionDef(
                        name=name, decorator_list=[], body=[ast.Import(names=[alias]) | ast.ImportFrom(names=[alias])]
                    ) if top_level and name not in uses.reads:
                        unread.add(alias)
        importer = self._loads[root, absolute]
        for stmt, exported in nodes:
            if uses.exposed_method and isinstance(stmt, ast.Call):
                uses.slot(stmt.func).risks.add(PeerRisk.PROPERTY)
            elif uses.exposed_method and isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for decorator in stmt.decorator_list:
                    uses.slot(decorator).risks.add(PeerRisk.PROPERTY)
            if isinstance(stmt, ast.Attribute) and isinstance(stmt.ctx, ast.Load):
                uses.project(stmt, stmt.value, {stmt.attr})
            if not isinstance(stmt, (ast.Import, ast.ImportFrom)):
                continue
            module, level = (stmt.module or "", stmt.level) if isinstance(stmt, ast.ImportFrom) else ("", 0)
            if level:
                if not reserve(len(package) + level):
                    return False
                try:
                    module = resolve_name("." * level + module, package)
                except ImportError:
                    continue
            # Only circular readers can observe bindings from a partial import.
            if not reserve((1 + len(module)) * len(stmt.names)):
                return False
            targets = {module} if module else set()
            targets.update(f"{module}.{a.name}" if module else a.name for a in stmt.names)
            partial = uses.partial[stmt] - exports
            if not reserve(len(targets) * len(partial)):
                return False
            for imported in targets:
                dependency = self._loads[root, imported]
                connect(importer, dependency)
                if partial:
                    pending.append((dependency, imported))
                    for name, risk in partial:
                        export = symbol(absolute, name)
                        pending.append((export, (export, imported, risk)))
            for alias in stmt.names:
                if alias in unread:
                    continue
                if alias.name == "*":
                    wildcard = self._stars.setdefault((root, module), _Wildcard(module))
                    # Namespace packages have no source to finish the projection.
                    prefix = f"{root}/{module.replace('.', '/')}"
                    if self.members is not None and not (
                        f"{prefix}.py" in self.members or f"{prefix}/__init__.py" in self.members
                    ):
                        wildcard.lookup = _public
                    if exported:
                        pending.append((self._modules[root, absolute], wildcard))
                    if not reserve(len(uses.reads)):
                        return False
                    pending.append((_Slot(attributes={name: uses.slot(name) for name in uses.reads}), wildcard))
                    continue
                name = alias.asname or alias.name.partition(".")[0]
                if isinstance(stmt, ast.Import):
                    source = _Slot(values={alias.name if alias.asname else name})
                else:
                    source = symbol(module, alias.name)
                if alias is not uses.replaced:
                    bind(source, name, exported)
        for local in uses.slots.values():
            local.reader = importer
        pending.extend((ns, absolute) for ns in uses.namespaces)
        pending.extend(uses.helpers)
        matched = False
        # Each slot/value pair is published once. New edges also receive
        # earlier values via connect(), so reexports can precede their source.
        while pending:
            slot, value = pending.pop()
            if value in slot.values:
                continue
            if not reserve(1 + len(slot.copies) + len(slot.attributes)):
                return matched
            # Apply star imports and missing-name hooks to the same slots as explicit reads.
            if isinstance(value, _Wildcard) and value.lookup is None:
                value.waiting.append(slot)
                continue
            slot.values.add(value)
            # Resolve a transient export only on the loading path that can
            # observe it. A later, unrelated reader sees the final value.
            if isinstance(value, tuple) and slot is not value[0]:
                _, required, risk = value
                if slot.reader is None or required in slot.reader.values:
                    pending.append((slot, risk))
                else:
                    slot.reader.when[required].append((_Slot(values={risk}), slot))
                continue
            if not isinstance(value, _Wildcard):
                pending.extend((target, value) for target in slot.copies)
            if isinstance(value, (PeerRisk, str)):
                for source, destination in slot.when.pop(value, ()):
                    connect(source, destination)
            if isinstance(value, PeerFactory):
                if not reserve(len(slot.results)):
                    return matched
                pending.extend((result, value.result) for result in slot.results)
            elif isinstance(value, PeerAttribute):
                if target := slot.attributes.get(value.name):
                    if value.value is None:  # Reading a property invokes its getter.
                        matched = True
                    else:
                        pending.append((target, value.value))
            elif isinstance(value, PeerRisk):
                matched |= value in slot.risks
                if value is PeerRisk.OBJECT and (lookup := slot.attributes.get("__getattribute__")):
                    pending.append((lookup, PeerRisk.LOOKUP))
            elif not isinstance(value, tuple):
                for name, projected in slot.attributes.items():
                    # Keep saved readers alongside ordinary exports of the same name.
                    if not isinstance(value, _Wildcard) and (
                        name == "__getattribute__" or (name == "__dict__" and not isinstance(value, _Slot))
                    ):
                        pending.append((projected, value))
                    if isinstance(value, _Slot):
                        if name == "__globals__":
                            connect(value, projected)
                    elif isinstance(value, str):
                        connect(symbol(value, name), projected)
                    elif isinstance(value, frozenset):
                        selected = PeerRisk.CALLBACK if name in value else PEER_HELPERS.get(name)
                        if selected:
                            pending.append((projected, selected))
                    elif value.lookup:
                        route = value.lookup(name)
                        if route is True:
                            connect(symbol(value.module, name), projected)
                        elif isinstance(route, (PeerRisk, frozenset)):
                            pending.append((projected, route))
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
