"""Track dangerous builtin calls and aliases in embedded Python ASTs."""

import ast
import builtins
import sys
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from itertools import chain, islice
from typing import NamedTuple, TypeGuard, TypeVar, cast

from modelaudit._package_budget import (
    CALLBACK_BUILTINS,
    PEER_HELPERS,
    PeerAttribute,
    PeerBinding,
    PeerExport,
    PeerFactory,
    PeerRisk,
    PeerUses,
)

_ContainerAliases = dict[tuple[object, ...], str | None]
_ContainerFunctions = dict[tuple[object, ...], tuple[tuple[str, int], ...]]
_BuiltinAliasBinding = tuple[
    str | None,
    bool,
    _ContainerAliases,
    _ContainerFunctions,
    set[str],
    dict[tuple[str, ...], str | None],
    str | None,
    str | None,
    tuple[tuple[str, int], ...],
]
_DefaultArgumentBinding = tuple[_BuiltinAliasBinding, int | None]
_CallArguments = tuple[list[_BuiltinAliasBinding], dict[str, _BuiltinAliasBinding]]
_FunctionAliasSummary = tuple[
    list[str],
    _BuiltinAliasBinding | None,
    tuple[tuple[str, int], ...],
]
_MethodMap = dict[tuple[str, ...], _FunctionAliasSummary]
_InstanceBindings = tuple[
    dict[tuple[str, ...], str | None],
    dict[tuple[str, ...], dict[tuple[object, ...], str | None]],
]
_InstanceSlots = dict[tuple[str, ...], tuple[int, _ContainerAliases]]
_ArgumentPath = tuple[object, ...]
_ContainerValue = TypeVar("_ContainerValue")
_ScopeKey = TypeVar("_ScopeKey")
_Method = ast.FunctionDef | ast.AsyncFunctionDef
_BUILTINS_MODULE_NAMES = frozenset({"builtins", "__builtin__", "__builtins__"})
_PYTHON_BUILTIN_NAMES = frozenset(dir(builtins))
_SCALAR_SHADOWS = frozenset({"len", "str", "int", "bool"})
# A builtin can recover a callback by name or retain it in a container.
_BUILTIN_RESOLVERS = _PYTHON_BUILTIN_NAMES - _SCALAR_SHADOWS
_AMBIGUOUS_CLASS = -1
_BIND_ON_INSTANCE = -1


class _LateWrite(NamedTuple):
    classes: int
    calls: int
    uncertain_classes: int
    resolver: str | frozenset[str] | None


class _LateClass(NamedTuple):
    methods: list[_Method]
    attributes: dict[tuple[str, ...], str]
    reads: set[str]
    cells: dict[str, _BuiltinAliasBinding]
    global_reads: set[str]


@dataclass
class _CallBindings:
    references: dict[int | str, int]
    arguments: _CallArguments | None = None
    instance: _InstanceBindings | None = None
    instance_slots: _InstanceSlots | None = None
    return_identity: int | None = None
    returned_sequence: _BuiltinAliasBinding | None = None
    returned_getters: tuple[int | None, _MethodMap] | None = None
    shallow_copy: bool = False
    uncertain_unpack: bool = False
    raised: ast.Raise | None = None
    sources: dict[int | str, ast.AST] = field(default_factory=dict)

    def may_bind(self, args: ast.arguments, offset: int, defaults: dict[str, _DefaultArgumentBinding | None]) -> bool:
        if self.uncertain_unpack:
            return True
        if self.arguments is None:
            return False
        values, keywords = self.arguments
        positional = args.posonlyargs + args.args
        count = offset + len(values)
        allowed = {arg.arg for arg in args.args + args.kwonlyargs}
        supplied = keywords.keys() & allowed
        return (
            (args.vararg is not None or count <= len(positional))
            and (args.kwarg is not None or keywords.keys() <= allowed)
            and not any(arg.arg in supplied for arg in positional[:count])
            and all(arg.arg in supplied or arg.arg in defaults for arg in positional[count:] + args.kwonlyargs)
        )


class _InferredReference(int):
    """Share the object's integer identity while qualifying only writes through this reference."""


def _merge_references(*refs: int | None) -> int | None:
    if not refs or refs.count(refs[0]) != len(refs):
        return None
    return next((ref for ref in refs if isinstance(ref, _InferredReference)), refs[0])


class _UntrackedSequence(dict[_ArgumentPath, _ContainerValue]):
    """A known length with no tracked entries. An ordinary empty dict has no shape."""

    def __init__(self, length: int = 0) -> None:
        super().__init__()
        self.length = length


@dataclass
class _SequenceSlots:
    """Sparse positions. A declined read can leave even the logical length unknown."""

    length: int | None
    slots: dict[int, _BuiltinAliasBinding]

    def extend(self, other: "_SequenceSlots") -> None:
        length = self.length
        if length is None or other.length is None:
            self.length = None
            self.slots.clear()
            return
        self.slots.update((length + i, value) for i, value in other.slots.items())
        self.length = length + other.length

    def reverse(self) -> None:
        if self.length is not None:
            self.slots = {self.length - 1 - i: value for i, value in reversed(self.slots.items())}


class _EvaluatedCallable(NamedTuple):
    builtin: str | None
    summary: _FunctionAliasSummary | None
    identity: int | None = None
    strings: set[str] | None = None
    namespace: bool = False
    class_alias: int | None = None
    selected: ast.expr | None = None


class _AssignmentValue(NamedTuple):
    binding: _BuiltinAliasBinding
    identity: int | None
    operator: str | None
    summary: _FunctionAliasSummary | None
    class_alias: int | None
    opaque_class: bool
    methods: _MethodMap
    slots: _InstanceSlots | None
    rebound: bool


class _PathIndex(NamedTuple):
    source: Mapping[_ArgumentPath, object]
    lengths: set[int]
    known: dict[_ArgumentPath, object]
    children: dict[object, dict[_ArgumentPath, object]]


class _BuiltinAliasState(NamedTuple):
    aliases: list[dict[str, str | None]]
    modules: list[set[str]]
    defined: list[set[str]]
    containers: list[dict[str, _ContainerAliases]]
    container_functions: list[dict[str, _ContainerFunctions]]
    summaries: list[dict[str, _FunctionAliasSummary | None]]
    attributes: list[dict[tuple[str, ...], str | None]]
    identities: list[dict[str, int | None]]

    def size(self) -> int:
        # Snapshots share slots, but a join may traverse all their entries.
        size = sum(len(scope) for scopes in self for scope in scopes)
        size += sum(len(slots) for scope in self.containers for slots in scope.values())
        return size + sum(len(slots) for scope in self.container_functions for slots in scope.values())

    def copy(self) -> "_BuiltinAliasState":
        # Published containers are immutable snapshots shared across branches.
        return _BuiltinAliasState._make([scope.copy() for scope in scopes] for scopes in self)


@dataclass
class _DefinitionScope:
    first_local: int
    descriptors: set[str]
    replaced_count: int
    implicit: bool = False
    invalidated_slots: set[int] = field(default_factory=set)
    writes: set[str] = field(default_factory=set)
    exposed_globals: set[str] = field(default_factory=set)
    state: _BuiltinAliasState | None = None


def _merge_scopes(
    original: list[dict[_ScopeKey, _ContainerValue]],
    branches: list[list[dict[_ScopeKey, _ContainerValue]]],
    combine: Callable[..., _ContainerValue],
) -> list[dict[_ScopeKey, _ContainerValue]]:
    """An absent binding in a branch inherits its value from before the branch."""
    merged = []
    for index, scope in enumerate(original):
        choices = [branch[index] for branch in branches]
        current = scope.copy()
        keys = set(scope)
        for choice in choices:
            keys.update(choice)
        # Aliases of one list have the same snapshots in every branch. Merge
        # those snapshots once, including when one branch mutated the list.
        combinations: dict[tuple[int, ...], _ContainerValue] = {}
        for key in keys:
            values = [choice.get(key, scope.get(key)) for choice in choices]
            if values and values[0] is not None and all(v is values[0] for v in values):
                current[key] = values[0]
                continue
            identity = tuple(map(id, values))
            if identity not in combinations:
                combinations[identity] = combine(*values)
            current[key] = combinations[identity]
        merged.append(current)
    return merged


def _add_operands(node: ast.BinOp) -> Iterator[ast.expr]:
    """Yield leaves of an addition in source order without revisiting prefixes."""
    pending: list[ast.expr] = [node]
    while pending:
        operand = pending.pop()
        if isinstance(operand, ast.BinOp) and isinstance(operand.op, ast.Add):
            pending.extend((operand.right, operand.left))
        else:
            yield operand


def _starred_sequence(node: ast.AST) -> TypeGuard[ast.List | ast.Tuple]:
    return isinstance(node, (ast.List, ast.Tuple)) and any(isinstance(item, ast.Starred) for item in node.elts)


def _sequence_operands(node: ast.BinOp | ast.List | ast.Tuple) -> Iterator[ast.expr]:
    # [a, *items, b] contributes three sequences of lengths 1, len(items), 1.
    # Resolve the starred operand through the same bounded path as a named list.
    for part in _add_operands(node) if isinstance(node, ast.BinOp) else (node,):
        if _starred_sequence(part):
            for item in part.elts:
                yield item.value if isinstance(item, ast.Starred) else ast.List(elts=[item], ctx=ast.Load())
        else:
            yield part


_SEQUENCE_LIMIT_REASON = "jit_sequence_work_limit"
_INDIRECT_GETITEM_REASON = "jit_indirect_getitem"
_UNRESOLVED_METHOD_REASON = "jit_unresolved_method"
_UNRESOLVED_PROPERTY_REASON = "jit_unresolved_property"
_INFERRED_WRITE_REASON = "jit_inferred_alias_write"


def _parameter_defaults(arguments: ast.arguments) -> Iterator[tuple[str, ast.expr]]:
    positional = arguments.posonlyargs + arguments.args
    parameters = positional[len(positional) - len(arguments.defaults) :] + arguments.kwonlyargs
    for param, default in zip(parameters, chain(arguments.defaults, arguments.kw_defaults), strict=True):
        if default is not None:
            yield param.arg, default


def _visit_callable_defaults(self: ast.NodeVisitor, node: ast.Lambda | ast.FunctionDef | ast.AsyncFunctionDef) -> None:
    for _, default in _parameter_defaults(node.args):
        self.visit(default)


def _selected_expression(expr: ast.expr) -> ast.expr:
    """Select only branches whose test is a literal and cannot invoke a hook."""
    while isinstance(expr, ast.IfExp) and isinstance(expr.test, ast.Constant):
        expr = expr.body if expr.test.value else expr.orelse
    return expr


def _simple_return(body: list[ast.stmt]) -> ast.Return | None:
    result = None
    for stmt in body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue
        if result is not None or not isinstance(stmt, ast.Return):
            return None
        result = stmt
    return result


def _function_annotations(node: ast.FunctionDef | ast.AsyncFunctionDef) -> Iterator[tuple[str, ast.expr]]:
    args = node.args
    # CPython emits positional-or-keyword annotations before positional-only ones.
    for arg in [*args.args, *args.posonlyargs, args.vararg, *args.kwonlyargs, args.kwarg]:
        if arg is not None and arg.annotation is not None:
            yield arg.arg, arg.annotation
    if node.returns is not None:
        yield "return", node.returns


class _ScopeBindings(ast.NodeVisitor):
    """Collect bindings in this scope, including expressions evaluated by nested definitions."""

    def __init__(self, nodes: Iterable[ast.AST]) -> None:
        self.local_names: set[str] = set()
        self.global_names: set[str] = set()
        self.nonlocal_names: set[str] = set()
        self.yields = False
        self.exits: set[ast.stmt] = set()
        self.reads: set[str] = set()
        for node in nodes:
            self.visit(node)
        self.local_names = self.local_names - (self.global_names | self.nonlocal_names)

    def visit_Yield(self, node: ast.Yield | ast.YieldFrom) -> None:
        self.yields = True
        self.generic_visit(node)

    visit_YieldFrom = visit_Yield

    def visit_Break(self, node: ast.Break | ast.Continue | ast.Raise | ast.Return) -> None:
        self.exits.add(node)
        self.generic_visit(node)

    visit_Continue = visit_Return = visit_Raise = visit_Break

    def visit_For(self, node: ast.For | ast.AsyncFor | ast.While) -> None:
        # Break and continue affect only the innermost loop.
        outer, self.exits = self.exits, set()
        self.generic_visit(node)
        outer.update(stmt for stmt in self.exits if isinstance(stmt, (ast.Raise, ast.Return)))
        self.exits = outer

    visit_AsyncFor = visit_While = visit_For

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.local_names.add(node.id)
        else:
            self.reads.add(node.id)

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self.local_names.add(node.name)
        for decorator in node.decorator_list:
            self.visit(decorator)
        for _name, annotation in _function_annotations(node):
            self.visit(annotation)
        _visit_callable_defaults(self, node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.local_names.add(node.name)
        for base in node.bases:
            self.visit(base)
        for keyword in node.keywords:
            self.visit(keyword.value)
        for decorator in node.decorator_list:
            self.visit(decorator)

    visit_Lambda = _visit_callable_defaults

    def visit_Global(self, node: ast.Global) -> None:
        self.global_names.update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self.nonlocal_names.update(node.names)

    def visit_Import(self, node: ast.Import) -> None:
        self.local_names.update(alias.asname or alias.name.split(".", maxsplit=1)[0] for alias in node.names)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self.local_names.update(alias.asname or alias.name for alias in node.names)

    def visit_ExceptHandler(self, node: ast.ExceptHandler | ast.MatchAs) -> None:
        if node.name is not None:
            self.local_names.add(node.name)
        self.generic_visit(node)

    visit_MatchAs = visit_ExceptHandler

    def visit_MatchStar(self, node: ast.MatchStar) -> None:
        if node.name is not None:
            self.local_names.add(node.name)

    def visit_MatchMapping(self, node: ast.MatchMapping) -> None:
        if node.rest is not None:
            self.local_names.add(node.rest)
        self.generic_visit(node)

    def _visit_comprehension(self, generators: list[ast.comprehension], result_nodes: tuple[ast.AST, ...]) -> None:
        for generator in generators:
            self.visit(generator.iter)
            for condition in generator.ifs:
                self.visit(condition)
        for result_node in result_nodes:
            self.visit(result_node)

    def visit_ListComp(self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp) -> None:
        self._visit_comprehension(node.generators, (node.elt,))

    visit_SetComp = visit_ListComp
    visit_GeneratorExp = visit_ListComp

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node.generators, (node.key, node.value))


@dataclass
class _BuiltinWork:
    """Remaining work shared by alias visitors across classes and source windows."""

    expansions: int
    sequence_entries: int
    index_entries: int
    index_limited: bool = False
    package_nodes: int = 0
    package_chars_remaining: int = 1024 * 1024


def _getter_default_write(statement: ast.stmt) -> tuple[ast.Attribute, str, ast.expr] | None:
    match statement:
        case ast.Assign(targets=[ast.Attribute(value=owner, attr=attr)], value=replacement):
            pass
        case ast.Expr(
            value=ast.Call(
                func=ast.Attribute(value=owner, attr="__setattr__"),
                args=[ast.Constant(value=str() as attr), replacement],
                keywords=[],
            )
        ):
            pass
        case _:
            return None
    if attr not in {"__defaults__", "__kwdefaults__"} or not isinstance(owner, ast.Attribute) or owner.attr != "fget":
        return None
    return owner, attr, replacement


def _fresh_instance_method(cls: ast.ClassDef, stmt: ast.stmt, *, literal_args: bool = False) -> str | None:
    """Recognize Class().method() on an undecorated, base-free class."""
    if getattr(cls, "type_params", ()) or cls.bases or cls.keywords or cls.decorator_list:
        return None
    match stmt:
        case ast.Expr(value=call) | ast.Assign(targets=[ast.Name()], value=call):
            if not isinstance(call, ast.Call) or call.keywords:
                return None
            if call.args and not (literal_args and all(isinstance(arg, ast.Constant) for arg in call.args)):
                return None
            match call.func:
                case ast.Attribute(value=ast.Call(func=ast.Name(id=name), args=[], keywords=[]), attr=method):
                    return method if name == cls.name else None
                case ast.Call(
                    func=ast.Name(id="getattr"),
                    args=[ast.Call(func=ast.Name(id=name), args=[], keywords=[]), ast.Constant(value=str(method))],
                    keywords=[],
                ) if name == cls.name and name != "getattr":
                    return method
    return None


class _DangerousBuiltinCallVisitor(ast.NodeVisitor):
    _SAMPLED_LENGTH = -1  # Preserve unknown shape even when paths are nested or merged.
    _SEQUENCE_INDEX_MARKER = "__modelaudit_sequence_index__"
    _UNORDERED_ELEMENT_MARKER = "__modelaudit_unordered_element__"
    # Store import identities with scoped aliases so branch snapshots preserve them.
    _FUNCTOOLS_MODULE_MARKER = "__modelaudit_functools_module__:"
    _FUNCTOOLS_PARTIAL_MARKER = "__modelaudit_functools_partial__:"
    _OPERATOR_HELPERS = frozenset({"attrgetter", "getitem", "methodcaller", "setitem"})
    _OPERATOR_MODULE_MARKER = "__modelaudit_operator_module__:"
    _OPERATOR_HELPER_MARKER = "__modelaudit_operator_helper__:"
    _CONSTANT_STRING_MARKER = "__modelaudit_constant_string__:"
    _CALLBACK_INVOKER_MARKER = "__modelaudit_callback_invoker__:"
    _BUILTIN_HELPER_MARKER = "__modelaudit_builtin_helper__:"
    _ATTRIBUTE_CONTAINER_MARKER = "__modelaudit_attribute_container__:"
    _ATTRIBUTE_FUNCTION_MARKER = "__modelaudit_attribute_function__:"
    _CLASS_MARKER = "__modelaudit_class__:"
    _OPAQUE_CLASS_MARKER = "__modelaudit_opaque_class__:"
    _GLOBAL_DELETE_MARKER = "__modelaudit_global_delete__:"
    _MAX_CONSTANT_STRING_CANDIDATES = 16
    _MAX_CAPTURED_KEY_CHARS = 256
    _MAX_SEQUENCE_ENTRIES = 32768
    _MAX_CALL_EXPANSIONS = 4096
    _MAX_CALL_DEPTH = 64

    @classmethod
    def new_work(cls) -> _BuiltinWork:
        return _BuiltinWork(
            expansions=cls._MAX_CALL_EXPANSIONS,
            sequence_entries=cls._MAX_SEQUENCE_ENTRIES,
            # Keep a separate allowance for reads of slots already expanded.
            index_entries=4 * cls._MAX_SEQUENCE_ENTRIES,
        )

    def __init__(
        self, dangerous_builtins: set[str], *, limits: set[str] | None = None, work: _BuiltinWork | None = None
    ) -> None:
        self.dangerous_builtins = dangerous_builtins
        self.limits = limits
        self.findings: set[str] = set()
        self._capture_callback_slot: Callable[[ast.expr], None] | None = None
        self._evaluated_callables: list[dict[ast.AST, _EvaluatedCallable]] = [{}]
        self._definition_scopes: list[_DefinitionScope] = []
        self._optional_mutation = False
        self._in_try = False
        self._raising_call: _CallBindings | None = None
        self._immediate_test: tuple[ast.expr, bool] | None = None
        self._sequence_conditions: set[ast.AST] = set()
        self._sequence_branch = True
        self._argument_children: dict[int, dict[_ArgumentPath, tuple[int, _ContainerAliases, _ContainerFunctions]]] = {}
        self._argument_contents: dict[int, tuple[_ContainerAliases, _ContainerFunctions]] = {}
        self._evaluated_calls: list[dict[ast.AST, _CallBindings]] = [{}]
        self.work = work or self.new_work()
        self._captured_defaults: dict[ast.expr, _DefaultArgumentBinding] = {}
        self._conflicting_defaults: set[ast.expr] = set()
        self._uncaptured_defaults: dict[ast.arguments, set[str]] = {}
        self._resolving_arguments: set[ast.Call | ast.arguments] = set()
        self._path_indexes: dict[int, _PathIndex] = {}
        self.alias_scopes: list[dict[str, str | None]] = [{}]
        self.builtins_module_aliases: list[set[str]] = [set()]
        self.defined_names: list[set[str]] = [set()]
        self.container_alias_scopes: list[dict[str, _ContainerAliases]] = [{}]
        self.container_function_scopes: list[dict[str, _ContainerFunctions]] = [{}]
        self.function_summary_scopes: list[dict[str, _FunctionAliasSummary | None]] = [{}]
        self.container_identity_scopes: list[dict[str, int | None]] = [{}]
        self.attribute_alias_scopes: list[dict[tuple[str, ...], str | None]] = [{}]
        self.attribute_container_names: list[set[str]] = [set()]
        self.attribute_function_names: list[set[str]] = [set()]
        self.scope_kinds = ["module"]
        self._declared_methods: list[dict[ast.AST, _MethodMap | None]] = [{}]
        self._method_scopes: list[tuple[int, int, _MethodMap | None]] = [(0, 0, None)]
        self._bound_receivers: dict[int, tuple[_FunctionAliasSummary, _MethodMap]] = {}
        self._method_offsets: dict[_Method, int] = {}
        self._method_writes: dict[str, set[str]] = {}
        self._declared_writers: set[str] = set()
        self._property_accessors: dict[str, dict[str, _FunctionAliasSummary]] = {}
        self._uncertain_decorated_writers: set[str] = set()
        self._plain_writer_def: ast.FunctionDef | None = None
        self._writer_owners: dict[ast.AST, tuple[int, object]] = {}
        self._deferred_bodies: set[ast.AST] = set()
        self._deferred_reads: set[str] = set()
        self._builtin_fields: dict[str, bool] = {}
        self._known_scalar_slots: set[int] = set()
        self._custom_metaclasses: set[int] = set()
        self._awaited: set[ast.expr] = set()
        self._invoked_properties: set[ast.expr] = set()
        self._implicit_writers: dict[int, list[tuple[str, bool]]] = {}
        self._fixed_writes: dict[int, str] = {}
        self._shadowed_builtins: set[str] = set()
        self._selected_namespace = False
        self._plain_namespace_owner: ast.expr | None = None
        self._method_bindings: dict[ast.AST, tuple[set[str], set[str]]] = {}
        self.discarded_calls: set[ast.Call] = set()
        self.peer_uses: PeerUses | None = None
        self._readonly_peer: ast.expr | None = None
        self._module: ast.Module | None = None
        self._method_aliases: dict[_Method, dict[tuple[str, ...], str]] = {}
        self._reachable_functions: set[str] = set()
        self._changed_cells: dict[int, set[str]] = {}
        self._function_exposures: dict[str, set[str]] = {}
        self._checking_methods = False
        self._late_methods: dict[int, list[_LateClass]] = {}
        self._late_writes: dict[int, dict[str, _LateWrite]] = {}
        self._unknown_calls = 0
        self._protocol_reads: set[str] = set()
        self._implicit_dispatch = False
        self._protocol_aliases: set[str] = set()
        self._lazy_callback = False
        self._inert_invoker: ast.Call | None = None
        self._method_uses: set[str] = set()
        self._method_fields: set[str] = set()
        self._possible_field_calls: set[str] = set()
        self._overwritten_field: ast.Attribute | None = None
        self.global_name_scopes: list[set[str]] = [set()]
        self._nonlocal_names: dict[int, dict[str, int]] = {}
        self._cell_frames: dict[int, object] = {}
        self._cell_owners: dict[ast.AST, dict[str, tuple[int, object]]] = {}
        self.next_container_identity = 1
        self.mutable_sequence_identities: set[int] = set()
        self._instance_identities: dict[int, dict[str, _FunctionAliasSummary | None]] = {}
        self._scalar_holders: set[int] = set()
        self._plain_instances: set[int] = set()
        self._fresh_fields: dict[str, dict[str, str]] = {}
        self._plain_fields = False
        self._inferred_children: dict[int, dict[object, int]] = {}
        self._literal_children: dict[int, dict[object, int]] = {}
        self._peer_literals: dict[int, ast.List | ast.Tuple] = {}
        self._peer_instances: dict[int, tuple[ast.Call, int]] = {}
        self._referenced_children: set[int] = set()
        self._nested_writes: set[int] = set()
        self.mutable_mapping_identities: set[int] = set()
        self._partial_mappings: set[int] = set()
        self._comprehension_ids: dict[ast.AST, int] = {}
        self.comprehension_bindings: dict[int, _BuiltinAliasBinding] = {}
        self.comprehension_function_containers: dict[
            int,
            dict[tuple[object, ...], tuple[tuple[str, int], ...]],
        ] = {}
        self._ambiguous_returns: set[str] = set()
        self._replaced_properties: dict[str, None] = {}
        self._getter_globals: dict[str, ast.Name] = {}
        self._subclasses: dict[int, dict[int, set[str]]] = {}
        self._uncertain_descriptors: set[str] = set()
        self._builtin_getters: dict[str, str] = {}
        self._peer_getters: dict[str, ast.expr | tuple[PeerFactory, ...]] = {}
        self._descriptor_getters: dict[str, _FunctionAliasSummary] = {}
        self.return_binding_stack: list[list[_BuiltinAliasBinding]] = []
        self.yield_binding_stack: list[list[_BuiltinAliasBinding]] = []
        self.active_function_calls: set[str] = set()
        self._lazy_values: dict[str, tuple[list[ast.expr], int, object]] = {}
        self._class_annotations: list[ast.expr] = []
        self.deferred_annotations = False
        self.function_nodes: dict[str, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda] = {}
        self.lambda_summaries: dict[int, _FunctionAliasSummary] = {}

    def _push_scope(self, kind: str) -> None:
        self._evaluated_callables.append({})
        self._evaluated_calls.append({})
        self.alias_scopes.append({})
        self.builtins_module_aliases.append(set())
        self.defined_names.append(set())
        self.container_alias_scopes.append({})
        self.container_function_scopes.append({})
        self.function_summary_scopes.append({})
        self.container_identity_scopes.append({})
        self.attribute_alias_scopes.append({})
        self.attribute_container_names.append(set())
        self.attribute_function_names.append(set())
        self.scope_kinds.append(kind)
        self._declared_methods.append({})
        self._method_scopes.append(self._method_scopes[-1])
        self.global_name_scopes.append(set())

    def _push_function_scope(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
        default_bindings: dict[str, _DefaultArgumentBinding | None],
        *,
        call: ast.Call | None = None,
        positional_offset: int = 0,
    ) -> set[str]:
        """Evaluate arguments in the caller before introducing parameter bindings."""
        if call is not None:
            evaluated = self._call_arguments(call)
        bindings = _ScopeBindings([node.body] if isinstance(node, ast.Lambda) else node.body)
        if isinstance(node, ast.AsyncFunctionDef) or bindings.yields:
            self._deferred_bodies.add(node)
        self._push_scope(kind="function")
        if call is not None:
            # Callbacks can close over the caller. A method instead sees
            # the frame in which its class was defined, skipping callers.
            self._method_scopes[-1] = (0, 0, None)
        for i in reversed(range(len(self._declared_methods) - 1)):
            if node in self._declared_methods[i]:
                bases = self._declared_methods[i][node] if call else None
                self._method_scopes[-1] = (i, len(self._declared_methods) - 1, bases)
                break
        if self.scope_kinds[-2] == "class":
            self._method_bindings[node] = bindings.local_names, bindings.global_names
        self._declare_writes(node, bindings, capture=call is None)
        for name in bindings.local_names:
            self._bind_name(name, None, defined=False)
        arguments = node.args
        for arg in [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs, arguments.vararg, arguments.kwarg]:
            if arg is not None:
                self._bind_name(arg.arg, None)
        if call and node in self._deferred_bodies and call.func not in self._awaited:
            # The body may observe later bindings until it is exhausted.
            self._deferred_reads.update(bindings.reads.difference(self.alias_scopes[-1]))
        unresolved = set()
        for name, default in default_bindings.items():
            if default is None:
                unresolved.add(name)
                self.defined_names[-1].discard(name)
                continue
            binding, container_identity = default
            live = self._live_list_binding(binding, container_identity)
            self._apply_binding(name, live, scope_index=-1, container_identity=container_identity)

        if call is not None and evaluated.arguments is not None:
            if self.peer_uses and self._reserve_index_work(len(default_bindings) + len(evaluated.sources)):
                # Select defaults only for omitted arguments, after unpacking.
                supplied, keywords = evaluated.arguments
                parameters = arguments.posonlyargs + arguments.args
                selected: dict[str, ast.AST | None] = dict(_parameter_defaults(arguments))
                for index, param in enumerate(parameters[: positional_offset + len(supplied)], -positional_offset):
                    selected[param.arg] = evaluated.sources.get(index)
                selected.update((name, evaluated.sources.get(name)) for name in keywords)
                for name, source in selected.items():
                    if source is not None and name in bindings.reads:
                        self.peer_uses.aliases.add((source, name, False))
            self._bind_call_arguments(
                arguments, *evaluated.arguments, evaluated.references, positional_offset=positional_offset
            )
            # A skipped recursive writer is uncertain only if its guard can run.
            if hasattr(call, "lineno") and not evaluated.uncertain_unpack:
                params = (arguments.posonlyargs + arguments.args)[positional_offset:]
                named = {a.arg for a in arguments.args + arguments.kwonlyargs}
                values = {kw.arg: kw.value for kw in call.keywords if kw.arg in named}
                for arg, value in zip(params, call.args, strict=False):
                    if isinstance(value, ast.Starred):
                        break
                    values[arg.arg] = value
                for name, value in values.items():
                    if name and isinstance(value, ast.Constant) and not value.value:
                        self.defined_names[-1].add(f"<false:{name}>")
        if unresolved and not unresolved <= self.defined_names[-1]:
            # Explicit arguments override the default and need no fallback.
            self._report_work_limit()
            self.defined_names[-1].update(unresolved)
        return bindings.nonlocal_names

    def _pop_scope(self) -> None:
        self._check_late_methods()
        self._declared_methods.pop()
        self._method_scopes.pop()
        self._evaluated_callables.pop()
        self._evaluated_calls.pop()
        self.alias_scopes.pop()
        self.builtins_module_aliases.pop()
        self.defined_names.pop()
        self.container_alias_scopes.pop()
        self.container_function_scopes.pop()
        self.function_summary_scopes.pop()
        self.container_identity_scopes.pop()
        self.attribute_alias_scopes.pop()
        self.attribute_container_names.pop()
        self.attribute_function_names.pop()
        self.scope_kinds.pop()
        self.global_name_scopes.pop()
        self._nonlocal_names.pop(len(self.scope_kinds), None)
        self._cell_frames.pop(len(self.scope_kinds), None)

    def _visible_scope_indexes(self, name: str, *, attributes: bool = False) -> Iterator[int]:
        """Look up names and their attributes in the same lexical environment."""
        root = name
        if name.startswith((self._ATTRIBUTE_FUNCTION_MARKER, self._ATTRIBUTE_CONTAINER_MARKER)):
            root = name.partition(":")[2].partition(chr(0))[0]
        innermost = len(self.alias_scopes) - 1
        parent, method, _ = self._method_scopes[-1]
        for index in range(innermost, -1, -1):
            if (
                index != innermost
                and self.scope_kinds[index] == "class"
                and not (index == innermost - 1 and self.scope_kinds[-1] == "annotation")
                and root not in self.global_name_scopes[index]
                and root not in self._nonlocal_names.get(index, {})
            ):
                continue
            if root in self.global_name_scopes[index]:
                if parent and parent < index < method and root in self.alias_scopes[parent]:
                    continue  # A caller's global cannot override a captured local.
                parent, method = 0, index
            # An intervening caller may write fields on an enclosing object.
            # Ignore those fields only when the caller shadows the owner.
            bound = root in self.alias_scopes[index]
            if bound and parent < index < method and self._nonlocal_names.get(index, {}).get(root) != parent:
                continue
            if attributes:
                yield index
            elif name in self.alias_scopes[index]:
                # A conditional module shadow still permits the implicit builtin.
                # Function locals never fall back to the builtin on an unbound path.
                if (
                    (self._checking_methods or self.active_function_calls)
                    and index == 0
                    and name not in self.defined_names[0]
                    and name in _PYTHON_BUILTIN_NAMES
                    and self.alias_scopes[0][name] is None
                ):
                    return
                yield index
                return
            if bound:
                return

    def _lookup_alias(self, name: str) -> str | None:
        for index in self._visible_scope_indexes(name):
            return self.alias_scopes[index][name]
        return name if name in self.dangerous_builtins else None

    def _is_unshadowed_name(self, name: str) -> bool:
        return next(self._visible_scope_indexes(name), None) is None

    def _is_guaranteed_resolvable_name(self, name: str) -> bool:
        for index in self._visible_scope_indexes(name):
            return name in self.defined_names[index]
        return name in _PYTHON_BUILTIN_NAMES

    def _known_truth(self, node: ast.AST) -> bool | None:
        truth = self._constant_truth(node)
        if truth is not None:
            return truth
        if self._resolve_builtin(node) is not None:
            return True
        if isinstance(node, ast.Name) and self._is_unshadowed_name(node.id) and node.id in _PYTHON_BUILTIN_NAMES:
            return True
        return None

    def _is_builtins_module_name(self, name: str) -> bool:
        for index in self._visible_scope_indexes(name):
            return name in self.builtins_module_aliases[index]
        return name in _BUILTINS_MODULE_NAMES

    def _has_binding_marker(self, name: str, marker: str) -> bool:
        for index in self._visible_scope_indexes(name):
            return f"{marker}{name}" in self.builtins_module_aliases[index]
        return False

    @classmethod
    def _constant_string_marker_prefix(cls, name: str) -> str:
        return f"{cls._CONSTANT_STRING_MARKER}{name}\0"

    @classmethod
    def _callback_invoker_marker_prefix(cls, name: str) -> str:
        return f"{cls._CALLBACK_INVOKER_MARKER}{name}\0"

    @classmethod
    def _builtin_helper_marker_prefix(cls, name: str) -> str:
        return f"{cls._BUILTIN_HELPER_MARKER}{name}\0"

    @classmethod
    def _operator_helper_marker_prefix(cls, name: str) -> str:
        return f"{cls._OPERATOR_HELPER_MARKER}{name}\0"

    @classmethod
    def _class_marker(cls, name: str) -> str:
        return f"{cls._CLASS_MARKER}{name}"

    @classmethod
    def _global_delete_marker(cls, name: str) -> str:
        return f"{cls._GLOBAL_DELETE_MARKER}{name}"

    @classmethod
    def _attribute_container_name(cls, key: tuple[str, ...]) -> str:
        return f"{cls._ATTRIBUTE_CONTAINER_MARKER}{chr(0).join(key)}"

    @classmethod
    def _attribute_function_name(cls, key: tuple[str, ...]) -> str:
        return f"{cls._ATTRIBUTE_FUNCTION_MARKER}{chr(0).join(key)}"

    @staticmethod
    def _attribute_paths(names: Iterable[str], owner: str) -> Iterator[tuple[tuple[str, ...], str]]:
        # Include the separator so similarly named objects stay separate.
        # Decode only the suffix of fields belonging to this owner.
        prefix = owner + "\0"
        for name in names:
            if name.startswith(prefix):
                yield tuple(name[len(prefix) :].split("\0")), name

    def _lookup_constant_strings(self, name: str, scope: int | None = None) -> set[str]:
        if scope is None:
            scope = next(self._visible_scope_indexes(name), None)
            if scope is None:
                return set()
        prefix = self._constant_string_marker_prefix(name)
        return {m.removeprefix(prefix) for m in self.builtins_module_aliases[scope] if m.startswith(prefix)}

    def _first_marker_value(self, index: int, prefix: str) -> str | None:
        for marker in self.builtins_module_aliases[index]:
            if marker.startswith(prefix):
                return marker.removeprefix(prefix)
        return None

    def _lookup_callback_invoker(self, name: str) -> str | None:
        marker_prefix = self._callback_invoker_marker_prefix(name)
        for index in self._visible_scope_indexes(name):
            return self._first_marker_value(index, marker_prefix)
        return None

    def _resolve_callback_invoker(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Await):
            return self._resolve_callback_invoker(node.value)
        if return_binding := self._function_return_binding(node):
            return return_binding[7]
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            owner = node.value.id
            if node.attr in {"attrgetter", "call", "methodcaller"} and self._has_binding_marker(
                owner, self._OPERATOR_MODULE_MARKER
            ):
                return f"operator.{node.attr}"
            if node.attr == "reduce" and self._has_binding_marker(owner, self._FUNCTOOLS_MODULE_MARKER):
                return "functools.reduce"
        if isinstance(node, (ast.Name, ast.Attribute)):
            helper = self._resolve_builtin_helper(node)
            if helper in CALLBACK_BUILTINS:
                return helper
        return self._lookup_callback_invoker(node.id) if isinstance(node, ast.Name) else None

    def _resolve_builtin_helper(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Await):
            return self._resolve_builtin_helper(node.value)
        if return_binding := self._function_return_binding(node):
            return return_binding[6]
        if (
            isinstance(node, ast.Attribute)
            and node.attr in _PYTHON_BUILTIN_NAMES
            and self._is_builtins_module(node.value)
        ):
            if node.attr == "property" and self._lookup_attribute_alias(node)[0]:
                return None
            return self._builtin_name_helper(node.attr)
        if (
            isinstance(node, ast.Attribute)
            and node.attr in {"__delattr__", "__setattr__"}
            and self._resolve_builtin_helper(node.value) in {"object", "type"}
        ):
            return node.attr.strip("_")
        # Canonicalize a tracked list's class before binding aliases. Direct
        # unbound calls and escaped methods then share the ordinary list paths.
        instance = None
        if isinstance(node, ast.Attribute) and node.attr == "__class__":
            instance = node.value
        elif isinstance(node, ast.Call) and isinstance(node.func, (ast.Name, ast.Attribute)) and not node.keywords:
            if len(node.args) == 1 and self._is_builtin_helper(node.func, "type"):
                instance = node.args[0]
            elif len(node.args) >= 2 and self._is_builtin_helper(node.func, "getattr"):
                names = self._constant_strings(node.args[1])
                if names == {"__class__"}:
                    instance = node.args[0]
                elif names == {"list"} and self._is_builtins_module(node.args[0]):
                    return "list"
        if instance is not None:
            # Do not re-evaluate arbitrary constructor chains to discover
            # a type: each helper probe would repeat the entire inner chain.
            if isinstance(instance, (ast.List, ast.ListComp)):
                return "list"
            if isinstance(instance, ast.Tuple):
                return "tuple"
            saved = self._evaluated_calls[-1].get(instance)
            identity = saved.return_identity if saved else None
            if isinstance(instance, ast.Name):
                identity = self._lookup_container_identity(instance.id)
            if identity in self.mutable_sequence_identities:
                return "list"
            if identity in self._literal_children and identity not in self.mutable_mapping_identities:
                return "tuple"
        if not isinstance(node, ast.Name):
            return None
        marker_prefix = self._builtin_helper_marker_prefix(node.id)
        for index in self._visible_scope_indexes(node.id):
            return self._first_marker_value(index, marker_prefix)
        return self._builtin_name_helper(node.id)

    def _builtin_name_helper(self, name: str) -> str | None:
        if name == "property" and "<builtins.property>" in self.alias_scopes[0]:
            return self._first_marker_value(0, self._builtin_helper_marker_prefix("<builtins.property>"))
        return name if name in _PYTHON_BUILTIN_NAMES else None

    def _is_builtin_helper(self, node: ast.AST, name: str) -> bool:
        return self._resolve_builtin_helper(node) == name

    def _resolve_operator_helper(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            marker_prefix = self._operator_helper_marker_prefix(node.id)
            for index in self._visible_scope_indexes(node.id):
                aliases = self.builtins_module_aliases[index]
                if self._OPERATOR_MODULE_MARKER + node.id in aliases:
                    return "operator"
                if marker_prefix + "globals()" in aliases:
                    if (
                        f"<namespace:{node.id}>" in self.defined_names[index]
                        and node.id not in aliases
                        and not self._global_rebound(node.id, wildcard=False)
                    ):
                        return "globals()"
                    # Copying a possible alias must not make it definite.
                    self._invalidate_namespace_descriptor(None)
                    return None
                return self._first_marker_value(index, marker_prefix)
            return None
        if (
            isinstance(node, (ast.Subscript, ast.NamedExpr)) or (isinstance(node, ast.Call) and not node.args)
        ) and self._is_module_namespace(node):
            return "globals()"
        if isinstance(node, ast.Attribute) and node.attr == "__getitem__":
            owner = self._resolve_builtin_helper(node.value)
            if owner in {"list", "tuple"}:
                return f"{owner}.__getitem__"
        if (
            isinstance(node, ast.Attribute)
            and node.attr in self._OPERATOR_HELPERS
            and isinstance(node.value, ast.Name)
            and self._resolve_operator_helper(node.value) == "operator"
            and not self._lookup_attribute_alias(node)[0]
        ):
            if f"operator.{node.attr}" in self._uncertain_descriptors:
                self._mark_incomplete(_INFERRED_WRITE_REASON)
                return None
            return node.attr
        return None

    def _fresh_instance(self, node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and self._is_class_name(node.func)
            and not self._has_binding_marker(node.func.id, self._OPAQUE_CLASS_MARKER)
        )

    def _is_tracked_instance(self, node: ast.expr) -> bool:
        return self._fresh_instance(node) or (
            isinstance(node, ast.Name) and self._lookup_container_identity(node.id) in self._instance_identities
        )

    def _is_class_name(self, node: ast.AST) -> bool:
        return self._class_identity(node) is not None

    def _class_identity(self, node: ast.AST) -> int | None:
        if isinstance(node, ast.Name):
            marker = self._class_marker(node.id)
            for index in self._visible_scope_indexes(node.id):
                if marker in self.builtins_module_aliases[index]:
                    if index == 0 and self._global_rebound(node.id):
                        return _AMBIGUOUS_CLASS
                    # A branch merge can retain a possible class but lose its identity.
                    return self.container_identity_scopes[index].get(marker) or _AMBIGUOUS_CLASS
        return None

    @staticmethod
    def _has_named_decorator(
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        name: str,
    ) -> bool:
        return any(
            (isinstance(decorator, ast.Name) and decorator.id == name)
            or (isinstance(decorator, ast.Attribute) and decorator.attr == name)
            for decorator in node.decorator_list
        )

    def _lookup_container_functions(self, name: str) -> _ContainerFunctions:
        for index in self._visible_scope_indexes(name):
            return self.container_function_scopes[index].get(name, {})
        return {}

    def _lookup_function_summary(self, name: str) -> tuple[int, _FunctionAliasSummary | None]:
        for index in self._visible_scope_indexes(name):
            summary = self.function_summary_scopes[index].get(name)
            if (
                summary
                and self._replaced_properties
                and any(f"<metadata:{fid}>" in self._replaced_properties for fid, _ in summary[2])
            ):
                return index, None
            return index, summary
        return -1, None

    def _merge_function_summaries(self, *summaries: _FunctionAliasSummary | None) -> _FunctionAliasSummary | None:
        writes: set[str] = set()
        return_bindings: list[_BuiltinAliasBinding] = []
        functions: set[tuple[str, int]] = set()
        for summary in summaries:
            if summary is None:
                continue
            writes.update(summary[0])
            if summary[1] is not None:
                return_bindings.append(summary[1])
            functions.update(summary[2])
        if not (writes or return_bindings or functions):
            return None
        return sorted(writes), self._merge_bindings(return_bindings), tuple(sorted(functions))

    def _explicit_function(self, node: ast.Attribute) -> _FunctionAliasSummary | None:
        if node.attr != "__call__" or not isinstance(node.value, ast.Name) or self._lookup_attribute_alias(node)[0]:
            return None
        summary = self._lookup_function_summary(node.value.id)[1]
        if summary and len(summary[2]) == 1:
            fid, offset = summary[2][0]
            if fid == self._NAMESPACE_ACCESSOR:
                return summary
            func = self.function_nodes.get(fid)
            if not offset and isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)) and not func.decorator_list:
                return summary
        return None

    def _select_method(self, owner: ast.expr, summary: _FunctionAliasSummary | None) -> _FunctionAliasSummary | None:
        if not summary or not any(offset == _BIND_ON_INSTANCE for _, offset in summary[2]):
            return summary
        # Resolve descriptors once. A saved bound method keeps its receiver
        # even if it is subsequently stored on a different class.
        receiver = int(not self._is_class_name(owner))
        targets = tuple((fid, receiver if offset == _BIND_ON_INSTANCE else offset) for fid, offset in summary[2])
        return summary[0], summary[1], targets

    def _function_summary_for_node(
        self, node: ast.AST, *, implicit_lookup: bool = False
    ) -> _FunctionAliasSummary | None:
        if (selected := self._evaluated_callables[-1].get(node)) is not None:
            return selected.summary
        if isinstance(node, ast.IfExp) and isinstance(node.test, ast.Constant):
            return self._function_summary_for_node(_selected_expression(node))
        if isinstance(node, ast.Await):
            return self._function_summary_for_node(node.value)
        if isinstance(node, ast.Name):
            return self._lookup_function_summary(node.id)[1]
        if isinstance(node, ast.Attribute):
            attribute_key = self._attribute_alias_key(node)
            if attribute_key is not None:
                if (
                    (bases := self._method_scopes[-1][2])
                    and isinstance(node.value, ast.Call)
                    and not node.value.args
                    and not node.value.keywords
                    and self._is_builtin_helper(node.value.func, "super")
                ):
                    summary = bases.get((node.attr,))
                else:
                    summary = self._lookup_function_summary(self._attribute_function_name(attribute_key))[1]
                summary = self._select_method(node.value, summary)
                # Even a method without its own writes can call another writer.
                if (
                    summary
                    and self._method_writes
                    and not implicit_lookup
                    and not all(fid.startswith("property:") for fid, _ in summary[2])
                    and self._custom_lookup(node)
                ):
                    self._mark_incomplete(_UNRESOLVED_PROPERTY_REASON)
                    return None
                if summary and any(fid in self._method_writes for fid, _ in summary[2]):
                    # A copied slot summary may predate a write through another
                    # alias. Check when selecting, so already saved methods survive.
                    call = self._evaluated_calls[-1].get(node.value)
                    instance = call.return_identity if call else self._lookup_container_identity(attribute_key[0])
                    markers = self.container_identity_scopes[0]
                    if (
                        f"<escaped-instance:{instance}>" in markers
                        or markers.get(f"<overridden:{instance}:{node.attr}>", id(summary)) != id(summary)
                        or any(f"method:{fid}" in self._replaced_properties for fid, _ in summary[2])
                    ):
                        self._mark_incomplete(_UNRESOLVED_PROPERTY_REASON)
                        return None
                return summary or self._explicit_function(node)
        if isinstance(node, ast.Subscript):
            key_resolved, key = self._constant_container_key(node.slice)
            if key_resolved:
                if summary := self._module_callee(node.value, key):
                    return summary
                container = self._resolve_function_container(node.value)
                functions = {
                    function
                    for prefix in self._container_access_prefixes(container, (key,))
                    for function in container.get(prefix, ())
                }
                if functions:
                    return [], None, tuple(sorted(functions))
        if isinstance(node, ast.Lambda):
            return self.lambda_summaries.get(id(node))
        if isinstance(node, ast.Call):
            if len(node.args) == 1 and not node.keywords and self._is_builtin_helper(node.func, "staticmethod"):
                return self._function_summary_for_node(node.args[0])
            if accessor := self._container_accessor_call(node):
                container_node, key_node, _method, default_node = accessor
                key_resolved, key = self._constant_container_key(key_node)
                if key_resolved:
                    if summary := self._module_callee(container_node, key):
                        return summary
                    builtin_container = self._resolve_builtin_container(container_node)
                    container = self._resolve_function_container(container_node)
                    builtin_prefixes = self._container_access_prefixes(builtin_container, (key,))
                    function_prefixes = self._container_access_prefixes(container, (key,))
                    functions = {function for prefix in function_prefixes for function in container.get(prefix, ())}
                    if functions:
                        return [], None, tuple(sorted(functions))
                    if not builtin_prefixes and not function_prefixes and default_node is not None:
                        return self._function_summary_for_node(default_node)
            if self._is_class_name(node.func):
                allocator = ast.Attribute(value=node.func, attr="__new__", ctx=ast.Load())
                allocator_summary = self._function_summary_for_node(allocator)
                allocator_return = allocator_summary[1] if allocator_summary is not None else None
                if allocator_return is not None and any(allocator_return):
                    callable_functions = allocator_return[8]
                    return ([], None, callable_functions) if callable_functions else None
                callable_method = ast.Attribute(value=node, attr="__call__", ctx=ast.Load())
                if summary := self._function_summary_for_node(callable_method):
                    return summary
            callee_summary = self._function_summary_for_node(node.func)
            if callee_summary is not None and callee_summary[1] is not None:
                callable_functions = callee_summary[1][8]
                if callable_functions:
                    return [], None, callable_functions
        return None

    def _mark_incomplete(self, reason: str) -> None:
        if self.limits is not None:
            self.limits.add(reason)

    def _report_work_limit(self) -> None:
        self._mark_incomplete(_SEQUENCE_LIMIT_REASON)

    def _reserve_call_expansion(self) -> bool:
        if self.work.expansions and len(self._resolving_arguments) < self._MAX_CALL_DEPTH:
            self.work.expansions -= 1
            return True
        self._report_work_limit()
        return False

    def _capture_sequence_return(self, call: _CallBindings, returned: ast.expr, identity: int | None) -> None:
        # Charge new snapshots, but reuse nested calls already accounted for.
        inner = self._evaluated_calls[-1].get(returned) if isinstance(returned, ast.Call) else None
        if inner is not None and inner.returned_sequence is not None:
            if inner.shallow_copy:
                # A shallow copy can retain a container local to this invocation.
                # Its slots have not yet been charged as a returned snapshot.
                size = len(inner.returned_sequence[2]) + len(inner.returned_sequence[3])
                if size > self.work.sequence_entries:
                    self._report_work_limit()
                    return
                self.work.sequence_entries -= size
            call.returned_sequence = inner.returned_sequence
            call.return_identity = inner.return_identity
            return
        if identity is None and isinstance(returned, ast.Name):
            owner = self._lookup_container_identity(returned.id)
            if owner in self.mutable_mapping_identities:
                identity = owner
        mapping = identity in self.mutable_mapping_identities
        summary = call.returned_sequence
        if summary is None:
            if not mapping and identity not in self.mutable_sequence_identities:
                return
        elif not isinstance(returned, ast.Name) and len(summary[2]) + len(summary[3]) > self.work.sequence_entries:
            self._report_work_limit()
            return
        binding = self._binding_from_expression(returned)
        size = 0 if summary is not None and binding[2] is summary[2] else len(binding[2])
        if summary is None or binding[3] is not summary[3]:
            size += len(binding[3])
        if size > self.work.sequence_entries or (not mapping and self._sequence_container_length(binding[2]) is None):
            self._report_work_limit()
            return
        self.work.sequence_entries -= size
        call.returned_sequence = binding
        call.return_identity = identity if identity is not None else self._container_expression_identity(returned)
        if call.return_identity is not None:
            # A later argument can mutate the returned object through another name.
            self._argument_contents[call.return_identity] = binding[2:4]

    def _copy_identity(self, source: int) -> int:
        return self._new_container_identity(
            mutable_sequence=source in self.mutable_sequence_identities,
            mutable_mapping=source in self.mutable_mapping_identities,
            copied_from=source,
        )

    def _shallow_copy(self, node: ast.Call) -> _BuiltinAliasBinding | None:
        if not (
            isinstance(node.func, ast.Attribute) and node.func.attr == "copy" and not node.args and not node.keywords
        ):
            return None
        owner = node.func.value
        while isinstance(owner, ast.IfExp) and (truth := self._constant_truth(owner.test)) is not None:
            owner = owner.body if truth else owner.orelse
        # Looking up an already evaluated call reuses its saved slots and
        # identity. Never replay a receiver call to discover its type.
        if not (
            isinstance(owner, (ast.Name, ast.Attribute, ast.List, ast.Dict, ast.DictComp))
            or (isinstance(owner, ast.Call) and self._is_builtin_helper(owner.func, "dict"))
            or (isinstance(owner, ast.Subscript) and self._container_target_path(owner) is not None)
            or (
                isinstance(owner, ast.Call)
                and (inner := self._evaluated_calls[-1].get(owner)) is not None
                and inner.returned_sequence is not None
            )
        ):
            return None
        source = self._container_expression_identity(owner)
        if source not in self.mutable_sequence_identities and source not in self.mutable_mapping_identities:
            return None
        # Slot snapshots are immutable. Share them at the point of the copy,
        # but route later writes through a separate identity.
        binding = self._binding_from_expression(owner)
        identity = self._copy_identity(source)
        if children := self._argument_children.get(source):
            # A shallow copy still refers to the same nested objects.
            if len(children) <= self.work.sequence_entries:
                self.work.sequence_entries -= len(children)
                self._argument_children[identity] = children.copy()
            else:
                self._report_work_limit()
        self._evaluated_calls[-1][node] = _CallBindings(
            {}, return_identity=identity, returned_sequence=binding, shallow_copy=True
        )
        return binding

    def _function_return_binding(self, node: ast.AST) -> _BuiltinAliasBinding | None:
        if (call := self._evaluated_calls[-1].get(node)) is not None and call.returned_sequence is not None:
            return call.returned_sequence
        if not isinstance(node, ast.Call):
            return None
        if copied := self._shallow_copy(node):
            return copied
        if self._is_class_name(node.func):
            allocator = ast.Attribute(value=node.func, attr="__new__", ctx=ast.Load())
            if (summary := self._function_summary_for_node(allocator)) is not None:
                return summary[1]
        summary = self._function_summary_for_node(node.func)
        if summary is None:
            return None
        if summary[1] and any(summary[1]):
            return summary[1]
        resolved_returns: list[_BuiltinAliasBinding] = []
        for function_id, positional_offset in summary[2]:
            function_node = self.function_nodes.get(function_id)
            if function_node is None:
                continue
            if isinstance(function_node, ast.Lambda):
                direct_return = function_node.body
            elif (ret := _simple_return(function_node.body)) and ret.value:
                direct_return = ret.value
            else:
                continue
            if not isinstance(direct_return, ast.Name | ast.Attribute):
                continue
            if isinstance(direct_return, ast.Attribute) and not self._is_builtins_module(direct_return.value):
                continue
            if not self._reserve_call_expansion():
                break
            default_bindings = self._argument_default_bindings(function_node.args)
            self._push_function_scope(function_node, default_bindings, call=node, positional_offset=positional_offset)
            try:
                resolved_returns.append(self._binding_from_expression(direct_return))
                if len(summary[2]) == 1 and (call := self._evaluated_calls[-2].get(node)) is not None:
                    call.return_identity = self._container_expression_identity(direct_return)
            finally:
                self._pop_scope()
        return self._merge_bindings(resolved_returns) or summary[1]

    def _property_summary(self, node: ast.AST) -> _FunctionAliasSummary | None:
        if not isinstance(node, ast.Attribute) or self._is_class_name(node.value):
            return None
        summary = self._function_summary_for_node(node)
        if summary is None:
            return None
        if isinstance(node.ctx, ast.Load):
            self.findings.update(self._property_builtins(summary))
        if len(summary[2]) == 1 and (accessors := self._property_accessors.get(summary[2][0][0])):
            summary = accessors["getter"]
        unknown_write = (
            "*" in self._uncertain_descriptors
            or self._rebound_receiver(node.value)
            or ".*" in self._replaced_properties
            or f".{node.attr}" in self._replaced_properties
        )
        replaced = any(
            fid in self._replaced_properties
            or (unknown_write and fid.startswith(("property:", "wrapped_property:")))
            or ("__get__" in self._uncertain_descriptors and fid in self._descriptor_getters)
            for fid, _ in summary[2]
        )
        uncertain = replaced
        builtin = summary[1][0] if summary[1] else None
        if replaced and len(summary[2]) == 1:
            # The previous getter can still read a live global or captured cell.
            # An unknown replacement must still mark coverage incomplete.
            fid = summary[2][0][0].removeprefix("wrapped_")
            source = self._getter_globals.get(fid)
            method = self.function_nodes.get(fid)
            if source and f"<cell:{fid}>" in self._replaced_properties:
                for i in reversed(range(1, len(self._declared_methods))):
                    if method in self._declared_methods[i] and source.id in self.defined_names[i]:
                        builtin = self.alias_scopes[i].get(source.id)
                        break
            if (
                source
                and self.scope_kinds == ["module"]
                and method in self._declared_methods[0]
                and source.id in self.defined_names[0]
                and not self._global_rebound(source.id, wildcard=False)
                and self._reserve_index_work(len(self.builtins_module_aliases[0]))
                and self._resolve_builtin_helper(source) in _PYTHON_BUILTIN_NAMES
            ):
                builtin = self._resolve_builtin(source)
        if not replaced and summary[2] and all(fid.startswith("property:") for fid, _ in summary[2]):
            override = ast.Attribute(value=node.value, attr="__getattribute__", ctx=ast.Load())
            lookup = self._function_summary_for_node(override, implicit_lookup=True)
            uncertain = isinstance(node.value, ast.Name) and self._instance_escaped(node.value.id)
            if lookup and not self._forwards_lookup(lookup):
                uncertain = True
                builtin = (lookup[1] and lookup[1][0]) or builtin
            if not uncertain and not self.work.index_limited:
                return summary
        if any(fid.startswith(("property:", "wrapped_property:")) for fid, _ in summary[2]):
            # A stack or branch may have replaced the descriptor. Applying its
            # effects unconditionally could erase a live callback.
            self._unresolved_property(node, builtin, uncertain=uncertain)
        return None

    def _custom_lookup(self, expr: ast.expr) -> _FunctionAliasSummary | None:
        if isinstance(expr, ast.Subscript):
            return self._function_summary_for_node(
                ast.Attribute(value=expr.value, attr="__getitem__", ctx=ast.Load()), implicit_lookup=True
            )
        if not isinstance(expr, ast.Attribute):
            return None
        if (owner := self._class_identity(expr.value)) is not None:
            # A custom metaclass can override even declared class attributes.
            return ([], None, ()) if owner in self._custom_metaclasses else None
        lookup = ast.Attribute(value=expr.value, attr="__getattribute__", ctx=ast.Load())
        if method := self._function_summary_for_node(lookup, implicit_lookup=True):
            if not self._forwards_lookup(method):
                return method
        elif self._lookup_attribute_alias(lookup)[0]:
            # Argument binding can retain the hook's field without its method
            # summary. A missing body is no proof of ordinary dispatch.
            return [], None, ()
        if not self._lookup_attribute_alias(expr)[0]:
            return self._function_summary_for_node(
                ast.Attribute(value=expr.value, attr="__getattr__", ctx=ast.Load()), implicit_lookup=True
            )
        return None

    def _forwards_lookup(self, lookup: _FunctionAliasSummary) -> bool:
        if len(lookup[2]) != 1 or not self._is_unshadowed_name("object") or "object" in self._uncertain_descriptors:
            return False
        method = self.function_nodes.get(lookup[2][0][0])
        if not isinstance(method, ast.FunctionDef) or method.decorator_list or len(method.body) > 2:
            return False
        args = method.args
        if args.posonlyargs or args.kwonlyargs or args.kwarg or args.vararg or len(args.args) != 2:
            return False
        ret = _simple_return(method.body)
        match ret.value if ret else None:
            case ast.Call(
                func=ast.Attribute(value=ast.Name(id="object"), attr="__getattribute__"),
                args=[ast.Name(id=x), ast.Name(id=y)],
                keywords=[],
            ):
                return (x, y) == (args.args[0].arg, args.args[1].arg) and "object" not in (x, y)
        return False

    def _unresolved_property(self, node: ast.Attribute, builtin: str | None = None, *, uncertain: bool = False) -> None:
        # Suppress replay as an ordinary method if the attribute is called.
        self._evaluated_callables[-1][node] = _EvaluatedCallable(builtin, None)
        containers = self.mutable_sequence_identities or self.mutable_mapping_identities or self._literal_children
        if uncertain or builtin or containers:
            self._mark_incomplete(_UNRESOLVED_PROPERTY_REASON)

    def _definite_getter_value(self, expr: ast.expr) -> bool:
        # Losing a dangerous binding alone cannot establish that it was removed.
        if isinstance(expr, ast.Attribute):
            return (
                self._builtin_fields.get(expr.attr, False)
                and self._lookup_attribute_alias(expr)[0]
                and not (isinstance(expr.value, ast.Name) and self._instance_escaped(expr.value.id))
                and self._class_identity(expr.value) not in self._custom_metaclasses
            )
        # An untracked value and an ordinary builtin both have a None
        # alias. Only resolved slots let us discard earlier callable evidence.
        if isinstance(expr, ast.Subscript):
            return self._container_expression_identity(expr.value) in self._known_scalar_slots
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
            return self._container_expression_identity(expr.func.value) in self._known_scalar_slots
        return isinstance(expr, ast.Constant) or self._resolve_builtin_helper(expr) is not None

    def _known_scalar(self, value: ast.expr) -> bool:
        return isinstance(value, (ast.Constant, ast.Name, ast.Attribute)) and self._definite_getter_value(value)

    def _read_only_getter(self, function_id: str) -> bool | None:
        """None means even the definition-time return is only a guess."""
        getter = self.function_nodes.get(function_id)
        if not isinstance(getter, ast.FunctionDef) or len(getter.body) > 2 or not (ret := _simple_return(getter.body)):
            return False
        # Bound the frontier too: ast.walk eagerly queues all literal siblings.
        uncaptured = self._uncaptured_defaults.get(getter.args, ())
        nodes: list[ast.AST] = [ret]
        for item in nodes:
            if isinstance(item, ast.Dict) and len(item.keys) > 64:
                return False
            nodes.extend(islice(ast.iter_child_nodes(item), 65 - len(nodes)))
            if len(nodes) > 64:
                return False
            # A property implicitly uses its defaults. Resolving an uncaptured
            # argument again could read an entirely different class or object.
            if isinstance(item, ast.Name) and item.id in uncaptured:
                return False
            if (isinstance(item, ast.Attribute) and f".{item.attr}" in self._replaced_properties) or (
                isinstance(item, ast.Name) and self._global_rebound(item.id)
            ):
                if function_id.startswith("property:") and self.limits is not None:
                    self.limits.add(_UNRESOLVED_PROPERTY_REASON)
                return False
            if isinstance(item, ast.Call):
                match item:
                    case ast.Call(func=ast.Attribute(value=ast.Name(id=owner), attr=attr), args=[key], keywords=[]):
                        pass
                    case _:
                        return False
                if attr == "get" and item is ret.value and function_id.startswith("property:"):
                    # Only the captured mapping proves this is a dictionary lookup.
                    args = getter.args
                    if not isinstance(key, ast.Constant) or len(args.args) < 2 or args.args[-1].arg != owner:
                        return False
                    saved = self._captured_defaults.get(args.defaults[-1]) if args.defaults else None
                    if not saved or saved[1] not in self.mutable_mapping_identities:
                        return False
                elif not (
                    attr == "__getitem__"
                    and self._lookup_container_identity(owner) in self._literal_children
                    and self._function_summary_for_node(item.func) is None
                ):
                    return False
            elif isinstance(item, ast.expr) and not (
                isinstance(item, (ast.Name, ast.Constant, ast.List, ast.Tuple, ast.Attribute))
                or (isinstance(item, ast.Subscript) and isinstance(item.slice, ast.Constant))
                or (isinstance(item, ast.IfExp) and isinstance(item.test, ast.Constant))
                or (isinstance(item, ast.Dict) and all(isinstance(key, ast.Constant) for key in item.keys))
            ):
                # Operators and implicit truth/iteration can invoke unknown user code.
                return None
        return True

    def _binding_from_expression(self, node: ast.AST) -> _BuiltinAliasBinding:
        if isinstance(node, ast.Await):
            return self._binding_from_expression(node.value)
        if binding := self.comprehension_bindings.get(id(node)):
            return binding
        # The return already contains all nine fields. Re-resolving the call
        # separately for each field expands nested arguments exponentially.
        if binding := self._function_return_binding(node):
            return binding
        builtin = self._resolve_builtin(node)
        namespace = self._is_builtins_namespace(node)
        aliases = self._resolve_builtin_container(node)
        functions = self._resolve_function_container(node)
        if isinstance(node, ast.Subscript) and not isinstance(node.slice, ast.Slice):
            # Retaining a nested list projects new paths below the selected key.
            aliases = self._retain_derived_entries(aliases)
            functions = self._retain_derived_entries(functions)
        return (
            builtin,
            namespace,
            aliases,
            functions,
            self._constant_strings(node),
            self._resolve_attribute_aliases(node),
            self._resolve_builtin_helper(node),
            self._resolve_callback_invoker(node),
            (summary[2] if (summary := self._function_summary_for_node(node)) is not None else ()),
        )

    def _binding_from_name(self, name: str, scope_index: int) -> _BuiltinAliasBinding:
        return (
            self.alias_scopes[scope_index].get(name),
            name in self.builtins_module_aliases[scope_index],
            self.container_alias_scopes[scope_index].get(name, {}),
            self._lookup_container_functions(name),
            self._lookup_constant_strings(name, scope_index),
            self._field_aliases((name,), scope_index),
            self._first_marker_value(scope_index, self._builtin_helper_marker_prefix(name)),
            self._lookup_callback_invoker(name),
            (summary[2] if (summary := self._lookup_function_summary(name)[1]) is not None else ()),
        )

    def _merge_bindings(self, bindings: list[_BuiltinAliasBinding]) -> _BuiltinAliasBinding | None:
        if not bindings:
            return None
        if all(binding is bindings[0] for binding in bindings):
            return bindings[0]
        merged_attributes: dict[tuple[str, ...], str | None] = {}
        for binding in bindings:
            for path, builtin in binding[5].items():
                if builtin is not None or path not in merged_attributes:
                    merged_attributes[path] = builtin
        return (
            next((binding[0] for binding in bindings if binding[0] is not None), None),
            any(binding[1] for binding in bindings),
            self._merge_container_aliases(*(binding[2] for binding in bindings)),
            self._merge_container_functions(*(binding[3] for binding in bindings)),
            set().union(*(binding[4] for binding in bindings)),
            merged_attributes,
            next((binding[6] for binding in bindings if binding[6] is not None), None),
            next((binding[7] for binding in bindings if binding[7] is not None), None),
            tuple(sorted(set().union(*(set(binding[8]) for binding in bindings)))),
        )

    def _apply_binding(
        self,
        name: str,
        binding: _BuiltinAliasBinding,
        *,
        scope_index: int,
        container_identity: int | None = None,
    ) -> None:
        if container_identity is None and (binding[2] or binding[3]):
            container_identity = self._new_container_identity()
        self._bind_target(
            ast.Name(id=name, ctx=ast.Store()), binding, container_identity=container_identity, scope_index=scope_index
        )

    def _declare_writes(self, node: ast.AST, bindings: _ScopeBindings, *, capture: bool) -> None:
        self.global_name_scopes[-1].update(bindings.global_names)
        if bindings.nonlocal_names:
            if capture:
                # Capture the lexical owner before a caller can shadow the cell.
                owners = {}
                for name in bindings.nonlocal_names:
                    index = next(self._visible_scope_indexes(name), -1)
                    owner = self._nonlocal_names.get(index, {}).get(name, index)
                    owners[name] = owner, self._cell_frames.setdefault(owner, object())
                self._cell_owners[node] = owners
            # An escaped closure must not write a later caller at the same depth.
            self._nonlocal_names[len(self.scope_kinds) - 1] = {
                name: owner if self._cell_frames.get(owner) is token else -1
                for name, (owner, token) in self._cell_owners.get(node, {}).items()
            }

    def _publish_writes(self, fixed: str | None = None) -> None:
        frame = len(self.scope_kinds) - 1
        cells = self._nonlocal_names.get(frame, {})
        # Summaries describe declarations. Only completed bodies can publish
        # argument-dependent writes, before joining alternative call targets.
        for name in chain(self.global_name_scopes[-1], cells):
            if name not in self.alias_scopes[-1]:
                continue
            owner = cells.get(name, 0)
            # An escaped cell is no longer addressable. A single definite
            # scalar assignment cannot introduce a risky callable there.
            if owner < 0 and fixed in _SCALAR_SHADOWS and self._same_builtin(name, fixed, -1):
                continue
            deleted = self._global_delete_marker(name) in self.builtins_module_aliases[-1]
            if not 0 <= owner < frame or (
                name not in self.defined_names[-1] and not (deleted and name in self.dangerous_builtins)
            ):
                self._mark_incomplete(_UNRESOLVED_PROPERTY_REASON)
                continue
            if not self._snapshot_definition_write(0):
                return
            if not owner and self._definition_scopes:
                self._definition_scopes[-1].writes.add(name)
            if deleted:
                self._remove_name_binding(name, scope_index=owner)
            else:
                # Transfer methods and slot identities along with the scalar.
                source = ast.Name(id=name, ctx=ast.Load())
                self._assign_value(source, self._assignment_value(source), owner)
            # A caller's pending write to this same location is now stale.
            for caller in range(owner + 1, frame):
                same = (
                    name in self.global_name_scopes[caller]
                    if not owner
                    else self._nonlocal_names.get(caller, {}).get(name) == owner
                )
                if same and name in self.alias_scopes[caller]:
                    self._remove_name_binding(name, scope_index=caller)

    def _is_functools_partial(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return self._has_binding_marker(node.id, self._FUNCTOOLS_PARTIAL_MARKER)
        return (
            isinstance(node, ast.Attribute)
            and node.attr == "partial"
            and isinstance(node.value, ast.Name)
            and self._has_binding_marker(node.value.id, self._FUNCTOOLS_MODULE_MARKER)
        )

    def _is_builtins_module(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return self._is_builtins_module_name(node.id)
        if isinstance(node, ast.Subscript) and self._is_runtime_namespace(node.value):
            return "__builtins__" in self._constant_strings(node.slice)
        if (
            isinstance(node, ast.Call)
            and node.args
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in {"get", "__getitem__"}
            and self._is_runtime_namespace(node.func.value)
        ):
            return "__builtins__" in self._constant_strings(node.args[0])
        return False

    def _lookup_container_alias(self, name: str) -> dict[tuple[object, ...], str | None]:
        for index in self._visible_scope_indexes(name):
            return self.container_alias_scopes[index].get(name, {})
        return {}

    def _lookup_container_identity(self, name: str) -> int | None:
        for index in self._visible_scope_indexes(name):
            return self.container_identity_scopes[index].get(name)
        return None

    def _lookup_attribute_container(
        self,
        key: tuple[str, ...],
    ) -> dict[tuple[object, ...], str | None]:
        root_name = key[0]
        synthetic_name = self._attribute_container_name(key)
        for index in self._visible_scope_indexes(root_name, attributes=True):
            container = self.container_alias_scopes[index].get(synthetic_name)
            if container is not None:
                if self._instance_escaped(root_name):
                    self._mark_incomplete(_UNRESOLVED_PROPERTY_REASON)
                    return {}
                return container
        return {}

    def _resolve_attribute_containers(self, node: ast.AST) -> dict[tuple[str, ...], _ContainerAliases]:
        if key := self._attribute_alias_key(node):
            owner = self._attribute_container_name(key)
            for i in self._visible_scope_indexes(key[0], attributes=True):
                fields = self._attribute_paths(self.attribute_container_names[i], owner)
                values = {
                    path: value
                    for path, name in fields
                    if (value := self.container_alias_scopes[i].get(name)) is not None
                }
                if values:
                    return values
        return {}

    def _resolve_attribute_function_summaries(self, node: ast.AST) -> _MethodMap:
        if key := self._attribute_alias_key(node):
            owner = self._attribute_function_name(key)
            for i in self._visible_scope_indexes(key[0], attributes=True):
                fields = self._attribute_paths(self.attribute_function_names[i], owner)
                methods = {
                    path: value
                    for path, name in fields
                    if (value := self._lookup_function_summary(name)[1]) is not None
                }
                if methods:
                    return methods
        return {}

    def _new_container_identity(
        self,
        *,
        mutable_sequence: bool = False,
        mutable_mapping: bool = False,
        copied_from: int | None = None,
    ) -> int:
        identity = self.next_container_identity
        self.next_container_identity += 1
        if (
            copied_from is not None
            and (children := self._child_ids(copied_from, read=True))
            and self._reserve_index_work(1)
        ):
            self._literal_children[identity] = children
        if mutable_sequence:
            self.mutable_sequence_identities.add(identity)
        if mutable_mapping:
            self.mutable_mapping_identities.add(identity)
            if copied_from in self._partial_mappings:
                self._partial_mappings.add(identity)
        return identity

    def _mutation_identity(self, name: str, *, list_only: bool = True) -> int | None:
        identity = self._lookup_container_identity(name)
        if identity is not None and (
            not list_only or identity in self.mutable_sequence_identities or identity in self.mutable_mapping_identities
        ):
            return identity
        # A list-only write to ordered slots establishes mutability, even
        # when the summary that supplied them lost the receiver type.
        if self._sequence_container_length(self._lookup_container_alias(name)) is not None:
            if identity is None:
                # Track the local write, but not every reference to a
                # projected value is known (e.g. q = nested[0]).
                self._report_work_limit()
                identity = self._new_container_identity()
                scope = next(self._visible_scope_indexes(name))
                self.container_identity_scopes[scope][name] = identity
            self.mutable_sequence_identities.add(identity)
        return identity

    def _mapping_identity(self, changes: Mapping[object, int | None], complete: bool) -> int:
        identity = self._new_container_identity(mutable_mapping=True)
        if not complete:
            self._partial_mappings.add(identity)
        children = {key: child for key, child in changes.items() if child is not None}
        if children:
            self._literal_children[identity] = children
            self._referenced_children.update(children.values())
        return identity

    def _literal_identity(self, node: ast.List | ast.Tuple) -> int:
        identity = self._new_container_identity(mutable_sequence=isinstance(node, ast.List))
        if self.peer_uses:
            self._peer_literals[identity] = node
        children: dict[object, int] = {}
        if not self._reserve_index_work(len(node.elts)):
            return identity
        for i, value in enumerate(node.elts):
            child = self._container_expression_identity(value)
            if child is not None:
                children[i] = children[i - len(node.elts)] = child
                self._referenced_children.add(child)
        if children:
            self._literal_children[identity] = children
        return identity

    def _child_ids(self, identity: int | None, *, read: bool = False) -> dict[object, int]:
        # Intervening parent writes may replace or invalidate the original
        # positions. Scope the replacement so branch rollback restores them.
        current = self.container_identity_scopes[0].get(f"<children:{identity}>", identity)
        if read and identity is not None and current is None:
            self._report_work_limit()
        if current is None or not (children := self._literal_children.get(current)):
            return {}
        if not isinstance(identity, _InferredReference):
            return children
        # Position maps are immutable. Qualify only the links reached via an
        # inferred parent, including unpacking and shallow copies of that parent.
        if current not in self._inferred_children:
            if not self._reserve_index_work(len(children)):
                return {}
            self._inferred_children[current] = {key: _InferredReference(child) for key, child in children.items()}
        return self._inferred_children[current]

    def _projected_identity(self, node: ast.Subscript) -> int | None:
        known, key = self._constant_container_key(node.slice)
        if not known:
            return None
        parent = self._container_expression_identity(node.value)
        return self._child_ids(parent, read=True).get(key)

    def _sequence_constructor(self, func: ast.expr) -> bool:
        return self._is_builtin_helper(func, "list") or self._is_builtin_helper(func, "tuple")

    def _live_child(self, node: ast.Subscript, scope: Mapping[str, _ContainerValue]) -> _ContainerValue | None:
        if not self._referenced_children or isinstance(node.slice, ast.Slice):
            return None
        if isinstance(owner := node.value, ast.Call):
            # Use a captured helper return without replaying its arguments.
            call = self._evaluated_calls[-1].get(owner)
            if (call is None or call.returned_sequence is None) and not self._sequence_constructor(owner.func):
                return None
        identity = self._projected_identity(node)
        return scope.get(f"<list:{identity}>") if identity is not None else None

    def _nested_container(self, identity: int) -> bool:
        return identity in self._referenced_children or identity in self._literal_children

    def _track_nested_write(self, identity: int) -> bool:
        # These entries also take part in scope scans and branch snapshots.
        if identity not in self._nested_writes and len(self._nested_writes) >= 128:
            self._report_work_limit()
            return False
        self._nested_writes.add(identity)
        return True

    def _write_children(self, parent: int, changes: dict[object, int | None]) -> None:
        children = self._child_ids(int(parent), read=True)
        if all(children.get(key) == child and type(children.get(key)) is type(child) for key, child in changes.items()):
            return
        if self._optional_mutation:
            self._report_work_limit()
        if not self._track_nested_write(parent) or not self._reserve_index_work(len(children) + len(changes)):
            return
        # Copy positions once, preserving shallow copies and branch snapshots.
        updated = children.copy()
        for index, child in changes.items():
            if child is None:
                updated.pop(index, None)
            else:
                if isinstance(parent, _InferredReference):
                    child = _InferredReference(child)
                updated[index] = child
                self._referenced_children.add(child)
        self._literal_children.setdefault(parent, {})
        positions = self._new_container_identity()
        self._literal_children[positions] = updated
        self.container_identity_scopes[0][f"<children:{parent}>"] = positions

    def _named_list(self, node: ast.expr, *, capture: bool = False) -> ast.expr:
        if isinstance(node, (ast.Subscript, ast.NamedExpr)) and self._is_module_namespace(node):
            # Later entries or keys may have rebound the selected name to a list or dict.
            return node
        while isinstance(node, (ast.IfExp, ast.NamedExpr, ast.Await)):
            if isinstance(node, ast.IfExp):
                truth = self._constant_truth(node.test)
                if truth is None:
                    self._report_work_limit()
                    return node
                node = node.body if truth else node.orelse
            else:
                node = node.target if isinstance(node, ast.NamedExpr) else node.value
        if capture and isinstance(node, ast.Name):
            self._snapshot_literal_entry(node)
        # Route captured returns without replaying the helper or its arguments.
        call = self._evaluated_calls[-1].get(node)
        returned = call.returned_sequence if call is not None else None
        if isinstance(node, ast.Call) and call is not None and (returned is None or call.return_identity is None):
            # A write through an unresolved helper return may affect an alias.
            self._report_work_limit()
        if (
            returned is not None
            or isinstance(node, (ast.Subscript, ast.Attribute, ast.BoolOp, ast.Dict, ast.DictComp))
            or (isinstance(node, ast.Call) and self._is_builtin_helper(node.func, "dict"))
            or (
                isinstance(node, ast.Name)
                and (saved := self._slot_identity(node)) is not None
                and saved is not self._lookup_container_identity(node.id)
            )
        ):
            identity = self._container_expression_identity(node)
            if identity is None and (
                isinstance(node, ast.BoolOp)
                or self._sequence_container_length(self._resolve_builtin_container(node)) is not None
                or (
                    isinstance(node, ast.Subscript)
                    and self._container_expression_identity(node.value) in self._literal_children
                )
            ):
                self._report_work_limit()
            if identity is not None and (
                identity in self.mutable_sequence_identities
                or identity in self.mutable_mapping_identities
                or identity in self._literal_children
                or (isinstance(node, ast.Name) and self._sequence_expression_length(node) is not None)
            ):
                if not self._track_nested_write(identity):
                    return node
                key = f"<inferred:{identity}>" if isinstance(identity, _InferredReference) else f"<list:{identity}>"
                if identity in self._argument_contents:
                    aliases, functions = self._argument_contents[identity]
                elif returned is not None:
                    aliases, functions = self._live_list_binding(returned, identity)[2:4]
                else:
                    aliases, functions = self._resolve_builtin_container(node), self._resolve_function_container(node)
                self._bind_name(
                    key,
                    None,
                    container_identity=identity,
                    container_aliases=aliases,
                    container_functions=functions,
                    scope_index=0,
                )
                return ast.Name(id=key, ctx=ast.Load())
        return node

    def _container_expression_identity(self, node: ast.AST) -> int | None:
        if isinstance(node, (ast.Subscript, ast.NamedExpr)) and self._is_module_namespace(node):
            return None
        if (identity := self._slot_identity(node)) is not None:
            return identity
        if isinstance(node, ast.Name):
            return self._lookup_container_identity(node.id)
        saved = self._evaluated_calls[-1].get(node)
        if saved and (saved.returned_sequence is not None or saved.instance is not None):
            return saved.return_identity
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            origin = self._container_expression_identity(node.value)
            mutable = origin in self.mutable_sequence_identities
            if children := self._child_ids(origin, read=True):
                length = self._sequence_expression_length(node.value)
                if length is not None and (indexes := self._slice_indexes(length, node.slice)) is not None:
                    return self._indexed_identity([(children, indexes, 1)], mutable=mutable)
                self._report_work_limit()
            if mutable and self._slice_indexes(0, node.slice) is not None:
                return self._new_container_identity(mutable_sequence=True)
            return None
        if isinstance(node, ast.Subscript):
            return self._projected_identity(node)
        if _starred_sequence(node):
            return self._combined_identity(node)
        if isinstance(node, (ast.List, ast.Tuple, ast.Dict)):
            if isinstance(node, ast.Dict):
                identity = self._mapping_identity(*self._mapping_changes(node))
                values = node.values
            else:
                identity = self._literal_identity(node)
                values = node.elts
            if len(values) <= 64 and all(map(self._known_scalar, values)):
                self._known_scalar_slots.add(identity)
            return identity
        if isinstance(node, ast.Attribute) and (key := self._attribute_alias_key(node)):
            if self._instance_escaped(key[0]):
                return None
            for scope in self._visible_scope_indexes(key[0]):
                slot = self.container_identity_scopes[scope].get(self._attribute_container_name(key))
                if slot is not None and self._lookup_container_identity(key[0]) in self._instance_identities:
                    return _InferredReference(slot)
                return slot
        if isinstance(node, ast.Await):
            return self._container_expression_identity(node.value)
        if return_binding := self._function_return_binding(node):
            if (
                isinstance(node, ast.Call)
                and (call := self._evaluated_calls[-1].get(node)) is not None
                and (call.returned_sequence is not None or call.return_identity is not None)
            ):
                return call.return_identity
            return self._new_container_identity() if return_binding[2] or return_binding[3] else None
        if isinstance(node, ast.NamedExpr):
            return self._container_expression_identity(node.value)
        if node in self._comprehension_ids:
            return self._comprehension_ids[node]
        if isinstance(node, ast.ListComp):
            return self._new_container_identity(mutable_sequence=True)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mult)):
            return self._combined_identity(node)
        if isinstance(node, ast.DictComp):
            return self._new_container_identity(mutable_mapping=True)
        if isinstance(node, (ast.Set, ast.SetComp, ast.GeneratorExp)):
            return self._new_container_identity()
        if isinstance(node, ast.Call):
            mutable = self._is_builtin_helper(node.func, "list")
            if mutable or self._is_builtin_helper(node.func, "tuple"):
                parent = None
                if len(node.args) == 1 and not node.keywords:
                    source = node.args[0]
                    items = self._reversed_operand(source)
                    parent = self._container_expression_identity(items if items is not None else source)
                    if parent in self.mutable_mapping_identities:
                        parent = None  # Iterating a mapping yields its keys.
                    if items is not None and (children := self._child_ids(parent, read=True)):
                        length = self._sequence_expression_length(items)
                        if length is not None and length <= sys.maxsize:
                            return self._indexed_identity([(children, range(length)[::-1], 1)], mutable=mutable)
                        self._report_work_limit()
                        parent = None
                return self._new_container_identity(mutable_sequence=mutable, copied_from=parent)
            if self._is_builtin_helper(node.func, "dict"):
                return self._mapping_identity(*self._mapping_changes(node))
            if self._is_builtin_helper(node.func, "set"):
                return self._new_container_identity()
        if isinstance(node, ast.IfExp):
            truth = self._constant_truth(node.test)
            if truth is True:
                return self._container_expression_identity(node.body)
            if truth is False:
                return self._container_expression_identity(node.orelse)
        return None

    @classmethod
    def _sequence_index_element(cls, index: int, length: int) -> tuple[str, int, int]:
        return cls._SEQUENCE_INDEX_MARKER, index, length

    @classmethod
    def _unordered_element(cls, index: int) -> tuple[str, int]:
        return cls._UNORDERED_ELEMENT_MARKER, index

    def _reserve_index_work(self, size: int) -> bool:
        if size > self.work.index_entries:
            self.work.index_limited = True
            self._report_work_limit()
            return False
        self.work.index_entries -= size
        return True

    def _path_index(self, container: Mapping[_ArgumentPath, object]) -> _PathIndex:
        # Published snapshots are immutable. Keep a reference so their ids cannot be recycled.
        if (index := self._path_indexes.get(id(container))) is not None:
            return index
        index = _PathIndex(container, set(), {}, {})
        # Small temporary maps are cheap to read and shouldn't accumulate in the visitor.
        if len(container) > 16:
            if not self._reserve_index_work(len(container)):
                return index
            self._path_indexes[id(container)] = index
        for path, value in container.items():
            if not path:
                continue
            root = path[0]
            if value is not None:
                index.known[path] = value
            if (
                isinstance(root, tuple)
                and len(root) == 3
                and root[0] == self._SEQUENCE_INDEX_MARKER
                and isinstance(root[1], int)
                and isinstance(root[2], int)
            ):
                index.lengths.add(root[2])
            if len(path) > 1:
                index.children.setdefault(root, {})[path[1:]] = value
        return index

    def _known_entries(
        self, container: Mapping[_ArgumentPath, _ContainerValue]
    ) -> dict[_ArgumentPath, _ContainerValue]:
        # Sampling after the copy limit must not rescan a long sequence for every expression.
        return cast("dict[_ArgumentPath, _ContainerValue]", self._path_index(container).known)

    def _sequence_container_length(self, container: Mapping[_ArgumentPath, object]) -> int | None:
        if isinstance(container, _UntrackedSequence):
            return container.length
        lengths = self._path_index(container).lengths
        if self._SAMPLED_LENGTH in lengths:
            self._report_work_limit()
            return None
        return next(iter(lengths)) if len(lengths) == 1 else None

    @classmethod
    def _reindex_sequence_container(
        cls,
        container: Mapping[tuple[object, ...], _ContainerValue],
        indexes: range,
        new_length: int,
        offset: int = 0,
    ) -> dict[tuple[object, ...], _ContainerValue]:
        """Only visit tracked entries, even if a repetition has a huge logical length."""
        reindexed: dict[tuple[object, ...], _ContainerValue] = {}
        for path, value in container.items():
            if (
                not path
                or not isinstance((element := path[0]), tuple)
                or len(element) != 3
                or element[0] != cls._SEQUENCE_INDEX_MARKER
                or not isinstance(element[1], int)
                or element[1] not in indexes
            ):
                continue
            item = cls._sequence_index_element(offset + indexes.index(element[1]), new_length)
            nested_container_path: tuple[object, ...] = (item, *path[1:])
            reindexed[nested_container_path] = value
        return reindexed

    def _slice_sequence_container(
        self,
        container: dict[tuple[object, ...], _ContainerValue],
        node: ast.Slice,
    ) -> dict[tuple[object, ...], _ContainerValue]:
        length = self._sequence_container_length(container)
        if length is None:
            return {}
        selected = self._slice_indexes(length, node)
        if selected is None:
            return {}
        if selected == range(length):
            return container
        size = len(selected)
        if not size or not container:
            return _UntrackedSequence(size)
        if not self.work.sequence_entries:
            self._report_work_limit()
            return _UntrackedSequence(size)
        # Walk the smaller of the slice and the tracked source. A narrow
        # slice can reuse the path index even when it selects nested objects.
        if not self._reserve_index_work(min(size, len(container))):
            return _UntrackedSequence(size)
        if size < len(container):
            children = self._path_index(container).children
            entries: dict[_ArgumentPath, _ContainerValue] = {}
            for dest, pos in enumerate(selected):
                source = self._sequence_index_element(pos, length)
                target = self._sequence_index_element(dest, size)
                if (source,) in container:
                    entries[(target,)] = container[(source,)]
                if nested := children.get(source):
                    if not self._reserve_index_work(len(nested)):
                        break
                    for path, value in nested.items():
                        entries[(target, *path)] = cast("_ContainerValue", value)
        else:
            entries = self._reindex_sequence_container(container, selected, size)
        return self._retain_derived_entries(entries) if entries else _UntrackedSequence(size)

    @staticmethod
    def _slice_indexes(length: int, node: ast.Slice) -> range | None:
        bounds: list[int | None] = []
        for bound in (node.lower, node.upper, node.step):
            if bound is None:
                bounds.append(None)
                continue
            if isinstance(bound, ast.Constant) and isinstance(bound.value, int):
                bounds.append(bound.value)
                continue
            if (
                isinstance(bound, ast.UnaryOp)
                and isinstance(bound.op, (ast.UAdd, ast.USub))
                and isinstance(bound.operand, ast.Constant)
                and isinstance(bound.operand.value, int)
            ):
                value = bound.operand.value
                bounds.append(value if isinstance(bound.op, ast.UAdd) else -value)
                continue
            else:
                return None
        try:
            selected = range(length)[slice(*bounds)]
            len(selected)  # Unsized ranges can exceed Python's index limit.
            return selected
        except (ValueError, OverflowError):
            return None

    def _sequence_expression_length(
        self,
        node: ast.AST,
        container: Mapping[tuple[object, ...], object] | None = None,
    ) -> int | None:
        # Resolving a concatenation already asks for operand lengths. Rebuilding
        # the containers here doubles the work at each level of a chain.
        is_slice = isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice)
        if (is_slice or isinstance(node, ast.BinOp)) and (saved := self._function_return_binding(node)) is not None:
            return self._sequence_container_length(saved[2])
        if container is None and not (is_slice or isinstance(node, ast.BinOp)):
            container = self._resolve_builtin_container(node)
        if container is not None and (length := self._sequence_container_length(container)) is not None:
            return length
        if isinstance(node, (ast.List, ast.Tuple)):
            return None if _starred_sequence(node) else len(node.elts)
        if (
            isinstance(node, ast.Call)
            and len(node.args) == 1
            and not node.keywords
            and self._sequence_constructor(node.func)
        ):
            return self._sequence_expression_length(node.args[0], container)
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            source_length = self._sequence_expression_length(node.value)
            if source_length is None:
                return None
            selected = self._slice_indexes(source_length, node.slice)
            return len(selected) if selected is not None else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            total = 0
            for part in _sequence_operands(node):
                length = self._sequence_expression_length(part)
                if length is None:
                    return None
                total += length
            return total
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            for sequence_node, count_node in ((node.left, node.right), (node.right, node.left)):
                count_resolved, count = self._constant_container_key(count_node)
                if count_resolved and isinstance(count, int):
                    sequence_length = self._sequence_expression_length(sequence_node)
                    if sequence_length is not None:
                        return self._repeated_sequence_length(sequence_length, count)
        return None

    def _builtin_sequence_part(self, node: ast.AST) -> tuple[dict[tuple[object, ...], str | None], int | None]:
        part = self._resolve_builtin_container(node)
        return part, self._sequence_expression_length(node, part)

    def _container_full(self, container: Mapping[_ScopeKey, object]) -> bool:
        if len(container) < self._MAX_SEQUENCE_ENTRIES:
            return False
        self._report_work_limit()
        return True

    def _nested_aliases(self, entries: _ContainerAliases | None) -> _ContainerAliases:
        # Only paths survive flattening. One unknown slot carries
        # the entire logical length through the usual bounded copy.
        if isinstance(entries, _UntrackedSequence) and entries.length:
            return {(self._sequence_index_element(0, entries.length),): None}
        return entries if entries is not None else {}

    def _resolve_nested_aliases(self, node: ast.AST) -> _ContainerAliases:
        return self._nested_aliases(self._resolve_builtin_container(node))

    def _copy_container_entries(
        self,
        target: dict[tuple[object, ...], _ContainerValue],
        prefix: tuple[object, ...],
        entries: Mapping[tuple[object, ...], _ContainerValue],
    ) -> None:
        # Charge copies across the entire scan. A new name or nesting level
        # must not reset the allowance for expanding a previously tracked list.
        room = min(self.work.sequence_entries, self._MAX_SEQUENCE_ENTRIES - len(target))
        if len(entries) > room:
            self._report_work_limit()
        for path, value in islice(entries.items(), max(0, room)):
            target[(*prefix, *path)] = value
            self.work.sequence_entries -= 1

    def _retain_derived_entries(
        self, entries: dict[tuple[object, ...], _ContainerValue]
    ) -> dict[tuple[object, ...], _ContainerValue]:
        """Charge a newly derived snapshot once, regardless of how many aliases share it."""
        if len(entries) > self.work.sequence_entries:
            self._report_work_limit()
            if not self.work.sequence_entries and (length := self._sequence_container_length(entries)) is not None:
                return _UntrackedSequence(length)
            entries = dict(islice(entries.items(), self.work.sequence_entries))
        self.work.sequence_entries -= len(entries)
        return entries

    def _concatenate_sequence_containers(
        self,
        parts: Iterable[tuple[Mapping[tuple[object, ...], _ContainerValue], int | None]],
    ) -> dict[tuple[object, ...], _ContainerValue]:
        indexed: list[tuple[Mapping[tuple[object, ...], _ContainerValue], range, int]] = []
        total = 0
        work = 0
        sparse = False
        for container, length in parts:
            if length is None:
                length = self._sequence_container_length(container)
            if length is None:
                return {}
            # At the limit, discard empty slots before dropping any known
            # callbacks. Keep offsets in the original (possibly huge) sequence.
            # Even when the copy budget is exhausted, keep the first known
            # callback and its original index so later calls can still match it.
            capacity = max(1, self.work.sequence_entries)
            if not sparse and work + len(container) > capacity:
                self._report_work_limit()
                sparse = True
                indexed = [(self._known_entries(part), indexes, offset) for part, indexes, offset in indexed]
                work = sum(len(part) for part, _, _ in indexed)
            if sparse:
                container = self._known_entries(container)
                if work + len(container) > capacity:
                    container = dict(islice(container.items(), max(0, capacity - work)))
            work += len(container)
            indexed.append((container, range(length), total))
            total += length
        self.work.sequence_entries = max(0, self.work.sequence_entries - work)
        result: dict[tuple[object, ...], _ContainerValue] = {}
        for container, indexes, offset in indexed:
            result.update(self._reindex_sequence_container(container, indexes, total, offset))
        return result or _UntrackedSequence(total)

    def _repeated_sequence_length(self, length: int, count: int) -> int | None:
        # Python cannot represent longer sequences. Sampling their tail or
        # offsetting a concatenation would copy an unbounded integer per entry.
        if length and count > sys.maxsize // length:
            self._report_work_limit()
            return None
        return length * max(0, count)

    def _repeat_sequence_container(
        self,
        container: Mapping[tuple[object, ...], _ContainerValue],
        count: int,
    ) -> dict[tuple[object, ...], _ContainerValue]:
        length = self._sequence_container_length(container)
        if count <= 0 or length == 0:
            return _UntrackedSequence()
        if length is None:
            return {}
        new_length = self._repeated_sequence_length(length, count)
        if new_length is None:
            return {}
        if not container:
            return _UntrackedSequence(new_length)
        # A single outer element can contain thousands of tracked children.
        # Budget the expanded paths before constructing any copies.
        copies = count
        if count * len(container) > self.work.sequence_entries:
            self._report_work_limit()
            container = self._known_entries(container)
            if not container:
                return _UntrackedSequence(new_length)
            copies = min(count, self.work.sequence_entries // len(container))
        self.work.sequence_entries -= copies * len(container)
        repeated: dict[tuple[object, ...], _ContainerValue] = {}
        for index in range(copies):
            # If the sequence had to be sampled, keep both ends addressable.
            repeat_index = index if index < (copies + 1) // 2 else count - copies + index
            repeated.update(
                self._reindex_sequence_container(container, range(length), new_length, repeat_index * length)
            )
        return repeated or _UntrackedSequence(new_length)

    def _matching_roots(self, index: _PathIndex, key: object) -> list[object]:
        # Flat sequences have a single length. Branches can also carry dictionary
        # keys and sequences of different lengths, particularly for negative indices.
        roots = [key]
        if isinstance(key, int):
            if len(index.lengths) > 16 and not self._reserve_index_work(len(index.lengths)):
                return []
            if self._SAMPLED_LENGTH in index.lengths:
                self._report_work_limit()
                roots.append(self._sequence_index_element(0, self._SAMPLED_LENGTH))
            roots.extend(
                self._sequence_index_element(key if key >= 0 else length + key, length)
                for length in index.lengths
                if -length <= key < length
            )
        return [root for root in roots if (root,) in index.source or root in index.children]

    def _container_access_prefixes(
        self, container: Mapping[_ArgumentPath, object], keys: _ArgumentPath
    ) -> tuple[_ArgumentPath, ...]:
        prefixes: dict[_ArgumentPath, Mapping[_ArgumentPath, object]] = {(): container}
        for key in keys:
            selected: dict[_ArgumentPath, Mapping[_ArgumentPath, object]] = {}
            for prefix, entries in prefixes.items():
                index = self._path_index(entries)
                for root in self._matching_roots(index, key):
                    selected[(*prefix, root)] = index.children.get(root, {})
            if not selected:
                return ()
            prefixes = selected
        return tuple(sorted(prefixes, key=repr))

    def _merge_container_aliases(self, *containers: _ContainerAliases | None) -> _ContainerAliases:
        if containers and all(container is containers[0] for container in containers):
            return containers[0] if containers[0] is not None else {}
        if (
            containers
            and isinstance(first := containers[0], _UntrackedSequence)
            and all(isinstance(part, _UntrackedSequence) and part.length == first.length for part in containers)
        ):
            return first
        merged: _ContainerAliases = {}
        for container in containers:
            if container is None:
                continue
            for path, builtin in container.items():
                if builtin is not None or path not in merged:
                    merged[path] = builtin
        # Other joins (e.g. optional writes or multiple return values) have
        # no single condition to replay. A union of slots cannot encode the
        # possible offsets of later concatenations and mutations.
        if self._different_sequence_lengths(containers):
            self._report_work_limit()
        return self._retain_derived_entries(merged)

    def _different_sequence_lengths(self, containers: Iterable[_ContainerAliases | None]) -> bool:
        first = None
        for container in containers:
            if container is None:
                continue
            length = self._sequence_container_length(container)
            if length is not None:
                if first is not None and length != first:
                    return True
                first = length
        return False

    def _needs_sequence_replay(
        self,
        left: _ContainerAliases,
        right: _ContainerAliases,
        left_source: int | ast.expr | None,
        right_source: int | ast.expr | None,
    ) -> bool:
        # One sequence is enough: even a scalar alternative can hide the
        # selected list's identity and detach it from later writes.
        lengths = self._sequence_container_length(left), self._sequence_container_length(right)
        replay = any(length is not None for length in lengths)
        for length, source in zip(lengths, (left_source, right_source), strict=True):
            if length is not None:
                continue
            if isinstance(source, ast.expr):
                # Avoid re-resolving arbitrary scalar expressions and calls.
                if not replay and not isinstance(source, ast.Name):
                    continue
                source = self._container_expression_identity(source)
            if source in self.mutable_sequence_identities:
                self._report_work_limit()
                return True
        return replay

    def _choose_sequence_branch(self, test: ast.AST) -> bool:
        if self._sequence_conditions and test not in self._sequence_conditions:
            # Two passes cannot cover all combinations of independent tests.
            self._report_work_limit()
        self._sequence_conditions.add(test)
        return self._sequence_branch

    def _replace_mapping_container_entries(
        self,
        container: dict[tuple[object, ...], _ContainerValue],
        replacement: Mapping[tuple[object, ...], _ContainerValue],
        keys: set[object],
    ) -> dict[tuple[object, ...], _ContainerValue]:
        # Overwrite roots in place. Drop old descendants and append new keys
        # in source order, so popitem still selects the last inserted key.
        updated = {
            path: replacement.get(path, value)
            for path, value in container.items()
            if not path or path[0] not in keys or (len(path) == 1 and path in replacement)
        }
        additions = {path: value for path, value in replacement.items() if path not in updated}
        self._copy_container_entries(updated, (), additions)
        return updated

    def _merge_container_functions(self, *containers: _ContainerFunctions | None) -> _ContainerFunctions:
        if containers and all(container is containers[0] for container in containers):
            return containers[0] or {}
        merged: dict[tuple[object, ...], set[tuple[str, int]]] = {}
        for container in containers:
            if container is None:
                continue
            for path, functions in container.items():
                merged.setdefault(path, set()).update(functions)
        return self._retain_derived_entries({path: tuple(sorted(functions)) for path, functions in merged.items()})

    def _constant_container_key(self, node: ast.AST) -> tuple[bool, object]:
        if (saved := self._evaluated_callables[-1].get(node)) and saved.selected is not None:
            node = saved.selected
        if isinstance(node, ast.Constant):
            try:
                hash(node.value)
            except TypeError:
                return False, None
            return True, node.value
        if (
            isinstance(node, ast.UnaryOp)
            and isinstance(node.op, (ast.UAdd, ast.USub))
            and isinstance(node.operand, ast.Constant)
            and isinstance(node.operand.value, (int, float, complex))
        ):
            value = node.operand.value
            return True, value if isinstance(node.op, ast.UAdd) else -value
        constant_strings = self._constant_strings(node)
        if len(constant_strings) == 1:
            return True, next(iter(constant_strings))
        return False, None

    def _mapping_writes(self, node: ast.Dict | ast.Call) -> Iterator[tuple[ast.expr | None, ast.expr]]:
        # Inline literal spreads so padding in a child cannot hide an overwrite.
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if key is None and isinstance(value, ast.Dict):
                    yield from self._mapping_writes(value)
                else:
                    yield key, value
            return
        if node.args:
            base = node.args[0]
            if isinstance(base, ast.Dict):
                yield from self._mapping_writes(base)
            else:
                yield None, base
        for keyword in node.keywords:
            if keyword.arg is None and isinstance(keyword.value, ast.Dict):
                yield from self._mapping_writes(keyword.value)
            else:
                yield ast.Constant(keyword.arg) if keyword.arg is not None else None, keyword.value

    def _mapping_targets(self, value: ast.AST) -> tuple[tuple[str, int], ...]:
        summary = self._function_summary_for_node(value)
        return summary[2] if summary is not None else ()

    def _mapping_changes(self, node: ast.Dict | ast.Call) -> tuple[dict[object, int | None], bool]:
        # Only writes following an unknown key can establish a live child.
        changes: dict[object, int | None] = {}
        complete = True
        for raw, value in self._mapping_writes(node):
            if raw is not None:
                known, key = self._constant_container_key(raw)
                if not known:
                    changes.clear()
                    complete = False
                    continue
                cost = len(key) if isinstance(key, str) and not isinstance(raw, ast.Constant) else 0
                if not self._reserve_index_work(1 + cost):
                    return {}, False
                changes[key] = self._container_expression_identity(value)
            else:
                identity = self._container_expression_identity(value)
                if identity not in self.mutable_mapping_identities:
                    complete = False
                    changes.clear()
                    continue
                if identity in self._partial_mappings:
                    complete = False
                    changes.clear()
                entries = self._resolve_builtin_container(value)
                children = self._child_ids(identity, read=True)
                if self._container_full(entries) or not self._reserve_index_work(len(entries)):
                    return {}, False
                changes.update((path[0], children.get(path[0])) for path in entries if path)
        return changes, complete

    def _literal_mapping(
        self,
        node: ast.Dict | ast.Call,
        scalar: Callable[[ast.AST], _ContainerValue],
        nested: Callable[[ast.AST], dict[_ArgumentPath, _ContainerValue]],
        *,
        functions: bool = False,
    ) -> dict[_ArgumentPath, _ContainerValue]:
        if isinstance(node, ast.Call):
            if len(node.args) > 1:
                return {}
            if node.args and not node.keywords:
                return nested(node.args[0])

        # Keep the first position and last value for every admitted key. This
        # avoids rescanning large child maps or retaining stale values at the cap.
        pending: dict[object, ast.expr | _PathIndex] = {}
        for key_node, value in self._mapping_writes(node):
            if key_node is not None:
                known, key = self._constant_container_key(key_node)
                if not known and pending:
                    self._report_work_limit()
                    pending.clear()
                if known and (key in pending or not self._container_full(pending)):
                    pending[key] = value
                continue
            source = nested(value)
            # A safe unpacked value also overwrites a user-defined callback.
            keys = (self._resolve_builtin_container(value) or source) if functions else source
            if not self._reserve_index_work(len(keys)):
                return {}
            # A named spread at capacity can hide a later key that
            # overwrites any previous entry. Only trust subsequent writes.
            if pending and not keys:
                empty = (
                    isinstance(value, ast.Name)
                    and self._lookup_container_identity(value.id) in self.mutable_mapping_identities
                )
                if not empty and not (
                    isinstance(value, ast.Call) and not value.args and self._is_builtin_helper(value.func, "dict")
                ):
                    self._report_work_limit()
                    pending.clear()
            if pending and self._container_full(keys):
                pending.clear()
            index = self._path_index(source)
            for path in keys:
                if path and (path[0] in pending or not self._container_full(pending)):
                    pending[path[0]] = index

        result: dict[_ArgumentPath, _ContainerValue] = {}
        for key, entry in pending.items():
            if self._container_full(result):
                break
            if isinstance(entry, _PathIndex):
                if (key,) in entry.source:
                    self._copy_container_entries(result, (), {(key,): cast("_ContainerValue", entry.source[(key,)])})
                children = cast("dict[_ArgumentPath, _ContainerValue]", entry.children.get(key, {}))
            else:
                target = scalar(entry)
                if target or not functions:
                    result[(key,)] = target
                children = nested(entry)
            self._copy_container_entries(result, (key,), children)
        return result

    def _primitive_iterable_length(self, node: ast.expr) -> int | None:
        """Obtain exact offsets from constant iterables without expanding their elements."""
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            return len(node.value)
        if (
            isinstance(node, ast.Call)
            and 1 <= len(node.args) <= 3
            and not node.keywords
            and self._is_builtin_helper(node.func, "range")
        ):
            bounds: list[int] = []
            for arg in node.args:
                if not isinstance(arg, (ast.Constant, ast.UnaryOp)):
                    return None
                known, value = self._constant_container_key(arg)
                if not known or not isinstance(value, int):
                    return None
                bounds.append(value)
            try:
                return len(range(*bounds))
            except (ValueError, OverflowError):
                return None
        return None

    def _reversed_operand(self, node: ast.expr) -> ast.expr | None:
        if (
            isinstance(node, ast.Call)
            and len(node.args) == 1
            and not node.keywords
            and self._is_builtin_helper(node.func, "reversed")
        ):
            return node.args[0]
        return None

    def _indexed_identity(self, parts: list[tuple[dict[object, int], range, int]], *, mutable: bool = False) -> int:
        """Build new outer positions without copying children or walking empty slots."""
        identity = self._new_container_identity(mutable_sequence=mutable)
        total = sum(len(indexes) * count for _, indexes, count in parts)
        if total > sys.maxsize:
            self._report_work_limit()
            return identity
        positions: dict[object, int] = {}
        offset = 0
        for children, indexes, count in parts:
            if children and indexes and count:
                if not self._reserve_index_work(len(children) * count):
                    return identity
                for key, child in children.items():
                    if isinstance(key, int) and key >= 0 and key in indexes:
                        start = offset + indexes.index(key)
                        for i in range(count):
                            index = start + i * len(indexes)
                            positions[index] = positions[index - total] = child
            offset += len(indexes) * count
        if positions:
            self._literal_children[identity] = positions
        return identity

    def _combined_identity(self, node: ast.BinOp | ast.List | ast.Tuple) -> int | None:
        operands = _sequence_operands(node)
        count = 1
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            for operand, multiplier in ((node.left, node.right), (node.right, node.left)):
                known, value = self._constant_container_key(multiplier)
                if known and isinstance(value, int):
                    count = max(0, value)
                    operands = iter((operand,))
                    break
            else:
                return None
        sources = []
        for part in operands:
            if not self._reserve_index_work(1):
                break
            sources.append((part, self._container_expression_identity(part)))
        mutable = isinstance(node, ast.List) or (
            isinstance(node, ast.BinOp) and any(parent in self.mutable_sequence_identities for _, parent in sources)
        )
        if count and any(parent in self._literal_children for _, parent in sources):
            parts = []
            for part, parent in sources:
                # Addition already expanded ordinary starred operands. Avoid
                # rebuilding literal slots just to measure a segment.
                if isinstance(part, (ast.List, ast.Tuple)) and not _starred_sequence(part):
                    width: int | None = len(part.elts)
                else:
                    width = self._sequence_expression_length(part)
                if width is None or width > sys.maxsize:
                    self._report_work_limit()
                    return None
                parts.append((self._child_ids(parent, read=True), range(width), count))
            return self._indexed_identity(parts, mutable=mutable)
        return self._new_container_identity(mutable_sequence=True) if mutable else None

    def _materialized_source(self, node: ast.Call) -> ast.expr:
        source = node.args[0]
        items = self._reversed_operand(source)
        if items is not None and not self._is_builtin_helper(node.func, "set"):
            # list/tuple(reversed(xs)) has the same positions as xs[::-1].
            return ast.Subscript(value=items, slice=ast.Slice(step=ast.Constant(-1)), ctx=ast.Load())
        return source

    def _resolve_builtin_container(self, node: ast.AST) -> dict[tuple[object, ...], str | None]:
        if isinstance(node, ast.Await):
            return self._resolve_builtin_container(node.value)
        if binding := self.comprehension_bindings.get(id(node)):
            return binding[2]
        if return_binding := self._function_return_binding(node):
            return return_binding[2]
        if (identity := self._slot_identity(node)) is not None:
            return self._argument_contents[identity][0]
        if isinstance(node, ast.Name):
            return self._lookup_container_alias(node.id)
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Call):
                _attributes, containers = self._constructor_call_instance_bindings(node.value)
                if (container := containers.get((node.attr,))) is not None:
                    return container
            attribute_key = self._attribute_alias_key(node)
            return self._lookup_attribute_container(attribute_key) if attribute_key is not None else {}
        if isinstance(node, ast.NamedExpr):
            return self._resolve_builtin_container(node.value)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            binding = self._comprehension_result_binding(node.generators, node.elt)
            return binding[2] if binding is not None else _UntrackedSequence()
        if isinstance(node, ast.DictComp):
            binding = self._dict_comprehension_binding(node)
            return binding[2] if binding is not None else {}
        if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)) or _starred_sequence(node):
            joined = self._concatenate_sequence_containers(
                self._builtin_sequence_part(part) for part in _sequence_operands(node)
            )
            if isinstance(node, (ast.List, ast.Tuple)) and not joined and not isinstance(joined, _UntrackedSequence):
                self._report_work_limit()  # An unknown spread has no reliable offsets.
            return joined
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            if not node.elts and not isinstance(node, ast.Set):
                return _UntrackedSequence()
            resolved: dict[tuple[object, ...], str | None] = {}
            for index, element in enumerate(node.elts):
                if self._container_full(resolved):
                    break
                item = (
                    self._unordered_element(index)
                    if isinstance(node, ast.Set)
                    else self._sequence_index_element(index, len(node.elts))
                )
                resolved[(item,)] = self._resolve_builtin(element)
                self._copy_container_entries(resolved, (item,), self._resolve_nested_aliases(element))
            return resolved
        if isinstance(node, ast.Dict) or (isinstance(node, ast.Call) and self._is_builtin_helper(node.func, "dict")):
            return self._literal_mapping(node, self._resolve_builtin, self._resolve_nested_aliases)
        if isinstance(node, ast.Call):
            if popitem_binding := self._mapping_popitem_binding(node):
                return popitem_binding[2]
            if (
                any(self._is_builtin_helper(node.func, name) for name in ("list", "set", "tuple"))
                and len(node.args) <= 1
                and not node.keywords
            ):
                if not node.args:
                    return _UntrackedSequence()
                if (
                    not self._is_builtin_helper(node.func, "set")
                    and (size := self._primitive_iterable_length(node.args[0])) is not None
                ):
                    return _UntrackedSequence(size)
                elements = self._literal_iterable_elements(node.args[0])
                if elements is not None and not isinstance(node.args[0], ast.Dict):
                    return self._sequence_binding([self._binding_from_expression(element) for element in elements])[2]
                return self._resolve_builtin_container(self._materialized_source(node))
        if isinstance(node, ast.Subscript):
            if (updated := self._live_child(node, self.container_alias_scopes[0])) is not None:
                return updated
            if isinstance(node.slice, ast.Slice):
                return self._slice_sequence_container(
                    self._resolve_builtin_container(node.value),
                    node.slice,
                )
            key_resolved, key = self._constant_container_key(node.slice)
            if not key_resolved:
                return {}
            container = self._resolve_builtin_container(node.value)
            _, nested = self._container_children(container, key, sequence_only=False)
            return self._merge_container_aliases(*nested)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            for sequence_node, count_node in ((node.left, node.right), (node.right, node.left)):
                count_resolved, count = self._constant_container_key(count_node)
                if count_resolved and isinstance(count, int):
                    sequence = self._resolve_builtin_container(sequence_node)
                    if sequence or isinstance(sequence, _UntrackedSequence):
                        return self._repeat_sequence_container(sequence, count)
        if isinstance(node, ast.IfExp):
            truth = self._constant_truth(node.test)
            if truth is not None:
                arm = node.body if truth else node.orelse
                entries = self._resolve_builtin_container(arm)
                if (
                    node.test in self._sequence_conditions
                    and self._sequence_container_length(entries) is None
                    and self._container_expression_identity(arm) in self.mutable_sequence_identities
                ):
                    self._report_work_limit()
                return entries
            left = self._resolve_builtin_container(node.orelse)
            right = self._resolve_builtin_container(node.body)
            if self._needs_sequence_replay(left, right, node.orelse, node.body):
                return right if self._choose_sequence_branch(node.test) else left
            return self._merge_container_aliases(left, right)
        return {}

    def _resolve_function_container(
        self,
        node: ast.AST,
    ) -> dict[tuple[object, ...], tuple[tuple[str, int], ...]]:
        if return_binding := self._function_return_binding(node):
            return return_binding[3]
        if isinstance(node, ast.Await):
            return self._resolve_function_container(node.value)
        if (cached_functions := self.comprehension_function_containers.get(id(node))) is not None:
            return cached_functions
        if (identity := self._slot_identity(node)) is not None:
            return self._argument_contents[identity][1]
        if isinstance(node, ast.Name):
            return self._lookup_container_functions(node.id)
        if isinstance(node, ast.NamedExpr):
            return self._resolve_function_container(node.value)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            binding = self._comprehension_result_binding(node.generators, node.elt)
            return binding[3] if binding is not None else {}
        if isinstance(node, ast.DictComp):
            binding = self._dict_comprehension_binding(node)
            return binding[3] if binding is not None else {}
        if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)) or _starred_sequence(node):
            return self._concatenate_sequence_containers(
                (self._resolve_function_container(part), self._sequence_expression_length(part))
                for part in _sequence_operands(node)
            )
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            resolved: dict[tuple[object, ...], tuple[tuple[str, int], ...]] = {}
            for index, element in enumerate(node.elts):
                if self._container_full(resolved):
                    break
                item = (
                    self._unordered_element(index)
                    if isinstance(node, ast.Set)
                    else self._sequence_index_element(index, len(node.elts))
                )
                if summary := self._function_summary_for_node(element):
                    resolved[(item,)] = summary[2]
                self._copy_container_entries(resolved, (item,), self._resolve_function_container(element))
            return resolved
        if isinstance(node, ast.Dict) or (isinstance(node, ast.Call) and self._is_builtin_helper(node.func, "dict")):
            return self._literal_mapping(node, self._mapping_targets, self._resolve_function_container, functions=True)
        if isinstance(node, ast.Call):
            if popitem_binding := self._mapping_popitem_binding(node):
                return popitem_binding[3]
            if (
                any(self._is_builtin_helper(node.func, name) for name in ("list", "set", "tuple"))
                and len(node.args) == 1
                and not node.keywords
            ):
                elements = self._literal_iterable_elements(node.args[0])
                if elements is not None and not isinstance(node.args[0], ast.Dict):
                    return self._sequence_binding([self._binding_from_expression(element) for element in elements])[3]
                return self._resolve_function_container(self._materialized_source(node))
        if isinstance(node, ast.Subscript):
            if (updated := self._live_child(node, self.container_function_scopes[0])) is not None:
                return updated
            if isinstance(node.slice, ast.Slice):
                return self._slice_sequence_container(
                    self._resolve_function_container(node.value),
                    node.slice,
                )
            key_resolved, key = self._constant_container_key(node.slice)
            if not key_resolved:
                return {}
            container = self._resolve_function_container(node.value)
            _, nested = self._container_children(container, key, sequence_only=False)
            return self._merge_container_functions(*nested)
        if isinstance(node, ast.IfExp):
            truth = self._constant_truth(node.test)
            if truth is True:
                return self._resolve_function_container(node.body)
            if truth is False:
                return self._resolve_function_container(node.orelse)
            left = self._resolve_function_container(node.orelse)
            right = self._resolve_function_container(node.body)
            return left if left is right else self._retain_derived_entries({**left, **right})
        return {}

    @staticmethod
    def _attribute_alias_key(node: ast.AST) -> tuple[str, ...] | None:
        if isinstance(node, ast.Name):
            return (node.id,)
        if isinstance(node, ast.Attribute):
            parent = _DangerousBuiltinCallVisitor._attribute_alias_key(node.value)
            return (*parent, node.attr) if parent is not None else None
        if isinstance(node, ast.Call):
            return _DangerousBuiltinCallVisitor._attribute_alias_key(node.func)
        return None

    def _container_target_path(self, node: ast.Subscript) -> tuple[str, tuple[object, ...]] | None:
        path: list[object] = []
        current: ast.AST = node
        while isinstance(current, ast.Subscript):
            key_resolved, key = self._constant_container_key(current.slice)
            if not key_resolved:
                return None
            path.append(key)
            current = current.value
        if not isinstance(current, ast.Name):
            return None
        return current.id, tuple(reversed(path))

    def _lookup_attribute_alias(self, node: ast.Attribute) -> tuple[bool, str | None]:
        key = self._attribute_alias_key(node)
        if key is None:
            return False, None
        for index in self._visible_scope_indexes(key[0], attributes=True):
            aliases = self.attribute_alias_scopes[index]
            if key in aliases:
                return True, aliases[key]
        return False, None

    def _resolve_attribute_aliases(self, node: ast.AST) -> dict[tuple[str, ...], str | None]:
        if (return_binding := self._function_return_binding(node)) and return_binding[5]:
            return dict(return_binding[5])
        if isinstance(node, ast.Await):
            return self._resolve_attribute_aliases(node.value)
        if isinstance(node, ast.Call):
            attributes, _containers = self._constructor_call_instance_bindings(node)
            if attributes:
                return attributes
        if key := self._attribute_alias_key(node):
            for scope in self._visible_scope_indexes(key[0], attributes=True):
                if aliases := self._field_aliases(key, scope):
                    return aliases
        return {}

    def _field_aliases(self, owner: tuple[str, ...], scope: int) -> dict[tuple[str, ...], str | None]:
        return {
            key[len(owner) :]: builtin
            for key, builtin in self.attribute_alias_scopes[scope].items()
            if len(key) > len(owner) and key[: len(owner)] == owner
        }

    def _known_receiver(self, owner: ast.expr) -> bool:
        instance = isinstance(owner, ast.Name) and (
            self._lookup_container_identity(owner.id) in self._instance_identities or self._plain_instance(owner)
        )
        return instance or self._is_class_name(owner)

    def _guard_escaped_dictionary(self, node: ast.AST) -> None:
        owner = self._attribute_dictionary_owner(node)
        if owner is not None and not self._known_receiver(owner):
            self._invalidate_namespace_descriptor(None)

    def _attribute_dictionary_owner(self, target: ast.AST) -> ast.expr | None:
        match target:
            case ast.Attribute(value=owner, attr="__dict__"):
                return owner
            case ast.Call(func=func, args=[owner], keywords=[]) if self._is_builtin_helper(func, "vars"):
                return owner
        return None

    def _is_module_namespace(self, node: ast.AST) -> bool:
        if isinstance(node, (ast.Subscript, ast.NamedExpr)):
            slot = self._evaluated_callables[-1].get(node)
            return slot is not None and slot.namespace
        if isinstance(node, ast.Name):
            marker = self._operator_helper_marker_prefix(node.id) + "globals()"
            for index in self._visible_scope_indexes(node.id):
                aliases = self.builtins_module_aliases[index]
                return marker in aliases or node.id in aliases
            return node.id in _BUILTINS_MODULE_NAMES
        if isinstance(node, ast.Attribute) and node.attr == "__dict__":
            return self._is_builtins_module(node.value)
        if not isinstance(node, ast.Call) or node.keywords or not isinstance(node.func, (ast.Name, ast.Attribute)):
            return False
        if node.args:
            return (
                len(node.args) == 1
                and self._is_builtins_module(node.args[0])
                and self._is_builtin_helper(node.func, "vars")
            )
        helper = self._resolve_builtin_helper(node.func)
        return helper == "globals" or (self.scope_kinds[-1] == "module" and helper in {"locals", "vars"})

    def _module_callee(self, owner: ast.AST, key: object) -> _FunctionAliasSummary | None:
        if not isinstance(key, str) or not (summary := self.function_summary_scopes[0].get(key)):
            return None
        if self._resolve_operator_helper(owner) != "globals()":
            return None
        # A copied dictionary or escaped accessor may have replaced the
        # function. Replaying it could erase scalar or in-place mutations.
        if owner is not self._plain_namespace_owner:
            self._mark_incomplete(_UNRESOLVED_PROPERTY_REASON)
            return None
        return summary

    def _runtime_namespace_binding(self, node: ast.Subscript) -> str | None:
        if not self._is_module_namespace(node.value):
            return None
        target_name = self._constant_string(node.slice)
        if target_name is not None and self._resolve_operator_helper(node.value) == "globals()":
            return self.alias_scopes[0].get(target_name)
        return None

    def _is_runtime_namespace(self, node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Call)
            and any(self._is_builtin_helper(node.func, name) for name in ("globals", "locals"))
            and not node.args
            and not node.keywords
        )

    def _is_builtins_namespace(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Await):
            return self._is_builtins_namespace(node.value)
        if return_binding := self._function_return_binding(node):
            return return_binding[1]
        if isinstance(node, ast.NamedExpr):
            return self._is_builtins_namespace(node.value)
        if isinstance(node, ast.IfExp):
            truth = self._constant_truth(node.test)
            if truth is True:
                return self._is_builtins_namespace(node.body)
            if truth is False:
                return self._is_builtins_namespace(node.orelse)
            return self._is_builtins_namespace(node.body) or self._is_builtins_namespace(node.orelse)
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.Or):
                for value in node.values:
                    if self._is_builtins_namespace(value):
                        return True
                    if self._known_truth(value) is True:
                        return False
                return False
            for value in node.values[:-1]:
                if self._known_truth(value) is False:
                    return self._is_builtins_namespace(value)
            return self._is_builtins_namespace(node.values[-1])
        return (
            self._is_builtins_module(node)
            or (isinstance(node, ast.Attribute) and node.attr == "__dict__" and self._is_builtins_module(node.value))
            or (
                isinstance(node, ast.Call)
                and self._is_builtin_helper(node.func, "vars")
                and len(node.args) == 1
                and self._is_builtins_module(node.args[0])
            )
            or (
                isinstance(node, ast.Call)
                and len(node.args) >= 2
                and self._is_builtin_helper(node.func, "getattr")
                and self._is_builtins_module(node.args[0])
                and "__dict__" in self._constant_strings(node.args[1])
            )
        )

    def _reserve_string_product(self, prefixes: set[str], parts: set[str]) -> bool:
        """Charge output before copying strings into products or alias markers."""
        if not self.work.package_nodes or not prefixes or not parts:
            return True
        if len(prefixes) * len(parts) <= self._MAX_CONSTANT_STRING_CANDIDATES:
            chars = len(parts) * sum(map(len, prefixes)) + len(prefixes) * sum(map(len, parts))
            # Name lookups may copy the same marker into many argument snapshots.
            if chars <= min(4096, self.work.package_chars_remaining):
                self.work.package_chars_remaining -= chars
                return True
        if self.limits is not None:
            self.limits.add("torch_package_string_limit")
        return False

    def _constant_strings(self, node: ast.AST) -> set[str]:
        saved = self._evaluated_callables[-1].get(node)
        if saved is not None and saved.strings is not None:
            return saved.strings
        if isinstance(node, ast.Await):
            return self._constant_strings(node.value)
        if return_binding := self._function_return_binding(node):
            return set(return_binding[4])
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return {node.value}
        if isinstance(node, ast.Name):
            return self._lookup_constant_strings(node.id)
        if isinstance(node, ast.JoinedStr) or (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)):
            candidates = {""}
            for value in node.values if isinstance(node, ast.JoinedStr) else _add_operands(node):
                if isinstance(node, ast.BinOp):
                    parts = self._constant_strings(value)
                elif isinstance(value, ast.Constant) and isinstance(value.value, str):
                    parts = {value.value}
                elif isinstance(value, ast.FormattedValue) and value.conversion == -1 and value.format_spec is None:
                    parts = self._constant_strings(value.value)
                else:
                    return set()
                if not self._reserve_string_product(candidates, parts):
                    return set()
                candidates = {prefix + part for prefix in candidates for part in parts}
                if not candidates or len(candidates) > self._MAX_CONSTANT_STRING_CANDIDATES:
                    return set(sorted(candidates)[: self._MAX_CONSTANT_STRING_CANDIDATES])
            return candidates
        if isinstance(node, ast.IfExp):
            truth = self._constant_truth(node.test)
            if truth is True:
                return self._constant_strings(node.body)
            if truth is False:
                return self._constant_strings(node.orelse)
            return {
                *self._constant_strings(node.body),
                *self._constant_strings(node.orelse),
            }
        return set()

    def _constant_string(self, node: ast.AST) -> str | None:
        candidates = self._constant_strings(node)
        return next(iter(candidates)) if len(candidates) == 1 else None

    def _dangerous_constant_string(self, node: ast.AST) -> str | None:
        candidates = self._constant_strings(node)
        return next((name for name in self.dangerous_builtins if name in candidates), None)

    def _container_accessor_call(
        self,
        node: ast.Call,
    ) -> tuple[ast.AST, ast.AST, str, ast.AST | None] | None:
        if not isinstance(node.func, ast.Attribute) or node.keywords:
            return None
        method = node.func.attr
        if method not in {"get", "__getitem__", "pop", "setdefault"}:
            return None

        owner = node.func.value
        arguments = list(node.args)
        unbound_owner = next(
            (name for name in ("dict", "list", "tuple") if self._is_builtin_helper(owner, name)),
            None,
        )
        allowed_unbound_methods = {
            "dict": {"get", "__getitem__", "pop", "setdefault"},
            "list": {"__getitem__", "pop"},
            "tuple": {"__getitem__"},
        }
        if unbound_owner is not None:
            if method not in allowed_unbound_methods[unbound_owner]:
                return None
            if not arguments:
                return None
            container_node = arguments.pop(0)
        else:
            container_node = owner
        if not arguments:
            if method != "pop" or (unbound_owner is not None and unbound_owner != "list"):
                return None
            if unbound_owner is None:
                container = self._resolve_builtin_container(container_node)
                if not any(
                    path
                    and isinstance(path[0], tuple)
                    and len(path[0]) == 3
                    and path[0][0] == self._SEQUENCE_INDEX_MARKER
                    for path in container
                ):
                    return None
            key_node: ast.AST = ast.Constant(value=-1)
        else:
            key_node = arguments[0]
        default_node = arguments[1] if method in {"get", "setdefault"} and len(arguments) >= 2 else None
        return container_node, key_node, method, default_node

    def _mapping_popitem_binding(self, node: ast.Call) -> _BuiltinAliasBinding | None:
        if not isinstance(node.func, ast.Attribute) or node.func.attr != "popitem" or node.keywords:
            return None
        owner = node.func.value
        if self._is_builtin_helper(owner, "dict"):
            if len(node.args) != 1:
                return None
            container_node = node.args[0]
        else:
            if node.args:
                return None
            container_node = owner
        container = self._resolve_builtin_container(container_node)
        function_container = self._resolve_function_container(container_node)
        item = self._last_mapping_item(
            container, function_container, self._container_expression_identity(container_node)
        )
        return item[1].returned_sequence if item else None

    def _last_mapping_item(
        self, container: _ContainerAliases, functions: _ContainerFunctions, identity: int | None
    ) -> tuple[object, _CallBindings] | None:
        # Root slots keep insertion order; nested paths can be appended by
        # writes, and the sparse function map has no independent key order.
        if self._container_full(container) or not self._reserve_index_work(len(container) + len(functions)):
            return None
        if not self.work.sequence_entries or any(path and (path[0],) not in container for path in functions):
            self._report_work_limit()
            return None
        root = next((path for path in reversed(container) if len(path) == 1), None)
        if root is None:
            return None
        key = root[0]
        value = self._container_child_binding(container, functions, key)
        if value is None:
            return None
        child = self._child_ids(identity, read=True).get(key)
        pair = None
        if child is not None:
            pair = self._new_container_identity()
            self._literal_children[pair] = {1: child, -1: child}
        strings = {key} if isinstance(key, str) else set()
        key_binding: _BuiltinAliasBinding = (None, False, {}, {}, strings, {}, None, None, ())
        slots = self._sequence_binding([key_binding, self._live_list_binding(value, child)])
        return key, _CallBindings({}, return_identity=pair, returned_sequence=slots)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if isinstance(node.ctx, ast.Load) and self._is_class_name(node.value):
            hook = ast.Attribute(value=node.value, attr="__class_getitem__", ctx=ast.Load())
            if summary := self._function_summary_for_node(hook):
                # Select the class before the index can rebind its name.
                call = ast.Call(func=hook, args=[node.slice], keywords=[], lineno=0)
                self._call_arguments(call)
                self._analyze_function_call(call, summary=summary)
                return
        if isinstance(node.value, (ast.List, ast.Tuple)) and not _starred_sequence(node.value):
            _, key = self._constant_container_key(node.slice)
            if isinstance(key, int) and -len(node.value.elts) <= key < len(node.value.elts):
                if self.peer_uses:
                    self.peer_uses.slot(node.value.elts[key]).copies.add(self.peer_uses.slot(node))
                self._literal_slot(node, node.value.elts, key)
                return
        self.visit(node.value)
        if isinstance(node.ctx, ast.Load) and not isinstance(node.slice, ast.Constant):
            self._snapshot_literal_entry(node.value)
        self.visit(node.slice)
        if not isinstance(node.ctx, ast.Load):
            return
        if self._is_module_namespace(node.value):
            self._guard_namespace_lookup(node.slice)
        if self.peer_uses:
            self._peer_lookup(node, node.value, node.slice)
        if isinstance(node.slice, ast.Slice):
            self._snapshot_container_copy(node)
        elif isinstance(node.value, ast.Name):
            # Later operands can change the list or dict after this read.
            slots = self._evaluated_callables[-1]
            slots.pop(node, None)
            if self._lookup_container_identity(node.value.id) is not None:
                slots[node] = _EvaluatedCallable(self._resolve_builtin(node), self._function_summary_for_node(node))

    def _snapshot_container_copy(self, node: ast.expr) -> None:
        # Save implicit copies like copy(): later expressions can change the source.
        identity = self._container_expression_identity(node)
        if identity is None and isinstance(node, ast.Tuple):
            identity = self._new_container_identity()
        if (
            identity is not None
            and (
                isinstance(node, (ast.Subscript, ast.Tuple))
                or identity in self.mutable_sequence_identities
                or identity in self.mutable_mapping_identities
            )
            and self._reserve_index_work(1)
        ):
            self._evaluated_calls[-1][node] = _CallBindings(
                {}, return_identity=identity, returned_sequence=self._binding_from_expression(node), shallow_copy=True
            )

    def _snapshot_literal_entry(self, node: ast.expr, *, packed: bool = False) -> None:
        # Save references using the same live contents as call arguments.
        # Later entries may rebind the name or mutate the original object.
        entry = node.target if isinstance(node, ast.NamedExpr) else node
        if packed and self._is_module_namespace(entry):
            # A packed namespace can escape through *args and **kwargs.
            self._invalidate_namespace_descriptor(None)
        if isinstance(entry, ast.Name) or (
            isinstance(entry, (ast.Subscript, ast.Attribute))
            and isinstance(entry.value, (ast.Name, ast.Attribute, ast.Subscript))
            and not (isinstance(entry, ast.Subscript) and isinstance(entry.slice, ast.Slice))
        ):
            identity = self._container_expression_identity(entry)
            if identity is not None and self._slot_identity(node) is None and self._reserve_index_work(1):
                self._argument_contents[identity] = (
                    self._resolve_builtin_container(entry),
                    self._resolve_function_container(entry),
                )
                self._evaluated_callables[-1][node] = _EvaluatedCallable(
                    self._resolve_builtin(entry), self._function_summary_for_node(entry), identity
                )
        elif (
            _starred_sequence(node)
            or (
                isinstance(node, ast.Call)
                and (self._is_builtin_helper(node.func, "list") or self._is_builtin_helper(node.func, "dict"))
            )
            or (isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mult)))
        ):
            self._snapshot_container_copy(node)

    def _literal_slot(self, node: ast.Subscript, elements: list[ast.expr], index: int) -> str | None:
        # Calls may request a binding before the normal AST visit. Evaluate
        # each element once, keeping the selected value before later writes.
        slots = self._evaluated_callables[-1]
        if node not in slots:
            selected = elements[index]
            for element in elements:
                if element is not selected:
                    self.visit(element)
                    continue
                if isinstance(element, (ast.Name, ast.IfExp)) or self._property_summary(element) is not None:
                    self._visit_argument_slot(element)
                    slots[node] = slots[element]
                else:
                    builtin = self._resolve_builtin(element)
                    self.visit(element)
                    self._snapshot_literal_entry(element)
                    slots[node] = _EvaluatedCallable(builtin, self._function_summary_for_node(element))
                if self.peer_uses and isinstance(element, ast.Name):
                    helper = self._resolve_builtin_helper(element)
                    if helper and helper in PEER_HELPERS:
                        self.peer_uses.helpers.add((self.peer_uses.slot(node), PEER_HELPERS[helper]))
                if self._resolve_operator_helper(element) == "globals()":
                    if not isinstance(element, ast.Name) or f"<namespace:{element.id}>" in self.defined_names[0]:
                        self._selected_namespace = True
                        slots[node] = slots[node]._replace(namespace=True)
                    else:
                        self._invalidate_namespace_descriptor(None)
            self.visit(node.slice)
        return slots[node].builtin

    def _resolve_builtin(self, node: ast.AST) -> str | None:
        if (selected := self._evaluated_callables[-1].get(node)) is not None:
            return selected.builtin
        if isinstance(node, ast.Name):
            return self._lookup_alias(node.id)
        if isinstance(node, ast.Await):
            return self._resolve_builtin(node.value)
        if isinstance(node, ast.NamedExpr):
            return self._resolve_builtin(node.value)
        if isinstance(node, ast.IfExp):
            truth = self._constant_truth(node.test)
            if truth is True:
                return self._resolve_builtin(node.body)
            if truth is False:
                return self._resolve_builtin(node.orelse)
            return self._resolve_builtin(node.body) or self._resolve_builtin(node.orelse)
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.Or):
                for value in node.values:
                    if builtin := self._resolve_builtin(value):
                        return builtin
                    if self._known_truth(value) is True:
                        return None
                return None
            for value in node.values[:-1]:
                if self._known_truth(value) is False:
                    return None
            return self._resolve_builtin(node.values[-1])
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Call):
                attributes, _containers = self._constructor_call_instance_bindings(node.value)
                if (node.attr,) in attributes:
                    return attributes[(node.attr,)]
            if (getter := self._property_summary(node)) and getter[1] and getter[1][0]:
                return getter[1][0]
            alias_found, alias = self._lookup_attribute_alias(node)
            if alias_found:
                return alias
            if node.attr in self.dangerous_builtins and self._is_builtins_namespace(node.value):
                return node.attr
            if node.attr == "__call__":
                return self._resolve_builtin(node.value)
        if isinstance(node, ast.Subscript):
            if runtime_binding := self._runtime_namespace_binding(node):
                return runtime_binding
            if self._is_builtins_namespace(node.value):
                return self._dangerous_constant_string(node.slice)
            key_resolved, key = self._constant_container_key(node.slice)
            if key_resolved:
                if (
                    isinstance(node.value, (ast.List, ast.Tuple))
                    and not _starred_sequence(node.value)
                    and isinstance(key, int)
                    and -len(node.value.elts) <= key < len(node.value.elts)
                ):
                    return self._literal_slot(node, node.value.elts, key)
                if isinstance(node.value, ast.BinOp) and isinstance(node.value.op, ast.Mult) and isinstance(key, int):
                    for sequence_node, count_node in (
                        (node.value.left, node.value.right),
                        (node.value.right, node.value.left),
                    ):
                        count_resolved, count = self._constant_container_key(count_node)
                        sequence = self._resolve_builtin_container(sequence_node)
                        length = self._sequence_expression_length(sequence_node, sequence)
                        if not count_resolved or not isinstance(count, int) or length is None or count <= 0:
                            continue
                        repeated_length = length * count
                        repeated_index = key if key >= 0 else repeated_length + key
                        if not 0 <= repeated_index < repeated_length:
                            continue
                        prefixes = self._container_access_prefixes(sequence, (repeated_index % length,))
                        return next(
                            (builtin for prefix in prefixes if (builtin := sequence.get(prefix)) is not None),
                            None,
                        )
                container = self._resolve_builtin_container(node.value)
                prefixes = self._container_access_prefixes(container, (key,))
                return next(
                    (builtin for prefix in prefixes if (builtin := container.get(prefix)) is not None),
                    None,
                )
        if isinstance(node, ast.Call):
            if (return_binding := self._function_return_binding(node)) and return_binding[0] is not None:
                return return_binding[0]
            if len(node.args) == 2 and not node.keywords and self._resolve_operator_helper(node.func) == "getitem":
                key_resolved, key = self._constant_container_key(node.args[1])
                if key_resolved:
                    container = self._resolve_builtin_container(node.args[0])
                    prefixes = self._container_access_prefixes(container, (key,))
                    return next(
                        (builtin for prefix in prefixes if (builtin := container.get(prefix)) is not None),
                        None,
                    )
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "__next__"
                and not node.args
                and not node.keywords
            ):
                return next(
                    (
                        binding[0]
                        for binding in self._iterator_element_bindings(node.func.value)
                        if binding[0] is not None
                    ),
                    None,
                )
            if len(node.args) == 1 and not node.keywords and self._is_builtin_helper(node.func, "staticmethod"):
                return self._resolve_builtin(node.args[0])
            if (
                node.args
                and self._is_builtin_helper(node.func, "next")
                and isinstance(node.args[0], ast.Call)
                and len(node.args[0].args) == 1
                and not node.args[0].keywords
                and self._is_builtin_helper(node.args[0].func, "iter")
            ):
                source = node.args[0].args[0]
                elements = self._literal_iterable_elements(source)
                if elements is not None:
                    if elements:
                        return self._resolve_builtin(elements[0])
                    return self._resolve_builtin(node.args[1]) if len(node.args) >= 2 else None
                candidates = self._sequence_container_element_bindings(self._resolve_builtin_container(source))
                if candidates:
                    return candidates[0][0]
            if self._is_functools_partial(node.func) and node.args:
                return self._resolve_builtin(node.args[0])
            if node.args and self._is_builtin_helper(node.func, "next"):
                return next(
                    (binding[0] for binding in self._iterator_element_bindings(node.args[0]) if binding[0] is not None),
                    None,
                )
            if len(node.args) >= 2 and self._is_builtin_helper(node.func, "getattr"):
                names = self._constant_strings(node.args[1])
                if "__call__" in names:
                    return self._resolve_builtin(node.args[0])
                if self._is_builtins_namespace(node.args[0]):
                    return next((name for name in self.dangerous_builtins if name in names), None)
            if (
                node.args
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"get", "__getattribute__", "__getitem__", "pop"}
                and self._is_builtins_namespace(node.func.value)
            ):
                return self._dangerous_constant_string(node.args[0])
            if accessor := self._container_accessor_call(node):
                container_node, key_node, _method, default_node = accessor
                key_resolved, key = self._constant_container_key(key_node)
                if key_resolved:
                    container = self._resolve_builtin_container(container_node)
                    prefixes = self._container_access_prefixes(container, (key,))
                    if prefixes:
                        return next(
                            (builtin for prefix in prefixes if (builtin := container.get(prefix)) is not None),
                            None,
                        )
                    if default_node is not None:
                        return self._resolve_builtin(default_node)
            if (
                node.args
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "__getattribute__"
                and "__call__" in self._constant_strings(node.args[0])
            ):
                return self._resolve_builtin(node.func.value)
            if (
                len(node.args) >= 2
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "__getattribute__"
                and self._is_builtin_helper(node.func.value, "object")
            ):
                if "__call__" in self._constant_strings(node.args[1]):
                    return self._resolve_builtin(node.args[0])
                if not self._is_builtins_namespace(node.args[0]):
                    return None
                return self._dangerous_constant_string(node.args[1])
        return None

    def _has_callback(self, slots: _ContainerAliases) -> bool:
        return self._reserve_index_work(len(slots)) and not self.dangerous_builtins.isdisjoint(slots.values())

    def _property_builtins(self, summary: _FunctionAliasSummary) -> Iterator[str]:
        # An unbound property stored on an instance is just data. Only a
        # class attribute acquires the receiver that invokes its getter.
        if self._builtin_getters and self._reserve_index_work(len(summary[2])):
            for fid, bound in summary[2]:
                if bound and fid in self._builtin_getters:
                    yield self._builtin_getters[fid]

    def _returned_getters(self, value: ast.expr | None, *, invoked: bool) -> tuple[int | None, _MethodMap] | None:
        # Capture installed getters while the callee still owns their bindings.
        owner = value.func if isinstance(value, ast.Call) else value
        if not isinstance(owner, ast.Name) or not (self._is_class_name(owner) or self._is_tracked_instance(owner)):
            return None
        if not self._reserve_index_work(sum(map(len, self.attribute_function_names))):
            return None
        methods = self._resolve_attribute_function_summaries(owner)
        if (
            invoked
            and self.limits is not None
            and any(
                binding and binding[0] and any(fid.startswith("property:") for fid, _ in targets)
                for _, binding, targets in methods.values()
            )
        ):
            self.limits.add(_UNRESOLVED_PROPERTY_REASON)
        if self._builtin_getters and (fields := {k: m for k, m in methods.items() if any(self._property_builtins(m))}):
            return self._class_identity(owner) if value is owner else None, fields
        return None

    @staticmethod
    def _peer_property(field: str, is_class: bool) -> PeerFactory | PeerAttribute:
        # A returned class still needs construction before a field read.
        prop = PeerAttribute(field)
        return PeerFactory(prop) if is_class else prop

    def _factory_getters(self, value: ast.expr) -> tuple[PeerFactory, ...]:
        # A later descriptor assignment affects saved instances, but
        # replacing the class name does not change an existing object.
        if isinstance(value, ast.Name) and (
            saved := self.container_identity_scopes[-1].get(f"<constructor:{value.id}>")
        ):
            call, declaration = self._peer_instances[saved]
            if self._class_identity(call.func) == declaration:
                value = call
        if self._builtin_getters and (getters := self._returned_getters(value, invoked=False)):
            cls, fields = getters
            return tuple(
                PeerFactory(self._peer_property(path[0], cls is not None)) for path in fields if len(path) == 1
            )
        return ()

    def _peer_identity(
        self, source: _BuiltinAliasBinding | ast.expr | None, dangerous: frozenset[str]
    ) -> PeerBinding | None:
        if isinstance(source, ast.expr):
            builtin = self._resolve_builtin(source)
            namespace = self._is_builtins_namespace(source)
            helper = self._resolve_builtin_helper(source)
        elif source:
            builtin, namespace, helper = source[0], source[1], source[6]
        else:
            return None
        if builtin:
            return PeerRisk.CALLBACK
        return dangerous if namespace else PEER_HELPERS.get(helper or "")

    def _missing_export(
        self, summary: _FunctionAliasSummary, risky: bool, dangerous: frozenset[str]
    ) -> Callable[[str], PeerBinding | None] | None:
        # PEP 562 runs only on a missing attribute. Resolve simple name
        # dispatch against the final globals, retaining the function summary
        # for unproven branches. Never invoke code from the package.
        defined = self.defined_names[0]
        fn = self.function_nodes.get(summary[2][0][0]) if len(summary[2]) == 1 else None
        fallback = PeerRisk.CALLBACK if risky else self._peer_identity(summary[1], dangerous)
        keys: dict[str, PeerBinding | None] = {}
        if (
            isinstance(fn, ast.FunctionDef)
            and not fn.decorator_list
            and self._reserve_index_work(len(fn.body) + len(fn.args.args) + len(fn.args.posonlyargs))
        ):
            params = fn.args.posonlyargs + fn.args.args
            if (
                params
                and len(params) == 1 + len(fn.args.defaults)
                and not (fn.args.vararg or fn.args.kwarg or fn.args.kwonlyargs)
            ):
                defaults = {name: self._captured_defaults.get(value) for name, value in _parameter_defaults(fn.args)}
                key: str | None
                for stmt in fn.body:
                    match stmt:
                        case ast.If(
                            test=ast.Compare(
                                left=ast.Name(id=arg), ops=[ast.Eq()], comparators=[ast.Constant(value=str() as key)]
                            ),
                            body=[ast.Return(value=value)],
                            orelse=[],
                        ) if arg == params[0].arg:
                            pass
                        case ast.Return(value=value):
                            key = None
                        case ast.Raise():
                            fallback = None
                            break
                        case _:
                            break
                    if isinstance(value, ast.Name) and value.id == params[0].arg:
                        target = None  # The requested attribute name is a string.
                    elif isinstance(value, ast.Name) and value.id in defaults:
                        saved = defaults[value.id]
                        target = self._peer_identity(saved[0], dangerous) if saved else fallback
                    elif (
                        isinstance(value, ast.Attribute)
                        and isinstance(value.value, ast.Name)
                        and (value.value.id == params[0].arg or value.value.id in defaults)
                    ):
                        # A parameter can shadow a module alias in the hook's scope.
                        target = fallback
                    elif isinstance(value, ast.Name) or (
                        isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name)
                    ):
                        target = self._peer_identity(value, dangerous)
                        if target is None and risky and self._resolve_builtin_helper(value) not in _SCALAR_SHADOWS:
                            target = PeerRisk.CALLBACK
                    else:
                        break
                    if key is None:
                        fallback = target
                        break
                    keys.setdefault(key, target)
        if fallback or any(keys.values()):
            return lambda name: None if name in defined else keys.get(name, fallback)
        return None

    def _peer_defaults(self, fid: str, dangerous: frozenset[str]) -> Iterator[PeerAttribute]:
        if not (fn := self.function_nodes.get(fid)):
            return
        args = fn.args
        size = len(args.defaults)
        if not (size or args.kw_defaults) or not self._reserve_index_work(
            len(args.args) + len(args.posonlyargs) + len(args.kwonlyargs)
        ):
            return
        for i, (name, expr) in enumerate(_parameter_defaults(args)):
            saved = self._captured_defaults.get(expr)
            if saved and (value := self._peer_identity(saved[0], dangerous)):
                # Reading a default alone does not invoke it.
                if value is PeerRisk.CALLBACK:
                    value = PeerRisk.RETURNED
                field = "__defaults__" if i < size else "__kwdefaults__"
                for key in (str(i), str(i - size)) if i < size else (name,):
                    yield PeerAttribute(field, PeerAttribute(key, value))

    def peer_exports(self) -> Iterator[tuple[str, PeerExport]]:
        """Export only live bindings. A container can carry the same callback as a scalar."""
        dangerous = frozenset(self.dangerous_builtins)
        markers = self.builtins_module_aliases[0]
        if self.peer_uses:
            self.peer_uses.fallback = None
        for name, value in self.alias_scopes[0].items():
            if value in dangerous or self._has_callback(self.container_alias_scopes[0].get(name, {})):
                yield name, PeerRisk.CALLBACK
            if self.peer_uses and (summary := self.function_summary_scopes[0].get(name)):
                if name.startswith(self._ATTRIBUTE_FUNCTION_MARKER):
                    if any(self._property_builtins(summary)):
                        owner, _, field = name.removeprefix(self._ATTRIBUTE_FUNCTION_MARKER).partition("\0")
                        yield owner, self._peer_property(field, self._class_marker(owner) in markers)
                    continue
                self.peer_uses.namespaces.add(self.peer_uses.function_globals)
                yield name, self.peer_uses.function_globals
                if self._reserve_index_work(len(summary[2])):
                    for fid, _ in summary[2]:
                        for default in self._peer_defaults(fid, dangerous):
                            yield name, default
                        factories = self._peer_getters.get(fid)
                        if isinstance(factories, ast.expr):
                            factories = self._factory_getters(factories)
                        if factories and self._reserve_index_work(len(factories)):
                            for factory in factories:
                                yield name, factory
                returned = summary[1][0] if summary[1] else None
                if len(summary[2]) == 1 and (source := self._getter_globals.get(summary[2][0][0])):
                    returned = self.alias_scopes[0].get(source.id, source.id)
                risky = returned in dangerous or bool(summary[1] and self._has_callback(summary[1][2]))
                if name == "__getattr__":
                    self.peer_uses.fallback = self._missing_export(summary, risky, dangerous)
                if risky:
                    yield name, PeerFactory()
            if name in markers:
                yield name, dangerous
            prefix = self._builtin_helper_marker_prefix(name)
            for helper, risk in PEER_HELPERS.items():
                if prefix + helper in markers:
                    yield name, risk

    def _bind_name(
        self,
        name: str,
        builtin: str | None,
        *,
        builtins_module: bool = False,
        resolver_marker: str | None = None,
        container_aliases: dict[tuple[object, ...], str | None] | None = None,
        container_identity: int | None = None,
        constant_strings: set[str] | None = None,
        callback_invoker: str | None = None,
        builtin_helper: str | None = None,
        operator_helper: str | None = None,
        container_functions: dict[tuple[object, ...], tuple[tuple[str, int], ...]] | None = None,
        defined: bool = True,
        scope_index: int = -1,
    ) -> int:
        # Eager class bodies share module globals, including their write history.
        # Speculative definitions record exposures without altering live state.
        if (
            self.scope_kinds[scope_index] == "class"
            and name in self.global_name_scopes[scope_index]
            and not self._definition_scopes
        ):
            scope_index = 0
        if name in _PYTHON_BUILTIN_NAMES:
            self._shadowed_builtins.add(name)
        scope = scope_index % len(self.scope_kinds)
        classes = self._late_methods.get(scope)
        cell = self._nonlocal_names.get(scope, {}).get(name)
        global_write = name in self.global_name_scopes[scope] and bool(self._definition_scopes)
        if classes or cell is not None or global_write:
            # Removing a module shadow exposes the implicit builtin again.
            helper = name if not defined and (scope == 0 or global_write) else builtin_helper
            resolver: str | frozenset[str] | None = builtin or resolver_marker or callback_invoker or operator_helper
            if builtins_module:
                resolver = "builtins"
            elif helper in self.dangerous_builtins or helper in _BUILTIN_RESOLVERS:
                resolver = helper
            elif constant_strings:
                resolver = frozenset(self.dangerous_builtins & constant_strings) or resolver
            exposed = bool(resolver) or self._has_callback(container_aliases or {})
            if (cell is not None or global_write) and exposed:
                if global_write:
                    # Record intermediate writes, even if this method restores
                    # a harmless binding after calling another method.
                    self._definition_scopes[-1].exposed_globals.add(name)
                elif cell is not None and 0 < cell < scope:
                    self._changed_cells.setdefault(cell, set()).add(name)
                elif self.limits is not None:
                    self.limits.add(_UNRESOLVED_METHOD_REASON)
            if classes:
                writes = self._late_writes.setdefault(scope, {})
                previous = writes.get(name)
                uncertain = previous.uncertain_classes if previous else 0
                calls = self._unknown_calls
                # Branch merging unions markers, even if its last write was harmless.
                risk = f"<resolver:{name}>"
                markers = self.builtins_module_aliases[scope]
                # Operators and attribute reads can enter methods without
                # an explicit call that the visitor would otherwise record.
                if (
                    previous
                    and risk in markers
                    and (previous.calls != calls or name in self._protocol_reads or self._lazy_callback)
                ):
                    if resolver and resolver == previous.resolver:
                        calls = previous.calls
                    else:
                        # Final replay cannot observe the binding lost at this write.
                        uncertain = previous.classes
                if exposed:
                    if self.peer_uses and name in self._method_uses:
                        self.peer_uses.exposed_method = True
                    markers.add(risk)
                else:
                    markers.discard(risk)
                writes[name] = _LateWrite(len(classes), calls, uncertain, resolver)
        if (
            self.limits is not None
            and name in self._deferred_reads
            and self.scope_kinds[scope_index] == "module"
            and (builtin or builtins_module or (not defined and name in self.dangerous_builtins))
        ):
            self.limits.add(_UNRESOLVED_METHOD_REASON if name in self._protocol_reads else _UNRESOLVED_PROPERTY_REASON)
        self.alias_scopes[scope_index][name] = builtin
        self.container_alias_scopes[scope_index][name] = container_aliases if container_aliases is not None else {}
        self.container_function_scopes[scope_index][name] = container_functions or {}
        self.function_summary_scopes[scope_index][name] = None
        self.container_identity_scopes[scope_index][name] = container_identity
        self.container_identity_scopes[scope_index].pop(f"<rebound:{name}>", None)
        constructor = f"<constructor:{name}>"
        if constructor in self.container_identity_scopes[scope_index]:
            self.container_identity_scopes[scope_index][constructor] = None
        exception = f"<exception:{name}>"
        if exception in self.container_identity_scopes[scope_index]:
            self.container_identity_scopes[scope_index][exception] = None
        markers = self.builtins_module_aliases[scope_index]
        for marker in (
            self._FUNCTOOLS_MODULE_MARKER,
            self._FUNCTOOLS_PARTIAL_MARKER,
            self._OPERATOR_MODULE_MARKER,
            self._CLASS_MARKER,
            self._OPAQUE_CLASS_MARKER,
            self._GLOBAL_DELETE_MARKER,
        ):
            markers.discard(marker + name)
        constant_string_prefix = self._constant_string_marker_prefix(name)
        callback = self._callback_invoker_marker_prefix(name)
        helper = self._builtin_helper_marker_prefix(name)
        operator = self._operator_helper_marker_prefix(name)
        prefixes = (constant_string_prefix, callback, helper, operator)
        markers = {marker for marker in markers if not marker.startswith(prefixes)}
        self.builtins_module_aliases[scope_index] = markers
        if constant_strings and self._reserve_string_product({constant_string_prefix}, constant_strings):
            markers.update(constant_string_prefix + value for value in constant_strings)
        if resolver_marker:
            markers.add(resolver_marker + name)
        self.defined_names[scope_index].discard(f"<false:{name}>")
        if callback_invoker is not None:
            markers.add(callback + callback_invoker)
        for prefix, value in ((helper, builtin_helper), (operator, operator_helper)):
            if value and (value not in {"list", "tuple", "globals()"} or self._reserve_index_work(len(markers) + 1)):
                markers.add(prefix + value)
        # Namespace aliases merged from just one branch cannot prove a replacement.
        self.defined_names[scope_index].discard(f"<instance:{name}>")
        for token, active in (
            (f"<namespace:{name}>", builtins_module or operator_helper == "globals()"),
            (f"<scalar:{name}>", self.peer_uses and builtin_helper in _SCALAR_SHADOWS),
        ):
            if active:
                self.defined_names[scope_index].add(token)
            else:
                self.defined_names[scope_index].discard(token)
        attribute_aliases = self.attribute_alias_scopes[scope_index]
        for key in tuple(attribute_aliases):
            if key[0] == name:
                del attribute_aliases[key]
        for names, marker in (
            (self.attribute_container_names[scope_index], self._ATTRIBUTE_CONTAINER_MARKER),
            (self.attribute_function_names[scope_index], self._ATTRIBUTE_FUNCTION_MARKER),
        ):
            for _, field_name in self._attribute_paths(tuple(names), marker + name):
                if marker == self._ATTRIBUTE_FUNCTION_MARKER:
                    self._bind_name(field_name, None, defined=False, scope_index=scope_index)
                    self.alias_scopes[scope_index].pop(field_name, None)
                self.container_alias_scopes[scope_index].pop(field_name, None)
                self.container_identity_scopes[scope_index].pop(field_name, None)
                names.discard(field_name)
        if defined:
            self.defined_names[scope_index].add(name)
        else:
            self.defined_names[scope_index].discard(name)
        if builtins_module:
            self.builtins_module_aliases[scope_index].add(name)
        else:
            self.builtins_module_aliases[scope_index].discard(name)

        return scope_index

    def _bind_attribute_key(
        self,
        key: tuple[str, ...],
        builtin: str | None,
        *,
        container_aliases: dict[tuple[object, ...], str | None] | None = None,
        attribute_aliases: dict[tuple[str, ...], str | None] | None = None,
        function_summary: _FunctionAliasSummary | None = None,
        scope_index: int = -1,
    ) -> None:
        if key[-1] in {"property", "object"} and (
            (len(key) == 2 and self._is_builtins_module_name(key[0])) or key[-2:] == ("__self__", key[-1])
        ):
            self._uncertain_descriptors.add(key[-1])
        if len(key) == 2 and key[1] in {"getitem", "setitem"}:
            owner = ast.Name(id=key[0], ctx=ast.Load())
            if self._resolve_operator_helper(owner) == "operator":
                self._uncertain_descriptors.add(f"operator.{key[1]}")
        self.attribute_alias_scopes[scope_index][key] = builtin
        synthetic_name = self._attribute_container_name(key)
        self.container_alias_scopes[scope_index][synthetic_name] = (
            container_aliases if container_aliases is not None else {}
        )
        self.container_identity_scopes[scope_index].pop(synthetic_name, None)
        self.attribute_container_names[scope_index].add(synthetic_name)
        self.attribute_alias_scopes[scope_index].update(
            {(*key, *path): nested_builtin for path, nested_builtin in (attribute_aliases or {}).items()}
        )
        function_name = self._attribute_function_name(key)
        class_scope = next(self._visible_scope_indexes(key[0]), scope_index)
        if self._class_marker(key[0]) in self.builtins_module_aliases[class_scope]:
            if key[-1] in {"__getattribute__", "__bases__", "__class__"}:
                self._invalidate_class_properties(key[0], class_scope)
            if key[-1] in self._DESCRIPTOR_HOOKS:
                attr = self._attribute_function_name((key[0], "__get__"))
                if installed := self.function_summary_scopes[class_scope].get(attr):
                    self._invalidate_getters(installed)
            if function_summary and self._builtin_getters and self._reserve_index_work(len(function_summary[2])):
                effects, returned, targets = function_summary
                targets = tuple(
                    (fid, _BIND_ON_INSTANCE if fid in self._builtin_getters else offset) for fid, offset in targets
                )
                function_summary = effects, returned, targets
            previous = self.function_summary_scopes[class_scope].get(function_name)
            if previous and previous is not function_summary:
                # Instance names may still carry a copied method summary.
                self._invalidate_getters(previous)
                if not (function_summary or builtin or container_aliases) and any(
                    fid in self._replaced_properties for fid, _ in previous[2]
                ):
                    # New instances must also know that dispatch is unresolved.
                    function_summary = ([], None, previous[2])
        self.attribute_function_names[scope_index].add(function_name)
        self._bind_name(function_name, None, scope_index=scope_index)
        if function_summary is not None:
            self.function_summary_scopes[scope_index][function_name] = function_summary

    def _remove_name_binding(self, name: str, *, scope_index: int = -1) -> None:
        scope_index = self._bind_name(name, None, defined=False, scope_index=scope_index)
        self.alias_scopes[scope_index].pop(name, None)
        self.container_alias_scopes[scope_index].pop(name, None)
        self.container_identity_scopes[scope_index].pop(name, None)

    def _subscript_destination(self, node: ast.Subscript) -> ast.Subscript:
        # Select the receiver before the key can rebind it or replace a child.
        self.visit(node.value)
        owner = self._named_list(node.value, capture=True)
        self._visit_argument_key(node.slice)
        return ast.Subscript(value=owner, slice=node.slice, ctx=node.ctx)

    _DESCRIPTOR_HOOKS = ("__init__", "__new__", "__set_name__")
    _MUTABLE_METADATA = ("__defaults__", "__kwdefaults__", "__closure__")

    def _guard_peer_write(self, owner: ast.expr) -> None:
        # A peer may replace or remove a trusted shadow through an escaped
        # namespace. Per-module replay cannot see the new binding.
        if (
            self.peer_uses
            and owner is not self._readonly_peer
            and self.limits is not None
            and not (self._is_class_name(owner) or self._plain_instance(owner))
        ):
            self.limits.add(_UNRESOLVED_METHOD_REASON)

    def _written_attribute(
        self, target: ast.Attribute, helper: str | None = None, *, risky: bool = False
    ) -> tuple[str, ...] | None:
        owner = target.value
        if self._lazy_values and target.attr in {"__annotations__", "__annotate__"}:
            # Replacing the mapping or its producer suppresses the original thunk.
            key = self._lazy_key(owner, annotations=True)
            if key in self._lazy_values and self._snapshot_definition_write(0):
                self.defined_names[0].add(key)
        if target.attr in self._SPECIAL_METHODS and self._is_class_name(owner):
            self._uncertain_descriptors.add(target.attr)
        if target.attr == "__code__" or target.attr in self._MUTABLE_METADATA:
            function = owner.value if isinstance(owner, ast.Attribute) and owner.attr == "fget" else owner
            if isinstance(function, ast.Attribute) and function is not owner:
                self._written_attribute(function)
            if method := self._function_summary_for_node(function):
                if target.attr == "__closure__":
                    self._replaced_properties.update(dict.fromkeys(f"<cell:{fid}>" for fid, _ in method[2]))
                self._invalidate_getters(method)
                for fid, _ in method[2]:
                    if not fid.startswith(("property:", "wrapped_property:")):
                        # Aliases share the function object. Its return and write
                        # summaries cease to be reliable after a metadata edit.
                        self._replaced_properties[f"<metadata:{fid}>"] = None
                        self._mark_incomplete(_UNRESOLVED_PROPERTY_REASON)
                    if getattr(self.function_nodes.get(fid), "name", None) in self._DESCRIPTOR_HOOKS:
                        self._uncertain_descriptors.add("__get__")
                if self._forwards_lookup(method):
                    self._uncertain_descriptors.add("object")
            elif not isinstance(target.ctx, ast.Load) and self.limits is not None:
                # An indirect target may be an alias of any recorded function.
                self.limits.add(_UNRESOLVED_PROPERTY_REASON)
        if isinstance(owner, ast.Subscript) and self._is_module_namespace(owner.value):
            name = self._constant_string(owner.slice)
            if name and self._class_marker(name) in self.builtins_module_aliases[0]:
                self._invalidate_class_properties(name, 0, target.attr)
                return None
        if isinstance(target.ctx, ast.Del) and self._is_class_name(owner):
            # All instances can now see an inherited field in its place.
            self._replaced_properties[f".{target.attr}"] = None
        if not self._known_receiver(owner):
            if risky or (target.attr in self.dangerous_builtins and helper not in _SCALAR_SHADOWS):
                self._guard_peer_write(owner)
            # An unknown receiver can also be the current module. A later
            # definite global assignment clears the rebound marker.
            if not self._same_builtin(target.attr, helper):
                self._invalidate_module_binding(target.attr)
            # Any unresolved receiver can hide a class alias.
            member = "*" if target.attr in {"__getattribute__", "__bases__", "__class__"} else target.attr
            self._replaced_properties[f".{member}"] = None
            if target.attr == "__get__" or target.attr in self._DESCRIPTOR_HOOKS:
                self._uncertain_descriptors.add("__get__")
        return self._attribute_alias_key(target)

    def _write_property(self, target: ast.Attribute, binding: _BuiltinAliasBinding | None = None) -> bool:
        if not self._property_accessors or self._is_class_name(target.value):
            return False
        summary = self._function_summary_for_node(target, implicit_lookup=True)
        delete = isinstance(target.ctx, ast.Del)
        kind = "deleter" if delete else "setter"
        if not summary or len(summary[2]) != 1:
            return False
        if not (method := self._property_accessors.get(summary[2][0][0], {}).get(kind)):
            return False
        hook = ast.Attribute(value=target.value, attr="__delattr__" if delete else "__setattr__", ctx=ast.Load())
        if not (delete or binding) or self._function_summary_for_node(hook, implicit_lookup=True):
            self._guard_method_writes(method[2][0][0])
        else:
            # The receiver and (for a store) the RHS were already evaluated.
            call = ast.Call(func=target, args=[], keywords=[], lineno=0)
            self._evaluated_calls[-1][call] = _CallBindings({}, ([binding] if binding else [], {}))
            self._analyze_function_call(call, summary=method)
        return True

    def _unbind_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            if target.id in self.global_name_scopes[-1]:
                self._bind_name(
                    target.id,
                    target.id if target.id in self.dangerous_builtins else None,
                    defined=False,
                )
                self.builtins_module_aliases[-1].add(self._global_delete_marker(target.id))
            elif self.scope_kinds[-1] in {"class", "module"}:
                self._remove_name_binding(target.id)
            else:
                self._bind_name(target.id, None, defined=False)
        elif isinstance(target, ast.Attribute):
            self.visit(target.value)
            if self._write_property(target):
                return
            attribute_key = self._written_attribute(target)
            if attribute_key is not None:
                self._invalidate_instance_slots(target.value)
                self._bind_attribute_key(attribute_key, None)
        elif isinstance(target, ast.Subscript):
            target = self._subscript_destination(target)
            if isinstance(target.slice, ast.Slice):
                self._splice_sequence(target.value, target.slice)
                return
            if (
                not self._constant_container_key(target.slice)[0]
                and self._container_expression_identity(target.value) in self.mutable_sequence_identities
            ):
                self._report_work_limit()
                return
            pop = ast.Call(
                func=ast.Attribute(value=target.value, attr="pop", ctx=ast.Load()), args=[target.slice], keywords=[]
            )
            if self._is_module_namespace(target.value):
                self._bind_namespace_call(pop, was_namespace=True)
            else:
                self._bind_container_call(pop)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._unbind_target(element)

    def _bind_target(
        self,
        target: ast.AST,
        binding: _BuiltinAliasBinding | None,
        *,
        container_identity: int | None = None,
        operator_helper: str | None = None,
        function_summary: _FunctionAliasSummary | None = None,
        scope_index: int = -1,
        receiver_visited: bool = False,
    ) -> None:
        builtin, module, container_aliases, functions, strings, attributes, builtin_helper, invoker, callbacks = (
            binding or (None, False, {}, {}, set(), {}, None, None, ())
        )
        if function_summary is None and callbacks:
            function_summary = [], None, callbacks
        # Different owners may alias the same object. An implicit call
        # can observe a new field even if a later write restores it.
        if builtin and self._method_fields and isinstance(target, (ast.Attribute, ast.Subscript)):
            member = target.attr if isinstance(target, ast.Attribute) else self._constant_string(target.slice)
            if member in self._method_fields and target is not self._overwritten_field:
                self._possible_field_calls.add(builtin)
        if isinstance(target, ast.Subscript) and self._is_module_namespace(target.value):
            name = self._constant_string(target.slice)
            if name is not None and self._is_runtime_namespace(target.value):
                if self.scope_kinds[-1] == "class" and not self._definition_scopes:
                    scope_index = 0
                elif self.scope_kinds[-1] != "module":
                    self.global_name_scopes[scope_index].add(name)
                target = ast.Name(id=name, ctx=ast.Store())
            else:
                self._invalidate_namespace_descriptor(name)
        if isinstance(target, ast.Name):
            scope_index = self._bind_name(
                target.id,
                builtin,
                builtins_module=module,
                container_aliases=container_aliases,
                container_identity=container_identity,
                constant_strings=strings,
                callback_invoker=invoker,
                builtin_helper=builtin_helper,
                operator_helper=operator_helper,
                container_functions=functions,
                scope_index=scope_index,
            )
            self.attribute_alias_scopes[scope_index].update(
                {(target.id, *path): nested_builtin for path, nested_builtin in attributes.items()}
            )
            if function_summary is not None:
                self.function_summary_scopes[scope_index][target.id] = function_summary
        elif isinstance(target, ast.Attribute):
            if not receiver_visited:
                self.visit(target.value)
            if self._write_property(target, binding):
                return
            attribute_key = self._written_attribute(
                target, builtin_helper if not builtin else None, risky=bool(builtin)
            )
            if attribute_key is not None:
                if target.attr in {"list", "tuple"} and (
                    self._is_builtins_module(target.value)
                    or (isinstance(target.value, ast.Attribute) and target.value.attr == "__self__")
                ):
                    self._invalidate_namespace_descriptor(target.attr)
                if isinstance(target.value, ast.Name):
                    if self._is_class_name(target.value):
                        self._invalidate_class_properties(
                            target.value.id, next(self._visible_scope_indexes(target.value.id)), target.attr
                        )
                    elif target.attr in {"__dict__", "__class__"}:
                        self._invalidate_instance_slots(target.value)
                    self._replace_instance_slot(
                        target, container_identity, container_aliases, builtin, builtin_helper, function_summary
                    )
                self._bind_attribute_key(
                    attribute_key,
                    builtin,
                    container_aliases=container_aliases,
                    attribute_aliases=attributes,
                    function_summary=function_summary,
                    scope_index=scope_index,
                )
                self.container_identity_scopes[scope_index][self._attribute_container_name(attribute_key)] = (
                    container_identity
                )
        elif isinstance(target, ast.Subscript):
            receiver = self._named_list(target.value)
            if receiver is not target.value:
                target = ast.Subscript(value=receiver, slice=target.slice, ctx=target.ctx)
            attribute_key = None
            if owner := self._attribute_dictionary_owner(target.value):
                name = self._constant_string(target.slice)
                if name is None:
                    self._invalidate_namespace_descriptor(None)
                else:
                    # An unresolved dictionary receiver can be the current module.
                    field = ast.Attribute(value=owner, attr=name, ctx=target.ctx)
                    attribute_key = self._written_attribute(field, builtin_helper if not builtin else None)
            if attribute_key is not None:
                self.attribute_alias_scopes[scope_index][attribute_key] = builtin
            elif (target_path := self._container_target_path(target)) is not None:
                container_name, raw_prefix = target_path
                container = self._lookup_container_alias(container_name)
                function_container = self._lookup_container_functions(container_name)
                child = container_identity
                container_identity = self._lookup_container_identity(container_name)
                prefixes = self._container_access_prefixes(container, raw_prefix)
                if not prefixes and isinstance(key := raw_prefix[0], int):
                    length = self._sequence_container_length(container) or self._sequence_container_length(
                        function_container
                    )
                    if length and -length <= key < length:
                        prefixes = ((self._sequence_index_element(key % length, length), *raw_prefix[1:]),)
                prefixes = prefixes or (raw_prefix,)
                container = {
                    path: value
                    for path, value in container.items()
                    if not any(len(path) > len(prefix) and path[: len(prefix)] == prefix for prefix in prefixes)
                }
                for prefix in prefixes:
                    container[prefix] = builtin
                    self._copy_container_entries(container, prefix, self._nested_aliases(container_aliases))
                function_prefixes = self._container_access_prefixes(function_container, raw_prefix) or prefixes
                function_container = {
                    path: functions
                    for path, functions in function_container.items()
                    if not any(path[: len(prefix)] == prefix for prefix in function_prefixes)
                }
                for prefix in function_prefixes:
                    if function_summary is not None:
                        function_container[prefix] = function_summary[2]
                    self._copy_container_entries(function_container, prefix, functions)
                if container_identity is not None:
                    replacement = None
                    if len(prefixes) == len(raw_prefix) == 1:
                        key = prefixes[0][0]
                        replacement = {key: child}
                        if isinstance(key, tuple) and len(key) == 3 and key[0] == self._SEQUENCE_INDEX_MARKER:
                            replacement = {key[1]: child, key[1] - key[2]: child}
                    self._replace_container_identity_contents(
                        container_identity,
                        container,
                        function_container,
                        replacement=replacement,
                        known_slots=bool(builtin_helper),
                    )
                else:
                    for index in self._visible_scope_indexes(container_name):
                        self.container_alias_scopes[index][container_name] = self._retain_derived_entries(container)
                        self.container_function_scopes[index][container_name] = self._retain_derived_entries(
                            function_container
                        )
                        break
            elif isinstance(target.value, ast.Name):
                parent = self._lookup_container_identity(target.value.id)
                if parent in self.mutable_sequence_identities:
                    self._report_work_limit()
                if parent in self.mutable_mapping_identities:
                    self._invalidate_mapping(parent)
                elif parent in self._literal_children and self._track_nested_write(parent):
                    self.container_identity_scopes[0][f"<children:{parent}>"] = None
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._bind_target(element, None, scope_index=scope_index)

    def _container_children(
        self,
        container: dict[tuple[object, ...], _ContainerValue],
        key: object,
        sequence_only: bool,
    ) -> tuple[list[_ContainerValue], list[dict[tuple[object, ...], _ContainerValue]]]:
        """Collect direct values and one child mapping per matching prefix, including leaves."""
        values = []
        nested = []
        index = self._path_index(container)
        for element in sorted(self._matching_roots(index, key), key=repr):
            if sequence_only and not (
                isinstance(element, tuple) and len(element) == 3 and element[0] == self._SEQUENCE_INDEX_MARKER
            ):
                continue
            if (element,) in container:
                values.append(container[(element,)])
            # These values came from this exact container, including user-defined function targets.
            nested.append(cast("dict[_ArgumentPath, _ContainerValue]", index.children.get(element, {})))
        # Multiple possible branch lengths require merging these projections.
        if len(nested) > 1 and not self._reserve_index_work(sum(map(len, nested))):
            return values, [{}]
        return values, nested

    def _container_child_binding(
        self,
        container: dict[tuple[object, ...], str | None],
        function_container: dict[tuple[object, ...], tuple[tuple[str, int], ...]],
        key: object,
        *,
        sequence_only: bool = False,
    ) -> _BuiltinAliasBinding | None:
        aliases, nested = self._container_children(container, key, sequence_only)
        functions, nested_functions = self._container_children(function_container, key, sequence_only)
        if not nested and not nested_functions:
            return None
        return (
            next((builtin for builtin in aliases if builtin is not None), None),
            False,
            self._merge_container_aliases(*nested),
            self._merge_container_functions(*nested_functions),
            set(),
            {},
            None,
            None,
            tuple(sorted({function for group in functions for function in group})),
        )

    def _bind_destructured_target_from_container(
        self,
        target: ast.Tuple | ast.List,
        container: dict[tuple[object, ...], str | None],
        function_container: dict[tuple[object, ...], tuple[tuple[str, int], ...]] | None = None,
        *,
        scope_index: int = -1,
        identity: int | None = None,
    ) -> None:
        starred_index = next((i for i, item in enumerate(target.elts) if isinstance(item, ast.Starred)), None)
        children = self._child_ids(identity, read=True)
        if starred_index is not None:
            sequence = self._sequence_slots(container, function_container)
            if sequence.length is None or sequence.length > sys.maxsize:
                self._report_work_limit()
                for element in target.elts:
                    self._bind_target(
                        element.value if isinstance(element, ast.Starred) else element, None, scope_index=scope_index
                    )
                return
            end = max(starred_index, sequence.length - (len(target.elts) - starred_index - 1))
            for index, element in enumerate(target.elts):
                if isinstance(element, ast.Starred):
                    middle = _SequenceSlots(
                        end - starred_index,
                        {i - starred_index: value for i, value in sequence.slots.items() if starred_index <= i < end},
                    )
                    remainder = self._slot_binding(middle)
                    self._bind_target(
                        element.value,
                        self._sequence_contents(
                            self._retain_derived_entries(remainder[2]), self._retain_derived_entries(remainder[3])
                        ),
                        container_identity=self._indexed_identity(
                            [(children, range(starred_index, end), 1)], mutable=True
                        ),
                        scope_index=scope_index,
                    )
                    continue
                position = index if index < starred_index else end + index - starred_index - 1
                self._apply_binding_to_target(
                    element, sequence.slots.get(position), scope_index=scope_index, identity=children.get(position)
                )
            return
        for index, element in enumerate(target.elts):
            binding = self._container_child_binding(container, function_container or {}, index, sequence_only=True)
            self._apply_binding_to_target(element, binding, scope_index=scope_index, identity=children.get(index))

    def _live_list_binding(self, binding: _BuiltinAliasBinding, identity: int | None) -> _BuiltinAliasBinding:
        if identity is not None and (key := f"<list:{identity}>") in self.container_alias_scopes[0]:
            aliases = self.container_alias_scopes[0][key]
            functions = self.container_function_scopes[0].get(key, {})
            binding = (*binding[:2], aliases, functions, *binding[4:])
        return binding

    def _apply_binding_to_target(
        self,
        target: ast.AST,
        binding: _BuiltinAliasBinding | None,
        *,
        scope_index: int = -1,
        identity: int | None = None,
    ) -> None:
        if binding is not None:
            binding = self._live_list_binding(binding, identity)
            if isinstance(target, (ast.Tuple, ast.List)):
                self._bind_destructured_target_from_container(
                    target, binding[2], binding[3], scope_index=scope_index, identity=identity
                )
                return
        self._bind_target(target, binding, container_identity=identity if binding else None, scope_index=scope_index)

    def _indexed_entries(
        self, container: dict[tuple[object, ...], _ContainerValue], unordered: bool
    ) -> dict[int, dict[tuple[object, ...], _ContainerValue]]:
        # Keep full paths so a branch merge can still distinguish lengths and
        # nested values. Each lookup need only inspect entries at its own index.
        marker, size = (self._UNORDERED_ELEMENT_MARKER, 2) if unordered else (self._SEQUENCE_INDEX_MARKER, 3)
        entries: dict[int, dict[tuple[object, ...], _ContainerValue]] = {}
        for path, value in container.items():
            if (
                path
                and isinstance(element := path[0], tuple)
                and len(element) == size
                and element[0] == marker
                and isinstance(element[1], int)
            ):
                entries.setdefault(element[1], {})[path] = value
        return entries

    def _sequence_slots(
        self,
        container: dict[tuple[object, ...], str | None],
        function_container: dict[tuple[object, ...], tuple[tuple[str, int], ...]] | None = None,
        *,
        unordered: bool = False,
    ) -> _SequenceSlots:
        length = None
        if not unordered:
            source = function_container if not container and function_container else container
            length = self._sequence_container_length(source)
            # After a declined read, even an empty snapshot can stand for
            # unresolved positions. A snapshot with a known length is safe.
            if length is None and (
                self.work.index_limited or (self._sequence_index_element(0, self._SAMPLED_LENGTH),) in source
            ):
                return _SequenceSlots(None, {})
        if not self._reserve_index_work(len(container) + len(function_container or {})):
            return _SequenceSlots(length, {})
        aliases = self._indexed_entries(container, unordered)
        functions = self._indexed_entries(function_container or {}, unordered)
        slots: dict[int, _BuiltinAliasBinding] = {}
        for index in sorted(aliases.keys() | functions.keys()):
            key = self._unordered_element(index) if unordered else index
            binding = self._container_child_binding(
                aliases.get(index, {}), functions.get(index, {}), key, sequence_only=not unordered
            )
            if binding is not None:
                slots[index] = binding
        return _SequenceSlots(length if length is not None else max(slots, default=-1) + 1, slots)

    def _sequence_container_element_bindings(
        self,
        container: dict[tuple[object, ...], str | None],
        function_container: dict[tuple[object, ...], tuple[tuple[str, int], ...]] | None = None,
        *,
        unordered: bool = False,
    ) -> list[_BuiltinAliasBinding]:
        return self._dense_bindings(self._sequence_slots(container, function_container, unordered=unordered))

    def _dense_bindings(self, sequence: _SequenceSlots) -> list[_BuiltinAliasBinding]:
        if len(sequence.slots) != sequence.length:
            # A positional consumer must never compact holes or allocate in
            # proportion to a potentially enormous repetition count.
            self._report_work_limit()
            return []
        return list(sequence.slots.values())

    def _slot_binding(self, sequence: _SequenceSlots) -> _BuiltinAliasBinding:
        length = sequence.length
        if length is None:
            return self._container_binding(())
        if not sequence.slots:
            return None, False, _UntrackedSequence(length), {}, set(), {}, None, None, ()
        return self._container_binding(
            (self._sequence_index_element(index, length), binding) for index, binding in sequence.slots.items()
        )

    def _mapping_container_value_bindings(
        self,
        container: dict[tuple[object, ...], str | None],
        function_container: dict[tuple[object, ...], tuple[tuple[str, int], ...]] | None = None,
    ) -> list[_BuiltinAliasBinding]:
        function_container = function_container or {}
        keys = {
            path[0]
            for source_container in (container, function_container)
            for path in source_container
            if path
            and not (
                isinstance(path[0], tuple)
                and path[0]
                and path[0][0] in {self._SEQUENCE_INDEX_MARKER, self._UNORDERED_ELEMENT_MARKER}
            )
        }
        bindings: list[_BuiltinAliasBinding] = []
        for key in sorted(keys, key=repr):
            binding = self._container_child_binding(container, function_container, key)
            if binding is not None:
                bindings.append(binding)
        return bindings

    def _bind_target_from_container_candidates(
        self,
        target: ast.AST,
        candidates: list[_BuiltinAliasBinding],
    ) -> None:
        merged = self._merge_bindings(candidates)
        # Keep every writer. A non-function alternative can also reach the call
        # before a reset, so the initial state remains a possible outcome.
        if merged and merged[8] and any(not candidate[8] for candidate in candidates):
            merged = (*merged[:8], (*merged[8], ("<unknown-callee>", 0)))
        if merged and merged[6] and any(c[6] != merged[6] for c in candidates):
            merged = (*merged[:6], None, *merged[7:])
        self._apply_binding_to_target(target, merged)

    def _assignment_items(self, target: ast.AST, value: ast.AST) -> Iterator[tuple[ast.AST, ast.AST]]:
        if isinstance(target, (ast.Tuple, ast.List)):
            items = value.elts if isinstance(value, (ast.Tuple, ast.List)) and not _starred_sequence(value) else None
            n = len(target.elts)
            size = len(items) if items is not None else self._sequence_expression_length(value)
            star = next((i for i, t in enumerate(target.elts) if isinstance(t, ast.Starred)), None)
            if size is not None and (size != n if star is None else size < n - 1):
                target = ast.Raise()
            elif items is not None:
                if star is not None:
                    end = star + len(items) - n + 1
                    items = [*items[:star], ast.List(elts=items[star:end], ctx=ast.Load()), *items[end:]]
                for item, expr in zip(target.elts, items, strict=True):
                    yield from self._assignment_items(item.value if isinstance(item, ast.Starred) else item, expr)
                return
        yield target, value

    _SPECIAL_METHODS = ("__setitem__", "__enter__", "__exit__", "__aenter__", "__aexit__")

    def _new_instance(self, methods: _MethodMap) -> int:
        identity = self._new_container_identity()
        self._instance_identities[identity] = {name: methods.get((name,)) for name in self._SPECIAL_METHODS}
        return identity

    def _special_method(self, owner: ast.expr, name: str) -> ast.Attribute:
        # Python looks up protocol methods on the type, bypassing instance attributes.
        target = ast.Attribute(value=owner, attr=name, ctx=ast.Load())
        identity = self._lookup_container_identity(owner.id) if isinstance(owner, ast.Name) else None
        if identity is not None and identity in self._instance_identities:
            method = self._instance_identities[identity][name]
            if name in self._uncertain_descriptors:
                self._mark_incomplete(_INFERRED_WRITE_REASON)
                method = None
            self._evaluated_callables[-1][target] = _EvaluatedCallable(None, self._select_method(owner, method))
        elif name == "__setitem__" and not self._fresh_instance(owner):
            self._evaluated_callables[-1][target] = _EvaluatedCallable(None, None)
        return target

    def _assignment_value(self, value: ast.AST) -> _AssignmentValue:
        binding = self._binding_from_expression(value)
        # An unresolved concatenation has no known offsets for later list
        # writes. Do not treat the absence of tracked slots as a zero length.
        unknown_sum = (
            isinstance(value, ast.BinOp)
            and (
                isinstance(value.op, ast.Add) or isinstance(value.left, ast.BinOp) or isinstance(value.right, ast.BinOp)
            )
            and not binding[2]
            and not binding[3]
            and not isinstance(binding[2], _UntrackedSequence)
        )
        methods = self._resolve_attribute_function_summaries(value)
        class_alias = self._class_identity(value)
        if (call := self._evaluated_calls[-1].get(value)) and call.returned_getters:
            class_alias, methods = call.returned_getters
        slots = self._instance_slots(value) if methods and not self._is_class_name(value) else None
        identity = None if unknown_sum else self._container_expression_identity(value)
        if (
            identity is None
            and isinstance(value, ast.Call)
            and self._is_class_name(value.func)
            and (
                slots
                or any((name,) in methods for name in self._SPECIAL_METHODS)
                or any(
                    fid.startswith("property:") or fid in self._method_writes or fid in self._builtin_getters
                    for method in methods.values()
                    for fid, _ in method[2]
                )
            )
        ):
            # Instances can share the same list while owning independent attributes.
            identity = self._new_instance(methods)
        if (
            identity is not None
            and identity in self._instance_identities
            and isinstance(value, ast.Call)
            and self._class_identity(value.func) in self._scalar_holders
        ):
            self._plain_instances.add(identity)
        function = self._function_summary_for_node(value)
        # A copied bound method keeps the original receiver, even on a different instance.
        if (
            function
            and isinstance(value, ast.Attribute)
            and any(offset for _, offset in function[2])
            and id(function) not in self._bound_receivers
            and self._reserve_index_work(sum(map(len, self.attribute_function_names)))
        ):
            self._bound_receivers[id(function)] = function, self._resolve_attribute_function_summaries(value.value)
        match value:
            case ast.Attribute(value=ast.Attribute() as prop, attr="fget") if self._is_class_name(prop.value):
                function = self._function_summary_for_node(prop)
        return _AssignmentValue(
            binding,
            identity,
            self._resolve_operator_helper(value),
            function,
            class_alias,
            (class_alias is not None and not isinstance(value, ast.Name))
            or (
                isinstance(value, ast.Name)
                and (
                    self._has_binding_marker(value.id, self._OPAQUE_CLASS_MARKER)
                    or (
                        ("__get__",) in methods
                        and not self._is_guaranteed_resolvable_name(
                            self._attribute_function_name((value.id, "__get__"))
                        )
                    )
                )
            ),
            methods,
            slots,
            bool(methods) and self._rebound_receiver(value),
        )

    def _bind_targets_from_value(
        self, targets: Iterable[ast.AST], value: ast.AST, *, scope_index: int = -1
    ) -> ast.Raise | None:
        # Snapshot the complete RHS before writing any target, including indexed
        # swaps. Projecting through a sequence would lose helpers and identities.
        items = [pair for target in targets for pair in self._assignment_items(target, value)]
        values: dict[ast.AST, _AssignmentValue] = {}
        for index, (item, expr) in enumerate(items):
            if expr not in values:
                values[expr] = self._assignment_value(expr)
            saved = values[expr]
            if saved.identity is not None and (index or isinstance(item, ast.Subscript)):
                self._argument_contents.setdefault(saved.identity, (saved.binding[2], saved.binding[3]))
        for index, (target, expr) in enumerate(items):
            if isinstance(target, ast.Raise):
                return target
            resolved = values[expr]
            item = self._subscript_destination(target) if isinstance(target, ast.Subscript) else target
            # A failed store skips later targets but retains the RHS and
            # preceding writes. Split only where a later assignment depends on it.
            if self._in_try and index + 1 < len(items) and isinstance(item, (ast.Subscript, ast.Attribute)):
                succeeds = None
                if (
                    isinstance(item, ast.Subscript)
                    and self._container_expression_identity(item.value) in self.mutable_sequence_identities
                ):
                    _, key = self._constant_container_key(item.slice)
                    length = self._sequence_expression_length(item.value)
                    if isinstance(key, int) and length is not None:
                        succeeds = -length <= key < length
                if succeeds is None:
                    succeeds = self._choose_sequence_branch(target)
                if not succeeds:
                    return ast.Raise()
            # Follow writes to the saved object, even after a name is rebound.
            # Detached copies have their own identities. Never re-evaluate the RHS.
            if resolved.identity is not None and (index or isinstance(item, ast.Subscript)):
                aliases, functions = self._current_argument_contents(resolved.identity)
                binding = resolved.binding
                resolved = resolved._replace(binding=(*binding[:2], aliases, functions, *binding[4:]))
            if self.peer_uses:
                sequence = self._peer_literals.get(resolved.identity) if resolved.identity is not None else None
                for dest, source in self._assignment_items(item, sequence or expr):
                    if isinstance(dest, ast.Name):
                        self.peer_uses.aliases.add((source, dest.id, self.scope_kinds[scope_index] == "module"))

            self._assign_value(item, resolved, scope_index, expr)
            if self.scope_kinds[scope_index] == "class":
                # Check individual bindings, including unpacked targets and
                # assignment expressions nested inside an otherwise inert literal.
                literal = isinstance(expr, (ast.Constant, ast.List, ast.Tuple, ast.Dict, ast.Set)) or (
                    isinstance(expr, ast.UnaryOp) and isinstance(expr.operand, ast.Constant)
                )
                if not (isinstance(item, ast.Name) and literal):
                    self.builtins_module_aliases[scope_index].add(self._OPAQUE_CLASS_MARKER)
            if isinstance(item, ast.Name) and self._fresh_instance(expr):
                self.defined_names[scope_index].add(f"<instance:{item.id}>")
        return None

    def _splice_sequence(self, owner: ast.expr, bounds: ast.Slice, value: _AssignmentValue | None = None) -> None:
        receiver = self._named_list(owner)
        if not isinstance(receiver, ast.Name):
            return
        identity = self._mutation_identity(receiver.id)
        if identity not in self.mutable_sequence_identities:
            return
        original = self._lookup_container_alias(receiver.id), self._lookup_container_functions(receiver.id)
        insertion = (value.binding[2], value.binding[3]) if value is not None else (_UntrackedSequence(), {})
        length = self._sequence_container_length(original[0])
        width = self._sequence_container_length(insertion[0])
        if length is None and bounds.lower is bounds.upper is bounds.step is None:
            length = 0  # Full replacement needs no source offsets.
        selected = self._slice_indexes(length, bounds) if length is not None else None
        if length is None or width is None or selected is None or selected.step != 1:
            self._report_work_limit()
            return
        total = length - len(selected) + width
        if total > sys.maxsize:
            self._report_work_limit()
            return
        # An empty slice inserts at start even when stop precedes start.
        start, end = selected.start, selected.start + len(selected)
        children = self._child_ids(identity, read=True)
        added = self._child_ids(value.identity, read=True) if value is not None else {}
        spans = [
            (original, range(start), children),
            (insertion, range(width), added),
            (original, range(end, length), children),
        ]
        aliases: _ContainerAliases = {}
        functions: _ContainerFunctions = {}
        offset = 0
        for (entries, callbacks), indexes, _ in spans:
            if indexes:
                if not self._reserve_index_work(len(entries) + len(callbacks)):
                    return
                aliases.update(self._reindex_sequence_container(entries, indexes, total, offset))
                functions.update(self._reindex_sequence_container(callbacks, indexes, total, offset))
                offset += len(indexes)
        if self._replace_container_identity_contents(identity, aliases or _UntrackedSequence(total), functions):
            self._reposition_children(identity, [(refs, indexes, 1) for _, indexes, refs in spans])

    def _reposition_children(self, identity: int, parts: list[tuple[dict[object, int], range, int]]) -> None:
        if any(children for children, _, _ in parts) and self._track_nested_write(identity):
            positions = self._indexed_identity(parts)
            self._literal_children.setdefault(identity, {})
            self.container_identity_scopes[0][f"<children:{identity}>"] = positions

    def _assign_value(
        self, target: ast.AST, resolved: _AssignmentValue, scope_index: int, rhs: ast.AST | None = None
    ) -> None:
        binding = resolved.binding
        if rhs is not None and not binding[1]:
            self._guard_escaped_dictionary(rhs)
        if resolved.operator == "globals()" and (
            not isinstance(target, ast.Name) or self.scope_kinds[scope_index] == "class"
        ):
            # A field or container slot loses the module marker. A later write
            # through that reference could rebind any getter dependency.
            self._invalidate_namespace_descriptor(None)
        # Attribute tables conflate an unknown value with a harmless builtin.
        # Trust a field only while *all* its observed stores are builtin copies.
        if isinstance(target, ast.Attribute) or (
            isinstance(target, ast.Name) and self.scope_kinds[scope_index] == "class"
        ):
            field = target.attr if isinstance(target, ast.Attribute) else target.id
            known = binding[6] in _PYTHON_BUILTIN_NAMES or (
                isinstance(rhs, ast.Attribute) and self._builtin_fields.get(rhs.attr, False)
            )
            self._builtin_fields[field] = self._builtin_fields.get(field, True) and known
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Slice):
            self._splice_sequence(target.value, target.slice, resolved)
            return
        if isinstance(target, (ast.Tuple, ast.List)):
            self._bind_destructured_target_from_container(
                target, binding[2], binding[3], scope_index=scope_index, identity=resolved.identity
            )
            return
        if isinstance(target, (ast.Subscript, ast.Attribute)) and self._is_module_namespace(target.value):
            # Module dictionaries only accept item writes, even through setattr.
            if isinstance(target, ast.Attribute) and not self._is_builtins_module(target.value):
                return
            name = target.attr if isinstance(target, ast.Attribute) else self._constant_string(target.slice)
            if self._bind_namespace_value(target.value, name, resolved):
                return
        # Even existing instances can dispatch through a newly installed
        # special method without an explicit call.
        if (
            resolved.summary
            and isinstance(target, ast.Attribute)
            and target.attr.startswith("__")
            and target.attr.endswith("__")
            and self._reserve_index_work(len(resolved.summary[2]))
        ):
            for fid, _ in resolved.summary[2]:
                self._register_protocol_alias(fid, target.attr)
                self._guard_method_writes(fid, implicit=True)
        helper = binding[6]
        field_write = isinstance(target, ast.Attribute) or (
            isinstance(target, ast.Subscript) and self._attribute_dictionary_owner(target.value) is not None
        )
        if field_write and not (
            helper
            and ((isinstance(rhs, ast.Name) and rhs.id == helper) or rhs is None)
            and self._is_unshadowed_name(helper)
        ):
            helper = None
        if isinstance(target, ast.Name) and target.id == "property" and self.scope_kinds[-1] == "module":
            helper = self._descriptor_key(resolved) or helper
        self._bind_target(
            target,
            (*binding[:6], helper, binding[7], binding[8]),
            container_identity=resolved.identity,
            operator_helper=resolved.operator,
            function_summary=resolved.summary,
            scope_index=scope_index,
            receiver_visited=rhs is None,
        )
        if isinstance(target, ast.Name):
            for path, summary in resolved.methods.items():
                key = (target.id, *path)
                self._bind_attribute_key(
                    key,
                    self.attribute_alias_scopes[scope_index].get(key),
                    function_summary=summary,
                    scope_index=scope_index,
                )

            if self.peer_uses and isinstance(rhs, ast.Call):
                cls = self._class_identity(rhs.func)
                if cls is not None and cls != _AMBIGUOUS_CLASS:
                    self.container_identity_scopes[scope_index][f"<constructor:{target.id}>"] = id(rhs)
                    self._peer_instances[id(rhs)] = rhs, cls
            if isinstance(rhs, ast.Name) and helper and (kind := self._exception_type(rhs)):
                self.container_identity_scopes[scope_index][f"<exception:{target.id}>"] = id(kind)
            if resolved.class_alias:
                marker = self._class_marker(target.id)
                self.container_identity_scopes[scope_index][marker] = resolved.class_alias
                self.builtins_module_aliases[scope_index].add(marker)
                if resolved.opaque_class:
                    self.builtins_module_aliases[scope_index].add(self._OPAQUE_CLASS_MARKER + target.id)
            if resolved.rebound:
                self.container_identity_scopes[scope_index][f"<rebound:{target.id}>"] = None
            if resolved.slots:
                self._bind_instance_slots(target.id, resolved.slots, scope_index)

    def _bind_target_from_values(self, target: ast.AST, values: list[ast.expr]) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for index, element in enumerate(target.elts):
                child_values = [
                    value.elts[index]
                    for value in values
                    if isinstance(value, (ast.Tuple, ast.List)) and index < len(value.elts)
                ]
                if child_values:
                    self._bind_target_from_values(element, child_values)
                else:
                    self._bind_target(element, None)
            return
        self._bind_target_from_container_candidates(target, [self._binding_from_expression(value) for value in values])

    def _bind_loop_target_from_iterable(self, target: ast.AST, iterable: ast.AST) -> None:
        if self.peer_uses and isinstance(target, ast.Name):
            self.peer_uses.aliases.add((iterable, target.id, False))
        if (
            isinstance(iterable, ast.Call)
            and self._is_builtin_helper(iterable.func, "enumerate")
            and iterable.args
            and not iterable.keywords
        ):
            if isinstance(target, (ast.Tuple, ast.List)) and len(target.elts) >= 2:
                self._bind_target(target.elts[0], None)
                self._bind_loop_target_from_iterable(target.elts[1], iterable.args[0])
                for element in target.elts[2:]:
                    self._bind_target(element, None)
            else:
                self._bind_target(target, None)
            return
        elements = self._literal_iterable_elements(iterable)
        if elements is None:
            if (
                isinstance(iterable, ast.Call)
                and not iterable.args
                and not iterable.keywords
                and isinstance(iterable.func, ast.Attribute)
                and iterable.func.attr in {"items", "values"}
            ):
                container = self._resolve_builtin_container(iterable.func.value)
                function_container = self._resolve_function_container(iterable.func.value)
                candidates = self._mapping_container_value_bindings(
                    container,
                    function_container,
                )
                if iterable.func.attr == "items" and isinstance(target, (ast.Tuple, ast.List)):
                    if target.elts:
                        self._bind_target(target.elts[0], None)
                    if len(target.elts) >= 2:
                        self._bind_target_from_container_candidates(target.elts[1], candidates)
                    for element in target.elts[2:]:
                        self._bind_target(element, None)
                    return
            else:
                container = self._resolve_builtin_container(iterable)
                function_container = self._resolve_function_container(iterable)
                candidates = [
                    *self._sequence_container_element_bindings(container, function_container),
                    *self._sequence_container_element_bindings(container, function_container, unordered=True),
                ]
            if candidates:
                self._bind_target_from_container_candidates(target, candidates)
                return
            self._bind_target(target, None)
            return
        if len(elements) == 1:
            self._bind_targets_from_value((target,), elements[0])
            return
        self._bind_target_from_values(target, elements)

    def _iterator_element_bindings(self, node: ast.AST) -> list[_BuiltinAliasBinding]:
        return self._dense_bindings(self._iterator_slots(node))

    def _iterator_slots(self, node: ast.AST) -> _SequenceSlots:
        iterable = node
        if (
            isinstance(node, ast.Call)
            and self._is_builtin_helper(node.func, "iter")
            and len(node.args) == 1
            and not node.keywords
        ):
            iterable = node.args[0]
        if (
            isinstance(iterable, ast.Call)
            and not iterable.args
            and not iterable.keywords
            and isinstance(iterable.func, ast.Attribute)
            and iterable.func.attr == "values"
        ):
            bindings = self._mapping_container_value_bindings(
                self._resolve_builtin_container(iterable.func.value),
                self._resolve_function_container(iterable.func.value),
            )
            return _SequenceSlots(len(bindings), dict(enumerate(bindings)))
        if (
            isinstance(iterable, ast.Call)
            and len(iterable.args) == 1
            and not iterable.keywords
            and self._is_builtin_helper(iterable.func, "reversed")
        ):
            sequence = self._iterator_slots(iterable.args[0])
            sequence.reverse()
            return sequence
        elements = self._literal_iterable_elements(iterable)
        if elements is not None and not isinstance(iterable, ast.Dict):
            return _SequenceSlots(
                len(elements), {i: self._binding_from_expression(item) for i, item in enumerate(elements)}
            )
        return self._sequence_slots(
            self._resolve_builtin_container(iterable),
            self._resolve_function_container(iterable),
        )

    def _literal_iterable_elements(self, node: ast.AST, limit: int | None = None) -> list[ast.expr] | None:
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            if _starred_sequence(node):
                return None
            return node.elts if limit is None else node.elts[:limit]
        if isinstance(node, ast.Dict):
            return list(islice((key for key in node.keys if key is not None), limit))
        if isinstance(node, ast.Call):
            if (
                len(node.args) == 1
                and not node.keywords
                and any(self._is_builtin_helper(node.func, name) for name in ("iter", "list", "tuple"))
            ):
                return self._literal_iterable_elements(node.args[0], limit)
            if (
                node.args
                and len(node.args) <= 2
                and not node.keywords
                and self._is_builtin_helper(node.func, "enumerate")
            ):
                elements = self._literal_iterable_elements(node.args[0], limit)
                if elements is None:
                    return None
                start = 0
                if len(node.args) == 2:
                    if not isinstance(node.args[1], ast.Constant) or not isinstance(node.args[1].value, int):
                        return None
                    start = node.args[1].value
                return [
                    ast.Tuple(
                        elts=[ast.Constant(value=start + index), element],
                        ctx=ast.Load(),
                    )
                    for index, element in enumerate(elements)
                ]
            if node.args and not node.keywords and self._is_builtin_helper(node.func, "zip"):
                iterables = [self._literal_iterable_elements(argument, limit) for argument in node.args]
                if any(elements is None for elements in iterables):
                    return None
                concrete = [elements for elements in iterables if elements is not None]
                length = min(
                    min((len(elements) for elements in concrete), default=0),
                    self._MAX_CONSTANT_STRING_CANDIDATES,
                )
                return [
                    ast.Tuple(
                        elts=[elements[index] for elements in concrete],
                        ctx=ast.Load(),
                    )
                    for index in range(length)
                ]
        return None

    def _constant_truth(self, node: ast.AST) -> bool | None:
        if node in self._sequence_conditions:
            return self._sequence_branch
        if isinstance(node, ast.Constant) and isinstance(node.value, (bool, int, str, bytes, type(None))):
            return bool(node.value)
        return None

    def _constant_iterable_truth(self, node: ast.AST) -> bool | None:
        if (elements := self._literal_iterable_elements(node)) is not None:
            return bool(elements)
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes, tuple, frozenset)):
            return bool(node.value)
        return None

    def _alias_state(self) -> _BuiltinAliasState:
        return _BuiltinAliasState(
            self.alias_scopes,
            self.builtins_module_aliases,
            self.defined_names,
            self.container_alias_scopes,
            self.container_function_scopes,
            self.function_summary_scopes,
            self.attribute_alias_scopes,
            self.container_identity_scopes,
        )

    def _snapshot_alias_state(self) -> _BuiltinAliasState:
        return self._alias_state().copy()

    def _restore_alias_state(self, state: _BuiltinAliasState, *, same_call: bool = False) -> None:
        if not same_call:
            self._evaluated_callables[-1].clear()
            self._evaluated_calls[-1].clear()
        self._install_alias_state(state.copy())

    def _install_alias_state(self, state: _BuiltinAliasState) -> None:
        (
            self.alias_scopes,
            self.builtins_module_aliases,
            self.defined_names,
            self.container_alias_scopes,
            self.container_function_scopes,
            self.function_summary_scopes,
            self.attribute_alias_scopes,
            self.container_identity_scopes,
        ) = state
        self._sync_argument_contents()

    def _retain_builtin_fallbacks(self, skipped: _BuiltinAliasState, applied: _BuiltinAliasState) -> None:
        # Without a module shadow, the skipped path still sees the builtin.
        for name in self.dangerous_builtins & applied.aliases[0].keys():
            skipped.aliases[0].setdefault(name, name)

    def _merge_alias_state_variants(self, original: _BuiltinAliasState, variants: list[_BuiltinAliasState]) -> None:
        def first_alias(*aliases: str | None) -> str | None:
            for alias in aliases:
                if alias is not None:
                    return alias
            return None

        # Keep possible aliases from any branch, but only trust definite assignments
        # and container identities when every branch agrees.
        self.alias_scopes = _merge_scopes(original.aliases, [v.aliases for v in variants], first_alias)
        self.attribute_alias_scopes = _merge_scopes(original.attributes, [v.attributes for v in variants], first_alias)
        self.builtins_module_aliases = [
            set().union(*(v.modules[i] for v in variants)) for i in range(len(original.modules))
        ]
        for scope, markers in enumerate(self.builtins_module_aliases):
            for variant in variants:
                for marker in markers - variant.modules[scope]:
                    if self._descriptor_getters and "\0property:" in marker:
                        self._uncertain_descriptors.add("property")
                    if marker.startswith(self._OPERATOR_MODULE_MARKER) or (
                        marker.startswith(self._OPERATOR_HELPER_MARKER)
                        and marker.endswith(("\0getitem", "\0setitem", "\0operator"))
                    ):
                        self._uncertain_descriptors.update(("getitem", "setitem"))
        self.defined_names = [set.intersection(*(v.defined[i] for v in variants)) for i in range(len(original.defined))]
        self.container_alias_scopes = _merge_scopes(
            original.containers,
            [v.containers for v in variants],
            self._merge_container_aliases,
        )
        self.container_function_scopes = _merge_scopes(
            original.container_functions, [v.container_functions for v in variants], self._merge_container_functions
        )
        self.function_summary_scopes = _merge_scopes(
            original.summaries, [v.summaries for v in variants], self._merge_function_summaries
        )
        self.container_identity_scopes = _merge_scopes(
            original.identities,
            [v.identities for v in variants],
            _merge_references,
        )

        self._sync_argument_contents()

    def _sync_argument_contents(self) -> None:
        # In-flight arguments must see restored or merged aliases, not the last branch visited.
        if not self._argument_contents:
            return
        for scope, identities in enumerate(self.container_identity_scopes):
            for name, identity in identities.items():
                if identity is not None and identity in self._argument_contents:
                    self._argument_contents[identity] = (
                        self.container_alias_scopes[scope].get(name, {}),
                        self.container_function_scopes[scope].get(name, {}),
                    )

    def _immediate_boolean(self, previous: ast.stmt, statement: ast.stmt) -> tuple[ast.expr, bool] | None:
        # Only the first test after a literal store is free of intervening effects.
        match previous:
            case ast.Assign(targets=[ast.Name(id=name)], value=ast.Constant(value=bool() as truth)):
                if isinstance(statement, (ast.Expr, ast.Assign)):
                    match statement.value:
                        case (
                            ast.IfExp(test=ast.Name() as ref)
                            | ast.BoolOp(values=[ast.Name() as ref, *_])
                            | ast.Compare(left=ast.Name() as ref)
                        ):
                            if ref.id == name:
                                return ref, truth
                        case ast.ListComp() | ast.SetComp() | ast.DictComp() as comp:
                            first = comp.generators[0]
                            if not isinstance(first.target, ast.Name) or first.target.id == name or not first.ifs:
                                return None
                            condition = first.ifs[0]
                            if isinstance(condition, ast.Name) and condition.id == name:
                                match first.iter:
                                    case ast.List(elts=[ast.Constant()]) | ast.Tuple(elts=[ast.Constant()]):
                                        return condition, truth
                                    case ast.Call(func=ast.Name(id="range"), args=[ast.Constant(value=1)], keywords=[]):
                                        if self._plain_fields and self._is_unshadowed_name("range"):
                                            return condition, truth
        return None

    def visit_Module(self, node: ast.Module) -> None:
        declarations_only = True
        self._module = node
        self._plain_fields = True
        # A first-statement import followed by an immediate replacement
        # leaves no intervening local read, default evaluation or old binding.
        if self.peer_uses:
            match node.body[:2]:
                case [ast.ImportFrom(names=[*others, alias]), ast.Assign(targets=[ast.Name(id=name)], value=value)]:
                    if isinstance(value, ast.Lambda) and not (value.args.defaults or value.args.kw_defaults):
                        value = value.body
                    if (
                        (alias.asname or alias.name) == name
                        and isinstance(value, ast.Name)
                        and value.id != name
                        and value.id in _SCALAR_SHADOWS
                        and all((a.asname or a.name) != name for a in others)
                    ):
                        self.peer_uses.replaced = alias
        for index, statement in enumerate(node.body):
            if index:
                self._immediate_test = self._immediate_boolean(node.body[index - 1], statement)
            if self._plain_fields:
                if (
                    self._possible_field_calls
                    and index + 1 == len(node.body)
                    and not self.peer_uses
                    and self._final_field_read(node)
                ):
                    # No earlier observer. Replay the final read against
                    # its own instance, retaining all actual findings.
                    self._possible_field_calls.clear()
                self._plain_fields = self._plain_field_statement(statement)
            self._observe_implicit_dispatch(statement)
            if self._method_fields and index + 1 < len(node.body):
                self._overwritten_field = self._unobserved_store(statement, node.body[index + 1])
            self._argument_children.clear()
            self._argument_contents.clear()
            self._evaluated_calls[-1].clear()
            forwarded = False
            if declarations_only and not self._plain_declaration(statement):
                declarations_only = False
                match statement:
                    case ast.FunctionDef(
                        decorator_list=[ast.Name()], args=ast.arguments(defaults=[], kw_defaults=[])
                    ) if not any(_function_annotations(statement)) and not getattr(statement, "type_params", ()):
                        self._plain_writer_def = statement
                    case ast.Expr(value=ast.Call(func=selected)) | ast.Assign(targets=[ast.Name()], value=selected):
                        match selected:
                            case (
                                ast.Subscript(value=owner, slice=ast.Constant())
                                | ast.Call(func=ast.Attribute(value=owner), args=[ast.Constant()], keywords=[])
                            ):
                                if self._plain_module_dict(owner) or self._plain_namespace_slot(owner, alias=True):
                                    self._plain_namespace_owner = owner
                    case ast.Assign(targets=[ast.Subscript(value=owner, slice=ast.Constant())], value=ast.Name()):
                        if isinstance(owner, ast.Name) or self._plain_namespace_slot(owner):
                            self._plain_namespace_owner = owner
                forwarded = isinstance(statement, ast.Expr) and self._forward_namespace_write(statement.value)
            if not forwarded and not self._replace_getter_default(statement):
                self.visit(statement)
            self._plain_namespace_owner = None
            self._overwritten_field = None
            if index + 1 < len(node.body):
                self._inert_invoker = self._replaced_invoker(statement, node.body[index + 1])
        self._plain_fields = False

        self._check_late_methods()
        if alternate := self._alternate_sequence_pass():
            try:
                alternate.visit(node)
            finally:
                self.findings.update(alternate.findings)
        if self.limits is not None and self._possible_field_calls - self.findings:
            self.limits.add(_UNRESOLVED_METHOD_REASON)

    def _replaced_invoker(self, first: ast.stmt, second: ast.stmt) -> ast.Call | None:
        # A later restoration through any alias makes cached attribute summaries
        # unsafe. Only trust the immediate selection after an inert replacement.
        match first:
            case ast.Assign(
                targets=[ast.Attribute(value=ast.Name(id=owner), attr=name)],
                value=ast.Lambda(body=ast.Constant() | ast.List(elts=[])),
            ):
                if (
                    name in CALLBACK_BUILTINS
                    and self._is_builtins_module_name(owner)
                    and isinstance(second, (ast.Expr, ast.Assign))
                    and isinstance(second.value, ast.Call)
                    and self._attribute_alias_key(second.value.func) == (owner, name)
                ):
                    return second.value
        return None

    def _unobserved_store(self, first: ast.stmt, second: ast.stmt) -> ast.Attribute | None:
        # Only skip the speculative callback for adjacent scalar stores. Both
        # assignments still run through normal alias and descriptor handling.
        match first, second:
            case (
                ast.Assign(targets=[ast.Attribute(value=ast.Name(id=name), attr=key) as field], value=ast.Name()),
                ast.Assign(targets=[ast.Attribute(value=ast.Name(id=other), attr=member)], value=ast.Name(id=helper)),
            ) if (name, key) == (other, member):
                if (
                    helper in _SCALAR_SHADOWS
                    and helper not in self._shadowed_builtins
                    and self._plain_instance(field.value)
                    and self._builtin_fields.get(key, True)
                    and "__setattr__" not in self._builtin_fields
                    and "__class__" not in self._builtin_fields
                    and not self._global_rebound(name)
                ):
                    return field
        return None

    def _final_field_read(self, module: ast.Module) -> bool:
        final = module.body[-1]
        match final.value if isinstance(final, (ast.Expr, ast.Assign)) else None:
            case ast.Call(func=ast.Attribute(value=ast.Call(func=constructor))):
                identity = self._class_identity(constructor)
            case _:
                return False
        cls = next((node for node in module.body if id(node) == identity), None)
        if not isinstance(cls, ast.ClassDef) or len(cls.body) != 1:
            return False
        method = cls.body[0]
        if not isinstance(method, ast.FunctionDef) or len(method.args.args) != 1:
            return False
        match method.decorator_list, method.body:
            case [ast.Name(id="property")], [ast.Return(value=ast.Attribute() as field)]:
                pass
            case [], [ast.Return(value=ast.Call(func=ast.Attribute() as field, args=args, keywords=[]))]:
                if not all(isinstance(arg, ast.Constant) for arg in args):
                    return False
            case _:
                return False
        return (
            method.name == _fresh_instance_method(cls, final, literal_args=bool(method.decorator_list))
            and isinstance(field.value, ast.Name)
            and field.value.id != method.args.args[0].arg
            and self._method_fields == {field.attr}
            and (
                self._lookup_container_identity(field.value.id) in self._plain_instances
                or self._fresh_fields.get(field.value.id, {}).get(field.attr) in _SCALAR_SHADOWS
            )
            and self._definite_getter_value(field)
            and self._lookup_attribute_alias(field) == (True, None)
        )

    def _plain_field_statement(self, node: ast.stmt) -> bool:
        # Arbitrary intervening code could replace the receiver, its setter,
        # or the apparent builtin. Extend the inert prefix only for plain
        # holders with builtin fields and a no-op constructor.
        match node:
            case ast.Assign(targets=[ast.Attribute(value=ast.Name(id=owner), attr=attr)], value=ast.Name(id=source)):
                if attr.startswith("__") or source not in _PYTHON_BUILTIN_NAMES:
                    return False
                if owner in self._fresh_fields:
                    self._fresh_fields[owner][attr] = source
                    return True
                return self._lookup_container_identity(owner) in self._plain_instances
            case ast.Assign(targets=[ast.Name(id=name)], value=ast.Name(id=source)) if source in self._fresh_fields:
                self._fresh_fields[name] = self._fresh_fields[source]
                return self._plain_declaration(node)
            case ast.Assign(targets=[ast.Name(id=name)], value=ast.Call(func=ast.Name() as fn, args=[], keywords=[])):
                if self._class_identity(fn) in self._scalar_holders:
                    # Empty classes have no tracked slots. Distinguish fresh
                    # receivers without changing container identity inference.
                    self._fresh_fields[name] = {}
                    return not name.startswith("__") and name not in _PYTHON_BUILTIN_NAMES
                self._fresh_fields.pop(name, None)
            case ast.Assign(targets=[ast.Name(id=name)]) | ast.FunctionDef(name=name):
                self._fresh_fields.pop(name, None)
            case ast.ClassDef(name=name, bases=[], keywords=[], decorator_list=[]) if not getattr(
                node, "type_params", ()
            ):
                if name.startswith("__") or name in _PYTHON_BUILTIN_NAMES:
                    return False
                self._fresh_fields.pop(name, None)
                for stmt in node.body:
                    match stmt:
                        case ast.Pass():
                            continue
                        case ast.Assign(targets=[ast.Name()], value=ast.Name(id=field)):
                            if field not in _PYTHON_BUILTIN_NAMES or not self._plain_declaration(stmt):
                                return False
                        case ast.FunctionDef(name="__init__", body=[ast.Pass()], decorator_list=[]):
                            if (
                                stmt.args.defaults
                                or stmt.args.kw_defaults
                                or any(_function_annotations(stmt))
                                or bool(getattr(stmt, "type_params", ()))
                            ):
                                return False
                        case _:
                            return self._plain_declaration(node)
                self._scalar_holders.add(id(node))
                return True
        return self._plain_declaration(node)

    def _plain_declaration(self, node: ast.stmt) -> bool:
        # An opaque earlier write can change the function, the dictionary or
        # the function's builtins without changing our recorded aliases.
        if getattr(node, "type_params", ()):
            return False
        match node:
            case ast.Assign(targets=[ast.Name(id=name)], value=value):
                plain = (
                    isinstance(value, (ast.Name, ast.Constant))
                    or self._plain_module_dict(value)
                    or self._plain_namespace_slot(value, alias=True)
                )
            case ast.FunctionDef(name=name, args=args, decorator_list=decorators):
                if args.posonlyargs or args.defaults or args.kwonlyargs or args.vararg or args.kwarg:
                    return False
                plain = not any(_function_annotations(node)) and all(
                    isinstance(d, ast.Name) and d.id == "property" for d in decorators
                )
            case ast.ClassDef(name=name, bases=[], keywords=[], decorator_list=[]):
                plain = all(isinstance(s, ast.FunctionDef) and self._plain_declaration(s) for s in node.body)
            case _:
                return False
        return plain and name not in _PYTHON_BUILTIN_NAMES and not name.startswith("__")

    def _plain_namespace_slot(self, node: ast.expr, *, alias: bool = False) -> bool:
        if not isinstance(node, ast.Subscript) or not isinstance(node.value, (ast.List, ast.Tuple)):
            return False
        index = node.slice
        if isinstance(index, ast.UnaryOp) and isinstance(index.op, ast.USub):
            index = index.operand
        if not isinstance(index, ast.Constant) or not isinstance(index.value, int):
            return False
        if alias:
            # Only extend the declaration prefix for a single namespace copy.
            return len(node.value.elts) == 1 and self._plain_module_dict(node.value.elts[0])
        for item in node.value.elts:
            if isinstance(item, ast.NamedExpr):
                if item.target.id in _PYTHON_BUILTIN_NAMES or item.target.id.startswith("__"):
                    return False
                item = item.value
            if not (
                isinstance(item, ast.Name)
                or (isinstance(item, ast.Dict) and not item.keys)
                or self._plain_module_dict(item)
            ):
                return False
        return True

    def _plain_module_dict(self, node: ast.expr) -> bool:
        match node:
            case ast.Name():
                return self._resolve_operator_helper(node) == "globals()"
            case ast.Call(func=ast.Name(id="globals" | "locals" | "vars"), args=[], keywords=[]):
                return True
        return False

    def _forward_namespace_write(self, call: ast.expr) -> bool:
        # No other argument or statement may consume the namespace.
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name):
            return False
        summary = self._lookup_function_summary(call.func.id)[1]
        if not summary or len(summary[2]) != 1:
            return False
        method = self.function_nodes[summary[2][0][0]]
        if not isinstance(method, ast.FunctionDef) or method.decorator_list or len(method.body) != 1:
            return False
        match method.body[0]:
            case ast.Assign(
                targets=[ast.Subscript(value=ast.Name(id=param), slice=ast.Constant(value=str() as key))],
                value=ast.Name() as source,
            ):
                pass
            case _:
                return False
        if key.startswith("__") or key in _PYTHON_BUILTIN_NAMES or source.id not in _PYTHON_BUILTIN_NAMES:
            return False
        args = call.args
        if len(args) == 1 and isinstance(args[0], ast.Starred) and isinstance(args[0].value, (ast.Tuple, ast.List)):
            args = args[0].value.elts
        params = method.args.args
        if len(params) != len(args) + len(call.keywords) or not key.isidentifier():
            return False
        supplied = {p.arg: arg for p, arg in zip(params, args, strict=False)}
        supplied.update((kw.arg, kw.value) for kw in call.keywords if kw.arg is not None)
        if set(supplied) != {p.arg for p in params} or source.id in supplied:
            return False
        owner = supplied.pop(param, None)
        if owner is None or not all(isinstance(arg, ast.Constant) for arg in supplied.values()):
            return False
        if not self._plain_module_dict(owner):
            return False
        return self._reserve_call_expansion() and self._bind_namespace_value(owner, key, self._assignment_value(source))

    def _replace_getter_default(self, statement: ast.stmt) -> bool:
        # A definite replacement on a known getter changes only the default,
        # not the identity or contents of the object it used to reference.
        write = _getter_default_write(statement)
        if write is None:
            return False
        owner, attr, replacement = write
        prop = owner.value
        if not isinstance(prop, ast.Attribute) or not self._is_class_name(prop.value) or self._custom_lookup(prop):
            return False
        summary = self._function_summary_for_node(prop)
        if not summary or len(summary[2]) != 1 or not (fid := summary[2][0][0]).startswith("property:"):
            return False
        getter = self.function_nodes.get(fid)
        if not isinstance(getter, ast.FunctionDef) or getter not in self._declared_methods[0]:
            return False
        args = getter.args
        match attr, replacement:
            case "__defaults__", ast.Tuple(elts=[value]) if len(args.defaults) == 1:
                default = args.defaults[0]
            case "__kwdefaults__", ast.Dict(keys=[ast.Constant(value=name)], values=[value]):
                if len(args.kwonlyargs) != 1 or name != args.kwonlyargs[0].arg or args.kw_defaults[0] is None:
                    return False
                default = args.kw_defaults[0]
            case _:
                return False
        if default in self._conflicting_defaults or fid in self._replaced_properties or not self._read_only_getter(fid):
            return False
        item = value.elts[0] if isinstance(value, (ast.List, ast.Tuple)) and len(value.elts) == 1 else value
        if not isinstance(item, ast.Name) or item.id not in _PYTHON_BUILTIN_NAMES or item.id in self._shadowed_builtins:
            return False
        identity = self._container_expression_identity(value)
        self._captured_defaults[default] = self._binding_from_expression(value), identity
        if identity is not None:
            self._referenced_children.add(identity)
        return True

    def _alternate_sequence_pass(self) -> "_DangerousBuiltinCallVisitor | None":
        # A single alternate pass keeps lengths, callable positions and
        # mutable identities together. Share the original work allowances.
        if self._sequence_branch and self._sequence_conditions:
            alternate = _DangerousBuiltinCallVisitor(self.dangerous_builtins, limits=self.limits, work=self.work)
            alternate.peer_uses = self.peer_uses
            alternate.discarded_calls = self.discarded_calls
            alternate._sequence_branch = False
            alternate._sequence_conditions.update(self._sequence_conditions)
            return alternate
        return None

    def _observe_implicit_dispatch(self, statement: ast.stmt) -> None:
        # Once a protocol or descriptor can delegate, even an operator
        # or attribute access can enter another class's ordinary method.
        # Final replay cannot recover bindings lost across those effects.
        if (
            self._implicit_dispatch
            and self._late_methods
            and not self._definition_scopes
            and not (isinstance(statement, ast.If) and isinstance(statement.test, ast.Constant))
            and self._statement_may_raise_before_completion(statement)
        ):
            self._unknown_calls += 1

    def _visit_statements(self, statements: list[ast.stmt]) -> ast.stmt | None:
        for statement in statements:
            if self.scope_kinds[-1] == "class" and not (
                isinstance(
                    statement, (ast.Assign, ast.AnnAssign, ast.FunctionDef, ast.AsyncFunctionDef, ast.If, ast.Pass)
                )
                or (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant))
            ):
                # Other class statements, including imports, can install descriptors
                # without passing through individual assignment checks.
                self.builtins_module_aliases[-1].add(self._OPAQUE_CLASS_MARKER)
            if (
                self._raising_call
                and not isinstance(statement, (ast.Raise, ast.Try, ast.TryStar))
                and self._statement_may_raise_before_completion(statement)
            ):
                self._raising_call = None
            self._evaluated_calls[-1].clear()
            self._observe_implicit_dispatch(statement)
            visit_result = self.visit(statement)
            if isinstance(statement, (ast.Break, ast.Continue, ast.Raise, ast.Return)):
                return statement
            if isinstance(visit_result, (ast.Break, ast.Continue, ast.Raise, ast.Return)):
                return visit_result
        return None

    def _simple_value(self, value: ast.expr) -> bool:
        if isinstance(value, (ast.List, ast.Tuple)):
            return all(map(self._simple_value, value.elts))
        if isinstance(value, ast.Dict):
            return all(isinstance(k, ast.Constant) for k in value.keys) and all(map(self._simple_value, value.values))
        return isinstance(value, ast.Constant) or (
            isinstance(value, ast.Name) and self._is_guaranteed_resolvable_name(value.id)
        )

    def _statement_may_raise_before_completion(self, statement: ast.stmt) -> bool:
        match statement:
            case ast.Pass() | ast.Nonlocal() | ast.Global():
                return False
            case ast.Expr(value=value):
                return not self._simple_value(value)
            case ast.Assign(targets=targets, value=value) if all(isinstance(t, ast.Name) for t in targets):
                return not self._simple_value(value)
        return True

    def _snapshot_exports(self, node: ast.Import | ast.ImportFrom) -> None:
        # A sibling can import us before initialization has finished.
        if self.peer_uses and not self._definition_scopes and self._reserve_index_work(len(self.alias_scopes[0])):
            self.peer_uses.partial[node].update(self.peer_exports())

    def visit_Import(self, node: ast.Import) -> None:
        self._snapshot_exports(node)
        markers = {"functools": self._FUNCTOOLS_MODULE_MARKER, "operator": self._OPERATOR_MODULE_MARKER}
        for alias in node.names:
            local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
            self._bind_name(
                local_name,
                None,
                builtins_module=alias.name in _BUILTINS_MODULE_NAMES,
                resolver_marker=markers.get(alias.name),
            )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self._snapshot_exports(node)
        if node.level and self.work.package_nodes:
            # Package-relative modules cannot establish a standard-library helper.
            for alias in node.names:
                if alias.name != "*":
                    self._bind_name(alias.asname or alias.name, None)
            return
        if node.module == "__future__" and any(alias.name == "annotations" for alias in node.names):
            self.deferred_annotations = True
            return
        if node.module in _BUILTINS_MODULE_NAMES:
            for alias in node.names:
                if alias.name == "*":
                    for builtin in self.dangerous_builtins:
                        self._bind_name(builtin, builtin)
                else:
                    local_name = alias.asname or alias.name
                    helper = self._builtin_name_helper(alias.name)
                    callback_invoker = alias.name if alias.name in CALLBACK_BUILTINS else None
                    self._bind_name(
                        local_name,
                        alias.name if alias.name in self.dangerous_builtins else None,
                        callback_invoker=callback_invoker,
                        builtin_helper=helper,
                    )
        else:
            for alias in node.names:
                local_name = alias.asname or alias.name
                if node.module == "operator" and f"operator.{alias.name}" in self._uncertain_descriptors:
                    self._bind_name(local_name, None)
                    self._mark_incomplete(_INFERRED_WRITE_REASON)
                    continue
                self._bind_name(
                    local_name,
                    None,
                    callback_invoker=(
                        "operator.call"
                        if node.module == "operator" and alias.name == "call"
                        else f"operator.{alias.name}"
                        if node.module == "operator" and alias.name in {"attrgetter", "methodcaller"}
                        else "functools.reduce"
                        if node.module == "functools" and alias.name == "reduce"
                        else None
                    ),
                    operator_helper=alias.name
                    if node.module == "operator" and alias.name in self._OPERATOR_HELPERS
                    else None,
                    resolver_marker=self._FUNCTOOLS_PARTIAL_MARKER
                    if node.module == "functools" and alias.name == "partial"
                    else None,
                )

    def visit_UnaryOp(self, node: ast.UnaryOp) -> None:
        operand: ast.expr = node.operand
        while isinstance(operand, ast.UnaryOp):
            operand = operand.operand
        self.visit(operand)

    def visit_Assign(self, node: ast.Assign) -> ast.Raise | None:
        self.visit(node.value)
        return self._bind_targets_from_value(node.targets, node.value)

    _LAZY_READS = {"__value__", "__annotations__"} if sys.version_info >= (3, 14) else {"__value__"}

    def _lazy_factory(self, binding: _BuiltinAliasBinding | None) -> bool:
        return bool(
            binding
            and any(fid in self._lazy_values or f"annotations:{fid}" in self._lazy_values for fid, _ in binding[8])
        )

    def _defer_values(self, key: str, values: list[ast.expr]) -> None:
        # Module references remain live even when a factory's frame has closed.
        frame = 0
        for value in values:
            for part in ast.walk(value):
                if not self._reserve_index_work(1):
                    return
                if isinstance(part, ast.Name):
                    frame = max(frame, next(self._visible_scope_indexes(part.id), 0))
        self._lazy_values[key] = values, frame, self._cell_frames.setdefault(frame, object())

    if sys.version_info >= (3, 12):

        def visit_TypeAlias(self, node: ast.TypeAlias) -> None:
            key = f"type:{len(self._lazy_values)}"
            self._defer_values(key, [node.value])
            self._bind_name(node.name.id, None)
            self.function_summary_scopes[-1][node.name.id] = ([], None, ((key, 0),))

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
            self._bind_targets_from_value((node.target,), node.value)
        else:
            self.visit(node.target)
        if self.scope_kinds[-1] in {"module", "class"} and not self.deferred_annotations:
            if sys.version_info >= (3, 14) and self.scope_kinds[-1] == "class" and node.simple:
                self._class_annotations.append(node.annotation)
            # Keep possible effects of a class or module namespace read.
            self._visit_optional(node.annotation)

    def _extend_sequence(self, target: ast.AST, value: ast.AST) -> bool:
        if not isinstance(target, ast.Name):
            return False
        container_identity = self._mutation_identity(target.id, list_only=isinstance(value, ast.List))
        if container_identity is None:
            return False
        additions = self._iterator_slots(value)
        if additions.length == 0:
            if self._sequence_expression_length(value) == 0:
                return True
            if container_identity in self.mutable_sequence_identities:
                self._report_work_limit()
            return False
        aliases = self._lookup_container_alias(target.id)
        bindings = self._sequence_slots(aliases, self._lookup_container_functions(target.id))
        length = bindings.length
        children = self._child_ids(container_identity)
        added = self._child_ids(self._container_expression_identity(value), read=True)
        bindings.extend(additions)
        if bindings.length is not None and bindings.length > sys.maxsize:
            self._report_work_limit()
            return True
        sequence_binding = self._slot_binding(bindings)
        parts = (
            [(children, range(length), 1), (added, range(additions.length), 1)]
            if length is not None and additions.length is not None
            else []
        )
        self._write_augmented_sequence(target, container_identity, sequence_binding[2], sequence_binding[3], parts)
        return True

    def _repeat_sequence(self, target: ast.expr, value: ast.expr) -> bool:
        if not isinstance(target, ast.Name):
            return False
        identity = self._mutation_identity(target.id, list_only=False)
        current = self._lookup_container_alias(target.id)
        length = self._sequence_container_length(current)
        if identity is None or (identity not in self.mutable_sequence_identities and length is None):
            return False
        known, count = self._constant_container_key(value)
        if not known or not isinstance(count, int):
            self._report_work_limit()
            return False
        aliases = self._repeat_sequence_container(current, count)
        functions = self._repeat_sequence_container(self._lookup_container_functions(target.id), count)
        # Keep known callbacks if expansion hit the analysis limit.
        if aliases or functions or isinstance(aliases, _UntrackedSequence):
            children = self._child_ids(identity)
            parts = [(children, range(length), max(count, 0))] if children and length is not None else []
            self._write_augmented_sequence(target, identity, aliases, functions, parts)
        return True

    def _write_augmented_sequence(
        self,
        target: ast.Name,
        identity: int,
        aliases: _ContainerAliases,
        functions: _ContainerFunctions,
        parts: list[tuple[dict[object, int], range, int]],
    ) -> None:
        if identity in self.mutable_sequence_identities:
            if self._replace_container_identity_contents(identity, aliases, functions):
                self._reposition_children(identity, parts)
        else:
            # Tuple operators rebind only the target.
            binding = self._sequence_contents(aliases, functions)
            self._bind_target(target, binding, container_identity=self._indexed_identity(parts))

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        destination = node.target
        if isinstance(destination, ast.Subscript):
            destination = self._subscript_destination(destination)
            if isinstance(destination.slice, ast.Slice):
                self.visit(node.value)
                if self._container_expression_identity(destination.value) in self.mutable_sequence_identities:
                    self._report_work_limit()
                return
        elif isinstance(destination, ast.Attribute):
            self.visit(destination.value)
            if getter := self._property_summary(destination):
                self._analyze_function_call(ast.Call(func=destination, args=[], keywords=[]), summary=getter)
            if self._property_accessors:
                self._capture_callable(destination, destination)

        # Augmented assignment loads before the RHS, then stores back even
        # if evaluating the RHS rebound the destination.
        receiver = self._named_list(destination, capture=True)
        loaded = self._container_expression_identity(receiver)
        mapping = isinstance(node.op, ast.BitOr) and loaded in self.mutable_mapping_identities
        visit_rhs = self._visit_mapping_argument if mapping else self.visit
        visit_rhs(node.value)
        target = self._named_list(receiver)
        if mapping:
            update = ast.Attribute(value=target, attr="update", ctx=ast.Load())
            self._bind_container_call(ast.Call(func=update, args=[node.value], keywords=[]))
        elif (loaded is None and self._container_expression_identity(target) is not None) or not (
            (isinstance(node.op, ast.Add) and self._extend_sequence(target, node.value))
            or (isinstance(node.op, ast.Mult) and self._repeat_sequence(target, node.value))
        ):
            self._bind_target(target, None, receiver_visited=True)
            return
        if target is not destination:
            self._assign_value(destination, self._assignment_value(target), -1)

    def _capture_callable(self, node: ast.expr, value: ast.expr) -> None:
        # Later operands and arguments may rebind the selected name.
        if summary := self._function_summary_for_node(value):
            self._evaluated_callables[-1][node] = _EvaluatedCallable(self._resolve_builtin(value), summary)
        elif isinstance(value, (ast.Constant, ast.UnaryOp)):
            self._evaluated_callables[-1][node] = _EvaluatedCallable(None, None, selected=value)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        prior = self._resolve_builtin(node.target) if self._optional_mutation else None
        self._evaluated_callables[-1].pop(node, None)
        self.visit(node.value)
        self._capture_callable(node, node.value)
        scope_index = len(self.scope_kinds) - 1
        while scope_index > 0 and self.scope_kinds[scope_index] in {"comprehension", "generator"}:
            scope_index -= 1
        self._bind_targets_from_value((node.target,), node.value, scope_index=scope_index)
        if prior and self.limits is not None and self._resolve_builtin(node.target) != prior:
            # Arguments run before the call-state join, so it cannot recover
            # a callback replaced here when the entire argument was skipped.
            self.limits.add(_UNRESOLVED_PROPERTY_REASON)
        if self._is_module_namespace(node.target) and self._resolve_operator_helper(node.target) == "globals()":
            self._selected_namespace = True
            self._evaluated_callables[-1][node] = _EvaluatedCallable(None, None, namespace=True)
        # A later literal element can mutate a named copy before the
        # enclosing container has recorded references to its children.
        if (
            (call := self._evaluated_calls[-1].get(node.value)) is not None
            and call.return_identity in self.mutable_sequence_identities
            and self._reserve_index_work(1)
        ):
            self._referenced_children.add(call.return_identity)

    def visit_Return(self, node: ast.Return) -> None:
        if node.value is not None:
            # Record generator bindings only after resolving deferred slots.
            deferred = isinstance(node.value, ast.GeneratorExp)
            if deferred:
                self.visit(node.value)
            if self.return_binding_stack:
                self.return_binding_stack[-1].append(self._binding_from_expression(node.value))
            if not deferred:
                self.visit(node.value)

    def visit_Yield(self, node: ast.Yield) -> None:
        if node.value is not None:
            if self.yield_binding_stack:
                self.yield_binding_stack[-1].append(self._binding_from_expression(node.value))
            self.visit(node.value)

    def visit_YieldFrom(self, node: ast.YieldFrom) -> None:
        if self.yield_binding_stack:
            self.yield_binding_stack[-1].extend(self._iterator_element_bindings(node.value))
        self.visit(node.value)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            self._unbind_target(target)

    def _argument_default_bindings(
        self, arguments: ast.arguments, *, defining: bool = False
    ) -> dict[str, _DefaultArgumentBinding | None]:
        # Rebinding f with a default such as f() can revisit that same default.
        if arguments in self._resolving_arguments:
            self._report_work_limit()
            return {}
        self._resolving_arguments.add(arguments)
        bindings: dict[str, _DefaultArgumentBinding | None] = {}
        try:
            for name, default in _parameter_defaults(arguments):
                if defining:
                    self.visit(default)
                elif default in self._conflicting_defaults or default in self._captured_defaults:
                    bindings[name] = self._captured_defaults.get(default)
                    continue
                binding = self._binding_from_expression(default)
                identity = self._container_expression_identity(default)
                bindings[name] = binding, identity
                if defining:
                    self._capture_default(default, binding, identity)
                    if self.scope_kinds[-1] == "class" and not isinstance(default, ast.Constant):
                        saved = self._captured_defaults.get(default)
                        if saved is None or (saved[1] is None and not any(saved[0])):
                            self._uncaptured_defaults.setdefault(arguments, set()).add(name)
            return bindings
        finally:
            self._resolving_arguments.remove(arguments)

    def _capture_default(self, default: ast.expr, binding: _BuiltinAliasBinding, identity: int | None) -> None:
        if default in self._conflicting_defaults:
            return
        tracked = self.scope_kinds[-1] == "class" or binding[0] or binding[6] in _PYTHON_BUILTIN_NAMES or binding[8]
        scalar = (
            (tracked or (self.peer_uses and binding[1]))
            and identity is None
            and not (binding[2] or binding[3] or binding[5])
        )
        previous = self._captured_defaults.pop(default, None)
        if previous is not None and (
            previous[1] != identity or (identity is None and not (scalar and previous[0] == binding))
        ):
            # Calls to the same factory may create different defaults for one declaration.
            self._conflicting_defaults.add(default)
            return
        mutable = identity in self.mutable_sequence_identities or identity in self.mutable_mapping_identities
        if mutable or scalar or self._sequence_container_length(binding[2]) is not None:
            # Keep bounded snapshots. Mutable writes publish updates by identity.
            aliases = self._retain_derived_entries(binding[2])
            functions = self._retain_derived_entries(binding[3])
            self._captured_defaults[default] = ((*binding[:2], aliases, functions, *binding[4:]), identity)
            if mutable and identity is not None:
                self._referenced_children.add(identity)

    def _start_definition(self) -> None:
        self._definition_scopes.append(
            _DefinitionScope(
                self.next_container_identity,
                self._uncertain_descriptors.copy(),
                len(self._replaced_properties),
            )
        )

    def _finish_definition(self) -> None:
        self._pop_scope()
        scope = self._definition_scopes.pop()
        self._uncertain_descriptors = scope.descriptors
        self._known_scalar_slots.update(scope.invalidated_slots)
        # Roll back only new entries without copying all prior invalidations.
        while len(self._replaced_properties) > scope.replaced_count:
            self._replaced_properties.popitem()
        state = scope.state
        if state is not None:
            for scopes in state:
                del scopes[len(self.scope_kinds) :]
            self._install_alias_state(state)

    def _fixed_namespace_write(self, call: ast.expr) -> str | None:
        match call:
            case ast.Call(
                func=ast.Attribute(value=owner, attr="__setitem__"),
                args=[ast.Constant(), ast.Name(id=helper)],
                keywords=[],
            ) if self._is_module_namespace(owner):
                return helper
        return None

    def _visit_function_node(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        function_id = str(id(node))
        decorators = []
        for decorator in node.decorator_list:
            self.visit(decorator)
            self._capture_callable(decorator, decorator)
            decorators.append(
                self._resolve_builtin_helper(decorator) if isinstance(decorator, (ast.Name, ast.Attribute)) else None
            )
        # Freeze descriptor provenance before defaults or later statements
        # can rebind its name, even when the same definition is revisited.
        getter = self._descriptor_getters.get(decorators[0] or "") if len(decorators) == 1 else None
        if (getter or decorators == ["property"]) and "property" not in self._uncertain_descriptors:
            function_id = f"property:{function_id}"
            if not getter and self.scope_kinds[-1] == "class":
                match node:
                    case ast.FunctionDef(
                        args=ast.arguments(posonlyargs=[], args=[param], kwonlyargs=[], vararg=None, kwarg=None),
                        body=[ast.Return(value=ast.Name() as global_name)],
                    ) if param.arg != global_name.id and not global_name.id.startswith("__"):
                        self._getter_globals[function_id] = global_name
        elif (
            any(d == "property" or d in self._descriptor_getters for d in decorators)
            and decorators[0] != "staticmethod"
        ):
            getter = None
            function_id = f"wrapped_property:{function_id}"
        default_bindings = self._argument_default_bindings(node.args, defining=True)
        annotations = {}
        if not self.deferred_annotations:
            deferred: list[ast.expr] = []
            for name, annotation in _function_annotations(node):
                if sys.version_info >= (3, 14):
                    deferred.append(annotation)
                else:
                    self.visit(annotation)
                annotations[name] = self._binding_from_expression(annotation)
            if deferred:
                # Re-executing a nested definition creates a fresh function and annotation cache.
                if (
                    self.scope_kinds[-1] == "function"
                    and function_id in self.function_nodes
                    and self._reserve_index_work(1)
                ):
                    function_id = f"{function_id}:{len(self._lazy_values)}"
                self._defer_values(f"annotations:{function_id}", deferred)
                # Inspect possible calls now, but keep their returns out of the enclosing
                # factory's summary and publish writes only on a later read.
                self._push_scope("annotation")
                self._start_definition()
                self.return_binding_stack.append([])
                self.yield_binding_stack.append([])
                for annotation in deferred:
                    self.visit(annotation)
                self.yield_binding_stack.pop()
                self.return_binding_stack.pop()
                self._finish_definition()
        if self.scope_kinds[-1] == "class":
            parent = next(i for i in reversed(range(len(self.scope_kinds))) if self.scope_kinds[i] != "class")
            self._declared_methods[parent][node] = self._method_scopes[-1][2]
            # Descriptor selection precedes defaults and later class-body rebinding.
            outer = decorators[0] if decorators else None
            default = 1 if not decorators and node.name == "__class_getitem__" else _BIND_ON_INSTANCE
            self._method_offsets[node] = {"staticmethod": 0, "classmethod": 1}.get(outer or "", default)
            match node.decorator_list:
                case [ast.Attribute(value=owner, attr=("setter" | "deleter") as kind)]:
                    prop = self._function_summary_for_node(owner)
                    if prop and len(prop[2]) == 1:
                        fid = prop[2][0][0]
                        accessors = self._property_accessors.get(fid)
                        if fid.startswith("property:"):
                            accessors = {"getter": (prop[0], prop[1], ((fid, 1),))}
                        if accessors:
                            self._property_accessors[function_id] = {**accessors, kind: ([], None, ((function_id, 1),))}
        self._bind_name(node.name, None)
        nonlocal_names = self._push_function_scope(node, default_bindings)
        if self.peer_uses and self.scope_kinds[-2] == "module" and not decorators:
            # Like a property, a plain getter reads the global at call time.
            match node.body:
                case [ast.Return(value=ast.Name() as source)] if source.id not in self.alias_scopes[-1]:
                    self._getter_globals[function_id] = source
        # Capture both names of a simple free-container store. Broader
        # capture could hide live fields a caller wrote through an alias.
        free_item_write = False
        if self.scope_kinds[-2] == "module":
            match node.body:
                case [
                    ast.Assign(
                        targets=[ast.Subscript(value=ast.Name(id=container_name), slice=ast.Constant())],
                        value=ast.Name(),
                    )
                ]:
                    free_item_write = container_name not in self.alias_scopes[-1]
        self._start_definition()
        if self.scope_kinds[-2] == "class":
            self._definition_scopes[-1].implicit = (
                node.name.startswith("__") and node.name.endswith("__") and node.name not in {"__init__", "__new__"}
            )
        self.return_binding_stack.append([])
        self.yield_binding_stack.append([])
        terminal = self._visit_statements(node.body)
        return_bindings = self.return_binding_stack.pop()
        if len(return_bindings) > 1 and not (len(node.body) == 1 and isinstance(node.body[0], ast.Return)):
            self._ambiguous_returns.add(function_id)
        yield_bindings = self.yield_binding_stack.pop()
        if self.peer_uses and not yield_bindings and isinstance(terminal, ast.Return) and terminal.value:
            value = terminal.value
            owner = value.func if isinstance(value, ast.Call) else value
            if isinstance(owner, ast.Name):
                # Local classes expire here. Globals remain live until the export.
                self._peer_getters[function_id] = (
                    self._factory_getters(value) if owner.id in self.defined_names[-1] else value
                )
        return_binding = (
            self._iterable_binding(yield_bindings) if yield_bindings else self._merge_bindings(return_bindings)
        )
        effects = sorted(nonlocal_names & self.alias_scopes[-1].keys())
        # A plain function can also be installed as a method.
        global_writes = self._definition_scopes[-1].writes
        global_writes.update(self.global_name_scopes[-1] & self.alias_scopes[-1].keys())
        global_writes.update(effects)
        factory = self._lazy_factory(return_binding)
        if free_item_write or ((factory or global_writes) and self.scope_kinds[-2] != "class"):
            frame = len(self.scope_kinds) - 2
            self._writer_owners[node] = frame, self._cell_frames.setdefault(frame, object())
        if global_writes:
            self._method_writes[function_id] = global_writes
            plain = not decorators or (decorators == ["property"] and function_id.startswith("property:"))
            plain |= len(decorators) == 1 and self._method_offsets.get(node) in (0, 1)
            if self.scope_kinds[-2] == "class":
                self._declared_writers.add(function_id)
            if len(global_writes) == 1 and len(node.body) <= 3 and plain:
                body = node.body
                match body[-1]:
                    case (
                        ast.Return(value=ast.Constant() | ast.Name())
                        | ast.Expr(value=ast.Yield(value=ast.Constant() | None))
                    ):
                        body = body[:-1]
                helper: str | None
                match body:
                    case [
                        ast.Global() | ast.Nonlocal(),
                        ast.Assign(targets=[ast.Name()], value=ast.Name(id=helper))
                        | ast.ImportFrom(module="builtins", level=0, names=[ast.alias(name=helper)]),
                    ]:
                        self._fixed_writes[id(node)] = helper
                    case [ast.Expr(value=call)] if helper := self._fixed_namespace_write(call):
                        self._fixed_writes[id(node)] = helper
        exposed = self._definition_scopes[-1].exposed_globals
        if "*" in global_writes:
            # Clearing a module can expose any shadowed builtin to a surviving method.
            exposed.update(self.dangerous_builtins)
        if exposed:
            self._function_exposures[function_id] = exposed
        if self.scope_kinds[-2] == "class":
            receiver = self._method_receiver(node)
            writes = self._method_aliases.setdefault(node, {})
            if receiver:
                writes.update(self._receiver_aliases(receiver))
        self._finish_definition()
        self.function_nodes[function_id] = node
        self.function_summary_scopes[-1][node.name] = (effects, return_binding, ((function_id, 0),))
        if annotations:
            self._bind_attribute_key(
                (node.name, "__annotations__"), None, container_aliases=self._container_binding(annotations.items())[2]
            )
        self._apply_decorators(node, function_id)
        if getter:
            # Access dispatches to __get__, even if construction rebound this name.
            self.function_summary_scopes[-1][node.name] = getter

    def _apply_decorators(self, node: ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef, function_id: str) -> None:
        for decorator in reversed(node.decorator_list):
            decorator_call = ast.Call(
                func=decorator,
                args=[ast.Name(id=node.name, ctx=ast.Load())],
                keywords=[],
            )
            if builtin := self._resolve_builtin(decorator_call.func):
                self.findings.add(builtin)
            self._analyze_function_call(decorator_call)
            if (identity := self._class_identity(decorator)) is not None:
                self._guard_implicit_writers(identity)
            decorator_binding = self._binding_from_expression(decorator_call)
            if any(decorator_binding):
                self._apply_binding(node.name, decorator_binding, scope_index=-1)
            elif function_id in self._method_writes and self.scope_kinds[-1] != "class":
                # The lambda summary is created after its return binding.
                # Trust it only if it is the decorator's sole possible result.
                target = self._function_summary_for_node(decorator) if node is self._plain_writer_def else None
                if target and len(target[2]) == 1:
                    match self.function_nodes.get(target[2][0][0]):
                        case ast.FunctionDef(
                            decorator_list=[],
                            body=[ast.Return(value=ast.Lambda(body=ast.Constant()) as replacement)],
                        ) if not (replacement.args.defaults or replacement.args.kw_defaults):
                            self._apply_binding(node.name, self._binding_from_expression(replacement), scope_index=-1)
                            continue
                self._uncertain_decorated_writers.add(function_id)

    def _sequence_binding(self, bindings: list[_BuiltinAliasBinding]) -> _BuiltinAliasBinding:
        if not bindings:
            return None, False, _UntrackedSequence(), {}, set(), {}, None, None, ()
        return self._container_binding(
            (self._sequence_index_element(index, len(bindings)), binding) for index, binding in enumerate(bindings)
        )

    def _iterable_binding(self, bindings: list[_BuiltinAliasBinding]) -> _BuiltinAliasBinding:
        return self._container_binding(
            (self._unordered_element(index), binding) for index, binding in enumerate(bindings)
        )

    def _container_binding(self, items: Iterable[tuple[object, _BuiltinAliasBinding]]) -> _BuiltinAliasBinding:
        container: dict[tuple[object, ...], str | None] = {}
        function_container: dict[tuple[object, ...], tuple[tuple[str, int], ...]] = {}
        for key, binding in items:
            if self._container_full(container) or self._container_full(function_container):
                break
            container[(key,)] = binding[0]
            self._copy_container_entries(container, (key,), self._nested_aliases(binding[2]))
            if binding[8]:
                function_container[(key,)] = binding[8]
            self._copy_container_entries(function_container, (key,), binding[3])
        return self._sequence_contents(container, function_container)

    @staticmethod
    def _sequence_contents(aliases: _ContainerAliases, functions: _ContainerFunctions) -> _BuiltinAliasBinding:
        return None, False, aliases, functions, set(), {}, None, None, ()

    def _call_arguments(self, node: ast.Call) -> _CallBindings:
        # The body, return value and attributes must all see the same arguments.
        # Keep them in the caller only for the current statement and branch.
        if node in self._resolving_arguments:
            self._report_work_limit()
            return _CallBindings({})
        call = self._evaluated_calls[-1].setdefault(node, _CallBindings({}))
        if call.arguments is None:
            self._resolving_arguments.add(node)
            try:
                call.arguments = self._expanded_positional_bindings(node), self._expanded_keyword_bindings(node)
            finally:
                self._resolving_arguments.remove(node)
        # Mutations follow the object even when its original name is rebound.
        # Scalar selections are independent snapshots.
        positional, keywords = call.arguments
        for key, identity in call.references.items():
            saved = positional[key] if isinstance(key, int) else keywords[key]
            current = self._refresh_argument(saved, identity)
            if isinstance(key, int):
                positional[key] = current
            else:
                keywords[key] = current
        return call

    def _refresh_argument(self, saved: _BuiltinAliasBinding, identity: int) -> _BuiltinAliasBinding:
        aliases, functions = self._current_argument_contents(identity)
        return (*saved[:2], aliases, functions, *saved[4:])

    def _current_argument_contents(self, identity: int) -> tuple[_ContainerAliases, _ContainerFunctions]:
        # A single mutation can expand every occurrence of a child in a literal.
        # Charge both the original snapshot and the new paths before copying.
        original = self._argument_contents[identity]
        children = self._argument_children.get(identity, {})
        room = self.work.sequence_entries - len(original[0]) - len(original[1])
        changed = {}
        for path, (child, old_aliases, old_functions) in children.items():
            aliases, functions = self._argument_contents[child]
            if aliases is old_aliases and functions is old_functions:
                continue
            cost = 1 + len(aliases) + len(functions)
            if cost > room:
                self._report_work_limit()
                break
            room -= cost
            changed[path] = child, aliases, functions
        if not changed:
            return original
        self.work.sequence_entries = room
        children.update(changed)
        depths = {len(path) for path in changed}

        def keep(entries: dict[_ArgumentPath, _ContainerValue]) -> dict[_ArgumentPath, _ContainerValue]:
            return {path: value for path, value in entries.items() if not any(path[:n] in changed for n in depths)}

        aliases, functions = keep(original[0]), keep(original[1])
        for path, (_, nested_aliases, nested_functions) in changed.items():
            aliases[path] = None
            aliases.update((path + tail, value) for tail, value in nested_aliases.items())
            functions.update((path + tail, value) for tail, value in nested_functions.items())
        self._argument_contents[identity] = aliases, functions
        return aliases, functions

    def _argument_binding(self, node: ast.AST, call: _CallBindings, key: int | str) -> _BuiltinAliasBinding:
        if self.peer_uses and self._reserve_index_work(1):
            call.sources[key] = node
        references = call.references
        binding = self._binding_from_expression(node)
        while isinstance(node, ast.IfExp) and (truth := self._constant_truth(node.test)) is not None:
            node = node.body if truth else node.orelse
        if isinstance(node, ast.NamedExpr):
            node = node.target
        if self._is_module_namespace(node):
            # Argument expansion can bypass visiting the containing literal.
            self._invalidate_namespace_descriptor(None)
        if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript, ast.List, ast.Tuple, ast.Dict, ast.BoolOp)):
            identity = self._container_expression_identity(node)
        else:
            saved = self._evaluated_calls[-1].get(node)
            identity = saved.return_identity if saved is not None else None
        if identity is not None:
            if isinstance(node, (ast.List, ast.Tuple, ast.Dict)) and (
                children := self._literal_argument_references(node)
            ):
                self._argument_children[identity] = {
                    slot: (child, *self._argument_contents[child]) for slot, child in children.items()
                }
            references[key] = identity
            self._argument_contents[identity] = binding[2], binding[3]
        else:
            references.pop(key, None)
        return binding

    def _literal_argument_references(
        self, node: ast.List | ast.Tuple | ast.Dict, prefix: _ArgumentPath = ()
    ) -> dict[_ArgumentPath, int]:
        # A literal containing a list or dict name stores a reference to it.
        # Never replay other elements, which may have side effects.
        items: dict[object, ast.expr] = {}
        if isinstance(node, ast.Dict):
            for key_node, value in zip(node.keys, node.values, strict=True):
                if key_node is None:
                    return {}
                known, key = self._constant_container_key(key_node)
                if not known:
                    return {}
                items[key] = value
        else:
            items = {self._sequence_index_element(i, len(node.elts)): value for i, value in enumerate(node.elts)}
        children: dict[_ArgumentPath, int] = {}
        for slot, value in items.items():
            path = (*prefix, slot)
            if isinstance(value, (ast.List, ast.Tuple, ast.Dict)):
                if len(path) >= self._MAX_CALL_DEPTH:
                    self._report_work_limit()
                    continue
                children.update(self._literal_argument_references(value, path))
            elif (child := self._slot_identity(value, capture=True)) is not None:
                children[path] = child
        return children

    def _expanded_positional_bindings(self, node: ast.Call) -> list[_BuiltinAliasBinding]:
        bindings: list[_BuiltinAliasBinding] = []
        # Synthetic decorator and callback calls reuse already visited expressions.
        call = self._evaluated_calls[-1].setdefault(node, _CallBindings({}))
        evaluate = hasattr(node, "lineno")
        remaining = iter(node.args)
        for argument in remaining:
            if isinstance(argument, ast.Starred) and isinstance(argument.value, (ast.List, ast.Tuple)):
                call.uncertain_unpack |= _starred_sequence(argument.value)
                for element in argument.value.elts:
                    if evaluate:
                        self.visit(element)
                    bindings.append(self._argument_binding(element, call, len(bindings)))
                continue
            if evaluate:
                self.visit(argument)
            if not isinstance(argument, ast.Starred):
                bindings.append(self._argument_binding(argument, call, len(bindings)))
                continue
            elements = self._literal_iterable_elements(argument.value)
            if elements is not None:
                bindings.extend(self._argument_binding(element, call, len(bindings)) for element in elements)
                continue
            aliases = self._resolve_builtin_container(argument.value)
            functions = self._resolve_function_container(argument.value)
            length = self._sequence_container_length(aliases) or self._sequence_container_length(functions)
            call.uncertain_unpack |= length is None
            sequence = self._sequence_slots(
                self._retain_derived_entries(aliases), self._retain_derived_entries(functions)
            )
            if sequence.length is None or (length and len(sequence.slots) < length):
                self._report_work_limit()
                # Only project a bounded prefix. A later argument belongs
                # after the full logical sequence, not after the sample.
                unknown: _BuiltinAliasBinding = None, False, {}, {}, set(), {}, None, None, ()
                bindings.extend(sequence.slots.get(i, unknown) for i in range(len(sequence.slots)))
                if evaluate:
                    for later in remaining:
                        self.visit(later)
                break
            bindings.extend(sequence.slots.values())
        return bindings

    def _expanded_keyword_bindings(self, node: ast.Call) -> dict[str, _BuiltinAliasBinding]:
        bindings: dict[str, _BuiltinAliasBinding] = {}
        call = self._evaluated_calls[-1].setdefault(node, _CallBindings({}))
        evaluate = hasattr(node, "lineno")
        for keyword in node.keywords:
            if keyword.arg is None and isinstance(keyword.value, ast.Dict):
                local_keys: set[str] = set()
                for key_node, value_node in zip(keyword.value.keys, keyword.value.values, strict=True):
                    if evaluate and key_node is not None:
                        self._visit_argument_key(key_node)
                    key = self._constant_string(key_node) if key_node is not None else None
                    if evaluate:
                        self.visit(value_node)
                    # Keys may repeat within one dict but not across arguments.
                    call.uncertain_unpack |= key is None or (key in bindings and key not in local_keys)
                    if key is not None:
                        local_keys.add(key)
                        bindings[key] = self._argument_binding(value_node, call, key)
                continue
            if evaluate:
                self.visit(keyword.value)
            if keyword.arg is not None:
                call.uncertain_unpack |= keyword.arg in bindings
                bindings[keyword.arg] = self._argument_binding(keyword.value, call, keyword.arg)
                continue
            identity = (
                self._lookup_container_identity(keyword.value.id) if isinstance(keyword.value, ast.Name) else None
            )
            call.uncertain_unpack |= (
                identity not in self.mutable_mapping_identities or identity in self._partial_mappings
            )
            container = self._resolve_builtin_container(keyword.value)
            function_container = self._resolve_function_container(keyword.value)
            for path in container:
                call.uncertain_unpack |= len(path) == 1 and (not isinstance(path[0], str) or path[0] in bindings)
                if not path or not isinstance(path[0], str) or len(path) != 1:
                    continue
                child = self._container_child_binding(container, function_container, path[0])
                if child is not None:
                    bindings[path[0]] = child
            for path in function_container:
                if not path or not isinstance(path[0], str) or len(path) != 1 or path[0] in bindings:
                    continue
                child = self._container_child_binding({}, function_container, path[0])
                if child is not None:
                    bindings[path[0]] = child
        return bindings

    def _bind_call_arguments(
        self,
        arguments: ast.arguments,
        call_bindings: list[_BuiltinAliasBinding],
        keyword_bindings: dict[str, _BuiltinAliasBinding],
        references: dict[int | str, int],
        *,
        positional_offset: int = 0,
    ) -> None:
        positional_parameters = [*arguments.posonlyargs, *arguments.args]
        available_parameters = positional_parameters[positional_offset:]
        for index, (argument, binding) in enumerate(zip(available_parameters, call_bindings, strict=False)):
            self._apply_binding(argument.arg, binding, scope_index=-1, container_identity=references.get(index))

        extra_bindings = call_bindings[len(available_parameters) :]
        if arguments.vararg is not None and extra_bindings:
            self._apply_binding(
                arguments.vararg.arg,
                self._sequence_binding(extra_bindings),
                scope_index=-1,
            )

        known_parameters = {
            argument.arg
            for argument in [
                *arguments.args,
                *arguments.kwonlyargs,
            ]
        }
        extra_keywords: dict[str, _BuiltinAliasBinding] = {}
        for name, binding in keyword_bindings.items():
            if name in known_parameters:
                self._apply_binding(name, binding, scope_index=-1, container_identity=references.get(name))
            elif arguments.kwarg is not None:
                extra_keywords[name] = binding
        if arguments.kwarg is not None and extra_keywords:
            self._apply_binding(
                arguments.kwarg.arg,
                self._container_binding(extra_keywords.items()),
                scope_index=-1,
            )

    def _analyze_function_call(
        self,
        node: ast.Call,
        *,
        summary: _FunctionAliasSummary | None = None,
        getter_slots: _InstanceSlots | None = None,
        lazy: bool = False,
        call_args: _CallBindings | None = None,
    ) -> None:
        if summary is None:
            summary = self._function_summary_for_node(node.func)
        if summary is None:
            return
        instance = None
        methods: _MethodMap = {}
        _effects, result, functions = summary
        unbound = bool(node.args or node.keywords) and any(
            not offset
            and isinstance(declared := self.function_nodes.get(fid), _Method)
            and any(scope.get(declared) for scope in self._declared_methods)
            and self._method_offsets.get(declared) != 0
            for fid, offset in functions
        )
        if captured := self._bound_receivers.get(id(summary)):
            methods = captured[1]
        elif unbound and self._reserve_index_work(sum(map(len, self.attribute_function_names))):
            if node.args:
                methods = self._resolve_attribute_function_summaries(node.args[0])
            elif len(node.keywords) == 1 and node.keywords[0].arg is not None:
                methods = self._resolve_attribute_function_summaries(node.keywords[0].value)
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                instance = self._lookup_container_identity(node.func.value.id)
            known = instance in self._instance_identities or self._fresh_instance(node.func.value)
            if known and self._reserve_index_work(sum(map(len, self.attribute_function_names))):
                methods = self._resolve_attribute_function_summaries(node.func.value)
        original = None
        variants: list[_BuiltinAliasState] = []
        # Argument effects happen even if binding fails. Uncertain expansions,
        # decorators and short circuits may skip the body entirely.
        writer = any(fid in self._method_writes and fid in self.function_nodes for fid, _ in functions)
        if writer and call_args is None:
            call_args = self._call_arguments(node)
        optional = bool(call_args and (call_args.uncertain_unpack or self._optional_mutation)) or any(
            fid in self._uncertain_decorated_writers for fid, _ in functions
        )
        # An explicit receiver can introduce a sibling into super()'s lookup.
        optional |= unbound and (not methods or any(("<unknown-base>", 0) in m[2] for m in methods.values()))
        simple = (self._in_try or call_args) and all(
            self._simple_value(arg.value if isinstance(arg, ast.Starred) else arg)
            for arg in chain(node.args, (kw.value for kw in node.keywords))
        )
        # A failed argument skips the body but still reaches cleanup.
        optional |= bool(self._in_try and not simple)
        if optional or len(functions) > 1:
            # All possible callees start after the same argument effects.
            arguments = (call_args or self._call_arguments(node)).arguments
            if not self.work.sequence_entries:
                self._report_work_limit()
                return
            original = self._snapshot_alias_state()
            size = original.size()
            if arguments is not None:
                positional, keywords = arguments
                size += sum(len(b[2]) + len(b[3]) for b in chain(positional, keywords.values()))
            work = size * (len(functions) + optional)
            if work > self.work.sequence_entries:
                self.work.sequence_entries = 0
                self._report_work_limit()
                return
            self.work.sequence_entries -= work
        for function_id, positional_offset in functions:
            reflected = function_id.startswith("reflected:")
            function_id = function_id.removeprefix("reflected:")
            if function_id in self.active_function_calls:
                writes = self._method_writes.get(function_id)
                if writes and self._reserve_index_work(len(writes)):
                    values, keywords = call_args.arguments if call_args and call_args.arguments else ([], {})
                    if any(self._lookup_alias(name) for name in writes) or any(
                        value[0] for value in chain(values, keywords.values())
                    ):
                        self._mark_incomplete(_INFERRED_WRITE_REASON)
                continue
            if f"<metadata:{function_id}>" in self._replaced_properties:
                continue
            function_node = self.function_nodes.get(function_id)
            if function_node is None:
                self._guard_method_writes(function_id)
                continue

            if isinstance(function_node, ast.AsyncFunctionDef) and node in self.discarded_calls:
                continue
            if not self._reserve_call_expansion():
                break
            if original is not None and variants:
                self._restore_alias_state(original, same_call=True)
            default_bindings = self._argument_default_bindings(function_node.args)
            if (
                hasattr(node, "lineno")
                and (actual := self._evaluated_calls[-1].get(node))
                and not actual.may_bind(function_node.args, positional_offset, default_bindings)
            ):
                continue
            self._push_function_scope(function_node, default_bindings, call=node, positional_offset=positional_offset)
            if capture := self._writer_owners.get(function_node):
                parent, token = capture
                frame = len(self.scope_kinds) - 1
                if self._cell_frames.get(parent) is token:
                    self._method_scopes[-1] = (parent, frame, None)
                elif self.global_name_scopes[-1] or any(i >= 0 for i in self._nonlocal_names.get(frame, {}).values()):
                    # A lost capture cannot justify a write to live state.
                    self._mark_incomplete(_UNRESOLVED_PROPERTY_REASON)
                    self._pop_scope()
                    continue
            params = function_node.args.posonlyargs or function_node.args.args
            if methods and params and (positional_offset or unbound):
                for path, method in methods.items():
                    self._bind_attribute_key((params[0].arg, *path), None, function_summary=method)
            if params and getter_slots:
                self._bind_instance_slots(params[0].arg, getter_slots, -1)
            if params and positional_offset and instance in self._instance_identities and getter_slots is None:
                # Copied methods may be stale. Track their implicit receiver
                # for invalidation without committing speculative slot writes.
                self.container_identity_scopes[-1][params[0].arg] = instance
                self.container_identity_scopes[-1][f"<receiver:{instance}>"] = None
            deferred = reflected or lazy or (function_node in self._deferred_bodies and node.func not in self._awaited)
            if deferred:
                self._start_definition()
            self.active_function_calls.add(function_id)
            # A propagated raise proves a reset only when nothing can fail
            # before it, including argument evaluation and handler selection.
            prior = self._raising_call
            self._raising_call = call_args if simple and not deferred and original is None else None
            try:
                if isinstance(function_node, ast.Lambda):
                    returned: ast.expr | None = function_node.body
                    self.visit(function_node.body)
                else:
                    terminal = self._visit_statements(function_node.body)
                    returned = terminal.value if isinstance(terminal, ast.Return) else None
                    if self._raising_call and isinstance(terminal, ast.Raise):
                        self._raising_call.raised = terminal
                if not deferred:
                    self._publish_writes(self._fixed_writes.get(id(function_node)))
                elif summary[0] and self.limits is not None:
                    self.limits.add(_UNRESOLVED_PROPERTY_REASON)
                if function_id not in self._property_accessors and (
                    function_id in self._declared_writers
                    or (isinstance(node.func, ast.Attribute) and not self._explicit_function(node.func))
                ):
                    self._guard_method_writes(function_id)
                if (getters := self._returned_getters(returned, invoked=True)) and (
                    saved := self._evaluated_calls[-2].get(node)
                ):
                    saved.returned_getters = getters
                # Retain a fresh list or a live alias before the callee scope
                # disappears. Return summaries alone store only the slots.
                if (
                    not reflected
                    and len(functions) == 1
                    and returned is not None
                    and (call := self._evaluated_calls[-2].get(node)) is not None
                ):
                    if getter_slots is not None:
                        returned = _selected_expression(returned)
                        # _read_only_getter bounds this tree to 64 nodes. A nested
                        # hook can change the final value without returning it.
                        if self.limits is not None and any(
                            isinstance(part, (ast.Attribute, ast.Subscript))
                            and part is not returned
                            and self._custom_lookup(part)
                            for part in ast.walk(returned)
                        ):
                            self.limits.add(_UNRESOLVED_PROPERTY_REASON)
                    if getter_slots is not None and (dispatch := self._custom_lookup(returned)):
                        # A user-defined lookup need not return the tracked field or slot.
                        self._mark_incomplete(_UNRESOLVED_PROPERTY_REASON)
                        binding = dispatch[1] if dispatch[1] and dispatch[1][6] else result
                        self._evaluated_callables[-2][node.func] = _EvaluatedCallable(
                            binding[0] if binding and dispatch[2] else None, None
                        )
                        continue
                    if result is not None and self._sequence_container_length(result[2]) is not None:
                        call.returned_sequence = result
                    # Names and indexed or attribute references may become lists
                    # only during invocation. A direct name already shares its
                    # argument in _function_return_binding, without a second charge.
                    identity = None
                    direct_name = isinstance(returned, ast.Name) and (
                        isinstance(function_node, ast.Lambda)
                        or (len(function_node.body) == 1 and isinstance(function_node.body[0], ast.Return))
                    )
                    if (
                        call.returned_sequence is None
                        and (not direct_name or getter_slots is not None)
                        and isinstance(returned, (ast.Name, ast.Attribute, ast.Subscript))
                    ):
                        identity = self._container_expression_identity(returned)
                    if function_id not in self._ambiguous_returns:
                        if result and len(result[8]) == 1 and self._lazy_factory(result):
                            # A factory's static return summary predates this invocation.
                            call.returned_sequence = self._binding_from_expression(returned)
                            live_alias = self._function_summary_for_node(returned)
                            self._evaluated_callables[-2][node] = _EvaluatedCallable(None, live_alias)
                        else:
                            self._capture_sequence_return(call, returned, identity)
                        if getter_slots is not None and call.returned_sequence is None:
                            live = self._resolve_builtin(returned)
                            if (
                                self.limits is not None
                                and not live
                                and ((result and result[0]) or node.func in self._invoked_properties)
                                and not self._definite_getter_value(returned)
                            ):
                                self.limits.add(_UNRESOLVED_PROPERTY_REASON)
                            self._evaluated_callables[-2][node.func] = _EvaluatedCallable(
                                live, self._function_summary_for_node(returned)
                            )
                    elif identity in self.mutable_sequence_identities:
                        # Other return sites may refer to a different list.
                        self._report_work_limit()
            finally:
                self._raising_call = prior
                if deferred:
                    # Keep evidence from the body but roll back speculative
                    # mutations. The consumer may execute it later or never.
                    definition = self._definition_scopes[-1]
                    if definition.state and self.limits is not None and (not reflected or definition.exposed_globals):
                        self.limits.add(_UNRESOLVED_PROPERTY_REASON)
                    self._finish_definition()
                    self._guard_method_writes(function_id, implicit=True)
                else:
                    self._pop_scope()
                self.active_function_calls.discard(function_id)
            if original is not None:
                variants.append(self._snapshot_alias_state())
        if original is not None and variants:
            if optional or len(variants) < len(functions):
                for variant in variants:
                    self._retain_builtin_fallbacks(original, variant)
                variants.append(original)
            self._merge_alias_state_variants(original, variants)

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._visit_function_node(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node: ast.Lambda) -> None:
        default_bindings = self._argument_default_bindings(node.args, defining=True)
        self._push_function_scope(node, default_bindings)
        self._start_definition()
        self.visit(node.body)
        return_binding = self._binding_from_expression(node.body)
        function_id = str(id(node))
        if writes := self._definition_scopes[-1].writes:
            self._method_writes[function_id] = writes
            if len(writes) == 1 and (helper := self._fixed_namespace_write(node.body)):
                self._fixed_writes[id(node)] = helper
        self._finish_definition()
        self.function_nodes[function_id] = node
        self.lambda_summaries[id(node)] = ([], return_binding, ((function_id, 0),))

    def _instance_slots(self, receiver: ast.AST) -> _InstanceSlots:
        if isinstance(receiver, ast.Call):
            self._constructor_call_instance_bindings(receiver)
            saved = self._evaluated_calls[-1].get(receiver)
            return saved.instance_slots if saved and saved.instance_slots else {}
        if isinstance(receiver, ast.Name):
            for scope in self._visible_scope_indexes(receiver.id):
                names = self.attribute_container_names[scope]
                if not self._reserve_index_work(len(names)):
                    return {}
                owner = self._attribute_container_name((receiver.id,))
                return {
                    path: (identity, self.container_alias_scopes[scope][name])
                    for path, name in self._attribute_paths(names, owner)
                    if (identity := self.container_identity_scopes[scope].get(name)) is not None
                }
        return {}

    def _bind_instance_slots(self, receiver: str, slots: _InstanceSlots, scope: int) -> None:
        # Share immutable slot snapshots; writes follow the original identity.
        if not self._reserve_index_work(len(slots)):
            return
        for path, (identity, aliases) in slots.items():
            name = self._attribute_container_name((receiver, *path))
            self.attribute_container_names[scope].add(name)
            self.container_identity_scopes[scope][name] = identity
            self.container_alias_scopes[scope][name] = aliases

    def _rebound_receiver(self, node: ast.AST) -> bool:
        # Only aliases made after a name changed share its uncertainty.
        return isinstance(node, ast.Name) and any(
            f"<rebound:{node.id}>" in self.container_identity_scopes[i] for i in self._visible_scope_indexes(node.id)
        )

    def _instance_escaped(self, name: str) -> bool:
        identity = self._lookup_container_identity(name)
        return (
            identity in self._instance_identities
            and f"<escaped-instance:{identity}>" in self.container_identity_scopes[0]
        )

    def _independent_of_field(self, fid: str, changed: str) -> bool:
        if not changed or changed.startswith("__"):
            return False
        # Even differently named attributes can depend on this field through
        # another descriptor. Only bare name returns avoid attribute lookup.
        getter = self.function_nodes.get(fid)
        if not isinstance(getter, ast.FunctionDef) or len(getter.body) > 2:
            return False
        ret = _simple_return(getter.body)
        return ret is not None and isinstance(ret.value, ast.Name)

    def _invalidate_class_properties(self, owner: str, scope: int, changed: str = "") -> None:
        # Invalidate getter summaries copied to existing instances, class
        # aliases and subclasses without changing other classes' getters.
        # Use declaration identities so rebinding a class name cannot
        # detach the getters of an existing subclass or instance.
        root = self.container_identity_scopes[scope].get(self._class_marker(owner))
        if root is None or root == _AMBIGUOUS_CLASS:
            if not self._reserve_index_work(len(self._subclasses)):
                return
            pending = list(self._subclasses)
        else:
            pending = [root]
        visited = set(pending)
        for base in pending:
            for subclass, getters in self._subclasses.get(base, {}).items():
                if not self._reserve_index_work(1 + len(getters)):
                    return
                for fid in getters:
                    if not self._independent_of_field(fid, changed):
                        self._replaced_properties[fid] = None
                if subclass not in visited:
                    pending.append(subclass)
                    visited.add(subclass)
        names = self.attribute_function_names[scope]
        if not self._reserve_index_work(len(names)):
            return
        for path, name in self._attribute_paths(names, self._attribute_function_name((owner,))):
            if method := self.function_summary_scopes[scope].get(name):
                if changed != path[0] and all(self._independent_of_field(fid, changed) for fid, _ in method[2]):
                    continue
                self._invalidate_getters(method)

    def _invalidate_getters(self, summary: _FunctionAliasSummary) -> None:
        for fid, _ in summary[2]:
            if fid in self._method_writes:
                self._replaced_properties[f"method:{fid}"] = None
            if fid.startswith("property:"):
                self._replaced_properties[fid] = None
            elif (
                f"property:{fid}" in self._descriptor_getters
                or getattr(self.function_nodes.get(fid), "name", None) == "__get__"
            ):
                self._replaced_properties[f"property:{fid}"] = None
            else:
                self._replaced_properties[f"method:{fid}"] = None

    def _invalidate_instance_slots(self, owner: ast.AST) -> None:
        if not isinstance(owner, (ast.Name, ast.Subscript)):
            return
        if isinstance(owner, ast.Name) and self._is_class_name(owner):
            self._invalidate_class_properties(owner.id, next(self._visible_scope_indexes(owner.id)))
            return
        instance = self._container_expression_identity(owner)
        if instance is None or instance not in self._instance_identities:
            return
        # A function argument may retain the instance ID without its slots.
        # Deletion can reveal a class attribute. Keep the original list alive,
        # but stop trusting this instance's slot snapshots through every alias.
        if self._snapshot_definition_write(instance):
            self.container_identity_scopes[0][f"<escaped-instance:{instance}>"] = instance

    def _aliases_of(self, identity: int) -> Iterator[tuple[int, str]]:
        for scope, names in enumerate(self.container_identity_scopes):
            for name, candidate in names.items():
                if candidate == identity:
                    yield scope, name

    def _replace_instance_slot(
        self,
        target: ast.Attribute,
        identity: int | None,
        aliases: _ContainerAliases | None,
        builtin: str | None,
        helper: str | None,
        method: _FunctionAliasSummary | None,
    ) -> None:
        assert isinstance(target.value, ast.Name)
        owner, attr = target.value.id, target.attr
        instance = self._lookup_container_identity(owner)
        if instance is None or instance not in self._instance_identities:
            return
        if not self._reserve_index_work(sum(map(len, self.container_identity_scopes))):
            return
        if not self._snapshot_definition_write(instance):
            return
        inferred = any(f"<receiver:{instance}>" in names for names in self.container_identity_scopes)
        # An explicit call may still select the exact function assigned here.
        self.container_identity_scopes[0][f"<overridden:{instance}:{attr}>"] = id(method) if method else None
        reset = (
            self._plain_fields
            and self.scope_kinds == ["module"]
            and helper in _PYTHON_BUILTIN_NAMES
            and instance in self._plain_instances
            and self._builtin_fields.get(attr, False)
        )
        for scope, name in self._aliases_of(instance):
            # Scalars can lack a container slot. Only a definite builtin
            # replacement on an ordinary instance can clear earlier evidence.
            if (builtin or reset) and name in self.alias_scopes[scope]:
                self.attribute_alias_scopes[scope][(name, attr)] = builtin
            slot = self._attribute_container_name((name, attr))
            if slot not in self.container_identity_scopes[scope]:
                continue
            if inferred:
                self._invalidate_instance_slots(ast.Name(id=owner, ctx=ast.Load()))
                return
            self.container_identity_scopes[scope][slot] = identity
            self.container_alias_scopes[scope][slot] = aliases if aliases is not None else {}

    def _instance_bindings_from_constructor(
        self,
        constructor: ast.FunctionDef | ast.AsyncFunctionDef,
        call: ast.Call | None = None,
    ) -> _InstanceBindings:
        positional_arguments = constructor.args.posonlyargs or constructor.args.args
        if not positional_arguments or not self._reserve_call_expansion():
            return {}, {}

        receiver_name = positional_arguments[0].arg
        saved = self._evaluated_calls[-1].get(call) if call is not None else None
        methods = {}
        if saved and call and self._reserve_index_work(sum(map(len, self.attribute_function_names))):
            methods = self._resolve_attribute_function_summaries(call.func)
        default_bindings = self._argument_default_bindings(constructor.args)
        self._push_function_scope(constructor, default_bindings, call=call, positional_offset=1)
        speculative = call is None or ("__new__",) in methods
        if speculative:
            self._start_definition()
        try:
            # Helpers receive an instance even when summarizing the class
            # definition. They must not mistake a slot write for a class edit.
            identity = self._new_instance(methods)
            self.container_identity_scopes[-1][receiver_name] = identity
            if saved:
                saved.return_identity = identity
                for path, method in methods.items():
                    name = self._attribute_function_name((receiver_name, *path))
                    self.alias_scopes[-1][name] = None
                    self.function_summary_scopes[-1][name] = method
                    self.attribute_function_names[-1].add(name)
            self._visit_statements(constructor.body)
            if saved and self._lookup_container_identity(receiver_name) != saved.return_identity:
                self.container_identity_scopes[0][f"<escaped-instance:{identity}>"] = identity
                return {}, {}
            receiver = ast.Name(id=receiver_name, ctx=ast.Load())
            if saved and not self._instance_escaped(receiver_name):
                saved.instance_slots = self._instance_slots(receiver)
            return self._field_aliases((receiver_name,), -1), self._resolve_attribute_containers(receiver)
        finally:
            if speculative:
                # A custom allocator can skip initialization. Preserve live
                # aliases and report any speculative external writes.
                if call and self._definition_scopes[-1].state and self.limits is not None:
                    self.limits.add(_UNRESOLVED_PROPERTY_REASON)
                self._finish_definition()
            else:
                self._pop_scope()

    def _constructor_call_instance_bindings(self, node: ast.Call) -> _InstanceBindings:
        cached = self._evaluated_calls[-1].get(node)
        if cached is not None and cached.instance is not None:
            return cached.instance
        constructor = ast.Attribute(value=node.func, attr="__init__", ctx=ast.Load())
        summary = self._function_summary_for_node(constructor)
        if summary is None:
            return {}, {}
        attributes: dict[tuple[str, ...], str | None] = {}
        containers: dict[tuple[str, ...], _ContainerAliases] = {}
        for fid, _ in summary[2]:
            method = self.function_nodes.get(fid)
            if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            fields, slots = self._instance_bindings_from_constructor(method, node)
            for key, builtin in fields.items():
                if builtin is not None or key not in attributes:
                    attributes[key] = builtin
            for key, contents in slots.items():
                containers[key] = self._merge_container_aliases(containers.get(key, {}), contents)
        result = attributes, containers
        saved = self._evaluated_calls[-1].setdefault(node, _CallBindings({}))
        saved.instance = result
        if len(summary[2]) > 1 and saved.instance_slots:
            saved.instance_slots = None
            self._report_work_limit()
        return result

    def _method_receiver(self, method: _Method) -> str | None:
        params = method.args.posonlyargs or method.args.args
        return params[0].arg if params and not self._has_named_decorator(method, "staticmethod") else None

    def _initialized_attribute(self, cls: ast.ClassDef, init: _Method) -> str | None:
        # Pickle can skip __init__. Only narrow a plain class followed by an
        # immediate call on a fresh instance, with no other entry points.
        if self.peer_uses or not self._module or len(self._module.body) != 2:
            return None
        top, stmt = self._module.body
        method = _fresh_instance_method(cls, stmt) if top is cls else None
        if method is None:
            return None
        match init.body:
            case [ast.Assign(targets=[ast.Attribute(value=ast.Name(id=owner)) as field], value=ast.Name(id=helper))]:
                if (
                    owner != self._method_receiver(init)
                    or helper not in _PYTHON_BUILTIN_NAMES
                    or helper in self.dangerous_builtins
                ):
                    return None
            case _:
                return None
        for node in ast.walk(cls):
            if isinstance(node, ast.FunctionDef) and not node.decorator_list:
                if node is not init and (node.name != method or node.name.startswith("__")):
                    return None
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if any(not isinstance(arg, ast.Constant) for arg in node.args):
                    return None
            elif isinstance(node, ast.Attribute) and node.attr == field.attr and not node.attr.startswith("__"):
                if node is not field and not isinstance(node.ctx, ast.Load):
                    return None
            elif isinstance(node, ast.Name) and not node.id.startswith("__") and node.id != cls.name:
                continue
            elif node is not cls and not isinstance(
                node, (ast.Assign, ast.Expr, ast.Return, ast.arguments, ast.arg, ast.Constant, ast.Load, ast.Store)
            ):
                return None
        return field.attr

    def _receiver_aliases(self, receiver: str) -> dict[tuple[str, ...], str]:
        return {
            path[1:]: value
            for path, value in self.attribute_alias_scopes[-1].items()
            if path[0] == receiver and value is not None
        }

    def _method_references(self, statement: ast.stmt, shadowed: set[str]) -> Iterator[ast.AST]:
        # Defaults and decorators use the defining scope. Only a callable's
        # body sees its parameters and locals, unless it declares a global.
        stack: list[tuple[ast.AST, set[str]]] = [(statement, set())]
        while stack:
            node, local = stack.pop()
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in local:
                shadowed.add(node.id)
                continue
            yield node
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                body = [node.body] if isinstance(node, ast.Lambda) else node.body
                bindings = _ScopeBindings(body)
                if not self._reserve_index_work(len(local) + len(bindings.local_names)):
                    return
                nested = (local | bindings.local_names) - bindings.global_names
                nested.update(arg.arg for arg in ast.iter_child_nodes(node.args) if isinstance(arg, ast.arg))
                inner = set(body)
                stack.extend((child, nested if child in inner else local) for child in ast.iter_child_nodes(node))
            elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                bindings = _ScopeBindings(gen.target for gen in node.generators)
                if not self._reserve_index_work(len(local) + len(bindings.local_names)):
                    return
                nested = local | bindings.local_names
                # Python evaluates only the first iterable in the enclosing scope.
                first = node.generators[0]
                stack.extend((child, nested) for child in ast.iter_child_nodes(node) if child is not first)
                stack.extend((child, local if child is first.iter else nested) for child in ast.iter_child_nodes(first))
            else:
                # A nested class can redirect lookups through its namespace.
                if isinstance(node, ast.ClassDef):
                    local = set()
                stack.extend((child, local) for child in ast.iter_child_nodes(node))

    def _check_late_methods(self) -> None:
        # A write can affect methods of classes defined earlier in this scope.
        scope = len(self.scope_kinds) - 1
        classes = self._late_methods.pop(scope, ())
        writes = self._late_writes.pop(scope, {})
        changed_cells = self._changed_cells.pop(scope, set())
        if not scope:
            changed_cells.update(
                name for name in self._method_uses & self.dangerous_builtins if self._global_rebound(name)
            )
            # A surviving writer can also be reached reflectively, without a
            # load of its name. Overwritten, unread declarations do not count.
            for fid, exposed in self._function_exposures.items():
                node = self.function_nodes[fid]
                summary = self.function_summary_scopes[0].get(getattr(node, "name", ""))
                if fid in self._reachable_functions or (
                    summary and self._reserve_index_work(len(summary[2])) and (fid, 0) in summary[2]
                ):
                    changed_cells.update((exposed & self._method_uses) - self.findings)
        for index, context in enumerate(classes):
            methods, aliases, names, cells, global_reads = context
            names.update(global_reads if not scope else global_reads & self.global_name_scopes[scope])
            changed = {name for name in names if name in writes}
            if self.scope_kinds[scope] != "class" and any(writes[name].classes > index for name in changed):
                if self.limits is not None and any(
                    writes[name].uncertain_classes > index and self._lookup_alias(name) is None for name in changed
                ):
                    self.limits.add(_UNRESOLVED_METHOD_REASON)
                self._push_scope(kind="function")
                for name, binding in cells.items():
                    self._apply_binding(name, binding, scope_index=-1)
                self._check_receiver_calls(methods, aliases, rebound=True)
                self._pop_scope()
            if self.limits is not None and not names.isdisjoint(changed_cells):
                self.limits.add(_UNRESOLVED_METHOD_REASON)
            # Preserve factory locals while watching remaining names for
            # later writes in the enclosing scope. Methods skip class locals.
            if scope:
                local: set[str] = set()
                if self.scope_kinds[scope] == "function":
                    # A global declaration skips every enclosing function frame.
                    global_reads.update(names & self.global_name_scopes[scope])
                    names.difference_update(self.global_name_scopes[scope])
                    local = names.intersection(self.alias_scopes[scope])
                names.difference_update(local)
                cost = len(local) * (len(self.builtins_module_aliases[scope]) + len(self.attribute_alias_scopes[scope]))
                if (names or global_reads) and self._reserve_index_work(cost + len(names) + len(global_reads)):
                    cells.update((name, self._binding_from_name(name, scope)) for name in local)
                    self._late_methods.setdefault(scope - 1, []).append(context)

    def _check_receiver_calls(
        self, methods: list[_Method], aliases: dict[tuple[str, ...], str], *, rebound: bool = False
    ) -> None:
        # Check calls across methods in the lexical environment of the class.
        nested = self._checking_methods
        if not (aliases or rebound) or (nested and not self._reserve_call_expansion()):
            return
        self._checking_methods = True
        new: dict[tuple[str, ...], str] = {}
        for method in methods:
            receiver = self._method_receiver(method)
            if (not receiver and not rebound) or not self._reserve_index_work(len(aliases)):
                continue
            self._push_function_scope(method, self._argument_default_bindings(method.args))
            self._start_definition()
            if receiver:
                self.attribute_alias_scopes[-1].update(((receiver, *path), value) for path, value in aliases.items())
            self.return_binding_stack.append([])
            self.yield_binding_stack.append([])
            # Rechecking a definition is not another invocation of its branches.
            choices = self._sequence_conditions
            prior = choices.intersection(ast.walk(method)) if choices and self._sequence_branch else set()
            self._sequence_conditions.difference_update(prior)
            self._visit_statements(method.body)
            self._sequence_conditions.update(prior)
            if rebound and receiver:
                new.update(self._receiver_aliases(receiver).items() - aliases.items())
            self.yield_binding_stack.pop()
            self.return_binding_stack.pop()
            self._finish_definition()
        self._checking_methods = nested
        if new:
            self._check_receiver_calls(methods, aliases | new)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for decorator in node.decorator_list:
            self.visit(decorator)
            self._capture_callable(decorator, decorator)
        # Resolve each base before later bases and keywords can rebind it.
        parents: dict[int | None, None] = {}
        members: dict[tuple[str, ...], str | None] = {}
        containers: dict[tuple[str, ...], _ContainerAliases] = {}
        methods: _MethodMap = {}
        for base in node.bases:
            self.visit(base)
            parents[self._class_identity(base)] = None
            for key, builtin in self._resolve_attribute_aliases(base).items():
                members.setdefault(key, builtin)
            for key, container_aliases in self._resolve_attribute_containers(base).items():
                containers.setdefault(key, container_aliases)
            for key, inherited in self._resolve_attribute_function_summaries(base).items():
                methods.setdefault(key, inherited)
        metaclass = None
        if any(parent in self._custom_metaclasses for parent in parents):
            self._custom_metaclasses.add(id(node))
        for kw in node.keywords:
            self.visit(kw.value)
            if kw.arg is None or (kw.arg == "metaclass" and not self._is_builtin_helper(kw.value, "type")):
                self._custom_metaclasses.add(id(node))
                if kw.arg == "metaclass":
                    metaclass = self._class_identity(kw.value)
        uncertain_base = (
            _AMBIGUOUS_CLASS in parents or ("__init_subclass__",) in members or ("__init_subclass__",) in methods
        )
        # super() starts with the defining class's bases, before its overrides.
        bases = methods.copy() if methods and self._reserve_index_work(len(methods)) else None
        outer, self._class_annotations = self._class_annotations, []
        self._push_scope(kind="class")
        self._method_scopes[-1] = (*self._method_scopes[-1][:2], bases)
        bindings = _ScopeBindings(node.body)
        self._declare_writes(node, bindings, capture=True)
        previous = self._method_aliases
        self._method_aliases = {}
        self._visit_statements(node.body)
        if self._class_annotations:
            self._defer_values(f"annotations:{id(node)}", self._class_annotations)
        self._class_annotations = outer
        self._publish_writes()
        writes = self._method_aliases
        self._method_aliases = previous
        class_aliases = {
            name: builtin
            for name, builtin in self.alias_scopes[-1].items()
            if not name.startswith(self._ATTRIBUTE_FUNCTION_MARKER)
            and name not in bindings.global_names
            and name not in bindings.nonlocal_names
        }
        class_attributes = self.attribute_alias_scopes[-1]
        exposed = bool(node.keywords) or "<class-locals>" in self.builtins_module_aliases[-1]
        method_nodes = {stmt.name: stmt for stmt in node.body if isinstance(stmt, _Method)}
        # Install each attribute once. A subclass override must not invalidate
        # descriptors copied from the base into unrelated instances.
        for name, builtin in class_aliases.items():
            members[(name,)] = builtin
            containers[(name,)] = self.container_alias_scopes[-1].get(name, {})
            methods.pop((name,), None)
            if summary := self._lookup_function_summary(name)[1]:
                method = method_nodes.get(name)
                offset = self._method_offsets.get(method, _BIND_ON_INSTANCE) if method else _BIND_ON_INSTANCE
                methods[(name,)] = (summary[0], summary[1], tuple((fid, bound or offset) for fid, bound in summary[2]))
        # An unproven field can replace any getter through __set_name__.
        uncertain_setup = uncertain_base or self._OPAQUE_CLASS_MARKER in self.builtins_module_aliases[-1]
        self._pop_scope()
        # A metaclass can write a getter's globals after the class body runs.
        if id(node) in self._custom_metaclasses and self._method_writes:
            if metaclass is None or metaclass == _AMBIGUOUS_CLASS:
                self._invalidate_namespace_descriptor(None)
            else:
                self._guard_implicit_writers(metaclass)
        opaque = (
            any(
                isinstance(base, ast.Name) and self._has_binding_marker(base.id, self._OPAQUE_CLASS_MARKER)
                for base in node.bases
            )
            or uncertain_setup
            or len(node.bases) > 1
            or bool(node.keywords)
            # An initializer assignment can invoke a setter without storing its input.
            or any(self._has_named_decorator(method, "setter") for method in method_nodes.values())
            or any(name in class_aliases or (name,) in methods for name in ("__new__", "__setattr__"))
            or bool(node.decorator_list)
            or any(not self._is_class_name(base) and not self._is_builtin_helper(base, "object") for base in node.bases)
        )
        self._bind_name(node.name, None)
        if opaque:
            self.builtins_module_aliases[-1].add(self._OPAQUE_CLASS_MARKER + node.name)
        getters: set[str] = set()
        for key in members.keys() | containers.keys() | methods.keys():
            summary = methods.get(key)
            if summary and key[0].startswith("__") and key[0].endswith("__"):
                for fid, _ in summary[2]:
                    self._register_protocol_alias(fid, key[0])
                    if fid in self._method_writes:
                        deferred = key[0] not in {"__init__", "__new__"}
                        self._implicit_writers.setdefault(id(node), []).append((fid, deferred))
            if summary and len(parents) > 1:
                # A sibling base may intervene in a cooperative super() call.
                summary = summary[0], summary[1], (*summary[2], ("<unknown-base>", 0))
            if opaque and summary:
                # Keep possible callbacks without writing through ambiguous getters.
                wrapped = tuple(
                    ("wrapped_" + fid if fid.startswith("property:") else fid, offset) for fid, offset in summary[2]
                )
                summary = summary[0], summary[1], wrapped
            if (parents or uncertain_setup) and summary:
                getters.update(fid for fid, _ in summary[2] if fid.startswith(("property:", "wrapped_property:")))
            self._bind_attribute_key(
                (node.name, *key), members.get(key), container_aliases=containers.get(key), function_summary=summary
            )
        # Only later writes to __getattribute__ invalidate installed getters.
        marker = self._class_marker(node.name)
        self.builtins_module_aliases[-1].add(marker)
        self.container_identity_scopes[-1][marker] = id(node)
        if uncertain_setup:
            self._replaced_properties.update(dict.fromkeys(getters))
        for parent in parents:
            if parent is not None and self._reserve_index_work(1 + len(getters)):
                if uncertain_base:
                    # Class creation can invoke inherited hooks without a call.
                    self._guard_implicit_writers(parent)
                self._subclasses.setdefault(parent, {})[id(node)] = getters
        for key, builtin in class_attributes.items():
            self._bind_attribute_key((node.name, *key), builtin)

        # Resolved targets include aliases and conditional alternatives. Keep
        # declarations that could escape through a decorator or class-body read.
        live = {fid for summary in methods.values() for fid, _ in summary[2]}
        retained = [
            m
            for m in writes
            if exposed or m.decorator_list or str(id(m)) in live or str(id(m)) in self._reachable_functions
        ]
        aliases = {key: value for m in retained for key, value in writes[m].items()}
        initializer = method_nodes.get("__init__")
        shadow = self._initialized_attribute(node, initializer) if initializer and any(class_aliases.values()) else None
        for name, builtin in class_aliases.items():
            if builtin is not None and name != shadow:
                aliases.setdefault((name,), builtin)
                aliases.setdefault(("__class__", name), builtin)
        if retained and self._checking_methods:
            # A nested factory can gain risky receiver fields on replay.
            self._check_receiver_calls(retained, aliases)
        elif retained:
            names: set[str] = set()
            global_reads: set[str] = set()
            for method in retained:
                self._reachable_functions.add(str(id(method)))
                parameters = {arg.arg for arg in ast.iter_child_nodes(method.args) if isinstance(arg, ast.arg)}
                local, declared = self._method_bindings[method]
                special = method.name.startswith("__") and method.name.endswith("__")
                match method.body:
                    # A bare return reads the binding without calling it or indexing it.
                    case [ast.Return(value=ast.Name(id=name))] if not special:
                        if name not in parameters:
                            names.add(name)
                        continue
                reads: set[str] = set()
                uses: set[str] = set()
                explicit: set[str] = set()
                stores: set[ast.expr] = set()
                shadowed: set[str] = set()
                reflective = False
                for stmt in method.body:
                    for ref in self._method_references(stmt, shadowed):
                        if isinstance(ref, (ast.Subscript, ast.Attribute)) or (
                            isinstance(ref, ast.Call) and not isinstance(ref.func, ast.Name)
                        ):
                            reflective = True
                        if (special or method.decorator_list) and (
                            (isinstance(ref, ast.Attribute) and isinstance(ref.ctx, ast.Load))
                            or (
                                isinstance(ref, ast.Call)
                                and self._resolve_builtin_helper(ref.func) not in _SCALAR_SHADOWS
                            )
                        ):
                            self._implicit_dispatch = True
                        if isinstance(ref, ast.Subscript) and isinstance(ref.ctx, ast.Store):
                            stores.add(ref.value)
                        elif isinstance(ref, ast.Name) and isinstance(ref.ctx, ast.Load):
                            reads.add(ref.id)
                            if ref not in stores:
                                uses.add(ref.id)
                        elif isinstance(ref, ast.Attribute) and isinstance(ref.ctx, ast.Load):
                            if not isinstance(ref.value, ast.Name) or ref.value.id not in parameters:
                                self._method_fields.add(ref.attr)
                        elif isinstance(ref, ast.Global):
                            # A nested helper can read the global while its
                            # enclosing method still captures a same-named cell.
                            explicit.update(ref.names)
                if reflective:
                    # A module dictionary read bypasses lexical shadowing.
                    explicit.update(shadowed)
                    reads.update(shadowed)
                    uses.update(shadowed)
                free = reads - local - parameters
                names.update(free - declared)
                global_reads.update(reads & explicit)
                self._method_uses.update(uses & (free | explicit))
                if special or method.decorator_list:
                    self._protocol_reads.update(free, reads & explicit)
            optional = (
                (names | global_reads) & _PYTHON_BUILTIN_NAMES & self.alias_scopes[0].keys()
            ) - self.defined_names[0]
            self._check_receiver_calls(retained, aliases, rebound=bool(optional))
            if self._reserve_index_work(1 + len(names) + len(global_reads) + len(aliases)):
                context = _LateClass(retained, aliases, names, {}, global_reads)
                self._late_methods.setdefault(len(self.scope_kinds) - 1, []).append(context)
        instance_attributes, instance_containers = (
            self._instance_bindings_from_constructor(initializer)
            if initializer and initializer in retained
            else ({}, {})
        )
        for key in instance_attributes.keys() | instance_containers.keys():
            # Construction resolves its own overrides. C.callback still sees the class default.
            if len(key) == 1 and class_aliases.get(key[0]):
                continue
            self._bind_attribute_key(
                (node.name, *key),
                instance_attributes.get(key),
                container_aliases=instance_containers.get(key),
            )
        self._apply_decorators(node, str(id(node)))

    def _visit_optional(self, node: ast.AST) -> None:
        prior = self._optional_mutation
        self._optional_mutation = True
        try:
            self.visit(node)
        finally:
            self._optional_mutation = prior

    def visit_Assert(self, node: ast.Assert) -> None:
        # Optimized Python skips the entire assertion.
        self._visit_optional(node.test)
        if node.msg is not None and self._constant_truth(node.test) is not True:
            self._visit_optional(node.msg)

    def _visit_condition(self, test: ast.expr) -> bool | None:
        self.visit(test)
        if isinstance(test, ast.Name) and f"<false:{test.id}>" in self.defined_names[-1]:
            return False
        if self._immediate_test and self._immediate_test[0] is test:
            return self._immediate_test[1]
        if self._sequence_branch and test in self._sequence_conditions:
            # Repeated calls can take different branches at the same site.
            self._report_work_limit()
        if isinstance(test, ast.BoolOp):
            last = self._constant_truth(test.values[-1])
            if last is isinstance(test.op, ast.Or):
                return last  # Both short-circuiting and reaching the last operand agree.
        if isinstance(test, ast.NamedExpr):
            value = test.value
            if isinstance(value, (ast.List, ast.Tuple)) or (isinstance(value, ast.Dict) and None not in value.keys):
                return self._constant_iterable_truth(value)
        return self._constant_truth(test)

    def _arm_can_write(self, node: ast.AST) -> bool:
        # Inspect syntax only: resolving an indexed tuple or a helper here
        # could run its effects before the conditional arm has been selected.
        if not self._reserve_index_work(1) or isinstance(node, ast.NamedExpr):
            return True
        if isinstance(node, ast.Call) and (
            not isinstance(node.func, ast.Name) or not self._is_unshadowed_name(node.func.id)
        ):
            return True
        return any(self._arm_can_write(child) for child in ast.iter_child_nodes(node))

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self._evaluated_callables[-1].pop(node, None)
        truth = self._visit_condition(node.test)
        if (
            truth is None
            and self.mutable_sequence_identities
            and (self._arm_can_write(node.body) or self._arm_can_write(node.orelse))
        ):
            # Visit only the selected arm. The single alternate pass starts
            # with fresh aliases, so neither arm sees writes from the other.
            truth = self._choose_sequence_branch(node.test)
        if truth is not None:
            value = node.body if truth else node.orelse
            self.visit(value)
            self._capture_callable(node, value)
            if self._is_module_namespace(value):
                self._invalidate_namespace_descriptor(None)
        else:
            for arm in (node.body, node.orelse):
                self._visit_optional(arm)
                if self._is_module_namespace(arm):
                    self._invalidate_namespace_descriptor(None)

    def visit_Compare(self, node: ast.Compare) -> None:
        left = node.left
        self.visit(left)
        if self._immediate_test and self._immediate_test[0] is left:
            left = ast.Constant(value=self._immediate_test[1])
        optional = False
        for op, right in zip(node.ops, node.comparators, strict=True):
            if optional:
                self._visit_optional(right)
            else:
                self.visit(right)
            if right is node.comparators[-1]:
                break
            truth = None
            if (
                isinstance(left, ast.Constant)
                and isinstance(right, ast.Constant)
                and not isinstance(op, (ast.Is, ast.IsNot))
            ):
                from .jit_script import _static_late_comparison_value

                truth = _static_late_comparison_value(left, op, right)
            if truth is False:
                break
            optional |= truth is None
            left = right

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        self._evaluated_callables[-1].pop(node, None)
        optional = False
        # Inspect the alternatives without evaluating later operands early.
        sequence = any(
            isinstance(item, (ast.List, ast.ListComp))
            or (
                isinstance(item, ast.Name)
                and self._lookup_container_identity(item.id) in self.mutable_sequence_identities
            )
            for item in node.values
        )
        for value in node.values:
            if optional:
                self._visit_optional(value)
                truth = self._constant_truth(value)
            else:
                truth = self._visit_condition(value)
            identity = self._container_expression_identity(value)
            mutable = identity in self.mutable_sequence_identities
            last = value is node.values[-1]
            if (last or truth is None or truth == isinstance(node.op, ast.Or)) and self._is_module_namespace(value):
                self._invalidate_namespace_descriptor(None)
            if truth is None and not last:
                if mutable:
                    length = self._sequence_expression_length(value)
                    if length is not None:
                        truth = bool(length)
                    else:
                        self._report_work_limit()
                elif sequence and isinstance(value, ast.Name):
                    truth = self._known_truth(value)
                elif sequence and isinstance(value, (ast.Tuple, ast.Set)) and not _starred_sequence(value):
                    truth = bool(value.elts)
                if truth is None and (mutable or sequence):
                    truth = self._choose_sequence_branch(value)
            if last or truth == isinstance(node.op, ast.Or):
                selected = mutable or (not optional and identity in self.mutable_mapping_identities)
                if selected and identity is not None and self._reserve_index_work(1):
                    if optional:
                        self._report_work_limit()
                    # and/or returns the selected object itself. Follow later
                    # writes using the same live slots as argument captures.
                    self._argument_contents[identity] = (
                        self._resolve_builtin_container(value),
                        self._resolve_function_container(value),
                    )
                    self._evaluated_callables[-1][node] = _EvaluatedCallable(None, None, identity)
                elif not optional:
                    self._capture_callable(node, value)
                break
            if truth is None:
                optional = True

    def visit_If(self, node: ast.If) -> ast.stmt | None:
        truth = self._visit_condition(node.test)
        if truth is True:
            return self._visit_statements(node.body)
        if truth is False:
            return self._visit_statements(node.orelse)

        original = self._snapshot_alias_state()
        body_terminal = self._visit_statements(node.body)
        body = self._snapshot_alias_state()

        self._restore_alias_state(original)
        orelse_terminal = self._visit_statements(node.orelse)
        orelse = self._snapshot_alias_state()

        split = False
        if body_terminal is None and orelse_terminal is None:
            # Check every changed binding, even after a split: a later
            # sequence with unknown offsets must still report incomplete work.
            for i, left in enumerate(body.containers):
                for name, entries in left.items():
                    other = orelse.containers[i].get(name)
                    left_id, right_id = body.identities[i].get(name), orelse.identities[i].get(name)
                    if other is not None and (entries is not other or left_id != right_id):
                        split |= self._needs_sequence_replay(entries, other, left_id, right_id)
        if split:
            self._restore_alias_state(body if self._choose_sequence_branch(node.test) else orelse)
            return None
        return self._join_paths(node, original, [(body, body_terminal), (orelse, orelse_terminal)])

    def _join_paths(
        self,
        branch: ast.AST,
        original: _BuiltinAliasState,
        paths: list[tuple[_BuiltinAliasState, ast.stmt | None]],
    ) -> ast.stmt | None:
        # Only paths with the same destination can share subsequent writes.
        # Keep exits separate from fallthrough using the bounded second pass.
        if not paths:
            self._restore_alias_state(original)
            return None
        destinations = {type(end): end for _, end in paths}
        terminal = destinations.get(type(None), paths[0][1])
        writer = self.global_name_scopes[-1] or self._nonlocal_names.get(len(self.scope_kinds) - 1)
        cleanup = isinstance(branch, (ast.Try, ast.TryStar)) and branch.finalbody
        loop_exit = destinations.keys() & {ast.Break, ast.Continue}
        if len(destinations) > 1 and (loop_exit or cleanup or (writer and self.active_function_calls)):
            if len(destinations) > 2:
                self._report_work_limit()
            if self._choose_sequence_branch(branch):
                terminal = next(end for kind, end in destinations.items() if kind is not type(terminal))
        states = [state for state, end in paths if type(end) is type(terminal)]
        if len(states) == 1:
            self._restore_alias_state(states[0])
        elif terminal is None or self._reserve_index_work(sum(state.size() for state in states)):
            self._merge_alias_state_variants(original, states)
        return terminal

    def _bind_match_pattern_from_aliases(
        self,
        pattern: ast.pattern,
        builtin: str | None,
        container: dict[tuple[object, ...], str | None],
        *,
        builtins_module: bool = False,
    ) -> None:
        if isinstance(pattern, ast.MatchOr):
            original = self._snapshot_alias_state()
            variants = []
            for child_pattern in pattern.patterns:
                self._restore_alias_state(original)
                self._bind_match_pattern_from_aliases(
                    child_pattern,
                    builtin,
                    container,
                    builtins_module=builtins_module,
                )
                variants.append(self._snapshot_alias_state())
            self._merge_alias_state_variants(original, variants)
            return
        if isinstance(pattern, ast.MatchAs):
            if pattern.pattern is not None:
                self._bind_match_pattern_from_aliases(
                    pattern.pattern,
                    builtin,
                    container,
                    builtins_module=builtins_module,
                )
            if pattern.name is not None:
                self._bind_name(
                    pattern.name,
                    builtin,
                    builtins_module=builtins_module,
                    container_aliases=container,
                )
            return
        if isinstance(pattern, ast.MatchSequence):
            for index, child_pattern in enumerate(pattern.patterns):
                child = self._container_child_binding(container, {}, index, sequence_only=True)
                self._bind_match_pattern_from_aliases(
                    child_pattern, child[0] if child else None, child[2] if child else {}
                )
            return
        if isinstance(pattern, ast.MatchMapping):
            for key_node, child_pattern in zip(pattern.keys, pattern.patterns, strict=True):
                key_resolved, key = self._constant_container_key(key_node)
                child = self._container_child_binding(container, {}, key) if key_resolved else None
                self._bind_match_pattern_from_aliases(
                    child_pattern, child[0] if child else None, child[2] if child else {}
                )
            if pattern.rest is not None:
                self._bind_name(pattern.rest, None)
            return
        for candidate in ast.walk(pattern):
            name = None
            if isinstance(candidate, (ast.MatchAs, ast.MatchStar)):
                name = candidate.name
            elif isinstance(candidate, ast.MatchMapping):
                name = candidate.rest
            if name is not None:
                self._bind_name(name, None)

    def visit_Match(self, node: ast.Match) -> ast.stmt | None:
        self.visit(node.subject)
        subject = self._binding_from_expression(node.subject)
        pending = original = self._snapshot_alias_state()
        paths: list[tuple[_BuiltinAliasState, ast.stmt | None]] = []
        for case in node.cases:
            self._restore_alias_state(pending)
            pattern = case.pattern
            matched = isinstance(pattern, ast.MatchAs) and pattern.pattern is None
            if (
                isinstance(node.subject, ast.Constant)
                and isinstance(pattern, ast.MatchValue)
                and isinstance(pattern.value, ast.Constant)
            ):
                if node.subject.value != pattern.value.value:
                    continue
                matched = True
            self.visit(pattern)
            self._bind_match_pattern_from_aliases(pattern, subject[0], subject[2], builtins_module=subject[1])
            guard = self._visit_condition(case.guard) if case.guard else True
            if guard is not True:
                if not self._reserve_index_work(self._alias_state().size()):
                    break
                # A failed guard keeps its writes. A failed pattern skips the guard.
                pending = self._snapshot_alias_state() if matched else self._optional_effects(pending)
                if guard is False:
                    continue
            terminal = self._visit_statements(case.body)
            if not self._reserve_index_work(self._alias_state().size()):
                break
            paths.append((self._snapshot_alias_state(), terminal))
            if matched and guard:
                break
        else:
            paths.append((pending, None))
        return self._join_paths(node, original, paths)

    def _visit_loop(self, node: ast.For | ast.AsyncFor | ast.While) -> ast.stmt | None:
        bindings = _ScopeBindings(node.body)
        if isinstance(node, ast.While):
            truth = self._visit_condition(node.test)
        else:
            items = self._literal_iterable_elements(node.iter) if isinstance(node.iter, (ast.List, ast.Tuple)) else None
            width = len(items) if items is not None else self._primitive_iterable_length(node.iter)
            if isinstance(node.iter, ast.Name) and self._lookup_container_identity(node.iter.id) is not None:
                width = self._sequence_expression_length(node.iter)
            # A conditional exit may select different iterations on each path.
            if (width or 0) > 1 and bindings.exits.difference(node.body):
                width = None
            if (
                width is not None
                and isinstance(node, ast.For)
                and isinstance(node.target, (ast.Name, ast.Tuple, ast.List))
                and self._reserve_index_work(width * (self._alias_state().size() if items is not None else 1))
            ):
                # Freeze literal expressions once. A named sequence yields from the
                # original object, but a body write can change its next slot or length.
                cost = sum(1 for _ in ast.walk(node))
                self._visit_mapping_argument(node.iter)
                source = self._slot_identity(node.iter) if isinstance(node.iter, ast.Name) else None
                values = [
                    [
                        (target, self._assignment_value(expr))
                        for target, expr in self._assignment_items(node.target, item)
                    ]
                    for item in items or ()
                ]
                index = 0
                while index < width and self._reserve_index_work(cost + (0 if values else self._alias_state().size())):
                    self._evaluated_callables[-1].clear()
                    if source is not None:
                        aliases, functions = self._argument_contents[source]
                        binding = self._container_child_binding(aliases, functions, index, sequence_only=True)
                        if binding and source in self._known_scalar_slots:
                            binding = (*binding[:6], binding[0] or "<scalar>", *binding[7:])
                        child = self._child_ids(source, read=True).get(index)
                        self._apply_binding_to_target(node.target, binding, identity=child)
                    elif values:
                        for target, value in values[index]:
                            if isinstance(target, ast.Raise):
                                return target
                            self._assign_value(target, value, -1)
                    else:
                        self._bind_target(node.target, None)
                    index += 1
                    end = self._visit_statements(node.body)
                    if isinstance(end, ast.Break):
                        return None
                    if isinstance(end, (ast.Raise, ast.Return)):
                        return end
                    if source is not None:
                        width = self._sequence_container_length(self._argument_contents[source][0])
                        if width is None:
                            self._report_work_limit()
                            break
                return self._visit_statements(node.orelse)
            self.visit(node.iter)
            truth = self._constant_iterable_truth(node.iter)
        if truth is False:
            return self._visit_statements(node.orelse)

        original = self._snapshot_alias_state()
        if not isinstance(node, ast.While):
            self._bind_loop_target_from_iterable(node.target, node.iter)
        terminal = self._visit_statements(node.body)
        body = self._snapshot_alias_state()
        paths: list[tuple[_BuiltinAliasState, ast.stmt | None]] = []
        if not isinstance(terminal, (ast.Break, ast.Return, ast.Raise)):
            # An unknown number of iterations can feed a changed callback back into the body.
            for name in bindings.reads & bindings.local_names:
                alias = body.aliases[-1].get(name)
                if alias in self.dangerous_builtins and alias != original.aliases[-1].get(name):
                    self._mark_incomplete(_INFERRED_WRITE_REASON)
                    break
        if isinstance(terminal, (ast.Return, ast.Raise)):
            paths.append((body, terminal))
        elif any(isinstance(stmt, ast.Break) for stmt in bindings.exits):
            paths.append((body, None))
        # A break bypasses else. A possibly empty loop can reach it directly.
        normal = [original] if truth is None else []
        if not isinstance(terminal, (ast.Return, ast.Raise, ast.Break)) and not (isinstance(node, ast.While) and truth):
            normal.append(body)
        if normal:
            self._merge_alias_state_variants(original, normal)
            end = self._visit_statements(node.orelse)
            paths.append((self._snapshot_alias_state(), end))
        return self._join_paths(node, original, paths)

    visit_For = visit_AsyncFor = visit_While = _visit_loop

    def _visit_with(self, node: ast.With | ast.AsyncWith) -> ast.stmt | None:
        enter, exit_name = ("__aenter__", "__aexit__") if isinstance(node, ast.AsyncWith) else ("__enter__", "__exit__")
        exits: set[bool | None] = set()
        for item in node.items:
            self.visit(item.context_expr)
            # Resolve the exit before entering: the body may replace the manager.
            target = self._special_method(item.context_expr, exit_name)
            summary = self._function_summary_for_node(target, implicit_lookup=True)
            method = self.function_nodes.get(summary[2][0][0]) if summary and len(summary[2]) == 1 else None
            returned = (
                _simple_return(method.body) if isinstance(method, _Method) and not method.decorator_list else None
            )
            target = self._special_method(item.context_expr, enter)
            enter_call = ast.Call(func=target, args=[], keywords=[])
            if builtin := self._resolve_builtin(enter_call.func):
                self.findings.add(builtin)
            if isinstance(node, ast.AsyncWith):
                self._awaited.add(target)
            entry = self._call_arguments(enter_call)
            self._analyze_function_call(enter_call, call_args=entry)
            # Only previously entered managers can suppress this exception.
            if entry.raised:
                terminal: ast.stmt | None = entry.raised
                break
            exits.add(self._constant_truth(returned.value) if returned and returned.value else None)
            if item.optional_vars is not None:
                binding = self._binding_from_expression(enter_call)
                result = binding if any(binding) else None
                self._apply_binding_to_target(item.optional_vars, result, identity=entry.return_identity)
        else:
            terminal = self._visit_statements(node.body)
        if isinstance(terminal, ast.Raise):
            if True in exits:
                return None
            if None in exits:
                state = self._snapshot_alias_state()
                return self._join_paths(node, state, [(state, terminal), (state, None)])
        return terminal

    visit_AsyncWith = visit_With = _visit_with

    def _join_optional(self, before: _BuiltinAliasState, after: _BuiltinAliasState) -> None:
        self._retain_builtin_fallbacks(before, after)
        self._merge_alias_state_variants(before, [before, after])

    def _optional_effects(self, before: _BuiltinAliasState) -> _BuiltinAliasState:
        after = self._alias_state()
        if before == after or not self._reserve_index_work(before.size() + after.size()):
            return before
        self._join_optional(before, after)
        merged = self._alias_state()
        self._install_alias_state(after)
        return merged

    def _exception_type(self, expr: ast.expr | None) -> type[BaseException] | None:
        if not isinstance(expr, ast.Name) or not (helper := self._resolve_builtin_helper(expr)):
            return None
        kind = vars(builtins).get(helper)
        for index in self._visible_scope_indexes(expr.id):
            if self.container_identity_scopes[index].get(f"<exception:{expr.id}>") != id(kind):
                return None
        return kind if isinstance(kind, type) and issubclass(kind, BaseException) else None

    def _exception_types(self, stmt: ast.stmt, group: bool) -> set[type[BaseException]] | None:
        # A plain raise may name a class. ExceptionGroup requires instances.
        if not isinstance(stmt, ast.Raise) or stmt.cause or not stmt.exc:
            return None
        match stmt.exc:
            case ast.Call(func=fn, args=[ast.Constant(value=str()), ast.List(elts=items)], keywords=[]):
                if not group or self._exception_type(fn) is not ExceptionGroup:
                    return None
            case _:
                items = [stmt.exc]
        result: set[type[BaseException]] = set()
        for item in items:
            if isinstance(item, ast.Call):
                # Constructor arguments can select a subclass (OSError)
                # or raise a different exception (SyntaxError).
                if item.keywords or item.args:
                    return None
                item = item.func
            elif item is not stmt.exc:
                return None
            kind = self._exception_type(item)
            if not kind or not issubclass(kind, Exception) or issubclass(kind, (UnicodeError, BaseExceptionGroup)):
                return None
            result.add(kind)
        return result or None

    def visit_Try(self, node: ast.Try | ast.TryStar) -> ast.stmt | None:
        outer_try, self._in_try = self._in_try, True
        original = self._snapshot_alias_state()
        entries = []
        paths: list[tuple[_BuiltinAliasState, ast.stmt | None]] = []
        early = None
        for statement in node.body:
            may_raise = self._statement_may_raise_before_completion(statement)
            before = self._snapshot_alias_state() if node.handlers and may_raise else None
            # A return or raise operand can fail between writes, before a reset.
            prior = self._optional_mutation
            self._optional_mutation |= bool(node.handlers) and isinstance(statement, (ast.Return, ast.Raise))
            args = (
                self._sequence_binding([self._binding_from_expression(argument) for argument in statement.exc.args])
                if isinstance(statement, ast.Raise) and isinstance(statement.exc, ast.Call)
                else None
            )
            terminal = self._visit_statements([statement])
            self._optional_mutation = prior
            if before is not None:
                # A call propagating a known raise has already published its writes.
                raised = isinstance(terminal, ast.Raise) and isinstance(statement, ast.Expr)
                entry = self._snapshot_alias_state() if raised else self._optional_effects(before)
                entries.append((entry, args))
            if terminal is not None:
                break
            # An exception can skip later statements but still execute finally.
            if not node.handlers and may_raise and statement is not node.body[-1]:
                early = self._optional_effects(early) if early else self._snapshot_alias_state()
        if early and early != self._alias_state():
            paths.append((early, ast.Raise()))
        if not isinstance(terminal, ast.Raise) or not node.handlers:
            terminal = terminal or self._visit_statements(node.orelse)
            paths.append((self._snapshot_alias_state(), terminal))
        group = isinstance(node, ast.TryStar)
        remaining = self._exception_types(statement, group) if len(entries) == 1 else None
        if self._raising_call and node.handlers:
            caught = self._exception_type(node.handlers[0].type)
            if (
                len(node.handlers) != 1
                or not remaining
                or not caught
                or not all(issubclass(t, caught) for t in remaining)
            ):
                self._raising_call = None
        # Keep a possible unmatched raise through cleanup. For a known
        # exception, ordinary and starred handlers share the same filter.
        if (
            node.finalbody
            and isinstance(terminal, ast.Raise)
            and remaining is None
            and node.handlers
            and node.handlers[-1].type
        ):
            paths.append((self._snapshot_alias_state(), terminal))
        pending = None
        for entry, args in entries:
            for handler in node.handlers:
                if remaining == set():
                    break
                self._restore_alias_state(entry)
                if handler.type is not None:
                    self.visit(handler.type)
                if remaining is not None:
                    kind = self._exception_type(handler.type)
                    if kind and self._reserve_index_work(len(remaining)):
                        matched = {exc for exc in remaining if issubclass(exc, kind)}
                        if not matched:
                            continue
                        remaining -= matched
                    else:
                        if (
                            handler.type
                            and node.finalbody
                            and self._reserve_index_work(entry.size())
                            and any(any(scope.values()) for scope in entry.aliases)
                        ):
                            # An unresolved handler can skip a reset before cleanup.
                            self._mark_incomplete(_INFERRED_WRITE_REASON)
                        remaining = None
                if handler.name is not None:
                    self._bind_name(handler.name, None)
                    if args is not None:
                        self._bind_attribute_key((handler.name, "args"), None, container_aliases=args[2])
                terminal = self._visit_statements(handler.body)
                if handler.name is not None:
                    self._unbind_target(ast.Name(id=handler.name, ctx=ast.Del()))
                if terminal is not None and not self._reserve_index_work(self._alias_state().size()):
                    break
                if remaining is not None:
                    # Reraises escape only after every matching subgroup has run.
                    entry = self._snapshot_alias_state()
                    pending = terminal or pending
                    paths = [(entry, pending)]
                else:
                    paths.append((self._snapshot_alias_state(), terminal))
                    if group and handler is not node.handlers[-1]:
                        entry = self._optional_effects(entry)
            if remaining:
                paths = [(entry, statement)]
        self._in_try = outer_try
        terminal = self._join_paths(node, original, paths)
        return self._visit_statements(node.finalbody) or terminal

    visit_TryStar = visit_Try

    def _comprehension_sequence(self, binding: _BuiltinAliasBinding, width: int | None) -> _BuiltinAliasBinding:
        if width is None:
            return self._container_binding([(self._sequence_index_element(0, self._SAMPLED_LENGTH), binding)])
        sample = self._sequence_binding([binding])
        if width == 1:
            return sample
        aliases, functions = sample[2], sample[3]
        if len(aliases) == 1 and binding[0] is None and not functions:
            aliases = _UntrackedSequence(width)
        else:
            aliases = self._repeat_sequence_container(aliases, width)
            if functions:
                functions = self._repeat_sequence_container(functions, width)
        return None, False, aliases, functions, set(), {}, None, None, ()

    def _comprehension_result_binding(
        self,
        generators: list[ast.comprehension],
        result_node: ast.AST,
    ) -> _BuiltinAliasBinding | None:
        if not generators:
            return None
        first = generators[0]
        width = self._primitive_iterable_length(first.iter) if len(generators) == 1 and not first.ifs else None
        if width == 0:
            return None
        self._push_scope(kind="comprehension")
        try:
            for generator in generators:
                if self._constant_iterable_truth(generator.iter) is False:
                    return None
                self._bind_loop_target_from_iterable(generator.target, generator.iter)
                if any(self._constant_truth(condition) is False for condition in generator.ifs):
                    return None
            return self._comprehension_sequence(self._binding_from_expression(result_node), width)
        finally:
            self._pop_scope()

    def _dict_comprehension_binding(self, node: ast.DictComp) -> _BuiltinAliasBinding | None:
        if not node.generators:
            return None
        self._push_scope(kind="comprehension")
        try:
            for generator in node.generators:
                if self._constant_iterable_truth(generator.iter) is False:
                    return None
                self._bind_loop_target_from_iterable(generator.target, generator.iter)
                if any(self._constant_truth(condition) is False for condition in generator.ifs):
                    return None
            key_binding = self._binding_from_expression(node.key)
            value_binding = self._binding_from_expression(node.value)
            return self._container_binding((key, value_binding) for key in key_binding[4])
        finally:
            self._pop_scope()

    def _comprehension_copies(
        self, owner: ast.ListComp | ast.GeneratorExp, width: int | None, index: int | None = None, *, eager: bool
    ) -> bool:
        """Track copied children and return whether to publish current callbacks."""
        if not isinstance(owner.elt, ast.Call):
            return True
        call = self._evaluated_calls[-1].get(owner.elt)
        if call is None or not call.shallow_copy or call.return_identity is None:
            return True
        if isinstance(owner, ast.GeneratorExp) and not eager:
            # The source may change before iteration. Keep proven offsets
            # but do not publish creation-time callbacks or child identities.
            self.comprehension_bindings[id(owner)] = self._slot_binding(_SequenceSlots(width, {}))
            self._report_work_limit()
            return False
        # Literal sources evaluate each slot separately. A range has one
        # representative result, but each iteration makes a distinct copy.
        positions: range | tuple[int, ...] = (index,) if index is not None else range(width or 1)
        if len(positions) > self._MAX_SEQUENCE_ENTRIES:
            self._report_work_limit()
            positions = (positions[0], positions[-1])
        if not self._reserve_index_work(len(positions)):
            return True
        if owner not in self._comprehension_ids:
            self._comprehension_ids[owner] = self._new_container_identity(
                mutable_sequence=isinstance(owner, ast.ListComp)
            )
        children = self._literal_children.setdefault(self._comprehension_ids[owner], {})
        for position in positions:
            child = call.return_identity
            if position != positions[0]:
                child = self._copy_identity(child)
            self._referenced_children.add(child)
            children[position] = child
            if width is not None:
                children[position - width] = child
        return True

    def _visit_comprehension(
        self,
        owner: ast.AST,
        generators: list[ast.comprehension],
        result_nodes: tuple[ast.expr, ...],
        *,
        eager: bool = False,
    ) -> None:
        if not generators:
            return

        first_generator, *remaining_generators = generators
        source = first_generator.iter
        size = self._primitive_iterable_length(source)
        # Walrus targets belong to the enclosing scope. Reuse bounded loop
        # execution so later iterations see earlier writes.
        if (
            not remaining_generators
            and not first_generator.ifs
            and not first_generator.is_async
            and (eager or not isinstance(owner, ast.GeneratorExp))
            and (size is not None or isinstance(source, (ast.Name, ast.List, ast.Tuple)))
            and _ScopeBindings(result_nodes).local_names
        ):
            if isinstance(source, ast.Name):
                size = self._sequence_expression_length(source)
            body: list[ast.stmt] = [ast.Expr(value=expr) for expr in result_nodes]
            loop = ast.For(target=first_generator.target, iter=source, body=body, orelse=[])
        else:
            loop = None
            self.visit(source)
        if isinstance(owner, (ast.DictComp, ast.ListComp, ast.GeneratorExp)):
            # An empty source or a false filter exits before evaluating the result.
            self._comprehension_ids.pop(owner, None)
            self.comprehension_bindings[id(owner)] = (
                self._container_binding(()) if isinstance(owner, ast.DictComp) else self._sequence_binding([])
            )
            self.comprehension_function_containers[id(owner)] = {}
        nonempty = bool(size) if size is not None else self._constant_iterable_truth(first_generator.iter)
        if nonempty is False:
            return

        lazy = isinstance(owner, ast.GeneratorExp) and not eager
        self._push_scope(kind="generator" if lazy else "comprehension")
        initial_comprehension_state = self._snapshot_alias_state()
        prior_optional = self._optional_mutation
        try:
            self._optional_mutation |= nonempty is None
            for generator in generators:
                if loop is not None:
                    self._visit_loop(loop)
                    break
                if generator is not first_generator:
                    self.visit(generator.iter)
                    active = self._constant_iterable_truth(generator.iter)
                    if active is False:
                        return
                    self._optional_mutation |= active is None
                self._bind_loop_target_from_iterable(generator.target, generator.iter)
                for condition in generator.ifs:
                    truth = self._visit_condition(condition)
                    if truth is False:
                        return
                    self._optional_mutation |= truth is None
            else:
                for result_node in result_nodes:
                    self.visit(result_node)
            post_comprehension_state = self._snapshot_alias_state()
            exact_elements = (
                self._literal_iterable_elements(first_generator.iter)
                if len(generators) == 1 and not first_generator.ifs
                else None
            )
            if isinstance(owner, ast.DictComp):
                mapping_bindings: dict[object, _BuiltinAliasBinding] = {}
                children: dict[object, int | None] = {}
                for element in exact_elements if exact_elements is not None else (None,):
                    if element is not None:
                        self._restore_alias_state(initial_comprehension_state)
                        self._bind_targets_from_value((first_generator.target,), element)
                    known, key = self._constant_container_key(owner.key)
                    cost = 1 + (len(key) if isinstance(key, str) else 0)
                    if (
                        not known
                        or not self._reserve_index_work(cost)
                        or (key not in children and self._container_full(children))
                    ):
                        if mapping_bindings or self._container_expression_identity(owner.value) is not None:
                            self._report_work_limit()
                        mapping_bindings.clear()
                        children.clear()
                        break
                    mapping_bindings[key] = self._binding_from_expression(owner.value)
                    child = self._container_expression_identity(owner.value)
                    call = self._evaluated_calls[-1].get(owner.value)
                    if children and child is not None and call is not None and call.shallow_copy:
                        # A repeated copy is fresh at each key. Named lists stay shared.
                        child = self._copy_identity(child)
                    children[key] = child
                result = self._container_binding(mapping_bindings.items())
                self.comprehension_bindings[id(owner)] = result
                self.comprehension_function_containers[id(owner)] = result[3]
                self._comprehension_ids[owner] = self._mapping_identity(children, bool(mapping_bindings))
            elif exact_elements is not None and isinstance(owner, (ast.ListComp, ast.GeneratorExp)):
                sequence_bindings: list[_BuiltinAliasBinding] = []
                nested_function_containers = []
                for element in exact_elements:
                    self._restore_alias_state(initial_comprehension_state)
                    self._bind_targets_from_value((first_generator.target,), element)
                    sequence_bindings.append(self._binding_from_expression(result_nodes[0]))
                    if not self._comprehension_copies(
                        owner, len(exact_elements), len(sequence_bindings) - 1, eager=eager
                    ):
                        self._restore_alias_state(post_comprehension_state)
                        return
                    nested_function_containers.append(self._resolve_function_container(result_nodes[0]))
                self.comprehension_bindings[id(owner)] = self._sequence_binding(sequence_bindings)
                functions = dict(self.comprehension_bindings[id(owner)][3])
                for index, nested_container in enumerate(nested_function_containers):
                    item = self._sequence_index_element(index, len(sequence_bindings))
                    self._copy_container_entries(functions, (item,), nested_container)
                self.comprehension_function_containers[id(owner)] = functions
            else:
                binding = self._binding_from_expression(result_nodes[0])
                width = size if not remaining_generators and not first_generator.ifs else None
                if isinstance(owner, (ast.ListComp, ast.GeneratorExp)) and not self._comprehension_copies(
                    owner, width, eager=eager
                ):
                    self._restore_alias_state(post_comprehension_state)
                    return
                result = self._comprehension_sequence(binding, 1 if isinstance(owner, ast.SetComp) else width)
                self.comprehension_bindings[id(owner)] = result
                self.comprehension_function_containers[id(owner)] = result[3]
            self._restore_alias_state(post_comprehension_state)
        finally:
            self._optional_mutation = prior_optional
            if isinstance(owner, ast.GeneratorExp) and not (
                eager
                and nonempty
                and not remaining_generators
                and all(self._constant_truth(condition) for condition in first_generator.ifs)
            ):
                # The generator may escape, or filtering may skip its body.
                self._merge_alias_state_variants(
                    initial_comprehension_state, [initial_comprehension_state, self._alias_state()]
                )
            self._pop_scope()

    def _invalid_call(self, node: ast.Call) -> None:
        # The operands ran, but the operation cannot perform a write.
        self._evaluated_calls[-1].setdefault(node, _CallBindings({})).raised = ast.Raise()

    def visit_Expr(self, node: ast.Expr) -> ast.Raise | None:
        if isinstance(node.value, ast.GeneratorExp):
            # A discarded generator cannot execute its filters or body.
            self.visit(node.value.generators[0].iter)
        else:
            self.visit(node.value)
            if call := self._evaluated_calls[-1].get(node.value):
                return call.raised
        return None

    def visit_ListComp(self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp) -> None:
        self._visit_comprehension(node, node.generators, (node.elt,))

    visit_SetComp = visit_ListComp

    visit_GeneratorExp = visit_ListComp

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node, node.generators, (node.key, node.value))

    @staticmethod
    def _callback_input_too_short(node: ast.Call, invoker: str | None) -> bool:
        if invoker in {"min", "max", "sorted"} and len(node.args) == 1:
            inputs = node.args
        elif invoker in {"map", "filter", "functools.reduce"}:
            inputs = node.args[1:] if invoker == "map" else node.args[1:2]
        else:
            return False
        # Without an initializer, reduce takes the first item as its accumulator.
        required = 2 if invoker == "functools.reduce" and len(node.args) == 2 and not node.keywords else 1
        return any(
            (
                isinstance(arg, (ast.List, ast.Tuple, ast.Set))
                and len(arg.elts) < required
                and not any(isinstance(item, ast.Starred) for item in arg.elts)
            )
            or (isinstance(arg, ast.Dict) and len(arg.keys) < required and None not in arg.keys)
            or (isinstance(arg, ast.Constant) and isinstance(arg.value, (str, bytes)) and len(arg.value) < required)
            for arg in inputs
        )

    def _callback_targets(self, node: ast.Call, callback_invoker: str | None) -> list[ast.AST]:
        if self.work.package_nodes and self._callback_input_too_short(node, callback_invoker):
            # Argument expressions still run and are analyzed by visit_Call.
            return []
        callbacks: list[ast.AST] = []
        if callback_invoker in {"filter", "map", "operator.call", "functools.reduce"} and node.args:
            callbacks.append(node.args[0])
        if callback_invoker in {"max", "min", "sorted"}:
            callbacks.extend(keyword.value for keyword in node.keywords if keyword.arg == "key")
        # methodcaller("__call__")(cb) and attrgetter("__call__")(cb)(...)
        # select the same callback. Match either saved or direct operator helpers.
        for call, kind in ((node, "methodcaller"), (node.func, "attrgetter")):
            match call:
                case ast.Call(func=ast.Call(func=helper, args=[key, *_]), args=[callback, *_]):
                    if (
                        self._resolve_operator_helper(helper) == kind
                        or self._resolve_callback_invoker(helper) == f"operator.{kind}"
                    ) and "__call__" in self._constant_strings(key):
                        callbacks.append(callback)
        return callbacks

    def _callback_arguments(self, node: ast.Call, invoker: str) -> list[list[ast.expr]]:
        limit = self._MAX_CONSTANT_STRING_CANDIDATES
        if invoker == "functools.reduce":
            elements = self._literal_iterable_elements(node.args[1], limit + 1)
            if not elements:
                return []
            initial = (
                node.args[2]
                if len(node.args) >= 3
                else next((kw.value for kw in node.keywords if kw.arg == "initial"), None)
            )
            start = int(initial is None)
            initial = initial or elements[0]
            return [
                [initial if index == start else ast.Constant(value=None), elements[index]]
                for index in range(start, min(start + limit, len(elements)))
            ]
        iterables = []
        for iterable in node.args[1:]:
            elements = self._literal_iterable_elements(iterable, limit)
            if not elements:
                return []
            iterables.append(elements)
        return [list(items) for items in zip(*iterables, strict=False)]

    def _slot_identity(self, node: ast.AST, *, capture: bool = False) -> int | None:
        saved = self._evaluated_callables[-1].get(node)
        if saved is not None:
            return saved.identity if saved.identity in self._argument_contents else None
        if (
            capture
            and isinstance(node, ast.Name)
            and (identity := self._lookup_container_identity(node.id)) is not None
        ):
            self._argument_contents[identity] = (
                self._lookup_container_alias(node.id),
                self._lookup_container_functions(node.id),
            )
            return identity
        return None

    def _visit_argument_slot(self, item: ast.expr) -> None:
        (self._capture_callback_slot or self.visit)(item)
        slots = self._evaluated_callables[-1]
        if item in slots or isinstance(item, (ast.Constant, ast.List, ast.Tuple, ast.Set, ast.Dict)):
            return
        # Scalar selections freeze now. Mutable names keep the original object
        # even if a later entry rebinds the name or writes through another alias.
        identity = self._slot_identity(item, capture=True) if isinstance(item, ast.Name) else None
        slots[item] = _EvaluatedCallable(
            self._resolve_builtin(item),
            self._function_summary_for_node(item),
            identity,
            class_alias=self._class_identity(item),
        )

    def _visit_mapping_argument(self, item: ast.expr) -> None:
        # Freeze values in evaluation order, including nested dict literals
        # and constructors, while keeping references to mutable objects live.
        previous = self._capture_callback_slot
        self._capture_callback_slot = previous or self.visit
        try:
            self._visit_argument_slot(item)
            self._snapshot_literal_entry(item)
        finally:
            self._capture_callback_slot = previous

    def _visit_mapping_spread(self, value: ast.expr) -> None:
        # Choose the source before later arguments can mutate either arm.
        selected = value
        while isinstance(selected, ast.IfExp):
            truth = self._visit_condition(selected.test)
            if truth is None:
                truth = self._choose_sequence_branch(selected.test)
            selected = selected.body if truth else selected.orelse
        self._visit_mapping_argument(selected)
        source = self._slot_identity(selected)
        if source is None and selected is not value:
            source = self._container_expression_identity(selected)
        if source is not None and source in self.mutable_mapping_identities:
            # ** copies the entries, while child objects remain shared.
            snapshot = self._copy_identity(source)
            self._argument_contents[snapshot] = (
                self._resolve_builtin_container(selected),
                self._resolve_function_container(selected),
            )
            self._evaluated_callables[-1][value] = _EvaluatedCallable(None, None, snapshot)

    def _visit_argument_key(self, key: ast.expr) -> None:
        self._visit_argument_slot(key)
        slots = self._evaluated_callables[-1]
        if key in slots:
            # A short expression can resolve to a long string at every slot.
            # Save an empty result on overflow to prevent lookup after rebinding.
            strings = self._constant_strings(key.target if isinstance(key, ast.NamedExpr) else key)
            if (
                len(strings) > self._MAX_CONSTANT_STRING_CANDIDATES
                or sum(map(len, strings)) > self._MAX_CAPTURED_KEY_CHARS
            ):
                self._report_work_limit()
                strings = set()
            slots[key] = slots[key]._replace(strings=strings)

    def visit_List(self, node: ast.List | ast.Tuple | ast.Set | ast.Dict) -> None:
        capture = self._capture_callback_slot is not None or bool(self._resolving_arguments)
        visit = self._visit_argument_slot if capture else self.visit
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if key is None:
                    self._visit_mapping_spread(value)
                    continue
                (self._visit_argument_key if capture else self.visit)(key)
                visit(value)
                self._snapshot_literal_entry(value, packed=True)
        else:
            for item in node.elts:
                visit(item)
                self._snapshot_literal_entry(item, packed=True)

    visit_Tuple = visit_Set = visit_Dict = visit_List

    def _analyze_callback_calls(
        self, node: ast.Call, invoker: str, consumed: bool, *, key: ast.expr | None = None
    ) -> bool:
        callback = key or node.args[0]
        summary = None
        limit = self._MAX_CONSTANT_STRING_CANDIDATES
        if key:
            multiple = len(node.args) > 1
            source = node.args[0]
            items = node.args[: limit + 1] if multiple else self._literal_iterable_elements(source, limit + 1)
            calls = [[item] for item in items or ()]
        else:
            self.visit(callback)
            summary = self._function_summary_for_node(callback)
            calls = self._callback_arguments(node, invoker) if summary else []
        # enumerate and zip return synthetic tuples. Watch their source
        # slots while the ordinary visitor evaluates each wrapper exactly once.
        needed = set()
        pending = [item for args in calls for item in args]
        while pending:
            item = pending.pop()
            if isinstance(item, ast.Tuple) and not hasattr(item, "lineno"):
                pending.extend(item.elts)
            else:
                needed.add(item)
        bindings: dict[ast.expr, _BuiltinAliasBinding] = {}
        captured = _CallBindings({})
        references = captured.references

        def capture(item: ast.expr) -> None:
            self.visit(item)
            if item in needed:
                bindings[item] = self._argument_binding(item, captured, id(item))

        previous = self._capture_callback_slot
        self._capture_callback_slot = capture if calls else previous
        try:
            for argument in node.args if key else node.args[1:]:
                capture(argument)
            if key and items is None:
                source = self._named_list(source, capture=True)
            for keyword in node.keywords:
                capture(keyword.value)
                if keyword.value is key:
                    summary = self._function_summary_for_node(key)
        finally:
            self._capture_callback_slot = previous
        if not summary:
            return False
        if key:
            allowed = {"key"} if multiple else {"key", "reverse" if invoker == "sorted" else "default"}
            if (multiple and invoker == "sorted") or any(k.arg and k.arg not in allowed for k in node.keywords):
                return False
            opaque = any(
                k.arg is None and not (isinstance(k.value, ast.Dict) and not k.value.keys) for k in node.keywords
            )
            if opaque and not self._choose_sequence_branch(node):
                return False
            if items is None:
                source = self._named_list(source)
                length = self._sequence_expression_length(source)
                count = min(limit + 1, length) if length is not None else int(self._choose_sequence_branch(source))
                calls = [
                    [ast.Subscript(value=source, slice=ast.Constant(value=i), ctx=ast.Load())] for i in range(count)
                ]
            if len(calls) > limit:
                self._report_work_limit()
                calls = calls[:limit]

        def value(item: ast.expr) -> _BuiltinAliasBinding:
            if item in bindings:
                saved = bindings[item]
                if (identity := references.get(id(item))) is not None:
                    return self._refresh_argument(saved, identity)
                return saved
            if isinstance(item, ast.Tuple):
                return self._sequence_binding([value(child) for child in item.elts])
            return self._binding_from_expression(item)

        for args in calls:
            values = [value(item) for item in args]
            refs: dict[int | str, int] = {
                index: references[id(item)] for index, item in enumerate(args) if id(item) in references
            }
            call = ast.Call(func=callback, args=args, keywords=[])
            if key:
                ast.copy_location(call, node)
            self._evaluated_calls[-1][call] = _CallBindings(refs, (values, {}), sources=dict(enumerate(args)))
            self._analyze_function_call(call, summary=summary, lazy=invoker in {"map", "filter"} and not consumed)
        return bool(calls)

    def _function_type_descriptor_builtin(self, node: ast.Call) -> str | None:
        if (
            not isinstance(node.func, ast.Attribute)
            or node.func.attr != "__call__"
            or not isinstance(node.func.value, ast.Call)
            or not self._is_builtin_helper(node.func.value.func, "type")
            or len(node.func.value.args) != 1
            or node.func.value.keywords
            or not node.args
        ):
            return None
        return self._resolve_builtin(node.args[0])

    _NAMESPACE_ACCESSOR = "operator:namespace"

    def _capture_namespace_accessor(self, node: ast.Call, invoker: str | None) -> None:
        # Creating the accessor is inert. Retain it as a callable so aliases
        # and containers invalidate namespace assumptions only when used.
        if invoker == "operator.attrgetter":
            exposed = any(
                self._NAMESPACE_ESCAPES.intersection(path.split("."))
                for arg in node.args
                for path in self._constant_strings(arg)
                if self._reserve_index_work(len(path))
            )
        elif invoker == "operator.methodcaller" and len(node.args) == 2:
            exposed = bool(
                "__getattribute__" in self._constant_strings(node.args[0])
                and self._NAMESPACE_ESCAPES.intersection(self._constant_strings(node.args[1]))
            )
        else:
            return
        if exposed:
            self._method_writes[self._NAMESPACE_ACCESSOR] = {"*"}
            self._evaluated_callables[-1][node] = _EvaluatedCallable(None, ([], None, ((self._NAMESPACE_ACCESSOR, 0),)))

    def _reflective_members(self, owner: ast.expr, key: ast.expr) -> set[str]:
        names = self._constant_strings(key)
        # A computed function attribute may expose globals or replace code.
        if (
            not names
            and self.limits is not None
            and ((isinstance(owner, ast.Attribute) and owner.attr == "fget") or self._function_summary_for_node(owner))
        ):
            self.limits.add(_UNRESOLVED_PROPERTY_REASON)
        return names

    def _bind_attribute_setter_call(self, node: ast.Call, helper: str | None) -> None:
        func, args = node.func, node.args
        for arg in chain(args, (kw.value for kw in node.keywords)):
            if helper is None and (identity := self._class_identity(arg)) is not None:
                self._guard_implicit_writers(identity)
                self._invalidate_instance_slots(arg)
            # Builtins can invoke an escaped callback just like user functions.
            if not self._method_writes or helper in {"getattr", "setattr", "delattr", "vars"}:
                continue
            value = arg.value if isinstance(arg, ast.Starred) else arg
            callback = self._function_summary_for_node(value)
            packed = self._resolve_function_container(value)
            if self._reserve_index_work(len(packed) + sum(map(len, packed.values()))):
                for fid, _ in chain(callback[2] if callback else (), chain.from_iterable(packed.values())):
                    self._guard_method_writes(fid, implicit=True)
        if self.scope_kinds[-1] == "class" and helper in {"locals", "vars"} and not args:
            # The live namespace can install a descriptor without a normal assignment.
            self.builtins_module_aliases[-1].add(self._OPAQUE_CLASS_MARKER)
        if (
            helper == "getattr"
            and len(args) >= 2
            and (member := self._constant_string(args[1])) in self._MUTABLE_METADATA
        ):
            self._written_attribute(ast.Attribute(value=args[0], attr=member, ctx=ast.Load()))
        if (helper == "vars" and len(args) == 1) or (helper == "delattr" and len(args) == 2):
            if helper == "delattr" and (member := self._constant_string(args[1])):
                removed = ast.Attribute(value=args[0], attr=member, ctx=ast.Del())
                if self._write_property(removed):
                    return
                self._written_attribute(removed)
            else:
                self._guard_peer_write(args[0])
            self._invalidate_instance_slots(args[0])
        elif isinstance(func, ast.Attribute) and args:
            if func.attr == "__getattribute__":
                owner = args[0] if len(args) == 2 else func.value
                names = self._reflective_members(owner, args[-1])
                if "__dict__" in names:
                    self._guard_peer_write(owner)
                    self._invalidate_instance_slots(owner)
                self._escaped_container_method(owner, names)
                for name in names.intersection(self._MUTABLE_METADATA):
                    self._written_attribute(ast.Attribute(value=owner, attr=name, ctx=ast.Load()))
            elif func.attr in {"__setattr__", "__delattr__"} and helper not in {"setattr", "delattr"}:
                width = 2 if func.attr == "__setattr__" else 1
                if len(args) >= width:
                    owner = args[0] if len(args) > width else func.value
                    self._guard_peer_write(owner)
                    self._invalidate_instance_slots(owner)
                    for name in self._reflective_members(owner, args[-width]):
                        ctx = ast.Del() if width == 1 else ast.Store()
                        self._written_attribute(ast.Attribute(value=owner, attr=name, ctx=ctx))
        if helper != "setattr" or len(args) < 3:
            return
        target, name_node, value = args[:3]
        names = self._reflective_members(target, name_node)
        if len(names) != 1:
            self._guard_peer_write(target)
            self._invalidate_instance_slots(target)
        if names:
            resolved = self._assignment_value(value)
            for name in names:
                self._assign_value(ast.Attribute(value=target, attr=name, ctx=ast.Store()), resolved, -1, value)

    def _snapshot_definition_write(self, container_identity: int) -> bool:
        if self._definition_scopes:
            definition = self._definition_scopes[-1]
            if definition.state is None and container_identity < definition.first_local:
                # Analyze writes inside a definition, but apply them to the
                # enclosing objects only when the function is actually called.
                state = self._alias_state()
                if not self._reserve_index_work(sum(len(scope) for scopes in state for scope in scopes)):
                    return False
                definition.state = state.copy()
        return True

    def _preserves_callbacks(
        self,
        identity: int,
        updated: _ContainerAliases,
        functions: _ContainerFunctions,
        replacement: dict[object, int | None] | None,
    ) -> bool:
        # A shared child can receive a callback later through another name.
        # Even an empty child cannot safely be detached by an inferred write.
        children = self._child_ids(int(identity), read=True)
        if not self._reserve_index_work(len(children) + sum(map(len, self.container_identity_scopes))):
            return False
        if children and (
            replacement is None or any(replacement.get(key, child) != child for key, child in children.items())
        ):
            self._mark_incomplete(_INFERRED_WRITE_REASON)
            return False

        snapshots = [self._argument_contents.get(identity, ({}, {}))]
        for scope, name in chain([(0, f"<list:{identity}>")], self._aliases_of(identity)):
            slots = self.container_alias_scopes[scope].get(name, {})
            targets = self.container_function_scopes[scope].get(name, {})
            snapshots.append((slots, targets))
        unique = {(id(a or None), id(f or None)): (a, f) for a, f in snapshots if a or f}
        for old, targets in unique.values():
            if not self._reserve_index_work(len(old) + len(targets)):
                return False
            # A local function can receive a dangerous callback only at invocation.
            if any(
                value in self.dangerous_builtins and updated.get(path) != value for path, value in old.items()
            ) or any(callees and functions.get(path) != callees for path, callees in targets.items()):
                self._mark_incomplete(_INFERRED_WRITE_REASON)
                return False
        return True

    def _replace_container_identity_contents(
        self,
        container_identity: int,
        container: dict[tuple[object, ...], str | None],
        function_container: dict[tuple[object, ...], tuple[tuple[str, int], ...]],
        *,
        replacement: dict[object, int | None] | None = None,
        known_slots: bool = False,
    ) -> bool:
        if not self._snapshot_definition_write(container_identity):
            return False
        if not known_slots and container_identity in self._known_scalar_slots:
            if self._definition_scopes and container_identity < self._definition_scopes[-1].first_local:
                self._definition_scopes[-1].invalidated_slots.add(container_identity)
            self._known_scalar_slots.discard(container_identity)
        container = self._retain_derived_entries(container)
        function_container = self._retain_derived_entries(function_container)
        if isinstance(container_identity, _InferredReference) and not self._preserves_callbacks(
            container_identity, container, function_container, replacement
        ):
            return False
        if container_identity in self._argument_contents:
            if self._optional_mutation:
                aliases, functions = self._argument_contents[container_identity]
                cost = len(aliases) + len(functions) + len(container) + len(function_container)
                if cost > self.work.sequence_entries:
                    self._report_work_limit()
                    return False
                room = self.work.sequence_entries - cost
                container = self._merge_container_aliases(aliases, container)
                function_container = self._merge_container_functions(functions, function_container)
                self.work.sequence_entries = room
            self._argument_children.pop(container_identity, None)
            self._argument_contents[container_identity] = container, function_container

        if self._nested_container(container_identity) and not self._track_nested_write(container_identity):
            self._literal_children.pop(container_identity, None)
            return False
        if replacement is not None:
            self._write_children(container_identity, replacement)
        elif container_identity in self._literal_children:
            # A reshape can invalidate earlier child positions. Warn on
            # later reads unless the operation installs a new position map.
            self.container_identity_scopes[0][f"<children:{container_identity}>"] = None
        if container_identity in self._referenced_children:
            # Keep current contents in scoped snapshots so branch rollback also
            # restores reads through the parent, even after a name is rebound.
            child_key = f"<list:{container_identity}>"
            self.container_alias_scopes[0][child_key] = container
            self.container_function_scopes[0][child_key] = function_container

        exposed: bool | None = None
        # An implicit method can reinstall a dangerous callback after a later reset.
        writes = None
        if self._definition_scopes and self._definition_scopes[-1].implicit:
            definition = self._definition_scopes[-1]
            if container_identity < definition.first_local and (function_container or any(container.values())):
                writes = definition.writes
        for scope, name in self._aliases_of(container_identity):
            if scope == 0 and writes is not None:
                writes.add(name)
            # An enclosing cell's contents can change without a nonlocal
            # declaration. Check newly reachable slots once across all aliases.
            if (scope == 0 and (self._definition_scopes or name in self._method_uses)) or (
                self.scope_kinds[scope] == "function" and scope < len(self.scope_kinds) - 1
            ):
                if exposed is None:
                    old = self.container_alias_scopes[scope].get(name, {})
                    exposed = self._reserve_index_work(len(container)) and any(
                        value in self.dangerous_builtins and value != old.get(path) for path, value in container.items()
                    )
                if exposed:
                    if scope == 0 and self._definition_scopes:
                        # Sibling readers are only known after installing the class.
                        self._definition_scopes[-1].exposed_globals.add(name)
                    else:
                        self._changed_cells.setdefault(scope, set()).add(name)
            self.container_alias_scopes[scope][name] = container
            self.container_function_scopes[scope][name] = function_container
        return True

    def _set_container_item(self, container_node: ast.Name, container_identity: int, arguments: list[ast.expr]) -> None:
        if len(arguments) != 2 or any(isinstance(arg, ast.Starred) for arg in arguments):
            if container_identity in self.mutable_sequence_identities:
                self._report_work_limit()
            return
        known, key = self._constant_container_key(arguments[0])
        if not known and container_identity in self.mutable_mapping_identities:
            self._invalidate_mapping(container_identity)
            return
        if known and container_identity in self.mutable_sequence_identities:
            length = self._sequence_container_length(
                self._lookup_container_alias(container_node.id)
            ) or self._sequence_container_length(self._lookup_container_functions(container_node.id))
            if not isinstance(key, int) or not length or not -length <= key < length:
                return
        elif known and container_identity not in self.mutable_mapping_identities:
            return
        target = ast.Subscript(value=container_node, slice=arguments[0], ctx=ast.Store())
        self._assign_value(target, self._assignment_value(arguments[1]), -1)

    _LIST_WRITES = frozenset(
        {
            "append",
            "clear",
            "extend",
            "insert",
            "pop",
            "remove",
            "reverse",
            "sort",
            "__delitem__",
            "__iadd__",
            "__imul__",
            "__init__",
            "__setitem__",
        }
    )

    _MAPPING_WRITES = frozenset(
        {"clear", "pop", "popitem", "setdefault", "update", "__delitem__", "__init__", "__ior__", "__setitem__"}
    )
    _MAPPING_READS = frozenset({"get", "__getitem__", "setdefault"})
    _KEY_READS = _MAPPING_READS | {"pop"}
    _CONTAINER_WRITES = _LIST_WRITES | _MAPPING_WRITES
    _CONTAINER_CALLS = _CONTAINER_WRITES | _MAPPING_READS

    _NAMESPACE_DESCRIPTORS = ("list", "tuple", "property", "object")
    _NAMESPACE_WRITES = _MAPPING_WRITES | {"__setattr__", "__delattr__"}
    _NAMESPACE_ESCAPES = frozenset({"__builtins__", "__globals__", "f_builtins", "f_globals", "f_locals"})
    _INSTANCE_ESCAPES = frozenset({"__dict__", "__delattr__", "__setattr__"})

    def _lazy_key(self, owner: ast.expr, *, annotations: bool) -> str:
        source = owner.values[0] if isinstance(owner, ast.BoolOp) and isinstance(owner.op, ast.Or) else owner
        if annotations and (identity := self._class_identity(source)) is not None:
            return f"annotations:{identity}"
        summary = self._function_summary_for_node(source)
        if not summary or len(summary[2]) != 1:
            self._mark_incomplete(_UNRESOLVED_PROPERTY_REASON)
            return ""
        key = summary[2][0][0]
        return f"annotations:{key}" if annotations else key

    def _escaped_container_method(self, owner: ast.expr, methods: set[str]) -> None:
        if self._lazy_values and methods & self._LAZY_READS:
            key = self._lazy_key(owner, annotations="__annotations__" in methods)
            if key in self._lazy_values and key not in self.defined_names[0]:
                values, frame, token = self._lazy_values[key]
                if self._cell_frames.get(frame) is not token:
                    self._mark_incomplete(_UNRESOLVED_PROPERTY_REASON)
                elif self._snapshot_definition_write(0) and self._reserve_call_expansion():
                    # Evaluate once in the declaration's lexical scope.
                    self._push_scope("function")
                    self._method_scopes[-1] = frame, len(self.scope_kinds) - 1, None
                    if len(methods) == 1:
                        self.defined_names[0].add(key)
                    visit = self.visit if len(methods) == 1 else self._visit_optional
                    for value in values:
                        visit(value)
                    self._pop_scope()
        # Reflective dictionaries can escape through arbitrary names, helpers
        # or containers. Later unbound sequence descriptors are no longer proven.
        if methods & self._NAMESPACE_ESCAPES or (
            methods & (self._NAMESPACE_WRITES | {"__dict__"}) and self._is_module_namespace(owner)
        ):
            self._invalidate_namespace_descriptor(None)
        if methods & self._INSTANCE_ESCAPES:
            self._guard_peer_write(owner)
            self._invalidate_instance_slots(owner)
        elif isinstance(owner, ast.Name) and self._lookup_container_identity(owner.id) in self._instance_identities:
            # Saving a bound method loses the implicit receiver at its later
            # call. A possible writer makes this instance's slots uncertain.
            for method in methods:
                name = self._attribute_function_name((owner.id, method))
                summary = self._lookup_function_summary(name)[1]
                if summary and any(
                    offset
                    and not fid.startswith(("property:", "wrapped_property:"))
                    and not self._read_only_getter(fid)
                    and id(self.function_nodes.get(fid)) not in self._fixed_writes
                    for fid, offset in summary[2]
                ):
                    self._invalidate_instance_slots(owner)
                    break
        if not methods & self._CONTAINER_WRITES and "__getitem__" not in methods:
            return
        identity = self._container_expression_identity(owner)
        if "__getitem__" in methods and self.limits is not None and self._child_ids(identity, read=True):
            # An indirect read could hand out a live child without its identity.
            self.limits.add(_INDIRECT_GETITEM_REASON)
        if methods & self._MAPPING_WRITES and identity in self.mutable_mapping_identities:
            self._invalidate_mapping(identity)
        elif methods & self._LIST_WRITES and (
            identity in self.mutable_sequence_identities
            or self._is_builtin_helper(owner, "list")
            or (
                identity is None and self._sequence_container_length(self._resolve_builtin_container(owner)) is not None
            )
        ):
            # A later indirect call can invalidate every position in the snapshot.
            self._report_work_limit()
        elif methods & self._MAPPING_WRITES and self._is_builtin_helper(owner, "dict"):
            self._report_work_limit()

    def visit_Name(self, node: ast.Name) -> None:
        if (
            self.peer_uses
            and isinstance(node.ctx, ast.Load)
            and (self._lookup_alias(node.id) or self._has_callback(self._lookup_container_alias(node.id)))
        ):
            self.peer_uses.callback_reads += 1
        if isinstance(node.ctx, ast.Load) and (self.scope_kinds[-1] == "class" or self._function_exposures):
            summary = self._lookup_function_summary(node.id)[1]
            if summary and self._reserve_index_work(len(summary[2])):
                self._reachable_functions.update(fid for fid, _ in summary[2])
        if node.id == "__builtins__" and isinstance(node.ctx, ast.Load) and self._is_module_namespace(node):
            self._invalidate_namespace_descriptor(None)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self.visit(node.value)
        if self.peer_uses and node.attr in self.dangerous_builtins and self._is_builtins_module(node.value):
            self.peer_uses.callback_reads += 1
        if node.attr in self._MUTABLE_METADATA and isinstance(node.ctx, ast.Load):
            # Introspection exposes mutable defaults and writable closure cells.
            self._written_attribute(node)
        if isinstance(node.ctx, ast.Load) and (getter := self._property_summary(node)):
            replay = [self._read_only_getter(fid) for fid, _ in getter[2]]
            if not all(replay):
                # Reading a property runs its getter even if its value is discarded.
                for fid, _ in getter[2]:
                    self._guard_method_writes(fid)
                if None in replay:
                    possible_callback = node in self._invoked_properties or bool(getter[1] and getter[1][0])
                    self._unresolved_property(node, uncertain=possible_callback)
                    return
                # Never replay speculative writes from a descriptor. Preserve
                # any known return without erasing live callbacks.
                uncertain = node in self._invoked_properties or any(
                    (fn := self.function_nodes.get(fid)) and fn.args in self._uncaptured_defaults
                    for fid, _ in getter[2]
                )
                self._unresolved_property(node, getter[1][0] if getter[1] else None, uncertain=uncertain)
                return
            # A property read invokes the getter on the current state. Reuse
            # the helper call budget and capture the return before scope exit.
            call = ast.Call(func=node, args=[], keywords=[])
            slots = self._instance_slots(node.value)
            instance = self._evaluated_calls[-1].get(node.value)
            if instance and f"<escaped-instance:{instance.return_identity}>" in self.container_identity_scopes[0]:
                self._unresolved_property(node, getter[1][0] if getter[1] else None, uncertain=True)
                return
            self._analyze_function_call(call, summary=getter, getter_slots=slots)
            if (result := self._evaluated_calls[-1].pop(call, None)) and result.returned_sequence is not None:
                if result.return_identity is not None:
                    result.return_identity = _InferredReference(result.return_identity)
                self._evaluated_calls[-1][node] = result
                self._evaluated_callables[-1][node] = _EvaluatedCallable(None, None)
        if isinstance(node.ctx, ast.Load):
            self._escaped_container_method(node.value, {node.attr})

    def _invalidate_mapping(self, identity: int) -> None:
        self._partial_mappings.add(identity)
        self._report_work_limit()
        self._replace_container_identity_contents(identity, {}, {})

    def _bind_container_call(self, node: ast.Call, receiver: ast.expr | None = None) -> None:
        if not isinstance(node.func, ast.Attribute):
            return
        method = node.func.attr
        if method not in self._CONTAINER_CALLS:
            return
        writes = method in self._LIST_WRITES
        owner, args = node.func.value, node.args
        original = node
        descriptor = self._resolve_builtin_helper(owner) if args else None
        if args and descriptor == "dict":
            owner, args = args[0], args[1:]
            node = ast.Call(func=node.func, args=args, keywords=node.keywords)
        elif args and writes and descriptor == "list":
            owner, args = args[0], args[1:]
        if receiver is not None:
            owner = receiver
        if receiver is None or isinstance(owner, ast.Name):
            owner = self._named_list(owner)
        if not isinstance(owner, ast.Name):
            if isinstance(owner, ast.IfExp) and method in self._MAPPING_READS:
                self._save_selection(original, None, None)
            return
        container_name = owner.id
        container_identity = (
            self._mutation_identity(container_name) if writes else self._lookup_container_identity(container_name)
        )
        if container_identity is None:
            return
        mapping = container_identity in self.mutable_mapping_identities
        if (descriptor == "list" and mapping) or (
            descriptor == "dict" and container_identity in self.mutable_sequence_identities
        ):
            self._invalid_call(original)
            return
        if mapping and any(isinstance(a, ast.Starred) for a in args):
            if method in self._MAPPING_WRITES:
                self._invalidate_mapping(container_identity)
            return
        if method == "__setitem__" and not node.keywords:
            self._set_container_item(owner, container_identity, args)
            return
        if method == "clear" and not args and not node.keywords:
            if (
                container_identity in self.mutable_mapping_identities
                or container_identity in self.mutable_sequence_identities
            ):
                empty: _ContainerAliases = (
                    _UntrackedSequence() if container_identity in self.mutable_sequence_identities else {}
                )
                if not self._replace_container_identity_contents(container_identity, empty, {}):
                    return
                if container_identity in self._literal_children:
                    # Clear establishes an empty position map.
                    positions = f"<children:{container_identity}>"
                    self.container_identity_scopes[0][positions] = self._new_container_identity()
            return
        container = self._lookup_container_alias(container_name)
        function_container = self._lookup_container_functions(container_name)
        if container_identity in self.mutable_sequence_identities:
            if method == "extend" and len(args) == 1 and not node.keywords and not isinstance(args[0], ast.Starred):
                self._extend_sequence(owner, args[0])
                return
            if writes and not self._mutate_sequence(
                node, method, args, container_identity, container, function_container
            ):
                self._report_work_limit()
            return
        if container_identity not in self.mutable_mapping_identities:
            return
        if method in {"update", "__init__", "__ior__"}:
            if len(args) > 1 or (method == "__ior__" and (not args or node.keywords)):
                return
            changes, complete = self._mapping_changes(node)
            if not complete:
                self._partial_mappings.add(container_identity)
            if complete and not changes and method != "__ior__":
                return
            updates = self._literal_mapping(node, self._resolve_builtin, self._resolve_nested_aliases)
            function_updates = self._literal_mapping(
                node, self._mapping_targets, self._resolve_function_container, functions=True
            )
            if not complete and (container or self._nested_container(container_identity)):
                # An unknown key can overwrite any child. Discard stale slots
                # while keeping writes known to follow the unknown source.
                self._invalidate_mapping(container_identity)
                container, function_container = {}, {}
                updates = {path: value for path, value in updates.items() if path and path[0] in changes}
                function_updates = {
                    path: value for path, value in function_updates.items() if path and path[0] in changes
                }
            updated_roots = changes.keys() | {path[0] for path in updates if path}
            container = self._replace_mapping_container_entries(container, updates, updated_roots)
            function_container = self._replace_mapping_container_entries(
                function_container, function_updates, updated_roots
            )
            self._replace_container_identity_contents(
                container_identity,
                container,
                function_container,
                replacement=changes,
                known_slots=complete and not args and all(self._known_scalar(kw.value) for kw in node.keywords),
            )
            if method == "__ior__":
                self._evaluated_calls[-1][original] = _CallBindings(
                    {}, return_identity=container_identity, returned_sequence=self._binding_from_expression(owner)
                )
            return
        if node.keywords:
            return
        if (method in self._MAPPING_READS or method in {"pop", "__delitem__"}) and 1 <= len(args) <= 2:
            key_resolved, key = self._constant_container_key(args[0])
            if not key_resolved:
                if method in self._MAPPING_WRITES:
                    self._invalidate_mapping(container_identity)
                elif container_identity in self._literal_children:
                    self._report_work_limit()
                return
            if method != "__delitem__":
                child = self._child_ids(container_identity, read=True).get(key)
                value = self._container_child_binding(container, function_container, key)
                if value is None and (method == "setdefault" or (method in {"get", "pop"} and len(args) == 2)):
                    # Omitted or unknown keys cannot establish absence.
                    if (
                        container_identity in self._partial_mappings
                        or self._container_full(container)
                        or not self.work.sequence_entries
                        or self.work.index_limited
                    ):
                        self._report_work_limit()
                        self._save_selection(original, None, None)
                        return
                    default = args[1] if len(args) == 2 else ast.Constant(None)
                    resolved = self._assignment_value(default)
                    value, child = resolved.binding, resolved.identity
                    if method == "setdefault":
                        target = ast.Subscript(value=owner, slice=args[0], ctx=ast.Store())
                        self._assign_value(target, resolved, -1)
                self._save_selection(original, value, child)
                if method != "pop" or (key,) not in container:
                    return
        elif method == "popitem" and not node.args:
            item = self._last_mapping_item(container, function_container, container_identity)
            if item is None:
                return
            key, result = item
            self._evaluated_calls[-1][original] = result
        else:
            return
        container = self._replace_mapping_container_entries(container, {}, {key})
        function_container = self._replace_mapping_container_entries(function_container, {}, {key})
        self._replace_container_identity_contents(
            container_identity, container, function_container, replacement={key: None}
        )

    def _getitem_descriptor(self, func: ast.expr) -> str | None:
        helper = self._resolve_operator_helper(func) if isinstance(func, (ast.Name, ast.Attribute)) else None
        if helper in {"getitem", "list.__getitem__", "tuple.__getitem__"}:
            return helper.partition(".")[0]
        return None

    def _save_sequence_child(self, node: ast.Call, owner: ast.expr, index: ast.expr, descriptor: str | None) -> None:
        # A positional-only descriptor accepts an empty keyword expansion.
        if any(kw.arg is not None for kw in node.keywords):
            return
        identity = self._container_expression_identity(owner)
        mapping = identity in self.mutable_mapping_identities
        if identity not in self._literal_children or (mapping and descriptor != "getitem"):
            return
        if descriptor in {"list", "tuple"} and (descriptor == "list") != (identity in self.mutable_sequence_identities):
            return
        known, key = self._constant_container_key(index)
        children = self._child_ids(identity, read=True)
        if not known or any(not isinstance(kw.value, ast.Dict) or kw.value.keys for kw in node.keywords):
            if children and self.limits is not None:
                self.limits.add(_INDIRECT_GETITEM_REASON)
            return
        if not mapping and not isinstance(key, int):
            return
        child = children.get(key)
        if child is None:
            return
        rebound = f"<namespace:{identity}>" in self.container_identity_scopes[0]
        if descriptor in self._uncertain_descriptors or rebound:
            # An escaped namespace setter may have replaced the descriptor.
            # Projecting a live child here could erase a proven callback.
            self._mark_incomplete(_INDIRECT_GETITEM_REASON)
            return
        # Project one indexed slot without re-visiting literal elements.
        # Charge retained paths as we would for q[i].
        slot = self._container_child_binding(
            self._resolve_builtin_container(owner),
            self._resolve_function_container(owner),
            key,
            sequence_only=not mapping,
        )
        if slot is not None:
            aliases = self._retain_derived_entries(slot[2])
            functions = self._retain_derived_entries(slot[3])
            # Either the descriptor or the bound receiver may have been
            # replaced through a namespace path we cannot resolve.
            selected = child if descriptor == "getitem" else _InferredReference(child)
            self._save_selection(node, (*slot[:2], aliases, functions, *slot[4:]), selected)

    def _save_selection(self, node: ast.Call, value: _BuiltinAliasBinding | None, child: int | None) -> None:
        # Save the selected callable or live child before later writes can change its slot.
        if value is not None and child is not None:
            self._evaluated_calls[-1][node] = _CallBindings(
                {}, return_identity=child, returned_sequence=self._live_list_binding(value, child)
            )
        self._evaluated_callables[-1][node] = _EvaluatedCallable(
            value[0] if value else None, ([], None, value[8]) if value and value[8] else None
        )

    def _removal_index(self, value: ast.expr, identity: int, container: _ContainerAliases, length: int) -> int | None:
        builtin = self._resolve_builtin(value)
        child = self._lookup_container_identity(value.id) if isinstance(value, ast.Name) else None
        children = self._child_ids(identity, read=True)
        for index in range(length):
            if not self._reserve_index_work(1):
                break
            if child is not None and child == children.get(index):
                return index
            name = container.get((self._sequence_index_element(index, length),))
            # Unknown slots may compare equal, so later matches aren't conclusive.
            if name is None:
                break
            if name == builtin:
                return index
        return None

    def _mutate_sequence(
        self,
        node: ast.Call,
        method: str,
        args: list[ast.expr],
        identity: int,
        container: _ContainerAliases,
        functions: _ContainerFunctions,
    ) -> bool:
        if node.keywords or any(isinstance(arg, ast.Starred) for arg in args):
            return False
        children = self._child_ids(int(identity))
        parts = []
        # Reject read-only calls and invalid indices before walking the slots.
        if (method == "pop" and len(args) <= 1) or (method in {"remove", "__delitem__"} and len(args) == 1):
            length = self._sequence_container_length(container)
            if length is None:
                length = self._sequence_container_length(functions)
            if length is None:
                return False
            if method == "remove":
                key: object = self._removal_index(args[0], identity, container, length)
                if key is None and length:
                    # A successful removal changes the length, but we cannot
                    # attribute a later call to any particular stale slot.
                    self._replace_container_identity_contents(identity, _UntrackedSequence(length - 1), {})
                    return False
            else:
                key = self._constant_container_key(args[0])[1] if args else -1
            if not isinstance(key, int):
                return False
            if not -length <= key < length:
                return True
            index = key % length
            bindings = self._sequence_slots(container, functions)
            popped = bindings.slots.pop(index, None)
            if method == "pop":
                self._save_selection(node, popped, self._child_ids(identity, read=True).get(index))
            bindings.slots = {i - (i > index): value for i, value in bindings.slots.items()}
            if bindings.length is not None:
                bindings.length -= 1
            parts = [(children, range(index), 1), (children, range(index + 1, length), 1)]
        elif (method == "insert" and len(args) == 2) or (method == "append" and len(args) == 1):
            bindings = self._sequence_slots(container, functions)
            if bindings.length is not None:
                index = bindings.length
                if method == "insert":
                    known, key = self._constant_container_key(args[0])
                    if not known or not isinstance(key, int):
                        return False
                    index = max(0, index + key) if key < 0 else min(key, index)
                    bindings.slots = {i + (i >= index): value for i, value in bindings.slots.items()}
                bindings.slots[index] = self._binding_from_expression(args[-1])
                child = self._container_expression_identity(args[-1])
                added: dict[object, int] = {0: child} if child is not None else {}
                if child is not None:
                    self._referenced_children.add(child)
                parts = [
                    (children, range(index), 1),
                    (added, range(1), 1),
                    (children, range(index, bindings.length), 1),
                ]
                bindings.length += 1
        elif method == "reverse" and not args:
            bindings = self._sequence_slots(container, functions)
            bindings.reverse()
            if bindings.length is not None:
                parts = [(children, range(bindings.length)[::-1], 1)]
        else:
            return False
        if bindings.length is not None and bindings.length > sys.maxsize:
            return False
        updated = self._slot_binding(bindings)
        # Appending preserves existing child references at positive indices.
        # Still check prior callback slots before publishing the new positions.
        preserved = method == "append" and bool(parts) and isinstance(identity, _InferredReference)
        if self._replace_container_identity_contents(
            identity, updated[2], updated[3], replacement={} if preserved else None
        ):
            self._reposition_children(identity, parts)
        return True

    def _module_receiver(self, name: str) -> bool:
        return (
            self._class_marker(name) in self.builtins_module_aliases[0]
            or self.container_identity_scopes[0].get(name) in self._instance_identities
        )

    def _bind_namespace_value(self, owner: ast.expr, name: str | None, value: _AssignmentValue | None) -> bool:
        # Eager comprehensions have local loop targets but share module
        # globals. Follow deletions and risky writes, never a speculative reset.
        if not name:
            return False
        if self.scope_kinds[-1] != "module":
            if value is not None and not value.binding[0]:
                return False
            if any(kind != "comprehension" for kind in self.scope_kinds[1:]):
                return False
        if isinstance(owner, ast.Name) and f"<namespace:{owner.id}>" not in self.defined_names[0]:
            return False
        builtins = self._is_builtins_namespace(owner)
        uncertain = "*" in self._uncertain_descriptors or (
            self._selected_namespace and owner is not self._plain_namespace_owner
        )
        if not builtins and not isinstance(owner, ast.Call) and uncertain:
            # An escaped reference may have replaced the receiver or source.
            # Retain risky replacements, but never trust an apparent reset.
            self._mark_incomplete(_UNRESOLVED_PROPERTY_REASON)
            if value and not value.binding[0] and self.alias_scopes[0].get(name):
                return True
        if not builtins and value is None and name in _PYTHON_BUILTIN_NAMES:
            self._remove_name_binding(name, scope_index=0)
            return True
        if not builtins and value and name not in self._NAMESPACE_DESCRIPTORS:
            instance = value.identity in self._instance_identities and bool(value.methods)
            if (instance or self._module_receiver(name)) and not value.binding[0]:
                if instance or (value.class_alias and value.class_alias != _AMBIGUOUS_CLASS and not value.opaque_class):
                    self._assign_value(ast.Name(id=name, ctx=ast.Store()), value, 0)
                else:
                    # Retain the possible getters, without trusting the old receiver.
                    self._invalidate_module_binding(name)
                return True
            container = value.identity is not None and value.identity not in self._instance_identities
            if container or value.binding[0] or value.binding[6]:
                # Only the module name moves. Other aliases retain the old object.
                self._apply_binding(name, value.binding, scope_index=0, container_identity=value.identity)
                return True
        current = self._resolve_builtin_helper(ast.Name(id=name))
        if name != "property" and current != "property" and current not in self._descriptor_getters:
            return False
        if builtins:
            if isinstance(owner, ast.Name) and self._resolve_operator_helper(owner) == "globals()":
                return False
            name = f"<builtins.{name}>"
        if value is None:
            return False
        if value.binding[6] == "property":
            self._bind_name(name, None, builtin_helper="property")
            return True
        if key := self._descriptor_key(value):
            self._bind_name(name, None, builtin_helper=key)
            return True
        return False

    def _descriptor_key(self, value: _AssignmentValue) -> str | None:
        getter = value.methods.get(("__get__",))
        if not value.class_alias or not getter or not getter[2]:
            return None
        fid = getter[2][0][0]
        key = f"property:{fid}"
        if len(getter[2]) == 1 and self._stable_descriptor(value, fid):
            self.function_nodes[key] = self.function_nodes[fid]
        else:
            # Construction and __set_name__ can replace even a simple __get__.
            self._replaced_properties[key] = None
        self._descriptor_getters[key] = getter[0], getter[1], ((key, 1),)
        return key

    def _stable_descriptor(self, value: _AssignmentValue, fid: str) -> bool:
        init = value.methods.get(("__init__",))
        if value.opaque_class or ("__set_name__",) in value.methods or not init or len(init[2]) != 1:
            return False
        constructor = self.function_nodes.get(init[2][0][0])
        if not isinstance(constructor, ast.FunctionDef) or constructor.decorator_list:
            return False
        if len(constructor.body) != 1 or not isinstance(constructor.body[0], ast.Pass):
            return False
        method = self.function_nodes.get(fid)
        if not isinstance(method, ast.FunctionDef) or method.decorator_list or not self._read_only_getter(fid):
            return False
        # Project simple returns independent of the implicit descriptor arguments.
        ret = method.body[-1]
        if not isinstance(ret, ast.Return) or not isinstance(ret.value, (ast.Name, ast.List, ast.Tuple)):
            return False
        params = {arg.arg for arg in method.args.posonlyargs + method.args.args}
        return len(params) == 3 and not any(
            isinstance(item, ast.Name) and item.id in params for item in ast.walk(ret.value)
        )

    def _same_builtin(self, name: str, helper: str | None, scope: int = 0) -> bool:
        return (
            helper in _PYTHON_BUILTIN_NAMES
            and helper not in self._shadowed_builtins
            and name in self.defined_names[scope]
            and self.alias_scopes[scope].get(name) is None
            and f"{self._builtin_helper_marker_prefix(name)}{helper}" in self.builtins_module_aliases[scope]
        )

    def _register_protocol_alias(self, fid: str, name: str) -> None:
        # An installed protocol can invoke an inherited or module-level
        # function that was never declared under the special method name.
        fn = self.function_nodes.get(fid)
        if fn is None or fid in self._protocol_aliases:
            return
        if getattr(fn, "name", None) == name and any(fn in group for group in self._declared_methods):
            return
        self._protocol_aliases.add(fid)
        self._implicit_dispatch = True
        scope = _ScopeBindings([fn.body] if isinstance(fn, ast.Lambda) else fn.body)
        parameters = {arg.arg for arg in ast.iter_child_nodes(fn.args) if isinstance(arg, ast.arg)}
        reads = scope.reads - scope.local_names - parameters
        self._protocol_reads.update(reads)
        self._deferred_reads.update(reads)

    def _guard_implicit_writers(self, identity: int) -> None:
        # Python can invoke special methods without a visible method call.
        writers = self._implicit_writers.get(identity)
        if writers and self._reserve_index_work(len(writers)):
            for fid, deferred in writers:
                self._guard_method_writes(fid, implicit=deferred)

    def _guard_method_writes(self, fid: str, *, implicit: bool = False) -> None:
        if fid == self._NAMESPACE_ACCESSOR:
            self._invalidate_namespace_descriptor(None)
            return
        for name in self._method_writes.get(fid, ()):
            if not self._reserve_index_work(1):
                return
            method = self.function_nodes[fid]
            # A simple forwarding callback reads its helper when invoked.
            match method.body:
                case [ast.Expr(value=ast.Call() as call)] | (ast.Call() as call):
                    if isinstance(call.func, ast.Name) and not (call.args or call.keywords):
                        target = self.function_summary_scopes[0].get(call.func.id)
                        if target and len(target[2]) == 1:
                            method = self.function_nodes.get(target[2][0][0], method)
            helper = self._fixed_writes.get(id(method))
            if helper and isinstance(method, ast.FunctionDef) and isinstance(method.body[0], ast.Nonlocal):
                # The receiver's lexical cell need not match the module or caller.
                if (
                    not implicit
                    and method.name == "__init__"
                    and any(
                        method in methods and self._same_builtin(name, helper, i)
                        for i, methods in enumerate(self._declared_methods)
                    )
                ):
                    continue
                helper = None
            if implicit and self._snapshot_definition_write(0):
                # The instance can trigger a later write even after a definite assignment.
                markers = self.container_identity_scopes[0]
                key = f"<implicit:{name}>"
                markers[key] = id(method) if helper and markers.get(key, id(method)) == id(method) else None
            if not self._same_builtin(name, helper):
                if implicit and self.function_nodes[fid] in self._deferred_bodies and self.limits is not None:
                    self.limits.add(_UNRESOLVED_PROPERTY_REASON)
                self._invalidate_namespace_descriptor(None if name == "*" else name)

    def _global_rebound(self, name: str, *, wildcard: bool = True) -> bool:
        markers = self.container_identity_scopes[0]
        key = f"<implicit:{name}>"
        if key in markers and not self._same_builtin(name, self._fixed_writes.get(markers[key] or 0)):
            return True
        return f"<rebound:{name}>" in markers or (
            wildcard and name in self.alias_scopes[0] and "*" in self._uncertain_descriptors
        )

    def _invalidate_module_binding(self, name: str, *, namespace: bool = False) -> None:
        if name in _PYTHON_BUILTIN_NAMES:
            self._shadowed_builtins.add(name)
        identity = self.container_identity_scopes[0].get(name)
        if (
            namespace or name in self.alias_scopes[0] or name in _PYTHON_BUILTIN_NAMES
        ) and self._snapshot_definition_write(identity or 0):
            if self._class_marker(name) in self.builtins_module_aliases[0]:
                self._invalidate_class_properties(name, 0)
            self.container_identity_scopes[0][f"<rebound:{name}>"] = None
            if namespace and identity in self._literal_children:
                self.container_identity_scopes[0][f"<namespace:{identity}>"] = None

    def _invalidate_namespace_descriptor(self, name: str | None) -> None:
        if self.limits is not None and self._deferred_reads and (name is None or name in self._deferred_reads):
            self.limits.add(_UNRESOLVED_PROPERTY_REASON)
        if self._definition_scopes:
            self._definition_scopes[-1].writes.add(name or "*")
        if name is None:
            self._uncertain_descriptors.update(self._NAMESPACE_DESCRIPTORS, {"*"})
            return
        self._invalidate_module_binding(name, namespace=True)
        # Check the module scope directly, even when a local name shadows it.
        markers = self.builtins_module_aliases[0]
        if (
            self._descriptor_getters
            and self._first_marker_value(0, self._builtin_helper_marker_prefix(name)) in self._descriptor_getters
        ):
            self._uncertain_descriptors.add("property")
        for descriptor in self._NAMESPACE_DESCRIPTORS:
            if (
                name == descriptor
                or self._builtin_helper_marker_prefix(name) + descriptor in markers
                or self._operator_helper_marker_prefix(name) + descriptor + ".__getitem__" in markers
            ):
                self._uncertain_descriptors.add(descriptor)

    def _namespace_write(self, owner: ast.expr, name: str | None, value: ast.expr, *, bind: bool = False) -> bool:
        if name and (
            isinstance(value, (ast.Name, ast.List, ast.Tuple, ast.Dict))
            or (isinstance(value, ast.Call) and self._is_class_name(value.func))
        ):
            slot = self._evaluated_callables[-1].get(value)
            # Simultaneous writes can replace an earlier class argument.
            if slot and slot.class_alias != self._class_identity(value):
                self._invalidate_namespace_descriptor(name)
                return True
            if self._bind_namespace_value(owner, name, self._assignment_value(value)):
                return True
            if name in {"list", "tuple"} and self._is_builtin_helper(value, name):
                return True
            if isinstance(value, ast.Name) and self._same_builtin(name, value.id):
                if self._definition_scopes:
                    self._definition_scopes[-1].writes.add(name)
                return True
        self._invalidate_namespace_descriptor(name)
        if bind and name is not None and not self._module_receiver(name):
            binding = self._binding_from_expression(value)
            identity = self._container_expression_identity(value)
            self._apply_binding(name, binding, scope_index=0, container_identity=identity)
        return False

    def _guard_namespace_lookup(self, key: ast.expr) -> None:
        name = self._constant_string(key)
        if name and self._operator_helper_marker_prefix(name) + "globals()" in self.builtins_module_aliases[0]:
            # Reading a namespace alias back through the same mapping loses its marker.
            self._invalidate_namespace_descriptor(None)

    def _bind_namespace_call(self, node: ast.Call, was_namespace: bool, helper: str | None = None) -> bool:
        func, args = node.func, node.args
        namespace = isinstance(func, ast.Attribute) and self._is_module_namespace(func.value)
        if namespace and isinstance(func, ast.Attribute) and args and func.attr in self._KEY_READS:
            self._guard_namespace_lookup(args[0])
        candidates = chain(args, (kw.value for kw in node.keywords))
        if any(self._is_module_namespace(arg) for arg in candidates):
            if helper == "setattr" and len(args) == 3 and self._is_module_namespace(args[0]):
                return False  # Use the ordinary attribute store.
            if helper not in {"len", "print", "dict", "list", "tuple", "type", "isinstance", "getattr"}:
                self._invalidate_namespace_descriptor(None)
        if not isinstance(func, ast.Attribute) or func.attr not in self._NAMESPACE_WRITES:
            return False
        if was_namespace != namespace:
            # A later argument rebound the receiver of the selected method.
            self._invalidate_namespace_descriptor(None)
            return True
        if not was_namespace:
            self._guard_escaped_dictionary(func.value)
            return False
        optional = self._optional_mutation
        if func.attr == "update":
            if sum(not isinstance(arg, ast.Starred) for arg in args) > 1:
                return True
            optional |= any(
                isinstance(arg, ast.Starred) and self._sequence_expression_length(arg.value) != 0 for arg in args
            )
            seen: set[object] = set()
            for kw in node.keywords:
                keys, known = self._mapping_changes(ast.Call(func=func, args=[], keywords=[kw]))
                if not seen.isdisjoint(keys) or not all(isinstance(k, str) for k in keys):
                    return True
                seen.update(keys)
                optional |= not known
        if not optional:
            return self._mutate_namespace(node, func)
        state = self._alias_state()
        if self.work.index_limited or not self._reserve_index_work(2 * state.size()):
            self._report_work_limit()
            return True
        skipped = state.copy()
        handled = self._mutate_namespace(node, func)
        self._join_optional(skipped, self._alias_state())
        return handled

    def _mutate_namespace(self, node: ast.Call, func: ast.Attribute) -> bool:
        owner, args = func.value, node.args
        if func.attr in {"__setitem__", "__setattr__"} and len(args) == 2:
            if func.attr == "__setattr__" and not self._is_builtins_module(owner):
                return True
            name = self._constant_string(args[0])
            active = self.active_function_calls and not self._definition_scopes
            direct = func.attr == "__setitem__" and active and self._is_runtime_namespace(owner)
            if direct and name not in self._NAMESPACE_DESCRIPTORS:
                target = ast.Subscript(value=owner, slice=args[0], ctx=ast.Store())
                self._bind_target(target, self._binding_from_expression(args[1]))
                return True
            return self._namespace_write(owner, name, args[1])
        if func.attr in {"pop", "__delitem__"} and args:
            name = self._constant_string(args[0])
            if self._bind_namespace_value(owner, name, None):
                return True
            self._invalidate_namespace_descriptor(name)
            return False
        if func.attr != "update":
            self._invalidate_namespace_descriptor(None)
            return False
        bind = self._is_runtime_namespace(owner)
        for key, value in self._mapping_writes(node):
            if key is not None:
                self._namespace_write(owner, self._constant_string(key), value, bind=bind)
                continue
            self._invalidate_namespace_descriptor(None)
            if bind:
                aliases = self._resolve_builtin_container(value)
                functions = self._resolve_function_container(value)
                for path in aliases.keys() | functions.keys():
                    if len(path) == 1 and isinstance(path[0], str):
                        binding = self._container_child_binding(aliases, functions, path[0])
                        if binding and (binding[0] or not self._module_receiver(path[0])):
                            self._apply_binding(path[0], binding, scope_index=0)
        # A namespace update stores its values. It does not invoke methods on
        # class arguments as an unresolved helper could.
        return True

    def _plain_instance(self, owner: ast.AST) -> bool:
        if isinstance(owner, ast.Name):
            return any(f"<instance:{owner.id}>" in self.defined_names[i] for i in self._visible_scope_indexes(owner.id))
        return self._fresh_instance(owner)

    def _reflected_method(self, owner: ast.expr, name: str) -> _FunctionAliasSummary | None:
        if not self._is_class_name(owner) and not self._plain_instance(owner):
            return None
        method = self._function_summary_for_node(ast.Attribute(value=owner, attr=name, ctx=ast.Load()))
        if not method or not self._reserve_index_work(len(method[2])):
            return None
        lookup = self._function_summary_for_node(ast.Attribute(value=owner, attr="__getattribute__", ctx=ast.Load()))
        if lookup and not self._forwards_lookup(lookup):
            return None
        targets = []
        for fid, offset in method[2]:
            target = self.function_nodes.get(fid)
            if not isinstance(target, _Method) or f"method:{fid}" in self._replaced_properties:
                return None
            # Ordinary methods already have their receiver selected by _select_method.
            for decorator in target.decorator_list:
                if not isinstance(decorator, (ast.Name, ast.Attribute)):
                    return None
                helper = self._resolve_builtin_helper(decorator)
                if helper not in {"staticmethod", "classmethod"}:
                    return None
                offset = int(helper == "classmethod")
            targets.append((f"reflected:{fid}", offset))
        # A copied method may be stale after an untracked instance override.
        # Recheck its body without propagating receiver writes or live returns.
        return [], None, tuple(targets)

    _FULL_CONSUMERS = frozenset({"list", "tuple", "sum", "min", "max", "sorted", "set", "frozenset", "dict"})

    def visit_Await(self, node: ast.Await) -> None:
        if isinstance(node.value, ast.Call):
            self._awaited.add(node.value.func)
        self.visit(node.value)

    def _peer_lookup(
        self, result: ast.expr, owner: ast.expr, key: ast.expr | None, callee: ast.expr | None = None
    ) -> None:
        uses = self.peer_uses
        if not uses:
            return
        keys = None if key is None else self._constant_strings(key)
        if key is not None and not keys:
            _, index = self._constant_container_key(key)
            if isinstance(index, int) and index.bit_length() <= 32:
                keys = {str(int(index))}
        if keys is not None and (not keys or not self._reserve_index_work(len(keys))):
            return
        builtins = None
        if callee is not None:
            helper = "vars" if key is None else "getattr"
            selected = self._resolve_builtin_helper(callee)
            if isinstance(callee, ast.Name):
                # A branch join can retain more than one possible helper.
                marker = self._builtin_helper_marker_prefix(callee.id) + helper
                if any(marker in self.builtins_module_aliases[i] for i in self._visible_scope_indexes(callee.id)):
                    selected = helper
            if selected == helper:
                callee = None
            elif self._is_builtins_module(owner):
                builtins = frozenset(self.dangerous_builtins)
            elif isinstance(callee, ast.Name) and callee.id == helper == "getattr":
                # An opaque assignment or conditional shadow may preserve getattr.
                # Keep the peer read unless a different callable is known.
                known = selected or self._function_summary_for_node(callee)
                if not known or not self._is_guaranteed_resolvable_name(helper):
                    callee = None
        uses.project(result, owner, keys, callee, builtins)

    def visit_Call(self, node: ast.Call, *, consumed: bool = False) -> None:
        if self.peer_uses:
            func, args = node.func, node.args
            # Only a definite replacement on every path can suppress a returned callback.
            if not isinstance(func, ast.Name) or not any(
                f"<scalar:{func.id}>" in self.defined_names[i] for i in self._visible_scope_indexes(func.id)
            ):
                self.peer_uses.slot(func).risks.add(PeerRisk.RETURNED)
            if isinstance(func, ast.Attribute):
                if func.attr == "__getattribute__" and len(args) == 2 and self._is_builtin_helper(func.value, "object"):
                    self._peer_lookup(node, args[0], args[1])
                if args and func.attr in self._KEY_READS:
                    self._peer_lookup(node, func.value, args[0])
                if not args and func.attr in {"copy", "__next__"}:
                    self.peer_uses.slot(func.value).copies.add(self.peer_uses.slot(node))
            if not args and self._is_module_namespace(node):
                self.peer_uses.namespaces.add(self.peer_uses.slot(node))
            elif len(args) == 1:
                self._peer_lookup(node, func, args[0])
                self._peer_lookup(node, args[0], None, func)
            elif len(args) >= 2:
                self._peer_lookup(node, args[0], args[1], func)
        # A locals() or vars() alias can retain methods without reading their names.
        if (
            self.scope_kinds[-1] == "class"
            and not (node.args or node.keywords)
            and self._resolve_builtin_helper(node.func) in {None, "locals", "vars"}
        ):
            self.builtins_module_aliases[-1].add("<class-locals>")
        # Resolve callbacks from a helper's live return, before visiting
        # arguments. Builtin accessors like popitem still read before removal.
        receiver = node.func
        # Reuse indexed writes, but special methods bypass instance attributes.
        op = self._resolve_operator_helper(receiver) if isinstance(receiver, (ast.Name, ast.Attribute)) else None
        args = node.args
        if op in {"getitem", "setitem"}:
            match args:
                case [ast.Starred(value=ast.List(elts=packed) | ast.Tuple(elts=packed))]:
                    args = packed
        if op == "setitem":
            opaque = any(
                kw.arg is None and not (isinstance(kw.value, ast.Dict) and not kw.value.keys) for kw in node.keywords
            )
            if "setitem" in self._uncertain_descriptors or opaque or any(isinstance(arg, ast.Starred) for arg in args):
                self._mark_incomplete(_INFERRED_WRITE_REASON)
            elif len(args) == 3 and not any(kw.arg for kw in node.keywords):
                receiver = self._special_method(args[0], "__setitem__")
                node = ast.copy_location(ast.Call(func=receiver, args=args[1:], keywords=[]), node)
            args = node.args
        while isinstance(receiver, (ast.Subscript, ast.Await)):
            receiver = receiver.value
            while (
                isinstance(receiver, ast.Call) and len(receiver.args) == 1 and self._sequence_constructor(receiver.func)
            ):
                receiver = receiver.args[0]
        visit_first = isinstance(node.func, ast.Lambda)
        if isinstance(receiver, ast.Attribute):
            explicit = receiver.attr == "__call__"
            visit_first = (
                self._property_summary(receiver) is not None
                or (receiver.attr in self._LAZY_READS and bool(self._lazy_values))
                or (explicit and self._property_summary(receiver.value) is not None)
            )
            if visit_first:
                self._invoked_properties.add(receiver.value if explicit else receiver)
        elif isinstance(receiver, ast.Call):
            func = receiver.func
            visit_first = (
                (isinstance(func, ast.Attribute) and (func.attr == "copy" or func.attr in self._KEY_READS))
                or self._getitem_descriptor(receiver.func) is not None
                or (receiver is not node.func and self._function_summary_for_node(func) is not None)
            )
        if visit_first:
            self.visit(node.func)
        if builtin := self._resolve_builtin(node.func):
            self.findings.add(builtin)
        if descriptor_builtin := self._function_type_descriptor_builtin(node):
            self.findings.add(descriptor_builtin)
        selected_helper = self._resolve_builtin_helper(node.func)
        if self.peer_uses and selected_helper in {"iter", "next"} and node.args:
            self.peer_uses.slot(node.args[0]).copies.add(self.peer_uses.slot(node))
        invoker = None if node is self._inert_invoker else self._resolve_callback_invoker(node.func)
        if invoker in {"map", "filter"} and node in self.discarded_calls:
            # Creating a lazy iterator evaluates arguments but never calls its callback.
            invoker = None
        # A callback retained by an iterator may run without a visible
        # method call. Its globals remain live until consumption.
        if (
            node.args
            and (len(node.args) > 1 or isinstance(node.args[0], ast.Starred))
            and node not in self.discarded_calls
            and (invoker in {"map", "filter"} or selected_helper == "iter")
            and not self._resolve_builtin_helper(node.args[0])
        ):
            self._lazy_callback = True
        callbacks = self._callback_targets(node, invoker)
        self.findings.update(builtin for cb in callbacks if (builtin := self._resolve_builtin(cb)) is not None)
        watch = bool(self._late_methods) and not self._definition_scopes
        # A known builtin can invoke a method through an unmodeled key or callback.
        unknown = watch and (
            any(
                not isinstance(cb, ast.Constant)
                and not (isinstance(cb, ast.Name) and self._resolve_builtin_helper(cb) in _SCALAR_SHADOWS)
                for cb in callbacks
            )
            or (
                invoker in {"min", "max", "sorted"}
                and any(kw.arg is None for kw in node.keywords)
                and not self._callback_input_too_short(node, invoker)
            )
        )
        if not visit_first:
            # Direct attribute calls are modeled below. Only a method used
            # as a value escapes the supported mutation paths.
            self.visit(node.func.value if isinstance(node.func, ast.Attribute) else node.func)
        # Capture callback reads during ordinary argument evaluation. Resolving
        # arbitrary arguments again can itself trip a sequence work limit.
        reads = self.peer_uses.callback_reads if self.peer_uses else 0
        # Bound methods select their object before any argument effects.
        # For list.insert(q, ...), capture q when the first argument is read.
        owner_argument = call_target = None
        descriptor = self._getitem_descriptor(node.func) if len(args) == 2 else None
        namespace = isinstance(node.func, ast.Attribute) and self._is_module_namespace(node.func.value)
        mapping_write = False
        if descriptor is not None:
            owner_argument = args[0]
        elif (
            (node.args or node.keywords)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in self._CONTAINER_CALLS
        ):
            owner = node.func.value
            helper = self._resolve_builtin_helper(owner)
            if node.args and helper in {"list", "dict"}:
                owner_argument = node.args[0]
            else:
                call_target = self._named_list(owner, capture=True)
            if node.func.attr in {"update", "__ior__", "__init__", "__setitem__"}:
                mapping_write = (
                    namespace
                    or helper == "dict"
                    or (
                        isinstance(call_target, ast.Name)
                        and self._lookup_container_identity(call_target.id) in self.mutable_mapping_identities
                    )
                )
        if node not in self._evaluated_calls[-1]:
            self._shallow_copy(node)
        self._analyze_function_call(node)
        callee = node.func.value if isinstance(node.func, ast.Attribute) and node.func.attr == "__call__" else node.func
        constructor = self._class_identity(callee)
        if self.peer_uses and constructor in (None, _AMBIGUOUS_CLASS):
            self.peer_uses.slot(node.func).results.add(self.peer_uses.slot(node))
        if constructor is not None and len(self._resolving_arguments) < self._MAX_CALL_DEPTH:
            self._call_arguments(node)
            # Argument effects can replace the name, but not the selected constructor.
            if len(self.scope_kinds) >= self._MAX_CALL_DEPTH:
                self._report_work_limit()
            elif constructor == self._class_identity(callee):
                self._constructor_call_instance_bindings(node)
        elif selected_helper == "property":
            self._implicit_dispatch = True
            # Capture fget before later arguments can rebind it. Only reading
            # the installed descriptor on an instance invokes this builtin.
            if arguments := self._call_arguments(node).arguments:
                positional, kwargs = arguments
                fget = positional[0] if positional else kwargs.get("fget")
                if fget and fget[0]:
                    fid = f"getter:{fget[0]}"
                    self._builtin_getters[fid] = fget[0]
                    self._evaluated_callables[-1][node] = _EvaluatedCallable(None, ([], None, ((fid, 0),)))
        elif invoker in {"map", "filter", "functools.reduce"} and len(node.args) >= 2:
            if self._analyze_callback_calls(node, invoker, consumed):
                unknown = False
        elif (
            invoker in {"max", "min", "sorted"}
            and node.args
            and (sort_key := next((kw.value for kw in node.keywords if kw.arg == "key"), None))
        ):
            self._analyze_callback_calls(node, invoker, consumed, key=sort_key)
        elif node not in self._evaluated_calls[-1]:
            # An unknown callee may enter a method on an untracked receiver.
            # Select the callee before arguments, but count the invocation after.
            func = node.func
            match func:
                case ast.Subscript(value=ast.List(elts=items) | ast.Tuple(elts=items), slice=ast.Constant()):
                    if len(items) == 1 and isinstance(items[0], ast.Name):
                        func = items[0]
            unknown = unknown or (watch and not self._resolve_builtin_helper(func))
            single = len(node.args) == 1 and not node.keywords
            eager = single and selected_helper in self._FULL_CONSUMERS
            method_name = node.func.attr if isinstance(node.func, ast.Attribute) else None
            takes_key = method_name in self._KEY_READS or (mapping_write and method_name == "__setitem__")
            key = node.args[-2] if takes_key and len(node.args) >= 2 else None
            for argument in args:
                if eager and isinstance(argument, ast.Call):
                    self.visit_Call(argument, consumed=True)
                elif isinstance(argument, ast.GeneratorExp) and (
                    eager
                    or (
                        single
                        and selected_helper in {"next", "any", "all"}
                        and len(argument.generators) == 1
                        and self._sequence_expression_length(argument.generators[0].iter) == 1
                    )
                ):
                    self._visit_comprehension(argument, argument.generators, (argument.elt,), eager=True)
                elif argument is key and argument is not owner_argument:
                    self._visit_argument_key(argument)
                elif self.peer_uses and single and selected_helper in {"len", "bool"}:
                    # A size or truth test consumes the namespace without
                    # exposing it. Keep all nested evaluations and writes.
                    previous = self._readonly_peer
                    match argument:
                        case ast.Call(func=access, args=[owner]) if self._is_builtin_helper(access, "vars"):
                            self._readonly_peer = owner
                        case ast.Attribute(attr="__dict__", value=owner):
                            self._readonly_peer = owner
                    self.visit(argument)
                    self._readonly_peer = previous
                elif mapping_write and argument is not owner_argument:
                    self._visit_mapping_argument(argument)
                else:
                    self.visit(argument)
                if (
                    self.peer_uses
                    and argument is node.args[0]
                    and node not in self.discarded_calls
                    and self.peer_uses.callback_reads != reads
                    and not self._callback_input_too_short(node, "map")
                ):
                    self.peer_uses.slot(node.func).risks.add(PeerRisk.LAZY)
                if argument is owner_argument:
                    call_target = self._named_list(argument, capture=True)
            mapping = mapping_write or selected_helper == "dict"
            for keyword in node.keywords:
                before = self.peer_uses.callback_reads if self.peer_uses else 0
                if not mapping:
                    self.visit(keyword.value)
                elif keyword.arg is None:
                    self._visit_mapping_spread(keyword.value)
                else:
                    self._visit_mapping_argument(keyword.value)
                if (
                    self.peer_uses
                    and keyword.arg in ("key", None)
                    and self.peer_uses.callback_reads != before
                    and not self._callback_input_too_short(node, "sorted")
                ):
                    self.peer_uses.slot(node.func).risks.add(PeerRisk.KEY)
        if self.peer_uses and node not in self.discarded_calls and self.peer_uses.callback_reads != reads:
            self.peer_uses.slot(node.func).risks.add(PeerRisk.CONTAINER)
        if unknown:
            self._unknown_calls += 1
        if selected_helper in {"getattr", "hasattr"} and len(node.args) >= 2:
            get = selected_helper == "getattr"
            too_many = len(node.args) > (3 if get else 2) and not any(isinstance(a, ast.Starred) for a in node.args)
            if too_many or any(kw.arg for kw in node.keywords):
                self._invalid_call(node)
                return
            owner = node.args[0]
            names = self._constant_strings(node.args[1])
            lazy_read = self._lazy_values and names & self._LAZY_READS
            if lazy_read and any(not isinstance(kw.value, ast.Dict) or kw.value.keys for kw in node.keywords):
                self._mark_incomplete(_INFERRED_WRITE_REASON)
            if get or lazy_read:
                self._escaped_container_method(owner, names)
            # Save the bound callable at lookup. Its globals are read only
            # when it is invoked, through the ordinary bounded call path.
            if get and len(names) == 1 and (method := self._reflected_method(owner, next(iter(names)))):
                self._evaluated_callables[-1][node] = _EvaluatedCallable(self._resolve_builtin(node), method)
            if get and (self._method_writes or self._builtin_getters):
                for name in names:
                    target = ast.Attribute(value=owner, attr=name, ctx=ast.Load())
                    if summary := self._function_summary_for_node(target):
                        self.findings.update(self._property_builtins(summary))
                        if (
                            len(node.args) == 2
                            and self._is_tracked_instance(target.value)
                            and isinstance(node.args[1], ast.Constant)
                            and len(summary[2]) == 1
                            and summary[2][0][1]
                            and id(self.function_nodes.get(summary[2][0][0])) in self._fixed_writes
                            and not self._custom_lookup(target)
                        ):
                            self._evaluated_callables[-1][node] = _EvaluatedCallable(None, summary)
                        else:
                            for fid, _ in summary[2]:
                                self._guard_method_writes(fid, implicit=True)
        self._capture_namespace_accessor(node, invoker)
        if constructor is not None:
            self._guard_implicit_writers(constructor)
        if self._bind_namespace_call(node, namespace, selected_helper):
            return
        self._bind_attribute_setter_call(node, selected_helper)
        if call_target is not None and (
            descriptor
            or (isinstance(node.func, ast.Attribute) and node.func.attr == "__getitem__" and len(node.args) == 1)
        ):
            self._save_sequence_child(node, call_target, args[-1], descriptor)
            if descriptor:
                return
        self._bind_container_call(node, call_target)

    def visit_BinOp(self, node: ast.BinOp) -> None:
        pending: list[tuple[ast.expr, bool]] = [(node, False)]
        while pending:
            operand, complete = pending.pop()
            if not isinstance(operand, ast.BinOp):
                self.visit(operand)
                self._snapshot_literal_entry(operand)
            elif not complete:
                if isinstance(operand.op, (ast.Add, ast.Mult)):
                    pending.append((operand, True))
                pending.extend(((operand.right, False), (operand.left, False)))
            else:
                # A bare list stays live while the other operand runs. Once
                # + or * copies it, save the immutable slots, not the entire
                # growing prefix. Nested children still share their identities.
                for part in (operand.left, operand.right):
                    source = self._slot_identity(part)
                    if source in self.mutable_sequence_identities and self._reserve_index_work(1):
                        copy = self._new_container_identity(mutable_sequence=True, copied_from=source)
                        self._argument_contents[copy] = self._argument_contents[source]
                        slots = self._evaluated_callables[-1]
                        slots[part] = slots[part]._replace(identity=copy)
