"""
JIT/Script Code Execution Detection for ML Models
==================================================

Detects potentially dangerous JIT-compiled code and script execution patterns
in TorchScript, TensorFlow SavedFunction, and ONNX models that could lead to
arbitrary code execution.

Part of ModelAudit's critical security validation suite.
"""

import ast
import builtins
import codecs
import codeop
import re
import textwrap
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from typing import TYPE_CHECKING, Any, TypeVar

from modelaudit.detectors._jit_builtins import (
    _BUILTINS_MODULE_NAMES,
    _ClassInstanceBuiltinVisitor,
    _DangerousBuiltinCallVisitor,
    _visit_lambda_defaults,
)
from modelaudit.utils.helpers.evidence import format_evidence_string

if TYPE_CHECKING:
    from modelaudit.models import JITScriptFinding

_ContainerValue = TypeVar("_ContainerValue")
_TypedMemberCallableValue = frozenset[tuple[str, str, bool]]


def create_jit_finding(**kwargs: Any) -> "JITScriptFinding":
    """Helper to create JITScriptFinding with proper field handling."""
    from modelaudit.models import JITScriptFinding

    # Handle the import field alias properly
    if "import_" in kwargs:
        kwargs["import"] = kwargs.pop("import_")
    return JITScriptFinding(**kwargs)


# Dangerous TorchScript operations that can execute arbitrary code
DANGEROUS_TORCH_OPS = [
    # System operations
    "torch.ops.aten.system",
    "torch.ops.aten.popen",
    "torch.ops.aten.exec",
    "torch.ops.aten.eval",
    # File operations that could be exploited
    "torch.ops.aten.open",
    "torch.ops.aten.write",
    "torch.ops.aten.remove",
    # Dynamic compilation
    "torch.jit._script",
    "torch.jit.compile",
    "torch.compile",
    # Process/subprocess operations
    "torch.ops.aten.fork",
    "torch.ops.aten.spawn",
    "torch.ops.aten.subprocess",
    # Network operations
    "torch.ops.aten.socket",
    "torch.ops.aten.connect",
    "torch.ops.aten.send",
    # Import operations
    "torch.ops.aten.__import__",
    "torch.ops.aten.importlib",
]

# Dangerous TensorFlow operations
DANGEROUS_TF_OPS = [
    # Arbitrary Python execution
    "tf.py_func",
    "tf.py_function",
    "tf.numpy_function",
    "tf.py_func_with_gradient",
    # Dynamic compilation
    "tf.function",
    "tf.autograph.to_graph",
    "tf.autograph.to_code",
    # System operations
    "tf.io.gfile.GFile",
    "tf.io.gfile.makedirs",
    "tf.io.gfile.remove",
    # Subprocess operations
    "tf.sysconfig.get_compile_flags",
    "tf.sysconfig.get_link_flags",
]

# Dangerous Python builtins that might be embedded
DANGEROUS_BUILTINS = [
    "__import__",
    "compile",
    "eval",
    "exec",
    "execfile",
    "open",
    "input",
    "raw_input",
    "reload",
    "file",
]
_BUILTIN_ALIAS_CONTEXT_MARKERS = tuple(
    name.encode("utf-8") for name in sorted({*DANGEROUS_BUILTINS, *_BUILTINS_MODULE_NAMES, "globals", "locals"})
)

# Dangerous module imports
DANGEROUS_IMPORTS = [
    "os",
    "sys",
    "subprocess",
    "socket",
    "urllib",
    "urllib2",
    "urllib3",
    "requests",
    "httplib",
    "http.client",
    "ftplib",
    "telnetlib",
    "smtplib",
    "pickle",
    "cPickle",
    "dill",
    "marshal",
    "shelve",
    "importlib",
    "__builtin__",
    "__builtins__",
]


def _compile_dangerous_import_patterns(dangerous_import: str) -> tuple[re.Pattern[str], re.Pattern[str]]:
    """Compile exact import/from-import regexes for one dangerous module name."""
    escaped = re.escape(dangerous_import)
    return (
        re.compile(rf"(?m)^\s*import\s+{escaped}(?:[.\s,]|$)"),
        re.compile(rf"(?m)^\s*from\s+{escaped}(?:[.\s]|$)"),
    )


_DANGEROUS_IMPORT_PATTERNS = {
    dangerous_import: _compile_dangerous_import_patterns(dangerous_import) for dangerous_import in DANGEROUS_IMPORTS
}
_MAX_SNIPPET_PARSE_TRIM_ATTEMPTS = 8
_MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS = 10
_MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPETS = 16
_MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES = 16_384
# Each indirect-alias probe re-parses and re-resolves the whole (<=16 KiB) snippet,
# so an unbounded loop is quadratic in the assignment count. Cap the expensive
# probes; the cheap direct-reference fast path still runs for every assignment.
_MAX_PRIORITY_ASSIGNMENT_PROBES = 48
# Bound nested ``:``-header recursion when extracting an embedded statement so a
# crafted deeply-indented blob cannot exhaust the interpreter stack.
_MAX_BODY_STATEMENT_NESTING = 100
_MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES = 64
_EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT = 1_000_000
_EMBEDDED_PYTHON_SCAN_WINDOW_BYTES = 1_000_000
_MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES = 16_384
_PROVEN_HIGH_RISK_CALL_PROBES = {
    "S108": (
        "runpy.run_path",
        b"\nimport runpy as __modelaudit_runpy\n__modelaudit_runpy.run_path('payload.py')\n",
    ),
    "S109": (
        "webbrowser.open",
        b"\nimport webbrowser as __modelaudit_webbrowser\n__modelaudit_webbrowser.open('https://example.invalid')\n",
    ),
    "S110": (
        "ctypes.CDLL",
        b"\nimport ctypes as __modelaudit_ctypes\n__modelaudit_ctypes.CDLL('payload.so')\n",
    ),
}
_TYPED_PROOF_BINDING_MARKERS = (
    b".get",
    b".open",
    b"CDLL",
    b"OleDLL",
    b"PyDLL",
    b"WinDLL",
    b"LoadLibrary",
    b"LibraryLoader",
    b"cdll",
    b"oledll",
    b"pydll",
    b"windll",
)
_TYPED_PROOF_MEMBER_NAMES = frozenset(
    {
        "get",
        "open",
        "open_new",
        "open_new_tab",
        "CDLL",
        "OleDLL",
        "PyDLL",
        "WinDLL",
        "LoadLibrary",
        "LibraryLoader",
        "cdll",
        "oledll",
        "pydll",
        "windll",
    }
)
_TYPED_STATE_MEMBER_NAMES = _TYPED_PROOF_MEMBER_NAMES | frozenset({"_dlltype"})
_EMBEDDED_PYTHON_BYTE_LIMIT_REASON = "jit_embedded_python_byte_limit"
_EMBEDDED_PYTHON_SNIPPET_LIMIT_REASON = "jit_embedded_python_snippet_limit"
_EMBEDDED_PYTHON_START_MARKERS = (
    b"def ",
    b"async def ",
    b"class ",
    b"import ",
    b"from ",
    b"for ",
    b"match ",
    b"(lambda",
    b"next(",
    b"globals(",
    b"locals(",
    *(name.encode("utf-8") for name in DANGEROUS_BUILTINS),
)
_PRIORITY_EMBEDDED_PYTHON_MODULES = tuple(
    sorted(
        {marker.lower() for marker in (*DANGEROUS_IMPORTS, "asyncio", "ctypes", "runpy", "subprocess", "webbrowser")},
        key=len,
        reverse=True,
    )
)
_PRIORITY_EMBEDDED_PYTHON_MODULE_PATTERN = b"|".join(
    re.escape(marker.encode("utf-8")) for marker in _PRIORITY_EMBEDDED_PYTHON_MODULES
)
_PRIORITY_WILDCARD_IMPORT_ALIASES = {
    "asyncio": ("create_subprocess_exec", "create_subprocess_shell"),
    "ctypes": ("CDLL", "LoadLibrary", "LibraryLoader", "cdll", "pydll", "windll"),
    "os": ("popen", "spawnl", "spawnle", "spawnv", "spawnve", "system"),
    "runpy": ("_run_module_as_main", "run_module", "run_path"),
    "subprocess": ("Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput", "run"),
    "webbrowser": ("get", "open", "open_new", "open_new_tab"),
}
_PRIORITY_CALL_MEMBER_NAMES = frozenset(
    {
        *(member_name for member_names in _PRIORITY_WILDCARD_IMPORT_ALIASES.values() for member_name in member_names),
        "OleDLL",
        "PyDLL",
        "WinDLL",
        "oledll",
    }
)
_PRIORITY_EMBEDDED_PYTHON_IMPORT_PATTERN = re.compile(
    rb"(?m)^\s*(?:"
    rb"import\s+(?:[a-z_][\w.]*(?:\s+as\s+[a-z_]\w*)?\s*,(?:\s|\\\r?\n)*)*(?:"
    + _PRIORITY_EMBEDDED_PYTHON_MODULE_PATTERN
    + rb")(?:[.\s,]|$)|"
    rb"from\s+(?:" + _PRIORITY_EMBEDDED_PYTHON_MODULE_PATTERN + rb")(?:[.\s]|\\\r?\n|$)"
    rb")"
)
_PRIORITY_EMBEDDED_PYTHON_IMPORT_START_PATTERN = re.compile(
    rb"(?<![A-Za-z0-9_'\".])(?:"
    rb"import\s+(?:[a-z_][\w.]*(?:\s+as\s+[a-z_]\w*)?\s*,(?:\s|\\\r?\n)*)*(?:"
    + _PRIORITY_EMBEDDED_PYTHON_MODULE_PATTERN
    + rb")(?:[.\s,]|$)|"
    rb"from\s+(?:" + _PRIORITY_EMBEDDED_PYTHON_MODULE_PATTERN + rb")(?:[.\s]|\\\r?\n|$)"
    rb")"
)
_PASSIVE_PRIORITY_PRINT_ASSIGNMENT_PATTERN = re.compile(
    rb"([A-Za-z_]\w*)\s*=\s*print\s*\(\s*([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\)"
)
_EMBEDDED_PYTHON_ASSIGNMENT_OPERATOR_PATTERN = rb"(?://=|<<=|>>=|\*\*=|[-+*/%@&|^]=|=)"
# Keep LF excluded so each greedy bounded probe stays on one physical line.
_EMBEDDED_PYTHON_ASSIGNMENT_VALUE_LINE_PATTERN = (
    rb"(?=[^\x00-\x08\x0a-\x1f\x7f]{0,"
    + str(_MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES).encode("ascii")
    + rb"}(?:\r?\n|$))"
)
_EMBEDDED_PYTHON_ASSIGNMENT_VALUE_START_PATTERN = (
    rb"(?=[ \t]*(?:[A-Za-z0-9_\"'({\[\-+~.]|\\\r?\n))" + _EMBEDDED_PYTHON_ASSIGNMENT_VALUE_LINE_PATTERN
)
_EMBEDDED_PYTHON_CONTEXT_EXPR_BYTES_PATTERN = rb"[^\]\r\n#\x00-\x08\x0b-\x1f\x7f]+"
_EMBEDDED_PYTHON_CONTEXT_ANNOTATION_PATTERN = rb"[^=\r\n#\x00-\x08\x0b-\x1f\x7f]+"
_EMBEDDED_PYTHON_CONTEXT_ASSIGNMENT_LHS_PATTERN = (
    rb"(?:[A-Za-z_]\w*(?:(?:\s*\[" + _EMBEDDED_PYTHON_CONTEXT_EXPR_BYTES_PATTERN + rb"\])|(?:\s*\.\s*[A-Za-z_]\w*))*"
    rb"(?:\s*:" + _EMBEDDED_PYTHON_CONTEXT_ANNOTATION_PATTERN + rb")?|"
    rb"[\(\[][A-Za-z_][^=\r\n#\x00-\x08\x0b-\x1f\x7f]*[\)\]])"
)
_EMBEDDED_PYTHON_BLOCK_PATTERN = re.compile(rb"def\s+\w+\s*\([^)]*\):[^}\x00]+|class\s+\w+[^}\x00]+")
_EMBEDDED_PYTHON_START_PATTERN = re.compile(
    rb"(?<![A-Za-z0-9_'\".])"
    rb"(?:(?:async\s+)?def\s+\w+|class\s+\w+|import\s+[A-Za-z_][\w.]*|"
    rb"from\s+[A-Za-z_][\w.]*(?:\s|\\\r?\n)+import|(?:globals|locals)\s*\()"
    rb"|(?<![A-Za-z0-9_'\".])"
    + _EMBEDDED_PYTHON_CONTEXT_ASSIGNMENT_LHS_PATTERN
    + rb"\s*"
    + _EMBEDDED_PYTHON_ASSIGNMENT_OPERATOR_PATTERN
    + _EMBEDDED_PYTHON_ASSIGNMENT_VALUE_START_PATTERN
    + rb"|(?<![A-Za-z0-9_'\".])(?:async\s+)?for\s+[^:\n]+:"
    rb"|(?<![A-Za-z0-9_'\".])match\s+[^:\n]+:"
    rb"|(?<![A-Za-z0-9_'\".])\(\s*lambda\b"
    rb"|(?<![A-Za-z0-9_'\".])next\s*\("
)
_UNAMBIGUOUS_EMBEDDED_PYTHON_START_PATTERN = re.compile(
    rb"(?:(?:async\s+)?def\s+\w+\s*[\[(]|"
    rb"class\s+\w+\s*[\[(:]|"
    rb"import\s+[A-Za-z_][\w.]*(?:\s*(?:,|as\b|\\\r?\n|\r?\n|$))|"
    rb"from\s+[A-Za-z_][\w.]*(?:\s|\\\r?\n)+import(?:\s|\\\r?\n)+(?:\(|[A-Za-z_*])|"
    rb"(?:globals|locals)\s*\(|"
    + _EMBEDDED_PYTHON_CONTEXT_ASSIGNMENT_LHS_PATTERN
    + rb"\s*"
    + _EMBEDDED_PYTHON_ASSIGNMENT_OPERATOR_PATTERN
    + _EMBEDDED_PYTHON_ASSIGNMENT_VALUE_START_PATTERN
    + rb"|(?:async\s+)?for\s+[^:\n]+:|match\s+[^:\n]+:|\(\s*lambda\b|next\s*\()"
)
_EMBEDDED_PYTHON_CONTEXT_START_PATTERN = re.compile(
    rb"(?<![A-Za-z0-9_'\".])(?:if\s+[^:\n]+\s*:|import\s+[A-Za-z_][\w.]*|from\s+[A-Za-z_][\w.]*|"
    + _EMBEDDED_PYTHON_CONTEXT_ASSIGNMENT_LHS_PATTERN
    + rb"\s*"
    + _EMBEDDED_PYTHON_ASSIGNMENT_OPERATOR_PATTERN
    + rb")"
)
_EMBEDDED_PYTHON_COMPOUND_CONTEXT_START_PATTERN = re.compile(
    rb"(?<![A-Za-z0-9_'\".])if\s+[^:\n]+\s*:\s*(?:import|from)\s+"
)
_COMPOUND_HEADER_MATCH_PATTERN = re.compile(
    rb"\b(?:async\s+def|if|elif|else|for|while|try|except|finally|with|class|def)\b"
)
_EMBEDDED_PYTHON_STATIC_MEMBER_CONTEXT_START_PATTERN = re.compile(
    rb"(?<![A-Za-z0-9_'\".])(?:[A-Za-z_]\w*\s*\.\s*__dict__|vars\s*\(\s*[A-Za-z_]\w*\s*\))"
    rb"\s*(?:\[[^\]\n]*\]\s*=|"
    rb"\.\s*(?:__setitem__|update|setdefault|pop|__delitem__)\s*\()"
)
_EMBEDDED_PYTHON_STATIC_MAPPING_CALL_CONTEXT_START_PATTERN = re.compile(
    rb"(?<![A-Za-z0-9_'\".])[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*\s*\([^#\n]*__dict__[^#\n]*\)"
)
_EmbeddedPythonCandidateData = bytes | memoryview
_EmbeddedPythonCandidate = tuple[_EmbeddedPythonCandidateData, tuple[int, int], tuple[tuple[int, int], ...]]
_SelectedEmbeddedPythonCandidate = tuple[bytes, tuple[int, int], tuple[tuple[int, int], ...]]


def _has_source_like_embedded_python_start(data: bytes, *, start_offset: int = 0) -> bool:
    """Return whether a Python start marker follows source indentation or binary framing."""
    source_start_probes = 0
    for match in _EMBEDDED_PYTHON_START_PATTERN.finditer(data, start_offset):
        cursor = match.start()
        while cursor > 0 and data[cursor - 1] in b" \t\r":
            cursor -= 1
        if cursor > 0 and data[cursor - 1] != 0x0A and 0x20 <= data[cursor - 1] < 0x7F:
            continue
        source_start_probes += 1
        if source_start_probes > _MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES:
            return True
        candidate = data[match.start() : match.start() + _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES]
        code_str, _byte_offsets = _decode_utf8_with_byte_offsets(candidate)
        if _parse_embedded_python_snippet(code_str) is not None:
            return True
        unambiguous_start = _UNAMBIGUOUS_EMBEDDED_PYTHON_START_PATTERN.match(candidate)
        if unambiguous_start is not None and not unambiguous_start.group(0).rstrip().endswith(b"="):
            return True
    return False


def _embedded_python_source_start_budget_exceeded(data: bytes, *, start_offset: int = 0) -> bool:
    """Return whether bounded candidate selection must omit source-like starts."""
    if len(_priority_import_sites(data[start_offset:])) > _MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES:
        return True
    source_start_probes = 0
    for match in _EMBEDDED_PYTHON_START_PATTERN.finditer(data, start_offset):
        cursor = match.start()
        while cursor > 0 and data[cursor - 1] in b" \t\r":
            cursor -= 1
        if cursor > 0 and data[cursor - 1] != 0x0A and 0x20 <= data[cursor - 1] < 0x7F:
            continue
        source_start_probes += 1
        if source_start_probes > _MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES:
            return True
    return False


def _resolve_alias_aware_high_risk_calls(tree: ast.AST) -> set[tuple[str, str]]:
    """Return high-risk calls reached through shared static resolution."""
    from modelaudit.scanners.archive_member_security import high_risk_python_calls_in_tree

    return {(call.name, call.rule_code) for call in high_risk_python_calls_in_tree(tree)}


def _parse_embedded_python_snippet(code_str: str) -> tuple[ast.AST, int] | None:
    """Parse an extracted Python snippet, trimming trailing binary framing when needed."""
    try:
        return ast.parse(code_str), len(code_str)
    except (SyntaxError, ValueError) as exc:
        initial_error = exc

    lines = code_str.splitlines(keepends=True)
    candidate_lengths: list[int] = []
    null_offset = code_str.find("\x00")
    if null_offset > 0:
        candidate_lengths.append(null_offset)

    candidate_ends: list[int] = []
    if isinstance(initial_error, SyntaxError) and initial_error.lineno is not None:
        candidate_ends.append(max(1, initial_error.lineno - 1))
    candidate_ends.extend(range(len(lines) - 1, max(0, len(lines) - _MAX_SNIPPET_PARSE_TRIM_ATTEMPTS - 1), -1))

    for end in candidate_ends:
        candidate_lengths.append(sum(len(line) for line in lines[:end]))

    seen_lengths: set[int] = set()
    for length in candidate_lengths:
        if length <= 0 or length in seen_lengths:
            continue
        seen_lengths.add(length)
        candidate = code_str[:length]
        if candidate.strip() == "":
            continue
        try:
            return ast.parse(f"{candidate}\n"), length
        except (SyntaxError, ValueError):
            continue
    return None


def _is_redundant_forwarding_source_start(bounded: bytes, start: int) -> bool:
    line_end = bounded.find(b"\n", start)
    line = bounded[start : line_end if line_end >= 0 else len(bounded)]
    quote_offsets = [offset for quote in (b"'", b'"') if (offset := line.find(quote)) >= 0]
    if quote_offsets:
        suffix_offsets = [offset for marker in (b";", b"#") if (offset := line.find(marker)) >= 0]
        if not suffix_offsets or min(quote_offsets) < min(suffix_offsets):
            return False
    forwarding = _simple_forwarded_alias_assignment(line)
    return (
        forwarding is not None
        and b"." not in forwarding[2]
        and forwarding[1] not in {*DANGEROUS_BUILTINS, *_BUILTINS_MODULE_NAMES}
    )


def _candidate_embedded_python_snippets(
    bounded: bytes,
    *,
    include_full_source: bool = False,
) -> list[_EmbeddedPythonCandidate]:
    candidates: list[_EmbeddedPythonCandidate] = []
    bounded_view = memoryview(bounded)
    block_matches = list(_EMBEDDED_PYTHON_BLOCK_PATTERN.finditer(bounded))
    block_spans = [match.span() for match in block_matches]
    priority_block_starts = {
        match.start()
        for match in block_matches
        if any(marker in match.group(0) for marker in _BUILTIN_ALIAS_CONTEXT_MARKERS)
    }
    priority_import_sites = _priority_import_sites(bounded)
    compound_import_ranges = [
        (header_start, import_offset)
        for import_offset, header_start in priority_import_sites
        if header_start is not None
    ]
    compound_priority_starts: set[int] = set()
    continuation_header_starts: set[int] = set()
    for header_start, import_offset in compound_import_ranges:
        line_start = bounded.rfind(b"\n", 0, header_start) + 1
        line_end = bounded.find(b"\n", header_start)
        if line_end < 0:
            line_end = len(bounded)
        structural_line = _python_structural_line_bytes(bounded[line_start:line_end]).rstrip()
        clause_keyword = _compound_header_keyword(structural_line)
        if clause_keyword in {b"else", b"elif", b"except", b"finally"}:
            continuation_header_starts.add(header_start)
        clause_context = _matching_clause_context_segments(
            bounded,
            line_start,
            _line_indent_width(bounded[line_start:line_end]),
            clause_keyword,
        )
        if clause_context:
            compound_priority_starts.add(clause_context[0][0])
        elif clause_keyword in {b"else", b"elif", b"except", b"finally"}:
            compound_priority_starts.add(import_offset)
        else:
            compound_priority_starts.add(header_start)
    ordinary_start_offsets: list[int] = []
    compound_range_index = 0
    for match in _EMBEDDED_PYTHON_START_PATTERN.finditer(bounded):
        start = match.start()
        if start in continuation_header_starts:
            continue
        while (
            compound_range_index < len(compound_import_ranges)
            and compound_import_ranges[compound_range_index][1] < start
        ):
            compound_range_index += 1
        if compound_range_index < len(compound_import_ranges):
            header_start, import_offset = compound_import_ranges[compound_range_index]
            if header_start < start <= import_offset:
                continue
        ordinary_start_offsets.append(start)
    all_start_offsets = sorted(
        {
            *ordinary_start_offsets,
            *compound_priority_starts,
        }
    )
    if (
        all_start_offsets
        and b"__future__" in bounded
        and b"annotations" in bounded
        and _source_defers_annotations(bounded)
    ):
        span = (all_start_offsets[0], len(bounded))
        return [(bounded[span[0] : span[1]], span, (span,))]
    priority_offsets = _priority_import_offsets(bounded, start_offsets=all_start_offsets)
    priority_starts = set(compound_priority_starts)
    for priority_offset in priority_offsets[: _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPETS + 1]:
        insertion_index = bisect_right(all_start_offsets, priority_offset)
        if insertion_index == 0:
            continue
        priority_starts.add(all_start_offsets[insertion_index - 1])
        if insertion_index >= 2:
            priority_starts.add(all_start_offsets[insertion_index - 2])
    start_offsets: list[int] = []
    for start in all_start_offsets:
        line_end = bounded.find(b"\n", start)
        line = bounded[start : line_end if line_end >= 0 else len(bounded)]
        if start not in priority_starts and _is_redundant_forwarding_source_start(bounded, start):
            continue
        if (
            start not in priority_starts
            and priority_offsets
            and start > priority_offsets[0]
            and _simple_late_binding_name(line) is not None
        ):
            continue
        start_offsets.append(start)
    if len(start_offsets) > _MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES:
        selected_required_starts = sorted(priority_starts)
        if len(selected_required_starts) > _MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES:
            leading_starts = _MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES // 2
            trailing_starts = _MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES - leading_starts
            selected_required_starts = [
                *selected_required_starts[:leading_starts],
                *selected_required_starts[-trailing_starts:],
            ]
        block_budget = _MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES - len(selected_required_starts)
        required_block_starts = sorted(priority_block_starts - priority_starts)
        if block_budget <= 0:
            required_block_starts = []
        elif len(required_block_starts) > block_budget:
            leading_blocks = block_budget // 2
            required_block_starts = [
                *required_block_starts[:leading_blocks],
                *required_block_starts[-(block_budget - leading_blocks) :],
            ]
        selected_required_starts.extend(required_block_starts)
        selected_required = set(selected_required_starts)
        ordinary_budget = _MAX_EMBEDDED_PYTHON_SOURCE_START_PROBES - len(selected_required)
        start_offsets = sorted(
            [
                *selected_required,
                *[start for start in start_offsets if start not in selected_required][:ordinary_budget],
            ]
        )

    if include_full_source:
        span = (0, len(bounded))
        candidates.append((bounded, span, (span,)))

    selected_start_offsets = set(start_offsets)
    for match in block_matches:
        span = match.span()
        if span[0] not in selected_start_offsets or (include_full_source and span[0] == 0):
            continue
        candidates.append((bounded_view[span[0] : span[1]], span, (span,)))

    for start in start_offsets:
        if include_full_source and start == 0:
            continue
        if any(block_start < start < block_end for block_start, block_end in block_spans):
            continue
        matching_block = next(
            ((block_start, block_end) for block_start, block_end in block_spans if block_start == start),
            None,
        )
        if matching_block is not None and start not in priority_starts:
            block_start, block_end = matching_block
            if not any(marker in bounded[block_start:block_end] for marker in _BUILTIN_ALIAS_CONTEXT_MARKERS):
                continue
        candidate_start = _candidate_start_with_enclosing_header(bounded, start)
        span = (candidate_start, len(bounded))
        candidates.append((bounded_view[candidate_start:], span, (span,)))

    preserved_prefix = candidates[:1] if include_full_source else []
    prioritized_starts = priority_starts | priority_block_starts
    remaining_candidates = candidates[len(preserved_prefix) :]
    remaining_candidates.sort(key=lambda candidate: (candidate[1][0] not in prioritized_starts, candidate[1][0]))
    candidates = [*preserved_prefix, *remaining_candidates]
    return candidates


def _priority_import_offsets(
    bounded: bytes,
    *,
    start_offsets: list[int] | None = None,
) -> list[int]:
    allowed_offsets = set(start_offsets) if start_offsets is not None else None
    return [
        offset
        for offset, header_start in _priority_import_sites(bounded)
        if allowed_offsets is None or offset in allowed_offsets or header_start in allowed_offsets
    ]


def _same_line_compound_header_start(prefix: bytes, line_start: int) -> int | None:
    prefix = prefix.rstrip(b" \t\r")
    if not _python_structural_line_bytes(prefix).rstrip().endswith(b":"):
        return None
    for match in _COMPOUND_HEADER_MATCH_PATTERN.finditer(prefix):
        framing = prefix[: match.start()]
        if all(byte in b" \t\r" or not 0x20 <= byte < 0x7F for byte in framing):
            return line_start + match.start()
    return None


def _priority_import_sites(bounded: bytes) -> list[tuple[int, int | None]]:
    sites: list[tuple[int, int | None]] = []
    matches = iter(_PRIORITY_EMBEDDED_PYTHON_IMPORT_START_PATTERN.finditer(bounded.lower()))
    match = next(matches, None)
    if match is None:
        return sites
    line_start = 0
    multiline_quote: bytes | None = None
    for line in bounded.splitlines(keepends=True):
        line_end = line_start + len(line)
        while match is not None and match.start() < line_end:
            offset = match.start()
            if multiline_quote is None:
                prefix = bounded[line_start:offset].rstrip(b" \t\r")
                structural_prefix = _python_structural_line_bytes(prefix).rstrip()
                binary_prefix = bool(prefix) and structural_prefix == prefix and not 0x20 <= prefix[-1] < 0x7F
                header_start = _same_line_compound_header_start(prefix, line_start)
                source_like_prefix = (
                    not prefix or binary_prefix or structural_prefix.endswith(b";") or header_start is not None
                )
                if not source_like_prefix:
                    match = next(matches, None)
                    continue
                sites.append((offset, header_start))
            match = next(matches, None)
        if match is None:
            break
        multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
        line_start = line_end
    return sites


def _span_contains_priority_offset(span: tuple[int, int], priority_offsets: list[int]) -> bool:
    index = bisect_left(priority_offsets, span[0])
    return index < len(priority_offsets) and priority_offsets[index] < span[1]


def _bounded_priority_embedded_python_candidate(
    candidate: bytes,
    span: tuple[int, int],
    priority_offsets: list[int],
) -> _SelectedEmbeddedPythonCandidate:
    index = bisect_left(priority_offsets, span[0])
    if index >= len(priority_offsets) or priority_offsets[index] >= span[1]:
        return candidate, span, (span,)
    fallback_candidate: _SelectedEmbeddedPythonCandidate | None = None
    for priority_offset in priority_offsets[index:]:
        if priority_offset >= span[1]:
            break
        (
            compact_candidate,
            compact_span,
            compact_real_ranges,
            has_usage_lines,
        ) = _bounded_priority_embedded_python_candidate_at_offset(candidate, span, priority_offset - span[0])
        if has_usage_lines:
            return compact_candidate, compact_span, compact_real_ranges
        if fallback_candidate is None:
            fallback_candidate = (compact_candidate, compact_span, compact_real_ranges)
    return fallback_candidate or (candidate, span, (span,))


def _bounded_priority_embedded_python_candidate_at_offset(
    candidate: bytes,
    span: tuple[int, int],
    priority_relative_offset: int,
) -> tuple[bytes, tuple[int, int], tuple[tuple[int, int], ...], bool]:
    if priority_relative_offset >= _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
        line_start = candidate.rfind(b"\n", 0, priority_relative_offset) + 1
    else:
        line_start = 0
    bounded_end = min(len(candidate), line_start + _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES)
    if bounded_end < len(candidate):
        complete_line_end = candidate.rfind(b"\n", line_start, bounded_end) + 1
        if complete_line_end > line_start:
            bounded_end = complete_line_end
    segment_ranges: list[tuple[int, int]] = []

    def add_segment(start: int, end: int) -> None:
        segment = (start, end)
        if end > start and segment not in segment_ranges:
            segment_ranges.append(segment)

    block_header_end = candidate.find(b"\n")
    if (
        block_header_end != -1
        and line_start > block_header_end
        and candidate[:block_header_end].lstrip().startswith((b"def ", b"async def ", b"class "))
    ):
        add_segment(0, block_header_end + 1)
    for header_start, header_end in _enclosing_compound_header_segments(candidate, line_start):
        add_segment(header_start, header_end)
    add_segment(line_start, bounded_end)

    retained_context = _compact_candidate_segments(candidate, segment_ranges)
    aliases = _priority_import_aliases(retained_context)
    has_late_reference_syntax = any(token in candidate[bounded_end:] for token in (b"(", b".", b"["))
    usage_lines, proved_rule_codes = (
        _priority_alias_usage_lines(candidate, aliases, bounded_end)
        if aliases and has_late_reference_syntax
        else ([], frozenset())
    )
    for usage_line in usage_lines:
        for header_start, header_end in _enclosing_compound_header_segments(candidate, usage_line[0]):
            add_segment(header_start, header_end)
        for context_start, context_end in _nearby_prior_source_segments(candidate, usage_line[0]):
            add_segment(context_start, context_end)
        add_segment(*usage_line)
        for definition_start, definition_end in _definition_time_usage_segments(candidate, *usage_line):
            add_segment(definition_start, definition_end)
        for endpoint_start, endpoint_end in _following_usage_call_segments(candidate, *usage_line):
            add_segment(endpoint_start, endpoint_end)

    tail_start = max(bounded_end, len(candidate) - _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES)
    tail_start = candidate.rfind(b"\n", 0, tail_start) + 1
    if bounded_end < tail_start < len(candidate):
        add_segment(tail_start, len(candidate))

    merged_ranges = _merge_candidate_segment_ranges(segment_ranges)
    compact_candidate = _compact_candidate_segments(candidate, merged_ranges)
    for rule_code in sorted(proved_rule_codes):
        proof = _PROVEN_HIGH_RISK_CALL_PROBES.get(rule_code)
        if proof is not None:
            compact_candidate += proof[1]
    if not merged_ranges:
        return compact_candidate, span, (span,), bool(usage_lines)

    span_start = span[0] + merged_ranges[0][0]
    span_end = span[0] + max(end for _start, end in merged_ranges)
    real_ranges = tuple((span[0] + start, span[0] + end) for start, end in merged_ranges)
    return compact_candidate, (span_start, span_end), real_ranges, bool(usage_lines)


def _is_priority_module_name(module_name: str) -> bool:
    module_name = module_name.lower()
    return any(
        module_name == priority_module or module_name.startswith(f"{priority_module}.")
        for priority_module in _PRIORITY_EMBEDDED_PYTHON_MODULES
    )


def _priority_import_aliases(candidate: bytes) -> frozenset[bytes]:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(candidate)
    source = textwrap.dedent(source)
    parsed_snippet = _parse_embedded_python_snippet(source)
    if parsed_snippet is None:
        return frozenset()
    tree, parsed_chars = parsed_snippet
    source = source[:parsed_chars]

    aliases: set[bytes] = set()
    for statement in ast.walk(tree):
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                if _is_priority_module_name(alias.name):
                    root_name = alias.name.split(".", maxsplit=1)[0]
                    aliases.add((alias.asname or root_name).encode("utf-8"))
        elif isinstance(statement, ast.ImportFrom) and statement.module is not None:
            root_name = statement.module.split(".", maxsplit=1)[0]
            if _is_priority_module_name(statement.module):
                for alias in statement.names:
                    if alias.name == "*":
                        aliases.update(
                            name.encode("utf-8") for name in _PRIORITY_WILDCARD_IMPORT_ALIASES.get(root_name, ())
                        )
                    else:
                        aliases.add((alias.asname or alias.name).encode("utf-8"))
    aliases.update(_priority_assignment_aliases(source, tree, {alias.decode("utf-8") for alias in aliases}))
    return frozenset(aliases)


def _runpy_import_aliases(candidate: bytes) -> frozenset[str]:
    prefix = candidate[:_MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES].lstrip(b"\x00\xff")
    source = prefix.decode("utf-8", errors="ignore")
    parsed_snippet = _parse_embedded_python_snippet(textwrap.dedent(source))
    if parsed_snippet is None:
        return frozenset()
    tree, _parsed_chars = parsed_snippet
    if not isinstance(tree, ast.Module):
        return frozenset()
    aliases: set[str] = set()
    for statement in _compact_deterministically_executed_statements(tree.body):
        _update_compact_runpy_aliases(statement, aliases, for_suppression=True)
    return frozenset(aliases)


def _has_late_alias_rebinding(candidate: bytes, alias: str) -> bool:
    encoded_alias = re.escape(alias.encode("utf-8"))
    return bool(
        re.search(
            rb"(?m)(?:^|[;(,\[])\s*"
            + encoded_alias
            + rb"(?:\s*:[^=\n]+)?\s*(?::=|=(?!=))"
            + rb"|\b(?:as|class|def|del|case)\s+"
            + encoded_alias
            + rb"\b(?!\s*\.)"
            + rb"|\bfor\s+"
            + encoded_alias
            + rb"(?=\s*(?:in\b|[,\])]))"
            + rb"|[\[(][^\])\n]*\b"
            + encoded_alias
            + rb"\b[^\])\n]*[\])]\s*=(?!=)",
            candidate,
        )
    )


def _compact_tail_module_lines(tail: bytes) -> Iterator[tuple[bytes, tuple[ast.stmt, ...]]]:
    """Yield ordered module-scope lines and any parseable statements they contain."""

    def parse_module_scope_statements(chunk: bytes) -> tuple[ast.stmt, ...] | None:
        decoded_chunk = chunk.decode("utf-8", errors="ignore").lstrip("\x00\ufeff")
        try:
            tree = ast.parse(decoded_chunk)
        except (RecursionError, SyntaxError, ValueError):
            return None
        parents, executed_statement_ids = _compact_module_scope_context(tree)
        return tuple(
            statement
            for statement in _compact_deterministically_executed_statements(tree.body)
            if _is_compact_module_scope_node(statement, parents, executed_statement_ids)
        )

    def chunk_is_incomplete(chunk: bytes) -> bool:
        try:
            compiled = codeop.compile_command(chunk.decode("utf-8", errors="ignore"), symbol="exec")
        except (RecursionError, SyntaxError, ValueError):
            return False
        return compiled is None

    def emit_chunk(chunk: bytes) -> tuple[bytes, tuple[ast.stmt, ...]] | None:
        statements = parse_module_scope_statements(chunk)
        if statements is not None:
            return b"", statements
        structural_chunk = b"\n".join(
            line for raw_line in chunk.splitlines() if (line := _python_structural_line_bytes(raw_line).strip())
        )
        return (structural_chunk, ()) if structural_chunk else None

    complete_tail = emit_chunk(tail)
    if complete_tail is not None and complete_tail[1]:
        yield complete_tail
        return

    chunk_lines: list[bytes] = []
    for raw_line in tail.splitlines(keepends=True):
        structural_line = _python_structural_line_bytes(raw_line).strip()
        starts_top_level_statement = bool(structural_line) and not raw_line[:1].isspace()
        if not chunk_lines:
            if starts_top_level_statement:
                chunk_lines.append(raw_line)
            continue
        if starts_top_level_statement:
            current_chunk = b"".join(chunk_lines)
            if not chunk_is_incomplete(current_chunk):
                emitted = emit_chunk(current_chunk)
                if emitted is not None:
                    yield emitted
                chunk_lines = [raw_line]
                continue
        chunk_lines.append(raw_line)
    if chunk_lines:
        emitted = emit_chunk(b"".join(chunk_lines))
        if emitted is not None:
            yield emitted


def _compact_prefix_module_lines(candidate: bytes) -> Iterator[tuple[bytes, tuple[ast.stmt, ...]]]:
    """Yield bounded prefix statements in source order without hoisting scoped bindings."""
    prefix_end = min(len(candidate), _MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES)
    if prefix_end < len(candidate):
        prefix_end = candidate.rfind(b"\n", 0, prefix_end) + 1
    raw_prefix = candidate[:prefix_end]
    prefix = raw_prefix.lstrip(b"\x00\xff")
    prefix_offset = len(raw_prefix) - len(prefix)
    prefix_source, prefix_byte_offsets = _decode_utf8_with_byte_offsets(prefix)
    parsed_prefix_source = textwrap.dedent(prefix_source)
    parsed_snippet = _parse_embedded_python_snippet(parsed_prefix_source)
    tail_start = 0
    if parsed_snippet is not None:
        tree, parsed_chars = parsed_snippet
        if isinstance(tree, ast.Module):
            parents, executed_statement_ids = _compact_module_scope_context(tree)
            for statement in _compact_deterministically_executed_statements(tree.body):
                if _is_compact_module_scope_node(statement, parents, executed_statement_ids):
                    yield b"", (statement,)
        tail_start = (
            prefix_end
            if parsed_chars == len(parsed_prefix_source)
            else (prefix_offset + prefix_byte_offsets[parsed_chars] if parsed_prefix_source == prefix_source else 0)
        )
    yield from _compact_tail_module_lines(candidate[tail_start:])


def _builtins_import_alias_state(candidate: bytes) -> tuple[frozenset[str], frozenset[str]]:
    aliases = {"builtins", "__builtins__"}
    for line, statements in _compact_prefix_module_lines(candidate):
        if not statements:
            for alias in list(aliases):
                if _has_late_alias_rebinding(line, alias):
                    aliases.discard(alias)
        for statement in statements:
            _update_compact_builtins_aliases(statement, aliases)
    canonical_aliases = {"builtins", "__builtins__"}
    return frozenset(aliases - canonical_aliases), frozenset(canonical_aliases - aliases)


def _update_compact_typed_import_aliases(statement: ast.stmt, aliases: dict[str, str]) -> None:
    aliases_before = dict(aliases)
    if isinstance(statement, ast.Import):
        for alias in statement.names:
            local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
            aliases.pop(local_name, None)
            if alias.name in {"ctypes", "webbrowser"}:
                aliases[local_name] = alias.name
    elif isinstance(statement, ast.ImportFrom):
        for alias in statement.names:
            aliases.pop(alias.asname or alias.name, None)
    elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
        value = statement.value
        targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
        for target in targets:
            for name in _assignment_target_names(target):
                aliases.pop(name, None)
                if isinstance(target, ast.Name) and isinstance(value, ast.Name) and value.id in aliases_before:
                    aliases[name] = aliases_before[value.id]
    elif isinstance(statement, (ast.AugAssign, ast.For, ast.AsyncFor)):
        for name in _assignment_target_names(statement.target):
            aliases.pop(name, None)
    elif isinstance(statement, (ast.With, ast.AsyncWith)):
        for item in statement.items:
            if item.optional_vars is not None:
                for name in _assignment_target_names(item.optional_vars):
                    aliases.pop(name, None)
    elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        aliases.pop(statement.name, None)
    elif isinstance(statement, ast.Delete):
        for target in statement.targets:
            for name in _assignment_target_names(target):
                aliases.pop(name, None)
    for expression in _deterministically_evaluated_statement_expressions(
        statement,
        evaluate_annotations=False,
    ):
        for node in _deterministically_executed_expression_nodes(expression):
            if isinstance(node, ast.NamedExpr):
                for name in _assignment_target_names(node.target):
                    aliases.pop(name, None)


def _typed_import_aliases(candidate: bytes) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for line, statements in _compact_prefix_module_lines(candidate):
        if not statements:
            for alias_name in list(aliases):
                if _has_late_alias_rebinding(line, alias_name):
                    aliases.pop(alias_name, None)
        for statement in statements:
            _update_compact_typed_import_aliases(statement, aliases)
    return aliases


def _unsafe_typed_member_aliases(
    candidate: bytes,
    _inherited_typed_aliases: Mapping[str, str],
) -> dict[str, _TypedMemberCallableValue]:
    typed_aliases: dict[str, tuple[str, int]] = {}
    cached_typed_identities: dict[str, tuple[str, int]] = {
        "ctypes": ("ctypes", 0),
        "webbrowser": ("webbrowser", 0),
    }
    next_typed_identity = 1
    builtins_aliases = {"builtins", "__builtins__"}
    safe_members: set[tuple[tuple[str, int], str]] = set()
    unknown_members: set[tuple[tuple[str, int], str]] = set()
    deleted_members: set[tuple[tuple[str, int], str]] = set()
    member_callable_values: dict[tuple[tuple[str, int], str], _TypedMemberCallableValue] = {}
    callable_aliases: dict[str, _TypedMemberCallableValue] = {}
    sys_aliases: set[str] = set()
    sys_modules_aliases: set[str] = set()
    sys_modules_pop_aliases: set[str] = set()
    sys_modules_clear_aliases: set[str] = set()
    print_is_builtin = True
    builtins_print_is_builtin = True
    setattr_is_builtin = True

    def current_typed_identity(module_name: str) -> tuple[str, int]:
        nonlocal next_typed_identity
        identity = cached_typed_identities.get(module_name)
        if identity is None:
            identity = (module_name, next_typed_identity)
            cached_typed_identities[module_name] = identity
            next_typed_identity += 1
        return identity

    def typed_member(node: ast.AST) -> tuple[tuple[str, int], str] | None:
        if not isinstance(node, ast.Attribute) or not isinstance(node.value, ast.Name):
            return None
        owner = typed_aliases.get(node.value.id)
        if owner is None or _typed_member_high_risk_call(owner[0], node.attr) is None:
            return None
        return owner, node.attr

    def typed_mapping_owner(node: ast.AST) -> tuple[str, int] | None:
        if isinstance(node, ast.Attribute) and node.attr == "__dict__" and isinstance(node.value, ast.Name):
            return typed_aliases.get(node.value.id)
        if (
            isinstance(node, ast.Call)
            and _simple_reference_name(node.func) in {"vars", "builtins.vars", "__builtins__.vars"}
            and len(node.args) == 1
            and isinstance(node.args[0], ast.Name)
        ):
            return typed_aliases.get(node.args[0].id)
        return None

    def static_member_target(target: ast.AST) -> tuple[tuple[str, int], str] | None:
        direct_member = typed_member(target)
        if direct_member is not None:
            return direct_member
        if not isinstance(target, ast.Subscript):
            return None
        owner = typed_mapping_owner(target.value)
        member_name = _static_getattr_member_name(target.slice)
        if owner is None or member_name is None or _typed_member_high_risk_call(owner[0], member_name) is None:
            return None
        return owner, member_name

    def expression_callable_value(value: ast.AST) -> _TypedMemberCallableValue | None:
        reference = _simple_reference_name(value)
        if reference is not None and reference in callable_aliases:
            return callable_aliases[reference]
        member = typed_member(value)
        if member is None or member in safe_members or member in unknown_members:
            return None
        owner, member_name = member
        return member_callable_values.get(member, frozenset({(owner[0], member_name, False)}))

    def is_safe_print_reference(value: ast.AST) -> bool:
        nonlocal print_is_builtin, builtins_print_is_builtin
        if isinstance(value, ast.Name) and value.id == "print":
            return print_is_builtin
        return bool(
            isinstance(value, ast.Attribute)
            and value.attr == "print"
            and isinstance(value.value, ast.Name)
            and value.value.id in builtins_aliases
            and builtins_print_is_builtin
        )

    def record_member_state(owner: tuple[str, int], member_name: str, value: ast.AST) -> None:
        member = (owner, member_name)
        deleted_members.discard(member)
        if is_safe_print_reference(value):
            safe_members.add(member)
            unknown_members.discard(member)
            member_callable_values.pop(member, None)
            return
        callable_value = expression_callable_value(value)
        if callable_value is not None:
            safe_members.discard(member)
            unknown_members.discard(member)
            member_callable_values[member] = callable_value
            return
        safe_members.discard(member)
        unknown_members.add(member)
        member_callable_values.pop(member, None)

    def record_member_delete(owner: tuple[str, int], member_name: str) -> None:
        member = (owner, member_name)
        safe_members.discard(member)
        unknown_members.discard(member)
        member_callable_values.pop(member, None)
        deleted_members.add(member)

    def bind_name(target_name: str, value: ast.AST | None) -> None:
        nonlocal print_is_builtin, setattr_is_builtin
        callable_value = expression_callable_value(value) if value is not None else None
        typed_value = typed_aliases.get(value.id) if isinstance(value, ast.Name) else None
        callable_aliases.pop(target_name, None)
        typed_aliases.pop(target_name, None)
        if callable_value is not None:
            callable_aliases[target_name] = callable_value
        if typed_value is not None:
            typed_aliases[target_name] = typed_value
        if target_name == "print":
            print_is_builtin = value is not None and is_safe_print_reference(value)
        elif target_name == "setattr":
            setattr_is_builtin = bool(
                value is not None
                and (
                    _simple_reference_name(value) == "setattr"
                    or (
                        isinstance(value, ast.Attribute)
                        and value.attr == "setattr"
                        and isinstance(value.value, ast.Name)
                        and value.value.id in builtins_aliases
                    )
                )
            )

    def bind_target(target: ast.AST, value: ast.AST | None) -> None:
        nonlocal builtins_print_is_builtin
        member = static_member_target(target)
        if member is not None and value is not None:
            record_member_state(*member, value)
            return
        if (
            isinstance(target, ast.Attribute)
            and target.attr == "print"
            and isinstance(target.value, ast.Name)
            and target.value.id in builtins_aliases
        ):
            builtins_print_is_builtin = value is not None and is_safe_print_reference(value)
            return
        if isinstance(target, ast.Name):
            bind_name(target.id, value)
        elif isinstance(target, ast.Starred):
            bind_target(target.value, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            values = value.elts if isinstance(value, (ast.Tuple, ast.List)) else []
            for index, element in enumerate(target.elts):
                bind_target(element, values[index] if index < len(values) else None)

    def delete_target(target: ast.AST) -> None:
        member = static_member_target(target)
        if member is not None:
            record_member_delete(*member)
            return
        if isinstance(target, ast.Name):
            bind_name(target.id, None)
        elif isinstance(target, ast.Starred):
            delete_target(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                delete_target(element)

    def clear_module_helper_target(target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            sys_aliases.discard(target.id)
            sys_modules_aliases.discard(target.id)
            sys_modules_pop_aliases.discard(target.id)
            sys_modules_clear_aliases.discard(target.id)
        elif isinstance(target, ast.Starred):
            clear_module_helper_target(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                clear_module_helper_target(element)

    def bind_module_helper_target(
        target: ast.AST,
        value: ast.AST,
        sys_before: Collection[str],
        modules_before: Collection[str],
        pop_before: Collection[str],
        clear_before: Collection[str],
    ) -> None:
        if isinstance(target, ast.Name):
            clear_module_helper_target(target)
            if isinstance(value, ast.Name):
                if value.id in sys_before:
                    sys_aliases.add(target.id)
                elif value.id in modules_before:
                    sys_modules_aliases.add(target.id)
                elif value.id in pop_before:
                    sys_modules_pop_aliases.add(target.id)
                elif value.id in clear_before:
                    sys_modules_clear_aliases.add(target.id)
            elif (
                isinstance(value, ast.Attribute)
                and value.attr == "modules"
                and isinstance(value.value, ast.Name)
                and value.value.id in sys_before
            ):
                sys_modules_aliases.add(target.id)
            elif isinstance(value, ast.Attribute) and value.attr in {"pop", "__delitem__", "clear"}:
                is_modules_mapping = (isinstance(value.value, ast.Name) and value.value.id in modules_before) or (
                    isinstance(value.value, ast.Attribute)
                    and value.value.attr == "modules"
                    and isinstance(value.value.value, ast.Name)
                    and value.value.value.id in sys_before
                )
                if is_modules_mapping:
                    if value.attr == "clear":
                        sys_modules_clear_aliases.add(target.id)
                    else:
                        sys_modules_pop_aliases.add(target.id)
        elif isinstance(target, ast.Starred):
            clear_module_helper_target(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for target_item, value_item in zip(target.elts, value.elts, strict=True):
                    bind_module_helper_target(
                        target_item,
                        value_item,
                        sys_before,
                        modules_before,
                        pop_before,
                        clear_before,
                    )
            else:
                clear_module_helper_target(target)

    def invalidate_cached_typed_identity(module_name: str | None) -> None:
        if module_name == "*":
            cached_typed_identities.clear()
        elif module_name in {"ctypes", "webbrowser"}:
            cached_typed_identities.pop(module_name, None)

    def record_helper_call(call: ast.Call) -> None:
        nonlocal builtins_print_is_builtin

        def record_static_update(owner: tuple[str, int], update: ast.AST) -> None:
            def record_item(key: ast.AST, value: ast.AST) -> None:
                member_name = _static_getattr_member_name(key)
                if member_name is not None and _typed_member_high_risk_call(owner[0], member_name) is not None:
                    record_member_state(owner, member_name, value)

            def invalidate_unknown() -> None:
                for member_name in _TYPED_PROOF_MEMBER_NAMES:
                    if _typed_member_high_risk_call(owner[0], member_name) is not None:
                        member = (owner, member_name)
                        safe_members.discard(member)
                        unknown_members.add(member)
                        deleted_members.discard(member)
                        member_callable_values.pop(member, None)

            _replay_static_update_items(update, record_item, invalidate_unknown)

        reference = _simple_reference_name(call.func)
        evicted_name = _static_sys_modules_eviction_name(
            call,
            set(sys_aliases),
            set(sys_modules_aliases),
            set(sys_modules_pop_aliases),
            set(sys_modules_clear_aliases),
        )
        if evicted_name is not None:
            invalidate_cached_typed_identity(evicted_name)
            return
        if reference in {"setattr", "builtins.setattr", "__builtins__.setattr"} and len(call.args) >= 3:
            helper_is_builtin = reference != "setattr" or setattr_is_builtin
            owner = call.args[0]
            member_name = _static_getattr_member_name(call.args[1])
            if helper_is_builtin and isinstance(owner, ast.Name) and member_name is not None:
                typed_owner = typed_aliases.get(owner.id)
                if typed_owner is not None and _typed_member_high_risk_call(typed_owner[0], member_name) is not None:
                    record_member_state(typed_owner, member_name, call.args[2])
                elif owner.id in builtins_aliases and member_name == "print":
                    builtins_print_is_builtin = is_safe_print_reference(call.args[2])
            return
        if reference in {"delattr", "builtins.delattr", "__builtins__.delattr"} and len(call.args) >= 2:
            owner = call.args[0]
            member_name = _static_getattr_member_name(call.args[1])
            if isinstance(owner, ast.Name) and member_name is not None:
                typed_owner = typed_aliases.get(owner.id)
                if typed_owner is not None and _typed_member_high_risk_call(typed_owner[0], member_name) is not None:
                    record_member_delete(typed_owner, member_name)
            return
        if not isinstance(call.func, ast.Attribute):
            return
        if call.func.attr == "__setitem__" and len(call.args) >= 2:
            module_name = typed_mapping_owner(call.func.value)
            key_index = 0
            value_index = 1
            if (
                module_name is None
                and reference in {"dict.__setitem__", "builtins.dict.__setitem__", "__builtins__.dict.__setitem__"}
                and len(call.args) >= 3
            ):
                module_name = typed_mapping_owner(call.args[0])
                key_index = 1
                value_index = 2
            member_name = _static_getattr_member_name(call.args[key_index])
            if module_name is not None and member_name is not None:
                record_member_state(module_name, member_name, call.args[value_index])
            return
        if call.func.attr == "setdefault" and len(call.args) >= 2:
            mapping_owner = typed_mapping_owner(call.func.value)
            key_index = 0
            value_index = 1
            if (
                mapping_owner is None
                and reference in {"dict.setdefault", "builtins.dict.setdefault", "__builtins__.dict.setdefault"}
                and len(call.args) >= 3
            ):
                mapping_owner = typed_mapping_owner(call.args[0])
                key_index = 1
                value_index = 2
            member_name = _static_getattr_member_name(call.args[key_index])
            if (
                mapping_owner is not None
                and member_name is not None
                and (mapping_owner, member_name) in deleted_members
            ):
                record_member_state(mapping_owner, member_name, call.args[value_index])
            return
        if call.func.attr != "update":
            return
        mapping_node = call.func.value
        keyword_values = {keyword.arg: keyword.value for keyword in call.keywords if keyword.arg is not None}
        if (module_name := typed_mapping_owner(mapping_node)) is not None:
            for argument in call.args:
                record_static_update(module_name, argument)
            for member_name, value in keyword_values.items():
                if _typed_member_high_risk_call(module_name[0], member_name) is not None:
                    record_member_state(module_name, member_name, value)
            return
        if reference not in {"dict.update", "builtins.dict.update", "__builtins__.dict.update"} or not call.args:
            return
        if (module_name := typed_mapping_owner(call.args[0])) is not None:
            for argument in call.args[1:]:
                record_static_update(module_name, argument)
            for member_name, value in keyword_values.items():
                if _typed_member_high_risk_call(module_name[0], member_name) is not None:
                    record_member_state(module_name, member_name, value)

    def binding_snapshot() -> tuple[Any, ...]:
        return (
            dict(typed_aliases),
            dict(callable_aliases),
            set(builtins_aliases),
            set(sys_aliases),
            set(sys_modules_aliases),
            set(sys_modules_pop_aliases),
            set(sys_modules_clear_aliases),
            print_is_builtin,
            setattr_is_builtin,
        )

    def restore_bindings(snapshot: tuple[Any, ...]) -> None:
        nonlocal print_is_builtin, setattr_is_builtin
        typed_aliases.clear()
        typed_aliases.update(snapshot[0])
        callable_aliases.clear()
        callable_aliases.update(snapshot[1])
        builtins_aliases.clear()
        builtins_aliases.update(snapshot[2])
        sys_aliases.clear()
        sys_aliases.update(snapshot[3])
        sys_modules_aliases.clear()
        sys_modules_aliases.update(snapshot[4])
        sys_modules_pop_aliases.clear()
        sys_modules_pop_aliases.update(snapshot[5])
        sys_modules_clear_aliases.clear()
        sys_modules_clear_aliases.update(snapshot[6])
        print_is_builtin, setattr_is_builtin = snapshot[7:9]

    def replay_statement(statement: ast.stmt) -> None:
        sys_aliases_before = frozenset(sys_aliases)
        sys_modules_aliases_before = frozenset(sys_modules_aliases)
        sys_modules_pop_aliases_before = frozenset(sys_modules_pop_aliases)
        sys_modules_clear_aliases_before = frozenset(sys_modules_clear_aliases)
        for expression in _deterministically_evaluated_statement_expressions(
            statement,
            evaluate_annotations=False,
        ):
            for call in _deterministically_executed_expression_calls(expression):
                record_helper_call(call)
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
                bind_name(local_name, None)
                clear_module_helper_target(ast.Name(id=local_name))
                if alias.name in {"ctypes", "webbrowser"}:
                    typed_aliases[local_name] = current_typed_identity(alias.name)
                elif alias.name == "sys":
                    sys_aliases.add(local_name)
        elif isinstance(statement, ast.ImportFrom):
            for alias in statement.names:
                target_name = alias.asname or alias.name
                bind_name(target_name, None)
                clear_module_helper_target(ast.Name(id=target_name))
                if (
                    statement.module in {"ctypes", "webbrowser"}
                    and _typed_member_high_risk_call(statement.module, alias.name) is not None
                ):
                    owner = current_typed_identity(statement.module)
                    member = (owner, alias.name)
                    if member not in safe_members and member not in unknown_members:
                        callable_aliases[target_name] = member_callable_values.get(
                            member, frozenset({(owner[0], alias.name, False)})
                        )
                elif statement.module == "sys" and alias.name == "modules":
                    sys_modules_aliases.add(target_name)
        elif isinstance(statement, ast.Assign):
            for target in statement.targets:
                bind_target(target, statement.value)
                bind_module_helper_target(
                    target,
                    statement.value,
                    sys_aliases_before,
                    sys_modules_aliases_before,
                    sys_modules_pop_aliases_before,
                    sys_modules_clear_aliases_before,
                )
        elif isinstance(statement, ast.AnnAssign):
            bind_target(statement.target, statement.value)
            if statement.value is not None:
                bind_module_helper_target(
                    statement.target,
                    statement.value,
                    sys_aliases_before,
                    sys_modules_aliases_before,
                    sys_modules_pop_aliases_before,
                    sys_modules_clear_aliases_before,
                )
        elif isinstance(statement, (ast.AugAssign, ast.For, ast.AsyncFor)):
            bind_target(statement.target, None)
            clear_module_helper_target(statement.target)
        elif isinstance(statement, (ast.With, ast.AsyncWith)):
            for item in statement.items:
                if item.optional_vars is not None:
                    bind_target(item.optional_vars, None)
                    clear_module_helper_target(item.optional_vars)
        elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            bind_name(statement.name, None)
            clear_module_helper_target(ast.Name(id=statement.name))
        elif isinstance(statement, ast.ClassDef):
            bind_name(statement.name, None)
            clear_module_helper_target(ast.Name(id=statement.name))
            class_bindings = binding_snapshot()
            for child in _compact_deterministically_executed_statements(statement.body):
                replay_statement(child)
            restore_bindings(class_bindings)
        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                if isinstance(target, ast.Subscript) and (
                    (isinstance(target.value, ast.Name) and target.value.id in sys_modules_aliases)
                    or (
                        isinstance(target.value, ast.Attribute)
                        and target.value.attr == "modules"
                        and isinstance(target.value.value, ast.Name)
                        and target.value.value.id in sys_aliases
                    )
                ):
                    invalidate_cached_typed_identity(_static_getattr_member_name(target.slice))
                delete_target(target)
                clear_module_helper_target(target)
        _update_compact_builtins_aliases(statement, builtins_aliases)

    for line, statements in _compact_prefix_module_lines(candidate):
        if not statements:
            for alias_name in list(typed_aliases):
                if _has_late_alias_rebinding(line, alias_name):
                    typed_aliases.pop(alias_name, None)
            for alias_name in list(callable_aliases):
                if _has_late_alias_rebinding(line, alias_name):
                    callable_aliases.pop(alias_name, None)
            continue
        for statement in statements:
            replay_statement(statement)
    return callable_aliases


def _priority_assignment_aliases(source: str, tree: ast.AST, priority_aliases: set[str]) -> set[bytes]:
    aliases: set[bytes] = set()
    discovered_aliases = set(priority_aliases)
    library_loader_constructors = _priority_library_loader_constructor_references(tree)
    expensive_probes = 0
    for target, value in _assignment_targets_and_values_in_tree(tree):
        value_reference = _simple_reference_name(value)
        if value_reference in library_loader_constructors:
            library_loader_constructors.add(target)
            aliases.add(target.encode("utf-8"))
            discovered_aliases.add(target)
            continue
        if isinstance(value, ast.Call) and _simple_reference_name(value.func) in library_loader_constructors:
            aliases.add(target.encode("utf-8"))
            discovered_aliases.add(target)
            continue
        if _expression_is_priority_alias_reference(value, discovered_aliases):
            aliases.add(target.encode("utf-8"))
            discovered_aliases.add(target)
            continue
        reference_roots = _alias_reference_root_names(value)
        if not reference_roots and isinstance(value, ast.Call):
            reference_roots = _alias_reference_root_names(value.func)
        if not reference_roots or reference_roots.isdisjoint(discovered_aliases):
            continue
        if expensive_probes >= _MAX_PRIORITY_ASSIGNMENT_PROBES:
            continue
        expensive_probes += 1
        probe = f"{source}\n" + "\n".join(_priority_assignment_probe_calls(target))
        try:
            probe_tree = ast.parse(probe)
        except (SyntaxError, ValueError):
            continue
        if _resolve_alias_aware_high_risk_calls(probe_tree):
            aliases.add(target.encode("utf-8"))
            discovered_aliases.add(target)
    return aliases


def _priority_library_loader_constructor_references(tree: ast.AST) -> set[str]:
    references: set[str] = set()
    for statement in ast.walk(tree):
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                if alias.name == "ctypes":
                    references.add(f"{alias.asname or 'ctypes'}.LibraryLoader")
        elif isinstance(statement, ast.ImportFrom) and statement.module == "ctypes":
            references.update(alias.asname or alias.name for alias in statement.names if alias.name == "LibraryLoader")
    return references


def _assignment_targets_and_values_in_tree(tree: ast.AST) -> list[tuple[str, ast.AST]]:
    targets_and_values: list[tuple[str, ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                targets_and_values.extend((name, node.value) for name in _assignment_target_names(target))
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            targets_and_values.extend((name, node.value) for name in _assignment_target_names(node.target))
    return targets_and_values


def _expression_is_priority_alias_reference(node: ast.AST, aliases: set[str]) -> bool:
    if isinstance(node, ast.Name):
        return node.id in aliases or node.id in DANGEROUS_BUILTINS
    if isinstance(node, ast.Attribute):
        return _expression_is_priority_alias_reference(node.value, aliases)
    if isinstance(node, ast.Subscript):
        return _expression_is_priority_alias_reference(node.value, aliases)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(_expression_is_priority_alias_reference(element, aliases) for element in node.elts)
    if isinstance(node, ast.Dict):
        return any(
            _expression_is_priority_alias_reference(candidate, aliases)
            for candidate in [*node.keys, *node.values]
            if candidate is not None
        )
    if isinstance(node, ast.IfExp):
        return _expression_is_priority_alias_reference(node.body, aliases) or _expression_is_priority_alias_reference(
            node.orelse, aliases
        )
    if isinstance(node, ast.BoolOp):
        return any(_expression_is_priority_alias_reference(value, aliases) for value in node.values)
    if isinstance(node, ast.Call):
        call_name = _simple_reference_name(node.func)
        if call_name in {"getattr", "builtins.getattr"} and len(node.args) >= 2 and not node.keywords:
            return _expression_is_priority_alias_reference(node.args[0], aliases)
    return False


def _simple_reference_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _simple_reference_name(node.value)
        if parent is None:
            return None
        return f"{parent}.{node.attr}"
    return None


def _priority_assignment_probe_calls(target: str) -> list[str]:
    return [
        f"{target}()",
        f"{target}.eval('1+1')",
        f"{target}['eval']('1+1')",
        f"{target}.run_path('payload.py')",
        f"{target}.run_module('payload')",
        f"{target}._run_module_as_main('payload')",
        f"{target}.system('id')",
        f"{target}.popen('id')",
        f"{target}.run(['id'])",
        f"{target}.Popen(['id'])",
        f"{target}.call(['id'])",
        f"{target}.check_call(['id'])",
        f"{target}.check_output(['id'])",
        f"{target}.getoutput('id')",
        f"{target}.getstatusoutput('id')",
        f"{target}.open('https://example.invalid')",
        f"{target}.open_new('https://example.invalid')",
        f"{target}.open_new_tab('https://example.invalid')",
        f"{target}.CDLL('payload')",
        f"{target}.LoadLibrary('payload')",
        f"{target}.__getitem__('payload')",
        f"{target}.msvcrt",
    ]


def _simple_priority_forwarding_usage(
    candidate: bytes,
    aliases: frozenset[bytes],
) -> tuple[list[tuple[int, int]], frozenset[str]] | None:
    alias_names = {alias.decode("utf-8") for alias in aliases}
    namespace_modules: dict[str, str] = {}
    rule_codes_by_name: dict[str, frozenset[str]] = {}
    rule_codes_by_reference = {
        reference_name: rule_code for rule_code, (reference_name, _probe) in _PROVEN_HIGH_RISK_CALL_PROBES.items()
    }
    line_start = 0
    for line in candidate.splitlines(keepends=True):
        line_end = line_start + len(line)
        structural_line = _python_structural_line_bytes(line.lstrip(b"\x00\xff")).strip()
        if not structural_line:
            line_start = line_end
            continue
        if line[:1].isspace() or structural_line.endswith(b":"):
            return None
        import_match = re.fullmatch(
            rb"import\s+(runpy|webbrowser|ctypes)(?:\s+as\s+([A-Za-z_]\w*))?",
            structural_line,
        )
        if import_match is not None:
            module_name = import_match.group(1).decode("utf-8")
            local_name = (import_match.group(2) or import_match.group(1)).decode("utf-8")
            if local_name in alias_names:
                namespace_modules[local_name] = module_name
            line_start = line_end
            continue
        passive_print_match = _PASSIVE_PRIORITY_PRINT_ASSIGNMENT_PATTERN.fullmatch(structural_line)
        if passive_print_match is not None:
            target_name = passive_print_match.group(1).decode("utf-8")
            namespace_name = passive_print_match.group(2).decode("utf-8")
            member_name = passive_print_match.group(3).decode("utf-8")
            module_name = namespace_modules.get(namespace_name)
            if module_name is None or f"{module_name}.{member_name}" not in rule_codes_by_reference:
                return None
            namespace_modules.pop(target_name, None)
            rule_codes_by_name.pop(target_name, None)
            line_start = line_end
            continue
        if re.search(rb"\bprint\b", structural_line) is not None:
            return None
        forwarding = _simple_forwarded_alias_assignment(structural_line)
        if forwarding is not None:
            target_name, dependency_name, expression = forwarding
            normalized_reference = re.sub(rb"\s+", b"", expression).decode("utf-8")
            propagated_rules = rule_codes_by_name.get(dependency_name)
            propagated_namespace = namespace_modules.get(dependency_name)
            if propagated_rules is not None:
                rule_codes_by_name[target_name] = propagated_rules
                namespace_modules.pop(target_name, None)
            elif propagated_namespace is not None:
                if normalized_reference == dependency_name:
                    namespace_modules[target_name] = propagated_namespace
                    rule_codes_by_name.pop(target_name, None)
                else:
                    suffix = normalized_reference.removeprefix(f"{dependency_name}.")
                    rule_code = rule_codes_by_reference.get(f"{propagated_namespace}.{suffix}")
                    if rule_code is not None:
                        rule_codes_by_name[target_name] = frozenset({rule_code})
                        namespace_modules.pop(target_name, None)
                    else:
                        return None
            else:
                namespace_modules.pop(target_name, None)
                rule_codes_by_name.pop(target_name, None)
            line_start = line_end
            continue
        tracked_names = alias_names | set(namespace_modules) | set(rule_codes_by_name)
        identifiers = _python_identifier_names(structural_line)
        if b"(" in structural_line:
            called_roots = _callable_root_names(structural_line)
            matched_roots = called_roots.intersection(rule_codes_by_name)
            if matched_roots:
                return (
                    [(line_start, line_end)],
                    frozenset(rule_code for root_name in matched_roots for rule_code in rule_codes_by_name[root_name]),
                )
            if identifiers.isdisjoint(tracked_names) and all(
                not _python_structural_line_bytes(remaining_line).strip()
                for remaining_line in candidate[line_end:].splitlines()
            ):
                return [], frozenset()
            return None
        elif (
            not identifiers.isdisjoint(tracked_names)
            and re.fullmatch(
                rb"(?:\(\s*)*[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*(?:\s*\))*",
                structural_line,
            )
            is None
        ):
            return None
        line_start = line_end
    return [], frozenset()


def _canonical_builtin_helper_aliases_in(
    identifiers: Collection[str],
    canonical_aliases: Mapping[str, str],
    helper_names: Collection[str],
    *,
    excluded_aliases: Collection[str] = (),
) -> set[str]:
    """Return matching helper aliases by inspecting only identifiers in the statement."""
    return {
        identifier
        for identifier in identifiers
        if canonical_aliases.get(identifier) in helper_names and identifier not in excluded_aliases
    }


def _priority_alias_usage_lines(
    candidate: bytes,
    aliases: frozenset[bytes],
    search_start: int,
    *,
    deferred_annotations: bool = False,
) -> tuple[list[tuple[int, int]], frozenset[str]]:
    simple_forwarding_usage = _simple_priority_forwarding_usage(candidate, aliases)
    if simple_forwarding_usage is not None:
        return simple_forwarding_usage

    usage_lines: list[tuple[int, int]] = []
    retained_alias_names = {alias.decode("utf-8") for alias in aliases}
    relevant_binding_names = set(retained_alias_names)
    late_definitions: dict[str, list[tuple[bytes, tuple[int, int]]]] = {}
    late_definition_starts: dict[str, list[int]] = {}
    alias_dependency_names_cache: dict[tuple[int, int], set[str]] = {}
    definite_shadowed_names: set[str] = set()
    uncertain_shadowed_names: set[str] = set()
    pending_shadow_spans: dict[str, tuple[int, int]] = {}
    fail_closed_dangerous_names: set[str] = set()
    forwarded_rule_codes: dict[str, frozenset[str]] = {}
    typed_rule_source_names: set[str] = set()
    typed_member_state_spans: dict[str, list[tuple[int, int]]] = {}
    typed_member_state_signatures: dict[str, list[bytes]] = {}
    typed_member_state_overflow_starts: dict[str, int] = {}
    typed_member_mapping_aliases: dict[str, str] = {}
    typed_member_setdefault_aliases: dict[str, str] = {}
    typed_member_setitem_aliases: dict[str, str] = {}
    typed_member_update_aliases: dict[str, str] = {}
    typed_member_descriptor_setdefault_aliases: set[str] = set()
    typed_member_delete_aliases: dict[str, str] = {}
    typed_member_descriptor_delete_aliases: set[str] = set()
    definitely_deleted_typed_members: set[str] = set()
    typed_member_delete_spans: dict[str, tuple[int, int]] = {}
    typed_member_write_spans: set[tuple[int, int]] = set()
    typed_safe_member_write_spans: set[tuple[str, tuple[int, int]]] = set()
    typed_fail_closed_member_write_spans: set[tuple[str, tuple[int, int]]] = set()
    typed_binding_state_spans: dict[tuple[int, int], list[tuple[int, int]]] = {}
    typed_statement_rule_codes: dict[tuple[bytes, tuple[bytes, ...]], frozenset[str]] = {}
    typed_rule_probe_count = 0
    forwarded_state_sizes: dict[str, int] = dict.fromkeys(retained_alias_names, 0)
    forwarded_safe_names: set[str] = set()
    runpy_member_state_spans: dict[str, list[tuple[int, int]]] = {}
    fail_closed_runpy_members: set[str] = set()
    runpy_namespace_update_aliases: dict[str, str] = {}
    runpy_namespace_setitem_aliases: dict[str, str] = {}
    runpy_namespace_setdefault_aliases: dict[str, str] = {}
    runpy_namespace_delete_aliases: dict[str, str] = {}
    runpy_descriptor_delete_aliases: set[str] = set()
    definitely_deleted_runpy_members: set[str] = set()
    uncertain_runpy_namespace_names: set[str] = set()
    shadowed_descriptor_names: set[str] = set()
    uncertain_descriptor_names: set[str] = set()
    builtins_alias_names: set[str] = {"builtins"}
    shadowed_builtin_helper_names: set[str] = set()
    shadowed_truthy_builtin_names: set[str] = set()
    truthy_builtin_state_spans: list[tuple[int, int]] = []
    truthy_builtin_capture_names: set[str] = set()
    late_builtins_import_spans: list[tuple[int, int]] = []
    uncertain_builtin_helper_names: set[str] = set()
    canonical_eager_generator_consumer_aliases = _canonical_eager_generator_consumer_aliases()
    locally_shadowed_eager_generator_consumers: set[str] = set()
    invalidated_builtin_eager_generator_consumers: set[str] = set()
    active_builtin_eager_generator_aliases = {
        consumer: {consumer, f"builtins.{consumer}"} for consumer in _EAGER_LATE_GENERATOR_CONSUMERS
    }
    exception_type_aliases = {
        **{name: name for name in _BUILTIN_EXCEPTION_TYPE_NAMES},
        **{f"builtins.{name}": name for name in _BUILTIN_EXCEPTION_TYPE_NAMES},
    }
    canonical_builtin_helper_aliases: dict[str, str] = {
        "getattr": "getattr",
        "builtins.getattr": "getattr",
        "vars": "vars",
        "builtins.vars": "vars",
        "setattr": "setattr",
        "builtins.setattr": "setattr",
        "delattr": "delattr",
        "builtins.delattr": "delattr",
    }
    uncertain_canonical_builtin_helper_aliases: set[str] = set()
    builtin_dict_descriptor_aliases: set[str] = {"dict"}
    builtin_dict_update_aliases: set[str] = set()
    uncertain_builtin_dict_update_aliases: set[str] = set()
    builtin_dict_descriptor_setitem_aliases: set[str] = set()
    uncertain_builtin_dict_descriptor_setitem_aliases: set[str] = set()
    builtin_dict_mapping_aliases: set[str] = set()
    uncertain_builtin_dict_mapping_aliases: set[str] = set()
    builtin_dict_mapping_update_aliases: set[str] = set()
    uncertain_builtin_dict_mapping_update_aliases: set[str] = set()
    builtin_dict_mapping_setitem_aliases: set[str] = set()
    uncertain_builtin_dict_mapping_setitem_aliases: set[str] = set()
    builtin_dict_descriptor_setdefault_aliases: set[str] = set()
    uncertain_builtin_dict_descriptor_setdefault_aliases: set[str] = set()
    builtin_mapping_state_spans: dict[str, tuple[int, int]] = {}
    runpy_namespace_owner_names = {alias.decode("utf-8") for alias in aliases}
    deferred_annotations = deferred_annotations or (
        b"__future__" in candidate and b"annotations" in candidate and _source_defers_annotations(candidate)
    )

    def register_builtins_alias(name: str) -> None:
        builtins_alias_names.add(name)
        canonical_eager_generator_consumer_aliases.update(
            {
                f"{name}.{consumer}": consumer
                for consumer in _EAGER_LATE_GENERATOR_CONSUMERS
                if consumer not in invalidated_builtin_eager_generator_consumers
            }
        )
        for consumer in _EAGER_LATE_GENERATOR_CONSUMERS - invalidated_builtin_eager_generator_consumers:
            active_builtin_eager_generator_aliases[consumer].add(f"{name}.{consumer}")
        canonical_builtin_helper_aliases.update(
            {f"{name}.{helper_name}": helper_name for helper_name in {"getattr", "vars", "setattr", "delattr"}}
        )
        uncertain_canonical_builtin_helper_aliases.difference_update(
            {f"{name}.{helper_name}" for helper_name in {"getattr", "vars", "setattr", "delattr"}}
        )

    def discard_builtins_alias(name: str) -> None:
        builtins_alias_names.discard(name)
        for consumer in _EAGER_LATE_GENERATOR_CONSUMERS:
            canonical_eager_generator_consumer_aliases.pop(f"{name}.{consumer}", None)
            active_builtin_eager_generator_aliases[consumer].discard(f"{name}.{consumer}")
        for helper_name in {"getattr", "vars", "setattr", "delattr"}:
            canonical_builtin_helper_aliases.pop(f"{name}.{helper_name}", None)
            uncertain_canonical_builtin_helper_aliases.discard(f"{name}.{helper_name}")

    def is_truthy_builtin_reference(reference: str | None) -> bool:
        if reference is None:
            return False
        owner, separator, member = reference.rpartition(".")
        return bool(separator) and owner in builtins_alias_names and member in {"print", "len"}

    def is_active_builtin_helper(reference: str | None, helper_name: str) -> bool:
        blocked_helpers = shadowed_builtin_helper_names | uncertain_builtin_helper_names
        return (
            reference is not None
            and canonical_builtin_helper_aliases.get(reference) == helper_name
            and reference not in uncertain_canonical_builtin_helper_aliases
            and reference not in blocked_helpers
            and ("." not in reference or f"builtins.{helper_name}" not in blocked_helpers)
        )

    def is_active_builtin_dict_descriptor_owner(reference: str | None) -> bool:
        if reference is None:
            return False
        blocked_descriptors = shadowed_descriptor_names | uncertain_descriptor_names
        if reference in builtin_dict_descriptor_aliases:
            return reference not in blocked_descriptors
        return (
            reference.endswith(".dict")
            and reference.removesuffix(".dict") in builtins_alias_names
            and "builtins.dict" not in blocked_descriptors
        )

    def is_active_builtin_dict_delete_descriptor(reference: str | None) -> bool:
        if is_active_builtin_dict_descriptor_owner(reference):
            return True
        if reference is None:
            return False
        owner, separator, method = reference.rpartition(".")
        if not separator or method not in {"pop", "__delitem__"}:
            return False
        return is_active_builtin_dict_descriptor_owner(owner)

    def invalidate_eager_consumer_aliases(defined_consumers: set[str], mutated_builtin_consumers: set[str]) -> None:
        for consumer in defined_consumers | mutated_builtin_consumers:
            canonical_eager_generator_consumer_aliases.pop(consumer, None)
        for consumer in mutated_builtin_consumers:
            invalidated_builtin_eager_generator_consumers.add(consumer)
            for alias_reference in active_builtin_eager_generator_aliases[consumer]:
                canonical_eager_generator_consumer_aliases.pop(alias_reference, None)
            active_builtin_eager_generator_aliases[consumer].clear()

    def update_exception_type_aliases(
        statement: bytes, *, evaluate_annotations: bool = True, uncertain: bool = False
    ) -> None:
        uncertain_effect = (
            uncertain
            or _statement_uses_uncertain_builtin_helper(
                statement, uncertain_builtin_helper_names | uncertain_canonical_builtin_helper_aliases
            )
            or not _python_identifier_names(statement).isdisjoint(
                uncertain_builtin_dict_mapping_aliases
                | uncertain_builtin_dict_mapping_update_aliases
                | uncertain_builtin_dict_mapping_setitem_aliases
            )
        )
        for name, canonical_name in _exception_type_alias_bindings(
            statement,
            exception_type_aliases,
            builtins_alias_names=builtins_alias_names,
            builtin_dict_mapping_aliases=builtin_dict_mapping_aliases,
            builtin_dict_mapping_update_aliases=builtin_dict_mapping_update_aliases,
            builtin_dict_mapping_setitem_aliases=builtin_dict_mapping_setitem_aliases,
            shadowed_builtin_helper_names=shadowed_builtin_helper_names,
            canonical_builtin_helper_aliases=canonical_builtin_helper_aliases,
            evaluate_annotations=evaluate_annotations,
        ).items():
            if uncertain_effect or canonical_name is None:
                exception_type_aliases.pop(name, None)
            else:
                exception_type_aliases[name] = canonical_name

    def add_late_definition(name: str, statement: bytes, span: tuple[int, int]) -> None:
        if late_definition_starts.get(name, [])[-1:] == [span[0]]:
            return
        late_definitions.setdefault(name, []).append((statement, span))
        late_definition_starts.setdefault(name, []).append(span[0])

    def latest_definition_before(name: str, offset: int) -> tuple[bytes, tuple[int, int]] | None:
        starts = late_definition_starts.get(name)
        if starts is None:
            return None
        definition_index = bisect_left(starts, offset) - 1
        if definition_index < 0:
            return None
        return late_definitions[name][definition_index]

    def mapping_owner(node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return typed_member_mapping_aliases.get(node.id)
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "__dict__"
            and isinstance(node.value, ast.Name)
            and node.value.id in retained_alias_names
        ):
            return node.value.id
        if (
            isinstance(node, ast.Call)
            and is_active_builtin_helper(_simple_reference_name(node.func), "vars")
            and len(node.args) == 1
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id in retained_alias_names
        ):
            return node.args[0].id
        return None

    def typed_member_write_keys(statement: bytes, deleted_members: set[str]) -> set[str]:
        structural_statement = statement.lstrip(b"\x00\xff")
        tracked_keys: set[str] = set()

        def tracked_reference(owner: bytes, member: bytes) -> str | None:
            owner_name = owner.decode("utf-8")
            member_name = member.decode("utf-8")
            if owner_name not in retained_alias_names or member_name not in _TYPED_STATE_MEMBER_NAMES:
                return None
            return f"{owner_name}.{member_name}"

        direct_match = re.match(
            rb"\s*([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)+)(?:\s*:[^=\n]+)?\s*=(?!=)",
            structural_statement,
        )
        if direct_match is not None:
            reference = re.sub(rb"\s+", b"", direct_match.group(1))
            owner, _separator, member = reference.partition(b".")
            tracked = tracked_reference(owner, member)
            if tracked is not None:
                tracked_keys.add(tracked)

        mapping_match = re.match(
            rb"\s*(?:vars\s*\(\s*(?P<vars_owner>[A-Za-z_]\w*)\s*\)|"
            rb"(?P<dict_owner>[A-Za-z_]\w*)\s*\.\s*__dict__)\s*"
            rb"\[\s*['\"](?P<member>[A-Za-z_]\w*)['\"]\s*\]\s*=(?!=)",
            structural_statement,
        )
        if mapping_match is not None and "vars" not in shadowed_builtin_helper_names:
            owner = mapping_match.group("vars_owner") or mapping_match.group("dict_owner")
            tracked = tracked_reference(owner, mapping_match.group("member"))
            if tracked is not None:
                tracked_keys.add(tracked)

        update_match = re.match(
            rb"\s*(?:vars\s*\(\s*(?P<vars_owner>[A-Za-z_]\w*)\s*\)|"
            rb"(?P<dict_owner>[A-Za-z_]\w*)\s*\.\s*__dict__)\s*\.\s*update\s*"
            rb"\(\s*(?P<member>[A-Za-z_]\w*)\s*=",
            structural_statement,
        )
        if update_match is not None and "vars" not in shadowed_builtin_helper_names:
            owner = update_match.group("vars_owner") or update_match.group("dict_owner")
            tracked = tracked_reference(owner, update_match.group("member"))
            if tracked is not None:
                tracked_keys.add(tracked)

        setattr_match = re.match(
            rb"\s*setattr\s*\(\s*(?P<owner>[A-Za-z_]\w*)\s*,\s*['\"](?P<member>[A-Za-z_]\w*)['\"]\s*,",
            structural_statement,
        )
        if (
            setattr_match is not None
            and "setattr" not in shadowed_builtin_helper_names | uncertain_builtin_helper_names
        ):
            tracked = tracked_reference(setattr_match.group("owner"), setattr_match.group("member"))
            if tracked is not None:
                tracked_keys.add(tracked)

        source, _byte_offsets = _decode_utf8_with_byte_offsets(structural_statement)
        tree = _parse_late_replay_tree(source)
        if tree is None:
            return tracked_keys

        def static_member_reference(owner: str | None, key: ast.AST | None) -> str | None:
            if owner is None or key is None:
                return None
            member_name = _static_getattr_member_name(key)
            return (
                f"{owner}.{member_name}"
                if member_name is not None and member_name in _TYPED_STATE_MEMBER_NAMES
                else None
            )

        def record_target(target: ast.AST) -> None:
            if isinstance(target, (ast.Tuple, ast.List)):
                for element in target.elts:
                    record_target(element)
                return
            if isinstance(target, ast.Starred):
                record_target(target.value)
                return
            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
                tracked = tracked_reference(target.value.id.encode("utf-8"), target.attr.encode("utf-8"))
                if tracked is not None:
                    tracked_keys.add(tracked)
            elif isinstance(target, ast.Subscript):
                static_reference = static_member_reference(mapping_owner(target.value), target.slice)
                if static_reference is not None:
                    tracked_keys.add(static_reference)

        def record_call(node: ast.Call) -> None:
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"__setitem__", "setdefault"} and node.args:
                static_reference = static_member_reference(mapping_owner(node.func.value), node.args[0])
                if static_reference is not None and (
                    node.func.attr != "setdefault" or static_reference in deleted_members
                ):
                    tracked_keys.add(static_reference)
            helper_reference = _simple_reference_name(node.func)
            if (
                is_active_builtin_helper(helper_reference, "setattr")
                and len(node.args) >= 2
                and isinstance(node.args[0], ast.Name)
            ):
                static_reference = static_member_reference(node.args[0].id, node.args[1])
                if static_reference is not None:
                    tracked_keys.add(static_reference)
            if (
                isinstance(node.func, ast.Name)
                and node.func.id in typed_member_setdefault_aliases
                and len(node.args) >= 2
            ):
                static_reference = static_member_reference(typed_member_setdefault_aliases[node.func.id], node.args[0])
                if static_reference is not None and static_reference in deleted_members:
                    tracked_keys.add(static_reference)
            if isinstance(node.func, ast.Name) and node.func.id in typed_member_setitem_aliases and len(node.args) >= 2:
                static_reference = static_member_reference(typed_member_setitem_aliases[node.func.id], node.args[0])
                if static_reference is not None:
                    tracked_keys.add(static_reference)
            if (
                isinstance(node.func, ast.Name)
                and node.func.id in typed_member_descriptor_setdefault_aliases
                and len(node.args) >= 3
            ):
                static_reference = static_member_reference(mapping_owner(node.args[0]), node.args[1])
                if static_reference is not None and static_reference in deleted_members:
                    tracked_keys.add(static_reference)
            update_owner: str | None = None
            update_arguments = node.args
            if isinstance(node.func, ast.Name) and node.func.id in typed_member_update_aliases:
                update_owner = typed_member_update_aliases[node.func.id]
            if isinstance(node.func, ast.Attribute) and node.func.attr in {
                "update",
                "__ior__",
                "__setitem__",
                "setdefault",
            }:
                update_owner = mapping_owner(node.func.value)
                descriptor_name = _simple_reference_name(node.func.value)
                if (
                    update_owner is None
                    and descriptor_name in builtin_dict_descriptor_aliases
                    and descriptor_name not in shadowed_descriptor_names | uncertain_descriptor_names
                    and node.args
                ):
                    update_owner = mapping_owner(node.args[0])
                    update_arguments = node.args[1:]
            if update_owner is None:
                return
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"__setitem__", "setdefault"}:
                if len(update_arguments) >= 2:
                    static_reference = static_member_reference(update_owner, update_arguments[0])
                    if static_reference is not None and (
                        node.func.attr == "__setitem__" or static_reference in deleted_members
                    ):
                        tracked_keys.add(static_reference)
                return
            for argument in update_arguments:
                for static_key_node, _value in _runpy_static_update_items(argument) or []:
                    static_reference = static_member_reference(update_owner, static_key_node)
                    if static_reference is not None:
                        tracked_keys.add(static_reference)
            for keyword in node.keywords:
                if keyword.arg is not None:
                    static_reference = tracked_reference(update_owner.encode("utf-8"), keyword.arg.encode("utf-8"))
                    if static_reference is not None:
                        tracked_keys.add(static_reference)
                elif isinstance(keyword.value, ast.Dict):
                    for static_keyword_key_node in keyword.value.keys:
                        static_reference = static_member_reference(update_owner, static_keyword_key_node)
                        if static_reference is not None:
                            tracked_keys.add(static_reference)

        for ast_statement in _deterministically_executed_statements(tree.body):
            if isinstance(ast_statement, ast.Assign):
                for target in ast_statement.targets:
                    record_target(target)
            elif isinstance(ast_statement, ast.AnnAssign):
                record_target(ast_statement.target)
            elif isinstance(ast_statement, ast.AugAssign) and isinstance(ast_statement.op, ast.BitOr):
                augmented_owner = mapping_owner(ast_statement.target)
                if augmented_owner is not None:
                    for key, _value in _runpy_static_update_items(ast_statement.value) or []:
                        static_reference = static_member_reference(augmented_owner, key)
                        if static_reference is not None:
                            tracked_keys.add(static_reference)
            elif (
                isinstance(ast_statement, (ast.For, ast.AsyncFor))
                and _static_late_iter_truth(ast_statement.iter) is not False
            ):
                record_target(ast_statement.target)
            elif isinstance(ast_statement, (ast.With, ast.AsyncWith)):
                for item in ast_statement.items:
                    if item.optional_vars is not None:
                        record_target(item.optional_vars)
            for value in _deterministically_evaluated_statement_expressions(
                ast_statement, evaluate_annotations=not deferred_annotations
            ):
                for call in _deterministically_executed_expression_calls(
                    value, eager_generator_consumers=canonical_eager_generator_consumer_aliases
                ):
                    record_call(call)
        return tracked_keys

    def typed_member_delete_keys(statement: bytes) -> set[str]:
        source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
        tree = _parse_late_replay_tree(source)
        if tree is None:
            return set()
        deleted_keys: set[str] = set()

        def record_mapping_key(owner: str | None, key: ast.AST | None) -> None:
            if owner is None or key is None:
                return
            member_name = _static_getattr_member_name(key)
            if member_name in _TYPED_STATE_MEMBER_NAMES:
                deleted_keys.add(f"{owner}.{member_name}")

        for ast_statement in _deterministically_executed_statements(tree.body):
            if isinstance(ast_statement, ast.Delete):
                for target in ast_statement.targets:
                    if (
                        isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and target.value.id in retained_alias_names
                        and target.attr in _TYPED_STATE_MEMBER_NAMES
                    ):
                        deleted_keys.add(f"{target.value.id}.{target.attr}")
                    elif isinstance(target, ast.Subscript):
                        record_mapping_key(mapping_owner(target.value), target.slice)
            for value in _deterministically_evaluated_statement_expressions(
                ast_statement, evaluate_annotations=not deferred_annotations
            ):
                for call in _deterministically_executed_expression_calls(
                    value, eager_generator_consumers=canonical_eager_generator_consumer_aliases
                ):
                    helper_reference = _simple_reference_name(call.func)
                    if (
                        is_active_builtin_helper(helper_reference, "delattr")
                        and len(call.args) >= 2
                        and isinstance(call.args[0], ast.Name)
                        and call.args[0].id in retained_alias_names
                        and (member_name := _static_getattr_member_name(call.args[1])) in _TYPED_STATE_MEMBER_NAMES
                    ):
                        deleted_keys.add(f"{call.args[0].id}.{member_name}")
                    elif isinstance(call.func, ast.Name) and call.func.id in typed_member_delete_aliases and call.args:
                        record_mapping_key(typed_member_delete_aliases[call.func.id], call.args[0])
                    elif (
                        isinstance(call.func, ast.Name)
                        and call.func.id in typed_member_descriptor_delete_aliases
                        and len(call.args) >= 2
                    ):
                        record_mapping_key(mapping_owner(call.args[0]), call.args[1])
                    elif (
                        isinstance(call.func, ast.Attribute) and call.func.attr in {"pop", "__delitem__"} and call.args
                    ):
                        record_mapping_key(mapping_owner(call.func.value), call.args[0])
                        descriptor_reference = _simple_reference_name(call.func.value)
                        if is_active_builtin_dict_delete_descriptor(descriptor_reference) and len(call.args) >= 2:
                            record_mapping_key(mapping_owner(call.args[0]), call.args[1])
        return deleted_keys

    def typed_reference_rule_codes(reference: str | None) -> frozenset[str]:
        if reference is None:
            return frozenset()
        _owner, _separator, member = reference.partition(".")
        if member in {"get", "open", "open_new", "open_new_tab"}:
            return frozenset({"S109"})
        if member in _TYPED_PROOF_MEMBER_NAMES:
            return frozenset({"S110"})
        return frozenset()

    def typed_member_state_before(reference: str, offset: int) -> tuple[list[tuple[int, int]], bool]:
        spans = typed_member_state_spans.get(reference)
        selected = [span for span in (spans or []) if span[0] < offset]
        overflow_start = typed_member_state_overflow_starts.get(reference)
        return selected, overflow_start is not None and overflow_start < offset

    def typed_member_state_signature(reference: str | None, offset: int) -> tuple[bytes, ...]:
        if reference is None:
            return ()
        spans, overflowed = typed_member_state_before(reference, offset)
        if overflowed:
            return (b"<overflow>",)
        signatures = typed_member_state_signatures.get(reference, [])
        return tuple(signatures[: len(spans)])

    def typed_member_state_is_proven_safe(span: tuple[int, int], reference: str) -> bool:
        statement = candidate[span[0] : span[1]].lstrip(b"\x00\xff")
        if "print" in shadowed_truthy_builtin_names:
            return False
        owner, _separator, member = reference.partition(".")
        source, _byte_offsets = _decode_utf8_with_byte_offsets(statement)
        tree = _parse_late_replay_tree(source)
        if tree is None:
            return False

        def is_builtin_print(node: ast.AST | None) -> bool:
            return (
                isinstance(node, ast.Name)
                and node.id == "print"
                and "print" not in late_definitions
                and "print" not in fail_closed_dangerous_names
                and "print" not in forwarded_rule_codes
                and re.search(rb"(?m)(?<![.\w])print\s*(?::[^=\n]+)?=", candidate[: span[0]]) is None
            )

        def is_tracked_member_key(node: ast.AST | None) -> bool:
            return node is not None and _static_getattr_member_name(node) == member

        def mapping_targets_owner(node: ast.AST) -> bool:
            if isinstance(node, ast.Name):
                return typed_member_mapping_aliases.get(node.id) == owner
            return (
                isinstance(node, ast.Attribute)
                and node.attr == "__dict__"
                and isinstance(node.value, ast.Name)
                and node.value.id == owner
            ) or (
                isinstance(node, ast.Call)
                and is_active_builtin_helper(_simple_reference_name(node.func), "vars")
                and len(node.args) == 1
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id == owner
            )

        tracked_values: list[ast.AST | None] = []

        def record_target_value(target: ast.AST, value: ast.AST | None) -> None:
            if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
                for element, element_value in zip(target.elts, value.elts, strict=False):
                    record_target_value(element, element_value)
                return
            if isinstance(target, ast.Starred):
                return
            if (
                isinstance(target, ast.Attribute)
                and isinstance(target.value, ast.Name)
                and target.value.id == owner
                and target.attr == member
            ) or (
                isinstance(target, ast.Subscript)
                and mapping_targets_owner(target.value)
                and is_tracked_member_key(target.slice)
            ):
                tracked_values.append(value)

        def record_call(call: ast.Call) -> None:
            if (
                is_active_builtin_helper(_simple_reference_name(call.func), "setattr")
                and len(call.args) >= 3
                and isinstance(call.args[0], ast.Name)
                and call.args[0].id == owner
                and is_tracked_member_key(call.args[1])
            ):
                tracked_values.append(call.args[2])
                return
            if (
                isinstance(call.func, ast.Name)
                and call.func.id in typed_member_setdefault_aliases
                and len(call.args) >= 2
                and typed_member_setdefault_aliases[call.func.id] == owner
                and is_tracked_member_key(call.args[0])
            ):
                tracked_values.append(call.args[1])
                return
            if isinstance(call.func, ast.Name) and call.func.id in typed_member_setitem_aliases and len(call.args) >= 2:
                if typed_member_setitem_aliases[call.func.id] == owner and is_tracked_member_key(call.args[0]):
                    tracked_values.append(call.args[1])
                return
            if (
                isinstance(call.func, ast.Name)
                and call.func.id in typed_member_descriptor_setdefault_aliases
                and len(call.args) >= 3
                and mapping_targets_owner(call.args[0])
                and is_tracked_member_key(call.args[1])
            ):
                tracked_values.append(call.args[2])
                return
            if (
                isinstance(call.func, ast.Attribute)
                and call.func.attr in {"__setitem__", "setdefault"}
                and len(call.args) >= 2
                and mapping_targets_owner(call.func.value)
                and is_tracked_member_key(call.args[0])
            ):
                tracked_values.append(call.args[1])
                return
            update_owner_matches = False
            update_arguments = call.args
            if isinstance(call.func, ast.Name) and call.func.id in typed_member_update_aliases:
                update_owner_matches = typed_member_update_aliases[call.func.id] == owner
            if isinstance(call.func, ast.Attribute) and call.func.attr in {
                "update",
                "__ior__",
                "__setitem__",
                "setdefault",
            }:
                update_owner_matches = mapping_targets_owner(call.func.value)
                descriptor_name = _simple_reference_name(call.func.value)
                if (
                    not update_owner_matches
                    and descriptor_name in builtin_dict_descriptor_aliases
                    and descriptor_name not in shadowed_descriptor_names | uncertain_descriptor_names
                    and call.args
                ):
                    update_owner_matches = mapping_targets_owner(call.args[0])
                    update_arguments = call.args[1:]
            if not update_owner_matches:
                return
            if isinstance(call.func, ast.Attribute) and call.func.attr in {"__setitem__", "setdefault"}:
                if len(update_arguments) >= 2 and is_tracked_member_key(update_arguments[0]):
                    tracked_values.append(update_arguments[1])
                return
            for argument in update_arguments:
                tracked_values.extend(
                    value for key, value in _runpy_static_update_items(argument) or [] if is_tracked_member_key(key)
                )
            for keyword in call.keywords:
                if keyword.arg == member:
                    tracked_values.append(keyword.value)
                elif keyword.arg is None and isinstance(keyword.value, ast.Dict):
                    tracked_values.extend(
                        value
                        for key, value in zip(keyword.value.keys, keyword.value.values, strict=True)
                        if is_tracked_member_key(key)
                    )

        for ast_statement in _deterministically_executed_statements(tree.body):
            if isinstance(ast_statement, ast.Assign):
                for target in ast_statement.targets:
                    record_target_value(target, ast_statement.value)
            elif isinstance(ast_statement, ast.AnnAssign):
                record_target_value(ast_statement.target, ast_statement.value)
            elif (
                isinstance(ast_statement, ast.AugAssign)
                and isinstance(ast_statement.op, ast.BitOr)
                and mapping_targets_owner(ast_statement.target)
            ):
                tracked_values.extend(
                    value
                    for key, value in _runpy_static_update_items(ast_statement.value) or []
                    if is_tracked_member_key(key)
                )
            elif (
                isinstance(ast_statement, (ast.For, ast.AsyncFor))
                and _static_late_iter_truth(ast_statement.iter) is not False
            ):
                loop_value = (
                    ast_statement.iter.elts[0]
                    if isinstance(ast_statement.iter, (ast.List, ast.Tuple)) and len(ast_statement.iter.elts) == 1
                    else None
                )
                record_target_value(ast_statement.target, loop_value)
            elif isinstance(ast_statement, (ast.With, ast.AsyncWith)):
                for item in ast_statement.items:
                    if item.optional_vars is None:
                        continue
                    record_target_value(item.optional_vars, None)
            for value in _deterministically_evaluated_statement_expressions(
                ast_statement, evaluate_annotations=not deferred_annotations
            ):
                for call in _deterministically_executed_expression_calls(
                    value, eager_generator_consumers=canonical_eager_generator_consumer_aliases
                ):
                    record_call(call)
        return bool(tracked_values) and all(is_builtin_print(value) for value in tracked_values)

    def typed_member_write_is_inert_forwarding(statement: bytes, reference: str | None) -> bool:
        if reference is None:
            return False
        owner, _separator, _member = reference.partition(".")
        if owner in late_definitions:
            return False
        normalized_statement = re.sub(rb"\s+", b"", statement.lstrip(b"\x00\xff"))
        encoded_reference = reference.encode("utf-8")
        return normalized_statement == encoded_reference + b"=" + encoded_reference

    def typed_member_write_dependency_names(statement: bytes) -> set[str]:
        return _assignment_value_dependency_names(statement) | _python_identifier_names(statement)

    def deterministic_binding_references(statement: bytes) -> dict[str, str | None]:
        source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
        try:
            tree = ast.parse(textwrap.dedent(source))
        except (RecursionError, SyntaxError, ValueError):
            return {}
        if len(tree.body) != 1 or not isinstance(tree.body[0], ast.Assign) or len(tree.body[0].targets) != 1:
            return {}
        target = tree.body[0].targets[0]
        value = tree.body[0].value
        if isinstance(target, ast.Name):
            return {target.id: _simple_reference_name(value)}
        if not isinstance(target, (ast.Tuple, ast.List)) or not isinstance(value, (ast.Tuple, ast.List)):
            return {}
        if len(target.elts) != len(value.elts):
            return {}
        return {
            element.id: _simple_reference_name(value_element)
            for element, value_element in zip(target.elts, value.elts, strict=True)
            if isinstance(element, ast.Name)
        }

    def typed_member_proof_spans(reference: str | None, offset: int) -> tuple[list[tuple[int, int]], bool]:
        if reference is None:
            return [], False
        state_spans, overflowed = typed_member_state_before(reference, offset)
        if overflowed:
            return [], True
        selected: set[tuple[int, int]] = set()
        selected_size = 0
        pending = [(candidate[start:end], (start, end)) for start, end in state_spans]
        while pending:
            state_statement, state_span = pending.pop()
            if state_span in selected:
                continue
            selected.add(state_span)
            selected_size += state_span[1] - state_span[0] + 1
            pending.extend(
                (candidate[start:end], (start, end)) for start, end in typed_binding_state_spans.get(state_span, [])
            )
            for dependency in _alias_binding_dependency_names(state_statement):
                definition = latest_definition_before(dependency, state_span[0])
                if definition is not None:
                    pending.append(definition)
            for dependency in typed_member_write_dependency_names(state_statement):
                definition = latest_definition_before(dependency, state_span[0])
                if definition is not None:
                    pending.append(definition)
            if selected_size > _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
                return [], True
        return sorted(selected), False

    def inferred_binding_rule_codes(name: str, statement: bytes, binding_start: int) -> frozenset[str]:
        nonlocal typed_rule_probe_count
        inference_context = priority_context
        if aliases - _priority_import_aliases(inference_context):
            retained_prefix_context = _extract_priority_prefix_context(candidate[:search_start])
            if retained_prefix_context:
                inference_context = retained_prefix_context + b"\n" + inference_context
        typed_reference = _simple_late_assignment_value_reference(statement)
        typed_state_spans, typed_state_overflowed = typed_member_proof_spans(typed_reference, binding_start)
        if typed_state_overflowed or typed_rule_probe_count >= _MAX_PRIORITY_ASSIGNMENT_PROBES:
            return typed_reference_rule_codes(typed_reference)
        typed_rule_probe_count += 1
        proof = b"\n".join(
            [
                inference_context,
                *(candidate[start:end] for start, end in truthy_builtin_state_spans),
                *(candidate[start:end] for start, end in typed_state_spans),
                statement,
            ]
        )
        source, _byte_offsets = _decode_utf8_with_byte_offsets(
            proof + b"\n" + "\n".join(_priority_assignment_probe_calls(name)).encode("utf-8")
        )
        parsed_snippet = _parse_embedded_python_snippet(textwrap.dedent(source))
        if parsed_snippet is None:
            return frozenset()
        try:
            return frozenset(
                rule_code
                for _call_name, rule_code in _resolve_alias_aware_high_risk_calls(parsed_snippet[0])
                if rule_code in _PROVEN_HIGH_RISK_CALL_PROBES
            )
        except RecursionError:
            return typed_reference_rule_codes(typed_reference)

    def bind_forwarded_rule_codes(name: str, statement: bytes, forwarded_dependency: str, binding_start: int) -> None:
        if forwarded_dependency in forwarded_rule_codes:
            forwarded_rule_codes[name] = forwarded_rule_codes[forwarded_dependency]
            return
        if forwarded_dependency in retained_alias_names and any(
            marker in statement for marker in _TYPED_PROOF_BINDING_MARKERS
        ):
            forwarding = _simple_forwarded_alias_assignment(statement)
            source_expression = forwarding[2] if forwarding is not None else statement
            normalized_expression = re.sub(rb"\s+", b"", source_expression)
            typed_reference = normalized_expression.decode("utf-8") if forwarding is not None else None
            cache_key = (normalized_expression, typed_member_state_signature(typed_reference, binding_start))
            inferred = typed_statement_rule_codes.get(cache_key)
            if inferred is None:
                inferred = inferred_binding_rule_codes(name, statement, binding_start)
                typed_statement_rule_codes[cache_key] = inferred
            typed_inferred = inferred - {"S108"}
            if typed_inferred:
                forwarded_rule_codes[name] = frozenset(typed_inferred)
            return
        if forwarded_dependency in retained_alias_names:
            source_statement = b""
            source_definition_start = binding_start
        else:
            source_definition = latest_definition_before(forwarded_dependency, binding_start)
            if source_definition is None:
                return
            source_statement = source_definition[0]
            source_definition_start = source_definition[1][0]
        inferred = inferred_binding_rule_codes(forwarded_dependency, source_statement, source_definition_start)
        typed_inferred = inferred - {"S108"}
        if typed_inferred:
            forwarded_rule_codes[forwarded_dependency] = frozenset(typed_inferred)
            forwarded_rule_codes[name] = frozenset(typed_inferred)

    def proof_rule_codes(root_names: set[str], *, conservative: bool = False) -> frozenset[str]:
        rule_codes = frozenset(
            rule_code for root_name in root_names for rule_code in forwarded_rule_codes.get(root_name, frozenset())
        )
        return rule_codes or (frozenset({"S108"}) if conservative else frozenset())

    def intersects_relevant_or_fail_closed(names: set[str]) -> bool:
        return not names.isdisjoint(relevant_binding_names) or not names.isdisjoint(fail_closed_dangerous_names)

    def retained_state_spans(root_names: set[str], endpoint_start: int) -> tuple[list[tuple[int, int]], bool, bool]:
        selected: set[tuple[int, int]] = set()
        selected_size = 0
        pending: list[tuple[bytes, tuple[int, int]]] = []
        reaches_retained_alias = False
        for root_name in root_names:
            definition = latest_definition_before(root_name, endpoint_start)
            if definition is not None:
                pending.append(definition)
            elif root_name in retained_alias_names:
                reaches_retained_alias = True
        while pending:
            statement, span = pending.pop()
            if span in selected:
                continue
            selected.add(span)
            selected_size += span[1] - span[0] + 1
            if selected_size > _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
                return [], True, True
            pending.extend(
                (candidate[state_start:state_end], (state_start, state_end))
                for state_start, state_end in typed_binding_state_spans.get(span, [])
            )
            references = alias_dependency_names_cache.setdefault(span, _alias_binding_dependency_names(statement))
            if span in typed_member_write_spans:
                references.update(typed_member_write_dependency_names(statement))
            for reference in references:
                definition = latest_definition_before(reference, span[0])
                if definition is not None:
                    pending.append(definition)
                elif reference in retained_alias_names:
                    reaches_retained_alias = True
        return sorted(selected), reaches_retained_alias, False

    def has_inert_forwarding_state(spans: list[tuple[int, int]]) -> bool:
        return any(
            b";" in candidate[start:end] and _simple_forwarded_alias_assignment(candidate[start:end]) is not None
            for start, end in spans
        )

    def update_pre_replay_deletion_state(statement: bytes, span: tuple[int, int]) -> None:
        binding_name = _simple_late_binding_name(statement)
        descriptor_reference = _simple_late_assignment_value_reference(statement)
        if binding_name is not None:
            typed_member_mapping_aliases.pop(binding_name, None)
            typed_member_delete_aliases.pop(binding_name, None)
            typed_member_descriptor_delete_aliases.discard(binding_name)
            runpy_namespace_delete_aliases.pop(binding_name, None)
            runpy_descriptor_delete_aliases.discard(binding_name)
            builtin_dict_descriptor_aliases.discard(binding_name)
            typed_mapping_owner = (
                descriptor_reference.removesuffix(".__dict__")
                if descriptor_reference is not None and descriptor_reference.endswith(".__dict__")
                else typed_member_mapping_aliases.get(descriptor_reference or "")
            )
            if typed_mapping_owner in retained_alias_names:
                typed_member_mapping_aliases[binding_name] = typed_mapping_owner
            for delete_name in ("pop", "__delitem__"):
                typed_delete_owner: str | None = None
                if descriptor_reference is not None and descriptor_reference.endswith(f".__dict__.{delete_name}"):
                    candidate_owner = descriptor_reference.removesuffix(f".__dict__.{delete_name}")
                    if candidate_owner in retained_alias_names:
                        typed_delete_owner = candidate_owner
                elif descriptor_reference is not None and descriptor_reference.endswith(f".{delete_name}"):
                    typed_delete_owner = typed_member_mapping_aliases.get(
                        descriptor_reference.removesuffix(f".{delete_name}")
                    )
                if typed_delete_owner in retained_alias_names:
                    typed_member_delete_aliases[binding_name] = typed_delete_owner
            if is_active_builtin_dict_descriptor_owner(descriptor_reference):
                builtin_dict_descriptor_aliases.add(binding_name)
            if (
                descriptor_reference is not None
                and descriptor_reference.endswith((".pop", ".__delitem__"))
                and is_active_builtin_dict_delete_descriptor(descriptor_reference)
            ):
                typed_member_descriptor_delete_aliases.add(binding_name)
                runpy_descriptor_delete_aliases.add(binding_name)
            if descriptor_reference in typed_member_delete_aliases:
                typed_member_delete_aliases[binding_name] = typed_member_delete_aliases[descriptor_reference]
            if descriptor_reference in typed_member_descriptor_delete_aliases:
                typed_member_descriptor_delete_aliases.add(binding_name)
            if descriptor_reference in runpy_namespace_delete_aliases:
                runpy_namespace_delete_aliases[binding_name] = runpy_namespace_delete_aliases[descriptor_reference]
            if descriptor_reference in runpy_descriptor_delete_aliases:
                runpy_descriptor_delete_aliases.add(binding_name)
            vars_delete_alias = re.match(
                rb"\s*([A-Za-z_]\w*)\s*=\s*vars\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\.\s*(?:pop|__delitem__)\b",
                statement.lstrip(b"\x00\xff"),
            )
            if (
                vars_delete_alias is not None
                and "vars" not in shadowed_builtin_helper_names | uncertain_builtin_helper_names
                and vars_delete_alias.group(2).decode("utf-8") in retained_alias_names
            ):
                typed_member_delete_aliases[binding_name] = vars_delete_alias.group(2).decode("utf-8")
            runpy_delete_binding = _runpy_priority_namespace_update_binding(
                statement,
                frozenset(name.encode("utf-8") for name in runpy_namespace_owner_names),
                runpy_namespace_update_aliases,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            )
            if runpy_delete_binding is not None and runpy_delete_binding[2] == "delete":
                runpy_namespace_delete_aliases[runpy_delete_binding[0]] = runpy_delete_binding[1]

        deleted_typed_member_keys = typed_member_delete_keys(statement)
        typed_member_keys = typed_member_write_keys(
            statement,
            definitely_deleted_typed_members | deleted_typed_member_keys,
        )
        if deleted_typed_member_keys:
            definitely_deleted_typed_members.update(deleted_typed_member_keys)
            typed_member_delete_spans.update(dict.fromkeys(deleted_typed_member_keys, span))
        if typed_member_keys:
            statement_identifiers = _python_identifier_names(statement)
            restores_deleted_member = b"setdefault" in statement or not statement_identifiers.isdisjoint(
                set(typed_member_setdefault_aliases) | typed_member_descriptor_setdefault_aliases
            )
            state_has_uncertain_execution = _statement_has_uncertain_expression_execution(
                statement,
                evaluate_annotations=not deferred_annotations,
                eager_generator_consumers=canonical_eager_generator_consumer_aliases,
            )
            normalized_state = re.sub(rb"\s+", b"", statement)
            for typed_member_key in typed_member_keys:
                state_is_proven_safe = typed_member_state_is_proven_safe(span, typed_member_key)
                state_is_fail_closed = (
                    state_has_uncertain_execution
                    or restores_deleted_member
                    or len(typed_member_keys) > 1
                    or b"|=" in statement
                    or not statement_identifiers.isdisjoint(shadowed_truthy_builtin_names)
                )
                if not state_is_proven_safe and not state_is_fail_closed:
                    typed_member_delete_spans.pop(typed_member_key, None)
                    continue
                state_spans = typed_member_state_spans.setdefault(typed_member_key, [])
                state_signatures = typed_member_state_signatures.setdefault(typed_member_key, [])
                if state_signatures and state_signatures[-1] == normalized_state:
                    typed_member_delete_spans.pop(typed_member_key, None)
                    continue
                if len(state_spans) >= _MAX_PRIORITY_ASSIGNMENT_PROBES:
                    typed_member_state_overflow_starts.setdefault(typed_member_key, span[0])
                    typed_member_delete_spans.pop(typed_member_key, None)
                    continue
                delete_span = typed_member_delete_spans.get(typed_member_key)
                if restores_deleted_member and delete_span is not None:
                    typed_binding_state_spans[span] = [delete_span]
                typed_member_write_spans.add(span)
                state_spans.append(span)
                state_signatures.append(normalized_state)
                if state_is_proven_safe and not state_has_uncertain_execution:
                    typed_safe_member_write_spans.add((typed_member_key, span))
                else:
                    typed_fail_closed_member_write_spans.add((typed_member_key, span))
                typed_member_delete_spans.pop(typed_member_key, None)
        definitely_deleted_typed_members.difference_update(typed_member_keys)

        deleted_runpy_member_key = _runpy_priority_deleted_member_key(
            statement,
            frozenset(name.encode("utf-8") for name in relevant_binding_names),
            runpy_namespace_update_aliases,
            runpy_namespace_delete_aliases,
            runpy_descriptor_delete_aliases,
            builtin_dict_descriptor_aliases,
            builtins_alias_names,
            shadowed_descriptor_names,
            shadowed_builtin_helper_names,
            canonical_builtin_helper_aliases,
        )
        member_update = _runpy_priority_member_update_key(
            statement,
            _python_structural_line_bytes(statement.lstrip(b"\x00\xff")),
            frozenset(name.encode("utf-8") for name in relevant_binding_names),
            runpy_namespace_update_aliases,
            runpy_namespace_setitem_aliases,
            runpy_namespace_setdefault_aliases,
            shadowed_descriptor_names,
            builtin_dict_update_aliases,
            builtin_dict_descriptor_setitem_aliases,
            builtin_dict_descriptor_setdefault_aliases,
            builtins_alias_names,
            shadowed_builtin_helper_names,
            canonical_builtin_helper_aliases,
        )
        if deleted_runpy_member_key is not None:
            definitely_deleted_runpy_members.add(deleted_runpy_member_key)
        if member_update is not None and member_update[0] != deleted_runpy_member_key:
            definitely_deleted_runpy_members.discard(member_update[0])

    def is_state_neutral_forwarding(
        statement: bytes,
        *,
        replay_only: bool = False,
        forwarding: tuple[str, str, bytes] | None = None,
    ) -> bool:
        forwarding = forwarding or _simple_forwarded_alias_assignment(statement)
        if forwarding is None or (b"." in forwarding[2] and not replay_only):
            return False
        if not deferred_annotations and re.match(rb"\s*[A-Za-z_]\w*\s*:", statement) is not None:
            return False
        target_name, dependency_name, expression = forwarding
        reserved_names = {"dict", "getattr", "vars", "setattr", "delattr", "print", "len"} | set(
            _EAGER_LATE_GENERATOR_CONSUMERS
        )
        if target_name in reserved_names or dependency_name in reserved_names:
            return False
        if replay_only and any(
            marker in expression
            for marker in (
                b"builtins",
                b"__dict__",
                b"dict",
                b"getattr",
                b"vars",
                b"setattr",
                b"delattr",
                b"print",
                b"len",
                b"setdefault",
                b"update",
                b"__setitem__",
                b"pop",
                b"__delitem__",
            )
        ):
            return False
        tracked_name_groups = (
            retained_alias_names,
            builtins_alias_names,
            truthy_builtin_capture_names,
            canonical_eager_generator_consumer_aliases,
            locally_shadowed_eager_generator_consumers,
            builtin_dict_mapping_aliases,
            uncertain_builtin_dict_mapping_aliases,
            builtin_dict_mapping_update_aliases,
            uncertain_builtin_dict_mapping_update_aliases,
            builtin_dict_mapping_setitem_aliases,
            uncertain_builtin_dict_mapping_setitem_aliases,
            builtin_dict_descriptor_aliases,
            shadowed_descriptor_names,
            uncertain_descriptor_names,
            shadowed_builtin_helper_names,
            uncertain_builtin_helper_names,
            canonical_builtin_helper_aliases,
            uncertain_canonical_builtin_helper_aliases,
            exception_type_aliases,
            typed_member_mapping_aliases,
            typed_member_setdefault_aliases,
            typed_member_setitem_aliases,
            typed_member_update_aliases,
            typed_member_descriptor_setdefault_aliases,
            typed_member_delete_aliases,
            typed_member_descriptor_delete_aliases,
            runpy_namespace_owner_names,
            runpy_namespace_update_aliases,
            runpy_namespace_setitem_aliases,
            runpy_namespace_setdefault_aliases,
            runpy_namespace_delete_aliases,
            runpy_descriptor_delete_aliases,
        )
        if (
            replay_only
            and dependency_name in retained_alias_names
            and target_name in retained_alias_names
            and all(
                target_name not in tracked_names
                for tracked_names in tracked_name_groups[1:]
                if tracked_names is not runpy_namespace_owner_names
            )
        ):
            return True
        if any(target_name in tracked_names for tracked_names in tracked_name_groups):
            return False
        return (replay_only and dependency_name in retained_alias_names) or all(
            dependency_name not in tracked_names for tracked_names in tracked_name_groups
        )

    context_start = max(0, search_start - _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES)
    if context_start:
        next_line_start = candidate.find(b"\n", context_start, search_start)
        if next_line_start != -1:
            context_start = next_line_start + 1
    priority_context = candidate[context_start:search_start]
    context_line_start = context_start
    context_active_headers: list[tuple[int, bytes, int]] = []
    for context_line in priority_context.splitlines(keepends=True):
        structural_context_line = _python_structural_line_bytes(context_line.lstrip(b"\x00\xff"))
        if is_state_neutral_forwarding(structural_context_line, replay_only=True):
            context_line_start += len(context_line)
            continue
        if re.search(rb"\bfrom\s+builtins\s+import\b", structural_context_line) is not None:
            import_statement = context_line
            import_span = (context_line_start, context_line_start + len(context_line))
            if b"(" in structural_context_line or _line_has_explicit_continuation(context_line):
                import_statement, import_span = _bounded_late_binding_statement(
                    candidate, context_line_start, context_line_start + len(context_line)
                )
            if import_span[1] <= search_start:
                structural_context_line = (
                    _compact_tracked_builtins_import_statement(import_statement) or structural_context_line
                )
        context_line_indent = len(context_line) - len(context_line.lstrip())
        if structural_context_line.strip():
            while context_active_headers and context_line_indent <= context_active_headers[-1][0]:
                context_active_headers.pop()
        context_enclosing_headers = (
            [(header, header_start) for _indent, header, header_start in reversed(context_active_headers)]
            if context_line[:1].isspace()
            else []
        )
        if structural_context_line.strip().endswith(b":"):
            context_active_headers.append((context_line_indent, structural_context_line.strip(), context_line_start))
        context_guard_value = _constant_late_binding_guard_value(
            candidate,
            context_line_start,
            context_line,
            context_enclosing_headers,
            exception_type_aliases,
        )
        context_is_scoped = _is_nested_late_state_statement(
            candidate, context_line_start, context_line, context_enclosing_headers
        )
        canonical_context_import_line = (
            structural_context_line.lstrip()
            if context_guard_value is True and not context_is_scoped
            else structural_context_line
        )
        builtins_import = re.match(rb"\s*import\s+builtins(?:\s+as\s+([A-Za-z_]\w*))?", canonical_context_import_line)
        if builtins_import is not None:
            register_builtins_alias((builtins_import.group(1) or b"builtins").decode("utf-8"))
        builtins_dict_import_aliases = _builtins_dict_import_alias_names(canonical_context_import_line)
        if (
            context_guard_value is True
            and not context_is_scoped
            and builtins_dict_import_aliases
            and "builtins.dict" not in shadowed_descriptor_names | uncertain_descriptor_names
        ):
            builtin_dict_descriptor_aliases.update(builtins_dict_import_aliases)
        if context_guard_value is True and not context_is_scoped:
            for alias_name, helper_name in _builtins_helper_import_alias_bindings(
                canonical_context_import_line
            ).items():
                canonical_builtin_helper_aliases[alias_name] = helper_name
                uncertain_canonical_builtin_helper_aliases.discard(alias_name)
                shadowed_builtin_helper_names.discard(alias_name)
                uncertain_builtin_helper_names.discard(alias_name)
        context_binding_name = _simple_late_binding_name(structural_context_line)
        context_descriptor_reference = _simple_late_assignment_value_reference(structural_context_line)
        context_canonical_helper = canonical_builtin_helper_aliases.get(context_descriptor_reference or "")
        context_canonical_helper_is_uncertain = (
            context_descriptor_reference in uncertain_canonical_builtin_helper_aliases
        )
        if context_descriptor_reference in shadowed_builtin_helper_names or (
            context_descriptor_reference is not None
            and "." in context_descriptor_reference
            and f"builtins.{context_canonical_helper}" in shadowed_builtin_helper_names
        ):
            context_canonical_helper = None
        if context_binding_name is not None and not context_is_scoped and context_guard_value is not False:
            if context_binding_name in {"getattr", "vars", "setattr", "delattr"}:
                if (
                    context_guard_value is True
                    and context_canonical_helper == context_binding_name
                    and not context_canonical_helper_is_uncertain
                ):
                    shadowed_builtin_helper_names.discard(context_binding_name)
                    uncertain_builtin_helper_names.discard(context_binding_name)
                elif (
                    context_guard_value is True
                    and context_canonical_helper == context_binding_name
                    and context_canonical_helper_is_uncertain
                ):
                    shadowed_builtin_helper_names.discard(context_binding_name)
                    uncertain_builtin_helper_names.add(context_binding_name)
                elif context_guard_value is True:
                    shadowed_builtin_helper_names.add(context_binding_name)
                    uncertain_builtin_helper_names.discard(context_binding_name)
                elif context_guard_value is None:
                    shadowed_builtin_helper_names.discard(context_binding_name)
                    uncertain_builtin_helper_names.add(context_binding_name)
            if context_canonical_helper is not None:
                canonical_builtin_helper_aliases[context_binding_name] = context_canonical_helper
                if context_guard_value is None or context_canonical_helper_is_uncertain:
                    uncertain_canonical_builtin_helper_aliases.add(context_binding_name)
                else:
                    uncertain_canonical_builtin_helper_aliases.discard(context_binding_name)
            elif context_guard_value is True or _is_exhaustive_noncanonical_helper_late_binding(
                candidate, context_line_start, context_line, context_binding_name
            ):
                canonical_builtin_helper_aliases.pop(context_binding_name, None)
                uncertain_canonical_builtin_helper_aliases.discard(context_binding_name)
            elif context_binding_name in canonical_builtin_helper_aliases:
                uncertain_canonical_builtin_helper_aliases.add(context_binding_name)
        context_helper_write = _builtin_helper_attribute_write_state(
            structural_context_line,
            builtins_alias_names,
            builtin_dict_mapping_aliases,
            uncertain_builtin_dict_mapping_aliases,
            builtin_dict_mapping_update_aliases,
            uncertain_builtin_dict_mapping_update_aliases,
            builtin_dict_mapping_setitem_aliases,
            uncertain_builtin_dict_mapping_setitem_aliases,
            builtin_dict_descriptor_aliases,
            shadowed_descriptor_names,
            shadowed_builtin_helper_names,
            uncertain_builtin_helper_names,
            canonical_builtin_helper_aliases,
            uncertain_canonical_builtin_helper_aliases,
        )
        if context_helper_write is not None and not context_is_scoped and context_guard_value is not False:
            helper_name, restores_helper, uncertain_helper_write = context_helper_write
            affected_helper_names = {helper_name, f"builtins.{helper_name}"}
            if context_guard_value is None or uncertain_helper_write:
                shadowed_builtin_helper_names.difference_update(affected_helper_names)
                uncertain_builtin_helper_names.update(affected_helper_names)
                if restores_helper:
                    for affected_helper_name in affected_helper_names:
                        canonical_builtin_helper_aliases[affected_helper_name] = helper_name
                        uncertain_canonical_builtin_helper_aliases.add(affected_helper_name)
                else:
                    uncertain_canonical_builtin_helper_aliases.update(
                        affected_helper_names.intersection(canonical_builtin_helper_aliases)
                    )
            elif restores_helper:
                shadowed_builtin_helper_names.difference_update(affected_helper_names)
                uncertain_builtin_helper_names.difference_update(affected_helper_names)
                for affected_helper_name in affected_helper_names:
                    canonical_builtin_helper_aliases[affected_helper_name] = helper_name
                    uncertain_canonical_builtin_helper_aliases.discard(affected_helper_name)
            else:
                shadowed_builtin_helper_names.update(affected_helper_names)
                uncertain_builtin_helper_names.difference_update(affected_helper_names)
                for affected_helper_name in affected_helper_names:
                    canonical_builtin_helper_aliases.pop(affected_helper_name, None)
                    uncertain_canonical_builtin_helper_aliases.discard(affected_helper_name)
        context_descriptor_write = _builtin_dict_attribute_write_state(
            structural_context_line,
            builtins_alias_names,
            builtin_dict_descriptor_aliases,
            shadowed_descriptor_names,
            builtin_dict_mapping_aliases,
            uncertain_builtin_dict_mapping_aliases,
            builtin_dict_mapping_update_aliases,
            uncertain_builtin_dict_mapping_update_aliases,
            builtin_dict_mapping_setitem_aliases,
            uncertain_builtin_dict_mapping_setitem_aliases,
            builtin_dict_descriptor_setitem_aliases,
            shadowed_builtin_helper_names,
            canonical_builtin_helper_aliases,
            uncertain_canonical_builtin_helper_aliases,
        )
        if context_descriptor_write is not None and not context_is_scoped and context_guard_value is not False:
            descriptor_restores_builtin, uncertain_descriptor_write = context_descriptor_write
            if context_guard_value is None or uncertain_descriptor_write:
                uncertain_descriptor_names.add("builtins.dict")
                shadowed_descriptor_names.discard("builtins.dict")
            elif descriptor_restores_builtin:
                uncertain_descriptor_names.discard("builtins.dict")
                shadowed_descriptor_names.discard("builtins.dict")
            else:
                uncertain_descriptor_names.discard("builtins.dict")
                shadowed_descriptor_names.add("builtins.dict")
        context_defined_names = _deterministically_executed_defined_names(structural_context_line)
        context_defined_eager_consumers = context_defined_names.intersection(_EAGER_LATE_GENERATOR_CONSUMERS)
        context_mutated_builtin_consumers = _mutated_builtin_eager_generator_consumers(
            structural_context_line,
            builtins_alias_names,
            builtin_dict_descriptor_aliases=builtin_dict_descriptor_aliases,
            builtin_dict_mapping_update_aliases=builtin_dict_mapping_update_aliases,
            builtin_dict_mapping_setitem_aliases=builtin_dict_mapping_setitem_aliases,
            shadowed_descriptor_names=shadowed_descriptor_names,
            shadowed_builtin_helper_names=shadowed_builtin_helper_names,
            canonical_builtin_helper_aliases=canonical_builtin_helper_aliases,
        )
        invalidate_eager_consumer_aliases(context_defined_eager_consumers, context_mutated_builtin_consumers)
        locally_shadowed_eager_generator_consumers.update(context_defined_eager_consumers)
        for context_name in context_defined_names:
            canonical_eager_generator_consumer_aliases.pop(context_name, None)
        context_eager_bindings = _eager_generator_consumer_alias_bindings(
            structural_context_line, canonical_eager_generator_consumer_aliases
        )
        canonical_eager_generator_consumer_aliases.update(context_eager_bindings)
        locally_shadowed_eager_generator_consumers.difference_update(
            name for name, canonical_name in context_eager_bindings.items() if name == canonical_name
        )
        update_exception_type_aliases(structural_context_line)
        shadowed_truthy_builtin_names.update(
            _late_mutated_truthy_builtin_names(
                structural_context_line,
                builtins_alias_names,
                shadowed_builtin_helper_names,
                builtin_dict_mapping_aliases=builtin_dict_mapping_aliases,
                builtin_dict_descriptor_aliases=builtin_dict_descriptor_aliases,
                builtin_dict_mapping_update_aliases=builtin_dict_mapping_update_aliases,
                builtin_dict_mapping_setitem_aliases=builtin_dict_mapping_setitem_aliases,
                shadowed_descriptor_names=shadowed_descriptor_names,
                canonical_builtin_helper_aliases=canonical_builtin_helper_aliases,
            )
        )
        if context_guard_value is True and not context_is_scoped:
            update_pre_replay_deletion_state(context_line, (context_line_start, context_line_start + len(context_line)))
        context_line_start += len(context_line)
    line_start = context_start
    multiline_quote: bytes | None = _triple_quote_state_after_line(candidate[:context_start], None)
    continued_expression_start: int | None = None
    continued_parenthesis_depth = 0
    continued_has_priority_piece = False
    active_late_headers: list[tuple[int, bytes, int]] = []
    while line_start < len(candidate):
        line_end = candidate.find(b"\n", line_start)
        if line_end == -1:
            line_end = len(candidate)
        else:
            line_end += 1
        line = candidate[line_start:line_end]
        if multiline_quote is not None:
            multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
            line_start = line_end
            continue
        code_start = 0
        while code_start < len(line) and not 0x20 <= line[code_start] < 0x7F:
            code_start += 1
        raw_code_line = line[code_start:]
        fast_forwarding = _simple_forwarded_alias_assignment(raw_code_line)
        if fast_forwarding is None:
            code_line = _python_structural_line_bytes(raw_code_line)
        else:
            target_name, _dependency_name, expression = fast_forwarding
            code_line = target_name.encode("utf-8") + b" = " + expression
        structural_code_line = code_line.strip()
        if not structural_code_line and continued_expression_start is None:
            multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
            line_start = line_end
            continue
        line_indent = len(line) - len(line.lstrip())
        continues_prior_expression = continued_expression_start is not None
        typed_member_keys: set[str] = set()
        if structural_code_line:
            while active_late_headers and line_indent <= active_late_headers[-1][0]:
                active_late_headers.pop()
        enclosing_headers = (
            [(header, header_start) for _indent, header, header_start in reversed(active_late_headers)]
            if line[:1].isspace()
            else []
        )
        if structural_code_line.endswith(b":"):
            active_late_headers.append((line_indent, structural_code_line, line_start))
        parenthesis_delta = 0 if fast_forwarding is not None else _line_parenthesis_delta(code_line)
        has_line_continuation = fast_forwarding is None and code_line.rstrip().endswith(b"\\")
        skips_state_neutral_forwarding = (
            line_end > search_start
            and not enclosing_headers
            and not line[:1].isspace()
            and parenthesis_delta == 0
            and not has_line_continuation
            and is_state_neutral_forwarding(raw_code_line, forwarding=fast_forwarding)
        )
        if fast_forwarding is not None:
            fast_binding_name, fast_forwarded_dependency, fast_expression = fast_forwarding
            fast_guard_value = _constant_late_binding_guard_value(
                candidate,
                line_start,
                line,
                enclosing_headers,
                exception_type_aliases,
            )
            fast_is_scoped = _is_nested_late_state_statement(candidate, line_start, line, enclosing_headers)
            fast_has_evaluated_annotation = (
                not deferred_annotations and re.match(rb"\s*[A-Za-z_]\w*\s*:", code_line) is not None
            )
            fast_target_is_new = (
                fast_binding_name not in retained_alias_names
                and fast_binding_name not in relevant_binding_names
                and fast_binding_name not in fail_closed_dangerous_names
                and fast_binding_name not in late_definitions
                and fast_binding_name not in forwarded_rule_codes
                and fast_binding_name not in forwarded_state_sizes
                and fast_binding_name not in forwarded_safe_names
                and fast_binding_name not in runpy_namespace_owner_names
                and fast_binding_name not in runpy_namespace_update_aliases
                and fast_binding_name not in runpy_namespace_setitem_aliases
                and fast_binding_name not in runpy_namespace_setdefault_aliases
                and fast_binding_name not in runpy_namespace_delete_aliases
                and fast_binding_name not in typed_member_mapping_aliases
                and fast_binding_name not in typed_member_setdefault_aliases
                and fast_binding_name not in typed_member_setitem_aliases
                and fast_binding_name not in typed_member_update_aliases
                and fast_binding_name not in builtin_dict_mapping_aliases
                and fast_binding_name not in builtin_dict_mapping_update_aliases
                and fast_binding_name not in builtin_dict_mapping_setitem_aliases
                and fast_binding_name not in truthy_builtin_capture_names
            )
            fast_expression_name = re.sub(rb"\s+", b"", fast_expression).decode("utf-8")
            fast_owner, fast_separator, fast_member = fast_expression_name.rpartition(".")
            fast_direct_runpy_member = (
                bool(fast_separator)
                and fast_forwarded_dependency in retained_alias_names
                and fast_forwarded_dependency not in definite_shadowed_names
                and fast_forwarded_dependency not in forwarded_safe_names
                and fast_owner.split(".", maxsplit=1)[0] == fast_forwarded_dependency
                and fast_member in _RUNPY_PRIORITY_MEMBER_NAMES
            )
            fast_dependency_is_tracked = (
                fast_forwarded_dependency in fail_closed_dangerous_names
                or fast_forwarded_dependency in forwarded_rule_codes
                or (
                    fast_forwarded_dependency not in retained_alias_names
                    and fast_forwarded_dependency in relevant_binding_names
                    and fast_forwarded_dependency in forwarded_state_sizes
                )
            )
            if (
                fast_target_is_new
                and not fast_has_evaluated_annotation
                and (fast_direct_runpy_member or fast_dependency_is_tracked)
                and fast_guard_value is True
                and not fast_is_scoped
            ):
                fast_span = (line_start + code_start, line_end)
                alias_dependency_names_cache[fast_span] = {fast_forwarded_dependency}
                relevant_binding_names.add(fast_binding_name)
                forwarded_rule_codes[fast_binding_name] = forwarded_rule_codes.get(
                    fast_forwarded_dependency,
                    frozenset({"S108"}) if fast_direct_runpy_member else frozenset(),
                )
                fast_source_size = forwarded_state_sizes.get(fast_forwarded_dependency, 0)
                fast_forwarded_size = fast_source_size + fast_span[1] - fast_span[0]
                if (
                    fast_forwarded_dependency in fail_closed_dangerous_names
                    or fast_forwarded_size > _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES
                ):
                    fail_closed_dangerous_names.add(fast_binding_name)
                    forwarded_state_sizes[fast_binding_name] = max(
                        fast_forwarded_size,
                        _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES + 1,
                    )
                else:
                    forwarded_state_sizes[fast_binding_name] = fast_forwarded_size
                    add_late_definition(fast_binding_name, line[code_start : line_end - line_start], fast_span)
                multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                line_start = line_end
                continue
        if fast_forwarding is not None and not skips_state_neutral_forwarding:
            code_line = _python_structural_line_bytes(raw_code_line)
            structural_code_line = code_line.strip()
            parenthesis_delta = _line_parenthesis_delta(code_line)
            has_line_continuation = code_line.rstrip().endswith(b"\\")
        if line_end > search_start and not skips_state_neutral_forwarding:
            late_guard_value = _constant_late_binding_guard_value(
                candidate, line_start, line, enclosing_headers, exception_type_aliases
            )
            typed_member_statement = line
            typed_member_span = (line_start, line_end)
            if (parenthesis_delta > 0 or has_line_continuation) and not continues_prior_expression:
                typed_member_statement, typed_member_span = _bounded_late_binding_statement(
                    candidate, line_start, line_end
                )
            elif structural_code_line.startswith(b"case "):
                match_header_start = next(
                    (header_start for header, header_start in enclosing_headers if header.startswith(b"match ")),
                    None,
                )
                if match_header_start is not None:
                    case_body_end = _line_end_offset(candidate, line_end) if line_end < len(candidate) else line_end
                    typed_member_span = (match_header_start, case_body_end)
                    typed_member_statement = candidate[typed_member_span[0] : typed_member_span[1]]
            mutated_truthy_builtin_names: set[str] = set()
            if late_guard_value is not False:
                mutated_truthy_builtin_names = _late_mutated_truthy_builtin_names(
                    typed_member_statement,
                    builtins_alias_names,
                    shadowed_builtin_helper_names,
                    builtin_dict_mapping_aliases=builtin_dict_mapping_aliases,
                    builtin_dict_descriptor_aliases=builtin_dict_descriptor_aliases,
                    builtin_dict_mapping_update_aliases=builtin_dict_mapping_update_aliases,
                    builtin_dict_mapping_setitem_aliases=builtin_dict_mapping_setitem_aliases,
                    shadowed_descriptor_names=shadowed_descriptor_names | uncertain_descriptor_names,
                    canonical_builtin_helper_aliases=canonical_builtin_helper_aliases,
                    evaluate_annotations=not deferred_annotations,
                )
                shadowed_truthy_builtin_names.update(mutated_truthy_builtin_names)
            defined_names = _deterministically_executed_defined_names(
                typed_member_statement, evaluate_annotations=not deferred_annotations
            )
            defined_eager_consumers = defined_names.intersection(_EAGER_LATE_GENERATOR_CONSUMERS)
            mutated_builtin_consumers = _mutated_builtin_eager_generator_consumers(
                typed_member_statement,
                builtins_alias_names,
                builtin_dict_mapping_aliases=builtin_dict_mapping_aliases,
                builtin_dict_descriptor_aliases=builtin_dict_descriptor_aliases,
                builtin_dict_mapping_update_aliases=builtin_dict_mapping_update_aliases,
                builtin_dict_mapping_setitem_aliases=builtin_dict_mapping_setitem_aliases,
                shadowed_descriptor_names=shadowed_descriptor_names | uncertain_descriptor_names,
                shadowed_builtin_helper_names=shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases=canonical_builtin_helper_aliases,
                evaluate_annotations=not deferred_annotations,
            )
            if late_guard_value is not False:
                invalidate_eager_consumer_aliases(defined_eager_consumers, mutated_builtin_consumers)
                locally_shadowed_eager_generator_consumers.update(defined_eager_consumers)
            if late_guard_value is not False:
                for defined_name in defined_names:
                    canonical_eager_generator_consumer_aliases.pop(defined_name, None)
            if late_guard_value is True:
                eager_bindings = _eager_generator_consumer_alias_bindings(
                    typed_member_statement, canonical_eager_generator_consumer_aliases
                )
                canonical_eager_generator_consumer_aliases.update(eager_bindings)
                locally_shadowed_eager_generator_consumers.difference_update(
                    name for name, canonical_name in eager_bindings.items() if name == canonical_name
                )
                update_exception_type_aliases(typed_member_statement, evaluate_annotations=not deferred_annotations)
            elif late_guard_value is None:
                update_exception_type_aliases(
                    typed_member_statement, evaluate_annotations=not deferred_annotations, uncertain=True
                )
            mutated_helper_names = defined_names.intersection({"getattr", "vars", "setattr", "delattr"})
            if mutated_helper_names:
                if late_guard_value is None:
                    uncertain_builtin_helper_names.update(mutated_helper_names)
                elif late_guard_value is True:
                    uncertain_builtin_helper_names.difference_update(mutated_helper_names)
                    shadowed_builtin_helper_names.update(mutated_helper_names)
                    for helper_name in mutated_helper_names:
                        canonical_builtin_helper_aliases.pop(helper_name, None)
            if "dict" in defined_names and _simple_late_binding_name(code_line) != "dict":
                if late_guard_value is None:
                    uncertain_descriptor_names.add("dict")
                elif late_guard_value is True:
                    shadowed_descriptor_names.add("dict")
                    builtin_dict_descriptor_aliases.discard("dict")
            if late_guard_value is not False:
                for name in defined_names:
                    typed_member_mapping_aliases.pop(name, None)
                    typed_member_setdefault_aliases.pop(name, None)
                    typed_member_setitem_aliases.pop(name, None)
                    typed_member_update_aliases.pop(name, None)
                    typed_member_descriptor_setdefault_aliases.discard(name)
                    typed_member_delete_aliases.pop(name, None)
                    typed_member_descriptor_delete_aliases.discard(name)
            if late_guard_value is True:
                for name, descriptor_reference in deterministic_binding_references(typed_member_statement).items():
                    typed_mapping_owner = (
                        descriptor_reference.removesuffix(".__dict__")
                        if descriptor_reference is not None and descriptor_reference.endswith(".__dict__")
                        else typed_member_mapping_aliases.get(descriptor_reference or "")
                    )
                    if typed_mapping_owner in retained_alias_names:
                        typed_member_mapping_aliases[name] = typed_mapping_owner
                    replay_setdefault_owner: str | None = None
                    if descriptor_reference is not None and descriptor_reference.endswith(".__dict__.setdefault"):
                        candidate_owner = descriptor_reference.removesuffix(".__dict__.setdefault")
                        if candidate_owner in retained_alias_names:
                            replay_setdefault_owner = candidate_owner
                    elif descriptor_reference is not None and descriptor_reference.endswith(".setdefault"):
                        replay_setdefault_owner = typed_member_mapping_aliases.get(
                            descriptor_reference.removesuffix(".setdefault")
                        )
                    if replay_setdefault_owner is None:
                        replay_setdefault_owner = typed_member_setdefault_aliases.get(descriptor_reference or "")
                    if replay_setdefault_owner in retained_alias_names:
                        typed_member_setdefault_aliases[name] = replay_setdefault_owner
                    for mutator_name, mutator_aliases in (
                        ("__setitem__", typed_member_setitem_aliases),
                        ("update", typed_member_update_aliases),
                    ):
                        typed_mutator_owner: str | None = None
                        if descriptor_reference is not None and descriptor_reference.endswith(
                            f".__dict__.{mutator_name}"
                        ):
                            candidate_owner = descriptor_reference.removesuffix(f".__dict__.{mutator_name}")
                            if candidate_owner in retained_alias_names:
                                typed_mutator_owner = candidate_owner
                        elif descriptor_reference is not None and descriptor_reference.endswith(f".{mutator_name}"):
                            typed_mutator_owner = typed_member_mapping_aliases.get(
                                descriptor_reference.removesuffix(f".{mutator_name}")
                            )
                        if typed_mutator_owner is None:
                            typed_mutator_owner = mutator_aliases.get(descriptor_reference or "")
                        if typed_mutator_owner in retained_alias_names:
                            mutator_aliases[name] = typed_mutator_owner
                    if (
                        descriptor_reference == "dict.setdefault"
                        and "dict" in builtin_dict_descriptor_aliases
                        and "dict" not in shadowed_descriptor_names | uncertain_descriptor_names
                    ):
                        typed_member_descriptor_setdefault_aliases.add(name)
                    for delete_name in ("pop", "__delitem__"):
                        typed_delete_owner: str | None = None
                        if descriptor_reference is not None and descriptor_reference.endswith(
                            f".__dict__.{delete_name}"
                        ):
                            candidate_owner = descriptor_reference.removesuffix(f".__dict__.{delete_name}")
                            if candidate_owner in retained_alias_names:
                                typed_delete_owner = candidate_owner
                        elif descriptor_reference is not None and descriptor_reference.endswith(f".{delete_name}"):
                            typed_delete_owner = typed_member_mapping_aliases.get(
                                descriptor_reference.removesuffix(f".{delete_name}")
                            )
                        if typed_delete_owner is None:
                            typed_delete_owner = typed_member_delete_aliases.get(descriptor_reference or "")
                        if typed_delete_owner in retained_alias_names:
                            typed_member_delete_aliases[name] = typed_delete_owner
                    if (
                        descriptor_reference in {"dict.pop", "dict.__delitem__"}
                        and "dict" in builtin_dict_descriptor_aliases
                        and "dict" not in shadowed_descriptor_names | uncertain_descriptor_names
                    ):
                        typed_member_descriptor_delete_aliases.add(name)
                    vars_delete_alias = re.match(
                        rb"\s*([A-Za-z_]\w*)\s*=\s*vars\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\.\s*(?:pop|__delitem__)\b",
                        typed_member_statement.lstrip(b"\x00\xff"),
                    )
                    if (
                        vars_delete_alias is not None
                        and "vars" not in shadowed_builtin_helper_names | uncertain_builtin_helper_names
                        and vars_delete_alias.group(2).decode("utf-8") in retained_alias_names
                    ):
                        typed_member_delete_aliases[vars_delete_alias.group(1).decode("utf-8")] = (
                            vars_delete_alias.group(2).decode("utf-8")
                        )
            pre_helper_write = _builtin_helper_attribute_write_state(
                typed_member_statement,
                builtins_alias_names,
                builtin_dict_mapping_aliases,
                uncertain_builtin_dict_mapping_aliases,
                builtin_dict_mapping_update_aliases,
                uncertain_builtin_dict_mapping_update_aliases,
                builtin_dict_mapping_setitem_aliases,
                uncertain_builtin_dict_mapping_setitem_aliases,
                builtin_dict_descriptor_aliases,
                shadowed_descriptor_names | uncertain_descriptor_names,
                shadowed_builtin_helper_names,
                uncertain_builtin_helper_names,
                canonical_builtin_helper_aliases,
                uncertain_canonical_builtin_helper_aliases,
                evaluate_annotations=not deferred_annotations,
            )
            if pre_helper_write is not None and late_guard_value is not False:
                helper_name, restores_helper, uncertain_helper_write = pre_helper_write
                affected_helper_names = {helper_name, f"builtins.{helper_name}"}
                if late_guard_value is None or uncertain_helper_write:
                    shadowed_builtin_helper_names.difference_update(affected_helper_names)
                    uncertain_builtin_helper_names.update(affected_helper_names)
                    if restores_helper:
                        for affected_helper_name in affected_helper_names:
                            canonical_builtin_helper_aliases[affected_helper_name] = helper_name
                            uncertain_canonical_builtin_helper_aliases.add(affected_helper_name)
                    else:
                        uncertain_canonical_builtin_helper_aliases.update(
                            affected_helper_names.intersection(canonical_builtin_helper_aliases)
                        )
                else:
                    if restores_helper:
                        uncertain_builtin_helper_names.difference_update(affected_helper_names)
                        shadowed_builtin_helper_names.difference_update(affected_helper_names)
                        for affected_helper_name in affected_helper_names:
                            canonical_builtin_helper_aliases[affected_helper_name] = helper_name
                            uncertain_canonical_builtin_helper_aliases.discard(affected_helper_name)
                    else:
                        uncertain_builtin_helper_names.difference_update(affected_helper_names)
                        shadowed_builtin_helper_names.update(affected_helper_names)
                        for affected_helper_name in affected_helper_names:
                            canonical_builtin_helper_aliases.pop(affected_helper_name, None)
                            uncertain_canonical_builtin_helper_aliases.discard(affected_helper_name)
            deleted_typed_member_keys = typed_member_delete_keys(typed_member_statement)
            typed_member_keys = (
                typed_member_write_keys(
                    typed_member_statement, definitely_deleted_typed_members | deleted_typed_member_keys
                )
                if (
                    b"." in typed_member_statement
                    or b"setattr" in typed_member_statement
                    or not _python_identifier_names(typed_member_statement).isdisjoint(typed_member_mapping_aliases)
                    or not _python_identifier_names(typed_member_statement).isdisjoint(typed_member_setdefault_aliases)
                    or not _python_identifier_names(typed_member_statement).isdisjoint(typed_member_setitem_aliases)
                    or not _python_identifier_names(typed_member_statement).isdisjoint(typed_member_update_aliases)
                    or not _python_identifier_names(typed_member_statement).isdisjoint(
                        typed_member_descriptor_setdefault_aliases
                    )
                )
                and (
                    any(member.encode("utf-8") in typed_member_statement for member in _TYPED_STATE_MEMBER_NAMES)
                    or any(
                        marker in typed_member_statement
                        for marker in (b"__dict__", b"vars", b"setattr", b"update", b"__ior__", b"setdefault")
                    )
                    or not _python_identifier_names(typed_member_statement).isdisjoint(typed_member_mapping_aliases)
                    or not _python_identifier_names(typed_member_statement).isdisjoint(typed_member_setdefault_aliases)
                    or not _python_identifier_names(typed_member_statement).isdisjoint(typed_member_setitem_aliases)
                    or not _python_identifier_names(typed_member_statement).isdisjoint(typed_member_update_aliases)
                    or not _python_identifier_names(typed_member_statement).isdisjoint(
                        typed_member_descriptor_setdefault_aliases
                    )
                )
                else set()
            )
            if deleted_typed_member_keys and late_guard_value is True:
                definitely_deleted_typed_members.update(deleted_typed_member_keys)
                typed_member_delete_spans.update(dict.fromkeys(deleted_typed_member_keys, typed_member_span))
            state_is_in_standalone_clause = any(
                header.startswith((b"elif ", b"else:", b"except ", b"finally:", b"try:", b"for ", b"while "))
                for header, _header_start in enclosing_headers
            )
            if typed_member_keys and late_guard_value is True:
                definitely_deleted_typed_members.difference_update(typed_member_keys)
                restores_deleted_member = b"setdefault" in typed_member_statement or not _python_identifier_names(
                    typed_member_statement
                ).isdisjoint(set(typed_member_setdefault_aliases) | typed_member_descriptor_setdefault_aliases)
                state_start = (
                    line_start
                    if state_is_in_standalone_clause
                    else _late_binding_statement_start(candidate, line_start, line, enclosing_headers)
                )
                if state_start != line_start:
                    typed_member_span = (state_start, typed_member_span[1])
                    typed_member_statement = candidate[typed_member_span[0] : typed_member_span[1]]
                normalized_state = re.sub(rb"\s+", b"", typed_member_statement)
                for typed_member_key in typed_member_keys:
                    state_spans = typed_member_state_spans.setdefault(typed_member_key, [])
                    state_signatures = typed_member_state_signatures.setdefault(typed_member_key, [])
                    previous_state_is_safe = bool(
                        state_spans and (typed_member_key, state_spans[-1]) in typed_safe_member_write_spans
                    )
                    inert_forwarding_state = typed_member_write_is_inert_forwarding(
                        typed_member_statement, typed_member_key
                    )
                    if not state_signatures or not inert_forwarding_state or state_signatures[-1] != normalized_state:
                        if len(state_spans) >= _MAX_PRIORITY_ASSIGNMENT_PROBES:
                            typed_member_state_overflow_starts.setdefault(typed_member_key, typed_member_span[0])
                        else:
                            preceding_state_spans = [state_spans[-1]] if state_spans else []
                            if restores_deleted_member:
                                delete_span = typed_member_delete_spans.get(typed_member_key)
                                if delete_span is not None:
                                    preceding_state_spans.append(delete_span)
                            if preceding_state_spans:
                                typed_binding_state_spans[typed_member_span] = preceding_state_spans
                            state_span = typed_member_span
                            typed_member_write_spans.add(state_span)
                            state_spans.append(state_span)
                            state_signatures.append(normalized_state)
                            state_has_uncertain_execution = _statement_has_uncertain_expression_execution(
                                typed_member_statement,
                                evaluate_annotations=not deferred_annotations,
                                eager_generator_consumers=canonical_eager_generator_consumer_aliases,
                            )
                            state_is_proven_safe = typed_member_state_is_proven_safe(state_span, typed_member_key) or (
                                inert_forwarding_state and previous_state_is_safe
                            )
                            if state_is_proven_safe and not state_has_uncertain_execution:
                                typed_safe_member_write_spans.add((typed_member_key, state_span))
                            elif (
                                state_is_in_standalone_clause
                                or state_has_uncertain_execution
                                or re.match(rb"\s*(?:async\s+def|def)\b", typed_member_statement.lstrip(b"\x00\xff"))
                                is not None
                                or re.match(
                                    rb"\s*(?:if|elif|for|while|with|match)\b",
                                    typed_member_statement.lstrip(b"\x00\xff"),
                                )
                                is not None
                                or bool(
                                    _statement_eager_generator_consumers(
                                        typed_member_statement,
                                        eager_generator_consumers=canonical_eager_generator_consumer_aliases,
                                    )
                                )
                                or restores_deleted_member
                                or len(typed_member_keys) > 1
                                or b"|=" in typed_member_statement
                                or not _python_identifier_names(typed_member_statement).isdisjoint(
                                    shadowed_truthy_builtin_names
                                )
                            ):
                                typed_fail_closed_member_write_spans.add((typed_member_key, state_span))
                    typed_member_delete_spans.pop(typed_member_key, None)
            elif (
                typed_member_keys
                and late_guard_value is None
                and not _is_nested_late_state_statement(candidate, line_start, line, enclosing_headers)
            ):
                for typed_member_key in typed_member_keys:
                    typed_member_state_overflow_starts.setdefault(typed_member_key, typed_member_span[0])
            if mutated_truthy_builtin_names:
                mutation_start = _late_binding_statement_start(candidate, line_start, line, enclosing_headers)
                mutation_end = line_end
                if structural_code_line.startswith((b"for ", b"async for ", b"with ", b"async with ")):
                    mutation_end = _line_end_offset(candidate, line_end)
                mutation_span = (
                    mutation_start,
                    min(mutation_end, mutation_start + _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES),
                )
                capture_spans, _reaches_capture_root, _capture_overflowed = retained_state_spans(
                    _python_identifier_names(line).intersection(truthy_builtin_capture_names), line_start
                )
                mapping_dependency_spans: list[tuple[int, int]] = []
                pending_mapping_names = list(_python_identifier_names(line))
                while pending_mapping_names:
                    mapping_name = pending_mapping_names.pop()
                    mapping_span = builtin_mapping_state_spans.get(mapping_name)
                    if mapping_span is None or mapping_span in mapping_dependency_spans:
                        continue
                    mapping_dependency_spans.append(mapping_span)
                    pending_mapping_names.extend(_python_identifier_names(candidate[mapping_span[0] : mapping_span[1]]))
                for state_span in [
                    *late_builtins_import_spans,
                    *mapping_dependency_spans,
                    *capture_spans,
                    mutation_span,
                ]:
                    if state_span not in truthy_builtin_state_spans:
                        truthy_builtin_state_spans.append(state_span)
            shadow_candidates = aliases | frozenset(
                name.encode("utf-8") for name in relevant_binding_names | fail_closed_dangerous_names
            )
            shadowed_aliases = _definitely_executed_late_shadow_aliases(
                code_line,
                shadow_candidates,
                nested=bool(enclosing_headers),
            )
            if shadowed_aliases:
                shadow_start = _late_binding_statement_start(candidate, line_start, line, enclosing_headers)
                shadow_span = (
                    shadow_start,
                    min(
                        _priority_alias_shadow_segment_end(candidate, line, line_end),
                        shadow_start + _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES,
                    ),
                )
            for shadowed_alias in shadowed_aliases:
                shadow_name = shadowed_alias.decode("utf-8")
                pending_shadow_spans[shadow_name] = shadow_span
                uncertain_shadowed_names.discard(shadow_name)
                forwarded_rule_codes.pop(shadow_name, None)
            uncertain_with_shadowed_aliases = _with_target_late_shadow_aliases(code_line, shadow_candidates)
            if late_guard_value is not False:
                uncertain_shadowed_names.update(alias.decode("utf-8") for alias in uncertain_with_shadowed_aliases)
        if continued_expression_start is None:
            if parenthesis_delta > 0 or has_line_continuation:
                continued_expression_start = line_start
                continued_parenthesis_depth = parenthesis_delta
                continued_has_priority_piece = (
                    _line_is_continued_priority_alias_piece(code_line, aliases)
                    or _line_is_continued_priority_name_piece(code_line, relevant_binding_names)
                    or _line_starts_continued_priority_getattr(
                        code_line, canonical_builtin_helper_aliases, shadowed_builtin_helper_names
                    )
                )
        else:
            continued_parenthesis_depth += parenthesis_delta
            continued_has_priority_piece = (
                continued_has_priority_piece
                or _line_is_continued_priority_alias_piece(code_line, aliases)
                or _line_is_continued_priority_name_piece(code_line, relevant_binding_names)
                or _line_starts_continued_priority_getattr(
                    code_line, canonical_builtin_helper_aliases, shadowed_builtin_helper_names
                )
            )
            if line_end - continued_expression_start > _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
                continued_expression_start = None
                continued_parenthesis_depth = 0
                continued_has_priority_piece = False
            elif continued_parenthesis_depth <= 0 and not has_line_continuation:
                if line_end > search_start and continued_has_priority_piece:
                    fragment = candidate[continued_expression_start:line_end]
                    root_names = _callable_root_names(fragment)
                    if not root_names.isdisjoint(definite_shadowed_names):
                        continued_expression_start = None
                        continued_parenthesis_depth = 0
                        continued_has_priority_piece = False
                        multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                        line_start = line_end
                        continue
                    if not root_names.isdisjoint(fail_closed_dangerous_names):
                        usage_lines.append((continued_expression_start, line_end))
                        return usage_lines, proof_rule_codes(root_names, conservative=True)
                    priority_aliases = frozenset(name.encode("utf-8") for name in relevant_binding_names)
                    getattr_member = _priority_getattr_alias_member(
                        fragment,
                        priority_aliases,
                        shadowed_builtin_helper_names,
                        canonical_builtin_helper_aliases,
                    )
                    if getattr_member is not None:
                        root_names.add(getattr_member[2])
                    state_spans, reaches_retained_alias, overflowed = retained_state_spans(
                        root_names, continued_expression_start
                    )
                    if root_names and (
                        _fragment_has_continued_priority_alias_call(fragment, aliases)
                        or getattr_member is not None
                        or (state_spans and reaches_retained_alias)
                        or (overflowed and reaches_retained_alias)
                    ):
                        usage_lines.extend(truthy_builtin_state_spans)
                        usage_lines.extend(state_spans)
                        usage_lines.extend(
                            span for member_spans in runpy_member_state_spans.values() for span in member_spans
                        )
                        usage_lines.append((continued_expression_start, line_end))
                        needs_proof = (
                            (overflowed and reaches_retained_alias)
                            or (
                                not runpy_member_state_spans
                                and _line_calls_overbounded_runpy_getattr_alias(
                                    fragment,
                                    priority_aliases,
                                    shadowed_builtin_helper_names,
                                    canonical_builtin_helper_aliases,
                                )
                            )
                            or (reaches_retained_alias and has_inert_forwarding_state(state_spans))
                        )
                        return (
                            usage_lines,
                            proof_rule_codes(root_names, conservative=True) if needs_proof else frozenset(),
                        )
                continued_expression_start = None
                continued_parenthesis_depth = 0
                continued_has_priority_piece = False
        fail_closed_forwarding = fast_forwarding if skips_state_neutral_forwarding else None
        if fail_closed_forwarding is not None and fail_closed_forwarding[1] in fail_closed_dangerous_names:
            fast_binding_name, fast_forwarded_dependency, _expression = fail_closed_forwarding
            fail_closed_dangerous_names.add(fast_binding_name)
            relevant_binding_names.add(fast_binding_name)
            forwarded_rule_codes[fast_binding_name] = forwarded_rule_codes.get(
                fast_forwarded_dependency, frozenset({"S108"})
            )
            forwarded_state_sizes[fast_binding_name] = _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES + 1
            forwarded_safe_names.discard(fast_binding_name)
            multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
            line_start = line_end
            continue
        is_simple_forwarding_binding = False
        if line_end > search_start:
            binding_name = _simple_late_binding_name(code_line)
            if binding_name is not None:
                same_line_priority_endpoint = False
                if b";" in code_line:
                    same_line_suffix = code_line.split(b";", maxsplit=1)[1]
                    same_line_suffix_names = _python_identifier_names(same_line_suffix)
                    same_line_relevant_names = same_line_suffix_names.intersection(
                        relevant_binding_names | {alias.decode("utf-8") for alias in aliases}
                    )
                    if same_line_relevant_names:
                        same_line_aliases = frozenset(name.encode("utf-8") for name in same_line_relevant_names)
                        same_line_priority_endpoint = _line_uses_priority_alias(same_line_suffix, same_line_aliases)
                may_bind_namespace_update = (
                    b"__dict__" in line
                    or b"vars" in line
                    or bool(
                        _canonical_builtin_helper_aliases_in(
                            _python_identifier_names(line),
                            canonical_builtin_helper_aliases,
                            {"vars"},
                            excluded_aliases=shadowed_builtin_helper_names,
                        )
                    )
                    or (
                        (b".update" in line or b"__ior__" in line)
                        and not _python_identifier_names(code_line).isdisjoint(runpy_namespace_update_aliases)
                    )
                    or (
                        (b"__setitem__" in line or b"setdefault" in line or b".pop" in line or b"__delitem__" in line)
                        and not _python_identifier_names(code_line).isdisjoint(runpy_namespace_update_aliases)
                    )
                )
                update_alias = (
                    _runpy_priority_namespace_update_binding(
                        line,
                        frozenset(name.encode("utf-8") for name in runpy_namespace_owner_names),
                        runpy_namespace_update_aliases,
                        shadowed_builtin_helper_names,
                        canonical_builtin_helper_aliases,
                    )
                    if may_bind_namespace_update
                    else None
                )
                guard_value = _constant_late_binding_guard_value(
                    candidate, line_start, line, enclosing_headers, exception_type_aliases
                )
                if guard_value is False:
                    multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                    line_start = line_end
                    continue
                if update_alias is not None:
                    alias_name, owner_name, mutator_kind = update_alias
                    if mutator_kind == "setitem":
                        runpy_namespace_setitem_aliases[alias_name] = owner_name
                        runpy_namespace_update_aliases.pop(alias_name, None)
                        runpy_namespace_setdefault_aliases.pop(alias_name, None)
                        runpy_namespace_delete_aliases.pop(alias_name, None)
                    elif mutator_kind == "setdefault":
                        runpy_namespace_setdefault_aliases[alias_name] = owner_name
                        runpy_namespace_update_aliases.pop(alias_name, None)
                        runpy_namespace_setitem_aliases.pop(alias_name, None)
                        runpy_namespace_delete_aliases.pop(alias_name, None)
                    elif mutator_kind == "delete":
                        runpy_namespace_delete_aliases[alias_name] = owner_name
                        runpy_namespace_update_aliases.pop(alias_name, None)
                        runpy_namespace_setitem_aliases.pop(alias_name, None)
                        runpy_namespace_setdefault_aliases.pop(alias_name, None)
                    else:
                        runpy_namespace_update_aliases[alias_name] = owner_name
                        runpy_namespace_setitem_aliases.pop(alias_name, None)
                        runpy_namespace_setdefault_aliases.pop(alias_name, None)
                        runpy_namespace_delete_aliases.pop(alias_name, None)
                    if (
                        guard_value is None
                        or _statement_uses_uncertain_builtin_helper(
                            line, uncertain_builtin_helper_names | uncertain_canonical_builtin_helper_aliases
                        )
                        or not _python_identifier_names(line).isdisjoint(uncertain_runpy_namespace_names)
                    ):
                        uncertain_runpy_namespace_names.add(binding_name)
                    else:
                        uncertain_runpy_namespace_names.discard(binding_name)
                definite_shadowed_names.discard(binding_name)
                if guard_value is True:
                    fail_closed_dangerous_names.discard(binding_name)
                    forwarded_rule_codes.pop(binding_name, None)
                    typed_rule_source_names.discard(binding_name)
                if binding_name not in relevant_binding_names and _is_inert_scalar_late_binding(code_line):
                    multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                    line_start = line_end
                    continue
                statement_start = (
                    line_start
                    if guard_value is True
                    and any(
                        (
                            header == b"else:"
                            and _constant_late_header_value(candidate, header, header_start, exception_type_aliases)
                            is True
                            for header, header_start in (
                                enclosing_headers
                                if enclosing_headers is not None
                                else _late_binding_enclosing_headers(candidate, line_start, line)
                            )
                        )
                    )
                    else _late_binding_statement_start(candidate, line_start, line, enclosing_headers)
                )
                if statement_start == line_start:
                    statement_start += code_start
                statement = candidate[statement_start:line_end]
                span = (statement_start, line_end)
                if (parenthesis_delta > 0 or has_line_continuation) and not continues_prior_expression:
                    statement, span = _bounded_late_binding_statement(candidate, statement_start, line_end)
                assignment_expression = line[code_start:]
                if (parenthesis_delta > 0 or has_line_continuation) and not continues_prior_expression:
                    assignment_expression, _assignment_span = _bounded_late_binding_statement(
                        candidate, line_start + code_start, line_end
                    )
                nested_state_statement = _is_nested_late_state_statement(candidate, line_start, line, enclosing_headers)
                scoped_binding = _is_nested_late_state_statement(candidate, line_start, line, enclosing_headers)
                referenced_identifiers = _python_identifier_names(statement)
                forwarded_dependency = _simple_forwarded_alias_dependency_name(statement)
                has_evaluated_annotation = (
                    not deferred_annotations and re.match(rb"\s*[A-Za-z_]\w*\s*:", statement) is not None
                )
                is_simple_forwarding_binding = forwarded_dependency is not None and not has_evaluated_annotation
                if update_alias is None:
                    forwarded_namespace_owner = runpy_namespace_update_aliases.get(forwarded_dependency or "")
                    forwarded_namespace_kind = "update"
                    if forwarded_namespace_owner is None:
                        forwarded_namespace_owner = runpy_namespace_setitem_aliases.get(forwarded_dependency or "")
                        forwarded_namespace_kind = "setitem"
                    if forwarded_namespace_owner is None:
                        forwarded_namespace_owner = runpy_namespace_setdefault_aliases.get(forwarded_dependency or "")
                        forwarded_namespace_kind = "setdefault"
                    if forwarded_namespace_owner is None:
                        forwarded_namespace_owner = runpy_namespace_delete_aliases.get(forwarded_dependency or "")
                        forwarded_namespace_kind = "delete"
                    if forwarded_namespace_owner is not None:
                        if forwarded_namespace_kind == "setitem":
                            runpy_namespace_setitem_aliases[binding_name] = forwarded_namespace_owner
                            runpy_namespace_update_aliases.pop(binding_name, None)
                            runpy_namespace_setdefault_aliases.pop(binding_name, None)
                            runpy_namespace_delete_aliases.pop(binding_name, None)
                        elif forwarded_namespace_kind == "setdefault":
                            runpy_namespace_setdefault_aliases[binding_name] = forwarded_namespace_owner
                            runpy_namespace_update_aliases.pop(binding_name, None)
                            runpy_namespace_setitem_aliases.pop(binding_name, None)
                            runpy_namespace_delete_aliases.pop(binding_name, None)
                        elif forwarded_namespace_kind == "delete":
                            runpy_namespace_delete_aliases[binding_name] = forwarded_namespace_owner
                            runpy_namespace_update_aliases.pop(binding_name, None)
                            runpy_namespace_setitem_aliases.pop(binding_name, None)
                            runpy_namespace_setdefault_aliases.pop(binding_name, None)
                        else:
                            runpy_namespace_update_aliases[binding_name] = forwarded_namespace_owner
                            runpy_namespace_setitem_aliases.pop(binding_name, None)
                            runpy_namespace_setdefault_aliases.pop(binding_name, None)
                            runpy_namespace_delete_aliases.pop(binding_name, None)
                        if guard_value is None or forwarded_dependency in uncertain_runpy_namespace_names:
                            uncertain_runpy_namespace_names.add(binding_name)
                        else:
                            uncertain_runpy_namespace_names.discard(binding_name)
                    elif guard_value is None and (
                        binding_name in runpy_namespace_update_aliases
                        or binding_name in runpy_namespace_setitem_aliases
                        or binding_name in runpy_namespace_setdefault_aliases
                        or binding_name in runpy_namespace_delete_aliases
                        or binding_name in runpy_namespace_owner_names
                    ):
                        uncertain_runpy_namespace_names.add(binding_name)
                    else:
                        runpy_namespace_update_aliases.pop(binding_name, None)
                        runpy_namespace_setitem_aliases.pop(binding_name, None)
                        runpy_namespace_setdefault_aliases.pop(binding_name, None)
                        runpy_namespace_delete_aliases.pop(binding_name, None)
                        if guard_value is True:
                            uncertain_runpy_namespace_names.discard(binding_name)
                if binding_name == "dict" and guard_value is None:
                    uncertain_descriptor_names.add("dict")
                descriptor_reference = _simple_late_assignment_value_reference(assignment_expression)
                if not scoped_binding:
                    typed_mapping_owner = (
                        descriptor_reference.removesuffix(".__dict__")
                        if descriptor_reference is not None and descriptor_reference.endswith(".__dict__")
                        else typed_member_mapping_aliases.get(descriptor_reference or "")
                    )
                    if guard_value is True and typed_mapping_owner in retained_alias_names:
                        typed_member_mapping_aliases[binding_name] = typed_mapping_owner
                    else:
                        typed_member_mapping_aliases.pop(binding_name, None)
                    typed_setdefault_owner: str | None = None
                    if descriptor_reference is not None and descriptor_reference.endswith(".__dict__.setdefault"):
                        candidate_owner = descriptor_reference.removesuffix(".__dict__.setdefault")
                        if candidate_owner in retained_alias_names:
                            typed_setdefault_owner = candidate_owner
                    elif descriptor_reference is not None and descriptor_reference.endswith(".setdefault"):
                        typed_setdefault_owner = typed_member_mapping_aliases.get(
                            descriptor_reference.removesuffix(".setdefault")
                        )
                    if typed_setdefault_owner is None:
                        typed_setdefault_owner = typed_member_setdefault_aliases.get(forwarded_dependency or "")
                    if guard_value is True and typed_setdefault_owner in retained_alias_names:
                        typed_member_setdefault_aliases[binding_name] = typed_setdefault_owner
                    else:
                        typed_member_setdefault_aliases.pop(binding_name, None)
                    for mutator_name, mutator_aliases in (
                        ("__setitem__", typed_member_setitem_aliases),
                        ("update", typed_member_update_aliases),
                    ):
                        binding_mutator_owner: str | None = None
                        if descriptor_reference is not None and descriptor_reference.endswith(
                            f".__dict__.{mutator_name}"
                        ):
                            candidate_owner = descriptor_reference.removesuffix(f".__dict__.{mutator_name}")
                            if candidate_owner in retained_alias_names:
                                binding_mutator_owner = candidate_owner
                        elif descriptor_reference is not None and descriptor_reference.endswith(f".{mutator_name}"):
                            binding_mutator_owner = typed_member_mapping_aliases.get(
                                descriptor_reference.removesuffix(f".{mutator_name}")
                            )
                        if binding_mutator_owner is None:
                            binding_mutator_owner = mutator_aliases.get(forwarded_dependency or "")
                        if guard_value is True and binding_mutator_owner in retained_alias_names:
                            mutator_aliases[binding_name] = binding_mutator_owner
                        else:
                            mutator_aliases.pop(binding_name, None)
                    if (
                        guard_value is True
                        and descriptor_reference == "dict.setdefault"
                        and "dict" in builtin_dict_descriptor_aliases
                        and "dict" not in shadowed_descriptor_names | uncertain_descriptor_names
                    ):
                        typed_member_descriptor_setdefault_aliases.add(binding_name)
                    else:
                        typed_member_descriptor_setdefault_aliases.discard(binding_name)
                    binding_delete_owner: str | None = None
                    for delete_name in ("pop", "__delitem__"):
                        if descriptor_reference is not None and descriptor_reference.endswith(
                            f".__dict__.{delete_name}"
                        ):
                            candidate_owner = descriptor_reference.removesuffix(f".__dict__.{delete_name}")
                            if candidate_owner in retained_alias_names:
                                binding_delete_owner = candidate_owner
                        elif descriptor_reference is not None and descriptor_reference.endswith(f".{delete_name}"):
                            binding_delete_owner = typed_member_mapping_aliases.get(
                                descriptor_reference.removesuffix(f".{delete_name}")
                            )
                    if binding_delete_owner is None:
                        binding_delete_owner = typed_member_delete_aliases.get(forwarded_dependency or "")
                    if guard_value is True and binding_delete_owner in retained_alias_names:
                        typed_member_delete_aliases[binding_name] = binding_delete_owner
                    else:
                        typed_member_delete_aliases.pop(binding_name, None)
                    if (
                        guard_value is True
                        and descriptor_reference is not None
                        and descriptor_reference.endswith((".pop", ".__delitem__"))
                        and is_active_builtin_dict_delete_descriptor(descriptor_reference)
                    ):
                        typed_member_descriptor_delete_aliases.add(binding_name)
                    else:
                        typed_member_descriptor_delete_aliases.discard(binding_name)
                    vars_delete_alias = re.match(
                        rb"\s*([A-Za-z_]\w*)\s*=\s*vars\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\.\s*(?:pop|__delitem__)\b",
                        assignment_expression.lstrip(b"\x00\xff"),
                    )
                    if (
                        guard_value is True
                        and vars_delete_alias is not None
                        and "vars" not in shadowed_builtin_helper_names | uncertain_builtin_helper_names
                        and vars_delete_alias.group(2).decode("utf-8") in retained_alias_names
                    ):
                        typed_member_delete_aliases[binding_name] = vars_delete_alias.group(2).decode("utf-8")
                    if (
                        guard_value is True
                        and descriptor_reference is not None
                        and descriptor_reference.endswith((".pop", ".__delitem__"))
                        and is_active_builtin_dict_delete_descriptor(descriptor_reference)
                    ) or (guard_value is True and forwarded_dependency in runpy_descriptor_delete_aliases):
                        runpy_descriptor_delete_aliases.add(binding_name)
                    else:
                        runpy_descriptor_delete_aliases.discard(binding_name)
                canonical_helper_reference = canonical_builtin_helper_aliases.get(descriptor_reference or "")
                canonical_helper_reference_is_uncertain = (
                    descriptor_reference in uncertain_canonical_builtin_helper_aliases
                )
                if descriptor_reference in shadowed_builtin_helper_names | uncertain_builtin_helper_names or (
                    descriptor_reference is not None
                    and "." in descriptor_reference
                    and f"builtins.{canonical_helper_reference}"
                    in shadowed_builtin_helper_names | uncertain_builtin_helper_names
                ):
                    canonical_helper_reference = None
                if binding_name in {"getattr", "vars", "setattr", "delattr"} and not scoped_binding:
                    restored_builtin_helper = (
                        guard_value is True
                        and canonical_helper_reference == binding_name
                        and not canonical_helper_reference_is_uncertain
                    )
                    if restored_builtin_helper:
                        shadowed_builtin_helper_names.discard(binding_name)
                        uncertain_builtin_helper_names.discard(binding_name)
                    elif (
                        guard_value is True
                        and canonical_helper_reference == binding_name
                        and canonical_helper_reference_is_uncertain
                    ):
                        shadowed_builtin_helper_names.discard(binding_name)
                        uncertain_builtin_helper_names.add(binding_name)
                    elif guard_value is None:
                        shadowed_builtin_helper_names.discard(binding_name)
                        uncertain_builtin_helper_names.add(binding_name)
                        if canonical_helper_reference == binding_name:
                            canonical_builtin_helper_aliases[binding_name] = binding_name
                    else:
                        shadowed_builtin_helper_names.add(binding_name)
                        uncertain_builtin_helper_names.discard(binding_name)
                if not scoped_binding and guard_value is True:
                    if canonical_helper_reference is not None:
                        canonical_builtin_helper_aliases[binding_name] = canonical_helper_reference
                        if canonical_helper_reference_is_uncertain:
                            uncertain_canonical_builtin_helper_aliases.add(binding_name)
                        else:
                            uncertain_canonical_builtin_helper_aliases.discard(binding_name)
                        add_late_definition(binding_name, statement, span)
                    else:
                        canonical_builtin_helper_aliases.pop(binding_name, None)
                        uncertain_canonical_builtin_helper_aliases.discard(binding_name)
                elif (
                    not scoped_binding
                    and guard_value is None
                    and _is_exhaustive_noncanonical_helper_late_binding(candidate, line_start, line, binding_name)
                ):
                    canonical_builtin_helper_aliases.pop(binding_name, None)
                    uncertain_canonical_builtin_helper_aliases.discard(binding_name)
                elif not scoped_binding and guard_value is None:
                    if canonical_helper_reference is not None:
                        canonical_builtin_helper_aliases[binding_name] = canonical_helper_reference
                        uncertain_canonical_builtin_helper_aliases.add(binding_name)
                    elif binding_name in canonical_builtin_helper_aliases:
                        uncertain_canonical_builtin_helper_aliases.add(binding_name)
                if guard_value is True:
                    if descriptor_reference in builtins_alias_names:
                        register_builtins_alias(binding_name)
                    else:
                        discard_builtins_alias(binding_name)
                    is_builtin_dict_descriptor = descriptor_reference in builtin_dict_descriptor_aliases or (
                        descriptor_reference is not None
                        and descriptor_reference.removesuffix(".dict") in builtins_alias_names
                        and descriptor_reference.endswith(".dict")
                        and "builtins.dict" not in shadowed_descriptor_names
                    )
                    if is_builtin_dict_descriptor:
                        builtin_dict_descriptor_aliases.add(binding_name)
                    else:
                        builtin_dict_descriptor_aliases.discard(binding_name)
                    if binding_name == "dict":
                        uncertain_descriptor_names.discard("dict")
                        if is_builtin_dict_descriptor:
                            shadowed_descriptor_names.discard("dict")
                        else:
                            shadowed_descriptor_names.add("dict")
                binds_builtins_mapping = _late_assignment_binds_builtins_mapping(
                    assignment_expression,
                    builtins_alias_names,
                    builtin_dict_mapping_aliases,
                    shadowed_builtin_helper_names,
                    canonical_builtin_helper_aliases,
                )
                if not scoped_binding and binds_builtins_mapping:
                    builtin_dict_mapping_aliases.add(binding_name)
                    builtin_mapping_state_spans[binding_name] = span
                    mapping_binding_is_uncertain = (
                        descriptor_reference in uncertain_builtin_dict_mapping_aliases
                        or _statement_uses_uncertain_builtin_helper(
                            assignment_expression, uncertain_canonical_builtin_helper_aliases
                        )
                    )
                    if guard_value is None or mapping_binding_is_uncertain:
                        uncertain_builtin_dict_mapping_aliases.add(binding_name)
                    else:
                        uncertain_builtin_dict_mapping_aliases.discard(binding_name)
                elif not scoped_binding and guard_value is True:
                    builtin_dict_mapping_aliases.discard(binding_name)
                    uncertain_builtin_dict_mapping_aliases.discard(binding_name)
                update_binding_kind = _late_assignment_builtin_update_kind(
                    assignment_expression,
                    builtins_alias_names,
                    builtin_dict_descriptor_aliases,
                    shadowed_descriptor_names | uncertain_descriptor_names,
                    shadowed_builtin_helper_names,
                    builtin_dict_mapping_aliases,
                    canonical_builtin_helper_aliases,
                )
                if (
                    not scoped_binding
                    and not nested_state_statement
                    and (update_binding_kind == "descriptor" or forwarded_dependency in builtin_dict_update_aliases)
                ):
                    builtin_dict_update_aliases.add(binding_name)
                    if (
                        forwarded_dependency in uncertain_builtin_dict_update_aliases
                        or _statement_uses_uncertain_builtin_helper(
                            assignment_expression,
                            uncertain_builtin_helper_names | uncertain_canonical_builtin_helper_aliases,
                        )
                    ):
                        uncertain_builtin_dict_update_aliases.add(binding_name)
                    else:
                        uncertain_builtin_dict_update_aliases.discard(binding_name)
                elif not scoped_binding and guard_value is True:
                    builtin_dict_update_aliases.discard(binding_name)
                    uncertain_builtin_dict_update_aliases.discard(binding_name)
                elif (
                    not scoped_binding
                    and not nested_state_statement
                    and guard_value is None
                    and binding_name in builtin_dict_update_aliases
                ):
                    uncertain_builtin_dict_update_aliases.add(binding_name)
                if (
                    not scoped_binding
                    and not nested_state_statement
                    and (
                        update_binding_kind == "mapping" or forwarded_dependency in builtin_dict_mapping_update_aliases
                    )
                ):
                    builtin_dict_mapping_update_aliases.add(binding_name)
                    builtin_mapping_state_spans[binding_name] = span
                    if (
                        guard_value is None
                        or forwarded_dependency in uncertain_builtin_dict_mapping_update_aliases
                        or not referenced_identifiers.isdisjoint(uncertain_builtin_dict_mapping_aliases)
                    ):
                        uncertain_builtin_dict_mapping_update_aliases.add(binding_name)
                    else:
                        uncertain_builtin_dict_mapping_update_aliases.discard(binding_name)
                elif not scoped_binding and guard_value is True:
                    builtin_dict_mapping_update_aliases.discard(binding_name)
                    uncertain_builtin_dict_mapping_update_aliases.discard(binding_name)
                elif not scoped_binding and guard_value is None and binding_name in builtin_dict_mapping_update_aliases:
                    uncertain_builtin_dict_mapping_update_aliases.add(binding_name)
                if (
                    not scoped_binding
                    and not nested_state_statement
                    and (
                        update_binding_kind == "descriptor_setitem"
                        or forwarded_dependency in builtin_dict_descriptor_setitem_aliases
                    )
                ):
                    builtin_dict_descriptor_setitem_aliases.add(binding_name)
                    if (
                        forwarded_dependency in uncertain_builtin_dict_descriptor_setitem_aliases
                        or _statement_uses_uncertain_builtin_helper(
                            assignment_expression,
                            uncertain_builtin_helper_names | uncertain_canonical_builtin_helper_aliases,
                        )
                    ):
                        uncertain_builtin_dict_descriptor_setitem_aliases.add(binding_name)
                    else:
                        uncertain_builtin_dict_descriptor_setitem_aliases.discard(binding_name)
                elif not scoped_binding and guard_value is True:
                    builtin_dict_descriptor_setitem_aliases.discard(binding_name)
                    uncertain_builtin_dict_descriptor_setitem_aliases.discard(binding_name)
                elif (
                    not scoped_binding
                    and not nested_state_statement
                    and guard_value is None
                    and binding_name in builtin_dict_descriptor_setitem_aliases
                ):
                    uncertain_builtin_dict_descriptor_setitem_aliases.add(binding_name)
                if (
                    not scoped_binding
                    and not nested_state_statement
                    and (
                        update_binding_kind == "descriptor_setdefault"
                        or forwarded_dependency in builtin_dict_descriptor_setdefault_aliases
                    )
                ):
                    builtin_dict_descriptor_setdefault_aliases.add(binding_name)
                    if (
                        forwarded_dependency in uncertain_builtin_dict_descriptor_setdefault_aliases
                        or _statement_uses_uncertain_builtin_helper(
                            assignment_expression,
                            uncertain_builtin_helper_names | uncertain_canonical_builtin_helper_aliases,
                        )
                    ):
                        uncertain_builtin_dict_descriptor_setdefault_aliases.add(binding_name)
                    else:
                        uncertain_builtin_dict_descriptor_setdefault_aliases.discard(binding_name)
                elif not scoped_binding and guard_value is True:
                    builtin_dict_descriptor_setdefault_aliases.discard(binding_name)
                    uncertain_builtin_dict_descriptor_setdefault_aliases.discard(binding_name)
                elif (
                    not scoped_binding
                    and not nested_state_statement
                    and guard_value is None
                    and binding_name in builtin_dict_descriptor_setdefault_aliases
                ):
                    uncertain_builtin_dict_descriptor_setdefault_aliases.add(binding_name)
                if (
                    not scoped_binding
                    and not nested_state_statement
                    and (
                        update_binding_kind == "mapping_setitem"
                        or forwarded_dependency in builtin_dict_mapping_setitem_aliases
                    )
                ):
                    builtin_dict_mapping_setitem_aliases.add(binding_name)
                    builtin_mapping_state_spans[binding_name] = span
                    if (
                        guard_value is None
                        or forwarded_dependency in uncertain_builtin_dict_mapping_setitem_aliases
                        or not referenced_identifiers.isdisjoint(uncertain_builtin_dict_mapping_aliases)
                    ):
                        uncertain_builtin_dict_mapping_setitem_aliases.add(binding_name)
                    else:
                        uncertain_builtin_dict_mapping_setitem_aliases.discard(binding_name)
                elif not scoped_binding and guard_value is True:
                    builtin_dict_mapping_setitem_aliases.discard(binding_name)
                    uncertain_builtin_dict_mapping_setitem_aliases.discard(binding_name)
                elif (
                    not scoped_binding and guard_value is None and binding_name in builtin_dict_mapping_setitem_aliases
                ):
                    uncertain_builtin_dict_mapping_setitem_aliases.add(binding_name)
                if (
                    not scoped_binding
                    and guard_value is True
                    and binding_name
                    not in (
                        builtin_dict_mapping_aliases
                        | builtin_dict_mapping_update_aliases
                        | builtin_dict_mapping_setitem_aliases
                    )
                ):
                    builtin_mapping_state_spans.pop(binding_name, None)
                if forwarded_dependency in runpy_namespace_owner_names:
                    forwarded_assignment = _simple_forwarded_alias_assignment(statement)
                    if forwarded_assignment is not None and b"." not in forwarded_assignment[2]:
                        runpy_namespace_owner_names.add(binding_name)
                        if guard_value is None or forwarded_dependency in uncertain_runpy_namespace_names:
                            uncertain_runpy_namespace_names.add(binding_name)
                        else:
                            uncertain_runpy_namespace_names.discard(binding_name)
                elif guard_value is None and binding_name in runpy_namespace_owner_names:
                    uncertain_runpy_namespace_names.add(binding_name)
                alias_dependencies = (
                    {forwarded_dependency}
                    if forwarded_dependency is not None
                    else _alias_binding_dependency_names(statement) or _alias_binding_dependency_names(line)
                )
                if update_alias is not None:
                    alias_dependencies.add(update_alias[1])
                    alias_dependencies.update(
                        referenced_identifiers.intersection(
                            set(runpy_namespace_update_aliases)
                            | set(runpy_namespace_setitem_aliases)
                            | set(runpy_namespace_setdefault_aliases)
                        )
                    )
                    alias_dependencies.update(
                        _canonical_builtin_helper_aliases_in(
                            referenced_identifiers,
                            canonical_builtin_helper_aliases,
                            {"vars"},
                        )
                    )
                if descriptor_reference is not None:
                    typed_state_spans, _typed_state_overflowed = typed_member_state_before(
                        descriptor_reference, span[0]
                    )
                    if _typed_state_overflowed:
                        fail_closed_dangerous_names.add(binding_name)
                        relevant_binding_names.add(binding_name)
                        forwarded_rule_codes[binding_name] = typed_reference_rule_codes(descriptor_reference)
                    elif typed_state_spans:
                        typed_binding_state_spans[span] = [typed_state_spans[-1]]
                        if (
                            guard_value is True
                            and (
                                descriptor_reference,
                                typed_state_spans[-1],
                            )
                            in typed_safe_member_write_spans
                        ):
                            definite_shadowed_names.add(binding_name)
                            pending_shadow_spans[binding_name] = typed_state_spans[-1]
                            forwarded_state_sizes.pop(binding_name, None)
                            forwarded_safe_names.add(binding_name)
                        elif (descriptor_reference, typed_state_spans[-1]) in typed_fail_closed_member_write_spans:
                            fail_closed_dangerous_names.add(binding_name)
                            relevant_binding_names.add(binding_name)
                            forwarded_rule_codes[binding_name] = typed_reference_rule_codes(descriptor_reference)
                    elif descriptor_reference.partition(".")[0] in retained_alias_names and (
                        reference_rule_codes := typed_reference_rule_codes(descriptor_reference)
                    ):
                        fail_closed_dangerous_names.add(binding_name)
                        relevant_binding_names.add(binding_name)
                        forwarded_rule_codes[binding_name] = reference_rule_codes
                        forwarded_state_sizes[binding_name] = span[1] - span[0]
                if (
                    (
                        is_truthy_builtin_reference(descriptor_reference)
                        or forwarded_dependency in truthy_builtin_capture_names
                    )
                    and binding_name not in relevant_binding_names
                    and binding_name not in fail_closed_dangerous_names
                    and not intersects_relevant_or_fail_closed(alias_dependencies)
                ):
                    truthy_builtin_capture_names.add(binding_name)
                    alias_dependency_names_cache[span] = alias_dependencies
                    add_late_definition(binding_name, statement, span)
                elif guard_value is True:
                    truthy_builtin_capture_names.discard(binding_name)
                has_typed_rule_marker = b"." in statement and any(
                    marker in statement for marker in _TYPED_PROOF_BINDING_MARKERS
                )
                if has_typed_rule_marker and intersects_relevant_or_fail_closed(alias_dependencies):
                    typed_rule_source_names.add(binding_name)
                if (
                    forwarded_dependency is not None
                    and (
                        forwarded_dependency in forwarded_rule_codes
                        or forwarded_dependency in typed_rule_source_names
                        or (
                            forwarded_dependency in retained_alias_names
                            and (has_typed_rule_marker or b"." not in statement)
                        )
                    )
                    and intersects_relevant_or_fail_closed(alias_dependencies)
                ):
                    bind_forwarded_rule_codes(binding_name, statement, forwarded_dependency, span[0])
                if (
                    binding_name in builtin_dict_update_aliases
                    or binding_name in builtin_dict_descriptor_setitem_aliases
                    or binding_name in builtin_dict_descriptor_setdefault_aliases
                    or binding_name in runpy_namespace_update_aliases
                    or binding_name in runpy_namespace_setitem_aliases
                    or binding_name in runpy_namespace_setdefault_aliases
                    or binding_name in runpy_namespace_delete_aliases
                ):
                    alias_dependency_names_cache[span] = alias_dependencies
                    add_late_definition(binding_name, statement, span)
                if (
                    guard_value is None
                    and binding_name in relevant_binding_names
                    and alias_dependencies.isdisjoint(relevant_binding_names)
                    and not has_evaluated_annotation
                ):
                    if _is_exhaustive_safe_late_binding(candidate, line_start, line, binding_name):
                        definite_shadowed_names.add(binding_name)
                        fail_closed_dangerous_names.discard(binding_name)
                        forwarded_state_sizes.pop(binding_name, None)
                        forwarded_safe_names.add(binding_name)
                    multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                    line_start = line_end
                    continue
                if (
                    forwarded_dependency is None
                    and intersects_relevant_or_fail_closed(alias_dependencies)
                    and _assignment_may_bind_priority_alias(
                        statement,
                        relevant_binding_names | fail_closed_dangerous_names,
                        shadowed_truthy_builtin_names,
                    )
                ):
                    conditional_state_size = (span[1] - span[0]) + sum(
                        state_end - state_start for state_start, state_end in truthy_builtin_state_spans
                    )
                    if conditional_state_size > _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
                        fail_closed_dangerous_names.add(binding_name)
                        relevant_binding_names.add(binding_name)
                        forwarded_state_sizes[binding_name] = conditional_state_size
                        forwarded_safe_names.discard(binding_name)
                    else:
                        alias_dependency_names_cache[span] = alias_dependencies
                        add_late_definition(binding_name, statement, span)
                        relevant_binding_names.add(binding_name)
                        forwarded_state_sizes[binding_name] = conditional_state_size
                        forwarded_safe_names.discard(binding_name)
                    if not same_line_priority_endpoint:
                        multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                        line_start = line_end
                        continue
                if (
                    (guard_value is None or statement[:1].isspace())
                    and not has_evaluated_annotation
                    and intersects_relevant_or_fail_closed(alias_dependencies)
                ):
                    fail_closed_dangerous_names.add(binding_name)
                    relevant_binding_names.add(binding_name)
                    forwarded_state_sizes[binding_name] = _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES + 1
                    forwarded_safe_names.discard(binding_name)
                    if not same_line_priority_endpoint:
                        multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                        line_start = line_end
                        continue
                if forwarded_dependency is not None:
                    if forwarded_dependency in fail_closed_dangerous_names:
                        fail_closed_dangerous_names.add(binding_name)
                        relevant_binding_names.add(binding_name)
                        forwarded_state_sizes[binding_name] = _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES + 1
                        forwarded_safe_names.discard(binding_name)
                        if not has_evaluated_annotation and not same_line_priority_endpoint:
                            multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                            line_start = line_end
                            continue
                    source_size = forwarded_state_sizes.get(forwarded_dependency)
                    if source_size is not None:
                        forwarded_size = source_size + span[1] - span[0]
                        if forwarded_size > _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
                            fail_closed_dangerous_names.add(binding_name)
                            relevant_binding_names.add(binding_name)
                            forwarded_state_sizes[binding_name] = forwarded_size
                            forwarded_safe_names.discard(binding_name)
                            if not has_evaluated_annotation and not same_line_priority_endpoint:
                                multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                                line_start = line_end
                                continue
                        forwarded_state_sizes[binding_name] = forwarded_size
                        forwarded_safe_names.discard(binding_name)
                    elif (
                        forwarded_dependency in forwarded_safe_names
                        or forwarded_dependency not in relevant_binding_names
                    ):
                        forwarded_state_sizes.pop(binding_name, None)
                        forwarded_safe_names.add(binding_name)
                        if (
                            not has_evaluated_annotation
                            and binding_name not in retained_alias_names
                            and binding_name not in late_definitions
                            and not same_line_priority_endpoint
                        ):
                            relevant_binding_names.discard(binding_name)
                            multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                            line_start = line_end
                            continue
                elif not alias_dependencies:
                    forwarded_state_sizes.pop(binding_name, None)
                    forwarded_safe_names.add(binding_name)
                    if (
                        binding_name not in retained_alias_names
                        and binding_name not in late_definitions
                        and not same_line_priority_endpoint
                    ):
                        relevant_binding_names.discard(binding_name)
                        multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                        line_start = line_end
                        continue
                if (
                    binding_name in relevant_binding_names
                    or forwarded_dependency in relevant_binding_names
                    or not referenced_identifiers.isdisjoint(relevant_binding_names)
                ):
                    alias_dependency_names_cache[span] = alias_dependencies
                    add_late_definition(binding_name, statement, span)
                    relevant_binding_names.add(binding_name)
            elif (
                re.match(rb"\s*(?:import|from)\b", code_line) is not None
                or re.search(rb"\bfrom\s+builtins\s+import\b", code_line) is not None
            ):
                import_statement = line
                import_span = (line_start, line_end)
                if (parenthesis_delta > 0 or has_line_continuation) and not continues_prior_expression:
                    import_statement, import_span = _bounded_late_binding_statement(candidate, line_start, line_end)
                import_is_scoped = _is_nested_late_state_statement(candidate, line_start, line, enclosing_headers)
                canonical_import_statement = (
                    import_statement.lstrip() if late_guard_value is True and not import_is_scoped else import_statement
                )
                import_code_line = _python_structural_line_bytes(canonical_import_statement.lstrip(b"\x00\xff"))
                builtins_import = re.match(rb"\s*import\s+builtins(?:\s+as\s+([A-Za-z_]\w*))?", import_code_line)
                if builtins_import is not None and late_guard_value is True and not import_is_scoped:
                    register_builtins_alias((builtins_import.group(1) or b"builtins").decode("utf-8"))
                    late_builtins_import_spans.append(import_span)
                builtins_dict_import_aliases = _builtins_dict_import_alias_names(canonical_import_statement)
                if (
                    late_guard_value is True
                    and not import_is_scoped
                    and builtins_dict_import_aliases
                    and "builtins.dict" not in shadowed_descriptor_names | uncertain_descriptor_names
                ):
                    builtin_dict_descriptor_aliases.update(builtins_dict_import_aliases)
                if late_guard_value is True and not import_is_scoped:
                    helper_import_bindings = _builtins_helper_import_alias_bindings(canonical_import_statement)
                    for alias_name, helper_name in helper_import_bindings.items():
                        canonical_builtin_helper_aliases[alias_name] = helper_name
                        uncertain_canonical_builtin_helper_aliases.discard(alias_name)
                        shadowed_builtin_helper_names.discard(alias_name)
                        uncertain_builtin_helper_names.discard(alias_name)
                    if helper_import_bindings:
                        late_builtins_import_spans.append(import_span)
                for name in _statement_defined_names(canonical_import_statement):
                    if name == "dict":
                        shadowed_descriptor_names.add("dict")
                    definite_shadowed_names.discard(name)
                    fail_closed_dangerous_names.discard(name)
                    forwarded_state_sizes.pop(name, None)
                    forwarded_safe_names.discard(name)
                    add_late_definition(name, canonical_import_statement, import_span)
            else:
                descriptor_statement = line
                if (parenthesis_delta > 0 or has_line_continuation) and not continues_prior_expression:
                    descriptor_statement, _descriptor_span = _bounded_late_binding_statement(
                        candidate, line_start, line_end
                    )
                descriptor_code_line = _python_structural_line_bytes(descriptor_statement.lstrip(b"\x00\xff"))
                calls_saved_descriptor_mutator = not _python_identifier_names(descriptor_code_line).isdisjoint(
                    builtin_dict_mapping_update_aliases
                    | builtin_dict_mapping_setitem_aliases
                    | builtin_dict_descriptor_setitem_aliases
                )
                if (
                    (
                        b"dict" in descriptor_code_line
                        and (b"=" in descriptor_code_line or b"update" in descriptor_code_line)
                    )
                    or b"__setitem__" in descriptor_code_line
                    or calls_saved_descriptor_mutator
                ):
                    descriptor_write = _builtin_dict_attribute_write_state(
                        descriptor_statement,
                        builtins_alias_names,
                        builtin_dict_descriptor_aliases,
                        shadowed_descriptor_names,
                        builtin_dict_mapping_aliases,
                        uncertain_builtin_dict_mapping_aliases,
                        builtin_dict_mapping_update_aliases,
                        uncertain_builtin_dict_mapping_update_aliases,
                        builtin_dict_mapping_setitem_aliases,
                        uncertain_builtin_dict_mapping_setitem_aliases,
                        builtin_dict_descriptor_setitem_aliases,
                        shadowed_builtin_helper_names,
                        canonical_builtin_helper_aliases,
                        uncertain_canonical_builtin_helper_aliases,
                    )
                    if descriptor_write is not None and not _is_nested_late_state_statement(
                        candidate, line_start, line, enclosing_headers
                    ):
                        descriptor_guard = _constant_late_binding_guard_value(
                            candidate, line_start, line, enclosing_headers, exception_type_aliases
                        )
                        potentially_conditional_mapping_write = not _python_identifier_names(
                            descriptor_statement
                        ).isdisjoint(
                            uncertain_builtin_dict_mapping_aliases | uncertain_builtin_dict_mapping_update_aliases
                        )
                        descriptor_restores_builtin, uncertain_descriptor_write = descriptor_write
                        if (
                            descriptor_guard is None
                            or potentially_conditional_mapping_write
                            or uncertain_descriptor_write
                        ):
                            uncertain_descriptor_names.add("builtins.dict")
                            shadowed_descriptor_names.discard("builtins.dict")
                        elif descriptor_guard is True:
                            uncertain_descriptor_names.discard("builtins.dict")
                            if descriptor_restores_builtin:
                                shadowed_descriptor_names.discard("builtins.dict")
                            else:
                                shadowed_descriptor_names.add("builtins.dict")
                helper_write = _builtin_helper_attribute_write_state(
                    descriptor_statement,
                    builtins_alias_names,
                    builtin_dict_mapping_aliases,
                    uncertain_builtin_dict_mapping_aliases,
                    builtin_dict_mapping_update_aliases,
                    uncertain_builtin_dict_mapping_update_aliases,
                    builtin_dict_mapping_setitem_aliases,
                    uncertain_builtin_dict_mapping_setitem_aliases,
                    builtin_dict_descriptor_aliases,
                    shadowed_descriptor_names | uncertain_descriptor_names,
                    shadowed_builtin_helper_names,
                    uncertain_builtin_helper_names,
                    canonical_builtin_helper_aliases,
                    uncertain_canonical_builtin_helper_aliases,
                )
                if helper_write is not None and not _is_nested_late_state_statement(
                    candidate, line_start, line, enclosing_headers
                ):
                    helper_name, restores_helper, uncertain_helper_write = helper_write
                    helper_guard = _constant_late_binding_guard_value(
                        candidate, line_start, line, enclosing_headers, exception_type_aliases
                    )
                    affected_helper_names = {helper_name, f"builtins.{helper_name}"}
                    if helper_guard is None or uncertain_helper_write:
                        shadowed_builtin_helper_names.difference_update(affected_helper_names)
                        uncertain_builtin_helper_names.update(affected_helper_names)
                        if restores_helper:
                            for affected_helper_name in affected_helper_names:
                                canonical_builtin_helper_aliases[affected_helper_name] = helper_name
                                uncertain_canonical_builtin_helper_aliases.add(affected_helper_name)
                        else:
                            uncertain_canonical_builtin_helper_aliases.update(
                                affected_helper_names.intersection(canonical_builtin_helper_aliases)
                            )
                    elif helper_guard is True:
                        if restores_helper:
                            uncertain_builtin_helper_names.difference_update(affected_helper_names)
                            shadowed_builtin_helper_names.difference_update(affected_helper_names)
                            for affected_helper_name in affected_helper_names:
                                canonical_builtin_helper_aliases[affected_helper_name] = helper_name
                                uncertain_canonical_builtin_helper_aliases.discard(affected_helper_name)
                        else:
                            uncertain_builtin_helper_names.difference_update(affected_helper_names)
                            shadowed_builtin_helper_names.update(affected_helper_names)
                            for affected_helper_name in affected_helper_names:
                                canonical_builtin_helper_aliases.pop(affected_helper_name, None)
                                uncertain_canonical_builtin_helper_aliases.discard(affected_helper_name)
                helper_delete = _builtin_helper_delete_state(descriptor_statement, builtins_alias_names)
                if helper_delete is not None and not _is_nested_late_state_statement(
                    candidate, line_start, line, enclosing_headers
                ):
                    helper_name, restores_helper = helper_delete
                    helper_guard = _constant_late_binding_guard_value(
                        candidate, line_start, line, enclosing_headers, exception_type_aliases
                    )
                    if helper_guard is None:
                        shadowed_builtin_helper_names.discard(helper_name)
                        uncertain_builtin_helper_names.add(helper_name)
                    elif helper_guard is True:
                        uncertain_builtin_helper_names.discard(helper_name)
                        if restores_helper and f"builtins.{helper_name}" not in shadowed_builtin_helper_names:
                            shadowed_builtin_helper_names.discard(helper_name)
                            canonical_builtin_helper_aliases[helper_name] = helper_name
                            uncertain_canonical_builtin_helper_aliases.discard(helper_name)
                        else:
                            shadowed_builtin_helper_names.add(helper_name)
                            canonical_builtin_helper_aliases.pop(helper_name, None)
                            uncertain_canonical_builtin_helper_aliases.discard(helper_name)
                late_shadow_name = _definite_late_shadow_name(line, code_line)
                if late_shadow_name is not None:
                    definite_shadowed_names.add(late_shadow_name)
                    pending_shadow_spans[late_shadow_name] = (
                        line_start,
                        min(
                            _priority_alias_shadow_segment_end(candidate, line, line_end),
                            line_start + _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES,
                        ),
                    )
                    fail_closed_dangerous_names.discard(late_shadow_name)
                    forwarded_rule_codes.pop(late_shadow_name, None)
                    forwarded_state_sizes.pop(late_shadow_name, None)
                    forwarded_safe_names.discard(late_shadow_name)
                    uncertain_shadowed_names.discard(late_shadow_name)
                    relevant_binding_names.discard(late_shadow_name)
        member_statement = line
        member_statement_span = (line_start, line_end)
        if (parenthesis_delta > 0 or has_line_continuation) and not continues_prior_expression:
            member_statement, member_statement_span = _bounded_late_binding_statement(candidate, line_start, line_end)
        member_code_line = _python_structural_line_bytes(member_statement.lstrip(b"\x00\xff"))
        could_update_runpy_member = not is_simple_forwarding_binding and (
            b"run" in member_statement
            or b"__dict__" in member_statement
            or b"vars" in member_statement
            or not _python_identifier_names(member_code_line).isdisjoint(runpy_namespace_update_aliases)
            or not _python_identifier_names(member_code_line).isdisjoint(runpy_namespace_setitem_aliases)
            or not _python_identifier_names(member_code_line).isdisjoint(runpy_namespace_setdefault_aliases)
            or not _python_identifier_names(member_code_line).isdisjoint(runpy_namespace_delete_aliases)
            or not _python_identifier_names(member_code_line).isdisjoint(builtin_dict_update_aliases)
            or not _python_identifier_names(member_code_line).isdisjoint(builtin_dict_descriptor_setitem_aliases)
            or not _python_identifier_names(member_code_line).isdisjoint(builtin_dict_descriptor_setdefault_aliases)
        )
        member_update = (
            _runpy_priority_member_update_key(
                member_statement,
                member_code_line,
                frozenset(name.encode("utf-8") for name in relevant_binding_names),
                runpy_namespace_update_aliases,
                runpy_namespace_setitem_aliases,
                runpy_namespace_setdefault_aliases,
                shadowed_descriptor_names,
                builtin_dict_update_aliases,
                builtin_dict_descriptor_setitem_aliases,
                builtin_dict_descriptor_setdefault_aliases,
                builtins_alias_names,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            )
            if line_end > search_start and could_update_runpy_member
            else None
        )
        deleted_runpy_member_key = (
            _runpy_priority_deleted_member_key(
                member_statement,
                frozenset(name.encode("utf-8") for name in relevant_binding_names),
                runpy_namespace_update_aliases,
                runpy_namespace_delete_aliases,
                runpy_descriptor_delete_aliases,
                builtin_dict_descriptor_aliases,
                builtins_alias_names,
                shadowed_descriptor_names,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            )
            if line_end > search_start and could_update_runpy_member
            else None
        )
        member_identifiers = _python_identifier_names(member_statement)
        uses_runpy_setdefault = (
            b"setdefault" in member_statement
            or not member_identifiers.isdisjoint(runpy_namespace_setdefault_aliases)
            or not member_identifiers.isdisjoint(builtin_dict_descriptor_setdefault_aliases)
        )
        ignored_runpy_setdefault = False
        if (
            member_update is not None
            and uses_runpy_setdefault
            and member_update[0]
            not in definitely_deleted_runpy_members
            | ({deleted_runpy_member_key} if deleted_runpy_member_key is not None else set())
        ):
            member_update = None
            ignored_runpy_setdefault = True
        if (
            member_update is None
            and deleted_runpy_member_key is not None
            and _constant_late_binding_guard_value(
                candidate, line_start, line, enclosing_headers, exception_type_aliases
            )
            is True
            and not _is_nested_late_state_statement(candidate, line_start, line, enclosing_headers)
        ):
            definitely_deleted_runpy_members.add(deleted_runpy_member_key)
            runpy_member_state_spans[deleted_runpy_member_key] = [member_statement_span]
            fail_closed_runpy_members.discard(deleted_runpy_member_key)
        if member_update is not None and (
            _constant_late_binding_guard_value(candidate, line_start, line, enclosing_headers, exception_type_aliases)
            is False
            or _is_nested_late_state_statement(candidate, line_start, line, enclosing_headers)
        ):
            member_update = None
        if member_update is not None:
            member_key, owner_name = member_update
            prior_member_is_proven_safe = (
                member_key in runpy_member_state_spans and member_key not in fail_closed_runpy_members
            )
            member_start = _late_binding_statement_start(
                candidate, line_start, line, enclosing_headers, skip_class_header=True
            )
            if member_start == line_start:
                member_code_start = 0
                while member_code_start < len(line) and not 0x20 <= line[member_code_start] < 0x7F:
                    member_code_start += 1
                member_start += member_code_start
            member_span = (
                member_start,
                min(member_statement_span[1], member_start + _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES),
            )
            member_dependencies = _runpy_priority_member_update_dependency_names(
                candidate[member_span[0] : member_span[1]],
                member_key,
                runpy_namespace_update_aliases,
                runpy_namespace_setitem_aliases,
                runpy_namespace_setdefault_aliases,
                builtin_dict_update_aliases,
                builtin_dict_descriptor_setitem_aliases,
                builtin_dict_descriptor_setdefault_aliases,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            )
            member_dependencies.add(owner_name)
            dependent_spans, reaches_retained_alias, overflowed = retained_state_spans(
                member_dependencies, member_start
            )
            mutator_alias_names = (
                set(runpy_namespace_update_aliases)
                | set(runpy_namespace_setitem_aliases)
                | set(runpy_namespace_setdefault_aliases)
                | set(runpy_namespace_delete_aliases)
                | builtin_dict_update_aliases
                | builtin_dict_descriptor_setitem_aliases
                | builtin_dict_descriptor_setdefault_aliases
            )
            value_dependencies = member_dependencies - {owner_name, "print"} - mutator_alias_names
            _value_spans, value_reaches_retained_alias, _value_overflowed = retained_state_spans(
                value_dependencies, member_start
            )
            writes_tracked_dangerous_value = not value_dependencies.isdisjoint(
                (relevant_binding_names | fail_closed_dangerous_names) - definite_shadowed_names
            )
            uses_state_setter = (
                b"__setitem__" in member_statement
                or b"|=" in member_statement
                or not member_identifiers.isdisjoint(
                    set(runpy_namespace_setitem_aliases)
                    | builtin_dict_descriptor_setitem_aliases
                    | set(runpy_namespace_setdefault_aliases)
                    | builtin_dict_descriptor_setdefault_aliases
                )
                or bool(
                    _canonical_builtin_helper_aliases_in(
                        member_identifiers,
                        canonical_builtin_helper_aliases,
                        {"setattr"},
                    )
                )
            )
            unresolved_setter_value = uses_state_setter and bool(value_dependencies)
            class_header_spans = [
                (header_start, candidate.find(b"\n", header_start) + 1)
                for header, header_start in enclosing_headers
                if re.match(rb"\s*class\b", header) is not None
            ]
            member_builtins_import_spans = late_builtins_import_spans if b"builtins" in member_statement else []
            prior_setdefault_state = runpy_member_state_spans.get(member_key, []) if uses_runpy_setdefault else []
            runpy_member_state_spans[member_key] = [
                *prior_setdefault_state,
                *member_builtins_import_spans,
                *dependent_spans,
                *class_header_spans,
                member_span,
            ]
            unresolved_dependencies = member_dependencies - {owner_name, "print"}
            uncertain_descriptor_update = _runpy_priority_descriptor_update_name(
                member_statement,
                builtins_alias_names,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            ) in uncertain_descriptor_names or not _python_identifier_names(member_statement).isdisjoint(
                uncertain_builtin_dict_update_aliases
                | uncertain_builtin_dict_descriptor_setitem_aliases
                | uncertain_builtin_dict_descriptor_setdefault_aliases
            )
            uncertain_helper_update = _statement_uses_uncertain_builtin_helper(
                member_statement, uncertain_builtin_helper_names | uncertain_canonical_builtin_helper_aliases
            )
            ambiguous_descriptor_update = (uncertain_descriptor_update or uncertain_helper_update) and (
                not prior_member_is_proven_safe or bool(unresolved_dependencies)
            )
            unresolved_member_update = bool(unresolved_dependencies) and (
                overflowed or (not dependent_spans and not reaches_retained_alias)
            )
            if (
                ambiguous_descriptor_update
                or unresolved_member_update
                or value_reaches_retained_alias
                or writes_tracked_dangerous_value
                or unresolved_setter_value
                or owner_name in uncertain_runpy_namespace_names
                or not _python_identifier_names(member_statement).isdisjoint(uncertain_runpy_namespace_names)
            ):
                fail_closed_runpy_members.add(member_key)
            else:
                fail_closed_runpy_members.discard(member_key)
            if deleted_runpy_member_key == member_key:
                definitely_deleted_runpy_members.add(member_key)
            else:
                definitely_deleted_runpy_members.discard(member_key)
        if member_update is not None or ignored_runpy_setdefault or deleted_runpy_member_key is not None:
            tracked_member_names = {f"runpy.{name}" for name in _RUNPY_PRIORITY_MEMBER_NAMES}
            has_member_endpoint = _line_calls_fail_closed_runpy_member(member_code_line, aliases, tracked_member_names)
            has_getattr_endpoint = (
                _priority_getattr_alias_member(
                    member_statement,
                    aliases | frozenset(name.encode("utf-8") for name in relevant_binding_names),
                    shadowed_builtin_helper_names,
                    canonical_builtin_helper_aliases,
                )
                is not None
            )
            if not has_member_endpoint and not has_getattr_endpoint:
                multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                line_start = line_end
                continue
        has_priority_reference_syntax = not is_simple_forwarding_binding and any(
            token in code_line for token in (b"(", b".", b"[")
        )
        priority_aliases = (
            frozenset(name.encode("utf-8") for name in relevant_binding_names)
            if has_priority_reference_syntax
            else frozenset()
        )
        tracked_priority_aliases = aliases | priority_aliases
        has_canonical_namespace_helper_use = has_priority_reference_syntax and bool(
            _canonical_builtin_helper_aliases_in(
                _python_identifier_names(line),
                canonical_builtin_helper_aliases,
                {"getattr", "vars"},
                excluded_aliases=shadowed_builtin_helper_names,
            )
        )
        getattr_member = (
            _priority_getattr_alias_member(
                line,
                tracked_priority_aliases,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            )
            if has_priority_reference_syntax
            and (
                b"getattr" in line
                or b"__getattribute__" in line
                or b"vars" in line
                or has_canonical_namespace_helper_use
            )
            else None
        )
        is_getattr_priority_call = getattr_member is not None
        is_parsed_priority_call = has_priority_reference_syntax and _fragment_has_continued_priority_alias_call(
            line, tracked_priority_aliases
        )
        is_continued_call_prefix = continued_expression_start == line_start and (
            continued_parenthesis_depth > 0 or has_line_continuation
        )
        if (
            line_end > search_start
            and has_priority_reference_syntax
            and (_line_uses_priority_alias(code_line, tracked_priority_aliases) or is_getattr_priority_call)
        ):
            prior_usage_count = len(usage_lines)
            usage_span = (line_start, min(line_end, line_start + _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES))
            if (
                is_parsed_priority_call
                or _line_calls_priority_alias(code_line, tracked_priority_aliases)
                or is_getattr_priority_call
            ) and not is_continued_call_prefix:
                root_names = _callable_root_names(code_line)
                if getattr_member is not None:
                    root_names.add(getattr_member[2])
                namespace_update_names = (
                    set(runpy_namespace_update_aliases)
                    | set(runpy_namespace_setitem_aliases)
                    | set(runpy_namespace_setdefault_aliases)
                    | set(runpy_namespace_delete_aliases)
                    | runpy_descriptor_delete_aliases
                    | set(typed_member_setdefault_aliases)
                    | set(typed_member_setitem_aliases)
                    | set(typed_member_update_aliases)
                    | typed_member_descriptor_setdefault_aliases
                    | set(typed_member_delete_aliases)
                    | typed_member_descriptor_delete_aliases
                    | builtin_dict_update_aliases
                    | builtin_dict_descriptor_setitem_aliases
                    | builtin_dict_descriptor_setdefault_aliases
                )
                if not root_names and not _python_identifier_names(code_line).isdisjoint(namespace_update_names):
                    root_names = _callable_root_names(member_statement.lstrip(b"\x00\xff"))
                if root_names and root_names.issubset(namespace_update_names):
                    multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                    line_start = line_end
                    continue
                if not root_names.isdisjoint(definite_shadowed_names):
                    usage_lines.extend(
                        pending_shadow_spans[root_name]
                        for root_name in sorted(root_names & definite_shadowed_names)
                        if root_name in pending_shadow_spans
                    )
                    usage_lines.append(usage_span)
                    del usage_lines[:prior_usage_count]
                    multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                    line_start = line_end
                    continue
                if not root_names.isdisjoint(fail_closed_dangerous_names):
                    usage_lines.append(usage_span)
                    return usage_lines, proof_rule_codes(root_names, conservative=True)
                state_spans, reaches_retained_alias, overflowed = retained_state_spans(root_names, line_start)
                if _line_calls_fail_closed_runpy_member(code_line, aliases, fail_closed_runpy_members):
                    usage_lines.append(usage_span)
                    return usage_lines, frozenset({"S108"})
                if overflowed and not reaches_retained_alias:
                    multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                    line_start = line_end
                    continue
                usage_lines.extend(truthy_builtin_state_spans)
                usage_lines.extend(
                    pending_shadow_spans[root_name]
                    for root_name in sorted(root_names)
                    if root_name in pending_shadow_spans
                )
                usage_lines.extend(state_spans)
                usage_lines.extend(span for member_spans in runpy_member_state_spans.values() for span in member_spans)
                usage_lines.append(usage_span)
                propagated_rule_codes = proof_rule_codes(root_names)
                needs_proof = (
                    bool(propagated_rule_codes)
                    or (reaches_retained_alias and not root_names.isdisjoint(uncertain_shadowed_names))
                    or (overflowed and reaches_retained_alias)
                    or (
                        not runpy_member_state_spans
                        and _line_calls_overbounded_runpy_getattr_alias(
                            line,
                            tracked_priority_aliases,
                            shadowed_builtin_helper_names,
                            canonical_builtin_helper_aliases,
                        )
                    )
                    or (reaches_retained_alias and has_inert_forwarding_state(state_spans))
                )
                if needs_proof:
                    return usage_lines, proof_rule_codes(root_names, conservative=True)
                del usage_lines[:prior_usage_count]
                multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                line_start = line_end
                continue
            member_load_line = line[code_start:]
            root_names = _member_load_root_names(member_load_line).intersection(
                relevant_binding_names | definite_shadowed_names
            )
            if root_names:
                state_spans, reaches_retained_alias, overflowed = retained_state_spans(root_names, line_start)
                loader_protocol_spans: list[tuple[int, int]] = []
                loader_protocol_overflowed = False
                for root_name in root_names:
                    protocol_spans, protocol_overflowed = typed_member_state_before(f"{root_name}._dlltype", line_start)
                    if protocol_spans:
                        loader_protocol_spans.append(protocol_spans[-1])
                    loader_protocol_overflowed = loader_protocol_overflowed or protocol_overflowed
                attribute_rule_codes = proof_rule_codes(root_names)
                if (
                    not root_names.isdisjoint(fail_closed_dangerous_names)
                    and root_names.isdisjoint(definite_shadowed_names)
                    and "S110" in attribute_rule_codes
                ):
                    usage_lines.append(usage_span)
                    return usage_lines, frozenset({"S110"})
                if (
                    overflowed
                    and reaches_retained_alias
                    and root_names.isdisjoint(definite_shadowed_names)
                    and "S110" in attribute_rule_codes
                ):
                    usage_lines.append(usage_span)
                    return usage_lines, frozenset({"S110"})
                resolved_context = b"\n".join(
                    [
                        priority_context,
                        *(candidate[start:end] for start, end in state_spans),
                        *(candidate[start:end] for start, end in loader_protocol_spans),
                        member_load_line,
                    ]
                )
                has_native_member_marker = any(
                    loader_name in member_load_line for loader_name in (b"cdll", b"oledll", b"pydll", b"windll")
                )
                if (
                    "S110" not in attribute_rule_codes
                    and b"(" not in member_load_line
                    and not has_native_member_marker
                    and not loader_protocol_spans
                    and not loader_protocol_overflowed
                ):
                    multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                    line_start = line_end
                    continue
                resolved_rule_codes = _snippet_resolved_high_risk_rule_codes(resolved_context)
                replay_rule_codes = attribute_rule_codes or resolved_rule_codes
                if not replay_rule_codes.intersection(resolved_rule_codes):
                    multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                    line_start = line_end
                    continue
                if not root_names.isdisjoint(definite_shadowed_names):
                    usage_lines.extend(
                        pending_shadow_spans[root_name]
                        for root_name in sorted(root_names & definite_shadowed_names)
                        if root_name in pending_shadow_spans
                    )
                    usage_lines.append(usage_span)
                    del usage_lines[:prior_usage_count]
                    multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                    line_start = line_end
                    continue
                if overflowed and not reaches_retained_alias:
                    multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                    line_start = line_end
                    continue
                usage_lines.extend(
                    pending_shadow_spans[root_name]
                    for root_name in sorted(root_names)
                    if root_name in pending_shadow_spans
                )
                usage_lines.extend(state_spans)
                usage_lines.extend(loader_protocol_spans)
                usage_lines.append(usage_span)
                if (overflowed and reaches_retained_alias) or loader_protocol_overflowed:
                    return usage_lines, replay_rule_codes
                del usage_lines[:prior_usage_count]
                multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                line_start = line_end
                continue
        elif line_end > search_start and b"(" in code_line:
            prior_usage_count = len(usage_lines)
            potential_root_names = _potential_late_callable_root_names(code_line).intersection(
                late_definitions.keys() | fail_closed_dangerous_names
            )
            potential_root_names.difference_update(runpy_namespace_update_aliases)
            potential_root_names.difference_update(runpy_namespace_setitem_aliases)
            potential_root_names.difference_update(runpy_namespace_setdefault_aliases)
            potential_root_names.difference_update(runpy_namespace_delete_aliases)
            potential_root_names.difference_update(runpy_descriptor_delete_aliases)
            potential_root_names.difference_update(typed_member_setdefault_aliases)
            potential_root_names.difference_update(typed_member_setitem_aliases)
            potential_root_names.difference_update(typed_member_update_aliases)
            potential_root_names.difference_update(typed_member_descriptor_setdefault_aliases)
            potential_root_names.difference_update(typed_member_delete_aliases)
            potential_root_names.difference_update(typed_member_descriptor_delete_aliases)
            potential_root_names.difference_update(builtin_dict_update_aliases)
            potential_root_names.difference_update(builtin_dict_descriptor_setitem_aliases)
            potential_root_names.difference_update(builtin_dict_descriptor_setdefault_aliases)
            if potential_root_names:
                root_names = _callable_root_names(code_line).intersection(potential_root_names)
                if not root_names.isdisjoint(definite_shadowed_names):
                    usage_lines.extend(
                        pending_shadow_spans[root_name]
                        for root_name in sorted(root_names & definite_shadowed_names)
                        if root_name in pending_shadow_spans
                    )
                    usage_lines.append(
                        (line_start, min(line_end, line_start + _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES))
                    )
                    del usage_lines[:prior_usage_count]
                    multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                    line_start = line_end
                    continue
                if not root_names.isdisjoint(fail_closed_dangerous_names):
                    usage_lines.append(
                        (line_start, min(line_end, line_start + _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES))
                    )
                    return usage_lines, proof_rule_codes(root_names, conservative=True)
                state_spans, reaches_retained_alias, overflowed = retained_state_spans(root_names, line_start)
                if (state_spans or overflowed) and reaches_retained_alias:
                    usage_lines.extend(state_spans)
                    usage_lines.extend(
                        span for member_spans in runpy_member_state_spans.values() for span in member_spans
                    )
                    usage_lines.append(
                        (line_start, min(line_end, line_start + _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES))
                    )
                    needs_proof = overflowed or has_inert_forwarding_state(state_spans)
                    if needs_proof:
                        return usage_lines, proof_rule_codes(root_names, conservative=True)
                    del usage_lines[:prior_usage_count]
                    multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
                    line_start = line_end
                    continue
        multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
        line_start = line_end
    return usage_lines, frozenset()


def _simple_late_binding_name(code_line: bytes) -> str | None:
    match = re.match(rb"\s*([A-Za-z_]\w*)\s*(?::[^=\n]+)?=(?!=)", code_line)
    return match.group(1).decode("utf-8") if match is not None else None


def _parse_late_replay_tree(source: str) -> ast.Module | None:
    normalized_source = textwrap.dedent(source)
    if re.match(r"\s*match\b", normalized_source) and normalized_source.rstrip().endswith(":"):
        normalized_source += "\n    case _:\n        pass\n"
    elif re.match(
        r"\s*(?:async\s+def|async\s+with|def|if|elif|for|while|with)\b", normalized_source
    ) and normalized_source.rstrip().endswith(":"):
        normalized_source += "\n    pass\n"
    try:
        return ast.parse(normalized_source)
    except (RecursionError, SyntaxError, ValueError):
        return None


def _source_defers_annotations(candidate: bytes) -> bool:
    stripped_candidate = candidate.lstrip(b"\x00\xff")
    if b"__future__" not in stripped_candidate or b"annotations" not in stripped_candidate:
        return False
    source = stripped_candidate.decode("utf-8", errors="ignore")
    tree = _parse_late_replay_tree(source)
    return tree is not None and any(
        isinstance(statement, ast.ImportFrom)
        and statement.module == "__future__"
        and any(alias.name == "annotations" for alias in statement.names)
        for statement in tree.body
    )


_EAGER_LATE_GENERATOR_CONSUMERS = frozenset({"all", "any", "list", "max", "min", "set", "sorted", "sum", "tuple"})
_BUILTIN_EXCEPTION_TYPE_NAMES = frozenset(
    name
    for name in dir(builtins)
    if isinstance((value := getattr(builtins, name)), type) and issubclass(value, BaseException)
)


def _canonical_eager_generator_consumer_aliases() -> dict[str, str]:
    return {
        **{consumer: consumer for consumer in _EAGER_LATE_GENERATOR_CONSUMERS},
        **{f"builtins.{consumer}": consumer for consumer in _EAGER_LATE_GENERATOR_CONSUMERS},
    }


def _eager_generator_consumer_name(node: ast.AST, aliases: dict[str, str] | None = None) -> str | None:
    reference = _simple_reference_name(node)
    return (aliases or _canonical_eager_generator_consumer_aliases()).get(reference or "")


def _eager_generator_consumer_alias_bindings(statement: bytes, aliases: dict[str, str]) -> dict[str, str]:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
    tree = _parse_late_replay_tree(source)
    if tree is None:
        return {}
    bindings: dict[str, str] = {}
    for ast_statement in tree.body:
        if (
            isinstance(ast_statement, ast.Assign)
            and len(ast_statement.targets) == 1
            and isinstance(ast_statement.targets[0], ast.Name)
        ):
            canonical = aliases.get(_simple_reference_name(ast_statement.value) or "")
            if canonical is not None:
                bindings[ast_statement.targets[0].id] = canonical
        elif (
            isinstance(ast_statement, (ast.For, ast.AsyncFor))
            and isinstance(ast_statement.target, ast.Name)
            and isinstance(ast_statement.iter, (ast.List, ast.Tuple))
            and len(ast_statement.iter.elts) == 1
        ):
            canonical = aliases.get(_simple_reference_name(ast_statement.iter.elts[0]) or "")
            if canonical is not None:
                bindings[ast_statement.target.id] = canonical
        elif isinstance(ast_statement, ast.ImportFrom) and ast_statement.module == "builtins":
            for alias in ast_statement.names:
                if alias.name in _EAGER_LATE_GENERATOR_CONSUMERS:
                    bindings[alias.asname or alias.name] = alias.name
    return bindings


def _exception_type_alias_bindings(
    statement: bytes,
    aliases: dict[str, str],
    *,
    builtins_alias_names: set[str] | None = None,
    builtin_dict_mapping_aliases: set[str] | None = None,
    builtin_dict_mapping_update_aliases: set[str] | None = None,
    builtin_dict_mapping_setitem_aliases: set[str] | None = None,
    shadowed_builtin_helper_names: set[str] | None = None,
    canonical_builtin_helper_aliases: dict[str, str] | None = None,
    evaluate_annotations: bool = True,
) -> dict[str, str | None]:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
    tree = _parse_late_replay_tree(source)
    if tree is None:
        return {}
    bindings: dict[str, str | None] = {}
    builtin_aliases = builtins_alias_names or {"builtins"}
    mapping_aliases = builtin_dict_mapping_aliases or set()
    mapping_update_aliases = builtin_dict_mapping_update_aliases or set()
    mapping_setitem_aliases = builtin_dict_mapping_setitem_aliases or set()
    blocked_helpers = shadowed_builtin_helper_names or set()
    canonical_helpers = canonical_builtin_helper_aliases or {
        "setattr": "setattr",
        "builtins.setattr": "setattr",
    }

    def exception_name(node: ast.AST | None) -> str | None:
        name = _static_getattr_member_name(node) if node is not None else None
        return name if name in _BUILTIN_EXCEPTION_TYPE_NAMES else None

    def canonical_value(node: ast.AST | None) -> str | None:
        if node is None:
            return None
        reference = _simple_reference_name(node) or ""
        return bindings.get(reference) if reference in bindings else aliases.get(reference)

    def bind_name(name: str, value: ast.AST | None) -> None:
        canonical_name = canonical_value(value)
        bindings[name] = canonical_name

    def bind_builtin_member(name: str, value: ast.AST | None) -> None:
        canonical_name = canonical_value(value)
        bindings[name] = canonical_name
        for alias_name in builtin_aliases:
            bindings[f"{alias_name}.{name}"] = canonical_name

    def is_builtins_mapping(node: ast.AST) -> bool:
        helper_reference = _simple_reference_name(node.func) if isinstance(node, ast.Call) else None
        return (
            (isinstance(node, ast.Name) and node.id in mapping_aliases)
            or (
                isinstance(node, ast.Attribute)
                and node.attr == "__dict__"
                and isinstance(node.value, ast.Name)
                and node.value.id in builtin_aliases
            )
            or (
                isinstance(node, ast.Call)
                and canonical_helpers.get(helper_reference or "") == "vars"
                and helper_reference not in blocked_helpers
                and ("." not in (helper_reference or "") or "builtins.vars" not in blocked_helpers)
                and len(node.args) == 1
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id in builtin_aliases
            )
        )

    def record_target(target: ast.AST, value: ast.AST | None) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            values = value.elts if isinstance(value, (ast.Tuple, ast.List)) else [None] * len(target.elts)
            for element, element_value in zip(target.elts, values, strict=False):
                record_target(element, element_value)
        elif isinstance(target, ast.Starred):
            record_target(target.value, None)
        elif isinstance(target, ast.Name):
            bind_name(target.id, value)
        elif (
            isinstance(target, ast.Attribute)
            and isinstance(target.value, ast.Name)
            and target.value.id in builtin_aliases
            and target.attr in _BUILTIN_EXCEPTION_TYPE_NAMES
        ):
            bind_builtin_member(target.attr, value)
        elif (
            isinstance(target, ast.Subscript)
            and is_builtins_mapping(target.value)
            and (name := exception_name(target.slice)) is not None
        ):
            bind_builtin_member(name, value)

    def record_call(call: ast.Call) -> None:
        helper_reference = _simple_reference_name(call.func)
        if (
            canonical_helpers.get(helper_reference or "") == "setattr"
            and helper_reference not in blocked_helpers
            and ("." not in (helper_reference or "") or "builtins.setattr" not in blocked_helpers)
            and len(call.args) >= 3
            and isinstance(call.args[0], ast.Name)
            and call.args[0].id in builtin_aliases
            and (name := exception_name(call.args[1])) is not None
        ):
            bind_builtin_member(name, call.args[2])
            return
        if isinstance(call.func, ast.Name) and call.func.id in mapping_setitem_aliases:
            if len(call.args) >= 2 and (name := exception_name(call.args[0])) is not None:
                bind_builtin_member(name, call.args[1])
            return
        if isinstance(call.func, ast.Name) and call.func.id in mapping_update_aliases:
            update_arguments = call.args
        elif isinstance(call.func, ast.Attribute) and is_builtins_mapping(call.func.value):
            if (
                call.func.attr == "__setitem__"
                and len(call.args) >= 2
                and (name := exception_name(call.args[0])) is not None
            ):
                bind_builtin_member(name, call.args[1])
                return
            if call.func.attr != "update":
                return
            update_arguments = call.args
        else:
            return
        for keyword in call.keywords:
            if keyword.arg in _BUILTIN_EXCEPTION_TYPE_NAMES:
                bind_builtin_member(keyword.arg, keyword.value)
            elif keyword.arg is None and isinstance(keyword.value, ast.Dict):
                for key, value in zip(keyword.value.keys, keyword.value.values, strict=True):
                    if key is not None and (name := exception_name(key)) is not None:
                        bind_builtin_member(name, value)
        for argument in update_arguments:
            if isinstance(argument, ast.Dict):
                for key, value in zip(argument.keys, argument.values, strict=True):
                    if key is not None and (name := exception_name(key)) is not None:
                        bind_builtin_member(name, value)

    for ast_statement in _deterministically_executed_statements(tree.body):
        if isinstance(ast_statement, ast.Assign) and len(ast_statement.targets) == 1:
            record_target(ast_statement.targets[0], ast_statement.value)
        elif isinstance(ast_statement, ast.AnnAssign):
            record_target(ast_statement.target, ast_statement.value)
        elif (
            isinstance(ast_statement, (ast.For, ast.AsyncFor))
            and _static_late_iter_truth(ast_statement.iter) is not False
        ):
            loop_value = (
                ast_statement.iter.elts[0]
                if isinstance(ast_statement.iter, (ast.List, ast.Tuple)) and len(ast_statement.iter.elts) == 1
                else None
            )
            record_target(ast_statement.target, loop_value)
        elif isinstance(ast_statement, (ast.With, ast.AsyncWith)):
            for item in ast_statement.items:
                if item.optional_vars is not None:
                    record_target(item.optional_vars, None)
        elif isinstance(ast_statement, ast.Match):
            for case in ast_statement.cases:
                pattern = case.pattern
                if not isinstance(pattern, ast.MatchAs) or pattern.pattern is not None:
                    break
                if pattern.name is not None:
                    bind_name(pattern.name, ast_statement.subject)
                if case.guard is None or _static_late_truth_value(case.guard) is not False:
                    break
        elif (
            isinstance(ast_statement, ast.AugAssign)
            and isinstance(ast_statement.op, ast.BitOr)
            and is_builtins_mapping(ast_statement.target)
            and isinstance(ast_statement.value, ast.Dict)
        ):
            for key, update_value in zip(ast_statement.value.keys, ast_statement.value.values, strict=True):
                if key is not None and (name := exception_name(key)) is not None:
                    bind_builtin_member(name, update_value)
        for value in _deterministically_evaluated_statement_expressions(
            ast_statement, evaluate_annotations=evaluate_annotations
        ):
            for expression_node in _deterministically_executed_expression_nodes(value):
                if not isinstance(expression_node, ast.NamedExpr) or not isinstance(expression_node.target, ast.Name):
                    continue
                bind_name(expression_node.target.id, expression_node.value)
            for call in _deterministically_executed_expression_calls(value):
                record_call(call)
    return bindings


def _mutated_builtin_eager_generator_consumers(
    statement: bytes,
    builtins_alias_names: set[str],
    *,
    builtin_dict_mapping_aliases: set[str] | None = None,
    builtin_dict_descriptor_aliases: set[str] | None = None,
    builtin_dict_mapping_update_aliases: set[str] | None = None,
    builtin_dict_mapping_setitem_aliases: set[str] | None = None,
    shadowed_descriptor_names: set[str] | None = None,
    shadowed_builtin_helper_names: set[str] | None = None,
    canonical_builtin_helper_aliases: dict[str, str] | None = None,
    evaluate_annotations: bool = True,
) -> set[str]:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
    tree = _parse_late_replay_tree(source)
    if tree is None:
        return set()
    mutated: set[str] = set()
    blocked_helpers = shadowed_builtin_helper_names or set()
    canonical_helpers = canonical_builtin_helper_aliases or {
        "setattr": "setattr",
        "builtins.setattr": "setattr",
    }

    def consumer_name(node: ast.AST | None) -> str | None:
        if node is None:
            return None
        name = _static_getattr_member_name(node)
        return name if name in _EAGER_LATE_GENERATOR_CONSUMERS else None

    def is_builtins_mapping(node: ast.AST) -> bool:
        helper_reference = _simple_reference_name(node.func) if isinstance(node, ast.Call) else None
        return (
            (isinstance(node, ast.Name) and node.id in (builtin_dict_mapping_aliases or set()))
            or (
                isinstance(node, ast.Attribute)
                and node.attr == "__dict__"
                and isinstance(node.value, ast.Name)
                and node.value.id in builtins_alias_names
            )
            or (
                isinstance(node, ast.Call)
                and canonical_helpers.get(helper_reference or "") == "vars"
                and helper_reference not in blocked_helpers
                and ("." not in (helper_reference or "") or "builtins.vars" not in blocked_helpers)
                and len(node.args) == 1
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id in builtins_alias_names
            )
        )

    def record_target(target: ast.AST) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                record_target(element)
        elif isinstance(target, ast.Starred):
            record_target(target.value)
        elif (
            isinstance(target, ast.Attribute)
            and isinstance(target.value, ast.Name)
            and target.value.id in builtins_alias_names
            and target.attr in _EAGER_LATE_GENERATOR_CONSUMERS
        ):
            mutated.add(target.attr)
        elif (
            isinstance(target, ast.Subscript)
            and is_builtins_mapping(target.value)
            and (name := consumer_name(target.slice)) is not None
        ):
            mutated.add(name)

    def record_call(call: ast.Call) -> None:
        helper_reference = _simple_reference_name(call.func)
        if (
            canonical_helpers.get(helper_reference or "") == "setattr"
            and helper_reference not in blocked_helpers
            and ("." not in (helper_reference or "") or "builtins.setattr" not in blocked_helpers)
            and len(call.args) >= 2
            and isinstance(call.args[0], ast.Name)
            and call.args[0].id in builtins_alias_names
            and (name := consumer_name(call.args[1])) is not None
        ):
            mutated.add(name)
            return
        call_arguments = call.args
        if isinstance(call.func, ast.Attribute):
            mapping_method = call.func.attr
            targets_mapping = is_builtins_mapping(call.func.value)
            descriptor_reference = _simple_reference_name(call.func.value)
            if (
                not targets_mapping
                and descriptor_reference in (builtin_dict_descriptor_aliases or {"dict"})
                and descriptor_reference not in (shadowed_descriptor_names or set())
                and call.args
                and is_builtins_mapping(call.args[0])
            ):
                targets_mapping = True
                call_arguments = call.args[1:]
        elif isinstance(call.func, ast.Name) and call.func.id in (builtin_dict_mapping_update_aliases or set()):
            mapping_method = "update"
            targets_mapping = True
        elif isinstance(call.func, ast.Name) and call.func.id in (builtin_dict_mapping_setitem_aliases or set()):
            mapping_method = "__setitem__"
            targets_mapping = True
        else:
            return
        if not targets_mapping:
            return
        if (
            mapping_method == "__setitem__"
            and call_arguments
            and (name := consumer_name(call_arguments[0])) is not None
        ):
            mutated.add(name)
        elif mapping_method == "update":
            mutated.update(keyword.arg for keyword in call.keywords if keyword.arg in _EAGER_LATE_GENERATOR_CONSUMERS)
            for keyword in call.keywords:
                if keyword.arg is None and isinstance(keyword.value, ast.Dict):
                    mutated.update(
                        name
                        for key in keyword.value.keys
                        if key is not None and (name := consumer_name(key)) is not None
                    )
            for argument in call_arguments:
                if isinstance(argument, ast.Dict):
                    mutated.update(
                        name for key in argument.keys if key is not None and (name := consumer_name(key)) is not None
                    )

    for ast_statement in _deterministically_executed_statements(tree.body):
        if isinstance(ast_statement, ast.Assign):
            for target in ast_statement.targets:
                record_target(target)
        elif isinstance(ast_statement, ast.AnnAssign):
            record_target(ast_statement.target)
        elif isinstance(ast_statement, (ast.For, ast.AsyncFor)):
            if _static_late_iter_truth(ast_statement.iter) is not False:
                record_target(ast_statement.target)
        elif isinstance(ast_statement, (ast.With, ast.AsyncWith)):
            for item in ast_statement.items:
                if item.optional_vars is not None:
                    record_target(item.optional_vars)
        elif isinstance(ast_statement, ast.AugAssign):
            record_target(ast_statement.target)
            if (
                isinstance(ast_statement.op, ast.BitOr)
                and is_builtins_mapping(ast_statement.target)
                and isinstance(ast_statement.value, ast.Dict)
            ):
                mutated.update(
                    name
                    for key in ast_statement.value.keys
                    if key is not None and (name := consumer_name(key)) is not None
                )
        elif isinstance(ast_statement, ast.Delete):
            for target in ast_statement.targets:
                record_target(target)
        for value in _deterministically_evaluated_statement_expressions(
            ast_statement, evaluate_annotations=evaluate_annotations
        ):
            for expression_node in _deterministically_executed_expression_nodes(value):
                if isinstance(expression_node, ast.NamedExpr):
                    record_target(expression_node.target)
            for call in _deterministically_executed_expression_calls(value):
                record_call(call)
    return mutated


def _static_late_comparison_value(left_node: ast.AST, operator: ast.cmpop, right_node: ast.AST) -> bool | None:
    try:
        left = ast.literal_eval(left_node)
        right = ast.literal_eval(right_node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return None
    try:
        if isinstance(operator, ast.Eq):
            return bool(left == right)
        if isinstance(operator, ast.NotEq):
            return bool(left != right)
        if isinstance(operator, ast.Lt):
            return bool(left < right)
        if isinstance(operator, ast.LtE):
            return bool(left <= right)
        if isinstance(operator, ast.Gt):
            return bool(left > right)
        if isinstance(operator, ast.GtE):
            return bool(left >= right)
        if isinstance(operator, ast.Is):
            return left is right
        if isinstance(operator, ast.IsNot):
            return left is not right
        if isinstance(operator, ast.In):
            return left in right
        if isinstance(operator, ast.NotIn):
            return left not in right
    except (TypeError, ValueError):
        return None
    return None


def _static_late_truth_value(node: ast.AST, *, _remaining: int = 128) -> bool | None:
    negated = False
    while isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        if _remaining <= 0:
            return None
        _remaining -= 1
        negated = not negated
        node = node.operand
    if _remaining <= 0:
        return None
    try:
        result: bool | None = bool(ast.literal_eval(node))
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        result = None
    if result is None and isinstance(node, ast.Compare):
        result = True
        prior = node.left
        for operator, comparator in zip(node.ops, node.comparators, strict=True):
            comparison = _static_late_comparison_value(prior, operator, comparator)
            if comparison is None:
                return None
            if not comparison:
                result = False
                break
            prior = comparator
    elif result is None and isinstance(node, ast.BoolOp):
        result = not isinstance(node.op, ast.Or)
        for index, operand in enumerate(node.values):
            value = _static_late_truth_value(operand, _remaining=_remaining - 1)
            if value is None:
                return None
            if isinstance(node.op, ast.And) and not value:
                result = False
                break
            if isinstance(node.op, ast.Or) and value:
                result = True
                break
            if index == len(node.values) - 1:
                result = value
    elif result is None and isinstance(node, ast.IfExp):
        condition = _static_late_truth_value(node.test, _remaining=_remaining - 1)
        if condition is not None:
            result = _static_late_truth_value(node.body if condition else node.orelse, _remaining=_remaining - 1)
    if result is None:
        return None
    return not result if negated else result


def _preceding_static_scalar_guard_value(candidate: bytes, header_start: int, name: str) -> bool | None:
    def namespace_helper_state(helper_name: str, statement_start: int) -> str:
        def is_empty_lambda(node: ast.AST) -> bool:
            return isinstance(node, ast.Lambda) and isinstance(node.body, ast.Dict) and not node.body.keys

        cursor = statement_start
        encoded_helper_name = helper_name.encode("utf-8")
        deleted_shadow = False
        while cursor > 0 and statement_start - cursor < _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
            previous_start = candidate.rfind(b"\n", 0, max(0, cursor - 1)) + 1
            previous_line = candidate[previous_start:cursor]
            cursor = previous_start
            structural_line = _python_structural_line_bytes(previous_line).strip()
            if not structural_line or encoded_helper_name not in previous_line:
                continue
            source, _byte_offsets = _decode_utf8_with_byte_offsets(previous_line.strip())
            try:
                statement = ast.parse(source).body[0]
            except (IndexError, SyntaxError, ValueError):
                return "uncertain"
            if (
                isinstance(statement, ast.Delete)
                and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Name)
                and statement.targets[0].id == helper_name
            ):
                if deleted_shadow:
                    return "uncertain"
                deleted_shadow = True
                continue
            if (
                isinstance(statement, ast.Assign)
                and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Name)
                and statement.targets[0].id == helper_name
                and deleted_shadow
            ):
                return "canonical"
            if (
                isinstance(statement, ast.Assign)
                and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Name)
                and statement.targets[0].id == helper_name
                and is_empty_lambda(statement.value)
            ):
                return "empty"
            mapping_binding_value: ast.AST | None = None
            if (
                isinstance(statement, ast.Assign)
                and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Subscript)
                and isinstance(statement.targets[0].value, ast.Call)
                and isinstance(statement.targets[0].value.func, ast.Name)
                and statement.targets[0].value.func.id == helper_name
                and not statement.targets[0].value.args
                and not statement.targets[0].value.keywords
                and static_key(statement.targets[0].slice) == helper_name
                and namespace_helper_state(helper_name, previous_start) == "canonical"
            ):
                mapping_binding_value = statement.value
            elif (
                isinstance(statement, ast.Expr)
                and isinstance(statement.value, ast.Call)
                and isinstance(statement.value.func, ast.Attribute)
                and isinstance(statement.value.func.value, ast.Call)
                and isinstance(statement.value.func.value.func, ast.Name)
                and statement.value.func.value.func.id == helper_name
                and not statement.value.func.value.args
                and not statement.value.func.value.keywords
                and namespace_helper_state(helper_name, previous_start) == "canonical"
            ):
                call = statement.value
                assert isinstance(call.func, ast.Attribute)
                if call.func.attr == "__setitem__" and len(call.args) == 2 and static_key(call.args[0]) == helper_name:
                    mapping_binding_value = call.args[1]
                elif call.func.attr == "update":
                    for keyword in call.keywords:
                        if keyword.arg == helper_name:
                            mapping_binding_value = keyword.value
                    if mapping_binding_value is None and len(call.args) == 1 and isinstance(call.args[0], ast.Dict):
                        for key, value_node in zip(call.args[0].keys, call.args[0].values, strict=True):
                            if key is not None and static_key(key) == helper_name:
                                mapping_binding_value = value_node
                                break
            if mapping_binding_value is not None:
                if deleted_shadow:
                    return "canonical"
                return "empty" if is_empty_lambda(mapping_binding_value) else "uncertain"
            if isinstance(statement, ast.Expr):
                try:
                    ast.literal_eval(statement.value)
                except (MemoryError, RecursionError, SyntaxError, TypeError, ValueError):
                    return "uncertain"
                continue
            return "uncertain"
        return "uncertain" if deleted_shadow else "canonical"

    def is_namespace_mapping(node: ast.AST, statement_start: int) -> bool:
        return (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"globals", "locals", "vars"}
            and not node.args
            and not node.keywords
            and namespace_helper_state(node.func.id, statement_start) == "canonical"
        )

    def static_key(node: ast.AST) -> str | None:
        try:
            key = ast.literal_eval(node)
        except (MemoryError, RecursionError, SyntaxError, TypeError, ValueError):
            return None
        return key if isinstance(key, str) else None

    def static_write_value(statement: ast.stmt, statement_start: int) -> tuple[bool, bool | None]:
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
            target = statement.targets[0]
            value = statement.value
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            target = statement.target
            value = statement.value
        else:
            target = None
            value = None
        if isinstance(target, ast.Name) and target.id == name and value is not None:
            return True, _static_late_truth_value(value)
        if (
            isinstance(target, ast.Subscript)
            and is_namespace_mapping(target.value, statement_start)
            and static_key(target.slice) == name
            and value is not None
        ):
            return True, _static_late_truth_value(value)
        if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
            return False, None
        call = statement.value
        if not isinstance(call.func, ast.Attribute) or not is_namespace_mapping(call.func.value, statement_start):
            return False, None
        if call.func.attr == "__setitem__" and len(call.args) == 2 and static_key(call.args[0]) == name:
            return True, _static_late_truth_value(call.args[1])
        if call.func.attr != "update":
            return False, None
        for keyword in call.keywords:
            if keyword.arg == name:
                return True, _static_late_truth_value(keyword.value)
        if len(call.args) == 1 and isinstance(call.args[0], ast.Dict):
            for key, value_node in zip(call.args[0].keys, call.args[0].values, strict=True):
                if key is not None and static_key(key) == name:
                    return True, _static_late_truth_value(value_node)
        return False, None

    def writes_only_empty_shadow_namespace(statement: ast.stmt, statement_start: int) -> bool:
        if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
            return False
        target = statement.targets[0]
        return (
            isinstance(target, ast.Subscript)
            and isinstance(target.value, ast.Call)
            and isinstance(target.value.func, ast.Name)
            and target.value.func.id in {"globals", "locals", "vars"}
            and not target.value.args
            and not target.value.keywords
            and namespace_helper_state(target.value.func.id, statement_start) == "empty"
            and static_key(target.slice) == name
        )

    header_line_start = candidate.rfind(b"\n", 0, header_start) + 1
    header_line_end = candidate.find(b"\n", header_start)
    header_line_end = len(candidate) if header_line_end < 0 else header_line_end + 1
    header_indent = _line_indent_width(candidate[header_line_start:header_line_end])
    cursor = header_line_start
    encoded_name = name.encode("utf-8")
    while cursor > 0 and header_start - cursor < _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
        previous_start = candidate.rfind(b"\n", 0, max(0, cursor - 1)) + 1
        previous_line = candidate[previous_start:cursor]
        cursor = previous_start
        structural_line = _python_structural_line_bytes(previous_line).strip()
        if not structural_line or encoded_name not in previous_line:
            continue
        if _line_indent_width(previous_line) != header_indent:
            return None
        source, _byte_offsets = _decode_utf8_with_byte_offsets(previous_line.strip())
        try:
            statement = ast.parse(source).body[0]
        except (IndexError, SyntaxError, ValueError):
            return None
        writes_name, value = static_write_value(statement, previous_start)
        if writes_name:
            return value
        if writes_only_empty_shadow_namespace(statement, previous_start):
            continue
        if isinstance(statement, ast.Expr):
            try:
                ast.literal_eval(statement.value)
            except (MemoryError, RecursionError, SyntaxError, TypeError, ValueError):
                return None
            continue
        return None
    return None


def _static_late_iter_truth(node: ast.AST) -> bool | None:
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        try:
            ast.literal_eval(node)
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            return None
        return bool(node.elts)
    if isinstance(node, ast.Dict):
        try:
            ast.literal_eval(node)
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            return None
        return bool(node.keys)
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return bool(node.value)
    return None


def _deterministically_executed_expression_nodes(
    node: ast.AST | None, *, eager_generator_consumers: dict[str, str] | None = None
) -> list[ast.AST]:
    nodes: list[ast.AST] = []
    pending = [node] if node is not None else []
    while pending:
        current = pending.pop()
        nodes.append(current)
        if isinstance(current, ast.Lambda):
            pending.extend(reversed([*current.args.defaults, *[value for value in current.args.kw_defaults if value]]))
            continue
        if isinstance(current, ast.GeneratorExp):
            if current.generators:
                pending.append(current.generators[0].iter)
            continue
        if (
            isinstance(current, ast.Call)
            and _eager_generator_consumer_name(current.func, eager_generator_consumers) is not None
        ):
            for argument in current.args:
                if not isinstance(argument, ast.GeneratorExp) or not argument.generators:
                    continue
                eager_nodes: list[ast.AST] = []
                for index, generator in enumerate(argument.generators):
                    if index:
                        eager_nodes.append(generator.iter)
                    if _static_late_iter_truth(generator.iter) is False:
                        break
                    eager_nodes.extend(generator.ifs)
                    if any(_static_late_truth_value(condition) is False for condition in generator.ifs):
                        break
                else:
                    eager_nodes.append(argument.elt)
                pending.extend(reversed(eager_nodes))
        if isinstance(current, (ast.ListComp, ast.SetComp, ast.DictComp)) and current.generators:
            generators = current.generators
            outer = generators[0]
            pending.append(outer.iter)
            if _static_late_iter_truth(outer.iter) is False:
                continue
            pending.extend(reversed(outer.ifs))
            if any(_static_late_truth_value(condition) is False for condition in outer.ifs):
                continue
            for generator in reversed(generators[1:]):
                pending.extend(reversed(generator.ifs))
                pending.append(generator.iter)
            if isinstance(current, ast.DictComp):
                pending.extend((current.value, current.key))
            else:
                pending.append(current.elt)
            continue
        if isinstance(current, ast.IfExp):
            branch_nodes: list[ast.AST] = [current.test]
            condition = _static_late_truth_value(current.test)
            if condition is None:
                branch_nodes.extend((current.body, current.orelse))
            else:
                branch_nodes.append(current.body if condition else current.orelse)
            pending.extend(reversed(branch_nodes))
            continue
        if isinstance(current, ast.Compare):
            evaluated_nodes = [current.left]
            prior = current.left
            for index, (operator, comparator) in enumerate(zip(current.ops, current.comparators, strict=True)):
                evaluated_nodes.append(comparator)
                comparison = _static_late_comparison_value(prior, operator, comparator)
                if comparison is False:
                    break
                if comparison is None:
                    evaluated_nodes.extend(current.comparators[index + 1 :])
                    break
                prior = comparator
            pending.extend(reversed(evaluated_nodes))
            continue
        if isinstance(current, ast.BoolOp):
            evaluated_operands: list[ast.AST] = []
            for index, operand in enumerate(current.values):
                evaluated_operands.append(operand)
                value = _static_late_truth_value(operand)
                if value is None:
                    evaluated_operands.extend(current.values[index + 1 :])
                    break
                if isinstance(current.op, ast.And) and not value:
                    break
                if isinstance(current.op, ast.Or) and value:
                    break
            pending.extend(reversed(evaluated_operands))
            continue
        pending.extend(reversed(list(ast.iter_child_nodes(current))))
    return nodes


def _deterministically_executed_expression_calls(
    node: ast.AST | None, *, eager_generator_consumers: dict[str, str] | None = None
) -> list[ast.Call]:
    return [
        child
        for child in _deterministically_executed_expression_nodes(
            node, eager_generator_consumers=eager_generator_consumers
        )
        if isinstance(child, ast.Call)
    ]


def _deterministically_evaluated_statement_expressions(
    statement: ast.stmt, *, evaluate_annotations: bool = True
) -> list[ast.AST]:
    if isinstance(statement, (ast.Assign, ast.AugAssign, ast.Expr)):
        return [statement.value]
    if isinstance(statement, ast.AnnAssign):
        return [
            *([statement.annotation] if evaluate_annotations else []),
            *([statement.value] if statement.value is not None else []),
        ]
    if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
        parameters = [
            *statement.args.posonlyargs,
            *statement.args.args,
            *statement.args.kwonlyargs,
            *([statement.args.vararg] if statement.args.vararg is not None else []),
            *([statement.args.kwarg] if statement.args.kwarg is not None else []),
        ]
        return [
            *statement.decorator_list,
            *statement.args.defaults,
            *[value for value in statement.args.kw_defaults if value is not None],
            *(
                [argument.annotation for argument in parameters if argument.annotation is not None]
                if evaluate_annotations
                else []
            ),
            *([statement.returns] if evaluate_annotations and statement.returns is not None else []),
        ]
    if isinstance(statement, ast.ClassDef):
        return [*statement.decorator_list, *statement.bases, *[keyword.value for keyword in statement.keywords]]
    if isinstance(statement, (ast.If, ast.While)):
        return [statement.test]
    if isinstance(statement, (ast.For, ast.AsyncFor)):
        return [statement.iter]
    if isinstance(statement, ast.Raise):
        return [
            *([statement.exc] if statement.exc is not None else []),
            *([statement.cause] if statement.cause is not None else []),
        ]
    if isinstance(statement, (ast.With, ast.AsyncWith)):
        return [item.context_expr for item in statement.items]
    if isinstance(statement, ast.Match):
        expressions: list[ast.AST] = [statement.subject]
        try:
            subject = ast.literal_eval(statement.subject)
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            subject_is_known = False
        else:
            subject_is_known = True
        for case in statement.cases:
            pattern = case.pattern
            matches = False
            if isinstance(pattern, ast.MatchAs) and pattern.pattern is None:
                matches = True
            elif not subject_is_known:
                return expressions
            elif isinstance(pattern, ast.MatchValue):
                try:
                    matches = subject == ast.literal_eval(pattern.value)
                except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
                    return expressions
            elif isinstance(pattern, ast.MatchSingleton):
                matches = subject is pattern.value
            else:
                return expressions
            if not matches:
                continue
            if case.guard is not None:
                expressions.append(case.guard)
                guard_value = _static_late_truth_value(case.guard)
                if guard_value is False:
                    continue
                if guard_value is None:
                    return expressions
            break
        return expressions
    return []


def _deterministically_executed_statements(statements: list[ast.stmt]) -> list[ast.stmt]:
    executed: list[ast.stmt] = []
    for statement in statements:
        executed.append(statement)
        if isinstance(statement, ast.ClassDef):
            executed.extend(_deterministically_executed_statements(statement.body))
        elif isinstance(statement, ast.If) and isinstance(statement.test, ast.Constant):
            branch = statement.body if bool(statement.test.value) else statement.orelse
            executed.extend(_deterministically_executed_statements(branch))
        elif isinstance(statement, ast.Try):
            executed.extend(_deterministically_executed_statements(statement.finalbody))
    return executed


def _statement_has_uncertain_expression_execution(
    statement: bytes,
    *,
    evaluate_annotations: bool = True,
    eager_generator_consumers: dict[str, str] | None = None,
) -> bool:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
    tree = _parse_late_replay_tree(source)
    if tree is None:
        return True

    def contains_conditional_member_write(node: ast.AST) -> bool:
        return any(
            isinstance(child, ast.Call)
            and (
                _simple_reference_name(child.func) in {"setattr", "builtins.setattr"}
                or (isinstance(child.func, ast.Attribute) and child.func.attr in {"__setitem__", "update"})
            )
            for child in ast.walk(node)
        )

    pending = [
        value
        for executed_statement in _deterministically_executed_statements(tree.body)
        for value in _deterministically_evaluated_statement_expressions(
            executed_statement, evaluate_annotations=evaluate_annotations
        )
    ]
    while pending:
        current = pending.pop()
        if isinstance(current, ast.Lambda):
            pending.extend(
                [*current.args.defaults, *[value for value in current.args.kw_defaults if value is not None]]
            )
            continue
        if isinstance(current, ast.GeneratorExp):
            if current.generators:
                pending.append(current.generators[0].iter)
            continue
        if isinstance(current, (ast.ListComp, ast.SetComp, ast.DictComp)) and current.generators:
            for generator in current.generators:
                if _static_late_iter_truth(generator.iter) is not True:
                    return True
                if any(_static_late_truth_value(condition) is not True for condition in generator.ifs):
                    return True
            pending.extend(reversed(list(ast.iter_child_nodes(current))))
            continue
        if isinstance(current, ast.IfExp):
            if _static_late_truth_value(current.test) is None and (
                contains_conditional_member_write(current.body) or contains_conditional_member_write(current.orelse)
            ):
                return True
        elif isinstance(current, ast.BoolOp):
            for index, operand in enumerate(current.values[:-1]):
                if _static_late_truth_value(operand) is None and any(
                    contains_conditional_member_write(candidate) for candidate in current.values[index + 1 :]
                ):
                    return True
        elif isinstance(current, ast.Compare):
            prior = current.left
            for index, (operator, comparator) in enumerate(
                zip(current.ops[:-1], current.comparators[:-1], strict=True)
            ):
                comparison = _static_late_comparison_value(prior, operator, comparator)
                if comparison is None and any(
                    contains_conditional_member_write(candidate) for candidate in current.comparators[index + 1 :]
                ):
                    return True
                if comparison is False:
                    break
                prior = comparator
        elif (
            isinstance(current, ast.Call)
            and _eager_generator_consumer_name(current.func, eager_generator_consumers) is not None
        ):
            for argument in current.args:
                if isinstance(argument, ast.GeneratorExp):
                    for generator in argument.generators:
                        if _static_late_iter_truth(generator.iter) is not True or any(
                            _static_late_truth_value(condition) is not True for condition in generator.ifs
                        ):
                            return True
                    pending.append(argument.elt)
        pending.extend(reversed(list(ast.iter_child_nodes(current))))
    return False


def _statement_eager_generator_consumers(
    statement: bytes, *, eager_generator_consumers: dict[str, str] | None = None
) -> set[str]:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
    tree = _parse_late_replay_tree(source)
    if tree is None:
        return set()
    return {
        canonical_consumer
        for executed_statement in _deterministically_executed_statements(tree.body)
        for expression in _deterministically_evaluated_statement_expressions(executed_statement)
        for node in _deterministically_executed_expression_nodes(
            expression, eager_generator_consumers=eager_generator_consumers
        )
        if isinstance(node, ast.Call)
        and (canonical_consumer := _eager_generator_consumer_name(node.func, eager_generator_consumers)) is not None
        and any(isinstance(argument, ast.GeneratorExp) for argument in node.args)
    }


def _is_contextlib_nullcontext_call(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and _simple_reference_name(node.func) in {
        "contextlib.nullcontext",
        "nullcontext",
    }


def _deterministically_executed_defined_names(statement: bytes, *, evaluate_annotations: bool = True) -> set[str]:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
    tree = _parse_late_replay_tree(source)
    if tree is None:
        return set()
    names: set[str] = set()
    for executed_statement in _deterministically_executed_statements(tree.body):
        if isinstance(executed_statement, ast.Assign):
            for target in executed_statement.targets:
                names.update(_assignment_target_names(target))
        elif isinstance(executed_statement, ast.AnnAssign):
            names.update(_assignment_target_names(executed_statement.target))
        elif isinstance(executed_statement, (ast.For, ast.AsyncFor)):
            if _static_late_iter_truth(executed_statement.iter) is not False:
                names.update(_assignment_target_names(executed_statement.target))
        elif isinstance(executed_statement, (ast.With, ast.AsyncWith)):
            for item in executed_statement.items:
                if item.optional_vars is not None and _is_contextlib_nullcontext_call(item.context_expr):
                    names.update(_assignment_target_names(item.optional_vars))
        elif isinstance(executed_statement, ast.Match):
            for case in executed_statement.cases:
                pattern = case.pattern
                if not isinstance(pattern, ast.MatchAs) or pattern.pattern is not None:
                    break
                if pattern.name is not None:
                    names.add(pattern.name)
                if case.guard is None or _static_late_truth_value(case.guard) is not False:
                    break
        for value in _deterministically_evaluated_statement_expressions(
            executed_statement, evaluate_annotations=evaluate_annotations
        ):
            for expression_node in _deterministically_executed_expression_nodes(value):
                if isinstance(expression_node, ast.NamedExpr):
                    names.update(_assignment_target_names(expression_node.target))
    return names


def _simple_forwarded_alias_dependency_name(statement: bytes) -> str | None:
    assignment = _simple_forwarded_alias_assignment(statement)
    return assignment[1] if assignment is not None else None


def _simple_forwarded_alias_assignment(statement: bytes) -> tuple[str, str, bytes] | None:
    raw_statement = statement.rstrip()

    def parse_assignment(candidate: bytes) -> tuple[str, str, bytes] | None:
        match = re.fullmatch(
            rb"\s*([A-Za-z_]\w*)\s*(?::[^=\n]+)?=\s*(?:\(\s*)*"
            rb"((?P<root>[A-Za-z_]\w*)(?:\s*\.\s*[A-Za-z_]\w*)*)(?:\s*\))*\s*",
            candidate,
        )
        if match is None:
            return None
        return (
            match.group(1).decode("utf-8"),
            match.group("root").decode("utf-8"),
            match.group(2),
        )

    assignment = parse_assignment(raw_statement)
    if assignment is not None:
        return assignment

    separator = raw_statement.find(b";")
    if separator >= 0 and _is_inert_forwarding_suffix(raw_statement[separator + 1 :].strip()):
        assignment = parse_assignment(raw_statement[:separator].rstrip())
        if assignment is not None:
            return assignment
    if b"#" in raw_statement and not any(quote in raw_statement for quote in (b"'", b'"')):
        assignment = parse_assignment(raw_statement.split(b"#", maxsplit=1)[0].rstrip())
        if assignment is not None:
            return assignment

    structural_statement = _python_structural_line_bytes(raw_statement).rstrip()
    while True:
        if structural_statement.endswith(b";"):
            structural_statement = structural_statement[:-1].rstrip()
            continue
        separator = structural_statement.rfind(b";")
        if separator < 0 or not _is_inert_forwarding_suffix(structural_statement[separator + 1 :].strip()):
            break
        structural_statement = structural_statement[:separator].rstrip()
    assignment = parse_assignment(structural_statement)
    if assignment is not None:
        return assignment
    separator = raw_statement.find(b";")
    if separator >= 0 and _is_inert_forwarding_suffix(raw_statement[separator + 1 :].strip()):
        return parse_assignment(raw_statement[:separator].rstrip())
    return None


_INERT_FORWARDING_TOKEN_PATTERN = re.compile(
    rb"\s*(?:"
    rb"None\b|True\b|False\b|not\b|\.\.\.|"
    rb"(?:[rRbBuU]{0,2})?(?:'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\")|"
    rb"(?:0[xX][0-9a-fA-F](?:_?[0-9a-fA-F])*|0[bB][01](?:_?[01])*|0[oO][0-7](?:_?[0-7])*|"
    rb"(?:\d(?:_?\d)*(?:\.(?:\d(?:_?\d)*)?)?|\.\d(?:_?\d)*)(?:[eE][+-]?\d(?:_?\d)*)?[jJ]?)|"
    rb"[\(\)\[\]\{\},:;+\-~]"
    rb")"
)


def _is_inert_forwarding_suffix(suffix: bytes) -> bool:
    if suffix == b"pass":
        return True
    if suffix in {b"r", b"R", b"b", b"B", b"u", b"U", b"rb", b"rB", b"Rb", b"RB", b"br", b"bR", b"Br", b"BR"}:
        return True
    position = 0
    matched_token = False
    while position < len(suffix):
        token_match = _INERT_FORWARDING_TOKEN_PATTERN.match(suffix, position)
        if token_match is None:
            return False
        matched_token = True
        position = token_match.end()
    return matched_token


def _constant_late_binding_guard_value(
    candidate: bytes,
    line_start: int,
    line: bytes,
    enclosing_headers: list[tuple[bytes, int]] | None = None,
    exception_type_aliases: dict[str, str] | None = None,
) -> bool | None:
    if not line[:1].isspace():
        return True
    headers = (
        enclosing_headers
        if enclosing_headers is not None
        else _late_binding_enclosing_headers(candidate, line_start, line)
    )
    if not headers:
        return None
    for header, header_start in headers:
        if (header == b"try:" or header.startswith(b"for ")) and _suite_prefix_has_abrupt_exit(
            candidate, header_start, line_start, exception_type_aliases
        ):
            return False
    header_values = [
        _constant_late_header_value(candidate, header, header_start, exception_type_aliases)
        for header, header_start in headers
    ]
    if any(value is False for value in header_values):
        return False
    if all(value is True for value in header_values):
        return True
    return None


def _is_nested_late_state_statement(
    candidate: bytes,
    line_start: int,
    line: bytes,
    enclosing_headers: list[tuple[bytes, int]] | None = None,
) -> bool:
    return any(
        re.match(rb"\s*(?:async\s+def|def)\b", header) is not None
        for header, _header_start in (
            enclosing_headers
            if enclosing_headers is not None
            else _late_binding_enclosing_headers(candidate, line_start, line)
        )
    )


def _constant_late_header_value(
    candidate: bytes, header: bytes, header_start: int, exception_type_aliases: dict[str, str] | None = None
) -> bool | None:
    header_line_end = candidate.find(b"\n", header_start)
    header_line_end = len(candidate) if header_line_end < 0 else header_line_end + 1
    raw_header = candidate[header_start:header_line_end].strip()
    guard_match = re.fullmatch(rb"(?:if|elif|while)\s+(.+?)\s*:\s*(?:#.*)?", raw_header)
    guard_value: bool | None = None
    if guard_match is not None:
        guard_source, _byte_offsets = _decode_utf8_with_byte_offsets(guard_match.group(1))
        try:
            guard_expression = ast.parse(guard_source, mode="eval").body
        except (SyntaxError, ValueError):
            guard_expression = None
        if guard_expression is not None:
            guard_value = _static_late_truth_value(guard_expression)
            if guard_value is None and isinstance(guard_expression, ast.Name):
                guard_value = _preceding_static_scalar_guard_value(candidate, header_start, guard_expression.id)
    if raw_header.startswith((b"if ", b"while ")):
        return guard_value
    if raw_header == b"try:":
        return True
    if raw_header == b"finally:":
        return True
    if raw_header.startswith(b"match "):
        return True
    if raw_header.startswith(b"for "):
        loop_source, _byte_offsets = _decode_utf8_with_byte_offsets(raw_header + b"\n    pass\n")
        try:
            loop_statement = ast.parse(loop_source).body[0]
        except (SyntaxError, ValueError):
            loop_statement = None
        if isinstance(loop_statement, ast.For) and _static_late_iter_truth(loop_statement.iter) is True:
            return True
    if raw_header.startswith(b"except"):
        outcome = _preceding_deterministic_try_outcome(candidate, header_start, exception_type_aliases)
        if outcome is None:
            return None
        outcome_type, exception_name = outcome
        if outcome_type != "exception":
            return False
        prior_handler_consumption = _preceding_handler_consumes_exception(
            candidate, header_start, exception_name, exception_type_aliases
        )
        if prior_handler_consumption is not False:
            return False if prior_handler_consumption is True else None
        return _deterministic_handler_catches_exception(raw_header, exception_name, exception_type_aliases)
    if header == b"else:":
        try_outcome = _preceding_deterministic_try_outcome(candidate, header_start, exception_type_aliases)
        if try_outcome is not None:
            return try_outcome[0] == "normal"
        loop_else = _preceding_literal_loop_else_value(candidate, header_start)
        if loop_else is not None:
            return loop_else
    if not raw_header.startswith(b"elif ") and header != b"else:":
        return None
    preceding_branches_false = _preceding_late_branch_guards_are_false(candidate, header_start)
    if raw_header.startswith(b"elif "):
        if guard_value is False or preceding_branches_false is False:
            return False
        if guard_value is True and preceding_branches_false is True:
            return True
        return None
    return preceding_branches_false


def _deterministic_abrupt_exception_name(code_line: bytes) -> str | None:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(code_line)
    try:
        statement = ast.parse(textwrap.dedent(source)).body[0]
    except (IndexError, RecursionError, SyntaxError, ValueError):
        return None
    if isinstance(statement, ast.Raise) and isinstance(statement.exc, ast.Call):
        reference = _simple_reference_name(statement.exc.func)
        return reference.rsplit(".", 1)[-1] if reference is not None else None
    if (
        isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.BinOp)
        and isinstance(statement.value.op, (ast.Div, ast.FloorDiv, ast.Mod))
    ):
        try:
            denominator = ast.literal_eval(statement.value.right)
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            return None
        if denominator == 0:
            return "ZeroDivisionError"
    return None


def _resolved_exception_name_before(candidate: bytes, offset: int, exception_name: str) -> str | None:
    resolved_name = exception_name
    known_exception_types = {
        name
        for name in dir(builtins)
        if isinstance((value := getattr(builtins, name)), type) and issubclass(value, BaseException)
    }
    source, _byte_offsets = _decode_utf8_with_byte_offsets(candidate[:offset].lstrip(b"\x00\xff"))
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return exception_name
    for statement in _deterministically_executed_statements(tree.body):
        if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
            continue
        target = statement.targets[0]
        if not isinstance(target, ast.Name) or target.id != resolved_name:
            continue
        value_reference = _simple_reference_name(statement.value)
        if value_reference is None or value_reference.rsplit(".", 1)[-1] not in known_exception_types:
            return None
        resolved_name = value_reference.rsplit(".", 1)[-1]
    return resolved_name


def _deterministic_handler_catches_exception(
    raw_header: bytes, exception_name: str | None, exception_type_aliases: dict[str, str] | None = None
) -> bool | None:
    if exception_name is None:
        return None
    source, _byte_offsets = _decode_utf8_with_byte_offsets(b"try:\n    pass\n" + raw_header + b"\n    pass\n")
    try:
        statement = ast.parse(source).body[0]
    except (RecursionError, SyntaxError, ValueError):
        return None
    if not isinstance(statement, ast.Try) or not statement.handlers:
        return None
    exception_type = statement.handlers[0].type
    if exception_type is None:
        return True
    raised_type = getattr(builtins, exception_name, None)
    if not isinstance(raised_type, type) or not issubclass(raised_type, BaseException):
        return None

    def handled_type_matches(node: ast.AST) -> bool | None:
        if isinstance(node, ast.Tuple):
            matches = [handled_type_matches(element) for element in node.elts]
            if any(match is True for match in matches):
                return True
            return False if all(match is False for match in matches) else None
        reference = _simple_reference_name(node)
        if reference is None:
            return None
        handled_name = (
            exception_type_aliases.get(reference)
            if exception_type_aliases is not None
            else reference.rsplit(".", 1)[-1]
        )
        if handled_name is None:
            return None
        handled_type = getattr(builtins, handled_name, None)
        if not isinstance(handled_type, type) or not issubclass(handled_type, BaseException):
            return None
        return issubclass(raised_type, handled_type)

    return handled_type_matches(exception_type)


def _preceding_handler_consumes_exception(
    candidate: bytes,
    header_start: int,
    exception_name: str | None,
    exception_type_aliases: dict[str, str] | None = None,
) -> bool | None:
    header_line = candidate[header_start : _line_end_offset(candidate, header_start)]
    header_indent = _line_indent_width(header_line)
    cursor = header_start
    preceding_handlers: list[bytes] = []
    while cursor > 0 and header_start - cursor < _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
        previous_start = candidate.rfind(b"\n", 0, max(0, cursor - 1)) + 1
        previous_line = candidate[previous_start:cursor]
        cursor = previous_start
        structural_line = _python_structural_line_bytes(previous_line).strip()
        if not structural_line:
            continue
        indent = _line_indent_width(previous_line)
        if indent < header_indent:
            return None
        if indent != header_indent:
            continue
        if structural_line == b"try:":
            break
        if structural_line.startswith(b"except"):
            preceding_handlers.append(structural_line)
            continue
        if not structural_line.startswith((b"else:", b"finally:")):
            return None
    for preceding_header in reversed(preceding_handlers):
        catches = _deterministic_handler_catches_exception(preceding_header, exception_name, exception_type_aliases)
        if catches is not False:
            return catches
    return False


def _preceding_deterministic_try_outcome(
    candidate: bytes, header_start: int, exception_type_aliases: dict[str, str] | None = None
) -> tuple[str, str | None] | None:
    header_line = candidate[header_start : _line_end_offset(candidate, header_start)]
    header_indent = _line_indent_width(header_line)
    cursor = header_start
    try_start: int | None = None
    while cursor > 0 and header_start - cursor < _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
        previous_start = candidate.rfind(b"\n", 0, max(0, cursor - 1)) + 1
        previous_line = candidate[previous_start:cursor]
        cursor = previous_start
        structural_line = _python_structural_line_bytes(previous_line).strip()
        if not structural_line:
            continue
        indent = _line_indent_width(previous_line)
        if indent < header_indent:
            return None
        if indent == header_indent:
            if structural_line == b"try:":
                try_start = previous_start
                break
            if not structural_line.startswith((b"except", b"else:", b"finally:")):
                return None
    if try_start is None:
        return None
    cursor = _line_end_offset(candidate, try_start)
    body_indent: int | None = None
    while cursor < header_start:
        statement_end = _line_end_offset(candidate, cursor)
        line = candidate[cursor:statement_end]
        cursor = statement_end
        structural_line = _python_structural_line_bytes(line).strip()
        if not structural_line:
            continue
        indent = _line_indent_width(line)
        if indent <= header_indent:
            break
        body_indent = indent if body_indent is None else body_indent
        if indent != body_indent:
            return None
        if structural_line == b"pass":
            continue
        exception_name = _deterministic_abrupt_exception_name(structural_line)
        if exception_name is not None:
            return (
                "exception",
                exception_type_aliases.get(exception_name)
                if exception_type_aliases is not None
                else _resolved_exception_name_before(candidate, try_start, exception_name),
            )
        return None
    return ("normal", None) if body_indent is not None else None


def _preceding_literal_loop_else_value(candidate: bytes, header_start: int) -> bool | None:
    header_line = candidate[header_start : _line_end_offset(candidate, header_start)]
    header_indent = _line_indent_width(header_line)
    cursor = header_start
    while cursor > 0 and header_start - cursor < _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
        previous_start = candidate.rfind(b"\n", 0, max(0, cursor - 1)) + 1
        previous_line = candidate[previous_start:cursor]
        cursor = previous_start
        structural_line = _python_structural_line_bytes(previous_line).strip()
        indent = _line_indent_width(previous_line)
        if not structural_line:
            continue
        if indent < header_indent:
            return None
        if indent == header_indent and structural_line.startswith(b"for "):
            loop_source, _byte_offsets = _decode_utf8_with_byte_offsets(structural_line + b"\n    pass\n")
            try:
                loop_statement = ast.parse(loop_source).body[0]
            except (SyntaxError, ValueError):
                return None
            if not isinstance(loop_statement, ast.For) or _static_late_iter_truth(loop_statement.iter) is None:
                return None
            loop_body = candidate[_line_end_offset(candidate, previous_start) : header_start]
            return None if re.search(rb"(?m)^\s*break\b", loop_body) is not None else True
        if indent == header_indent:
            return None
    return None


def _nested_exception_is_caught_before(
    candidate: bytes,
    abrupt_start: int,
    line_start: int,
    abrupt_headers: list[tuple[bytes, int]],
    exception_type_aliases: dict[str, str] | None = None,
) -> bool:
    exception_name = _deterministic_abrupt_exception_name(
        _python_structural_line_bytes(candidate[abrupt_start : _line_end_offset(candidate, abrupt_start)]).strip()
    )
    if exception_name is None:
        return False
    try_headers = [(header, start) for header, start in abrupt_headers if header == b"try:"]
    if not try_headers:
        return False
    _header, try_start = try_headers[0]
    try_indent = _line_indent_width(candidate[try_start : _line_end_offset(candidate, try_start)])
    cursor = _line_end_offset(candidate, abrupt_start)
    while cursor < line_start:
        statement_end = _line_end_offset(candidate, cursor)
        structural_line = _python_structural_line_bytes(candidate[cursor:statement_end]).strip()
        indent = _line_indent_width(candidate[cursor:statement_end])
        cursor = statement_end
        if indent != try_indent or not structural_line.startswith(b"except"):
            continue
        catches = _deterministic_handler_catches_exception(
            structural_line,
            exception_type_aliases.get(exception_name, exception_name)
            if exception_type_aliases is not None
            else exception_name,
            exception_type_aliases,
        )
        if catches is True:
            return True
        if catches is None:
            return False
    return False


def _suite_prefix_has_abrupt_exit(
    candidate: bytes,
    header_start: int,
    line_start: int,
    exception_type_aliases: dict[str, str] | None = None,
) -> bool:
    cursor = _line_end_offset(candidate, header_start)
    statement_indent = _line_indent_width(candidate[line_start : _line_end_offset(candidate, line_start)])
    while cursor < line_start:
        statement_end = _line_end_offset(candidate, cursor)
        prior_line = candidate[cursor:statement_end]
        structural_line = _python_structural_line_bytes(prior_line).strip()
        prior_indent = _line_indent_width(prior_line)
        definitely_abrupt = (
            structural_line.startswith((b"raise", b"return", b"break", b"continue"))
            or _deterministic_abrupt_exception_name(structural_line) is not None
        )
        if prior_indent == statement_indent and definitely_abrupt:
            return True
        if prior_indent > statement_indent and definitely_abrupt:
            abrupt_headers = [
                (header, start)
                for header, start in _late_binding_enclosing_headers(candidate, cursor, prior_line)
                if start >= header_start
            ]
            if (
                abrupt_headers
                and not _nested_exception_is_caught_before(
                    candidate, cursor, line_start, abrupt_headers, exception_type_aliases
                )
                and all(
                    _constant_late_header_value(candidate, header, start, exception_type_aliases) is True
                    for header, start in abrupt_headers
                )
            ):
                return True
        cursor = statement_end
    return False


def _preceding_late_branch_guards_are_false(candidate: bytes, header_start: int) -> bool | None:
    header_line_end = candidate.find(b"\n", header_start)
    header_line_end = len(candidate) if header_line_end < 0 else header_line_end + 1
    header_line = candidate[header_start:header_line_end]
    header_indent = len(header_line) - len(header_line.lstrip())
    cursor = header_start
    unknown_guard = False
    while cursor > 0 and header_start - cursor < _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
        previous_start = candidate.rfind(b"\n", 0, max(0, cursor - 1)) + 1
        previous_line = candidate[previous_start:cursor]
        cursor = previous_start
        structural_line = _python_structural_line_bytes(previous_line).strip()
        if not structural_line:
            continue
        previous_indent = len(previous_line) - len(previous_line.lstrip())
        if previous_indent != header_indent:
            continue
        if not structural_line.startswith((b"if ", b"elif ")):
            return None
        guard_line_end = candidate.find(b"\n", previous_start)
        guard_line_end = len(candidate) if guard_line_end < 0 else guard_line_end + 1
        raw_guard = candidate[previous_start:guard_line_end].strip()
        guard_match = re.fullmatch(rb"(?:if|elif)\s+(.+?)\s*:\s*(?:#.*)?", raw_guard)
        if guard_match is None:
            return None
        guard_source, _byte_offsets = _decode_utf8_with_byte_offsets(guard_match.group(1))
        try:
            expression = ast.parse(guard_source, mode="eval").body
        except (SyntaxError, ValueError):
            expression = None
        if not isinstance(expression, ast.Constant):
            unknown_guard = True
        elif bool(expression.value):
            return False
        if structural_line.startswith(b"if "):
            return None if unknown_guard else True
    return None


def _late_binding_statement_start(
    candidate: bytes,
    line_start: int,
    line: bytes,
    enclosing_headers: list[tuple[bytes, int]] | None = None,
    skip_class_header: bool = False,
) -> int:
    headers = (
        enclosing_headers
        if enclosing_headers is not None
        else _late_binding_enclosing_headers(candidate, line_start, line)
    )
    if not skip_class_header:
        return headers[-1][1] if headers else line_start
    for header, header_start in reversed(headers):
        if re.match(rb"\s*class\b", header) is None:
            return header_start
    return line_start


def _is_exhaustive_safe_late_binding(candidate: bytes, line_start: int, line: bytes, binding_name: str) -> bool:
    headers = _late_binding_enclosing_headers(candidate, line_start, line)
    if not headers:
        return False
    current_header, current_header_start = headers[0]
    if not current_header.startswith((b"elif ", b"else:")):
        return False
    header_line_end = candidate.find(b"\n", current_header_start)
    header_line_end = len(candidate) if header_line_end < 0 else header_line_end + 1
    header_line = candidate[current_header_start:header_line_end]
    header_indent = len(header_line) - len(header_line.lstrip())
    chain_start = current_header_start
    cursor = current_header_start
    while cursor > 0 and current_header_start - cursor < _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
        previous_start = candidate.rfind(b"\n", 0, max(0, cursor - 1)) + 1
        previous_line = candidate[previous_start:cursor]
        cursor = previous_start
        structural_line = _python_structural_line_bytes(previous_line).strip()
        if not structural_line:
            continue
        previous_indent = len(previous_line) - len(previous_line.lstrip())
        if previous_indent != header_indent:
            continue
        if structural_line.startswith(b"elif "):
            chain_start = previous_start
            continue
        if structural_line.startswith(b"if "):
            chain_start = previous_start
            break
        return False
    if chain_start == current_header_start:
        return False
    preceding_context = candidate[max(0, chain_start - _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES) : chain_start]
    if any(
        _simple_late_binding_name(_python_structural_line_bytes(previous_line)) == "print"
        for previous_line in preceding_context.splitlines(keepends=True)
    ):
        return False
    source, _byte_offsets = _decode_utf8_with_byte_offsets(candidate[chain_start : line_start + len(line)])
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return False
    if len(tree.body) != 1 or not isinstance(tree.body[0], ast.If):
        return False

    def body_assigns_print(body: list[ast.stmt]) -> bool:
        for index in range(len(body) - 1, -1, -1):
            statement = body[index]
            if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
                continue
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            if binding_name not in {name for target in targets for name in _assignment_target_names(target)}:
                continue
            return (
                isinstance(statement.value, ast.Name)
                and statement.value.id == "print"
                and all(isinstance(trailing, ast.Pass) for trailing in body[index + 1 :])
            )
        return False

    def exhaustive_safe_if(statement: ast.If) -> bool:
        if not body_assigns_print(statement.body):
            return False
        if isinstance(statement.test, ast.Constant) and bool(statement.test.value):
            return True
        if len(statement.orelse) == 1 and isinstance(statement.orelse[0], ast.If):
            return exhaustive_safe_if(statement.orelse[0])
        return bool(statement.orelse) and body_assigns_print(statement.orelse)

    return exhaustive_safe_if(tree.body[0])


def _is_exhaustive_noncanonical_helper_late_binding(
    candidate: bytes, line_start: int, line: bytes, binding_name: str
) -> bool:
    headers = _late_binding_enclosing_headers(candidate, line_start, line)
    if not headers:
        return False
    current_header, current_header_start = headers[0]
    if not current_header.startswith((b"elif ", b"else:")):
        return False
    header_line_end = candidate.find(b"\n", current_header_start)
    header_line_end = len(candidate) if header_line_end < 0 else header_line_end + 1
    header_line = candidate[current_header_start:header_line_end]
    header_indent = len(header_line) - len(header_line.lstrip())
    chain_start = current_header_start
    cursor = current_header_start
    while cursor > 0 and current_header_start - cursor < _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
        previous_start = candidate.rfind(b"\n", 0, max(0, cursor - 1)) + 1
        previous_line = candidate[previous_start:cursor]
        cursor = previous_start
        structural_line = _python_structural_line_bytes(previous_line).strip()
        if not structural_line:
            continue
        previous_indent = len(previous_line) - len(previous_line.lstrip())
        if previous_indent != header_indent:
            continue
        if structural_line.startswith(b"elif "):
            chain_start = previous_start
            continue
        if structural_line.startswith(b"if "):
            chain_start = previous_start
            break
        return False
    if chain_start == current_header_start:
        return False
    source, _byte_offsets = _decode_utf8_with_byte_offsets(candidate[chain_start : line_start + len(line)])
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return False
    if len(tree.body) != 1 or not isinstance(tree.body[0], ast.If):
        return False

    def body_assigns_noncanonical_helper(body: list[ast.stmt]) -> bool:
        for index in range(len(body) - 1, -1, -1):
            statement = body[index]
            if not isinstance(statement, (ast.Assign, ast.AnnAssign)):
                continue
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            if binding_name not in {name for target in targets for name in _assignment_target_names(target)}:
                continue
            return isinstance(statement.value, ast.Lambda) and all(
                isinstance(trailing, ast.Pass) for trailing in body[index + 1 :]
            )
        return False

    def exhaustive_noncanonical_if(statement: ast.If) -> bool:
        if not body_assigns_noncanonical_helper(statement.body):
            return False
        if isinstance(statement.test, ast.Constant) and bool(statement.test.value):
            return True
        if len(statement.orelse) == 1 and isinstance(statement.orelse[0], ast.If):
            return exhaustive_noncanonical_if(statement.orelse[0])
        return bool(statement.orelse) and body_assigns_noncanonical_helper(statement.orelse)

    return exhaustive_noncanonical_if(tree.body[0])


def _late_binding_enclosing_headers(candidate: bytes, line_start: int, line: bytes) -> list[tuple[bytes, int]]:
    if not line[:1].isspace():
        return []
    headers: list[tuple[bytes, int]] = []
    line_indent = len(line) - len(line.lstrip())
    cursor = line_start
    while cursor > 0 and line_start - cursor < _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
        previous_start = candidate.rfind(b"\n", 0, max(0, cursor - 1)) + 1
        previous_line = candidate[previous_start:cursor]
        cursor = previous_start
        structural_line = _python_structural_line_bytes(previous_line).strip()
        if not structural_line:
            continue
        previous_indent = len(previous_line) - len(previous_line.lstrip())
        if previous_indent >= line_indent:
            continue
        if structural_line.endswith(b":"):
            headers.append((structural_line, previous_start))
            line_indent = previous_indent
            continue
        break
    return headers


def _definite_late_shadow_name(line: bytes, code_line: bytes) -> str | None:
    if line[:1].isspace():
        return None
    match = re.match(rb"\s*(?:class|def|async\s+def)\s+([A-Za-z_]\w*)\b", code_line)
    if match is None:
        match = re.fullmatch(rb"\s*del\s+([A-Za-z_]\w*)\s*", code_line)
    return match.group(1).decode("utf-8") if match is not None else None


def _priority_alias_shadow_segment_end(candidate: bytes, line: bytes, line_end: int) -> int:
    structural_line = _python_structural_line_bytes(line)
    if not structural_line.rstrip().endswith(b":"):
        return line_end
    header_indent = _line_indent_width(line)
    segment_end = line_end
    body_seen = False
    next_line_start = line_end
    while next_line_start < len(candidate):
        next_line_end = candidate.find(b"\n", next_line_start)
        if next_line_end == -1:
            next_line_end = len(candidate)
        else:
            next_line_end += 1
        next_line = candidate[next_line_start:next_line_end]
        next_structural_line = _python_structural_line_bytes(next_line)
        next_stripped = next_structural_line.strip()
        next_indent = _line_indent_width(next_line)
        if next_stripped and next_indent <= header_indent:
            break
        segment_end = next_line_end
        if next_stripped:
            body_seen = True
        next_line_start = next_line_end
    return segment_end if body_seen else line_end


def _is_inert_scalar_late_binding(code_line: bytes) -> bool:
    return (
        re.fullmatch(
            rb"\s*[A-Za-z_]\w*\s*(?::[^=\n]+)?=\s*(?:None|True|False|[-+]?(?:\d+(?:\.\d*)?|\.\d+))\s*",
            code_line,
        )
        is not None
    )


def _python_identifier_names(statement: bytes) -> set[str]:
    return {identifier.decode("utf-8") for identifier in re.findall(rb"\b[A-Za-z_]\w*\b", statement)}


def _simple_late_assignment_value_reference(statement: bytes) -> str | None:
    simple_assignment = re.fullmatch(
        rb"\s*[A-Za-z_]\w*\s*(?::[^=\n]+)?=\s*(?:\(\s*)*"
        rb"(?P<reference>[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)(?:\s*\))*\s*",
        statement.lstrip(b"\x00\xff").rstrip(),
    )
    if simple_assignment is not None:
        return re.sub(rb"\s+", b"", simple_assignment.group("reference")).decode("utf-8")

    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return None
    if len(tree.body) != 1:
        return None
    assignment = tree.body[0]
    if isinstance(assignment, ast.Assign) and len(assignment.targets) == 1:
        return _simple_reference_name(assignment.value)
    if isinstance(assignment, ast.AnnAssign) and assignment.value is not None:
        return _simple_reference_name(assignment.value)
    return None


def _builtin_dict_attribute_write_state(
    line: bytes,
    builtins_alias_names: set[str],
    builtin_dict_descriptor_aliases: set[str],
    shadowed_descriptor_names: set[str],
    builtin_dict_mapping_aliases: set[str],
    uncertain_builtin_dict_mapping_aliases: set[str],
    builtin_dict_mapping_update_aliases: set[str],
    uncertain_builtin_dict_mapping_update_aliases: set[str],
    builtin_dict_mapping_setitem_aliases: set[str],
    uncertain_builtin_dict_mapping_setitem_aliases: set[str],
    builtin_dict_descriptor_setitem_aliases: set[str],
    shadowed_builtin_helper_names: set[str],
    canonical_builtin_helper_aliases: dict[str, str],
    uncertain_canonical_builtin_helper_aliases: set[str],
) -> tuple[bool, bool] | None:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(line.lstrip(b"\x00\xff"))
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return None

    def resolves_builtin_descriptor(value: ast.AST) -> bool:
        reference = _simple_reference_name(value)
        return reference in builtin_dict_descriptor_aliases or (
            reference is not None
            and reference.endswith(".dict")
            and reference.removesuffix(".dict") in builtins_alias_names
            and "builtins.dict" not in shadowed_descriptor_names
        )

    def is_builtins_mapping(node: ast.AST) -> bool:
        helper_reference = _simple_reference_name(node.func) if isinstance(node, ast.Call) else None
        return (
            (isinstance(node, ast.Name) and node.id in builtin_dict_mapping_aliases)
            or (
                isinstance(node, ast.Attribute)
                and node.attr == "__dict__"
                and isinstance(node.value, ast.Name)
                and node.value.id in builtins_alias_names
            )
            or (
                isinstance(node, ast.Call)
                and canonical_builtin_helper_aliases.get(helper_reference or "") == "vars"
                and helper_reference not in shadowed_builtin_helper_names
                and ("." not in (helper_reference or "") or "builtins.vars" not in shadowed_builtin_helper_names)
                and len(node.args) == 1
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id in builtins_alias_names
            )
        )

    def mapping_is_uncertain(node: ast.AST) -> bool:
        helper_reference = _simple_reference_name(node.func) if isinstance(node, ast.Call) else None
        return (isinstance(node, ast.Name) and node.id in uncertain_builtin_dict_mapping_aliases) or (
            isinstance(node, ast.Call) and helper_reference in uncertain_canonical_builtin_helper_aliases
        )

    for statement in _deterministically_executed_statements(tree.body):
        targets: tuple[ast.AST, ...] = ()
        value: ast.AST | None = None
        if isinstance(statement, ast.Assign):
            targets = tuple(statement.targets)
            value = statement.value
        elif isinstance(statement, ast.AnnAssign):
            targets = (statement.target,)
            value = statement.value
        if value is not None:
            for target in targets:
                is_attribute_target = (
                    isinstance(target, ast.Attribute)
                    and target.attr == "dict"
                    and isinstance(target.value, ast.Name)
                    and target.value.id in builtins_alias_names
                )
                is_mapping_target = (
                    isinstance(target, ast.Subscript)
                    and _static_getattr_member_name(target.slice) == "dict"
                    and is_builtins_mapping(target.value)
                )
                if not (is_attribute_target or is_mapping_target):
                    continue
                uncertain_write = isinstance(target, ast.Subscript) and mapping_is_uncertain(target.value)
                return resolves_builtin_descriptor(value), uncertain_write
        for node in ast.walk(statement):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            if (
                node.func.attr == "__setitem__"
                and is_builtins_mapping(node.func.value)
                and len(node.args) >= 2
                and _static_getattr_member_name(node.args[0]) == "dict"
            ):
                return resolves_builtin_descriptor(node.args[1]), mapping_is_uncertain(node.func.value)
            descriptor_name = _static_builtin_dict_descriptor_name(
                node.func.value,
                builtins_alias_names,
                builtin_dict_descriptor_aliases,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            )
            is_descriptor_setitem = (
                node.func.attr == "__setitem__"
                and descriptor_name is not None
                and descriptor_name not in shadowed_descriptor_names
                and len(node.args) >= 3
                and is_builtins_mapping(node.args[0])
                and _static_getattr_member_name(node.args[1]) == "dict"
            )
            if is_descriptor_setitem:
                return resolves_builtin_descriptor(node.args[2]), mapping_is_uncertain(node.args[0])
            is_mapping_update = node.func.attr == "update" and is_builtins_mapping(node.func.value)
            if not is_mapping_update:
                continue
            for keyword in node.keywords:
                if keyword.arg == "dict":
                    return resolves_builtin_descriptor(keyword.value), mapping_is_uncertain(node.func.value)
                if keyword.arg is None and isinstance(keyword.value, ast.Dict):
                    for key, update_value in zip(keyword.value.keys, keyword.value.values, strict=True):
                        if key is not None and _static_getattr_member_name(key) == "dict":
                            return resolves_builtin_descriptor(update_value), mapping_is_uncertain(node.func.value)
            for argument in node.args:
                if isinstance(argument, ast.Dict):
                    for key, update_value in zip(argument.keys, argument.values, strict=True):
                        if key is not None and _static_getattr_member_name(key) == "dict":
                            return resolves_builtin_descriptor(update_value), mapping_is_uncertain(node.func.value)
        for node in ast.walk(statement):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            if node.func.id in builtin_dict_mapping_setitem_aliases:
                if len(node.args) >= 2 and _static_getattr_member_name(node.args[0]) == "dict":
                    return (
                        resolves_builtin_descriptor(node.args[1]),
                        node.func.id in uncertain_builtin_dict_mapping_setitem_aliases,
                    )
            elif node.func.id in builtin_dict_descriptor_setitem_aliases:
                if (
                    len(node.args) >= 3
                    and is_builtins_mapping(node.args[0])
                    and _static_getattr_member_name(node.args[1]) == "dict"
                ):
                    return resolves_builtin_descriptor(node.args[2]), mapping_is_uncertain(node.args[0])
            elif node.func.id in builtin_dict_mapping_update_aliases:
                for keyword in node.keywords:
                    if keyword.arg == "dict":
                        return (
                            resolves_builtin_descriptor(keyword.value),
                            node.func.id in uncertain_builtin_dict_mapping_update_aliases,
                        )
                    if keyword.arg is None and isinstance(keyword.value, ast.Dict):
                        for key, update_value in zip(keyword.value.keys, keyword.value.values, strict=True):
                            if key is not None and _static_getattr_member_name(key) == "dict":
                                return (
                                    resolves_builtin_descriptor(update_value),
                                    node.func.id in uncertain_builtin_dict_mapping_update_aliases,
                                )
                for argument in node.args:
                    if isinstance(argument, ast.Dict):
                        for key, update_value in zip(argument.keys, argument.values, strict=True):
                            if key is not None and _static_getattr_member_name(key) == "dict":
                                return (
                                    resolves_builtin_descriptor(update_value),
                                    node.func.id in uncertain_builtin_dict_mapping_update_aliases,
                                )
    return None


def _builtin_helper_attribute_write_state(
    statement: bytes,
    builtins_alias_names: set[str],
    builtin_dict_mapping_aliases: set[str],
    uncertain_builtin_dict_mapping_aliases: set[str],
    builtin_dict_mapping_update_aliases: set[str],
    uncertain_builtin_dict_mapping_update_aliases: set[str],
    builtin_dict_mapping_setitem_aliases: set[str],
    uncertain_builtin_dict_mapping_setitem_aliases: set[str],
    builtin_dict_descriptor_aliases: set[str],
    shadowed_descriptor_names: set[str],
    shadowed_builtin_helper_names: set[str],
    uncertain_builtin_helper_names: set[str],
    canonical_builtin_helper_aliases: dict[str, str],
    uncertain_canonical_builtin_helper_aliases: set[str],
    *,
    evaluate_annotations: bool = True,
) -> tuple[str, bool, bool] | None:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
    tree = _parse_late_replay_tree(source)
    if tree is None:
        return None

    def helper_name(node: ast.AST) -> str | None:
        name = _static_getattr_member_name(node)
        return name if name in {"getattr", "vars", "setattr", "delattr"} else None

    def is_builtins_mapping(node: ast.AST) -> bool:
        helper_reference = _simple_reference_name(node.func) if isinstance(node, ast.Call) else None
        return (
            (isinstance(node, ast.Name) and node.id in builtin_dict_mapping_aliases)
            or (
                isinstance(node, ast.Attribute)
                and node.attr == "__dict__"
                and isinstance(node.value, ast.Name)
                and node.value.id in builtins_alias_names
            )
            or (
                isinstance(node, ast.Call)
                and canonical_builtin_helper_aliases.get(helper_reference or "") == "vars"
                and helper_reference not in shadowed_builtin_helper_names
                and ("." not in (helper_reference or "") or "builtins.vars" not in shadowed_builtin_helper_names)
                and len(node.args) == 1
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id in builtins_alias_names
            )
        )

    def reference_is_uncertain(reference: str | None, helper_name: str) -> bool:
        return reference in uncertain_builtin_helper_names | uncertain_canonical_builtin_helper_aliases or (
            "." in (reference or "") and f"builtins.{helper_name}" in uncertain_builtin_helper_names
        )

    def mapping_is_uncertain(node: ast.AST) -> bool:
        helper_reference = _simple_reference_name(node.func) if isinstance(node, ast.Call) else None
        return (isinstance(node, ast.Name) and node.id in uncertain_builtin_dict_mapping_aliases) or (
            isinstance(node, ast.Call) and reference_is_uncertain(helper_reference, "vars")
        )

    def is_canonical_helper(value: ast.AST, target_helper: str) -> tuple[bool, bool]:
        reference = _simple_reference_name(value)
        if (
            canonical_builtin_helper_aliases.get(reference or "") != target_helper
            or reference in shadowed_builtin_helper_names
            or ("." in (reference or "") and f"builtins.{target_helper}" in shadowed_builtin_helper_names)
        ):
            return False, False
        return True, reference_is_uncertain(reference, target_helper)

    def write_result(
        target_helper: str, value: ast.AST | None = None, *, operation_is_uncertain: bool = False
    ) -> tuple[str, bool, bool]:
        if value is None:
            return target_helper, False, operation_is_uncertain
        restores_helper, value_is_uncertain = is_canonical_helper(value, target_helper)
        return target_helper, restores_helper, operation_is_uncertain or value_is_uncertain

    for executed_statement in _deterministically_executed_statements(tree.body):
        if (
            isinstance(executed_statement, ast.AugAssign)
            and isinstance(executed_statement.op, ast.BitOr)
            and is_builtins_mapping(executed_statement.target)
            and isinstance(executed_statement.value, ast.Dict)
        ):
            for key in executed_statement.value.keys:
                if key is not None and (updated_helper := helper_name(key)) is not None:
                    return write_result(
                        updated_helper, operation_is_uncertain=mapping_is_uncertain(executed_statement.target)
                    )
        if (
            isinstance(executed_statement, (ast.For, ast.AsyncFor))
            and _static_late_iter_truth(executed_statement.iter) is not False
        ):
            target_nodes = [executed_statement.target]
        elif isinstance(executed_statement, (ast.With, ast.AsyncWith)):
            target_nodes = [item.optional_vars for item in executed_statement.items if item.optional_vars is not None]
        else:
            target_nodes = []
        for target in target_nodes:
            for nested_target in ast.walk(target):
                if (
                    isinstance(nested_target, ast.Attribute)
                    and nested_target.attr in {"getattr", "vars", "setattr", "delattr"}
                    and isinstance(nested_target.value, ast.Name)
                    and nested_target.value.id in builtins_alias_names
                ):
                    return write_result(nested_target.attr)
                if isinstance(nested_target, ast.Subscript) and is_builtins_mapping(nested_target.value):
                    nested_helper = helper_name(nested_target.slice)
                    if nested_helper is not None:
                        return write_result(
                            nested_helper, operation_is_uncertain=mapping_is_uncertain(nested_target.value)
                        )
        if not isinstance(executed_statement, (ast.Assign, ast.AnnAssign)) or executed_statement.value is None:
            continue
        targets = (
            executed_statement.targets if isinstance(executed_statement, ast.Assign) else [executed_statement.target]
        )
        for target in targets:
            target_helper: str | None = None
            if (
                isinstance(target, ast.Attribute)
                and target.attr in {"getattr", "vars", "setattr", "delattr"}
                and isinstance(target.value, ast.Name)
                and target.value.id in builtins_alias_names
            ):
                target_helper = target.attr
            elif isinstance(target, ast.Subscript) and is_builtins_mapping(target.value):
                target_helper = helper_name(target.slice)
            if target_helper is not None:
                return write_result(
                    target_helper,
                    executed_statement.value,
                    operation_is_uncertain=isinstance(target, ast.Subscript) and mapping_is_uncertain(target.value),
                )
            if isinstance(target, (ast.Tuple, ast.List)):
                for nested_target in ast.walk(target):
                    if (
                        isinstance(nested_target, ast.Attribute)
                        and nested_target.attr in {"getattr", "vars", "setattr", "delattr"}
                        and isinstance(nested_target.value, ast.Name)
                        and nested_target.value.id in builtins_alias_names
                    ):
                        return write_result(nested_target.attr)
                    if isinstance(nested_target, ast.Subscript) and is_builtins_mapping(nested_target.value):
                        nested_helper = helper_name(nested_target.slice)
                        if nested_helper is not None:
                            return write_result(
                                nested_helper, operation_is_uncertain=mapping_is_uncertain(nested_target.value)
                            )
    for statement_node in _deterministically_executed_statements(tree.body):
        for value in _deterministically_evaluated_statement_expressions(
            statement_node, evaluate_annotations=evaluate_annotations
        ):
            for call in _deterministically_executed_expression_calls(value):
                helper_reference = _simple_reference_name(call.func)
                if (
                    canonical_builtin_helper_aliases.get(helper_reference or "") == "setattr"
                    and helper_reference not in shadowed_builtin_helper_names
                    and ("." not in (helper_reference or "") or "builtins.setattr" not in shadowed_builtin_helper_names)
                    and len(call.args) >= 3
                    and isinstance(call.args[0], ast.Name)
                    and call.args[0].id in builtins_alias_names
                    and (target_helper := helper_name(call.args[1])) is not None
                ):
                    return write_result(
                        target_helper,
                        call.args[2],
                        operation_is_uncertain=reference_is_uncertain(helper_reference, "setattr"),
                    )
                if not isinstance(call.func, ast.Attribute):
                    mapping_method = None
                    mapping_arguments = call.args
                    mapping_operation_is_uncertain = False
                else:
                    mapping_method = call.func.attr
                    mapping_arguments = call.args
                    targets_mapping = is_builtins_mapping(call.func.value)
                    mapping_operation_is_uncertain = mapping_is_uncertain(call.func.value)
                    descriptor_reference = _simple_reference_name(call.func.value)
                    if (
                        not targets_mapping
                        and descriptor_reference in builtin_dict_descriptor_aliases
                        and descriptor_reference not in shadowed_descriptor_names
                        and call.args
                        and is_builtins_mapping(call.args[0])
                    ):
                        targets_mapping = True
                        mapping_arguments = call.args[1:]
                        mapping_operation_is_uncertain = mapping_is_uncertain(call.args[0])
                    if not targets_mapping:
                        mapping_method = None
                if (
                    mapping_method == "__setitem__"
                    and len(mapping_arguments) >= 2
                    and (target_helper := helper_name(mapping_arguments[0])) is not None
                ):
                    return write_result(
                        target_helper, mapping_arguments[1], operation_is_uncertain=mapping_operation_is_uncertain
                    )
                if mapping_method != "update":
                    continue
                for keyword in call.keywords:
                    if keyword.arg in {"getattr", "vars", "setattr", "delattr"}:
                        return write_result(
                            keyword.arg, keyword.value, operation_is_uncertain=mapping_operation_is_uncertain
                        )
                    if keyword.arg is None and isinstance(keyword.value, ast.Dict):
                        for key, update_value in zip(keyword.value.keys, keyword.value.values, strict=True):
                            if key is not None and (target_helper := helper_name(key)) is not None:
                                return write_result(
                                    target_helper, update_value, operation_is_uncertain=mapping_operation_is_uncertain
                                )
                for argument in mapping_arguments:
                    if isinstance(argument, ast.Dict):
                        for key, update_value in zip(argument.keys, argument.values, strict=True):
                            if key is not None and (target_helper := helper_name(key)) is not None:
                                return write_result(
                                    target_helper, update_value, operation_is_uncertain=mapping_operation_is_uncertain
                                )
            for call in _deterministically_executed_expression_calls(value):
                if not isinstance(call.func, ast.Name):
                    continue
                if call.func.id in builtin_dict_mapping_setitem_aliases:
                    if len(call.args) >= 2 and (target_helper := helper_name(call.args[0])) is not None:
                        return write_result(
                            target_helper,
                            call.args[1],
                            operation_is_uncertain=call.func.id in uncertain_builtin_dict_mapping_setitem_aliases,
                        )
                elif call.func.id in builtin_dict_mapping_update_aliases:
                    mapping_operation_is_uncertain = call.func.id in uncertain_builtin_dict_mapping_update_aliases
                    for keyword in call.keywords:
                        if keyword.arg in {"getattr", "vars", "setattr", "delattr"}:
                            return write_result(
                                keyword.arg, keyword.value, operation_is_uncertain=mapping_operation_is_uncertain
                            )
                        if keyword.arg is None and isinstance(keyword.value, ast.Dict):
                            for key, update_value in zip(keyword.value.keys, keyword.value.values, strict=True):
                                if key is not None and (target_helper := helper_name(key)) is not None:
                                    return write_result(
                                        target_helper,
                                        update_value,
                                        operation_is_uncertain=mapping_operation_is_uncertain,
                                    )
                    for argument in call.args:
                        if isinstance(argument, ast.Dict):
                            for key, update_value in zip(argument.keys, argument.values, strict=True):
                                if key is not None and (target_helper := helper_name(key)) is not None:
                                    return write_result(
                                        target_helper,
                                        update_value,
                                        operation_is_uncertain=mapping_operation_is_uncertain,
                                    )
    return None


def _statement_uses_uncertain_builtin_helper(statement: bytes, uncertain_builtin_helper_names: set[str]) -> bool:
    if not uncertain_builtin_helper_names:
        return False
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return False
    return any(
        isinstance(node, ast.Call) and _simple_reference_name(node.func) in uncertain_builtin_helper_names
        for node in ast.walk(tree)
    )


def _builtin_helper_delete_state(statement: bytes, builtins_alias_names: set[str]) -> tuple[str, bool] | None:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return None
    for node in ast.walk(tree):
        if not isinstance(node, ast.Delete):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id in {"getattr", "vars", "setattr", "delattr"}:
                return target.id, True
            if (
                isinstance(target, ast.Attribute)
                and target.attr in {"getattr", "vars", "setattr", "delattr"}
                and isinstance(target.value, ast.Name)
                and target.value.id in builtins_alias_names
            ):
                return f"builtins.{target.attr}", False
    return None


def _late_assignment_binds_builtins_mapping(
    statement: bytes,
    builtins_alias_names: set[str],
    builtin_dict_mapping_aliases: set[str],
    shadowed_builtin_helper_names: set[str],
    canonical_builtin_helper_aliases: dict[str, str],
) -> bool:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return False
    if len(tree.body) != 1 or not isinstance(tree.body[0], ast.Assign):
        return False
    value = tree.body[0].value
    helper_reference = _simple_reference_name(value.func) if isinstance(value, ast.Call) else None
    return (
        (isinstance(value, ast.Name) and value.id in builtin_dict_mapping_aliases)
        or (
            isinstance(value, ast.Attribute)
            and value.attr == "__dict__"
            and isinstance(value.value, ast.Name)
            and value.value.id in builtins_alias_names
        )
        or (
            isinstance(value, ast.Call)
            and canonical_builtin_helper_aliases.get(helper_reference or "") == "vars"
            and helper_reference not in shadowed_builtin_helper_names
            and ("." not in (helper_reference or "") or "builtins.vars" not in shadowed_builtin_helper_names)
            and len(value.args) == 1
            and isinstance(value.args[0], ast.Name)
            and value.args[0].id in builtins_alias_names
        )
    )


def _late_assignment_builtin_update_kind(
    statement: bytes,
    builtins_alias_names: set[str],
    builtin_dict_descriptor_aliases: set[str],
    blocked_descriptor_names: set[str],
    shadowed_builtin_helper_names: set[str],
    builtin_dict_mapping_aliases: set[str],
    canonical_builtin_helper_aliases: dict[str, str],
) -> str | None:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return None
    if len(tree.body) != 1:
        return None
    assignment = tree.body[0]
    if (isinstance(assignment, ast.Assign) and len(assignment.targets) == 1) or (
        isinstance(assignment, ast.AnnAssign) and assignment.value is not None
    ):
        value = assignment.value
    else:
        return None
    if not isinstance(value, ast.Attribute) or value.attr not in {"update", "__ior__", "__setitem__", "setdefault"}:
        return None
    descriptor_name = _static_builtin_dict_descriptor_name(
        value.value,
        builtins_alias_names,
        builtin_dict_descriptor_aliases,
        shadowed_builtin_helper_names,
        canonical_builtin_helper_aliases,
    )
    if descriptor_name is not None and descriptor_name not in blocked_descriptor_names:
        if value.attr in {"update", "__ior__"}:
            return "descriptor"
        return "descriptor_setdefault" if value.attr == "setdefault" else "descriptor_setitem"
    helper_reference = _simple_reference_name(value.value.func) if isinstance(value.value, ast.Call) else None
    if (
        (isinstance(value.value, ast.Name) and value.value.id in builtin_dict_mapping_aliases)
        or (
            isinstance(value.value, ast.Attribute)
            and value.value.attr == "__dict__"
            and isinstance(value.value.value, ast.Name)
            and value.value.value.id in builtins_alias_names
        )
        or (
            isinstance(value.value, ast.Call)
            and canonical_builtin_helper_aliases.get(helper_reference or "") == "vars"
            and helper_reference not in shadowed_builtin_helper_names
            and ("." not in (helper_reference or "") or "builtins.vars" not in shadowed_builtin_helper_names)
            and len(value.value.args) == 1
            and isinstance(value.value.args[0], ast.Name)
            and value.value.args[0].id in builtins_alias_names
        )
    ):
        if value.attr in {"update", "__ior__"}:
            return "mapping"
        return "mapping_setitem"
    return None


def _alias_reference_root_names(node: ast.AST) -> set[str]:
    if isinstance(node, ast.Name):
        return {node.id}
    if isinstance(node, (ast.Attribute, ast.Subscript)):
        return _alias_reference_root_names(node.value)
    if (
        isinstance(node, ast.Call)
        and _simple_reference_name(node.func) in {"getattr", "builtins.getattr"}
        and node.args
    ):
        return _alias_reference_root_names(node.args[0])
    if isinstance(node, ast.IfExp):
        return _alias_reference_root_names(node.body) | _alias_reference_root_names(node.orelse)
    if isinstance(node, ast.BoolOp):
        return {root for value in node.values for root in _alias_reference_root_names(value)}
    return set()


def _alias_binding_dependency_names(statement: bytes) -> set[str]:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement)
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (SyntaxError, ValueError):
        return set()
    dependencies: set[str] = set()
    for _target, value in _assignment_targets_and_values_in_tree(tree):
        dependencies.update(_alias_reference_root_names(value))
    return dependencies


def _assignment_value_dependency_names(statement: bytes) -> set[str]:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement)
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (SyntaxError, ValueError):
        return set()
    dependencies: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            continue
        if node.value is not None:
            dependencies.update(_alias_reference_root_names(node.value))
    return dependencies


def _assignment_may_bind_priority_alias(
    statement: bytes, relevant_names: set[str], shadowed_truthy_builtin_names: set[str]
) -> bool:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement)
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (SyntaxError, ValueError):
        return False

    def expression_may_bind_priority_alias(value: ast.AST) -> bool:
        if isinstance(value, ast.IfExp):
            selected_value = None
            if isinstance(value.test, ast.Constant):
                selected_value = value.body if bool(value.test.value) else value.orelse
            return (
                expression_may_bind_priority_alias(selected_value)
                if selected_value is not None
                else any(expression_may_bind_priority_alias(branch) for branch in (value.body, value.orelse))
            )
        if isinstance(value, ast.BoolOp):
            if isinstance(value.op, ast.Or):
                for operand in value.values:
                    if expression_may_bind_priority_alias(operand):
                        return True
                    if _definitely_truthy_safe_expression(operand, relevant_names, shadowed_truthy_builtin_names):
                        return False
                    if isinstance(operand, ast.Constant) and not bool(operand.value):
                        continue
                    return any(expression_may_bind_priority_alias(branch) for branch in value.values[1:])
                return False
            for operand in value.values[:-1]:
                if expression_may_bind_priority_alias(operand):
                    continue
                if isinstance(operand, ast.Constant) and not bool(operand.value):
                    return False
                if _definitely_truthy_safe_expression(operand, relevant_names, shadowed_truthy_builtin_names):
                    continue
                return any(expression_may_bind_priority_alias(branch) for branch in value.values[1:])
            return expression_may_bind_priority_alias(value.values[-1])
        return not _alias_reference_root_names(value).isdisjoint(relevant_names)

    for _target, value in _assignment_targets_and_values_in_tree(tree):
        if isinstance(value, (ast.IfExp, ast.BoolOp)) and expression_may_bind_priority_alias(value):
            return True
    return False


def _definitely_truthy_safe_expression(
    value: ast.AST, relevant_names: set[str], shadowed_truthy_builtin_names: set[str]
) -> bool:
    if isinstance(value, ast.Constant):
        return bool(value.value)
    return (
        isinstance(value, ast.Name)
        and value.id == "print"
        and value.id not in relevant_names
        and value.id not in shadowed_truthy_builtin_names
    )


def _late_mutated_truthy_builtin_names(
    statement: bytes,
    builtins_alias_names: set[str],
    shadowed_builtin_helper_names: set[str],
    *,
    builtin_dict_mapping_aliases: set[str] | None = None,
    builtin_dict_descriptor_aliases: set[str] | None = None,
    builtin_dict_mapping_update_aliases: set[str] | None = None,
    builtin_dict_mapping_setitem_aliases: set[str] | None = None,
    shadowed_descriptor_names: set[str] | None = None,
    canonical_builtin_helper_aliases: dict[str, str] | None = None,
    evaluate_annotations: bool = True,
) -> set[str]:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement.lstrip(b"\x00\xff"))
    tree = _parse_late_replay_tree(source)
    if tree is None:
        return set()

    mutation_sensitive_builtins = {"print", "len", *_EAGER_LATE_GENERATOR_CONSUMERS}
    mutated_names = _deterministically_executed_defined_names(
        statement, evaluate_annotations=evaluate_annotations
    ).intersection(mutation_sensitive_builtins)
    canonical_helpers = canonical_builtin_helper_aliases or {
        "vars": "vars",
        "builtins.vars": "vars",
        "setattr": "setattr",
        "builtins.setattr": "setattr",
    }

    def is_builtin_mapping(node: ast.AST) -> bool:
        helper_reference = _simple_reference_name(node.func) if isinstance(node, ast.Call) else None
        return (
            (isinstance(node, ast.Name) and node.id in (builtin_dict_mapping_aliases or set()))
            or (
                isinstance(node, ast.Attribute)
                and node.attr == "__dict__"
                and isinstance(node.value, ast.Name)
                and node.value.id in builtins_alias_names
            )
            or (
                isinstance(node, ast.Call)
                and canonical_helpers.get(helper_reference or "") == "vars"
                and helper_reference not in shadowed_builtin_helper_names
                and ("." not in (helper_reference or "") or "builtins.vars" not in shadowed_builtin_helper_names)
                and len(node.args) == 1
                and not node.keywords
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id in builtins_alias_names
            )
        )

    def record_target(target: ast.AST) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                record_target(element)
        elif isinstance(target, ast.Starred):
            record_target(target.value)
        elif isinstance(target, ast.Name) and target.id in mutation_sensitive_builtins:
            mutated_names.add(target.id)
        elif (
            isinstance(target, ast.Attribute)
            and target.attr in mutation_sensitive_builtins
            and isinstance(target.value, ast.Name)
            and target.value.id in builtins_alias_names
        ):
            mutated_names.add(target.attr)
        elif isinstance(target, ast.Subscript):
            key = _static_getattr_member_name(target.slice)
            if key in mutation_sensitive_builtins and is_builtin_mapping(target.value):
                mutated_names.add(key)

    for executed_statement in _deterministically_executed_statements(tree.body):
        if isinstance(executed_statement, ast.Assign):
            for target in executed_statement.targets:
                record_target(target)
        elif isinstance(executed_statement, (ast.AnnAssign, ast.AugAssign)):
            record_target(executed_statement.target)
        elif isinstance(executed_statement, (ast.For, ast.AsyncFor)):
            if _static_late_iter_truth(executed_statement.iter) is not False:
                record_target(executed_statement.target)
        elif isinstance(executed_statement, (ast.With, ast.AsyncWith)):
            for item in executed_statement.items:
                if item.optional_vars is not None:
                    record_target(item.optional_vars)
        elif isinstance(executed_statement, ast.Delete):
            for target in executed_statement.targets:
                record_target(target)
        for value in _deterministically_evaluated_statement_expressions(
            executed_statement, evaluate_annotations=evaluate_annotations
        ):
            for expression_node in _deterministically_executed_expression_nodes(value):
                if isinstance(expression_node, ast.NamedExpr):
                    record_target(expression_node.target)
            for call in _deterministically_executed_expression_calls(value):
                if (
                    (
                        (
                            canonical_helpers.get(_simple_reference_name(call.func) or "") == "setattr"
                            and _simple_reference_name(call.func) not in shadowed_builtin_helper_names
                            and (
                                "." not in (_simple_reference_name(call.func) or "")
                                or "builtins.setattr" not in shadowed_builtin_helper_names
                            )
                        )
                        or (isinstance(call.func, ast.Name) and call.func.id == "delattr")
                    )
                    and len(call.args) >= 2
                    and isinstance(call.args[0], ast.Name)
                    and call.args[0].id in builtins_alias_names
                    and _static_getattr_member_name(call.args[1]) in mutation_sensitive_builtins
                ):
                    member_name = _static_getattr_member_name(call.args[1])
                    if member_name is not None:
                        mutated_names.add(member_name)
                else:
                    mapping_method: str | None = None
                    mapping_arguments = call.args
                    if isinstance(call.func, ast.Attribute):
                        mapping_method = call.func.attr
                        targets_mapping = is_builtin_mapping(call.func.value)
                        descriptor_reference = _simple_reference_name(call.func.value)
                        if (
                            not targets_mapping
                            and descriptor_reference in (builtin_dict_descriptor_aliases or {"dict"})
                            and descriptor_reference not in (shadowed_descriptor_names or set())
                            and call.args
                            and is_builtin_mapping(call.args[0])
                        ):
                            targets_mapping = True
                            mapping_arguments = call.args[1:]
                        if not targets_mapping:
                            mapping_method = None
                    elif isinstance(call.func, ast.Name) and call.func.id in (
                        builtin_dict_mapping_update_aliases or set()
                    ):
                        mapping_method = "update"
                    elif isinstance(call.func, ast.Name) and call.func.id in (
                        builtin_dict_mapping_setitem_aliases or set()
                    ):
                        mapping_method = "__setitem__"
                    if mapping_method == "update":
                        mutated_names.update(
                            keyword.arg for keyword in call.keywords if keyword.arg in mutation_sensitive_builtins
                        )
                        for keyword in call.keywords:
                            if keyword.arg is None and isinstance(keyword.value, ast.Dict):
                                mutated_names.update(
                                    member_name
                                    for key in keyword.value.keys
                                    if key is not None
                                    and (member_name := _static_getattr_member_name(key)) in mutation_sensitive_builtins
                                )
                        for argument in mapping_arguments:
                            if isinstance(argument, ast.Dict):
                                mutated_names.update(
                                    member_name
                                    for key in argument.keys
                                    if key is not None
                                    and (member_name := _static_getattr_member_name(key)) in mutation_sensitive_builtins
                                )
                    elif mapping_method == "__setitem__" and mapping_arguments:
                        member_name = _static_getattr_member_name(mapping_arguments[0])
                        if member_name in mutation_sensitive_builtins:
                            mutated_names.add(member_name)
    return mutated_names


def _bounded_late_binding_statement(candidate: bytes, line_start: int, line_end: int) -> tuple[bytes, tuple[int, int]]:
    statement_end = line_end
    statement = candidate[line_start:statement_end]
    parenthesis_depth = _line_parenthesis_delta(statement)
    while (
        (_line_has_explicit_continuation(statement.splitlines(keepends=True)[-1]) or parenthesis_depth > 0)
        and statement_end < len(candidate)
        and statement_end - line_start < _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES
    ):
        next_line_end = candidate.find(b"\n", statement_end)
        statement_end = len(candidate) if next_line_end == -1 else next_line_end + 1
        next_line = candidate[line_end:statement_end]
        parenthesis_depth += _line_parenthesis_delta(next_line)
        line_end = statement_end
        statement = candidate[line_start:statement_end]
    span = (line_start, min(statement_end, line_start + _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES))
    return candidate[span[0] : span[1]], span


def _explicit_call_target(node: ast.AST) -> ast.AST:
    while True:
        if isinstance(node, ast.Attribute) and node.attr == "__call__":
            node = node.value
            continue
        if (
            isinstance(node, ast.Call)
            and _simple_reference_name(node.func) in {"getattr", "builtins.getattr"}
            and not node.keywords
            and len(node.args) >= 2
            and _static_getattr_member_name(node.args[1]) == "__call__"
        ):
            node = node.args[0]
            continue
        return node


def _callable_expression_candidates(node: ast.AST) -> list[ast.AST]:
    node = _explicit_call_target(node)
    if isinstance(node, ast.IfExp):
        condition = _static_late_truth_value(node.test)
        if condition is True:
            return _callable_expression_candidates(node.body)
        if condition is False:
            return _callable_expression_candidates(node.orelse)
        return [*(_callable_expression_candidates(node.body)), *(_callable_expression_candidates(node.orelse))]
    return [node]


def _callable_expression_root_names(node: ast.AST) -> set[str]:
    root_names: set[str] = set()
    for callable_node in _callable_expression_candidates(node):
        root = callable_node
        while isinstance(root, (ast.Attribute, ast.Subscript)):
            root = root.value
        if isinstance(root, ast.Name):
            root_names.add(root.id)
    return root_names


def _callable_expression_uses_priority_alias(node: ast.AST, alias_names: set[str]) -> bool:
    for callable_node in _callable_expression_candidates(node):
        root = callable_node
        members: set[str] = set()
        while isinstance(root, (ast.Attribute, ast.Subscript)):
            if isinstance(root, ast.Attribute):
                members.add(root.attr)
            root = root.value
        if (
            isinstance(root, ast.Name)
            and root.id in alias_names
            and (not members or not members.isdisjoint(_PRIORITY_CALL_MEMBER_NAMES))
        ):
            return True
    return False


def _callable_root_names(fragment: bytes) -> set[str]:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(fragment)
    source = textwrap.dedent(source)
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        try:
            tree = ast.parse("def _candidate():\n" + textwrap.indent(source, "    "))
        except (SyntaxError, ValueError):
            return set()
    root_names: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        root_names.update(_callable_expression_root_names(node.func))
    return root_names


def _member_load_root_names(fragment: bytes) -> set[str]:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(fragment)
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (SyntaxError, ValueError):
        return set()
    root_names: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Attribute, ast.Subscript)) or not isinstance(node.ctx, ast.Load):
            continue
        root: ast.AST = node
        while isinstance(root, (ast.Attribute, ast.Subscript)):
            root = root.value
        if isinstance(root, ast.Name):
            root_names.add(root.id)
    return root_names


def _snippet_resolved_high_risk_rule_codes(source_bytes: bytes) -> frozenset[str]:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(source_bytes)
    parsed_snippet = _parse_embedded_python_snippet(textwrap.dedent(source))
    if parsed_snippet is None:
        return frozenset()
    return frozenset(code for _name, code in _resolve_alias_aware_high_risk_calls(parsed_snippet[0]))


def _potential_late_callable_root_names(code_line: bytes) -> set[str]:
    return {
        match.group(1).decode("utf-8")
        for match in re.finditer(
            rb"(?<![A-Za-z0-9_.])(?:\(\s*)*([A-Za-z_]\w*)\s*(?:\)\s*)*"
            rb"(?:\.[A-Za-z_]\w*\s*)?(?:\)\s*)*\(",
            code_line,
        )
    }


def _referenced_priority_aliases(fragment: bytes, aliases: frozenset[bytes]) -> frozenset[bytes]:
    if len(aliases) <= 8:
        return aliases
    referenced_names = frozenset(match.group(0) for match in re.finditer(rb"(?<![A-Za-z0-9_])[A-Za-z_]\w*", fragment))
    return aliases.intersection(referenced_names)


def _fragment_has_continued_priority_alias_call(fragment: bytes, aliases: frozenset[bytes]) -> bool:
    """Recognize completed calls rooted in retained dangerous imports."""
    aliases = _referenced_priority_aliases(fragment, aliases)
    if not aliases:
        return False
    source, _byte_offsets = _decode_utf8_with_byte_offsets(fragment)
    tree = _parse_late_replay_tree(source)
    if tree is None:
        return False
    alias_names = {alias.decode("utf-8") for alias in aliases}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if _callable_expression_uses_priority_alias(node.func, alias_names):
            return True
    return False


def _line_is_continued_priority_alias_piece(code_line: bytes, aliases: frozenset[bytes]) -> bool:
    aliases = _referenced_priority_aliases(code_line, aliases)
    return any(
        re.fullmatch(
            rb"\s*(?:\(\s*)*"
            + re.escape(alias)
            + rb"(?:\s*\)*\s*\.\s*[A-Za-z_]\w*)*\s*\)*\s*(?:\(\s*|\.\s*)?(?:\\)?\s*",
            code_line,
        )
        for alias in aliases
    )


def _line_is_continued_priority_name_piece(code_line: bytes, names: set[str]) -> bool:
    return _line_is_continued_priority_alias_piece(code_line, frozenset(name.encode("utf-8") for name in names))


_RUNPY_PRIORITY_MEMBER_NAMES = frozenset({"_run_module_as_main", "run_module", "run_path"})


def _runpy_static_namespace_owner(
    node: ast.AST,
    aliases: frozenset[bytes],
    namespace_aliases: dict[str, str] | None = None,
    shadowed_builtin_helper_names: set[str] | None = None,
    canonical_builtin_helper_aliases: dict[str, str] | None = None,
) -> str | None:
    alias_names = {alias.decode("utf-8") for alias in aliases}
    canonical_helpers = canonical_builtin_helper_aliases or {
        "vars": "vars",
        "builtins.vars": "vars",
    }
    if isinstance(node, ast.Name) and node.id in (namespace_aliases or {}):
        return (namespace_aliases or {})[node.id]
    if (
        isinstance(node, ast.Attribute)
        and node.attr == "__dict__"
        and isinstance(node.value, ast.Name)
        and node.value.id in alias_names
    ):
        return node.value.id
    if (
        isinstance(node, ast.Call)
        and (helper_reference := _simple_reference_name(node.func)) is not None
        and canonical_helpers.get(helper_reference) == "vars"
        and helper_reference not in (shadowed_builtin_helper_names or set())
        and ("." not in helper_reference or "builtins.vars" not in (shadowed_builtin_helper_names or set()))
        and len(node.args) == 1
        and not node.keywords
        and isinstance(node.args[0], ast.Name)
        and node.args[0].id in alias_names
    ):
        return node.args[0].id
    return None


def _runpy_static_member_key(node: ast.AST) -> str | None:
    member_name = _static_getattr_member_name(node)
    return member_name if member_name in _RUNPY_PRIORITY_MEMBER_NAMES else None


def _runpy_priority_namespace_update_binding(
    line: bytes,
    aliases: frozenset[bytes],
    namespace_aliases: dict[str, str] | None = None,
    shadowed_builtin_helper_names: set[str] | None = None,
    canonical_builtin_helper_aliases: dict[str, str] | None = None,
) -> tuple[str, str, str] | None:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(line.lstrip(b"\x00\xff"))
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return None
    for statement in _deterministically_executed_statements(tree.body):
        if (
            isinstance(statement, ast.Assign)
            and len(statement.targets) == 1
            and isinstance(statement.targets[0], ast.Name)
        ):
            value = statement.value
            if isinstance(value, ast.Attribute) and value.attr in {
                "update",
                "__ior__",
                "__setitem__",
                "setdefault",
                "pop",
                "__delitem__",
            }:
                owner_name = _runpy_static_namespace_owner(
                    value.value,
                    aliases,
                    namespace_aliases,
                    shadowed_builtin_helper_names,
                    canonical_builtin_helper_aliases,
                )
                if owner_name is not None:
                    if value.attr == "__setitem__":
                        mutator_kind = "setitem"
                    elif value.attr == "setdefault":
                        mutator_kind = "setdefault"
                    elif value.attr in {"pop", "__delitem__"}:
                        mutator_kind = "delete"
                    else:
                        mutator_kind = "update"
                    return statement.targets[0].id, owner_name, mutator_kind
            owner_name = _runpy_static_namespace_owner(
                value,
                aliases,
                namespace_aliases,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            )
            if owner_name is not None:
                return statement.targets[0].id, owner_name, "mapping"
    return None


def _static_builtin_dict_descriptor_name(
    node: ast.AST,
    builtins_alias_names: set[str],
    builtin_dict_descriptor_aliases: set[str] | None = None,
    shadowed_builtin_helper_names: set[str] | None = None,
    canonical_builtin_helper_aliases: dict[str, str] | None = None,
) -> str | None:
    reference = _simple_reference_name(node)
    if reference in (builtin_dict_descriptor_aliases or {"dict"}):
        return "dict"
    if (
        reference is not None
        and reference.endswith(".dict")
        and reference.removesuffix(".dict") in builtins_alias_names
    ):
        return "builtins.dict"
    helper_reference = _simple_reference_name(node.func) if isinstance(node, ast.Call) else None
    canonical_helpers = canonical_builtin_helper_aliases or {
        "getattr": "getattr",
        "builtins.getattr": "getattr",
    }
    if (
        isinstance(node, ast.Call)
        and canonical_helpers.get(helper_reference or "") == "getattr"
        and helper_reference not in (shadowed_builtin_helper_names or set())
        and ("." not in (helper_reference or "") or "builtins.getattr" not in (shadowed_builtin_helper_names or set()))
        and len(node.args) >= 2
        and isinstance(node.args[0], ast.Name)
        and node.args[0].id in builtins_alias_names
        and _static_getattr_member_name(node.args[1]) == "dict"
    ):
        return "builtins.dict"
    return None


def _runpy_priority_descriptor_update_name(
    line: bytes,
    builtins_alias_names: set[str] | None = None,
    shadowed_builtin_helper_names: set[str] | None = None,
    canonical_builtin_helper_aliases: dict[str, str] | None = None,
) -> str | None:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(line.lstrip(b"\x00\xff"))
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return None
    for node in ast.walk(tree):
        if (
            not isinstance(node, ast.Call)
            or not isinstance(node.func, ast.Attribute)
            or node.func.attr not in {"update", "__ior__"}
        ):
            continue
        descriptor_name = _static_builtin_dict_descriptor_name(
            node.func.value,
            builtins_alias_names or {"builtins"},
            shadowed_builtin_helper_names=shadowed_builtin_helper_names,
            canonical_builtin_helper_aliases=canonical_builtin_helper_aliases,
        )
        if descriptor_name is not None:
            return descriptor_name
    return None


def _runpy_static_update_items(node: ast.AST) -> list[tuple[ast.AST, ast.AST]] | None:
    if isinstance(node, ast.Dict):
        if any(key is None for key in node.keys):
            return None
        return [(key, value) for key, value in zip(node.keys, node.values, strict=True) if key is not None]
    if isinstance(node, (ast.List, ast.Tuple)):
        items: list[tuple[ast.AST, ast.AST]] = []
        for element in node.elts:
            if not isinstance(element, (ast.List, ast.Tuple)) or len(element.elts) != 2:
                return None
            items.append((element.elts[0], element.elts[1]))
        return items
    return None


def _replay_static_update_items(
    node: ast.AST,
    record_item: Callable[[ast.AST, ast.AST], None],
    invalidate_unknown: Callable[[], None],
) -> None:
    if isinstance(node, ast.Dict):
        for dict_key, dict_value in zip(node.keys, node.values, strict=True):
            if dict_key is None:
                _replay_static_update_items(dict_value, record_item, invalidate_unknown)
            else:
                record_item(dict_key, dict_value)
        return
    items = _runpy_static_update_items(node)
    if items is None:
        invalidate_unknown()
        return
    for item_key, item_value in items:
        record_item(item_key, item_value)


def _runpy_priority_ast_member_update(
    line: bytes,
    aliases: frozenset[bytes],
    update_aliases: dict[str, str],
    setitem_aliases: dict[str, str],
    setdefault_aliases: dict[str, str],
    shadowed_descriptor_names: set[str],
    descriptor_update_aliases: set[str],
    descriptor_setitem_aliases: set[str],
    descriptor_setdefault_aliases: set[str],
    builtins_alias_names: set[str],
    shadowed_builtin_helper_names: set[str],
    canonical_builtin_helper_aliases: dict[str, str] | None = None,
) -> tuple[str, str] | None:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(line.lstrip(b"\x00\xff"))
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return None
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Subscript):
                    subscript_owner = _runpy_static_namespace_owner(
                        target.value,
                        aliases,
                        update_aliases,
                        shadowed_builtin_helper_names,
                        canonical_builtin_helper_aliases,
                    )
                    member_name = _runpy_static_member_key(target.slice)
                    if subscript_owner is not None and member_name is not None:
                        return f"runpy.{member_name}", subscript_owner
        if isinstance(node, ast.Delete):
            for target in node.targets:
                if isinstance(target, ast.Subscript):
                    subscript_owner = _runpy_static_namespace_owner(
                        target.value,
                        aliases,
                        update_aliases,
                        shadowed_builtin_helper_names,
                        canonical_builtin_helper_aliases,
                    )
                    member_name = _runpy_static_member_key(target.slice)
                    if subscript_owner is not None and member_name is not None:
                        return f"runpy.{member_name}", subscript_owner
        if isinstance(node, ast.AugAssign) and isinstance(node.op, ast.BitOr):
            update_owner = _runpy_static_namespace_owner(
                node.target,
                aliases,
                update_aliases,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            )
            if update_owner is not None:
                for key, _value in _runpy_static_update_items(node.value) or []:
                    if (member_name := _runpy_static_member_key(key)) is not None:
                        return f"runpy.{member_name}", update_owner
        if not isinstance(node, ast.Call):
            continue
        helper_reference = _simple_reference_name(node.func)
        canonical_helpers = canonical_builtin_helper_aliases or {
            "getattr": "getattr",
            "builtins.getattr": "getattr",
            "vars": "vars",
            "builtins.vars": "vars",
            "setattr": "setattr",
            "builtins.setattr": "setattr",
        }
        if (
            canonical_helpers.get(helper_reference or "") == "setattr"
            and helper_reference not in shadowed_builtin_helper_names
            and ("." not in (helper_reference or "") or "builtins.setattr" not in shadowed_builtin_helper_names)
            and len(node.args) >= 3
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id in {alias.decode("utf-8") for alias in aliases}
            and (member_name := _runpy_static_member_key(node.args[1])) is not None
        ):
            return f"runpy.{member_name}", node.args[0].id
        descriptor_setitem_name = (
            _static_builtin_dict_descriptor_name(
                node.func.value,
                builtins_alias_names,
                shadowed_builtin_helper_names=shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases=canonical_builtin_helper_aliases,
            )
            if isinstance(node.func, ast.Attribute) and node.func.attr == "__setitem__"
            else None
        )
        is_local_descriptor_setitem = descriptor_setitem_name == "dict" and "dict" not in shadowed_descriptor_names
        is_builtin_descriptor_setitem = (
            descriptor_setitem_name == "builtins.dict" and "builtins.dict" not in shadowed_descriptor_names
        )
        is_bound_descriptor_setitem = (
            isinstance(node.func, ast.Name) and node.func.id in descriptor_setitem_aliases and len(node.args) >= 3
        )
        if (
            (is_local_descriptor_setitem or is_builtin_descriptor_setitem) and len(node.args) >= 3
        ) or is_bound_descriptor_setitem:
            setitem_owner = _runpy_static_namespace_owner(
                node.args[0],
                aliases,
                update_aliases,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            )
            if setitem_owner is not None and (member_name := _runpy_static_member_key(node.args[1])) is not None:
                return f"runpy.{member_name}", setitem_owner
            continue
        if isinstance(node.func, ast.Name) and node.func.id in setitem_aliases and len(node.args) >= 2:
            if (member_name := _runpy_static_member_key(node.args[0])) is not None:
                return f"runpy.{member_name}", setitem_aliases[node.func.id]
            continue
        descriptor_setdefault_name = (
            _static_builtin_dict_descriptor_name(
                node.func.value,
                builtins_alias_names,
                shadowed_builtin_helper_names=shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases=canonical_builtin_helper_aliases,
            )
            if isinstance(node.func, ast.Attribute) and node.func.attr == "setdefault"
            else None
        )
        is_bound_descriptor_setdefault = (
            isinstance(node.func, ast.Name) and node.func.id in descriptor_setdefault_aliases and len(node.args) >= 3
        )
        if (
            descriptor_setdefault_name is not None
            and descriptor_setdefault_name not in shadowed_descriptor_names
            and len(node.args) >= 3
        ) or is_bound_descriptor_setdefault:
            setdefault_owner = _runpy_static_namespace_owner(
                node.args[0],
                aliases,
                update_aliases,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            )
            if setdefault_owner is not None and (member_name := _runpy_static_member_key(node.args[1])) is not None:
                return f"runpy.{member_name}", setdefault_owner
            continue
        if isinstance(node.func, ast.Name) and node.func.id in setdefault_aliases and len(node.args) >= 2:
            if (member_name := _runpy_static_member_key(node.args[0])) is not None:
                return f"runpy.{member_name}", setdefault_aliases[node.func.id]
            continue
        call_owner: str | None = None
        update_arguments = node.args
        descriptor_name = (
            _static_builtin_dict_descriptor_name(
                node.func.value,
                builtins_alias_names,
                shadowed_builtin_helper_names=shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases=canonical_builtin_helper_aliases,
            )
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"update", "__ior__"}
            else None
        )
        is_local_descriptor = descriptor_name == "dict" and "dict" not in shadowed_descriptor_names
        is_builtin_descriptor = descriptor_name == "builtins.dict" and "builtins.dict" not in shadowed_descriptor_names
        is_bound_descriptor = (
            isinstance(node.func, ast.Name) and node.func.id in descriptor_update_aliases and bool(node.args)
        )
        if ((is_local_descriptor or is_builtin_descriptor) and node.args) or is_bound_descriptor:
            call_owner = _runpy_static_namespace_owner(
                node.args[0],
                aliases,
                update_aliases,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            )
            update_arguments = node.args[1:]
        elif isinstance(node.func, ast.Attribute) and node.func.attr in {
            "__setitem__",
            "update",
            "__ior__",
            "setdefault",
            "pop",
            "__delitem__",
        }:
            call_owner = _runpy_static_namespace_owner(
                node.func.value,
                aliases,
                update_aliases,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            )
        elif isinstance(node.func, ast.Name):
            call_owner = update_aliases.get(node.func.id)
        if call_owner is None:
            continue
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"__setitem__", "setdefault", "pop", "__delitem__"}
            and node.args
        ):
            member_name = _runpy_static_member_key(node.args[0])
            if member_name is not None:
                return f"runpy.{member_name}", call_owner
            continue
        if not (
            (isinstance(node.func, ast.Attribute) and node.func.attr in {"update", "__ior__"})
            or isinstance(node.func, ast.Name)
        ):
            continue
        for argument in update_arguments:
            for static_key_node, _value in _runpy_static_update_items(argument) or []:
                member_name = _runpy_static_member_key(static_key_node)
                if member_name is not None:
                    return f"runpy.{member_name}", call_owner
        for keyword in node.keywords:
            if keyword.arg in _RUNPY_PRIORITY_MEMBER_NAMES:
                return f"runpy.{keyword.arg}", call_owner
            if keyword.arg is None and isinstance(keyword.value, ast.Dict):
                for key_node in keyword.value.keys:
                    if key_node is not None:
                        member_name = _runpy_static_member_key(key_node)
                        if member_name is not None:
                            return f"runpy.{member_name}", call_owner
    return None


def _runpy_priority_deleted_member_key(
    line: bytes,
    aliases: frozenset[bytes],
    namespace_aliases: dict[str, str] | None = None,
    delete_aliases: dict[str, str] | None = None,
    descriptor_delete_aliases: set[str] | None = None,
    builtin_dict_descriptor_aliases: set[str] | None = None,
    builtins_alias_names: set[str] | None = None,
    shadowed_descriptor_names: set[str] | None = None,
    shadowed_builtin_helper_names: set[str] | None = None,
    canonical_builtin_helper_aliases: dict[str, str] | None = None,
) -> str | None:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(line.lstrip(b"\x00\xff"))
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return None
    alias_names = {alias.decode("utf-8") for alias in aliases}
    for node in ast.walk(tree):
        if isinstance(node, ast.Delete):
            for target in node.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id in alias_names
                    and target.attr in _RUNPY_PRIORITY_MEMBER_NAMES
                ):
                    return f"runpy.{target.attr}"
                if isinstance(target, ast.Subscript):
                    owner = _runpy_static_namespace_owner(
                        target.value,
                        aliases,
                        namespace_aliases,
                        shadowed_builtin_helper_names,
                        canonical_builtin_helper_aliases,
                    )
                    member_name = _runpy_static_member_key(target.slice)
                    if owner is not None and member_name is not None:
                        return f"runpy.{member_name}"
        if not isinstance(node, ast.Call):
            continue
        helper_reference = _simple_reference_name(node.func)
        canonical_helpers = canonical_builtin_helper_aliases or {
            "delattr": "delattr",
            "builtins.delattr": "delattr",
        }
        shadowed_helpers = shadowed_builtin_helper_names or set()
        if (
            canonical_helpers.get(helper_reference or "") == "delattr"
            and helper_reference not in shadowed_helpers
            and "builtins.delattr" not in shadowed_helpers
            and len(node.args) >= 2
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id in alias_names
            and (member_name := _runpy_static_member_key(node.args[1])) is not None
        ):
            return f"runpy.{member_name}"
        if (
            isinstance(node.func, ast.Name)
            and node.func.id in (delete_aliases or {})
            and node.args
            and (member_name := _runpy_static_member_key(node.args[0])) is not None
        ):
            return f"runpy.{member_name}"
        if (
            isinstance(node.func, ast.Name)
            and node.func.id in (descriptor_delete_aliases or set())
            and len(node.args) >= 2
        ):
            owner = _runpy_static_namespace_owner(
                node.args[0],
                aliases,
                namespace_aliases,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            )
            member_name = _runpy_static_member_key(node.args[1])
            if owner is not None and member_name is not None:
                return f"runpy.{member_name}"
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"pop", "__delitem__"} and node.args:
            owner = _runpy_static_namespace_owner(
                node.func.value,
                aliases,
                namespace_aliases,
                shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases,
            )
            member_name = _runpy_static_member_key(node.args[0])
            if owner is not None and member_name is not None:
                return f"runpy.{member_name}"
            descriptor_name = _static_builtin_dict_descriptor_name(
                node.func.value,
                builtins_alias_names or {"builtins"},
                builtin_dict_descriptor_aliases,
                shadowed_builtin_helper_names=shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases=canonical_builtin_helper_aliases,
            )
            if (
                descriptor_name is not None
                and descriptor_name not in (shadowed_descriptor_names or set())
                and len(node.args) >= 2
            ):
                owner = _runpy_static_namespace_owner(
                    node.args[0],
                    aliases,
                    namespace_aliases,
                    shadowed_builtin_helper_names,
                    canonical_builtin_helper_aliases,
                )
                member_name = _runpy_static_member_key(node.args[1])
                if owner is not None and member_name is not None:
                    return f"runpy.{member_name}"
    return None


def _runpy_priority_member_update_key(
    line: bytes,
    code_line: bytes,
    aliases: frozenset[bytes],
    update_aliases: dict[str, str] | None = None,
    setitem_aliases: dict[str, str] | None = None,
    setdefault_aliases: dict[str, str] | None = None,
    shadowed_descriptor_names: set[str] | None = None,
    descriptor_update_aliases: set[str] | None = None,
    descriptor_setitem_aliases: set[str] | None = None,
    descriptor_setdefault_aliases: set[str] | None = None,
    builtins_alias_names: set[str] | None = None,
    shadowed_builtin_helper_names: set[str] | None = None,
    canonical_builtin_helper_aliases: dict[str, str] | None = None,
) -> tuple[str, str] | None:
    ast_update = _runpy_priority_ast_member_update(
        line,
        aliases,
        update_aliases or {},
        setitem_aliases or {},
        setdefault_aliases or {},
        shadowed_descriptor_names or set(),
        descriptor_update_aliases or set(),
        descriptor_setitem_aliases or set(),
        descriptor_setdefault_aliases or set(),
        builtins_alias_names or {"builtins"},
        shadowed_builtin_helper_names or set(),
        canonical_builtin_helper_aliases,
    )
    if ast_update is not None:
        return ast_update
    if not any(member_name in line for member_name in (b"_run_module_as_main", b"run_module", b"run_path")):
        return None
    member_names = rb"(_run_module_as_main|run_module|run_path)"
    for alias in aliases:
        match = re.search(
            rb"(?<![A-Za-z0-9_])" + re.escape(alias) + rb"\s*\.\s*" + member_names + rb"\s*(?::[^=\n]+)?=",
            code_line,
        )
        if match is None:
            match = re.search(
                rb"\bdel\s+" + re.escape(alias) + rb"\s*\.\s*" + member_names + rb"\b",
                code_line,
            )
        if match is not None:
            return f"runpy.{match.group(1).decode('utf-8')}", alias.decode("utf-8")
        for raw_pattern, structural_pattern in (
            (
                re.escape(alias) + rb"\s*\.\s*__dict__\s*\[\s*['\"]" + member_names + rb"['\"]\s*\]\s*=",
                re.escape(alias) + rb"\s*\.\s*__dict__\s*\[\s*\]\s*=",
            ),
            (
                rb"\bvars\s*\(\s*" + re.escape(alias) + rb"\s*\)\s*\[\s*['\"]" + member_names + rb"['\"]\s*\]\s*=",
                rb"\bvars\s*\(\s*" + re.escape(alias) + rb"\s*\)\s*\[\s*\]\s*=",
            ),
            (
                re.escape(alias) + rb"\s*\.\s*__dict__\s*\.\s*__setitem__\s*\(\s*['\"]" + member_names + rb"['\"]\s*,",
                re.escape(alias) + rb"\s*\.\s*__dict__\s*\.\s*__setitem__\s*\(\s*,",
            ),
            (
                rb"\bvars\s*\(\s*"
                + re.escape(alias)
                + rb"\s*\)\s*\.\s*__setitem__\s*\(\s*['\"]"
                + member_names
                + rb"['\"]\s*,",
                rb"\bvars\s*\(\s*" + re.escape(alias) + rb"\s*\)\s*\.\s*__setitem__\s*\(\s*,",
            ),
            (
                re.escape(alias)
                + rb"\s*\.\s*__dict__\s*\.\s*update\s*\(\s*\{[^}\n]*?['\"]"
                + member_names
                + rb"['\"]\s*:",
                re.escape(alias) + rb"\s*\.\s*__dict__\s*\.\s*update\s*\(",
            ),
            (
                rb"\bvars\s*\(\s*"
                + re.escape(alias)
                + rb"\s*\)\s*\.\s*update\s*\(\s*\{[^}\n]*?['\"]"
                + member_names
                + rb"['\"]\s*:",
                rb"\bvars\s*\(\s*" + re.escape(alias) + rb"\s*\)\s*\.\s*update\s*\(",
            ),
            (
                re.escape(alias) + rb"\s*\.\s*__dict__\s*\.\s*update\s*\([^)\n]*?\b" + member_names + rb"\s*=",
                re.escape(alias) + rb"\s*\.\s*__dict__\s*\.\s*update\s*\([^)\n]*?\b" + member_names + rb"\s*=",
            ),
            (
                rb"\bvars\s*\(\s*"
                + re.escape(alias)
                + rb"\s*\)\s*\.\s*update\s*\([^)\n]*?\b"
                + member_names
                + rb"\s*=",
                rb"\bvars\s*\(\s*"
                + re.escape(alias)
                + rb"\s*\)\s*\.\s*update\s*\([^)\n]*?\b"
                + member_names
                + rb"\s*=",
            ),
        ):
            match = re.search(raw_pattern, line)
            if match is not None and b"vars" in raw_pattern and "vars" in (shadowed_builtin_helper_names or set()):
                continue
            if match is not None and re.search(structural_pattern, code_line) is not None:
                return f"runpy.{match.group(1).decode('utf-8')}", alias.decode("utf-8")
    return None


def _runpy_priority_member_update_dependency_names(
    statement: bytes,
    member_key: str,
    update_aliases: dict[str, str] | None = None,
    setitem_aliases: dict[str, str] | None = None,
    setdefault_aliases: dict[str, str] | None = None,
    descriptor_update_aliases: set[str] | None = None,
    descriptor_setitem_aliases: set[str] | None = None,
    descriptor_setdefault_aliases: set[str] | None = None,
    shadowed_builtin_helper_names: set[str] | None = None,
    canonical_builtin_helper_aliases: dict[str, str] | None = None,
) -> set[str]:
    normalized_statement = statement.lstrip(b"\x00\xff")
    dependencies = _assignment_value_dependency_names(normalized_statement)
    member_name = member_key.removeprefix("runpy.")
    source, _byte_offsets = _decode_utf8_with_byte_offsets(normalized_statement)
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return dependencies
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Subscript)
                    and isinstance(target.value, ast.Name)
                    and target.value.id in (update_aliases or {})
                    and _static_getattr_member_name(target.slice) == member_name
                ):
                    dependencies.add(target.value.id)
        if isinstance(node, ast.AugAssign) and isinstance(node.op, ast.BitOr):
            if isinstance(node.target, ast.Name) and node.target.id in (update_aliases or {}):
                dependencies.add(node.target.id)
            for key, value in _runpy_static_update_items(node.value) or []:
                if _static_getattr_member_name(key) == member_name:
                    dependencies.update(_alias_reference_root_names(value))
        if not isinstance(node, ast.Call):
            continue
        helper_reference = _simple_reference_name(node.func)
        canonical_helpers = canonical_builtin_helper_aliases or {
            "setattr": "setattr",
            "builtins.setattr": "setattr",
        }
        if (
            canonical_helpers.get(helper_reference or "") == "setattr"
            and helper_reference not in (shadowed_builtin_helper_names or set())
            and (
                "." not in (helper_reference or "")
                or "builtins.setattr" not in (shadowed_builtin_helper_names or set())
            )
            and len(node.args) >= 3
            and _static_getattr_member_name(node.args[1]) == member_name
        ):
            if helper_reference is not None and helper_reference not in {"setattr", "builtins.setattr"}:
                dependencies.add(helper_reference)
            dependencies.update(_alias_reference_root_names(node.args[2]))
        if (
            isinstance(node.func, ast.Name)
            and node.func.id in (setitem_aliases or {})
            and len(node.args) >= 2
            and _static_getattr_member_name(node.args[0]) == member_name
        ):
            dependencies.add(node.func.id)
            dependencies.update(_alias_reference_root_names(node.args[1]))
        if (
            isinstance(node.func, ast.Name)
            and node.func.id in (setdefault_aliases or {})
            and len(node.args) >= 2
            and _static_getattr_member_name(node.args[0]) == member_name
        ):
            dependencies.add(node.func.id)
            dependencies.update(_alias_reference_root_names(node.args[1]))
        if (
            isinstance(node.func, ast.Name)
            and node.func.id in (descriptor_setitem_aliases or set())
            and len(node.args) >= 3
            and _static_getattr_member_name(node.args[1]) == member_name
        ):
            dependencies.add(node.func.id)
            dependencies.update(_alias_reference_root_names(node.args[2]))
        if (
            isinstance(node.func, ast.Name)
            and node.func.id in (descriptor_setdefault_aliases or set())
            and len(node.args) >= 3
            and _static_getattr_member_name(node.args[1]) == member_name
        ):
            dependencies.add(node.func.id)
            dependencies.update(_alias_reference_root_names(node.args[2]))
        descriptor_setitem_name = (
            _static_builtin_dict_descriptor_name(
                node.func.value,
                {"builtins"},
                shadowed_builtin_helper_names=shadowed_builtin_helper_names,
                canonical_builtin_helper_aliases=canonical_builtin_helper_aliases,
            )
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"__setitem__", "setdefault"}
            else None
        )
        if (
            descriptor_setitem_name is not None
            and len(node.args) >= 3
            and _static_getattr_member_name(node.args[1]) == member_name
        ):
            dependencies.update(_alias_reference_root_names(node.args[2]))
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in {"__setitem__", "setdefault"}
            and len(node.args) >= 2
        ):
            key = node.args[0]
            if _static_getattr_member_name(key) == member_name:
                dependencies.update(_alias_reference_root_names(node.args[1]))
        elif (isinstance(node.func, ast.Attribute) and node.func.attr in {"update", "__ior__"}) or (
            isinstance(node.func, ast.Name)
            and node.func.id in {*((update_aliases or {}).keys()), *(descriptor_update_aliases or set())}
        ):
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
                helper_reference = _simple_reference_name(node.func.value.func)
                canonical_helper_name = canonical_helpers.get(helper_reference or "")
                helper_is_canonical = (
                    canonical_helper_name in {"getattr", "vars"}
                    and helper_reference not in (shadowed_builtin_helper_names or set())
                    and (
                        "." not in (helper_reference or "")
                        or f"builtins.{canonical_helper_name}" not in (shadowed_builtin_helper_names or set())
                    )
                )
                if not helper_is_canonical:
                    dependencies.update(_alias_reference_root_names(node.func.value.func))
            if isinstance(node.func, ast.Name) and node.func.id in (update_aliases or {}):
                dependencies.add(node.func.id)
            if isinstance(node.func, ast.Name) and node.func.id in (descriptor_update_aliases or set()):
                dependencies.add(node.func.id)
            descriptor_name = _simple_reference_name(node.func)
            if descriptor_name is not None and descriptor_name.endswith(".dict.update"):
                descriptor_owner = descriptor_name.removesuffix(".dict.update")
                if descriptor_owner != "builtins":
                    dependencies.add(descriptor_owner)
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in (update_aliases or {})
            ):
                dependencies.add(node.func.value.id)
            update_arguments = (
                node.args[1:]
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"update", "__ior__"}
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in {"dict", "builtins"}
                    and node.args
                )
                or (
                    isinstance(node.func, ast.Name)
                    and node.func.id in (descriptor_update_aliases or set())
                    and node.args
                )
                else node.args
            )
            for argument in update_arguments:
                for static_member_key_node, member_value in _runpy_static_update_items(argument) or []:
                    if _static_getattr_member_name(static_member_key_node) == member_name:
                        dependencies.update(_alias_reference_root_names(member_value))
            for keyword in node.keywords:
                if keyword.arg == member_name:
                    dependencies.update(_alias_reference_root_names(keyword.value))
                elif keyword.arg is None and isinstance(keyword.value, ast.Dict):
                    for member_key_node, member_value in zip(keyword.value.keys, keyword.value.values, strict=True):
                        if member_key_node is not None and _static_getattr_member_name(member_key_node) == member_name:
                            dependencies.update(_alias_reference_root_names(member_value))
    return dependencies


def _line_calls_fail_closed_runpy_member(
    code_line: bytes, aliases: frozenset[bytes], fail_closed_members: set[str]
) -> bool:
    for alias in aliases:
        match = re.search(
            rb"(?<![A-Za-z0-9_])(?:\(\s*)*"
            + re.escape(alias)
            + rb"(?:\s*\)\s*)*\.\s*(_run_module_as_main|run_module|run_path)(?:\s*\)\s*)*\(",
            code_line,
        )
        if match is not None and f"runpy.{match.group(1).decode('utf-8')}" in fail_closed_members:
            return True
    return False


def _line_starts_continued_priority_getattr(
    code_line: bytes,
    canonical_builtin_helper_aliases: Mapping[str, str] | None = None,
    shadowed_builtin_helper_names: set[str] | None = None,
) -> bool:
    if re.fullmatch(rb"\s*(?:builtins\s*\.\s*)?getattr\s*(?:\\\s*|\(\s*)", code_line) is not None:
        return True
    identifiers = _python_identifier_names(code_line)
    reference_match = re.fullmatch(rb"\s*(?P<reference>\S+?)\s*(?:\\\s*|\(\s*)", code_line)
    if reference_match is not None:
        try:
            reference = reference_match.group("reference").decode("utf-8")
        except UnicodeDecodeError:
            pass
        else:
            if reference.isidentifier():
                identifiers.add(reference)
    blocked_helpers = shadowed_builtin_helper_names or set()
    helper_aliases = _canonical_builtin_helper_aliases_in(
        identifiers,
        canonical_builtin_helper_aliases or {},
        {"getattr"},
        excluded_aliases=blocked_helpers,
    )
    return any(
        "." not in reference
        and re.fullmatch(rb"\s*" + re.escape(reference.encode("utf-8")) + rb"\s*(?:\\\s*|\(\s*)", code_line) is not None
        for reference in helper_aliases
    )


def _line_uses_priority_alias(code_line: bytes, aliases: frozenset[bytes]) -> bool:
    aliases = _referenced_priority_aliases(code_line, aliases)
    return _fragment_has_continued_priority_alias_call(code_line, aliases) or any(
        re.search(rb"(?<![A-Za-z0-9_])" + re.escape(alias) + rb"\s*(?:\.|\(|\[)", code_line)
        or re.search(
            rb"(?<![A-Za-z0-9_.])(?:builtins\.)?getattr\s*\(\s*" + re.escape(alias) + rb"\s*,",
            code_line,
        )
        or re.search(
            rb"(?<![A-Za-z0-9_.])(?:builtins\.)?vars\s*\(\s*" + re.escape(alias) + rb"\s*\)\s*\[",
            code_line,
        )
        or re.search(
            rb"(?<![A-Za-z0-9_.])(?:builtins\.)?vars\s*\(\s*" + re.escape(alias) + rb"\s*\)\s*\.\s*get\s*\(",
            code_line,
        )
        or re.search(
            rb"(?<![A-Za-z0-9_.])(?:builtins\.)?dict\s*\.\s*get\s*\(\s*(?:builtins\.)?vars\s*\(\s*"
            + re.escape(alias)
            + rb"\s*\)\s*,",
            code_line,
        )
        or re.search(
            rb"(?<![A-Za-z0-9_.])(?:builtins\.)?object\s*\.\s*__getattribute__\s*\(\s*" + re.escape(alias) + rb"\s*,",
            code_line,
        )
        or re.search(
            rb"(?<![A-Za-z0-9_.])(?:builtins\.)?type\s*\(\s*"
            + re.escape(alias)
            + rb"\s*\)\s*\.\s*__getattribute__\s*\(\s*"
            + re.escape(alias)
            + rb"\s*,",
            code_line,
        )
        for alias in aliases
    )


def _priority_getattr_alias_member(
    line: bytes,
    aliases: frozenset[bytes],
    shadowed_builtin_helper_names: set[str] | None = None,
    canonical_builtin_helper_aliases: dict[str, str] | None = None,
) -> tuple[str, ast.AST, str] | None:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(line.lstrip(b"\x00\xff"))
    try:
        tree = ast.parse(textwrap.dedent(source))
    except (RecursionError, SyntaxError, ValueError):
        return None
    alias_names = {alias.decode("utf-8") for alias in aliases}
    canonical_helpers = canonical_builtin_helper_aliases or {
        "getattr": "getattr",
        "builtins.getattr": "getattr",
        "vars": "vars",
        "builtins.vars": "vars",
    }
    shadowed_helpers = shadowed_builtin_helper_names or set()

    def is_active_helper(reference: str | None, helper_name: str) -> bool:
        return (
            reference is not None
            and canonical_helpers.get(reference) == helper_name
            and reference not in shadowed_helpers
            and ("." not in reference or f"builtins.{helper_name}" not in shadowed_helpers)
        )

    def vars_target(node: ast.AST) -> ast.AST | None:
        if not isinstance(node, ast.Call):
            return None
        helper_name = _simple_reference_name(node.func)
        if not is_active_helper(helper_name, "vars") or node.keywords or len(node.args) != 1:
            return None
        return node.args[0]

    def unbound_getattribute_target(getter: ast.Call) -> tuple[ast.AST, ast.AST] | None:
        if (
            not isinstance(getter.func, ast.Attribute)
            or getter.func.attr != "__getattribute__"
            or getter.keywords
            or len(getter.args) != 2
        ):
            return None
        owner_name = _simple_reference_name(getter.func.value)
        if owner_name in {"object", "builtins.object"}:
            return getter.args[0], getter.args[1]
        owner = getter.func.value
        if (
            isinstance(owner, ast.Call)
            and _simple_reference_name(owner.func) in {"type", "builtins.type"}
            and not owner.keywords
            and len(owner.args) == 1
            and isinstance(owner.args[0], ast.Name)
            and isinstance(getter.args[0], ast.Name)
            and owner.args[0].id == getter.args[0].id
        ):
            return getter.args[0], getter.args[1]
        return None

    def mapping_get_target(getter: ast.Call) -> tuple[ast.AST, ast.AST] | None:
        if getter.keywords:
            return None
        if isinstance(getter.func, ast.Attribute) and getter.func.attr == "get" and getter.args:
            target = vars_target(getter.func.value)
            if target is not None:
                return target, getter.args[0]
        if _simple_reference_name(getter.func) in {"dict.get", "builtins.dict.get"} and len(getter.args) >= 2:
            target = vars_target(getter.args[0])
            if target is not None:
                return target, getter.args[1]
        return None

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        member_node: ast.AST | None = None
        target_node: ast.AST | None = None
        call_target = _explicit_call_target(node.func)
        if isinstance(call_target, ast.Call):
            getter = call_target
            getter_name = _simple_reference_name(getter.func)
            if is_active_helper(getter_name, "getattr"):
                if getter.keywords or len(getter.args) < 2:
                    continue
                target_node = getter.args[0]
                member_node = getter.args[1]
            elif unbound_getattribute := unbound_getattribute_target(getter):
                target_node, member_node = unbound_getattribute
            elif mapping_get := mapping_get_target(getter):
                target_node, member_node = mapping_get
            else:
                continue
        elif isinstance(call_target, ast.Subscript) and isinstance(call_target.value, ast.Call):
            getter = call_target.value
            target_node = vars_target(getter)
            if target_node is None:
                continue
            member_node = call_target.slice
        else:
            continue
        if target_node is None or member_node is None or not isinstance(target_node, ast.Name):
            continue
        if target_node.id not in alias_names:
            continue
        member_name = _static_getattr_member_name(member_node)
        if isinstance(member_name, str) and re.fullmatch(r"[A-Za-z_]\w*", member_name) is not None:
            return member_name, member_node, target_node.id
    return None


def _line_calls_priority_getattr_alias(line: bytes, aliases: frozenset[bytes]) -> bool:
    return _priority_getattr_alias_member(line, aliases) is not None


def _line_calls_overbounded_runpy_getattr_alias(
    line: bytes,
    aliases: frozenset[bytes],
    shadowed_builtin_helper_names: set[str] | None = None,
    canonical_builtin_helper_aliases: dict[str, str] | None = None,
) -> bool:
    resolved_member = _priority_getattr_alias_member(
        line, aliases, shadowed_builtin_helper_names, canonical_builtin_helper_aliases
    )
    if resolved_member is None or resolved_member[0] not in _RUNPY_PRIORITY_MEMBER_NAMES:
        return False
    pending = [resolved_member[1]]
    parts = 0
    while pending:
        current = pending.pop()
        if isinstance(current, ast.BinOp) and isinstance(current.op, ast.Add):
            pending.extend((current.right, current.left))
        elif isinstance(current, ast.Constant) and isinstance(current.value, str):
            parts += 1
            if parts > 256:
                return True
        else:
            return False
    return False


def _static_getattr_member_name(node: ast.AST) -> str | None:
    pieces: list[str] = []
    pending = [node]
    visited = 0
    while pending:
        current = pending.pop()
        visited += 1
        if visited > 8192:
            return None
        if isinstance(current, ast.Constant) and isinstance(current.value, str):
            pieces.append(current.value)
            continue
        if isinstance(current, ast.BinOp) and isinstance(current.op, ast.Add):
            pending.extend((current.right, current.left))
            continue
        return None
    member_name = "".join(pieces)
    return member_name if len(member_name) <= 256 else None


def _static_sys_modules_eviction_name(
    call: ast.Call,
    sys_aliases: set[str],
    modules_aliases: set[str],
    pop_aliases: set[str],
    clear_aliases: set[str],
) -> str | None:
    if isinstance(call.func, ast.Name):
        if call.func.id in clear_aliases:
            return "*"
        if call.func.id in pop_aliases and (module_node := _static_call_argument(call, 0)) is not None:
            return _static_getattr_member_name(module_node)
        return None
    if not isinstance(call.func, ast.Attribute):
        return None
    is_modules_mapping = (isinstance(call.func.value, ast.Name) and call.func.value.id in modules_aliases) or (
        isinstance(call.func.value, ast.Attribute)
        and call.func.value.attr == "modules"
        and isinstance(call.func.value.value, ast.Name)
        and call.func.value.value.id in sys_aliases
    )
    if not is_modules_mapping:
        return None
    if call.func.attr == "clear":
        return "*"
    module_node = _static_call_argument(call, 0)
    if call.func.attr not in {"pop", "__delitem__"} or module_node is None:
        return None
    return _static_getattr_member_name(module_node)


def _static_call_argument(call: ast.Call, position: int, keyword: str | None = None) -> ast.AST | None:
    if position < len(call.args):
        argument = call.args[position]
        if isinstance(argument, ast.Starred) and isinstance(argument.value, (ast.Tuple, ast.List)):
            return argument.value.elts[0] if len(argument.value.elts) == 1 and position == 0 else None
        return argument
    if keyword is not None:
        for item in call.keywords:
            if item.arg == keyword:
                return item.value
            if item.arg is None and isinstance(item.value, ast.Dict):
                for key_node, value_node in zip(item.value.keys, item.value.values, strict=True):
                    if key_node is not None and _static_getattr_member_name(key_node) == keyword:
                        return value_node
    return None


def _deterministic_named_expressions(
    expression: ast.AST,
    *,
    eager_generator_consumers: dict[str, str] | None = None,
) -> list[ast.NamedExpr]:
    return sorted(
        (
            node
            for node in _deterministically_executed_expression_nodes(
                expression,
                eager_generator_consumers=(
                    _canonical_eager_generator_consumer_aliases()
                    if eager_generator_consumers is None
                    else eager_generator_consumers
                ),
            )
            if isinstance(node, ast.NamedExpr)
        ),
        key=lambda node: (node.lineno, node.col_offset),
    )


def _prior_deterministic_named_expressions(
    expression: ast.AST,
    call: ast.Call,
    *,
    eager_generator_consumers: dict[str, str] | None = None,
) -> list[ast.NamedExpr]:
    call_position = (getattr(call, "lineno", 0), getattr(call, "col_offset", 0))
    return [
        node
        for node in _deterministic_named_expressions(
            expression,
            eager_generator_consumers=eager_generator_consumers,
        )
        if (
            getattr(node, "end_lineno", getattr(node, "lineno", 0)),
            getattr(node, "end_col_offset", getattr(node, "col_offset", 0)),
        )
        <= call_position
    ]


def _reload_aliases_before_call(
    expression: ast.AST,
    call: ast.Call,
    aliases_before: frozenset[str],
    importlib_aliases: set[str],
    *,
    eager_generator_consumers: dict[str, str] | None = None,
) -> frozenset[str]:
    aliases = set(aliases_before)
    for named_expression in _prior_deterministic_named_expressions(
        expression,
        call,
        eager_generator_consumers=eager_generator_consumers,
    ):
        reference = _simple_reference_name(named_expression.value)
        aliases.discard(named_expression.target.id)
        if reference in aliases or (
            reference is not None
            and reference.endswith(".reload")
            and reference.removesuffix(".reload") in importlib_aliases
        ):
            aliases.add(named_expression.target.id)
    return frozenset(aliases)


def _name_aliases_before_call(
    expression: ast.AST,
    call: ast.Call,
    aliases_before: Mapping[str, _ContainerValue],
    *,
    eager_generator_consumers: dict[str, str] | None = None,
) -> dict[str, _ContainerValue]:
    aliases = dict(aliases_before)
    for named_expression in _prior_deterministic_named_expressions(
        expression,
        call,
        eager_generator_consumers=eager_generator_consumers,
    ):
        value = aliases.get(named_expression.value.id) if isinstance(named_expression.value, ast.Name) else None
        aliases.pop(named_expression.target.id, None)
        if value is not None:
            aliases[named_expression.target.id] = value
    return aliases


def _module_helper_aliases_before_call(
    expression: ast.AST,
    call: ast.Call,
    sys_before: frozenset[str],
    modules_before: frozenset[str],
    pop_before: frozenset[str],
    clear_before: frozenset[str],
    importlib_before: frozenset[str],
    *,
    eager_generator_consumers: dict[str, str] | None = None,
) -> tuple[frozenset[str], frozenset[str], frozenset[str], frozenset[str], frozenset[str]]:
    sys_aliases = set(sys_before)
    modules_aliases = set(modules_before)
    pop_aliases = set(pop_before)
    clear_aliases = set(clear_before)
    importlib_aliases = set(importlib_before)
    for named_expression in _prior_deterministic_named_expressions(
        expression,
        call,
        eager_generator_consumers=eager_generator_consumers,
    ):
        target_name = named_expression.target.id
        sys_aliases.discard(target_name)
        modules_aliases.discard(target_name)
        pop_aliases.discard(target_name)
        clear_aliases.discard(target_name)
        importlib_aliases.discard(target_name)
        value = named_expression.value
        if isinstance(value, ast.Name):
            if value.id in sys_aliases:
                sys_aliases.add(target_name)
            elif value.id in modules_aliases:
                modules_aliases.add(target_name)
            elif value.id in pop_aliases:
                pop_aliases.add(target_name)
            elif value.id in clear_aliases:
                clear_aliases.add(target_name)
            elif value.id in importlib_aliases:
                importlib_aliases.add(target_name)
        elif (
            isinstance(value, ast.Attribute)
            and value.attr == "modules"
            and isinstance(value.value, ast.Name)
            and value.value.id in sys_aliases
        ):
            modules_aliases.add(target_name)
        elif isinstance(value, ast.Attribute) and value.attr in {"pop", "__delitem__", "clear"}:
            is_modules_mapping = (isinstance(value.value, ast.Name) and value.value.id in modules_aliases) or (
                isinstance(value.value, ast.Attribute)
                and value.value.attr == "modules"
                and isinstance(value.value.value, ast.Name)
                and value.value.value.id in sys_aliases
            )
            if is_modules_mapping:
                if value.attr == "clear":
                    clear_aliases.add(target_name)
                else:
                    pop_aliases.add(target_name)
    return (
        frozenset(sys_aliases),
        frozenset(modules_aliases),
        frozenset(pop_aliases),
        frozenset(clear_aliases),
        frozenset(importlib_aliases),
    )


def _line_calls_priority_alias(code_line: bytes, aliases: frozenset[bytes]) -> bool:
    aliases = _referenced_priority_aliases(code_line, aliases)
    return _fragment_has_continued_priority_alias_call(code_line, aliases) or any(
        re.search(
            rb"(?<![A-Za-z0-9_])(?:\(\s*)*"
            + re.escape(alias)
            + rb"(?:\s*\)\s*)*(?:\(|\s*\.\s*[A-Za-z_]\w*(?:\s*\)\s*)*"
            rb"(?:\s*\.\s*__call__(?:\s*\)\s*)*)*\s*\()",
            code_line,
        )
        or re.search(
            rb"(?<![A-Za-z0-9_.])(?:builtins\.)?getattr\s*\(\s*"
            + re.escape(alias)
            + rb"\s*,\s*['\"][A-Za-z_]\w*['\"]\s*\)\s*\(",
            code_line,
        )
        for alias in aliases
    )


def _target_bound_priority_aliases(target: ast.AST, aliases: frozenset[bytes]) -> frozenset[bytes]:
    if isinstance(target, ast.Name):
        name = target.id.encode()
        return frozenset({name}) if name in aliases else frozenset()
    if isinstance(target, ast.Starred):
        return _target_bound_priority_aliases(target.value, aliases)
    if isinstance(target, (ast.Tuple, ast.List)):
        return frozenset(alias for element in target.elts for alias in _target_bound_priority_aliases(element, aliases))
    return frozenset()


def _statement_bound_priority_aliases(statement: ast.stmt, aliases: frozenset[bytes]) -> frozenset[bytes]:
    if isinstance(statement, ast.Assign):
        return frozenset(
            alias for target in statement.targets for alias in _target_bound_priority_aliases(target, aliases)
        )
    if isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
        return _target_bound_priority_aliases(statement.target, aliases)
    if isinstance(statement, (ast.For, ast.AsyncFor)):
        return _target_bound_priority_aliases(statement.target, aliases)
    if isinstance(statement, (ast.With, ast.AsyncWith)):
        return frozenset(
            alias
            for item in statement.items
            if item.optional_vars is not None and _is_contextlib_nullcontext_call(item.context_expr)
            for alias in _target_bound_priority_aliases(item.optional_vars, aliases)
        )
    if isinstance(statement, ast.Import):
        return frozenset(
            name
            for alias in statement.names
            for name in ((alias.asname or alias.name.split(".", maxsplit=1)[0]).encode(),)
            if name in aliases
        )
    if isinstance(statement, ast.ImportFrom):
        return frozenset(
            name for alias in statement.names for name in ((alias.asname or alias.name).encode(),) if name in aliases
        )
    if isinstance(statement, ast.Delete):
        return frozenset(
            alias for target in statement.targets for alias in _target_bound_priority_aliases(target, aliases)
        )
    return frozenset()


def _definitely_executed_late_shadow_aliases(
    code_line: bytes, aliases: frozenset[bytes], *, nested: bool
) -> frozenset[bytes]:
    source = textwrap.dedent(code_line.decode("utf-8", errors="ignore"))
    try:
        tree = ast.parse(source)
    except SyntaxError:
        if not source.rstrip().endswith(":"):
            return frozenset()
        try:
            tree = ast.parse(f"{source.rstrip()}\n    pass\n")
        except (SyntaxError, ValueError):
            return frozenset()
    except ValueError:
        return frozenset()
    if len(tree.body) != 1:
        return frozenset()

    statement = tree.body[0]
    if isinstance(statement, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Import, ast.ImportFrom, ast.Delete)):
        return _statement_bound_priority_aliases(statement, aliases)
    if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        statement_name = statement.name.encode("utf-8")
        return frozenset({statement_name}) if statement_name in aliases else frozenset()
    if not nested and isinstance(statement, (ast.With, ast.AsyncWith)):
        return _statement_bound_priority_aliases(statement, aliases)
    if not nested and isinstance(statement, ast.Expr) and isinstance(statement.value, ast.NamedExpr):
        return _target_bound_priority_aliases(statement.value.target, aliases)
    if (
        isinstance(statement, (ast.For, ast.AsyncFor))
        and isinstance(statement.iter, (ast.List, ast.Tuple, ast.Set))
        and statement.iter.elts
    ):
        return _target_bound_priority_aliases(statement.target, aliases)
    return frozenset()


def _with_target_late_shadow_aliases(code_line: bytes, aliases: frozenset[bytes]) -> frozenset[bytes]:
    source = textwrap.dedent(code_line.decode("utf-8", errors="ignore"))
    try:
        tree = ast.parse(source)
    except SyntaxError:
        if not source.rstrip().endswith(":"):
            return frozenset()
        try:
            tree = ast.parse(f"{source.rstrip()}\n    pass\n")
        except (SyntaxError, ValueError):
            return frozenset()
    except ValueError:
        return frozenset()
    if len(tree.body) != 1 or not isinstance(tree.body[0], (ast.With, ast.AsyncWith)):
        return frozenset()
    return frozenset(
        alias
        for item in tree.body[0].items
        if item.optional_vars is not None
        for alias in _target_bound_priority_aliases(item.optional_vars, aliases)
    )


def _line_indent_width(line: bytes) -> int:
    return len(line) - len(line.lstrip(b" \t"))


def _compound_header_keyword(structural_line: bytes) -> bytes | None:
    stripped = structural_line.lstrip()
    header_match = _COMPOUND_HEADER_MATCH_PATTERN.search(structural_line)
    if header_match is not None and _is_embedded_top_level_prefix(structural_line[: header_match.start()]):
        stripped = structural_line[header_match.start() :].lstrip()
    for keyword in (b"async def", b"elif", b"else", b"except", b"finally", b"if", b"for", b"while", b"try"):
        if stripped == keyword + b":" or stripped.startswith(keyword + b" ") or stripped.startswith(keyword + b":"):
            return keyword
    return None


def _line_end_offset(candidate: bytes, line_start: int) -> int:
    line_end = candidate.find(b"\n", line_start)
    return len(candidate) if line_end == -1 else line_end + 1


def _compound_header_start(line_start: int, structural_line: bytes) -> int:
    header_match = _COMPOUND_HEADER_MATCH_PATTERN.search(structural_line)
    if header_match is None:
        return line_start
    prefix = structural_line[: header_match.start()]
    if _is_embedded_top_level_prefix(prefix):
        return line_start + header_match.start()
    return line_start


def _first_body_statement_segment(
    candidate: bytes, header_line_end: int, header_indent: int, _depth: int = 0
) -> tuple[int, int] | None:
    line_start = header_line_end
    while line_start < len(candidate):
        line_end = _line_end_offset(candidate, line_start)
        line = candidate[line_start:line_end]
        structural_line = _python_structural_line_bytes(line).rstrip()
        if not structural_line:
            line_start = line_end
            continue
        if _line_indent_width(line) <= header_indent:
            return None

        statement_end = line_end
        paren_depth = _line_parenthesis_delta(line)
        while (
            _line_has_explicit_continuation(candidate[line_start:statement_end]) or paren_depth > 0
        ) and statement_end < len(candidate):
            continuation_start = statement_end
            statement_end = _line_end_offset(candidate, continuation_start)
            paren_depth += _line_parenthesis_delta(candidate[continuation_start:statement_end])

        if structural_line.endswith(b":") and _depth < _MAX_BODY_STATEMENT_NESTING:
            nested_segment = _first_body_statement_segment(
                candidate, statement_end, _line_indent_width(line), _depth + 1
            )
            if nested_segment is not None:
                statement_end = nested_segment[1]
        return line_start, statement_end
    return None


def _definition_time_usage_segments(candidate: bytes, usage_start: int, usage_end: int) -> list[tuple[int, int]]:
    """Complete retained definition-time expressions with enough syntax to parse."""
    line_start = candidate.rfind(b"\n", 0, usage_start) + 1
    segments: list[tuple[int, int]] = []
    cursor = usage_end
    structural_usage = _python_structural_line_bytes(candidate[line_start:usage_end]).lstrip()

    if structural_usage.startswith(b"@"):
        while cursor < len(candidate):
            next_line_end = _line_end_offset(candidate, cursor)
            next_line = candidate[cursor:next_line_end]
            structural_next = _python_structural_line_bytes(next_line).lstrip()
            if structural_next.startswith(b"@"):
                segments.append((cursor, next_line_end))
                cursor = next_line_end
                continue
            if not structural_next.startswith((b"def ", b"async def ", b"class ")):
                return segments
            header_start = cursor
            header_end = next_line_end
            parenthesis_depth = _line_parenthesis_delta(next_line)
            while (
                _line_has_explicit_continuation(candidate[header_start:header_end]) or parenthesis_depth > 0
            ) and header_end < len(candidate):
                continuation_start = header_end
                header_end = _line_end_offset(candidate, continuation_start)
                parenthesis_depth += _line_parenthesis_delta(candidate[continuation_start:header_end])
            segments.append((header_start, header_end))
            body_segment = _first_body_statement_segment(candidate, header_end, _line_indent_width(next_line))
            if body_segment is not None:
                segments.append(body_segment)
            return segments
        return segments

    if structural_usage.startswith((b"def ", b"async def ", b"class ")):
        body_segment = _first_body_statement_segment(
            candidate,
            usage_end,
            _line_indent_width(candidate[line_start:usage_end]),
        )
        if body_segment is not None:
            segments.append(body_segment)
    return segments


def _nearby_prior_source_segments(candidate: bytes, before_offset: int) -> list[tuple[int, int]]:
    """Return a small non-comment context immediately before a retained usage."""
    segments: list[tuple[int, int]] = []
    selected_bytes = 0
    search_end = before_offset
    while search_end > 0 and len(segments) < 8 and selected_bytes < _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES // 2:
        line_end = search_end - 1 if candidate[search_end - 1 : search_end] == b"\n" else search_end
        line_start = candidate.rfind(b"\n", 0, line_end) + 1
        if line_start >= search_end:
            break
        line = candidate[line_start:search_end]
        search_end = line_start
        structural_line = _python_structural_line_bytes(line).strip()
        if not structural_line:
            continue
        if not line[:1].isspace() and not _is_embedded_top_level_prefix(
            line[: len(line) - len(line.lstrip(b"\x00\xff \t\r"))]
        ):
            continue
        prefix_length = len(line) - len(line.lstrip(b"\x00\xff"))
        selected_bytes += len(line) - prefix_length
        segments.append((line_start + prefix_length, line_start + len(line)))
    return list(reversed(segments))


def _following_usage_call_segments(candidate: bytes, usage_start: int, usage_end: int) -> list[tuple[int, int]]:
    """Return the immediate call of a name assigned by a retained usage line."""
    usage_line_start = candidate.rfind(b"\n", 0, usage_start) + 1
    binding_name = _simple_late_binding_name(candidate[usage_line_start:usage_end])
    if binding_name is None:
        return []
    next_line_end = _line_end_offset(candidate, usage_end)
    if next_line_end <= usage_end:
        return []
    next_line = candidate[usage_end:next_line_end]
    if binding_name not in _callable_root_names(_python_structural_line_bytes(next_line)):
        return []
    return [(usage_end, next_line_end)]


def _previous_header_context_segments(
    candidate: bytes,
    before_line_start: int,
    indent: int,
    keywords: set[bytes],
    continuation_keywords: set[bytes] | None = None,
) -> list[tuple[int, int]]:
    search_end = before_line_start
    while search_end > 0:
        previous_line_end = search_end - 1
        previous_line_start = candidate.rfind(b"\n", 0, previous_line_end) + 1
        previous_line = candidate[previous_line_start:search_end]
        search_end = previous_line_start
        structural_line = _python_structural_line_bytes(previous_line).rstrip()
        if not structural_line:
            continue
        previous_indent = _line_indent_width(previous_line)
        if previous_indent < indent:
            return []
        if previous_indent != indent:
            continue
        framed_header_start = _same_line_compound_header_start(structural_line, previous_line_start)
        if framed_header_start is not None and not structural_line[: framed_header_start - previous_line_start].strip(
            b" \t\r"
        ):
            framed_header_start = None
        header_line = (
            structural_line[framed_header_start - previous_line_start :]
            if framed_header_start is not None
            else structural_line
        )
        keyword = _compound_header_keyword(header_line)
        if keyword not in keywords or not header_line.endswith(b":"):
            if keyword in (continuation_keywords or set()) and header_line.endswith(b":"):
                continue
            return []
        header_start = framed_header_start or _compound_header_start(previous_line_start, structural_line)
        header_segment = (header_start, previous_line_start + len(previous_line))
        body_segment = _first_body_statement_segment(candidate, previous_line_start + len(previous_line), indent)
        if body_segment is None:
            return [header_segment]
        return [header_segment, body_segment]
    return []


def _try_else_context_segments(candidate: bytes, clause_line_start: int, indent: int) -> list[tuple[int, int]]:
    except_context = _previous_header_context_segments(candidate, clause_line_start, indent, {b"except"})
    try_context = _previous_header_context_segments(
        candidate,
        clause_line_start,
        indent,
        {b"try"},
        {b"except"},
    )
    if try_context and except_context:
        return [*try_context, *except_context]
    return []


def _matching_clause_context_segments(
    candidate: bytes,
    clause_line_start: int,
    indent: int,
    clause_keyword: bytes | None,
) -> list[tuple[int, int]]:
    if clause_keyword in {b"else", b"elif"}:
        context = _previous_header_context_segments(
            candidate,
            clause_line_start,
            indent,
            {b"if", b"for", b"while"},
            {b"elif"},
        )
        if context:
            return context
        if clause_keyword == b"else":
            return _try_else_context_segments(candidate, clause_line_start, indent)
    if clause_keyword in {b"except", b"finally"}:
        continuation_keywords = {b"except", b"else"} if clause_keyword == b"finally" else {b"except"}
        return _previous_header_context_segments(
            candidate,
            clause_line_start,
            indent,
            {b"try"},
            continuation_keywords,
        )
    return []


def _enclosing_compound_header_segments(candidate: bytes, line_start: int) -> list[tuple[int, int]]:
    line_end = candidate.find(b"\n", line_start)
    if line_end == -1:
        line_end = len(candidate)
    current_indent = _line_indent_width(candidate[line_start:line_end])
    if current_indent == 0:
        return []

    segments: list[tuple[int, int]] = []
    search_end = line_start
    while current_indent > 0 and search_end > 0:
        previous_line_end = search_end - 1
        previous_line_start = candidate.rfind(b"\n", 0, previous_line_end) + 1
        previous_line = candidate[previous_line_start:search_end]
        search_end = previous_line_start
        structural_line = _python_structural_line_bytes(previous_line).rstrip()
        if not structural_line:
            continue
        previous_indent = _line_indent_width(previous_line)
        if previous_indent < current_indent and structural_line.endswith(b":"):
            header_start = _compound_header_start(previous_line_start, structural_line)
            header_segment = (header_start, previous_line_start + len(previous_line))
            clause_context = _matching_clause_context_segments(
                candidate,
                previous_line_start,
                previous_indent,
                _compound_header_keyword(structural_line),
            )
            segments.append(header_segment)
            segments.extend(reversed(clause_context))
            current_indent = previous_indent
    return list(reversed(segments))


def _candidate_start_with_enclosing_header(candidate: bytes, start: int) -> int:
    line_start = candidate.rfind(b"\n", 0, start) + 1
    line_end = candidate.find(b"\n", start)
    if line_end == -1:
        line_end = len(candidate)
    if _line_indent_width(candidate[line_start:line_end]) == 0:
        return start
    header_segments = _enclosing_compound_header_segments(candidate, line_start)
    return header_segments[0][0] if header_segments else start


def _merge_candidate_segment_ranges(segment_ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(segment_ranges):
        if not merged or start > merged[-1][1]:
            merged.append((start, end))
            continue
        previous_start, previous_end = merged[-1]
        merged[-1] = (previous_start, max(previous_end, end))
    return merged


def _compact_candidate_segments(candidate: bytes, segment_ranges: list[tuple[int, int]]) -> bytes:
    if len(segment_ranges) == 1:
        start, end = segment_ranges[0]
        return candidate[start:end]
    return b"\n".join(candidate[start:end].rstrip(b"\n") for start, end in segment_ranges)


def _select_prioritized_embedded_python_snippets(
    candidates: list[_EmbeddedPythonCandidate],
    bounded: bytes | None = None,
) -> tuple[list[_SelectedEmbeddedPythonCandidate], list[tuple[int, int]]]:
    selected: list[_SelectedEmbeddedPythonCandidate] = []
    selected_spans: set[tuple[int, int]] = set()
    priority_offsets = _priority_import_offsets(bounded) if bounded is not None else []
    selected_default_candidates = 0
    selected_priority_candidates = 0
    omitted_budgeted_spans: list[tuple[int, int]] = []
    for candidate, span, real_ranges in candidates:
        if span in selected_spans:
            continue
        has_priority_marker = (
            _span_contains_priority_offset(span, priority_offsets)
            if bounded is not None
            else _PRIORITY_EMBEDDED_PYTHON_IMPORT_PATTERN.search(bytes(candidate).lower()) is not None
        )
        oversized_priority_candidate = (
            has_priority_marker and bounded is not None and len(candidate) > _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES
        )
        if oversized_priority_candidate:
            if selected_priority_candidates >= _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPETS:
                omitted_budgeted_spans.append(span)
                continue
            candidate, span, real_ranges = _bounded_priority_embedded_python_candidate(
                bytes(candidate), span, priority_offsets
            )
            if span in selected_spans:
                continue
            selected_priority_candidates += 1
        elif selected_default_candidates >= _MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS:
            if not has_priority_marker:
                omitted_budgeted_spans.append(span)
                continue
            if selected_priority_candidates >= _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPETS:
                omitted_budgeted_spans.append(span)
                continue
            if bounded is not None:
                candidate, span, real_ranges = _bounded_priority_embedded_python_candidate(
                    bytes(candidate), span, priority_offsets
                )
            else:
                candidate = bytes(candidate[:_MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES])
                span = (span[0], span[0] + len(candidate))
                real_ranges = (span,)
            if span in selected_spans:
                continue
            selected_priority_candidates += 1
        else:
            selected_default_candidates += 1
            if not has_priority_marker and len(candidate) > _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
                candidate = candidate[:_MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES]
                span = (span[0], span[0] + len(candidate))
                real_ranges = (span,)
                if span in selected_spans:
                    continue
            candidate = bytes(candidate)
        selected_spans.add(span)
        selected.append((candidate, span, real_ranges))
    return selected, omitted_budgeted_spans


def _complete_brace_truncated_line_candidate(
    bounded: bytes,
    span: tuple[int, int],
) -> tuple[bytes, tuple[int, int]] | None:
    """Extend a failed block candidate through its remaining indented lines."""
    if span[1] >= len(bounded) or bounded[span[1] : span[1] + 1] != b"}":
        return None
    line_end = bounded.find(b"\n", span[1])
    end = len(bounded) if line_end < 0 else line_end + 1
    if end <= span[1]:
        return None

    header_end = bounded.find(b"\n", span[0], span[1])
    if header_end < 0:
        return bounded[span[0] : end], (span[0], end)
    header_indent = _line_indent_width(bounded[span[0] : header_end + 1])
    byte_limit = min(len(bounded), span[0] + _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES)
    while end < byte_limit:
        next_line_end = bounded.find(b"\n", end, byte_limit)
        next_end = byte_limit if next_line_end < 0 else next_line_end + 1
        line = bounded[end:next_end]
        null_offset = line.find(b"\x00")
        if null_offset >= 0:
            break
        structural_line = _python_structural_line_bytes(line)
        if structural_line.strip() and _line_indent_width(line) <= header_indent:
            break
        end = next_end
    return bounded[span[0] : end], (span[0], end)


def _embedded_python_scan_windows(data: bytes) -> list[bytes]:
    if len(data) <= _EMBEDDED_PYTHON_SCAN_WINDOW_BYTES:
        return [data]
    return [data[:_EMBEDDED_PYTHON_SCAN_WINDOW_BYTES], data[-_EMBEDDED_PYTHON_SCAN_WINDOW_BYTES:]]


def _python_structural_line_bytes(line: bytes) -> bytes:
    structural = bytearray()
    quote_marker: bytes | None = None
    escaped = False
    index = 0
    while index < len(line):
        if quote_marker is not None:
            if escaped:
                escaped = False
                index += 1
                continue
            if len(quote_marker) == 1 and line[index] == ord("\\"):
                escaped = True
                index += 1
                continue
            if line.startswith(quote_marker, index):
                index += len(quote_marker)
                quote_marker = None
                continue
            index += 1
            continue

        byte = line[index]
        if byte == ord("#"):
            break
        if line.startswith(b'"""', index) or line.startswith(b"'''", index):
            quote_marker = line[index : index + 3]
            index += 3
            continue
        if byte in {ord("'"), ord('"')}:
            quote_marker = bytes([byte])
            index += 1
            continue
        structural.append(byte)
        index += 1
    return bytes(structural)


def _triple_quote_state_after_line(line: bytes, quote: bytes | None) -> bytes | None:
    index = 0
    while index < len(line):
        if quote is not None:
            end = _find_unescaped_marker(line, quote, index)
            if end == -1:
                return quote
            index = end + len(quote)
            quote = None
            continue

        byte = line[index]
        if byte == ord("#"):
            return None
        if (line.startswith(b'"""', index) or line.startswith(b"'''", index)) and not _is_escaped_marker(line, index):
            quote = line[index : index + 3]
            index += 3
            continue
        if byte in {ord("'"), ord('"')}:
            single_quote = byte
            index += 1
            escaped = False
            while index < len(line):
                current = line[index]
                if escaped:
                    escaped = False
                elif current == ord("\\"):
                    escaped = True
                elif current == single_quote:
                    index += 1
                    break
                index += 1
            continue
        index += 1
    return quote


def _find_unescaped_marker(line: bytes, marker: bytes, start: int) -> int:
    index = line.find(marker, start)
    while index != -1:
        if not _is_escaped_marker(line, index):
            return index
        index = line.find(marker, index + 1)
    return -1


def _is_escaped_marker(line: bytes, index: int) -> bool:
    backslashes = 0
    position = index - 1
    while position >= 0 and line[position] == ord("\\"):
        backslashes += 1
        position -= 1
    return backslashes % 2 == 1


def _line_has_explicit_continuation(line: bytes) -> bool:
    return _python_structural_line_bytes(line).rstrip().endswith(b"\\")


def _line_parenthesis_delta(line: bytes) -> int:
    structural = _python_structural_line_bytes(line)
    return (
        structural.count(b"(")
        + structural.count(b"[")
        + structural.count(b"{")
        - structural.count(b")")
        - structural.count(b"]")
        - structural.count(b"}")
    )


def _is_embedded_top_level_prefix(prefix: bytes) -> bool:
    if not prefix:
        return True
    stripped_prefix = prefix.strip()
    if stripped_prefix == b"":
        return False
    return not any(0x20 <= byte < 0x7F for byte in stripped_prefix)


def _context_statement_start(line: bytes) -> int | None:
    for match in _EMBEDDED_PYTHON_CONTEXT_START_PATTERN.finditer(line):
        if _is_embedded_top_level_prefix(line[: match.start()]):
            return match.start()
    for match in _EMBEDDED_PYTHON_STATIC_MEMBER_CONTEXT_START_PATTERN.finditer(line):
        if _is_embedded_top_level_prefix(line[: match.start()]):
            return match.start()
    for match in _EMBEDDED_PYTHON_STATIC_MAPPING_CALL_CONTEXT_START_PATTERN.finditer(line):
        if _is_embedded_top_level_prefix(line[: match.start()]):
            return match.start()
    structural_line = _python_structural_line_bytes(line)
    for match in _EMBEDDED_PYTHON_COMPOUND_CONTEXT_START_PATTERN.finditer(structural_line):
        if _is_embedded_top_level_prefix(structural_line[: match.start()]):
            return match.start()
    return None


def _assignment_targets(tree: ast.AST) -> list[str]:
    targets: list[str] = []
    for statement in getattr(tree, "body", []):
        if isinstance(statement, ast.Assign):
            for target in statement.targets:
                targets.extend(_assignment_target_names(target))
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            targets.extend(_assignment_target_names(statement.target))
    return targets


def _assignment_target_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, ast.Starred):
        return _assignment_target_names(target.value)
    if isinstance(target, (ast.Tuple, ast.List)):
        return [name for element in target.elts for name in _assignment_target_names(element)]
    return []


def _assignment_target_root_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, ast.Starred):
        return _assignment_target_root_names(target.value)
    if isinstance(target, (ast.Attribute, ast.Subscript)):
        return _assignment_target_root_names(target.value)
    if isinstance(target, (ast.Tuple, ast.List)):
        return [name for element in target.elts for name in _assignment_target_root_names(element)]
    return []


def _is_priority_assignment_context(context: bytes, statement: bytes) -> bool:
    code_str, _byte_offsets = _decode_utf8_with_byte_offsets(context + statement)
    statement_str, _statement_byte_offsets = _decode_utf8_with_byte_offsets(statement)
    try:
        statement_tree = ast.parse(statement_str)
    except (SyntaxError, ValueError):
        return False

    targets = _assignment_targets(statement_tree)
    if not targets:
        return False
    if any(
        _expression_is_priority_alias_reference(value, set())
        for _target, value in _assignment_targets_and_values_in_tree(statement_tree)
    ):
        return True

    probe = code_str + "\n" + "\n".join(call for target in targets for call in _priority_assignment_probe_calls(target))
    try:
        probe_tree = ast.parse(probe)
    except (RecursionError, SyntaxError, ValueError):
        return False
    try:
        return bool(
            _resolve_alias_aware_high_risk_calls(probe_tree)
            or JITScriptDetector._dangerous_builtin_calls_in_tree(probe_tree)
        )
    except RecursionError:
        return True


def _tree_imports_priority_module(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(_is_priority_module_name(alias.name) for alias in node.names):
            return True
        if isinstance(node, ast.ImportFrom) and node.module is not None and _is_priority_module_name(node.module):
            return True
    return False


def _compact_tracked_builtins_import_statement(statement: bytes) -> bytes | None:
    tracked_imports = _canonical_builtins_member_import_aliases(
        statement, frozenset({"dict", "getattr", "vars", "setattr", "delattr"})
    )
    if not tracked_imports:
        return None
    imports = ", ".join(
        alias.name if (alias.asname or alias.name) == alias.name else f"{alias.name} as {alias.asname}"
        for alias in tracked_imports
    )
    return f"from builtins import {imports}\n".encode()


def _canonical_builtins_member_import_aliases(statement: bytes, member_names: frozenset[str]) -> list[ast.alias]:
    source, _byte_offsets = _decode_utf8_with_byte_offsets(statement)
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []

    def selected_member_imports(statements: list[ast.stmt]) -> list[ast.alias] | None:
        member_imports: list[ast.alias] = []
        for child in statements:
            if isinstance(child, ast.Pass):
                continue
            if isinstance(child, ast.Expr):
                try:
                    ast.literal_eval(child.value)
                except (MemoryError, RecursionError, SyntaxError, TypeError, ValueError):
                    return None
                continue
            if isinstance(child, ast.If):
                try:
                    condition = ast.literal_eval(child.test)
                except (MemoryError, RecursionError, SyntaxError, TypeError, ValueError):
                    return None
                selected_branch = child.body if bool(condition) else child.orelse
                nested_imports = selected_member_imports(selected_branch)
                if nested_imports is None:
                    return None
                member_imports.extend(nested_imports)
                continue
            if not isinstance(child, ast.ImportFrom) or child.module != "builtins":
                return None
            member_imports.extend(alias for alias in child.names if alias.name in member_names)
        return member_imports

    return selected_member_imports(tree.body) or []


def _builtins_dict_import_alias_names(statement: bytes) -> set[str]:
    return {
        alias.asname or "dict" for alias in _canonical_builtins_member_import_aliases(statement, frozenset({"dict"}))
    }


def _builtins_helper_import_alias_bindings(statement: bytes) -> dict[str, str]:
    helper_names = frozenset({"getattr", "vars", "setattr", "delattr"})
    return {
        alias.asname or alias.name: alias.name
        for alias in _canonical_builtins_member_import_aliases(statement, helper_names)
    }


def _is_priority_prefix_context_statement(
    context: bytes,
    statement: bytes,
    active_priority_names: set[str] | None = None,
) -> bool:
    descriptor_reference = _simple_late_assignment_value_reference(statement)
    if (
        active_priority_names
        and descriptor_reference is not None
        and descriptor_reference.split(".", maxsplit=1)[0] in active_priority_names
    ):
        return True
    if (
        active_priority_names
        and not _python_identifier_names(statement).isdisjoint(active_priority_names)
        and any(
            marker in statement
            for marker in (b"__dict__", b"setattr", b"delattr", b".update", b"__setitem__", b"setdefault")
        )
    ):
        return True
    aliases = (
        frozenset(name.encode("utf-8") for name in active_priority_names)
        if active_priority_names is not None
        else _priority_import_aliases(context)
    )
    if (
        aliases
        and _runpy_priority_member_update_key(statement, _python_structural_line_bytes(statement), aliases) is not None
    ):
        return True
    if aliases and _runpy_priority_namespace_update_binding(statement, aliases) is not None:
        return True
    if aliases and _runpy_priority_deleted_member_key(statement, aliases) is not None:
        return True
    if aliases:
        if descriptor_reference is not None and (
            descriptor_reference == "dict"
            or descriptor_reference.startswith("dict.")
            or descriptor_reference.endswith(".dict")
            or descriptor_reference.endswith((".dict.pop", ".dict.__delitem__", ".pop", ".__delitem__"))
        ):
            return True
        alias_names = {alias.decode("utf-8") for alias in aliases}
        saved_delete_aliases = {
            match.group(1).decode("utf-8")
            for match in re.finditer(
                rb"(?m)^\s*([A-Za-z_]\w*)\s*=\s*(?:(?:builtins\.)?dict|[A-Za-z_]\w*\s*\.\s*__dict__)"
                rb"\s*\.\s*(?:pop|__delitem__)\b",
                context,
            )
        }
        for forwarded_alias, forwarded_dependency in re.findall(
            rb"(?m)^\s*([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*$",
            context,
        ):
            if forwarded_dependency.decode("utf-8") in saved_delete_aliases:
                saved_delete_aliases.add(forwarded_alias.decode("utf-8"))
        if _simple_late_assignment_value_reference(statement) in saved_delete_aliases:
            return True
        statement_identifiers = _python_identifier_names(statement)
        if not statement_identifiers.isdisjoint(saved_delete_aliases) and not statement_identifiers.isdisjoint(
            alias_names
        ):
            return True
        if not statement_identifiers.isdisjoint(alias_names) and any(
            marker in statement for marker in (b"del ", b".pop", b"__delitem__", b"delattr")
        ):
            return True
    if aliases and (
        re.match(rb"\s*import\s+builtins(?:\s+as\s+[A-Za-z_]\w*)?(?:\s|$)", statement) is not None
        or re.match(rb"\s*from\s+builtins\s+import\s+dict(?:\s+as\s+[A-Za-z_]\w*)?(?:\s|$)", statement) is not None
    ):
        return True
    code_str, _byte_offsets = _decode_utf8_with_byte_offsets(statement)
    try:
        tree = ast.parse(code_str)
    except (RecursionError, SyntaxError, ValueError):
        return False
    if aliases:
        tracked_builtins_helper_references = {
            "builtins.getattr",
            "builtins.vars",
            "builtins.setattr",
            "builtins.delattr",
        }
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
                targets = [node.target]
            else:
                continue
            if any(_simple_reference_name(target) in tracked_builtins_helper_references for target in targets):
                return True
        for target, value in _assignment_targets_and_values_in_tree(tree):
            if target and _simple_reference_name(value) in tracked_builtins_helper_references:
                return True
    if _tree_imports_priority_module(tree):
        return True
    return _is_priority_assignment_context(context, statement)


def _is_prefix_context_shadow_statement(context: bytes, statement: bytes) -> bool:
    if not context:
        return False
    context_names = _prefix_context_binding_names(context)
    if not context_names:
        return False
    return not _statement_defined_names(statement).isdisjoint(context_names)


def _statement_defined_names(statement: bytes) -> set[str]:
    statement_str, _byte_offsets = _decode_utf8_with_byte_offsets(statement)
    try:
        tree = ast.parse(statement_str)
    except (SyntaxError, ValueError):
        return set()

    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.asname or alias.name.split(".", maxsplit=1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.update(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                names.update(_assignment_target_names(target))
                names.update(_assignment_target_root_names(target))
    return names


def _statement_bound_names(statement: bytes) -> set[str]:
    statement_str, _byte_offsets = _decode_utf8_with_byte_offsets(statement)
    try:
        tree = ast.parse(statement_str)
    except (SyntaxError, ValueError):
        return set()

    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.asname or alias.name.split(".", maxsplit=1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.update(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                names.update(_assignment_target_names(target))
    return names


def _statement_referenced_names(statement: bytes) -> set[str]:
    statement_str, _byte_offsets = _decode_utf8_with_byte_offsets(statement)
    try:
        tree = ast.parse(statement_str)
    except (SyntaxError, ValueError):
        return set()
    return {node.id for node in ast.walk(tree) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)}


def _drop_context_statement_index(context: list[bytes]) -> int:
    later_references: set[str] = set()
    for index in range(len(context) - 1, -1, -1):
        if _is_deferred_annotations_directive(context[index]):
            continue
        defined_names = _statement_defined_names(context[index])
        if defined_names.isdisjoint(later_references):
            return index
        later_references.difference_update(defined_names)
        later_references.update(_statement_referenced_names(context[index]))
    return len(context)


def _prefix_context_binding_names(context: bytes) -> set[str]:
    code_str, _byte_offsets = _decode_utf8_with_byte_offsets(context)
    try:
        tree = ast.parse(code_str)
    except (SyntaxError, ValueError):
        return set()

    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.asname or alias.name.split(".", maxsplit=1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.update(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                names.update(_assignment_target_names(target))
    return names


def _is_deferred_annotations_directive(statement: bytes) -> bool:
    return b"__future__" in statement and b"annotations" in statement and _source_defers_annotations(statement)


def _priority_prefix_contexts_at_offsets(data: bytes, offsets: list[int]) -> dict[int, bytes]:
    """Return bounded top-level dangerous imports and aliases from a prefix window."""
    requested_offsets = sorted({offset for offset in offsets if 0 <= offset <= len(data)})
    if not requested_offsets:
        return {}
    contexts: dict[int, bytes] = {}
    context: list[bytes] = []
    context_size = 0
    active_priority_names: set[str] = set()
    compact_alias_expressions: dict[str, bytes] = {}
    retained_context_names: set[str] = set()
    lines = data.splitlines(keepends=True)
    line_offsets: list[int] = []
    current_offset = 0
    for line in lines:
        line_offsets.append(current_offset)
        current_offset += len(line)

    index = 0
    requested_index = 0
    multiline_quote: bytes | None = None

    def capture_offsets_before(end: int) -> None:
        nonlocal requested_index
        snapshot: bytes | None = None
        while requested_index < len(requested_offsets) and requested_offsets[requested_index] < end:
            if snapshot is None:
                snapshot = b"".join(context)
            contexts[requested_offsets[requested_index]] = snapshot
            requested_index += 1

    while index < len(lines):
        capture_offsets_before(line_offsets[index] + len(lines[index]))
        if requested_index >= len(requested_offsets):
            return contexts
        start = _context_statement_start(lines[index])
        if start is None:
            multiline_quote = _triple_quote_state_after_line(lines[index], multiline_quote)
            index += 1
            continue
        if multiline_quote is not None:
            multiline_quote = _triple_quote_state_after_line(lines[index], multiline_quote)
            index += 1
            continue

        statement_line_quote = _triple_quote_state_after_line(lines[index], None)
        statement_lines = [lines[index][start:]]
        paren_depth = _line_parenthesis_delta(statement_lines[0])
        while (_line_has_explicit_continuation(statement_lines[-1]) or paren_depth > 0) and index + 1 < len(lines):
            index += 1
            capture_offsets_before(line_offsets[index] + len(lines[index]))
            continuation = lines[index]
            statement_lines.append(continuation)
            paren_depth += _line_parenthesis_delta(continuation)
        if re.match(rb"\s*if\s+[^:\n]+\s*:\s*$", statement_lines[0]) is not None:
            while index + 1 < len(lines) and lines[index + 1][:1].isspace():
                index += 1
                statement_lines.append(lines[index])

        statement = b"".join(statement_lines).rstrip() + b"\n"
        statement = _compact_tracked_builtins_import_statement(statement) or statement
        preserves_deferred_annotations = _is_deferred_annotations_directive(statement) and _source_defers_annotations(
            b"".join(lines[: index + 1])
        )
        compact_forward = _simple_forwarded_alias_assignment(statement)
        compact_priority_statement = False
        if compact_forward is not None:
            target_name, dependency_name, expression = compact_forward
            retained_expression = compact_alias_expressions.get(dependency_name)
            if retained_expression is None and dependency_name == "builtins":
                retained_expression = b"builtins"
            if retained_expression is None and (
                dependency_name in active_priority_names
                or dependency_name in DANGEROUS_BUILTINS
                or dependency_name in _BUILTINS_MODULE_NAMES
            ):
                retained_expression = expression
            if retained_expression is not None:
                statement = target_name.encode("utf-8") + b" = " + retained_expression + b"\n"
                compact_alias_expressions[target_name] = retained_expression
                compact_priority_statement = True
            elif (
                dependency_name not in DANGEROUS_BUILTINS
                and dependency_name not in _BUILTINS_MODULE_NAMES
                and dependency_name not in retained_context_names
                and target_name not in retained_context_names
            ):
                multiline_quote = statement_line_quote
                index += 1
                continue
        else:
            binding_name = _simple_late_binding_name(_python_structural_line_bytes(statement))
            if binding_name is not None:
                compact_alias_expressions.pop(binding_name, None)

        current_context = b"".join(context)
        if (
            not compact_priority_statement
            and not preserves_deferred_annotations
            and not _is_priority_prefix_context_statement(current_context, statement, active_priority_names)
            and not _is_prefix_context_shadow_statement(current_context, statement)
        ):
            multiline_quote = statement_line_quote
            index += 1
            continue
        if len(statement) > _MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES:
            index += 1
            continue
        while context and context_size + len(statement) > _MAX_EMBEDDED_PYTHON_IMPORT_CONTEXT_BYTES:
            drop_index = (
                next(
                    (
                        context_index
                        for context_index, context_statement in enumerate(context)
                        if _simple_forwarded_alias_assignment(context_statement) is not None
                    ),
                    len(context),
                )
                if compact_priority_statement
                else _drop_context_statement_index([*context, statement])
            )
            if drop_index >= len(context):
                break
            context_size -= len(context.pop(drop_index))
        context.append(statement)
        context_size += len(statement)
        if compact_priority_statement:
            defined_names = {target_name}
            bound_names = defined_names
            priority_aliases: set[str] = set()
        else:
            defined_names = _statement_defined_names(statement)
            bound_names = _statement_bound_names(statement)
            priority_aliases = (
                {alias.decode("utf-8") for alias in _priority_import_aliases(statement)}
                if re.match(rb"\s*(?:import|from)\b", statement) is not None
                else set()
            )
        active_priority_names.difference_update(bound_names - priority_aliases)
        active_priority_names.update(priority_aliases)
        retained_context_names.update(defined_names)
        index += 1

    final_context = b"".join(context)
    for offset in requested_offsets[requested_index:]:
        contexts[offset] = final_context
    return contexts


def _extract_priority_prefix_context(data: bytes) -> bytes:
    """Return bounded top-level dangerous imports and aliases from a prefix window."""
    return _priority_prefix_contexts_at_offsets(data, [len(data)]).get(len(data), b"")


def _append_single_window_prefix_context_windows(
    extraction_windows: list[tuple[bytes, bool]],
    bounded: bytes,
) -> None:
    if not any(marker in bounded for marker in _BUILTIN_ALIAS_CONTEXT_MARKERS):
        return
    starts = [
        match.start()
        for match in _EMBEDDED_PYTHON_START_PATTERN.finditer(bounded)
        if match.start() > 0 and not _is_redundant_forwarding_source_start(bounded, match.start())
    ]
    # The base extraction window already covers the first default candidates.
    # Add contextual windows only for late candidates that need prefix state.
    selected_starts = _deduplicated_context_starts(
        bounded,
        starts[-_MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS:],
    )
    selected_starts = list(dict.fromkeys(selected_starts))
    contexts = _priority_prefix_contexts_at_offsets(bounded, selected_starts)
    for start in selected_starts:
        context = contexts.get(start, b"")
        if context:
            extraction_windows.append((context + b"\n" + bounded[start:], True))


def _embedded_python_extraction_windows(data: bytes) -> list[tuple[bytes, bool]]:
    """Build analysis windows, preserving the first copy of each exact window."""
    windows = _embedded_python_scan_windows(data)
    if len(windows) == 1:
        extraction_windows = [(windows[0], False), *_contextual_priority_framed_windows(windows[0])]
        _append_single_window_prefix_context_windows(extraction_windows, windows[0])
        return list(dict.fromkeys(extraction_windows))

    prefix, tail = windows
    extraction_windows = [(prefix, False), *_contextual_priority_framed_windows(prefix), (tail, False)]
    tail_start = len(data) - len(tail)
    contextual_tail_offset = tail.find(b"\n") + 1
    if contextual_tail_offset == 0:
        contextual_tail_offset = len(tail)
    contextual_tail = tail[contextual_tail_offset:]
    prefix_context_end = min(len(prefix), tail_start + contextual_tail_offset)
    import_context = _extract_priority_prefix_context(data[:prefix_context_end])
    if import_context:
        contextual_source = import_context + b"\n" + contextual_tail
        extraction_windows.append((contextual_source, True))
        if len(contextual_source) <= _EMBEDDED_PYTHON_SCAN_WINDOW_BYTES:
            extraction_windows.extend(_contextual_priority_framed_windows(contextual_source))
        tail_starts = [
            match.start() for match in _EMBEDDED_PYTHON_START_PATTERN.finditer(contextual_tail) if match.start() > 0
        ]
        context_aliases = _priority_import_aliases(import_context)
        priority_tail_start_values, proved_rule_codes = _tail_starts_for_priority_alias_uses(
            contextual_tail,
            tail_starts,
            context_aliases,
            deferred_annotations=(
                b"__future__" in import_context
                and b"annotations" in import_context
                and _source_defers_annotations(import_context)
            ),
        )
        priority_tail_starts = set(priority_tail_start_values)
        for priority_offset in _priority_import_offsets(contextual_tail):
            insertion_index = bisect_right(tail_starts, priority_offset)
            if insertion_index:
                priority_tail_starts.add(tail_starts[insertion_index - 1])
        tail_starts = [
            start
            for start in tail_starts
            if start in priority_tail_starts or not _is_redundant_forwarding_source_start(contextual_tail, start)
        ]
        priority_tail_start_list = _bounded_priority_tail_starts(sorted(priority_tail_starts))
        default_tail_starts = [] if len(contextual_tail) > _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES else tail_starts
        selected_starts = _deduplicated_context_starts(
            contextual_tail,
            sorted(
                set(default_tail_starts[:_MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS])
                | set(priority_tail_start_list)
                | set(tail_starts[-_MAX_DEFAULT_EMBEDDED_PYTHON_SNIPPETS:])
            ),
        )
        selected_starts = list(dict.fromkeys(selected_starts))
        contextual_tail_base = len(import_context) + 1
        selected_contexts = _priority_prefix_contexts_at_offsets(
            contextual_source,
            [contextual_tail_base + start for start in selected_starts],
        )
        targeted_contextual_windows = [
            (
                selected_contexts.get(contextual_tail_base + start, import_context) + b"\n" + contextual_tail[start:],
                True,
            )
            for start in selected_starts
        ]
        if proved_rule_codes and targeted_contextual_windows:
            proof_suffix = b"".join(
                _PROVEN_HIGH_RISK_CALL_PROBES[rule_code][1]
                for rule_code in sorted(proved_rule_codes)
                if rule_code in _PROVEN_HIGH_RISK_CALL_PROBES
            )
            proof_window, include_full_source = targeted_contextual_windows[0]
            targeted_contextual_windows[0] = (proof_window + proof_suffix, include_full_source)
        contextual_windows = [] if proved_rule_codes else _contextual_priority_framed_windows(contextual_source)
        fallback_contextual_windows = [] if proved_rule_codes else [*contextual_windows, (contextual_source, True)]
        extraction_windows[0:0] = [*targeted_contextual_windows, *fallback_contextual_windows]
    return list(dict.fromkeys(extraction_windows))


def _contextual_priority_framed_windows(data: bytes) -> list[tuple[bytes, bool]]:
    first_line_end = data.find(b"\n")
    if first_line_end < 0 or not any(marker in data[first_line_end + 1 :] for marker in (b"\x00", b"\xff")):
        return []
    if b"import" not in data or not _priority_import_offsets(data):
        return []
    potential_framed_calls: list[tuple[int, bytes, bytes]] = []
    offset = 0
    multiline_quote: bytes | None = None
    for line in data.splitlines(keepends=True):
        code_start = 0
        while code_start < len(line) and not 0x20 <= line[code_start] < 0x7F:
            code_start += 1
        structural_line = _python_structural_line_bytes(line[code_start:])
        if (
            multiline_quote is None
            and code_start
            and (
                b"(" in structural_line
                or b"=" in structural_line
                or structural_line.rstrip().endswith(b"\\")
                or re.match(rb"\s*(?:if|elif|else)\b", structural_line) is not None
            )
        ):
            potential_framed_calls.append((offset + code_start, line[code_start:], structural_line))
        multiline_quote = _triple_quote_state_after_line(line, multiline_quote)
        offset += len(line)
    if not potential_framed_calls:
        return []
    full_context = _extract_priority_prefix_context(data)
    aliases = _priority_import_aliases(full_context)
    if not aliases:
        return []
    framed_call_starts = [
        start
        for start, raw_line, structural_line in potential_framed_calls
        if (
            _line_calls_priority_alias(structural_line, aliases)
            or _line_calls_priority_getattr_alias(raw_line, aliases)
            or _line_is_continued_priority_alias_piece(structural_line, aliases)
            or _line_starts_continued_priority_getattr(structural_line)
            or _line_parenthesis_delta(structural_line) > 0
            or _runpy_priority_namespace_update_binding(raw_line, aliases) is not None
            or _runpy_priority_member_update_key(raw_line, structural_line, aliases) is not None
            or (
                _simple_late_binding_name(structural_line) is not None
                and not _python_identifier_names(raw_line).isdisjoint({alias.decode("utf-8") for alias in aliases})
            )
            or re.match(rb"\s*(?:if|elif|else)\b", structural_line) is not None
        )
    ]
    priority_starts = _bounded_priority_tail_starts(framed_call_starts)
    contextual_windows: list[tuple[bytes, bool]] = []
    for start in dict.fromkeys(priority_starts):
        import_context = _extract_priority_prefix_context(data[:start])
        if import_context:
            contextual_windows.append((import_context + b"\n" + data[start:], True))
    return contextual_windows


def _bounded_priority_tail_starts(tail_starts: list[int]) -> list[int]:
    if len(tail_starts) <= _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPETS:
        return tail_starts
    head_count = _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPETS // 2
    tail_count = _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPETS - head_count
    return [*tail_starts[:head_count], *tail_starts[-tail_count:]]


def _deduplicated_context_starts(data: bytes, starts: list[int]) -> list[int]:
    selected: list[int] = []
    for start in dict.fromkeys(starts):
        if selected and start - selected[-1] <= _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES:
            intervening = data[selected[-1] : start]
            if b"\x00" not in intervening and b"\xff" not in intervening:
                continue
        selected.append(start)
    return selected


def _embedded_python_analysis_incomplete_finding(
    *,
    framework: str,
    context: str,
    reason: str,
    message: str,
    max_scan_bytes: int | None = None,
    omitted_snippets: int | None = None,
    candidates_count: int | None = None,
) -> "JITScriptFinding":
    details: dict[str, Any] = {
        "analysis_incomplete": True,
        "reason": reason,
    }
    if max_scan_bytes is not None:
        details["max_scan_bytes"] = max_scan_bytes
    if omitted_snippets is not None:
        details["omitted_snippets"] = omitted_snippets
    if candidates_count is not None:
        details["candidate_snippets"] = candidates_count

    return create_jit_finding(
        message=message,
        severity="INFO",
        context=context,
        pattern=None,
        recommendation="Treat JIT/embedded Python coverage as inconclusive and review the model source.",
        confidence=1.0,
        details=details,
        framework=framework,
        code_snippet=None,
        type="analysis_incomplete",
        operation=None,
        builtin=None,
        import_=None,
    )


def _tail_starts_for_priority_alias_uses(
    tail: bytes,
    tail_starts: list[int],
    aliases: frozenset[bytes],
    *,
    deferred_annotations: bool = False,
) -> tuple[list[int], frozenset[str]]:
    selected_starts: list[int] = []
    if not tail_starts or not aliases:
        return selected_starts, frozenset()
    usage_lines, proved_rule_codes = _priority_alias_usage_lines(
        tail,
        aliases,
        min(len(tail), _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES),
        deferred_annotations=deferred_annotations,
    )
    for usage_start, _usage_end in usage_lines:
        start_index = bisect_right(tail_starts, usage_start) - 1
        if start_index >= 0:
            selected_starts.append(tail_starts[start_index])
    return selected_starts, proved_rule_codes


def _has_raw_match_outside_parsed_spans(raw_spans: list[tuple[int, int]], parsed_spans: list[tuple[int, int]]) -> bool:
    """Return whether any raw regex hit sits outside AST-validated source."""
    for raw_start, raw_end in raw_spans:
        if not any(parsed_start <= raw_start and raw_end <= parsed_end for parsed_start, parsed_end in parsed_spans):
            return True
    return False


def _parsed_real_spans(
    real_ranges: tuple[tuple[int, int], ...],
    parsed_byte_length: int,
    compact_length: int,
) -> list[tuple[int, int]]:
    if parsed_byte_length >= compact_length:
        return list(real_ranges)

    remaining = parsed_byte_length
    parsed_spans: list[tuple[int, int]] = []
    for start, end in real_ranges:
        if remaining <= 0:
            break
        segment_length = end - start
        consumed = min(segment_length, remaining)
        if consumed > 0:
            parsed_spans.append((start, start + consumed))
            remaining -= consumed
        if remaining > 0:
            remaining -= 1
    return parsed_spans


def _compact_snippet_mutates_module_name(
    tree: ast.Module,
    target_name: str,
    *,
    evaluate_annotations: bool = True,
) -> bool:
    namespace_helper_aliases = {"globals", "locals"}
    dict_descriptor_aliases = {"dict"}
    module_mapping_aliases: set[str] = set()
    module_mapping_update_aliases: set[str] = set()
    module_mapping_setitem_aliases: set[str] = set()

    def is_module_mapping(node: ast.AST) -> bool:
        return (isinstance(node, ast.Name) and node.id in module_mapping_aliases) or (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in namespace_helper_aliases
            and not node.args
            and not node.keywords
        )

    def static_target_key(node: ast.AST) -> bool:
        return _static_getattr_member_name(node) == target_name

    def update_writes_target(arguments: Sequence[ast.AST], keywords: Sequence[ast.keyword]) -> bool:
        if any(keyword.arg == target_name for keyword in keywords):
            return True
        if any(
            isinstance(argument, ast.Dict) and any(key is not None and static_target_key(key) for key in argument.keys)
            for argument in arguments
        ):
            return True
        return any(
            keyword.arg is None
            and isinstance(keyword.value, ast.Dict)
            and any(key is not None and static_target_key(key) for key in keyword.value.keys)
            for keyword in keywords
        )

    def call_writes_print(call: ast.Call) -> bool:
        method: str | None = None
        arguments = call.args
        if isinstance(call.func, ast.Attribute) and is_module_mapping(call.func.value):
            method = call.func.attr
        elif isinstance(call.func, ast.Name):
            if call.func.id in module_mapping_update_aliases:
                method = "update"
            elif call.func.id in module_mapping_setitem_aliases:
                method = "__setitem__"
        elif (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id in dict_descriptor_aliases
            and call.args
            and is_module_mapping(call.args[0])
        ):
            method = call.func.attr
            arguments = call.args[1:]
        if method == "update":
            return update_writes_target(arguments, call.keywords)
        return method in {"__setitem__", "setdefault"} and bool(arguments) and static_target_key(arguments[0])

    def target_writes_print(target: ast.AST) -> bool:
        return isinstance(target, ast.Subscript) and is_module_mapping(target.value) and static_target_key(target.slice)

    def clear_alias(name: str) -> None:
        namespace_helper_aliases.discard(name)
        dict_descriptor_aliases.discard(name)
        module_mapping_aliases.discard(name)
        module_mapping_update_aliases.discard(name)
        module_mapping_setitem_aliases.discard(name)

    def bind_alias(name: str, value: ast.AST | None) -> None:
        helper_reference = _simple_reference_name(value) if value is not None else None
        mapping_value = value is not None and is_module_mapping(value)
        update_value = isinstance(value, ast.Attribute) and value.attr == "update" and is_module_mapping(value.value)
        setitem_value = (
            isinstance(value, ast.Attribute)
            and value.attr in {"__setitem__", "setdefault"}
            and is_module_mapping(value.value)
        )
        clear_alias(name)
        if helper_reference in namespace_helper_aliases:
            namespace_helper_aliases.add(name)
        elif helper_reference in dict_descriptor_aliases:
            dict_descriptor_aliases.add(name)
        elif mapping_value:
            module_mapping_aliases.add(name)
        elif update_value:
            module_mapping_update_aliases.add(name)
        elif setitem_value:
            module_mapping_setitem_aliases.add(name)

    def state_snapshot() -> tuple[set[str], set[str], set[str], set[str], set[str]]:
        return (
            set(namespace_helper_aliases),
            set(dict_descriptor_aliases),
            set(module_mapping_aliases),
            set(module_mapping_update_aliases),
            set(module_mapping_setitem_aliases),
        )

    def restore_state(state: tuple[set[str], set[str], set[str], set[str], set[str]]) -> None:
        for current, saved in zip(
            (
                namespace_helper_aliases,
                dict_descriptor_aliases,
                module_mapping_aliases,
                module_mapping_update_aliases,
                module_mapping_setitem_aliases,
            ),
            state,
            strict=True,
        ):
            current.clear()
            current.update(saved)

    def scan_statements(statements: Sequence[ast.stmt]) -> bool:
        for statement in statements:
            targets: Sequence[ast.AST] = []
            value: ast.AST | None = None
            if isinstance(statement, ast.Assign):
                targets = statement.targets
                value = statement.value
            elif isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
                targets = [statement.target]
                value = statement.value
            if any(target_writes_print(target) for target in targets):
                return True
            for expression in _deterministically_evaluated_statement_expressions(
                statement,
                evaluate_annotations=evaluate_annotations,
            ):
                if any(call_writes_print(call) for call in _deterministically_executed_expression_calls(expression)):
                    return True
            if isinstance(statement, ast.If) and _static_late_truth_value(statement.test) is None:
                initial_state = state_snapshot()
                branch_states: list[tuple[set[str], set[str], set[str], set[str], set[str]]] = []
                for branch in (statement.body, statement.orelse):
                    restore_state(initial_state)
                    if scan_statements(_compact_deterministically_executed_statements(branch)):
                        return True
                    branch_states.append(state_snapshot())
                restore_state(
                    (
                        set().union(*(state[0] for state in branch_states)),
                        set().union(*(state[1] for state in branch_states)),
                        set().union(*(state[2] for state in branch_states)),
                        set().union(*(state[3] for state in branch_states)),
                        set().union(*(state[4] for state in branch_states)),
                    )
                )
                continue
            if len(targets) == 1 and isinstance(targets[0], ast.Name):
                bind_alias(targets[0].id, value)
            elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                clear_alias(statement.name)
            elif isinstance(statement, (ast.Import, ast.ImportFrom)):
                for alias in statement.names:
                    clear_alias(alias.asname or alias.name.split(".", maxsplit=1)[0])
        return False

    return scan_statements(_compact_deterministically_executed_statements(tree.body))


def _compact_module_scope_context(tree: ast.Module) -> tuple[dict[ast.AST, ast.AST], set[int]]:
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    executed_statement_ids = {id(statement) for statement in _compact_deterministically_executed_statements(tree.body)}
    return parents, executed_statement_ids


def _is_conditionally_evaluated_expression(
    node: ast.AST,
    parents: Mapping[ast.AST, ast.AST],
) -> bool:
    current = node
    while current in parents:
        parent = parents[current]
        if isinstance(parent, ast.BoolOp):
            branch = current
            while branch not in parent.values and branch in parents:
                branch = parents[branch]
            if branch in parent.values:
                index = parent.values.index(branch)
                preceding = parent.values[:index]
                if isinstance(parent.op, ast.And):
                    if any(_static_late_truth_value(value) is not True for value in preceding):
                        return True
                elif any(_static_late_truth_value(value) is not False for value in preceding):
                    return True
        elif isinstance(parent, ast.IfExp) and _static_late_truth_value(parent.test) is None:
            if current is not parent.test:
                return True
        elif isinstance(parent, (ast.ListComp, ast.SetComp, ast.DictComp)):
            first_iter = parent.generators[0].iter
            if node is first_iter or node in ast.walk(first_iter):
                current = parent
                continue
            definitely_reached = True
            for generator in parent.generators:
                if node is generator.iter or node in ast.walk(generator.iter):
                    return not definitely_reached
                definitely_reached = definitely_reached and _static_late_iter_truth(generator.iter) is True
                for condition in generator.ifs:
                    if node is condition or node in ast.walk(condition):
                        return not definitely_reached
                    definitely_reached = definitely_reached and _static_late_truth_value(condition) is True
            if not definitely_reached:
                return True
        elif isinstance(parent, ast.GeneratorExp):
            first_iter = parent.generators[0].iter
            if node is not first_iter and node not in ast.walk(first_iter):
                return True
        current = parent
    return False


def _update_compact_runpy_aliases(
    statement: ast.stmt,
    runpy_aliases: set[str],
    *,
    for_suppression: bool = False,
) -> None:
    def clear_target(target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            runpy_aliases.discard(target.id)
        elif isinstance(target, ast.Starred):
            clear_target(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                clear_target(element)

    def bind_target(target: ast.AST, value: ast.AST, aliases_before: frozenset[str]) -> None:
        if isinstance(target, ast.Name):
            source_is_alias = isinstance(value, ast.Name) and value.id in aliases_before
            runpy_aliases.discard(target.id)
            if source_is_alias:
                runpy_aliases.add(target.id)
        elif isinstance(target, ast.Starred):
            clear_target(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for target_item, value_item in zip(target.elts, value.elts, strict=True):
                    bind_target(target_item, value_item, aliases_before)
            else:
                clear_target(target)

    aliases_before = frozenset(runpy_aliases)
    condition_is_unknown = not isinstance(statement, ast.If) or _static_late_truth_value(statement.test) is None
    if (
        for_suppression
        and condition_is_unknown
        and isinstance(statement, (ast.If, ast.Try, ast.Match, ast.While, ast.For, ast.AsyncFor))
    ):

        class PossibleBindingVisitor(ast.NodeVisitor):
            def visit_Name(self, node: ast.Name) -> None:
                if isinstance(node.ctx, ast.Store):
                    runpy_aliases.discard(node.id)

            def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> None:
                runpy_aliases.discard(node.name)

            visit_AsyncFunctionDef = visit_FunctionDef

            visit_ClassDef = visit_FunctionDef

            def visit_Lambda(self, node: ast.Lambda) -> None:
                return

        PossibleBindingVisitor().visit(statement)
        return
    if isinstance(statement, ast.Import):
        for alias in statement.names:
            local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
            runpy_aliases.discard(local_name)
            if alias.name == "runpy":
                runpy_aliases.add(local_name)
    elif isinstance(statement, ast.ImportFrom):
        for alias in statement.names:
            clear_target(ast.Name(id=alias.asname or alias.name))
    elif isinstance(statement, ast.Assign):
        for target in statement.targets:
            bind_target(target, statement.value, aliases_before)
    elif isinstance(statement, ast.AnnAssign):
        if statement.value is not None:
            bind_target(statement.target, statement.value, aliases_before)
    elif isinstance(statement, (ast.AugAssign, ast.For, ast.AsyncFor)):
        clear_target(statement.target)
    elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        runpy_aliases.discard(statement.name)
    elif isinstance(statement, (ast.With, ast.AsyncWith)):
        for item in statement.items:
            if item.optional_vars is not None:
                clear_target(item.optional_vars)
    elif isinstance(statement, ast.Delete):
        for target in statement.targets:
            clear_target(target)
    for node in ast.walk(statement):
        if not isinstance(node, ast.NamedExpr):
            continue
        clear_target(node.target)
        if not for_suppression and isinstance(node.value, ast.Name) and node.value.id in aliases_before:
            runpy_aliases.add(node.target.id)


def _is_compact_module_scope_node(
    node: ast.AST,
    parents: Mapping[ast.AST, ast.AST],
    executed_statement_ids: set[int],
) -> bool:
    statement = node if isinstance(node, ast.stmt) else None
    current = node
    while current in parents:
        parent = parents[current]
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            return False
        if statement is None and isinstance(parent, ast.stmt):
            statement = parent
        current = parent
    return statement is not None and id(statement) in executed_statement_ids


def _compact_builtins_mapping_predicate(
    mapping_aliases: set[str], builtins_aliases: set[str], vars_helper_aliases: set[str]
) -> Callable[[ast.AST], bool]:
    def is_builtins_mapping(node: ast.AST) -> bool:
        return (
            (isinstance(node, ast.Name) and node.id in mapping_aliases)
            or (
                isinstance(node, ast.Attribute)
                and node.attr == "__dict__"
                and isinstance(node.value, ast.Name)
                and node.value.id in builtins_aliases
            )
            or (
                isinstance(node, ast.Call)
                and _simple_reference_name(node.func) in vars_helper_aliases
                and len(node.args) == 1
                and not node.keywords
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id in builtins_aliases
            )
        )

    return is_builtins_mapping


def _compact_builtins_mutation_alias_state(
    tree: ast.Module,
) -> tuple[set[str], set[str], set[str], set[str], set[str], set[str]]:
    builtins_aliases = {"builtins", "__builtins__"}
    vars_helper_aliases = {"vars", "builtins.vars", "__builtins__.vars"}
    dict_descriptor_aliases = {"dict", "builtins.dict", "__builtins__.dict"}
    mapping_aliases = {"__builtins__"}
    mapping_update_aliases: set[str] = set()
    mapping_setitem_aliases: set[str] = set()
    parents, executed_statement_ids = _compact_module_scope_context(tree)

    is_builtins_mapping = _compact_builtins_mapping_predicate(mapping_aliases, builtins_aliases, vars_helper_aliases)

    def clear_name(name: str) -> None:
        builtins_aliases.discard(name)
        vars_helper_aliases.difference_update({name, f"{name}.vars"})
        dict_descriptor_aliases.difference_update({name, f"{name}.dict"})
        mapping_aliases.discard(name)
        mapping_update_aliases.discard(name)
        mapping_setitem_aliases.discard(name)

    def bind_name(name: str, value: ast.AST) -> None:
        reference = _simple_reference_name(value)
        aliases_builtins = reference in builtins_aliases
        aliases_vars = reference in vars_helper_aliases
        aliases_dict = reference in dict_descriptor_aliases
        aliases_mapping = is_builtins_mapping(value)
        aliases_update = (
            isinstance(value, ast.Attribute) and value.attr == "update" and is_builtins_mapping(value.value)
        )
        aliases_setitem = (
            isinstance(value, ast.Attribute)
            and value.attr in {"__setitem__", "setdefault"}
            and is_builtins_mapping(value.value)
        )
        clear_name(name)
        if aliases_builtins:
            builtins_aliases.add(name)
            vars_helper_aliases.add(f"{name}.vars")
            dict_descriptor_aliases.add(f"{name}.dict")
        if aliases_vars:
            vars_helper_aliases.add(name)
        if aliases_dict:
            dict_descriptor_aliases.add(name)
        if aliases_mapping:
            mapping_aliases.add(name)
        if aliases_update:
            mapping_update_aliases.add(name)
        if aliases_setitem:
            mapping_setitem_aliases.add(name)

    def bind_target(target: ast.AST, value: ast.AST) -> None:
        if isinstance(target, ast.Name):
            bind_name(target.id, value)
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            for target_item, value_item in zip(target.elts, value.elts, strict=False):
                bind_target(target_item, value_item)
        else:
            for target_name in _assignment_target_names(target):
                clear_name(target_name)

    for statement in _compact_deterministically_executed_statements(tree.body):
        if not _is_compact_module_scope_node(statement, parents, executed_statement_ids):
            continue
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
                clear_name(local_name)
                if alias.name == "builtins":
                    builtins_aliases.add(local_name)
                    vars_helper_aliases.add(f"{local_name}.vars")
                    dict_descriptor_aliases.add(f"{local_name}.dict")
        elif isinstance(statement, ast.ImportFrom):
            for alias in statement.names:
                clear_name(alias.asname or alias.name)
        elif isinstance(statement, ast.Assign):
            for target in statement.targets:
                bind_target(target, statement.value)
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            bind_target(statement.target, statement.value)
        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                for target_name in _assignment_target_names(target):
                    clear_name(target_name)
        elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            clear_name(statement.name)
    return (
        builtins_aliases,
        vars_helper_aliases,
        dict_descriptor_aliases,
        mapping_aliases,
        mapping_update_aliases,
        mapping_setitem_aliases,
    )


def _compact_snippet_has_shadowed_print(code_str: str, tree: ast.AST | None = None) -> bool:
    if tree is None:
        try:
            tree = ast.parse(textwrap.dedent(code_str.lstrip("\x00")))
        except (RecursionError, SyntaxError, ValueError):
            return True
    if not isinstance(tree, ast.Module) or _compact_snippet_mutates_module_name(
        tree,
        "print",
        evaluate_annotations=not _source_defers_annotations(code_str.encode("utf-8")),
    ):
        return True
    (
        builtins_aliases,
        vars_helper_aliases,
        dict_descriptor_aliases,
        mapping_aliases,
        mapping_update_aliases,
        mapping_setitem_aliases,
    ) = _compact_builtins_mutation_alias_state(tree)
    if "print" in _late_mutated_truthy_builtin_names(
        code_str.encode("utf-8"),
        builtins_aliases,
        set(),
        builtin_dict_mapping_aliases=mapping_aliases,
        builtin_dict_descriptor_aliases=dict_descriptor_aliases,
        builtin_dict_mapping_update_aliases=mapping_update_aliases,
        builtin_dict_mapping_setitem_aliases=mapping_setitem_aliases,
        canonical_builtin_helper_aliases=dict.fromkeys(vars_helper_aliases, "vars"),
    ):
        return True
    parents, executed_statement_ids = _compact_module_scope_context(tree)
    deterministic_named_expression_ids = {
        id(named_expression)
        for statement in _compact_deterministically_executed_statements(tree.body)
        for expression in _deterministically_evaluated_statement_expressions(
            statement,
            evaluate_annotations=not _source_defers_annotations(code_str.encode("utf-8")),
        )
        for named_expression in _deterministic_named_expressions(expression)
    }
    for node in ast.walk(tree):
        if not _is_compact_module_scope_node(node, parents, executed_statement_ids):
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id == "print":
            parent = parents.get(node)
            if isinstance(parent, ast.NamedExpr) and id(parent) not in deterministic_named_expression_ids:
                ancestor: ast.AST = parent
                enclosing_generator: ast.GeneratorExp | None = None
                while ancestor in parents:
                    ancestor = parents[ancestor]
                    if isinstance(ancestor, ast.GeneratorExp):
                        enclosing_generator = ancestor
                        break
                if enclosing_generator is None or any(
                    _static_late_iter_truth(generator.iter) is False
                    or any(_static_late_truth_value(condition) is False for condition in generator.ifs)
                    for generator in enclosing_generator.generators
                ):
                    continue
            return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == "print":
            return True
        if isinstance(node, (ast.Import, ast.ImportFrom)) and any(
            (alias.asname or alias.name.split(".", maxsplit=1)[0]) == "print" for alias in node.names
        ):
            return True
    return False


def _compact_snippet_shadowed_print_statement_ids(statements: Sequence[ast.stmt]) -> set[int]:
    """Return statements at or after the first deterministic module-scope print mutation."""
    if not statements:
        return set()
    tree = ast.Module(body=list(statements), type_ignores=[])
    source = ast.unparse(tree)
    if not _compact_snippet_has_shadowed_print(source, tree):
        return set()

    first_shadow_index = 0
    last_unshadowed_index = len(statements) - 1
    while first_shadow_index < last_unshadowed_index:
        candidate_index = (first_shadow_index + last_unshadowed_index) // 2
        prefix_tree = ast.Module(body=list(statements[: candidate_index + 1]), type_ignores=[])
        if _compact_snippet_has_shadowed_print(ast.unparse(prefix_tree), prefix_tree):
            last_unshadowed_index = candidate_index
        else:
            first_shadow_index = candidate_index + 1
    return {id(statement) for statement in statements[first_shadow_index:]}


def _compact_statement_print_shadow_transition(
    statement: ast.stmt,
    builtins_aliases: Collection[str],
) -> bool | None:
    """Return the direct module-scope print shadow state after a statement."""

    def writes_print(target: ast.AST) -> bool:
        return "print" in _assignment_target_names(target)

    def is_builtin_print(value: ast.AST | None) -> bool:
        if value is None:
            return False
        reference = _simple_reference_name(value)
        return bool(
            reference is not None
            and reference.endswith(".print")
            and reference.removesuffix(".print") in builtins_aliases
        )

    if isinstance(statement, ast.Assign) and any(writes_print(target) for target in statement.targets):
        return not is_builtin_print(statement.value)
    if isinstance(statement, ast.AnnAssign) and writes_print(statement.target):
        return statement.value is None or not is_builtin_print(statement.value)
    if isinstance(statement, ast.AugAssign) and writes_print(statement.target):
        return True
    if isinstance(statement, ast.Delete) and any(writes_print(target) for target in statement.targets):
        return False
    if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and statement.name == "print":
        return True
    if isinstance(statement, ast.Import) and any(
        (alias.asname or alias.name.split(".", maxsplit=1)[0]) == "print" for alias in statement.names
    ):
        return True
    if isinstance(statement, ast.ImportFrom):
        for alias in statement.names:
            if (alias.asname or alias.name) != "print":
                continue
            return statement.module not in builtins_aliases
    return None


def _update_compact_builtins_aliases(statement: ast.stmt, builtins_aliases: set[str]) -> None:
    """Update definite module-scope aliases for the builtins module."""
    aliases_before = set(builtins_aliases)

    def bind_target(target: ast.AST, value: ast.AST | None = None) -> None:
        if isinstance(target, ast.Name):
            builtins_aliases.discard(target.id)
            if isinstance(value, ast.Name) and value.id in aliases_before:
                builtins_aliases.add(target.id)
        elif isinstance(target, ast.Starred):
            bind_target(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            values = value.elts if isinstance(value, (ast.Tuple, ast.List)) else []
            for index, item in enumerate(target.elts):
                bind_target(item, values[index] if index < len(values) else None)

    if isinstance(statement, ast.Import):
        for alias in statement.names:
            local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
            builtins_aliases.discard(local_name)
            if alias.name == "builtins":
                builtins_aliases.add(local_name)
    elif isinstance(statement, ast.ImportFrom):
        for alias in statement.names:
            builtins_aliases.discard(alias.asname or alias.name)
    elif isinstance(statement, ast.Assign):
        for target in statement.targets:
            bind_target(target, statement.value)
    elif isinstance(statement, ast.AnnAssign):
        bind_target(statement.target, statement.value)
    elif isinstance(statement, (ast.AugAssign, ast.For, ast.AsyncFor)):
        bind_target(statement.target)
    elif isinstance(statement, (ast.With, ast.AsyncWith)):
        for item in statement.items:
            if item.optional_vars is not None:
                bind_target(item.optional_vars)
    elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        builtins_aliases.discard(statement.name)
    elif isinstance(statement, ast.Delete):
        for target in statement.targets:
            bind_target(target)
    for expression in _deterministically_evaluated_statement_expressions(
        statement,
        evaluate_annotations=False,
    ):
        for node in _deterministically_executed_expression_nodes(expression):
            if isinstance(node, ast.NamedExpr):
                bind_target(node.target)


def _compact_snippet_shadowed_setattr_references(tree: ast.AST) -> set[str]:
    if not isinstance(tree, ast.Module):
        return {"setattr", "builtins.setattr", "__builtins__.setattr"}
    local_setattr_shadowed = _compact_snippet_mutates_module_name(
        tree,
        "setattr",
        evaluate_annotations=not any(
            isinstance(statement, ast.ImportFrom)
            and statement.module == "__future__"
            and any(alias.name == "annotations" for alias in statement.names)
            for statement in tree.body
        ),
    )
    builtins_setattr_shadowed = False
    parents, executed_statement_ids = _compact_module_scope_context(tree)
    (
        builtins_aliases,
        vars_helper_aliases,
        dict_descriptor_aliases,
        mapping_aliases,
        mapping_update_aliases,
        mapping_setitem_aliases,
    ) = _compact_builtins_mutation_alias_state(tree)

    is_builtins_mapping = _compact_builtins_mapping_predicate(mapping_aliases, builtins_aliases, vars_helper_aliases)

    def update_writes_setattr(arguments: Sequence[ast.AST], keywords: Sequence[ast.keyword]) -> bool:
        if any(keyword.arg == "setattr" for keyword in keywords):
            return True
        if any(
            isinstance(argument, ast.Dict)
            and any(key is not None and _static_getattr_member_name(key) == "setattr" for key in argument.keys)
            for argument in arguments
        ):
            return True
        return any(
            keyword.arg is None
            and isinstance(keyword.value, ast.Dict)
            and any(key is not None and _static_getattr_member_name(key) == "setattr" for key in keyword.value.keys)
            for keyword in keywords
        )

    def call_writes_setattr(call: ast.Call) -> bool:
        method: str | None = None
        arguments = call.args
        if isinstance(call.func, ast.Attribute) and is_builtins_mapping(call.func.value):
            method = call.func.attr
        elif isinstance(call.func, ast.Name) and call.func.id in mapping_update_aliases:
            method = "update"
        elif isinstance(call.func, ast.Name) and call.func.id in mapping_setitem_aliases:
            method = "__setitem__"
        elif (
            isinstance(call.func, ast.Attribute)
            and _simple_reference_name(call.func.value) in dict_descriptor_aliases
            and call.args
            and is_builtins_mapping(call.args[0])
        ):
            method = call.func.attr
            arguments = call.args[1:]
        if method == "update":
            return update_writes_setattr(arguments, call.keywords)
        return (
            method in {"__setitem__", "setdefault"}
            and bool(arguments)
            and _static_getattr_member_name(arguments[0]) == "setattr"
        )

    for node in ast.walk(tree):
        if not _is_compact_module_scope_node(node, parents, executed_statement_ids):
            continue
        if isinstance(node, ast.Call) and call_writes_setattr(node):
            builtins_setattr_shadowed = True
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id == "setattr":
            local_setattr_shadowed = True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == "setattr":
            local_setattr_shadowed = True
        if isinstance(node, (ast.Import, ast.ImportFrom)) and any(
            (alias.asname or alias.name.split(".", maxsplit=1)[0]) == "setattr" for alias in node.names
        ):
            local_setattr_shadowed = True
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.ctx, ast.Store)
            and node.attr == "setattr"
            and isinstance(node.value, ast.Name)
            and node.value.id in builtins_aliases
        ):
            builtins_setattr_shadowed = True
        if (
            isinstance(node, ast.Subscript)
            and isinstance(node.ctx, ast.Store)
            and _static_getattr_member_name(node.slice) == "setattr"
            and (
                (isinstance(node.value, ast.Name) and node.value.id == "__builtins__")
                or (
                    isinstance(node.value, ast.Attribute)
                    and node.value.attr == "__dict__"
                    and isinstance(node.value.value, ast.Name)
                    and node.value.value.id in builtins_aliases
                )
            )
        ):
            builtins_setattr_shadowed = True
    shadowed_references: set[str] = set()
    if local_setattr_shadowed or builtins_setattr_shadowed:
        shadowed_references.add("setattr")
    if builtins_setattr_shadowed:
        shadowed_references.update({"builtins.setattr", "__builtins__.setattr"})
    if "builtins" not in builtins_aliases:
        shadowed_references.add("builtins.setattr")
    if "__builtins__" not in builtins_aliases:
        shadowed_references.add("__builtins__.setattr")
    return shadowed_references


def _compact_snippet_shadowed_setattr_references_by_statement(
    statements: Sequence[ast.stmt],
) -> dict[int, set[str]]:
    relevant_references = {"setattr", "builtins.setattr", "__builtins__.setattr"}
    shadowed_by_statement: dict[int, set[str]] = {}
    for index, statement in enumerate(statements):
        if not any(
            isinstance(node, ast.Call) and _simple_reference_name(node.func) in relevant_references
            for node in ast.walk(statement)
        ):
            continue
        prefix_tree = ast.Module(body=list(statements[: index + 1]), type_ignores=[])
        shadowed_by_statement[id(statement)] = _compact_snippet_shadowed_setattr_references(prefix_tree)
    return shadowed_by_statement


def _compact_snippet_shadowed_delattr_references_by_statement(
    statements: Sequence[ast.stmt],
) -> dict[int, set[str]]:
    relevant_references = {"delattr", "builtins.delattr", "__builtins__.delattr"}
    shadowed_by_statement: dict[int, set[str]] = {}
    for index, statement in enumerate(statements):
        if not any(
            isinstance(node, ast.Call) and _simple_reference_name(node.func) in relevant_references
            for node in ast.walk(statement)
        ):
            continue
        prefix_tree = ast.Module(body=list(statements[: index + 1]), type_ignores=[])
        source = ast.unparse(prefix_tree)
        parents, executed_statement_ids = _compact_module_scope_context(prefix_tree)
        local_shadowed = _compact_snippet_mutates_module_name(
            prefix_tree,
            "delattr",
            evaluate_annotations=not _source_defers_annotations(source.encode("utf-8")),
        ) or any(
            _is_compact_module_scope_node(node, parents, executed_statement_ids)
            and (
                (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id == "delattr")
                or (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == "delattr")
                or (
                    isinstance(node, (ast.Import, ast.ImportFrom))
                    and any((alias.asname or alias.name.split(".", maxsplit=1)[0]) == "delattr" for alias in node.names)
                )
            )
            for node in ast.walk(prefix_tree)
        )
        (
            builtins_aliases,
            vars_helper_aliases,
            dict_descriptor_aliases,
            mapping_aliases,
            mapping_update_aliases,
            mapping_setitem_aliases,
        ) = _compact_builtins_mutation_alias_state(prefix_tree)
        builtins_shadowed = "delattr" in _late_mutated_truthy_builtin_names(
            source.encode("utf-8"),
            builtins_aliases,
            set(),
            builtin_dict_mapping_aliases=mapping_aliases,
            builtin_dict_descriptor_aliases=dict_descriptor_aliases,
            builtin_dict_mapping_update_aliases=mapping_update_aliases,
            builtin_dict_mapping_setitem_aliases=mapping_setitem_aliases,
            canonical_builtin_helper_aliases=dict.fromkeys(vars_helper_aliases, "vars"),
        )
        shadowed_references: set[str] = set()
        if local_shadowed or builtins_shadowed:
            shadowed_references.add("delattr")
        if builtins_shadowed:
            shadowed_references.update({"builtins.delattr", "__builtins__.delattr"})
        shadowed_by_statement[id(statement)] = shadowed_references
    return shadowed_by_statement


def _compact_snippet_deleted_print_setdefault_members(
    code_str: str,
    inherited_runpy_aliases: frozenset[str] = frozenset(),
) -> set[str]:
    if "setdefault" not in code_str or "print" not in code_str:
        return set()
    source = textwrap.dedent(code_str.lstrip("\x00"))
    try:
        tree = ast.parse(source)
    except (RecursionError, SyntaxError, ValueError):
        return set()
    if _compact_snippet_has_shadowed_print(code_str, tree):
        return set()
    runpy_aliases = set(inherited_runpy_aliases)
    mapping_aliases: set[str] = set()
    descriptor_aliases: dict[str, str] = {}
    bound_method_aliases: dict[str, str] = {}
    deleted_members: set[str] = set()
    safe_members: set[str] = set()
    local_dict_shadowed = False
    deferred_annotations = _source_defers_annotations(source.encode("utf-8"))

    def mapping_targets_runpy(node: ast.AST) -> bool:
        return (
            (isinstance(node, ast.Name) and node.id in mapping_aliases)
            or (
                isinstance(node, ast.Attribute)
                and node.attr == "__dict__"
                and isinstance(node.value, ast.Name)
                and node.value.id in runpy_aliases
            )
            or (
                isinstance(node, ast.Call)
                and _simple_reference_name(node.func) in {"vars", "builtins.vars"}
                and len(node.args) == 1
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id in runpy_aliases
            )
        )

    def record_item(key_node: ast.AST, _value_node: ast.AST) -> None:
        member_name = _runpy_static_member_key(key_node)
        if member_name in _RUNPY_PRIORITY_MEMBER_NAMES:
            deleted_members.discard(member_name)
            safe_members.discard(member_name)

    def invalidate_all() -> None:
        deleted_members.clear()
        safe_members.clear()

    def record_call(call: ast.Call) -> None:
        method: str | None = None
        arguments = call.args
        if isinstance(call.func, ast.Attribute) and mapping_targets_runpy(call.func.value):
            method = call.func.attr
        elif isinstance(call.func, ast.Name) and call.func.id in bound_method_aliases:
            method = bound_method_aliases[call.func.id]
        elif (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == "dict"
            and not local_dict_shadowed
            and call.args
            and mapping_targets_runpy(call.args[0])
        ):
            method = call.func.attr
            arguments = call.args[1:]
        elif (
            isinstance(call.func, ast.Name)
            and call.func.id in descriptor_aliases
            and call.args
            and mapping_targets_runpy(call.args[0])
        ):
            method = descriptor_aliases[call.func.id]
            arguments = call.args[1:]
        if method == "clear":
            deleted_members.update(_RUNPY_PRIORITY_MEMBER_NAMES)
            safe_members.clear()
        elif method in {"pop", "__delitem__"} and arguments:
            member_name = _runpy_static_member_key(arguments[0])
            if member_name in _RUNPY_PRIORITY_MEMBER_NAMES:
                deleted_members.add(member_name)
                safe_members.discard(member_name)
        elif method == "__setitem__" and len(arguments) >= 2:
            member_name = _runpy_static_member_key(arguments[0])
            if member_name is None:
                deleted_members.clear()
                safe_members.clear()
            elif member_name in _RUNPY_PRIORITY_MEMBER_NAMES:
                deleted_members.discard(member_name)
                safe_members.discard(member_name)
        elif method in {"update", "__ior__"}:
            for argument in arguments:
                _replay_static_update_items(argument, record_item, invalidate_all)
            for keyword in call.keywords:
                if keyword.arg is None:
                    _replay_static_update_items(keyword.value, record_item, invalidate_all)
                elif keyword.arg in _RUNPY_PRIORITY_MEMBER_NAMES:
                    deleted_members.discard(keyword.arg)
                    safe_members.discard(keyword.arg)
        elif (
            method == "setdefault"
            and len(arguments) >= 2
            and isinstance(arguments[1], ast.Name)
            and arguments[1].id == "print"
        ):
            member_name = _runpy_static_member_key(arguments[0])
            if member_name in deleted_members:
                safe_members.add(member_name)

    parents, executed_statement_ids = _compact_module_scope_context(tree)
    for statement in _compact_deterministically_executed_statements(tree.body):
        if not _is_compact_module_scope_node(statement, parents, executed_statement_ids):
            continue
        if isinstance(statement, ast.Assign):
            for target in statement.targets:
                if isinstance(target, ast.Name):
                    mapping_aliases.discard(target.id)
                    descriptor_aliases.pop(target.id, None)
                    bound_method_aliases.pop(target.id, None)
                    if target.id == "dict":
                        local_dict_shadowed = not (
                            isinstance(statement.value, ast.Name)
                            and statement.value.id == "dict"
                            and not local_dict_shadowed
                        )
                    if mapping_targets_runpy(statement.value):
                        mapping_aliases.add(target.id)
                    elif isinstance(statement.value, ast.Attribute):
                        if mapping_targets_runpy(statement.value.value) and statement.value.attr in {
                            "pop",
                            "__delitem__",
                            "__setitem__",
                            "clear",
                            "setdefault",
                            "update",
                            "__ior__",
                        }:
                            bound_method_aliases[target.id] = statement.value.attr
                        elif (
                            isinstance(statement.value.value, ast.Name)
                            and statement.value.value.id == "dict"
                            and not local_dict_shadowed
                            and statement.value.attr
                            in {"pop", "__delitem__", "__setitem__", "clear", "setdefault", "update", "__ior__"}
                        ):
                            descriptor_aliases[target.id] = statement.value.attr
                elif (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id in runpy_aliases
                    and target.attr in _RUNPY_PRIORITY_MEMBER_NAMES
                ):
                    deleted_members.discard(target.attr)
                    safe_members.discard(target.attr)
                elif isinstance(target, ast.Subscript) and mapping_targets_runpy(target.value):
                    member_name = _runpy_static_member_key(target.slice)
                    if member_name is None:
                        deleted_members.clear()
                        safe_members.clear()
                    elif member_name in _RUNPY_PRIORITY_MEMBER_NAMES:
                        deleted_members.discard(member_name)
                        safe_members.discard(member_name)
        elif isinstance(statement, ast.AugAssign) and isinstance(statement.op, ast.BitOr):
            if mapping_targets_runpy(statement.target):
                _replay_static_update_items(statement.value, record_item, invalidate_all)
        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id in runpy_aliases
                    and target.attr in _RUNPY_PRIORITY_MEMBER_NAMES
                ):
                    deleted_members.add(target.attr)
                elif isinstance(target, ast.Subscript) and mapping_targets_runpy(target.value):
                    member_name = _runpy_static_member_key(target.slice)
                    if member_name in _RUNPY_PRIORITY_MEMBER_NAMES:
                        deleted_members.add(member_name)
        for value in _deterministically_evaluated_statement_expressions(
            statement,
            evaluate_annotations=not deferred_annotations,
        ):
            for call in _deterministically_executed_expression_calls(value):
                record_call(call)
        _update_compact_runpy_aliases(statement, runpy_aliases, for_suppression=True)
    return safe_members


def _compact_snippet_shadowed_delattr_runpy_print_overwrite_calls(
    code_str: str,
    inherited_runpy_aliases: frozenset[str] = frozenset(),
) -> set[tuple[str, str]]:
    if "delattr" not in code_str or "setdefault" not in code_str or "print" not in code_str:
        return set()
    source = textwrap.dedent(code_str)
    try:
        tree = ast.parse(source)
    except (RecursionError, SyntaxError, ValueError):
        return set()
    if _compact_snippet_has_shadowed_print(code_str, tree):
        return set()
    runpy_aliases = set(inherited_runpy_aliases)
    builtins_aliases = {"builtins"}
    safe_members: set[str] = set()
    inactive_delattr_members: set[str] = set()
    preserved_members: set[str] = set()
    captured_unsafe_members: dict[str, str] = {}
    called_unsafe_members: set[str] = set()
    local_delattr_shadowed = False
    builtins_delattr_shadowed = False

    def active_delattr_reference(reference: str | None) -> bool:
        if reference == "delattr":
            return not local_delattr_shadowed and not builtins_delattr_shadowed
        if reference == "builtins.delattr":
            return not builtins_delattr_shadowed
        return bool(
            reference is not None
            and reference.endswith(".delattr")
            and reference.removesuffix(".delattr") in builtins_aliases
            and not builtins_delattr_shadowed
        )

    def runpy_mapping_owner(node: ast.AST) -> str | None:
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "__dict__"
            and isinstance(node.value, ast.Name)
            and node.value.id in runpy_aliases
        ):
            return node.value.id
        return None

    def record_delattr_shadow(target: ast.AST, value: ast.AST) -> None:
        nonlocal local_delattr_shadowed, builtins_delattr_shadowed
        value_reference = _simple_reference_name(value)
        if isinstance(target, ast.Name) and target.id == "delattr":
            local_delattr_shadowed = not active_delattr_reference(value_reference)
        elif (
            isinstance(target, ast.Attribute)
            and target.attr == "delattr"
            and isinstance(target.value, ast.Name)
            and target.value.id in builtins_aliases
        ):
            builtins_delattr_shadowed = not active_delattr_reference(value_reference)

    for statement in _deterministically_executed_statements(tree.body):
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
                if alias.name == "builtins":
                    builtins_aliases.add(local_name)
        elif isinstance(statement, ast.Assign):
            for target in statement.targets:
                record_delattr_shadow(target, statement.value)
                if isinstance(target, ast.Name):
                    if (
                        isinstance(statement.value, ast.Attribute)
                        and isinstance(statement.value.value, ast.Name)
                        and statement.value.value.id in runpy_aliases
                        and statement.value.attr in _RUNPY_PRIORITY_MEMBER_NAMES
                        and statement.value.attr not in safe_members
                    ):
                        captured_unsafe_members[target.id] = statement.value.attr
                    else:
                        captured_unsafe_members.pop(target.id, None)
                if (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id in runpy_aliases
                    and target.attr in _RUNPY_PRIORITY_MEMBER_NAMES
                ):
                    if isinstance(statement.value, ast.Name) and statement.value.id == "print":
                        safe_members.add(target.attr)
                    else:
                        safe_members.discard(target.attr)
                        preserved_members.discard(target.attr)
        for value in _deterministically_evaluated_statement_expressions(statement):
            for node in _deterministically_executed_expression_calls(value):
                reference = _simple_reference_name(node.func)
                if isinstance(node.func, ast.Name) and node.func.id in captured_unsafe_members:
                    called_unsafe_members.add(captured_unsafe_members[node.func.id])
                    continue
                if (
                    not active_delattr_reference(reference)
                    and reference is not None
                    and reference.endswith("delattr")
                    and len(node.args) >= 2
                    and isinstance(node.args[0], ast.Name)
                    and node.args[0].id in runpy_aliases
                    and (member_name := _runpy_static_member_key(node.args[1])) is not None
                ):
                    inactive_delattr_members.add(member_name)
                    continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "setdefault"
                    and runpy_mapping_owner(node.func.value) is not None
                    and len(node.args) >= 2
                    and (member_name := _runpy_static_member_key(node.args[0])) is not None
                    and member_name in safe_members
                    and member_name in inactive_delattr_members
                ):
                    preserved_members.add(member_name)
                    continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in runpy_aliases
                    and node.func.attr in preserved_members
                ):
                    preserved_members.add(node.func.attr)
        _update_compact_runpy_aliases(statement, runpy_aliases, for_suppression=True)
    return {(f"runpy.{member_name}", "S108") for member_name in preserved_members - called_unsafe_members}


def _is_sys_modules_mapping(
    node: ast.AST,
    active_sys_aliases: Collection[str],
    active_modules_aliases: Collection[str],
) -> bool:
    return (isinstance(node, ast.Name) and node.id in active_modules_aliases) or (
        isinstance(node, ast.Attribute)
        and node.attr == "modules"
        and isinstance(node.value, ast.Name)
        and node.value.id in active_sys_aliases
    )


def _module_alias_clearer(*aliases: set[str]) -> Callable[[ast.AST], None]:
    def clear_target(target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            for alias_set in aliases:
                alias_set.discard(target.id)
        elif isinstance(target, ast.Starred):
            clear_target(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                clear_target(element)

    return clear_target


def _reload_target_handlers(
    reload_aliases: set[str],
) -> tuple[Callable[[ast.AST], None], Callable[[ast.AST, ast.AST, frozenset[str], frozenset[str]], None]]:
    clear_reload_target = _module_alias_clearer(reload_aliases)

    def bind_reload_target(
        target: ast.AST,
        value: ast.AST,
        aliases_before: frozenset[str],
        importlib_before: frozenset[str],
    ) -> None:
        if isinstance(target, ast.Name):
            reference = _simple_reference_name(value)
            reload_aliases.discard(target.id)
            if reference in aliases_before or (
                reference is not None
                and reference.endswith(".reload")
                and reference.removesuffix(".reload") in importlib_before
            ):
                reload_aliases.add(target.id)
        elif isinstance(target, ast.Starred):
            clear_reload_target(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for target_item, value_item in zip(target.elts, value.elts, strict=True):
                    bind_reload_target(target_item, value_item, aliases_before, importlib_before)
            else:
                clear_reload_target(target)

    return clear_reload_target, bind_reload_target


def _compact_snippet_runpy_print_overwrite_calls(
    code_str: str,
    inherited_runpy_aliases: frozenset[str] = frozenset(),
) -> set[tuple[str, str]]:
    source = textwrap.dedent(code_str.lstrip("\x00"))
    try:
        tree = ast.parse(source)
    except (RecursionError, SyntaxError, ValueError):
        return set()
    deferred_annotations = _source_defers_annotations(source.encode("utf-8"))
    runpy_aliases = set(inherited_runpy_aliases)
    runpy_alias_ids = dict.fromkeys(inherited_runpy_aliases, 0)
    cached_runpy_id: int | None = 0
    next_runpy_id = 1
    mapping_aliases: dict[str, int] = {}
    safe_members: set[tuple[int, str]] = set()
    suppressed_calls: set[tuple[str, str]] = set()
    unsafe_called_members: set[str] = set()
    importlib_aliases: set[str] = set()
    reload_aliases: set[str] = set()
    sys_aliases: set[str] = set()
    sys_modules_aliases: set[str] = set()
    sys_modules_pop_aliases: set[str] = set()
    sys_modules_clear_aliases: set[str] = set()
    class_mutated_module_ids: set[int] = set()
    current_print_is_shadowed = False
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}

    clear_reload_target, bind_reload_target = _reload_target_handlers(reload_aliases)

    clear_module_helper_target = _module_alias_clearer(
        sys_aliases, sys_modules_aliases, sys_modules_pop_aliases, sys_modules_clear_aliases, importlib_aliases
    )

    def bind_module_helper_target(
        target: ast.AST,
        value: ast.AST,
        sys_before: frozenset[str],
        modules_before: frozenset[str],
        pop_before: frozenset[str],
        clear_before: frozenset[str],
        importlib_before: frozenset[str],
    ) -> None:
        if isinstance(target, ast.Name):
            reference = _simple_reference_name(value)
            clear_module_helper_target(target)
            if isinstance(value, ast.Name):
                if value.id in sys_before:
                    sys_aliases.add(target.id)
                elif value.id in modules_before:
                    sys_modules_aliases.add(target.id)
                elif value.id in pop_before:
                    sys_modules_pop_aliases.add(target.id)
                elif value.id in clear_before:
                    sys_modules_clear_aliases.add(target.id)
                elif value.id in importlib_before:
                    importlib_aliases.add(target.id)
            elif (
                isinstance(value, ast.Attribute)
                and value.attr == "modules"
                and isinstance(value.value, ast.Name)
                and value.value.id in sys_before
            ):
                sys_modules_aliases.add(target.id)
            elif isinstance(value, ast.Attribute) and value.attr in {"pop", "__delitem__", "clear"}:
                is_modules_mapping = (isinstance(value.value, ast.Name) and value.value.id in modules_before) or (
                    isinstance(value.value, ast.Attribute)
                    and value.value.attr == "modules"
                    and isinstance(value.value.value, ast.Name)
                    and value.value.value.id in sys_before
                )
                if is_modules_mapping:
                    if value.attr == "clear":
                        sys_modules_clear_aliases.add(target.id)
                    else:
                        sys_modules_pop_aliases.add(target.id)
            elif reference in importlib_before:
                importlib_aliases.add(target.id)
        elif isinstance(target, ast.Starred):
            clear_module_helper_target(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for target_item, value_item in zip(target.elts, value.elts, strict=True):
                    bind_module_helper_target(
                        target_item,
                        value_item,
                        sys_before,
                        modules_before,
                        pop_before,
                        clear_before,
                        importlib_before,
                    )
            else:
                clear_module_helper_target(target)

    def runpy_mapping_id(
        node: ast.AST,
        aliases: Mapping[str, int] | None = None,
        runpy_ids: Mapping[str, int] | None = None,
    ) -> int | None:
        current_aliases = mapping_aliases if aliases is None else aliases
        current_runpy_ids = runpy_alias_ids if runpy_ids is None else runpy_ids
        if isinstance(node, ast.Name):
            return current_aliases.get(node.id)
        if isinstance(node, ast.Attribute) and node.attr == "__dict__" and isinstance(node.value, ast.Name):
            return current_runpy_ids.get(node.value.id)
        return None

    def record_member_value(
        module_id: int,
        member_name: str | None,
        value: ast.AST,
        *,
        conditional: bool = False,
    ) -> None:
        if member_name not in _RUNPY_PRIORITY_MEMBER_NAMES:
            return
        member_key = (module_id, member_name)
        if isinstance(value, ast.Name) and value.id == "print":
            if not conditional and not current_print_is_shadowed and module_id not in class_mutated_module_ids:
                safe_members.add(member_key)
        else:
            safe_members.discard(member_key)

    def invalidate_module(module_id: int) -> None:
        safe_members.difference_update({member for member in safe_members if member[0] == module_id})

    def record_module_attribute_value(
        module_id: int,
        member_name: str | None,
        value: ast.AST,
        *,
        conditional: bool = False,
    ) -> None:
        if member_name == "__class__":
            class_mutated_module_ids.add(module_id)
            invalidate_module(module_id)
            return
        record_member_value(module_id, member_name, value, conditional=conditional)

    def record_update(module_id: int, call: ast.Call, *, conditional: bool) -> None:
        def record_item(key_node: ast.AST, value_node: ast.AST) -> None:
            record_member_value(
                module_id,
                _runpy_static_member_key(key_node),
                value_node,
                conditional=conditional,
            )

        for argument in call.args:
            _replay_static_update_items(argument, record_item, lambda: invalidate_module(module_id))
        for keyword in call.keywords:
            if keyword.arg is None:
                _replay_static_update_items(keyword.value, record_item, lambda: invalidate_module(module_id))
            else:
                record_member_value(module_id, keyword.arg, keyword.value, conditional=conditional)

    def invalidate_cached_runpy_name(module_name: str | None) -> None:
        nonlocal cached_runpy_id
        if module_name in {"runpy", None}:
            cached_runpy_id = None

    def invalidate_cached_runpy_assignment(
        target: ast.AST,
        active_sys_aliases: Collection[str],
        active_modules_aliases: Collection[str],
    ) -> None:
        if isinstance(target, ast.Subscript) and _is_sys_modules_mapping(
            target.value,
            active_sys_aliases,
            active_modules_aliases,
        ):
            invalidate_cached_runpy_name(_static_getattr_member_name(target.slice))

    def invalidate_cached_runpy_update(
        call: ast.Call,
        active_sys_aliases: Collection[str],
        active_modules_aliases: Collection[str],
    ) -> bool:
        nonlocal cached_runpy_id
        if not isinstance(call.func, ast.Attribute) or not _is_sys_modules_mapping(
            call.func.value,
            active_sys_aliases,
            active_modules_aliases,
        ):
            return False
        if call.func.attr == "__setitem__" and len(call.args) >= 2:
            invalidate_cached_runpy_name(_static_getattr_member_name(call.args[0]))
            return True
        if call.func.attr not in {"update", "__ior__"}:
            return False

        def invalidate_item(key_node: ast.AST, _value_node: ast.AST) -> None:
            invalidate_cached_runpy_name(_static_getattr_member_name(key_node))

        def invalidate_all() -> None:
            nonlocal cached_runpy_id
            cached_runpy_id = None

        for argument in call.args:
            _replay_static_update_items(argument, invalidate_item, invalidate_all)
        for keyword in call.keywords:
            if keyword.arg is None:
                _replay_static_update_items(keyword.value, invalidate_item, invalidate_all)
            else:
                invalidate_cached_runpy_name(keyword.arg)
        return True

    def bind_runpy_target(target: ast.AST, value: ast.AST, aliases_before: Mapping[str, int]) -> None:
        if isinstance(target, ast.Name):
            module_id = aliases_before.get(value.id) if isinstance(value, ast.Name) else None
            runpy_alias_ids.pop(target.id, None)
            if module_id is not None:
                runpy_alias_ids[target.id] = module_id
        elif isinstance(target, ast.Starred):
            bind_runpy_target(target.value, ast.Constant(value=None), aliases_before)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for target_item, value_item in zip(target.elts, value.elts, strict=True):
                    bind_runpy_target(target_item, value_item, aliases_before)
            else:
                for target_item in target.elts:
                    bind_runpy_target(target_item, ast.Constant(value=None), aliases_before)

    def bind_mapping_target(target: ast.AST, value: ast.AST, aliases_before: Mapping[str, int]) -> None:
        if isinstance(target, ast.Name):
            module_id = runpy_mapping_id(value, aliases_before)
            mapping_aliases.pop(target.id, None)
            if module_id is not None:
                mapping_aliases[target.id] = module_id
        elif isinstance(target, ast.Starred):
            bind_mapping_target(target.value, ast.Constant(value=None), aliases_before)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for target_item, value_item in zip(target.elts, value.elts, strict=True):
                    bind_mapping_target(target_item, value_item, aliases_before)
            else:
                for target_item in target.elts:
                    bind_mapping_target(target_item, ast.Constant(value=None), aliases_before)

    def record_assignment_target(target: ast.AST, value: ast.AST) -> None:
        if isinstance(target, ast.Starred):
            record_assignment_target(target.value, value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)):
                for target_item, value_item in zip(target.elts, value.elts, strict=False):
                    record_assignment_target(target_item, value_item)
            else:
                for target_item in target.elts:
                    record_assignment_target(target_item, ast.Constant(value=None))
        elif (
            isinstance(target, ast.Attribute)
            and isinstance(target.value, ast.Name)
            and (module_id := runpy_alias_ids.get(target.value.id)) is not None
        ):
            record_module_attribute_value(module_id, target.attr, value)
        elif isinstance(target, ast.Subscript) and (module_id := runpy_mapping_id(target.value)) is not None:
            member_name = _runpy_static_member_key(target.slice)
            if member_name is None:
                invalidate_module(module_id)
            else:
                record_member_value(module_id, member_name, value)

    executed_statements = _deterministically_executed_statements(tree.body)
    builtins_aliases = {"builtins", "__builtins__"}
    for executed_statement in executed_statements:
        if isinstance(executed_statement, ast.Import):
            for alias in executed_statement.names:
                if alias.name == "builtins":
                    builtins_aliases.add(alias.asname or "builtins")
    shadowed_print_statement_ids = _compact_snippet_shadowed_print_statement_ids(executed_statements)
    first_print_shadow_index = next(
        (index for index, statement in enumerate(executed_statements) if id(statement) in shadowed_print_statement_ids),
        len(executed_statements),
    )
    shadowed_setattr_references_by_statement = _compact_snippet_shadowed_setattr_references_by_statement(
        executed_statements
    )
    for statement_index, statement in enumerate(executed_statements):
        current_shadowed_setattr_references = shadowed_setattr_references_by_statement.get(id(statement), set())
        runpy_alias_ids_before = dict(runpy_alias_ids)
        mapping_aliases_before = dict(mapping_aliases)
        reload_aliases_before = frozenset(reload_aliases)
        importlib_aliases_before = frozenset(importlib_aliases)
        sys_aliases_before = frozenset(sys_aliases)
        sys_modules_aliases_before = frozenset(sys_modules_aliases)
        sys_modules_pop_aliases_before = frozenset(sys_modules_pop_aliases)
        sys_modules_clear_aliases_before = frozenset(sys_modules_clear_aliases)
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
                mapping_aliases.pop(local_name, None)
                runpy_alias_ids.pop(local_name, None)
                importlib_aliases.discard(local_name)
                reload_aliases.discard(local_name)
                clear_module_helper_target(ast.Name(id=local_name))
                if alias.name == "importlib":
                    importlib_aliases.add(local_name)
                elif alias.name == "sys":
                    sys_aliases.add(local_name)
                elif alias.name == "runpy":
                    if cached_runpy_id is None:
                        cached_runpy_id = next_runpy_id
                        next_runpy_id += 1
                    runpy_alias_ids[local_name] = cached_runpy_id
        elif isinstance(statement, ast.ImportFrom) and statement.module == "sys":
            for alias in statement.names:
                local_name = alias.asname or alias.name
                clear_module_helper_target(ast.Name(id=local_name))
                if alias.name == "modules":
                    sys_modules_aliases.add(local_name)
        elif isinstance(statement, ast.Assign):
            for target in statement.targets:
                bind_runpy_target(target, statement.value, runpy_alias_ids_before)
                bind_mapping_target(target, statement.value, mapping_aliases_before)
                bind_module_helper_target(
                    target,
                    statement.value,
                    sys_aliases_before,
                    sys_modules_aliases_before,
                    sys_modules_pop_aliases_before,
                    sys_modules_clear_aliases_before,
                    importlib_aliases_before,
                )
                bind_reload_target(target, statement.value, reload_aliases_before, importlib_aliases_before)
                record_assignment_target(target, statement.value)
                invalidate_cached_runpy_assignment(target, sys_aliases_before, sys_modules_aliases_before)
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            bind_runpy_target(statement.target, statement.value, runpy_alias_ids_before)
            bind_mapping_target(statement.target, statement.value, mapping_aliases_before)
            bind_module_helper_target(
                statement.target,
                statement.value,
                sys_aliases_before,
                sys_modules_aliases_before,
                sys_modules_pop_aliases_before,
                sys_modules_clear_aliases_before,
                importlib_aliases_before,
            )
            bind_reload_target(
                statement.target,
                statement.value,
                reload_aliases_before,
                importlib_aliases_before,
            )
            record_assignment_target(statement.target, statement.value)
            invalidate_cached_runpy_assignment(
                statement.target,
                sys_aliases_before,
                sys_modules_aliases_before,
            )
        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                if isinstance(target, ast.Name):
                    mapping_aliases.pop(target.id, None)
                    runpy_alias_ids.pop(target.id, None)
                    clear_module_helper_target(target)
                    reload_aliases.discard(target.id)
                elif (
                    isinstance(target, ast.Subscript)
                    and (
                        (isinstance(target.value, ast.Name) and target.value.id in sys_modules_aliases)
                        or (
                            isinstance(target.value, ast.Attribute)
                            and target.value.attr == "modules"
                            and isinstance(target.value.value, ast.Name)
                            and target.value.value.id in sys_aliases
                        )
                    )
                    and _static_getattr_member_name(target.slice) == "runpy"
                ):
                    cached_runpy_id = None
        elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            mapping_aliases.pop(statement.name, None)
            runpy_alias_ids.pop(statement.name, None)
            clear_module_helper_target(ast.Name(id=statement.name))
            reload_aliases.discard(statement.name)
        elif isinstance(statement, ast.ImportFrom):
            for alias in statement.names:
                local_name = alias.asname or alias.name
                clear_module_helper_target(ast.Name(id=local_name))
                reload_aliases.discard(local_name)
                if statement.module == "importlib" and alias.name == "reload":
                    reload_aliases.add(local_name)
        elif isinstance(statement, ast.AugAssign) and isinstance(statement.op, ast.BitOr):
            if _is_sys_modules_mapping(statement.target, sys_aliases_before, sys_modules_aliases_before):
                _replay_static_update_items(
                    statement.value,
                    lambda key, _value: invalidate_cached_runpy_name(_static_getattr_member_name(key)),
                    lambda: invalidate_cached_runpy_name("runpy"),
                )
            elif (module_id := runpy_mapping_id(statement.target)) is not None:
                replay_module_id = module_id

                def record_replay_item(
                    key: ast.AST,
                    value: ast.AST,
                    module_id: int = replay_module_id,
                ) -> None:
                    record_member_value(module_id, _runpy_static_member_key(key), value)

                def invalidate_replay_module(module_id: int = replay_module_id) -> None:
                    invalidate_module(module_id)

                _replay_static_update_items(
                    statement.value,
                    record_replay_item,
                    invalidate_replay_module,
                )
        elif isinstance(statement, (ast.For, ast.AsyncFor)):
            clear_reload_target(statement.target)
            clear_module_helper_target(statement.target)
        elif isinstance(statement, (ast.With, ast.AsyncWith)):
            for item in statement.items:
                if item.optional_vars is not None:
                    clear_reload_target(item.optional_vars)
                    clear_module_helper_target(item.optional_vars)
        for value in _deterministically_evaluated_statement_expressions(
            statement,
            evaluate_annotations=not deferred_annotations,
        ):
            expression_runpy_alias_ids = (
                runpy_alias_ids_before if isinstance(statement, (ast.Assign, ast.AnnAssign)) else runpy_alias_ids
            )
            expression_mapping_aliases = (
                mapping_aliases_before if isinstance(statement, ast.Assign) else mapping_aliases
            )
            for node in _deterministically_executed_expression_calls(value):
                reference = _simple_reference_name(node.func)
                active_runpy_alias_ids = _name_aliases_before_call(value, node, expression_runpy_alias_ids)
                active_mapping_aliases = _name_aliases_before_call(value, node, expression_mapping_aliases)
                (
                    active_sys_aliases,
                    active_sys_modules_aliases,
                    active_sys_modules_pop_aliases,
                    active_sys_modules_clear_aliases,
                    active_importlib_aliases,
                ) = _module_helper_aliases_before_call(
                    value,
                    node,
                    sys_aliases_before,
                    sys_modules_aliases_before,
                    sys_modules_pop_aliases_before,
                    sys_modules_clear_aliases_before,
                    importlib_aliases_before,
                )
                active_reload_aliases = _reload_aliases_before_call(
                    value,
                    node,
                    reload_aliases_before,
                    set(active_importlib_aliases),
                )
                if invalidate_cached_runpy_update(node, active_sys_aliases, active_sys_modules_aliases):
                    continue
                if (
                    reference in {"setattr", "builtins.setattr", "__builtins__.setattr"}
                    and reference not in current_shadowed_setattr_references
                    and len(node.args) >= 3
                    and isinstance(node.args[0], ast.Name)
                    and (module_id := active_runpy_alias_ids.get(node.args[0].id)) is not None
                ):
                    record_module_attribute_value(
                        module_id,
                        _runpy_static_member_key(node.args[1]),
                        node.args[2],
                        conditional=_is_conditionally_evaluated_expression(node, parents),
                    )
                    continue
                if (
                    (reload_argument := _static_call_argument(node, 0, "module")) is not None
                    and isinstance(reload_argument, ast.Name)
                    and (module_id := active_runpy_alias_ids.get(reload_argument.id)) is not None
                    and (
                        reference in active_reload_aliases
                        or (
                            reference is not None
                            and reference.endswith(".reload")
                            and reference.removesuffix(".reload") in active_importlib_aliases
                        )
                    )
                ):
                    invalidate_module(module_id)
                    continue
                evicted_name = _static_sys_modules_eviction_name(
                    node,
                    set(active_sys_aliases),
                    set(active_sys_modules_aliases),
                    set(active_sys_modules_pop_aliases),
                    set(active_sys_modules_clear_aliases),
                )
                if evicted_name in {"runpy", "*"}:
                    cached_runpy_id = None
                    continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and (
                        module_id := runpy_mapping_id(
                            node.func.value,
                            active_mapping_aliases,
                            active_runpy_alias_ids,
                        )
                    )
                    is not None
                ):
                    if node.func.attr == "clear":
                        invalidate_module(module_id)
                        continue
                    if node.func.attr in {"update", "__ior__"}:
                        for nested in ast.walk(
                            ast.Tuple(elts=[*node.args, *(keyword.value for keyword in node.keywords)])
                        ):
                            if (
                                isinstance(nested, ast.Call)
                                and isinstance(nested.func, ast.Attribute)
                                and isinstance(nested.func.value, ast.Name)
                                and (nested_module_id := active_runpy_alias_ids.get(nested.func.value.id)) is not None
                                and nested.func.attr in _RUNPY_PRIORITY_MEMBER_NAMES
                                and (nested_module_id, nested.func.attr) not in safe_members
                            ):
                                unsafe_called_members.add(nested.func.attr)
                        record_update(
                            module_id,
                            node,
                            conditional=_is_conditionally_evaluated_expression(node, parents),
                        )
                        continue
                    if node.func.attr == "__setitem__" and len(node.args) >= 2:
                        record_member_value(
                            module_id,
                            _runpy_static_member_key(node.args[0]),
                            node.args[1],
                            conditional=_is_conditionally_evaluated_expression(node, parents),
                        )
                        continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and (module_id := active_runpy_alias_ids.get(node.func.value.id)) is not None
                ):
                    if (module_id, node.func.attr) in safe_members:
                        suppressed_calls.add((f"runpy.{node.func.attr}", "S108"))
                    elif node.func.attr in _RUNPY_PRIORITY_MEMBER_NAMES:
                        unsafe_called_members.add(node.func.attr)
            for named_expression in _deterministic_named_expressions(value):
                bind_module_helper_target(
                    named_expression.target,
                    named_expression.value,
                    sys_aliases_before,
                    sys_modules_aliases_before,
                    sys_modules_pop_aliases_before,
                    sys_modules_clear_aliases_before,
                    importlib_aliases_before,
                )
                bind_reload_target(
                    named_expression.target,
                    named_expression.value,
                    reload_aliases_before,
                    importlib_aliases_before,
                )
        _update_compact_runpy_aliases(statement, runpy_aliases, for_suppression=True)
        for alias_name in tuple(runpy_alias_ids):
            if alias_name not in runpy_aliases:
                runpy_alias_ids.pop(alias_name, None)
        print_shadow_transition = _compact_statement_print_shadow_transition(statement, builtins_aliases)
        if print_shadow_transition is not None:
            current_print_is_shadowed = print_shadow_transition
        elif statement_index == first_print_shadow_index:
            current_print_is_shadowed = True
    return {call for call in suppressed_calls if call[0].rpartition(".")[2] not in unsafe_called_members}


def _compact_snippet_shadowed_helper_runpy_high_risk_calls(
    code_str: str,
    inherited_runpy_aliases: frozenset[str] = frozenset(),
) -> set[tuple[str, str]]:
    try:
        tree = ast.parse(textwrap.dedent(code_str.lstrip("\x00")))
    except (RecursionError, SyntaxError, ValueError):
        return set()
    print_is_shadowed = _compact_snippet_has_shadowed_print(code_str, tree)
    shadowed_setattr_references = _compact_snippet_shadowed_setattr_references(tree)
    if not print_is_shadowed and not shadowed_setattr_references:
        return set()
    runpy_aliases = set(inherited_runpy_aliases)
    dangerous_members: set[str] = set()
    high_risk_calls: set[tuple[str, str]] = set()
    parents, executed_statement_ids = _compact_module_scope_context(tree)
    executed_statements = _compact_deterministically_executed_statements(tree.body)
    shadowed_print_statement_ids = _compact_snippet_shadowed_print_statement_ids(executed_statements)
    shadowed_setattr_references_by_statement = _compact_snippet_shadowed_setattr_references_by_statement(
        executed_statements
    )
    for statement in executed_statements:
        if not _is_compact_module_scope_node(statement, parents, executed_statement_ids):
            continue
        if isinstance(statement, ast.Assign):
            for target in statement.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id in runpy_aliases
                    and target.attr in _RUNPY_PRIORITY_MEMBER_NAMES
                    and isinstance(statement.value, ast.Name)
                    and statement.value.id == "print"
                ):
                    if id(statement) in shadowed_print_statement_ids:
                        dangerous_members.add(target.attr)
                    else:
                        dangerous_members.discard(target.attr)
        for value in _deterministically_evaluated_statement_expressions(statement, evaluate_annotations=False):
            for call in _deterministically_executed_expression_calls(value):
                reference = _simple_reference_name(call.func)
                if (
                    reference in {"setattr", "builtins.setattr", "__builtins__.setattr"}
                    and len(call.args) >= 3
                    and isinstance(call.args[0], ast.Name)
                    and call.args[0].id in runpy_aliases
                    and (member_name := _runpy_static_member_key(call.args[1])) in _RUNPY_PRIORITY_MEMBER_NAMES
                    and isinstance(call.args[2], ast.Name)
                    and call.args[2].id == "print"
                ):
                    current_shadowed_setattr_references = shadowed_setattr_references_by_statement.get(
                        id(statement), set()
                    )
                    if (
                        id(statement) in shadowed_print_statement_ids
                        or reference in current_shadowed_setattr_references
                    ):
                        dangerous_members.add(member_name)
                    else:
                        dangerous_members.discard(member_name)
                    continue
                if (
                    isinstance(call.func, ast.Attribute)
                    and isinstance(call.func.value, ast.Name)
                    and call.func.value.id in runpy_aliases
                    and call.func.attr in dangerous_members
                ):
                    high_risk_calls.add((f"runpy.{call.func.attr}", "S108"))
        _update_compact_runpy_aliases(statement, runpy_aliases)
    return high_risk_calls


def _compact_snippet_shadowed_setattr_typed_high_risk_calls(code_str: str) -> set[tuple[str, str]]:
    try:
        tree = ast.parse(textwrap.dedent(code_str.lstrip("\x00")))
    except (RecursionError, SyntaxError, ValueError):
        return set()
    shadowed_setattr_references = _compact_snippet_shadowed_setattr_references(tree)
    if not shadowed_setattr_references:
        return set()
    typed_aliases: dict[str, str] = {}
    dangerous_members: set[tuple[str, str]] = set()
    high_risk_calls: set[tuple[str, str]] = set()
    parents, executed_statement_ids = _compact_module_scope_context(tree)

    def bind_typed_alias(target: ast.AST, value: ast.AST) -> None:
        if isinstance(target, ast.Name):
            if (owner := typed_aliases.get(_simple_reference_name(value) or "")) is None:
                typed_aliases.pop(target.id, None)
            else:
                typed_aliases[target.id] = owner
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            for target_item, value_item in zip(target.elts, value.elts, strict=False):
                bind_typed_alias(target_item, value_item)
        else:
            for target_name in _assignment_target_names(target):
                typed_aliases.pop(target_name, None)

    executed_statements = _compact_deterministically_executed_statements(tree.body)
    shadowed_setattr_references_by_statement = _compact_snippet_shadowed_setattr_references_by_statement(
        executed_statements
    )
    for statement in executed_statements:
        if not _is_compact_module_scope_node(statement, parents, executed_statement_ids):
            continue
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
                if alias.name in {"ctypes", "webbrowser"}:
                    typed_aliases[local_name] = alias.name
                else:
                    typed_aliases.pop(local_name, None)
        elif isinstance(statement, ast.ImportFrom):
            for alias in statement.names:
                typed_aliases.pop(alias.asname or alias.name, None)
        elif isinstance(statement, ast.Assign):
            for target in statement.targets:
                bind_typed_alias(target, statement.value)
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            bind_typed_alias(statement.target, statement.value)
        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                for target_name in _assignment_target_names(target):
                    typed_aliases.pop(target_name, None)
        elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            typed_aliases.pop(statement.name, None)
        for value in _deterministically_evaluated_statement_expressions(statement, evaluate_annotations=False):
            for call in _deterministically_executed_expression_calls(value):
                reference = _simple_reference_name(call.func)
                if (
                    reference in {"setattr", "builtins.setattr", "__builtins__.setattr"}
                    and reference in shadowed_setattr_references_by_statement.get(id(statement), set())
                    and len(call.args) >= 3
                    and isinstance(call.args[0], ast.Name)
                    and call.args[0].id in typed_aliases
                    and isinstance(call.args[2], ast.Name)
                    and call.args[2].id == "print"
                ):
                    member_name = _static_getattr_member_name(call.args[1])
                    owner = typed_aliases[call.args[0].id]
                    if member_name is not None and _typed_member_high_risk_call(owner, member_name) is not None:
                        dangerous_members.add((owner, member_name))
                    continue
                if (
                    isinstance(call.func, ast.Attribute)
                    and isinstance(call.func.value, ast.Name)
                    and (call_owner := typed_aliases.get(call.func.value.id)) is not None
                    and (call_owner, call.func.attr) in dangerous_members
                    and (high_risk_call := _typed_member_high_risk_call(call_owner, call.func.attr)) is not None
                ):
                    high_risk_calls.add(high_risk_call)
    return high_risk_calls


def _compact_snippet_captured_runpy_high_risk_calls(
    code_str: str,
    inherited_runpy_aliases: frozenset[str] = frozenset(),
) -> set[tuple[str, str]]:
    """Return runpy calls reached through aliases captured before a safe member overwrite."""
    if (not inherited_runpy_aliases and "runpy" not in code_str) or "print" not in code_str:
        return set()
    try:
        tree = ast.parse(textwrap.dedent(code_str.lstrip("\x00")))
    except (RecursionError, SyntaxError, ValueError):
        return set()
    runpy_aliases = set(inherited_runpy_aliases)
    executed_statements = _compact_deterministically_executed_statements(tree.body)
    shadowed_setattr_references_by_statement = _compact_snippet_shadowed_setattr_references_by_statement(
        executed_statements
    )
    first_safe_write: dict[str, int] = {}
    captured_members: dict[str, tuple[str, int]] = {}
    dangerous_calls: set[tuple[str, str]] = set()

    def clear_captured_target(target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            captured_members.pop(target.id, None)
        elif isinstance(target, ast.Starred):
            clear_captured_target(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                clear_captured_target(element)

    def bind_captured_target(target: ast.AST, value: ast.AST, lineno: int) -> None:
        if isinstance(target, ast.Name):
            captured: tuple[str, int] | None = None
            if (
                isinstance(value, ast.Attribute)
                and isinstance(value.value, ast.Name)
                and value.value.id in runpy_aliases
                and value.attr in _RUNPY_PRIORITY_MEMBER_NAMES
            ):
                captured = (value.attr, lineno)
            elif isinstance(value, ast.Name):
                captured = captured_members.get(value.id)
            captured_members.pop(target.id, None)
            if captured is not None:
                captured_members[target.id] = captured
        elif isinstance(target, ast.Starred):
            clear_captured_target(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for target_item, value_item in zip(target.elts, value.elts, strict=True):
                    bind_captured_target(target_item, value_item, lineno)
            else:
                clear_captured_target(target)

    parents, executed_statement_ids = _compact_module_scope_context(tree)

    for statement in executed_statements:
        if not _is_compact_module_scope_node(statement, parents, executed_statement_ids):
            continue
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
                captured_members.pop(local_name, None)
                if alias.name == "runpy":
                    runpy_aliases.add(local_name)
        elif isinstance(statement, ast.Assign):
            for target in statement.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id in runpy_aliases
                    and target.attr in _RUNPY_PRIORITY_MEMBER_NAMES
                    and isinstance(statement.value, ast.Name)
                    and statement.value.id == "print"
                ):
                    first_safe_write.setdefault(target.attr, statement.lineno)
                else:
                    bind_captured_target(target, statement.value, statement.lineno)
        elif isinstance(statement, ast.AnnAssign):
            if statement.value is not None:
                bind_captured_target(statement.target, statement.value, statement.lineno)
        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                clear_captured_target(target)
        elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            captured_members.pop(statement.name, None)
        elif isinstance(statement, (ast.Import, ast.ImportFrom)):
            for alias in statement.names:
                captured_members.pop(alias.asname or alias.name.split(".", maxsplit=1)[0], None)
        elif isinstance(statement, (ast.AugAssign, ast.For, ast.AsyncFor)):
            clear_captured_target(statement.target)
        elif isinstance(statement, (ast.With, ast.AsyncWith)):
            for item in statement.items:
                if item.optional_vars is not None:
                    clear_captured_target(item.optional_vars)
        for value in _deterministically_evaluated_statement_expressions(statement, evaluate_annotations=False):
            for node in _deterministically_executed_expression_calls(value):
                if (
                    (reference := _simple_reference_name(node.func))
                    in {"setattr", "builtins.setattr", "__builtins__.setattr"}
                    and reference not in shadowed_setattr_references_by_statement.get(id(statement), set())
                    and len(node.args) >= 3
                    and isinstance(node.args[0], ast.Name)
                    and node.args[0].id in runpy_aliases
                    and (member_name := _runpy_static_member_key(node.args[1])) in _RUNPY_PRIORITY_MEMBER_NAMES
                    and isinstance(node.args[2], ast.Name)
                    and node.args[2].id == "print"
                ):
                    first_safe_write.setdefault(member_name, node.lineno)
                    continue
                if not isinstance(node.func, ast.Name):
                    continue
                captured = captured_members.get(node.func.id)
                if captured is None:
                    continue
                member_name, capture_line = captured
                safe_line = first_safe_write.get(member_name)
                if safe_line is not None and capture_line < safe_line < node.lineno:
                    dangerous_calls.add((f"runpy.{member_name}", "S108"))
        _update_compact_runpy_aliases(statement, runpy_aliases)
    return dangerous_calls


def _typed_member_high_risk_call(owner_name: str, member_name: str) -> tuple[str, str] | None:
    if owner_name == "webbrowser" and member_name in {"get", "open", "open_new", "open_new_tab"}:
        return (f"webbrowser.{member_name}", "S109")
    if owner_name == "ctypes" and member_name in _TYPED_PROOF_MEMBER_NAMES:
        return (f"ctypes.{member_name}", "S110")
    return None


def _compact_deterministic_exception_name(
    statement: ast.stmt,
    exception_aliases: dict[str, str],
) -> str | None:
    if isinstance(statement, ast.Raise) and isinstance(statement.exc, ast.Call):
        reference = _simple_reference_name(statement.exc.func)
        if reference is not None:
            return exception_aliases.get(reference, exception_aliases.get(reference.rsplit(".", 1)[-1]))
    if (
        isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.BinOp)
        and isinstance(statement.value.op, (ast.Div, ast.FloorDiv, ast.Mod))
    ):
        try:
            denominator = ast.literal_eval(statement.value.right)
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            return None
        if denominator == 0:
            return "ZeroDivisionError"
    return None


def _compact_handler_catches_exception(
    handler: ast.ExceptHandler,
    exception_name: str,
    exception_aliases: dict[str, str],
) -> bool:
    if handler.type is None:
        return True
    handled_nodes = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    raised_type = getattr(builtins, exception_name, None)
    if not isinstance(raised_type, type) or not issubclass(raised_type, BaseException):
        return False
    for handled_node in handled_nodes:
        reference = _simple_reference_name(handled_node)
        if reference is None:
            continue
        handled_name = exception_aliases.get(reference, exception_aliases.get(reference.rsplit(".", 1)[-1]))
        handled_type = getattr(builtins, handled_name or "", None)
        if (
            isinstance(handled_type, type)
            and issubclass(handled_type, BaseException)
            and issubclass(raised_type, handled_type)
        ):
            return True
    return False


def _compact_deterministically_executed_statements(statements: list[ast.stmt]) -> list[ast.stmt]:
    """Flatten the small, statically determined control-flow shapes used by compact replay proofs."""
    executed: list[ast.stmt] = []
    exception_aliases = {name: name for name in _BUILTIN_EXCEPTION_TYPE_NAMES}
    builtins_aliases = {"builtins"}
    non_raising_module_aliases: set[str] = set()

    def update_non_raising_module_aliases(statement: ast.stmt) -> None:
        aliases_before = frozenset(non_raising_module_aliases)
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
                non_raising_module_aliases.discard(local_name)
                if alias.name in {"ctypes", "runpy", "webbrowser"}:
                    non_raising_module_aliases.add(local_name)
        elif isinstance(statement, ast.ImportFrom):
            for alias in statement.names:
                non_raising_module_aliases.discard(alias.asname or alias.name)
        elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
            value = statement.value
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            for target in targets:
                for target_name in _assignment_target_names(target):
                    non_raising_module_aliases.discard(target_name)
                    if isinstance(target, ast.Name) and isinstance(value, ast.Name) and value.id in aliases_before:
                        non_raising_module_aliases.add(target_name)
        elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            non_raising_module_aliases.discard(statement.name)
        elif isinstance(statement, (ast.For, ast.AsyncFor)):
            non_raising_module_aliases.difference_update(_assignment_target_names(statement.target))
        elif isinstance(statement, (ast.With, ast.AsyncWith)):
            for item in statement.items:
                if item.optional_vars is not None:
                    non_raising_module_aliases.difference_update(_assignment_target_names(item.optional_vars))
        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                non_raising_module_aliases.difference_update(_assignment_target_names(target))
        for evaluated_expression in _deterministically_evaluated_statement_expressions(
            statement, evaluate_annotations=False
        ):
            for node in ast.walk(evaluated_expression):
                if isinstance(node, ast.NamedExpr):
                    non_raising_module_aliases.difference_update(_assignment_target_names(node.target))

    def statement_is_non_raising(statement: ast.stmt) -> bool:
        if isinstance(statement, ast.Pass):
            return True
        if isinstance(statement, ast.Assign):
            return all(
                isinstance(target, ast.Attribute)
                and isinstance(target.value, ast.Name)
                and target.value.id in non_raising_module_aliases
                and isinstance(statement.value, ast.Name)
                and statement.value.id == "print"
                for target in statement.targets
            )
        return bool(
            isinstance(statement, ast.AnnAssign)
            and isinstance(statement.target, ast.Attribute)
            and isinstance(statement.target.value, ast.Name)
            and statement.target.value.id in non_raising_module_aliases
            and isinstance(statement.value, ast.Name)
            and statement.value.id == "print"
        )

    def update_exception_aliases(statement: ast.stmt) -> None:
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                if alias.name == "builtins":
                    builtins_aliases.add(alias.asname or "builtins")
            return
        if isinstance(statement, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            exception_aliases.pop(statement.name, None)
            return
        if not isinstance(statement, ast.Assign) or len(statement.targets) != 1:
            return
        value_reference = _simple_reference_name(statement.value)
        canonical = (
            exception_aliases.get(value_reference, exception_aliases.get(value_reference.rsplit(".", 1)[-1]))
            if value_reference is not None
            else None
        )
        target = statement.targets[0]
        if isinstance(target, ast.Name):
            if canonical is None:
                exception_aliases.pop(target.id, None)
            else:
                exception_aliases[target.id] = canonical
        elif (
            isinstance(target, ast.Attribute)
            and isinstance(target.value, ast.Name)
            and target.value.id in builtins_aliases
        ):
            keys = {target.attr, *(f"{alias}.{target.attr}" for alias in builtins_aliases)}
            if canonical is None:
                for key in keys:
                    exception_aliases.pop(key, None)
            else:
                for key in keys:
                    exception_aliases[key] = canonical

    def visit(block: list[ast.stmt]) -> str | None:
        for statement in block:
            executed.append(statement)
            update_exception_aliases(statement)
            update_non_raising_module_aliases(statement)
            if isinstance(statement, ast.Break):
                return "break"
            if isinstance(statement, ast.Continue):
                return "continue"
            if isinstance(statement, ast.Return):
                return "return"
            if isinstance(statement, ast.ClassDef):
                module_aliases_before = set(non_raising_module_aliases)
                visit(statement.body)
                non_raising_module_aliases.clear()
                non_raising_module_aliases.update(module_aliases_before)
            elif isinstance(statement, ast.If) and isinstance(statement.test, ast.Constant):
                outcome = visit(statement.body if bool(statement.test.value) else statement.orelse)
                if outcome is not None:
                    return outcome
            elif isinstance(statement, (ast.For, ast.AsyncFor)) and isinstance(statement.iter, (ast.List, ast.Tuple)):
                if len(statement.iter.elts) == 1:
                    loop_binding = ast.Assign(targets=[statement.target], value=statement.iter.elts[0])
                    ast.copy_location(loop_binding, statement)
                    ast.fix_missing_locations(loop_binding)
                    executed.append(loop_binding)
                    outcome = visit(statement.body)
                    if outcome != "break":
                        visit(statement.orelse)
                    if outcome == "return":
                        return outcome
            elif isinstance(statement, ast.While) and _static_late_truth_value(statement.test) is False:
                outcome = visit(statement.orelse)
                if outcome is not None:
                    return outcome
            elif isinstance(statement, ast.Try):
                exception_name: str | None = None
                deterministic_body: list[ast.stmt] = []
                body_is_deterministic = True
                for body_statement in statement.body:
                    exception_name = _compact_deterministic_exception_name(body_statement, exception_aliases)
                    if exception_name is not None:
                        deterministic_body.append(body_statement)
                        break
                    if not statement_is_non_raising(body_statement):
                        body_is_deterministic = False
                        break
                    deterministic_body.append(body_statement)
                if not body_is_deterministic:
                    visit(statement.finalbody)
                    continue
                body_outcome = visit(deterministic_body)
                if exception_name is None:
                    if body_outcome is None:
                        body_outcome = visit(statement.orelse)
                else:
                    handler = next(
                        (
                            candidate
                            for candidate in statement.handlers
                            if _compact_handler_catches_exception(candidate, exception_name, exception_aliases)
                        ),
                        None,
                    )
                    if handler is not None:
                        handler_body = handler.body
                        if handler.name is not None:
                            handler_binding = ast.Assign(
                                targets=[ast.Name(id=handler.name, ctx=ast.Store())],
                                value=ast.Constant(value=None),
                            )
                            ast.copy_location(handler_binding, handler)
                            ast.fix_missing_locations(handler_binding)
                            handler_body = [handler_binding, *handler_body]
                        body_outcome = visit(handler_body)
                final_outcome = visit(statement.finalbody)
                if final_outcome is not None:
                    return final_outcome
                if body_outcome is not None:
                    return body_outcome
        return None

    visit(statements)
    return executed


def _compact_snippet_replay_proven_rule_codes(code_str: str) -> frozenset[str]:
    source = code_str.encode("utf-8", errors="ignore")
    aliases = _priority_import_aliases(source)
    if not aliases:
        return frozenset()
    _usage_lines, proved_rule_codes = _priority_alias_usage_lines(
        source,
        aliases,
        0,
        deferred_annotations=_source_defers_annotations(source),
    )
    return proved_rule_codes


def _compact_snippet_typed_print_overwrite_replay(
    code_str: str,
    inherited_builtins_aliases: frozenset[str] = frozenset(),
    inherited_typed_member_aliases: Mapping[str, _TypedMemberCallableValue] | None = None,
    inherited_shadowed_builtins_aliases: frozenset[str] = frozenset(),
) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    source = textwrap.dedent(code_str)
    if "print" not in source and not inherited_typed_member_aliases:
        return set(), set()
    try:
        tree = ast.parse(source)
    except (RecursionError, SyntaxError, ValueError):
        return set(), set()
    deferred_annotations = _source_defers_annotations(source.encode("utf-8"))
    typed_aliases: dict[str, tuple[str, int]] = {}
    cached_typed_identities: dict[str, tuple[str, int]] = {
        "webbrowser": ("webbrowser", 0),
        "ctypes": ("ctypes", 0),
    }
    next_typed_generation = {"webbrowser": 1, "ctypes": 1}
    inherited_active_builtins_aliases = {
        "builtins",
        "__builtins__",
        *inherited_builtins_aliases,
    } - set(inherited_shadowed_builtins_aliases)
    builtins_aliases = set(inherited_active_builtins_aliases)
    executed_statements = _compact_deterministically_executed_statements(tree.body)
    for statement in executed_statements:
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                if alias.name == "builtins":
                    builtins_aliases.add(alias.asname or "builtins")
    mutated_truthy_builtins = _late_mutated_truthy_builtin_names(source.encode("utf-8"), builtins_aliases, set())
    if mutated_truthy_builtins.intersection(_EAGER_LATE_GENERATOR_CONSUMERS):
        return set(), set()
    module_parents, module_statement_ids = _compact_module_scope_context(tree)
    local_getattr_shadowed = _compact_snippet_mutates_module_name(
        tree,
        "getattr",
        evaluate_annotations=not deferred_annotations,
    ) or any(
        _is_compact_module_scope_node(node, module_parents, module_statement_ids)
        and (
            (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and node.id == "getattr")
            or (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == "getattr")
            or (
                isinstance(node, (ast.Import, ast.ImportFrom))
                and any((alias.asname or alias.name.split(".", maxsplit=1)[0]) == "getattr" for alias in node.names)
            )
        )
        for node in ast.walk(tree)
    )
    vars_helper_aliases: set[str] = set()
    setattr_helper_aliases: set[str] = set()
    dict_helper_aliases: set[str] = set()
    dict_update_aliases: set[str] = set()
    dict_setitem_aliases: set[str] = set()
    dict_setdefault_aliases: set[str] = set()
    dict_delete_aliases: set[str] = set()
    safe_print_aliases: set[str] = set()
    builtins_mapping_aliases: set[str] = {"__builtins__"}
    builtins_mapping_update_aliases: set[str] = set()
    builtins_mapping_setitem_aliases: set[str] = set()
    builtins_mapping_delete_aliases: set[str] = set()
    mapping_aliases: dict[str, tuple[str, int]] = {}
    typed_member_callable_aliases: dict[str, _TypedMemberCallableValue] = {}
    if inherited_typed_member_aliases is not None:
        typed_member_callable_aliases.update(inherited_typed_member_aliases)
    safe_members: set[tuple[tuple[str, int], str]] = set()
    deleted_members: set[tuple[tuple[str, int], str]] = set()
    deleted_builtins_members: set[str] = set()
    definitely_deleted_builtins_members: set[str] = set()
    safe_called_members: set[tuple[str, str]] = set()
    unsafe_called_members: set[tuple[str, str]] = set()
    importlib_aliases: set[str] = set()
    reload_aliases: set[str] = set()
    sys_aliases: set[str] = set()
    sys_modules_aliases: set[str] = set()
    sys_modules_pop_aliases: set[str] = set()
    sys_modules_clear_aliases: set[str] = set()
    class_mutated_owners: set[tuple[str, int]] = set()
    current_print_is_shadowed = False
    builtins_print_is_shadowed = False
    dynamic_print_shadow_state: bool | None = None
    dynamic_builtins_print_shadow_state: bool | None = None
    dynamic_safe_members: set[tuple[tuple[str, int], str]] | None = None
    dynamic_safe_print_aliases: set[str] | None = None
    class_scope_depth = 0
    active_print_builtins_aliases = set(inherited_active_builtins_aliases)
    eager_builtins_aliases = set(inherited_active_builtins_aliases)
    local_setattr_shadowed = False
    builtins_setattr_shadowed = False
    local_vars_shadowed = False
    builtins_vars_shadowed = False
    local_dict_shadowed = False
    builtins_dict_shadowed = False
    uncertain_helper_shadows: set[str] = set()
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}

    def helper_shadowed(helper: str) -> bool:
        return {
            "local_setattr": local_setattr_shadowed,
            "builtins_setattr": builtins_setattr_shadowed,
            "local_vars": local_vars_shadowed,
            "builtins_vars": builtins_vars_shadowed,
            "local_dict": local_dict_shadowed,
            "builtins_dict": builtins_dict_shadowed,
        }[helper]

    def set_helper_shadowed(helper: str, shadowed: bool, *, conditional: bool = False) -> None:
        nonlocal local_setattr_shadowed, builtins_setattr_shadowed
        nonlocal local_vars_shadowed, builtins_vars_shadowed
        nonlocal local_dict_shadowed, builtins_dict_shadowed
        current_definite = helper_shadowed(helper)
        current_possible = current_definite or helper in uncertain_helper_shadows
        if conditional:
            definite = current_definite and shadowed
            possible = current_possible or shadowed
        else:
            definite = shadowed
            possible = shadowed
        if helper == "local_setattr":
            local_setattr_shadowed = definite
        elif helper == "builtins_setattr":
            builtins_setattr_shadowed = definite
        elif helper == "local_vars":
            local_vars_shadowed = definite
        elif helper == "builtins_vars":
            builtins_vars_shadowed = definite
        elif helper == "local_dict":
            local_dict_shadowed = definite
        else:
            builtins_dict_shadowed = definite
        uncertain_helper_shadows.discard(helper)
        if possible and not definite:
            uncertain_helper_shadows.add(helper)

    def active_eager_generator_consumer_aliases(
        aliases: Collection[str] | None = None,
    ) -> dict[str, str]:
        active_aliases = active_print_builtins_aliases | eager_builtins_aliases if aliases is None else aliases
        return {
            **{consumer: consumer for consumer in _EAGER_LATE_GENERATOR_CONSUMERS},
            **{
                f"{alias}.{consumer}": consumer
                for alias in active_aliases
                for consumer in _EAGER_LATE_GENERATOR_CONSUMERS
            },
        }

    def expression_eager_generator_consumer_aliases(expression: ast.AST) -> dict[str, str]:
        consumers = active_eager_generator_consumer_aliases()
        aliases_before = dict.fromkeys(active_print_builtins_aliases | eager_builtins_aliases, True)
        for node in ast.walk(expression):
            if not isinstance(node, ast.Call):
                continue
            active_aliases = _name_aliases_before_call(
                expression,
                node,
                aliases_before,
                eager_generator_consumers=consumers,
            )
            consumers.update(active_eager_generator_consumer_aliases(active_aliases))
        return consumers

    def is_conditionally_evaluated_typed_call(node: ast.AST) -> bool:
        def generator_reaches_node_unconditionally(generator_expression: ast.GeneratorExp) -> bool:
            def contains(candidate: ast.AST, target: ast.AST) -> bool:
                return any(descendant is target for descendant in ast.walk(candidate))

            for generator in generator_expression.generators:
                if contains(generator.iter, node):
                    return True
                if _static_late_iter_truth(generator.iter) is not True:
                    return False
                for condition in generator.ifs:
                    if contains(condition, node):
                        return True
                    if _static_late_truth_value(condition) is not True:
                        return False
            return contains(generator_expression.elt, node)

        if not _is_conditionally_evaluated_expression(node, parents):
            return False
        current = node
        while current in parents:
            current = parents[current]
            if not isinstance(current, ast.GeneratorExp):
                continue
            outer_call = parents.get(current)
            if isinstance(outer_call, ast.Call):
                expression: ast.AST = outer_call
                while expression in parents and not isinstance(parents[expression], ast.stmt):
                    expression = parents[expression]
                active_builtins_aliases: Collection[str] = _name_aliases_before_call(
                    expression,
                    outer_call,
                    dict.fromkeys(active_print_builtins_aliases, True),
                    eager_generator_consumers=expression_eager_generator_consumer_aliases(expression),
                ).keys()
            else:
                active_builtins_aliases = ()
            eager_consumer = (
                _eager_generator_consumer_name(
                    outer_call.func,
                    active_eager_generator_consumer_aliases(active_builtins_aliases),
                )
                if isinstance(outer_call, ast.Call) and current in outer_call.args
                else None
            )
            if (
                eager_consumer is not None
                and eager_consumer not in mutated_truthy_builtins
                and generator_reaches_node_unconditionally(current)
            ):
                return False
        return True

    def class_scope_path(node: ast.AST) -> tuple[ast.ClassDef, ...]:
        path: list[ast.ClassDef] = []
        current = node
        while current in parents:
            current = parents[current]
            if isinstance(current, ast.ClassDef):
                path.append(current)
        path.reverse()
        return tuple(path)

    def current_typed_identity(module_name: str) -> tuple[str, int]:
        identity = cached_typed_identities.get(module_name)
        if identity is None:
            identity = (module_name, next_typed_generation[module_name])
            next_typed_generation[module_name] += 1
            cached_typed_identities[module_name] = identity
        return identity

    _clear_reload_target, bind_reload_target = _reload_target_handlers(reload_aliases)

    clear_module_helper_target = _module_alias_clearer(
        sys_aliases, sys_modules_aliases, sys_modules_pop_aliases, sys_modules_clear_aliases, importlib_aliases
    )

    def bind_module_helper_target(
        target: ast.AST,
        value: ast.AST,
        sys_before: frozenset[str],
        modules_before: frozenset[str],
        pop_before: frozenset[str],
        clear_before: frozenset[str],
        importlib_before: frozenset[str],
    ) -> None:
        if isinstance(target, ast.Name):
            clear_module_helper_target(target)
            if isinstance(value, ast.Name):
                if value.id in sys_before:
                    sys_aliases.add(target.id)
                elif value.id in modules_before:
                    sys_modules_aliases.add(target.id)
                elif value.id in pop_before:
                    sys_modules_pop_aliases.add(target.id)
                elif value.id in clear_before:
                    sys_modules_clear_aliases.add(target.id)
                elif value.id in importlib_before:
                    importlib_aliases.add(target.id)
            elif (
                isinstance(value, ast.Attribute)
                and value.attr == "modules"
                and isinstance(value.value, ast.Name)
                and value.value.id in sys_before
            ):
                sys_modules_aliases.add(target.id)
            elif isinstance(value, ast.Attribute) and value.attr in {"pop", "__delitem__", "clear"}:
                is_modules_mapping = (isinstance(value.value, ast.Name) and value.value.id in modules_before) or (
                    isinstance(value.value, ast.Attribute)
                    and value.value.attr == "modules"
                    and isinstance(value.value.value, ast.Name)
                    and value.value.value.id in sys_before
                )
                if is_modules_mapping:
                    if value.attr == "clear":
                        sys_modules_clear_aliases.add(target.id)
                    else:
                        sys_modules_pop_aliases.add(target.id)
        elif isinstance(target, ast.Starred):
            clear_module_helper_target(target.value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for target_item, value_item in zip(target.elts, value.elts, strict=True):
                    bind_module_helper_target(
                        target_item,
                        value_item,
                        sys_before,
                        modules_before,
                        pop_before,
                        clear_before,
                        importlib_before,
                    )
            else:
                clear_module_helper_target(target)

    def active_setattr_reference(reference: str | None) -> bool:
        if reference in setattr_helper_aliases:
            return True
        if reference == "setattr":
            return not local_setattr_shadowed and not builtins_setattr_shadowed
        if reference == "builtins.setattr":
            return not builtins_setattr_shadowed
        return bool(
            reference is not None
            and reference.endswith(".setattr")
            and reference.removesuffix(".setattr") in builtins_aliases
            and not builtins_setattr_shadowed
        )

    def uncertain_setattr_reference(reference: str | None) -> bool:
        if reference in setattr_helper_aliases:
            return False
        if reference == "setattr":
            return bool({"local_setattr", "builtins_setattr"}.intersection(uncertain_helper_shadows))
        if reference == "builtins.setattr":
            return "builtins_setattr" in uncertain_helper_shadows
        return bool(
            reference is not None
            and reference.endswith(".setattr")
            and reference.removesuffix(".setattr") in builtins_aliases
            and "builtins_setattr" in uncertain_helper_shadows
        )

    def active_vars_reference(reference: str | None) -> bool:
        if reference in vars_helper_aliases:
            return True
        if reference == "vars":
            return not local_vars_shadowed and not builtins_vars_shadowed
        if reference == "builtins.vars":
            return not builtins_vars_shadowed
        return bool(
            reference is not None
            and reference.endswith(".vars")
            and reference.removesuffix(".vars") in builtins_aliases
            and not builtins_vars_shadowed
        )

    def uncertain_vars_reference(reference: str | None) -> bool:
        if reference in vars_helper_aliases:
            return False
        if reference == "vars":
            return bool({"local_vars", "builtins_vars"}.intersection(uncertain_helper_shadows))
        if reference == "builtins.vars":
            return "builtins_vars" in uncertain_helper_shadows
        return bool(
            reference is not None
            and reference.endswith(".vars")
            and reference.removesuffix(".vars") in builtins_aliases
            and "builtins_vars" in uncertain_helper_shadows
        )

    def active_getattr_reference(reference: str | None) -> bool:
        if "getattr" in mutated_truthy_builtins:
            return False
        if reference == "getattr":
            return not local_getattr_shadowed
        return bool(
            reference is not None
            and reference.endswith(".getattr")
            and reference.removesuffix(".getattr") in builtins_aliases
        )

    def active_dict_reference(reference: str | None) -> bool:
        if reference in dict_helper_aliases:
            return True
        if reference == "dict":
            return not local_dict_shadowed and not builtins_dict_shadowed
        if reference == "builtins.dict":
            return not builtins_dict_shadowed
        return bool(
            reference is not None
            and reference.endswith(".dict")
            and reference.removesuffix(".dict") in builtins_aliases
            and not builtins_dict_shadowed
        )

    def uncertain_dict_reference(reference: str | None) -> bool:
        if reference in dict_helper_aliases:
            return False
        if reference == "dict":
            return bool({"local_dict", "builtins_dict"}.intersection(uncertain_helper_shadows))
        if reference == "builtins.dict":
            return "builtins_dict" in uncertain_helper_shadows
        return bool(
            reference is not None
            and reference.endswith(".dict")
            and reference.removesuffix(".dict") in builtins_aliases
            and "builtins_dict" in uncertain_helper_shadows
        )

    def uncertain_dict_mutator_reference(reference: str | None) -> bool:
        if reference is None:
            return False
        for suffix in (".update", ".__ior__", ".__setitem__", ".setdefault", ".pop", ".__delitem__"):
            if reference.endswith(suffix):
                return uncertain_dict_reference(reference.removesuffix(suffix))
        return False

    def active_dict_update_reference(reference: str | None) -> bool:
        if reference in dict_update_aliases:
            return True
        if reference is None:
            return False
        for suffix in (".update", ".__ior__"):
            if reference.endswith(suffix):
                return active_dict_reference(reference.removesuffix(suffix))
        return False

    def active_dict_setitem_reference(reference: str | None) -> bool:
        if reference in dict_setitem_aliases:
            return True
        if reference is None or not reference.endswith(".__setitem__"):
            return False
        return active_dict_reference(reference.removesuffix(".__setitem__"))

    def active_dict_setdefault_reference(reference: str | None) -> bool:
        if reference in dict_setdefault_aliases:
            return True
        if reference is None or not reference.endswith(".setdefault"):
            return False
        return active_dict_reference(reference.removesuffix(".setdefault"))

    def active_dict_delete_reference(reference: str | None) -> bool:
        if reference in dict_delete_aliases:
            return True
        if reference is None:
            return False
        for suffix in (".pop", ".__delitem__"):
            if reference.endswith(suffix):
                return active_dict_reference(reference.removesuffix(suffix))
        return False

    def owner_name(
        node: ast.AST,
        aliases: Mapping[str, tuple[str, int]] | None = None,
        typed_ids: Mapping[str, tuple[str, int]] | None = None,
    ) -> tuple[str, int] | None:
        current_aliases = mapping_aliases if aliases is None else aliases
        current_typed_ids = typed_aliases if typed_ids is None else typed_ids
        if isinstance(node, ast.NamedExpr):
            return owner_name(node.value, current_aliases, current_typed_ids)
        if isinstance(node, ast.Name):
            return current_aliases.get(node.id)
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "__dict__"
            and isinstance(node.value, ast.Name)
            and node.value.id in current_typed_ids
        ):
            return current_typed_ids[node.value.id]
        if (
            isinstance(node, ast.Call)
            and active_vars_reference(_simple_reference_name(node.func))
            and len(node.args) == 1
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id in current_typed_ids
        ):
            return current_typed_ids[node.args[0].id]
        if (
            isinstance(node, ast.Call)
            and active_getattr_reference(_simple_reference_name(node.func))
            and len(node.args) >= 2
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id in current_typed_ids
            and _static_getattr_member_name(node.args[1]) == "__dict__"
        ):
            return current_typed_ids[node.args[0].id]
        return None

    def is_builtins_mapping_with_aliases(
        node: ast.AST,
        module_aliases: Collection[str],
        mapping_names: Collection[str],
    ) -> bool:
        if isinstance(node, ast.NamedExpr):
            return is_builtins_mapping_with_aliases(node.value, module_aliases, mapping_names)
        if isinstance(node, ast.Name):
            return node.id in mapping_names
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "__dict__"
            and isinstance(node.value, ast.Name)
            and node.value.id in module_aliases
        ):
            return True
        if not isinstance(node, ast.Call):
            return False
        return (
            active_vars_reference(_simple_reference_name(node.func))
            and len(node.args) == 1
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id in module_aliases
        )

    def is_builtins_mapping(node: ast.AST) -> bool:
        return is_builtins_mapping_with_aliases(
            node,
            active_print_builtins_aliases,
            builtins_mapping_aliases,
        )

    def mapping_expression_is_uncertain(node: ast.AST) -> bool:
        if isinstance(node, ast.NamedExpr):
            return mapping_expression_is_uncertain(node.value)
        return bool(
            isinstance(node, ast.Call)
            and uncertain_vars_reference(_simple_reference_name(node.func))
            and len(node.args) == 1
        )

    def is_builtins_object(node: ast.AST) -> bool:
        if isinstance(node, ast.NamedExpr):
            return is_builtins_object(node.value)
        return isinstance(node, ast.Name) and node.id in active_print_builtins_aliases

    def is_safe_print_value(value: ast.AST) -> bool:
        value_reference = _simple_reference_name(value)
        active_safe_print_aliases = (
            safe_print_aliases if dynamic_safe_print_aliases is None else dynamic_safe_print_aliases
        )
        if value_reference in active_safe_print_aliases:
            return True
        active_builtins_print_is_shadowed = (
            builtins_print_is_shadowed
            if dynamic_builtins_print_shadow_state is None
            else dynamic_builtins_print_shadow_state
        )
        active_print_is_shadowed = (
            current_print_is_shadowed if dynamic_print_shadow_state is None else dynamic_print_shadow_state
        )
        return not active_builtins_print_is_shadowed and (
            (value_reference == "print" and not active_print_is_shadowed)
            or (
                value_reference is not None
                and value_reference.endswith(".print")
                and value_reference.removesuffix(".print") in active_print_builtins_aliases
            )
        )

    def record_member(
        owner: tuple[str, int] | None,
        member_name: str | None,
        value: ast.AST,
        *,
        conditional: bool = False,
    ) -> None:
        if owner is None or member_name is None or _typed_member_high_risk_call(owner[0], member_name) is None:
            return
        member_key = (owner, member_name)
        deleted_members.discard(member_key)
        if is_safe_print_value(value):
            if not conditional and owner not in class_mutated_owners:
                safe_members.add(member_key)
        elif (
            isinstance(value, ast.Attribute)
            and value.attr == member_name
            and isinstance(value.value, ast.Name)
            and typed_aliases.get(value.value.id) == owner
        ):
            return
        else:
            safe_members.discard(member_key)

    def record_member_delete(owner: tuple[str, int] | None, member_name: str | None) -> None:
        if owner is None or member_name is None or _typed_member_high_risk_call(owner[0], member_name) is None:
            return
        member_key = (owner, member_name)
        safe_members.discard(member_key)
        deleted_members.add(member_key)

    def record_member_delete_call(
        owner: tuple[str, int] | None,
        member_name: str | None,
        *,
        conditional: bool,
    ) -> None:
        if owner is None:
            return
        if conditional or member_name is None:
            invalidate_owner_state(owner)
        else:
            record_member_delete(owner, member_name)

    def record_member_setdefault(
        owner: tuple[str, int] | None,
        member_name: str | None,
        value: ast.AST,
        *,
        conditional: bool = False,
    ) -> None:
        if owner is None or member_name is None:
            return
        member_key = (owner, member_name)
        if member_key in deleted_members:
            record_member(owner, member_name, value, conditional=conditional)

    def record_attribute(
        owner: tuple[str, int] | None,
        member_name: str | None,
        value: ast.AST,
        *,
        conditional: bool = False,
    ) -> None:
        if owner is not None and member_name == "__class__":
            class_mutated_owners.add(owner)
            safe_members.difference_update({member for member in safe_members if member[0] == owner})
            return
        record_member(owner, member_name, value, conditional=conditional)

    def record_assignment_target(
        target: ast.AST,
        value: ast.AST,
        aliases_before: Mapping[str, tuple[str, int]],
        mapping_aliases_before: Mapping[str, tuple[str, int]],
        target_builtins_aliases: set[str] | None = None,
        target_builtins_mapping_aliases: set[str] | None = None,
        value_builtins_aliases: frozenset[str] | None = None,
        value_builtins_mapping_aliases: frozenset[str] | None = None,
    ) -> None:
        if target_builtins_aliases is None:
            target_builtins_aliases = set(active_print_builtins_aliases)
        if target_builtins_mapping_aliases is None:
            target_builtins_mapping_aliases = set(builtins_mapping_aliases)
        if value_builtins_aliases is None:
            value_builtins_aliases = frozenset(active_print_builtins_aliases)
        if value_builtins_mapping_aliases is None:
            value_builtins_mapping_aliases = frozenset(builtins_mapping_aliases)

        if (
            isinstance(target, ast.Attribute)
            and isinstance(target.value, ast.Name)
            and target.value.id in target_builtins_aliases
        ):
            record_builtins_helper_assignment(target.attr, value)
        elif isinstance(target, ast.Subscript) and is_builtins_mapping_with_aliases(
            target.value,
            target_builtins_aliases,
            target_builtins_mapping_aliases,
        ):
            record_builtins_helper_assignment(
                _static_getattr_member_name(target.slice),
                value,
                conditional=mapping_expression_is_uncertain(target.value),
            )
        elif isinstance(target, ast.Name):
            aliases_builtins_object = isinstance(value, ast.Name) and value.id in value_builtins_aliases
            aliases_builtins_mapping = is_builtins_mapping_with_aliases(
                value,
                value_builtins_aliases,
                value_builtins_mapping_aliases,
            )
            target_builtins_aliases.discard(target.id)
            target_builtins_mapping_aliases.discard(target.id)
            if aliases_builtins_object:
                target_builtins_aliases.add(target.id)
            if aliases_builtins_mapping:
                target_builtins_mapping_aliases.add(target.id)
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
            record_attribute(aliases_before.get(target.value.id), target.attr, value)
        elif isinstance(target, ast.Subscript):
            owner = owner_name(target.value, mapping_aliases_before, aliases_before)
            member_name = _static_getattr_member_name(target.slice)
            if owner is not None and member_name is None:
                safe_members.difference_update({member for member in safe_members if member[0] == owner})
                deleted_members.difference_update({member for member in deleted_members if member[0] == owner})
            else:
                record_member(
                    owner,
                    member_name,
                    value,
                    conditional=mapping_expression_is_uncertain(target.value),
                )
        elif isinstance(target, ast.Starred):
            record_assignment_target(
                target.value,
                ast.Constant(value=None),
                aliases_before,
                mapping_aliases_before,
                target_builtins_aliases,
                target_builtins_mapping_aliases,
                value_builtins_aliases,
                value_builtins_mapping_aliases,
            )
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for target_item, value_item in zip(target.elts, value.elts, strict=True):
                    record_assignment_target(
                        target_item,
                        value_item,
                        aliases_before,
                        mapping_aliases_before,
                        target_builtins_aliases,
                        target_builtins_mapping_aliases,
                        value_builtins_aliases,
                        value_builtins_mapping_aliases,
                    )
            else:
                for target_item in target.elts:
                    record_assignment_target(
                        target_item,
                        ast.Constant(value=None),
                        aliases_before,
                        mapping_aliases_before,
                        target_builtins_aliases,
                        target_builtins_mapping_aliases,
                        value_builtins_aliases,
                        value_builtins_mapping_aliases,
                    )

    def invalidate_owner_state(owner: tuple[str, int]) -> None:
        safe_members.difference_update({member for member in safe_members if member[0] == owner})
        deleted_members.difference_update({member for member in deleted_members if member[0] == owner})

    def record_update(owner: tuple[str, int], call: ast.Call, *, conditional: bool = False) -> None:

        def record_item(key_node: ast.AST, value_node: ast.AST) -> None:
            record_member(
                owner,
                _static_getattr_member_name(key_node),
                value_node,
                conditional=conditional,
            )

        for argument in call.args:
            _replay_static_update_items(argument, record_item, lambda: invalidate_owner_state(owner))
        for keyword in call.keywords:
            if keyword.arg is not None:
                record_member(owner, keyword.arg, keyword.value, conditional=conditional)
            else:
                _replay_static_update_items(keyword.value, record_item, lambda: invalidate_owner_state(owner))

    def invalidate_cached_module_name(module_name: str | None) -> None:
        if module_name is None:
            cached_typed_identities.clear()
        elif module_name in {"webbrowser", "ctypes"}:
            cached_typed_identities.pop(module_name, None)

    def invalidate_sys_modules_assignment(
        target: ast.AST,
        active_sys_aliases: Collection[str],
        active_modules_aliases: Collection[str],
    ) -> None:
        if isinstance(target, ast.Subscript) and _is_sys_modules_mapping(
            target.value,
            active_sys_aliases,
            active_modules_aliases,
        ):
            invalidate_cached_module_name(_static_getattr_member_name(target.slice))

    def invalidate_sys_modules_update(
        call: ast.Call,
        active_sys_aliases: Collection[str],
        active_modules_aliases: Collection[str],
    ) -> bool:
        if not isinstance(call.func, ast.Attribute) or not _is_sys_modules_mapping(
            call.func.value,
            active_sys_aliases,
            active_modules_aliases,
        ):
            return False
        if call.func.attr in {"__setitem__", "setdefault"} and len(call.args) >= 2:
            module_name = _static_getattr_member_name(call.args[0])
            if call.func.attr == "__setitem__" or module_name not in cached_typed_identities:
                invalidate_cached_module_name(module_name)
            return True
        if call.func.attr not in {"update", "__ior__"}:
            return False
        found_static_item = False

        def invalidate_item(key_node: ast.AST, _value_node: ast.AST) -> None:
            nonlocal found_static_item
            found_static_item = True
            invalidate_cached_module_name(_static_getattr_member_name(key_node))

        def invalidate_all() -> None:
            cached_typed_identities.clear()

        for argument in call.args:
            _replay_static_update_items(argument, invalidate_item, invalidate_all)
        for keyword in call.keywords:
            if keyword.arg is not None:
                found_static_item = True
                invalidate_cached_module_name(keyword.arg)
            else:
                _replay_static_update_items(keyword.value, invalidate_item, invalidate_all)
        if not found_static_item and not call.args and not call.keywords:
            return True
        return True

    def record_typed_call(call: ast.Call, active_aliases: Mapping[str, tuple[str, int]]) -> None:
        if not isinstance(call.func, ast.Attribute) or not isinstance(call.func.value, ast.Name):
            return
        owner = active_aliases.get(call.func.value.id)
        if owner is None or _typed_member_high_risk_call(owner[0], call.func.attr) is None:
            return
        canonical_member = (owner[0], call.func.attr)
        if (owner, call.func.attr) in safe_members:
            safe_called_members.add(canonical_member)
        else:
            unsafe_called_members.add(canonical_member)

    def record_nested_typed_calls(
        call: ast.Call,
        active_aliases: Mapping[str, tuple[str, int]],
    ) -> None:
        payload = ast.Tuple(elts=[*call.args, *(keyword.value for keyword in call.keywords)])
        eager_generator_consumers = active_eager_generator_consumer_aliases()
        for nested_call in _deterministically_executed_expression_calls(
            payload,
            eager_generator_consumers=eager_generator_consumers,
        ):
            aliases_before_call = _name_aliases_before_call(
                payload,
                nested_call,
                active_aliases,
                eager_generator_consumers=eager_generator_consumers,
            )
            record_typed_call(nested_call, aliases_before_call)

    def record_builtins_helper_assignment(
        member_name: str | None,
        value: ast.AST,
        *,
        conditional: bool = False,
    ) -> None:
        nonlocal builtins_print_is_shadowed
        nonlocal dynamic_builtins_print_shadow_state
        if member_name is None:
            deleted_builtins_members.clear()
            definitely_deleted_builtins_members.clear()
            set_helper_shadowed("builtins_dict", True, conditional=conditional)
            if dynamic_builtins_print_shadow_state is None:
                builtins_print_is_shadowed = True
            else:
                dynamic_builtins_print_shadow_state = True
            set_helper_shadowed("builtins_setattr", True, conditional=conditional)
            set_helper_shadowed("builtins_vars", True, conditional=conditional)
            return
        if not conditional:
            deleted_builtins_members.discard(member_name)
        definitely_deleted_builtins_members.discard(member_name)
        value_reference = _simple_reference_name(value)
        if member_name == "print":
            print_is_shadowed = not is_safe_print_value(value)
            if dynamic_builtins_print_shadow_state is None:
                builtins_print_is_shadowed = (
                    builtins_print_is_shadowed or print_is_shadowed if conditional else print_is_shadowed
                )
            else:
                dynamic_builtins_print_shadow_state = (
                    dynamic_builtins_print_shadow_state or print_is_shadowed if conditional else print_is_shadowed
                )
        elif member_name == "setattr":
            set_helper_shadowed(
                "builtins_setattr",
                not active_setattr_reference(value_reference),
                conditional=conditional,
            )
        elif member_name == "vars":
            set_helper_shadowed(
                "builtins_vars",
                not active_vars_reference(value_reference),
                conditional=conditional,
            )
        elif member_name == "dict":
            set_helper_shadowed(
                "builtins_dict",
                not active_dict_reference(value_reference),
                conditional=conditional,
            )

    def record_builtins_helper_delete(member_name: str | None) -> None:
        if member_name is None:
            deleted_builtins_members.clear()
            definitely_deleted_builtins_members.clear()
            invalidate_builtins_mapping_helpers()
            return
        deleted_builtins_members.add(member_name)
        definitely_deleted_builtins_members.add(member_name)
        record_builtins_helper_assignment(member_name, ast.Constant(value=None))
        deleted_builtins_members.add(member_name)
        definitely_deleted_builtins_members.add(member_name)

    def record_builtins_setdefault(member_name: str | None, value: ast.AST) -> None:
        nonlocal builtins_print_is_shadowed, dynamic_builtins_print_shadow_state
        if member_name is None or member_name not in deleted_builtins_members:
            return
        if member_name in definitely_deleted_builtins_members:
            record_builtins_helper_assignment(member_name, value)
            return

        deleted_builtins_members.discard(member_name)
        definitely_deleted_builtins_members.discard(member_name)
        value_reference = _simple_reference_name(value)
        if member_name == "print":
            current_shadowed = (
                builtins_print_is_shadowed
                if dynamic_builtins_print_shadow_state is None
                else dynamic_builtins_print_shadow_state
            )
            joined_shadowed = current_shadowed or not is_safe_print_value(value)
            if dynamic_builtins_print_shadow_state is None:
                builtins_print_is_shadowed = joined_shadowed
            else:
                dynamic_builtins_print_shadow_state = joined_shadowed
        elif member_name == "setattr":
            set_helper_shadowed(
                "builtins_setattr",
                not active_setattr_reference(value_reference),
                conditional=True,
            )
        elif member_name == "vars":
            set_helper_shadowed(
                "builtins_vars",
                not active_vars_reference(value_reference),
                conditional=True,
            )
        elif member_name == "dict":
            set_helper_shadowed(
                "builtins_dict",
                not active_dict_reference(value_reference),
                conditional=True,
            )

    def record_builtins_update(call: ast.Call, *, conditional: bool = False) -> None:
        def record_item(key_node: ast.AST, value_node: ast.AST) -> None:
            record_builtins_helper_assignment(
                _static_getattr_member_name(key_node),
                value_node,
                conditional=conditional,
            )

        for argument in call.args:
            _replay_static_update_items(
                argument,
                record_item,
                lambda: invalidate_builtins_mapping_helpers(conditional=conditional),
            )
        for keyword in call.keywords:
            if keyword.arg is not None:
                record_builtins_helper_assignment(keyword.arg, keyword.value, conditional=conditional)
            else:
                _replay_static_update_items(
                    keyword.value,
                    record_item,
                    lambda: invalidate_builtins_mapping_helpers(conditional=conditional),
                )

    def invalidate_builtins_mapping_helpers(*, conditional: bool = False) -> None:
        record_builtins_helper_assignment("dict", ast.Constant(value=None), conditional=conditional)
        record_builtins_helper_assignment("print", ast.Constant(value=None), conditional=conditional)
        record_builtins_helper_assignment("setattr", ast.Constant(value=None), conditional=conditional)
        record_builtins_helper_assignment("vars", ast.Constant(value=None), conditional=conditional)

    def bind_mapping_alias(
        target: ast.AST,
        value: ast.AST,
        aliases_before: Mapping[str, tuple[str, int]] | None = None,
    ) -> None:
        if isinstance(target, ast.Name):
            owner = owner_name(value, aliases_before)
            mapping_aliases.pop(target.id, None)
            if owner is not None:
                mapping_aliases[target.id] = owner
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            for target_item, value_item in zip(target.elts, value.elts, strict=False):
                bind_mapping_alias(target_item, value_item, aliases_before)
        elif isinstance(target, ast.Starred):
            bind_mapping_alias(target.value, ast.Constant(value=None), aliases_before)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for target_item in target.elts:
                bind_mapping_alias(target_item, ast.Constant(value=None), aliases_before)

    def clear_local_mapping_alias(name: str) -> None:
        mapping_aliases.pop(name, None)
        builtins_mapping_aliases.discard(name)
        builtins_mapping_update_aliases.discard(name)
        builtins_mapping_setitem_aliases.discard(name)
        builtins_mapping_delete_aliases.discard(name)

    def bind_builtins_mapping_alias(name: str, value: ast.AST) -> None:
        kind: str | None = None
        if is_builtins_mapping(value):
            kind = "mapping"
        elif isinstance(value, ast.Attribute) and is_builtins_mapping(value.value):
            if value.attr in {"update", "__ior__"}:
                kind = "update"
            elif value.attr == "__setitem__":
                kind = "setitem"
            elif value.attr in {"pop", "__delitem__"}:
                kind = "delete"
        elif isinstance(value, ast.Name):
            if value.id in builtins_mapping_aliases:
                kind = "mapping"
            elif value.id in builtins_mapping_update_aliases:
                kind = "update"
            elif value.id in builtins_mapping_setitem_aliases:
                kind = "setitem"
            elif value.id in builtins_mapping_delete_aliases:
                kind = "delete"
        builtins_mapping_aliases.discard(name)
        builtins_mapping_update_aliases.discard(name)
        builtins_mapping_setitem_aliases.discard(name)
        builtins_mapping_delete_aliases.discard(name)
        if kind == "mapping":
            builtins_mapping_aliases.add(name)
        elif kind == "update":
            builtins_mapping_update_aliases.add(name)
        elif kind == "setitem":
            builtins_mapping_setitem_aliases.add(name)
        elif kind == "delete":
            builtins_mapping_delete_aliases.add(name)

    def bind_local_helper_alias(name: str, value: ast.AST) -> None:
        value_reference = _simple_reference_name(value)
        helper_bindings = (
            (vars_helper_aliases, active_vars_reference),
            (setattr_helper_aliases, active_setattr_reference),
            (dict_helper_aliases, active_dict_reference),
            (dict_update_aliases, active_dict_update_reference),
            (dict_setitem_aliases, active_dict_setitem_reference),
            (dict_setdefault_aliases, active_dict_setdefault_reference),
            (dict_delete_aliases, active_dict_delete_reference),
        )
        for aliases, is_active in helper_bindings:
            if is_active(value_reference):
                aliases.add(name)
            else:
                aliases.discard(name)

    def bind_safe_print_alias(target: ast.AST, value: ast.AST) -> None:
        if isinstance(target, ast.Name):
            is_safe_alias = is_safe_print_value(value)
            safe_print_aliases.discard(target.id)
            if is_safe_alias:
                safe_print_aliases.add(target.id)
        elif isinstance(target, ast.Starred):
            bind_safe_print_alias(target.value, ast.Constant(value=None))
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for target_item, value_item in zip(target.elts, value.elts, strict=True):
                    bind_safe_print_alias(target_item, value_item)
            else:
                for target_item in target.elts:
                    bind_safe_print_alias(target_item, ast.Constant(value=None))

    def clear_local_helper_alias(name: str) -> None:
        vars_helper_aliases.discard(name)
        setattr_helper_aliases.discard(name)
        dict_helper_aliases.discard(name)
        dict_update_aliases.discard(name)
        dict_setitem_aliases.discard(name)
        dict_setdefault_aliases.discard(name)
        dict_delete_aliases.discard(name)
        if dynamic_safe_print_aliases is None:
            safe_print_aliases.discard(name)
        else:
            dynamic_safe_print_aliases.discard(name)

    def bind_typed_alias(
        target: ast.AST,
        value: ast.AST,
        aliases_before: Mapping[str, tuple[str, int]] | None = None,
    ) -> None:
        current_aliases = typed_aliases if aliases_before is None else aliases_before
        if isinstance(target, ast.Name):
            identity = current_aliases.get(_simple_reference_name(value) or "")
            typed_aliases.pop(target.id, None)
            if identity is not None:
                typed_aliases[target.id] = identity
        elif isinstance(target, ast.Starred):
            bind_typed_alias(target.value, ast.Constant(value=None), current_aliases)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for target_item, value_item in zip(target.elts, value.elts, strict=True):
                    bind_typed_alias(target_item, value_item, current_aliases)
            else:
                for target_item in target.elts:
                    bind_typed_alias(target_item, ast.Constant(value=None), current_aliases)

    def typed_member_callable_value(
        value: ast.AST,
        member_aliases: Mapping[str, _TypedMemberCallableValue],
        module_aliases: Mapping[str, tuple[str, int]],
    ) -> _TypedMemberCallableValue:
        if isinstance(value, ast.Name):
            return member_aliases.get(value.id, frozenset())
        if isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name):
            owner = module_aliases.get(value.value.id)
            if owner is not None and _typed_member_high_risk_call(owner[0], value.attr) is not None:
                active_safe_members = safe_members if dynamic_safe_members is None else dynamic_safe_members
                return frozenset({(owner[0], value.attr, (owner, value.attr) in active_safe_members)})
        return frozenset()

    def merge_typed_member_callable_values(
        *values: _TypedMemberCallableValue,
    ) -> _TypedMemberCallableValue:
        merged: dict[tuple[str, str], bool] = {}
        for owner_name_value, member_name, is_safe in (item for value in values for item in value):
            member = (owner_name_value, member_name)
            merged[member] = merged.get(member, True) and is_safe
        return frozenset((*member, is_safe) for member, is_safe in merged.items())

    def bind_typed_member_callable_alias(
        target: ast.AST,
        value: ast.AST,
        member_aliases_before: Mapping[str, _TypedMemberCallableValue] | None = None,
        module_aliases_before: Mapping[str, tuple[str, int]] | None = None,
    ) -> None:
        current_member_aliases = (
            typed_member_callable_aliases if member_aliases_before is None else member_aliases_before
        )
        current_module_aliases = typed_aliases if module_aliases_before is None else module_aliases_before
        if isinstance(target, ast.Name):
            member = typed_member_callable_value(value, current_member_aliases, current_module_aliases)
            typed_member_callable_aliases.pop(target.id, None)
            if member:
                typed_member_callable_aliases[target.id] = member
        elif isinstance(target, ast.Starred):
            bind_typed_member_callable_alias(
                target.value,
                ast.Constant(value=None),
                current_member_aliases,
                current_module_aliases,
            )
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                for target_item, value_item in zip(target.elts, value.elts, strict=True):
                    bind_typed_member_callable_alias(
                        target_item,
                        value_item,
                        current_member_aliases,
                        current_module_aliases,
                    )
            else:
                for target_item in target.elts:
                    bind_typed_member_callable_alias(
                        target_item,
                        ast.Constant(value=None),
                        current_member_aliases,
                        current_module_aliases,
                    )

    def merge_uncertain_typed_member_callable_alias(
        target: ast.AST,
        value: ast.AST,
        *,
        safe_print_candidate: bool | None = None,
    ) -> None:
        nonlocal current_print_is_shadowed, dynamic_print_shadow_state
        candidate_is_safe_print = is_safe_print_value(value) if safe_print_candidate is None else safe_print_candidate
        if (
            isinstance(target, ast.Attribute)
            and isinstance(target.value, ast.Name)
            and target.value.id in active_print_builtins_aliases
        ):
            record_builtins_helper_assignment(target.attr, value)
            return
        if isinstance(target, ast.Subscript) and is_builtins_mapping(target.value):
            record_builtins_helper_assignment(_static_getattr_member_name(target.slice), value)
            return
        if isinstance(target, ast.Name):
            if class_scope_depth:
                return
            previous = typed_member_callable_aliases.get(target.id)
            candidate = typed_member_callable_value(value, typed_member_callable_aliases, typed_aliases)
            active_safe_print_aliases = (
                safe_print_aliases if dynamic_safe_print_aliases is None else dynamic_safe_print_aliases
            )
            previous_safe_print_alias = target.id in active_safe_print_aliases
            previous_print_is_safe = target.id == "print" and not current_print_is_shadowed
            preserves_builtins_alias = (
                target.id in active_print_builtins_aliases
                and isinstance(value, ast.Name)
                and value.id in active_print_builtins_aliases
            )
            preserves_eager_builtins_alias = (
                target.id in eager_builtins_aliases
                and isinstance(value, ast.Name)
                and value.id in eager_builtins_aliases
            )
            invalidate_rebound_target(target)
            if preserves_builtins_alias:
                active_print_builtins_aliases.add(target.id)
            if preserves_eager_builtins_alias:
                eager_builtins_aliases.add(target.id)
            if dynamic_safe_print_aliases is None:
                if previous_safe_print_alias and candidate_is_safe_print:
                    safe_print_aliases.add(target.id)
            elif candidate_is_safe_print:
                dynamic_safe_print_aliases.add(target.id)
            if target.id == "print":
                if dynamic_print_shadow_state is None:
                    current_print_is_shadowed = not (previous_print_is_safe and candidate_is_safe_print)
                else:
                    dynamic_print_shadow_state = not candidate_is_safe_print
            if previous is None:
                if candidate:
                    typed_member_callable_aliases[target.id] = candidate
                return
            if not candidate:
                typed_member_callable_aliases.pop(target.id, None)
                return
            typed_member_callable_aliases[target.id] = merge_typed_member_callable_values(previous, candidate)
        elif isinstance(target, ast.Starred):
            merge_uncertain_typed_member_callable_alias(
                target.value,
                ast.Constant(value=None),
                safe_print_candidate=False,
            )
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(target.elts) == len(value.elts):
                candidates = [is_safe_print_value(value_item) for value_item in value.elts]
                for target_item, value_item, candidate_is_safe in zip(
                    target.elts,
                    value.elts,
                    candidates,
                    strict=True,
                ):
                    merge_uncertain_typed_member_callable_alias(
                        target_item,
                        value_item,
                        safe_print_candidate=candidate_is_safe,
                    )
            else:
                for target_item in target.elts:
                    merge_uncertain_typed_member_callable_alias(
                        target_item,
                        ast.Constant(value=None),
                        safe_print_candidate=False,
                    )
        else:
            member_key: tuple[tuple[str, int], str] | None = None
            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
                owner = typed_aliases.get(target.value.id)
                if owner is not None:
                    member_key = (owner, target.attr)
            elif isinstance(target, ast.Subscript):
                owner = owner_name(target.value)
                member_name = _static_getattr_member_name(target.slice)
                if owner is not None and member_name is not None:
                    member_key = (owner, member_name)
            if dynamic_safe_members is not None and member_key is not None:
                if candidate_is_safe_print and member_key[0] not in class_mutated_owners:
                    dynamic_safe_members.add(member_key)
                elif not (
                    isinstance(value, ast.Attribute)
                    and value.attr == member_key[1]
                    and isinstance(value.value, ast.Name)
                    and typed_aliases.get(value.value.id) == member_key[0]
                ):
                    dynamic_safe_members.discard(member_key)
                return
            preserves_safe_member = member_key is not None and member_key in safe_members and candidate_is_safe_print
            invalidate_rebound_target(target)
            if preserves_safe_member and member_key is not None:
                safe_members.add(member_key)

    def record_setattr_shadow(target: ast.AST, value: ast.AST) -> None:
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            for target_item, value_item in zip(target.elts, value.elts, strict=False):
                record_setattr_shadow(target_item, value_item)
            return
        value_reference = _simple_reference_name(value)
        if isinstance(target, ast.Name) and target.id == "setattr":
            set_helper_shadowed("local_setattr", not active_setattr_reference(value_reference))
        elif (
            isinstance(target, ast.Attribute)
            and target.attr == "setattr"
            and isinstance(target.value, ast.Name)
            and target.value.id in active_print_builtins_aliases
        ):
            set_helper_shadowed("builtins_setattr", not active_setattr_reference(value_reference))

    def record_vars_shadow(target: ast.AST, value: ast.AST) -> None:
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            for target_item, value_item in zip(target.elts, value.elts, strict=False):
                record_vars_shadow(target_item, value_item)
            return
        value_reference = _simple_reference_name(value)
        if isinstance(target, ast.Name) and target.id == "vars":
            set_helper_shadowed("local_vars", not active_vars_reference(value_reference))
        elif (
            isinstance(target, ast.Attribute)
            and target.attr == "vars"
            and isinstance(target.value, ast.Name)
            and target.value.id in active_print_builtins_aliases
        ):
            set_helper_shadowed("builtins_vars", not active_vars_reference(value_reference))

    def record_dict_shadow(target: ast.AST, value: ast.AST) -> None:
        if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            for target_item, value_item in zip(target.elts, value.elts, strict=False):
                record_dict_shadow(target_item, value_item)
            return
        value_reference = _simple_reference_name(value)
        if isinstance(target, ast.Name) and target.id == "dict":
            set_helper_shadowed("local_dict", not active_dict_reference(value_reference))
        elif (
            isinstance(target, ast.Attribute)
            and target.attr == "dict"
            and isinstance(target.value, ast.Name)
            and target.value.id in active_print_builtins_aliases
        ):
            set_helper_shadowed("builtins_dict", not active_dict_reference(value_reference))

    def invalidate_rebound_target(target: ast.AST) -> None:
        nonlocal builtins_print_is_shadowed
        if isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                invalidate_rebound_target(element)
            return
        if isinstance(target, ast.Starred):
            invalidate_rebound_target(target.value)
            return
        if isinstance(target, ast.Name):
            if class_scope_depth:
                return
            typed_aliases.pop(target.id, None)
            typed_member_callable_aliases.pop(target.id, None)
            active_print_builtins_aliases.discard(target.id)
            eager_builtins_aliases.discard(target.id)
            clear_local_mapping_alias(target.id)
            clear_module_helper_target(target)
            reload_aliases.discard(target.id)
            clear_local_helper_alias(target.id)
            if target.id == "vars":
                set_helper_shadowed("local_vars", True)
            elif target.id == "setattr":
                set_helper_shadowed("local_setattr", True)
            elif target.id == "dict":
                set_helper_shadowed("local_dict", True)
        elif isinstance(target, ast.Attribute):
            if isinstance(target.value, ast.Name):
                owner = typed_aliases.get(target.value.id)
                if owner is not None:
                    safe_members.discard((owner, target.attr))
                if target.value.id in active_print_builtins_aliases:
                    if target.attr == "print":
                        builtins_print_is_shadowed = True
                    elif target.attr == "vars":
                        set_helper_shadowed("builtins_vars", True)
                    elif target.attr == "setattr":
                        set_helper_shadowed("builtins_setattr", True)
                    elif target.attr == "dict":
                        set_helper_shadowed("builtins_dict", True)
        elif isinstance(target, ast.Subscript):
            owner = owner_name(target.value)
            member_name = _static_getattr_member_name(target.slice)
            if owner is not None and member_name is not None:
                safe_members.discard((owner, member_name))

    def invalidate_match_pattern(pattern: ast.pattern) -> None:
        for node in ast.walk(pattern):
            if isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name is not None:
                invalidate_rebound_target(ast.Name(id=node.name, ctx=ast.Store()))
            elif isinstance(node, ast.MatchMapping) and node.rest is not None:
                invalidate_rebound_target(ast.Name(id=node.rest, ctx=ast.Store()))

    def invalidate_dynamic_bindings(statement: ast.stmt) -> None:
        class BindingVisitor(ast.NodeVisitor):
            def visit_If(self, node: ast.If) -> None:
                nonlocal current_print_is_shadowed, builtins_print_is_shadowed
                nonlocal dynamic_print_shadow_state, dynamic_builtins_print_shadow_state, dynamic_safe_members
                nonlocal dynamic_safe_print_aliases
                self.visit(node.test)
                parent_print_state = dynamic_print_shadow_state
                parent_builtins_print_state = dynamic_builtins_print_shadow_state
                parent_safe_members = dynamic_safe_members
                parent_safe_print_aliases = dynamic_safe_print_aliases
                base_print_state = current_print_is_shadowed if parent_print_state is None else parent_print_state
                base_builtins_print_state = (
                    builtins_print_is_shadowed if parent_builtins_print_state is None else parent_builtins_print_state
                )
                base_safe_members = set(safe_members if parent_safe_members is None else parent_safe_members)
                base_safe_print_aliases = set(
                    safe_print_aliases if parent_safe_print_aliases is None else parent_safe_print_aliases
                )
                base_lexical_scope = lexical_scope_snapshot()

                dynamic_print_shadow_state = base_print_state
                dynamic_builtins_print_shadow_state = base_builtins_print_state
                dynamic_safe_members = set(base_safe_members)
                dynamic_safe_print_aliases = set(base_safe_print_aliases)
                for child in node.body:
                    self.visit(child)
                body_print_state = dynamic_print_shadow_state
                body_builtins_print_state = dynamic_builtins_print_shadow_state
                body_safe_members = set(dynamic_safe_members)
                body_safe_print_aliases = set(dynamic_safe_print_aliases)
                body_lexical_scope = lexical_scope_snapshot()

                restore_lexical_scope(base_lexical_scope)
                dynamic_print_shadow_state = base_print_state
                dynamic_builtins_print_shadow_state = base_builtins_print_state
                dynamic_safe_members = set(base_safe_members)
                dynamic_safe_print_aliases = set(base_safe_print_aliases)
                for child in node.orelse:
                    self.visit(child)
                else_lexical_scope = lexical_scope_snapshot()
                merged_print_state = bool(body_print_state or dynamic_print_shadow_state)
                merged_builtins_print_state = bool(body_builtins_print_state or dynamic_builtins_print_shadow_state)
                merged_safe_members = body_safe_members.intersection(dynamic_safe_members)
                merged_safe_print_aliases = body_safe_print_aliases.intersection(dynamic_safe_print_aliases)
                restore_lexical_scope(merge_lexical_branch_scopes(body_lexical_scope, else_lexical_scope))

                if parent_print_state is None:
                    current_print_is_shadowed = merged_print_state
                    dynamic_print_shadow_state = None
                else:
                    dynamic_print_shadow_state = merged_print_state
                if parent_builtins_print_state is None:
                    builtins_print_is_shadowed = merged_builtins_print_state
                    dynamic_builtins_print_shadow_state = None
                else:
                    dynamic_builtins_print_shadow_state = merged_builtins_print_state
                if parent_safe_members is None:
                    safe_members.clear()
                    safe_members.update(merged_safe_members)
                    dynamic_safe_members = None
                else:
                    dynamic_safe_members = merged_safe_members
                if parent_safe_print_aliases is None:
                    safe_print_aliases.clear()
                    safe_print_aliases.update(merged_safe_print_aliases)
                    dynamic_safe_print_aliases = None
                else:
                    dynamic_safe_print_aliases = merged_safe_print_aliases

            def visit_Assign(self, node: ast.Assign) -> None:
                self.visit(node.value)
                for target in node.targets:
                    merge_uncertain_typed_member_callable_alias(target, node.value)

            def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
                self.visit(node.annotation)
                if node.value is not None:
                    self.visit(node.value)
                    merge_uncertain_typed_member_callable_alias(node.target, node.value)
                else:
                    invalidate_rebound_target(node.target)

            def visit_AugAssign(self, node: ast.AugAssign) -> None:
                self.visit(node.value)
                invalidate_rebound_target(node.target)

            def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
                self.visit(node.value)
                merge_uncertain_typed_member_callable_alias(node.target, node.value)

            def visit_Delete(self, node: ast.Delete) -> None:
                for target in node.targets:
                    if (
                        isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and target.value.id in active_print_builtins_aliases
                    ):
                        record_builtins_helper_delete(target.attr)
                    elif isinstance(target, ast.Subscript) and is_builtins_mapping(target.value):
                        record_builtins_helper_delete(_static_getattr_member_name(target.slice))
                    else:
                        invalidate_rebound_target(target)

            def visit_Import(self, node: ast.Import) -> None:
                for alias in node.names:
                    local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
                    invalidate_rebound_target(ast.Name(id=local_name, ctx=ast.Store()))

            def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
                for alias in node.names:
                    local_name = alias.asname or alias.name
                    previous = typed_member_callable_aliases.get(local_name)
                    candidate: _TypedMemberCallableValue | None = None
                    if (
                        node.module in {"webbrowser", "ctypes"}
                        and _typed_member_high_risk_call(node.module, alias.name) is not None
                    ):
                        identity = current_typed_identity(node.module)
                        active_safe_members = safe_members if dynamic_safe_members is None else dynamic_safe_members
                        candidate = frozenset(
                            {(node.module, alias.name, (identity, alias.name) in active_safe_members)}
                        )
                    invalidate_rebound_target(ast.Name(id=local_name, ctx=ast.Store()))
                    if previous is not None and candidate is not None:
                        typed_member_callable_aliases[local_name] = merge_typed_member_callable_values(
                            previous,
                            candidate,
                        )
                    elif previous is not None:
                        typed_member_callable_aliases[local_name] = previous
                    elif candidate is not None:
                        typed_member_callable_aliases[local_name] = candidate

            def visit_Call(self, node: ast.Call) -> None:
                self.generic_visit(node)
                reference = _simple_reference_name(node.func)
                if isinstance(node.func, ast.Name) and node.func.id in builtins_mapping_update_aliases:
                    record_builtins_update(node)
                elif (
                    isinstance(node.func, ast.Name)
                    and node.func.id in builtins_mapping_setitem_aliases
                    and len(node.args) >= 2
                ):
                    record_builtins_helper_assignment(_static_getattr_member_name(node.args[0]), node.args[1])
                elif isinstance(node.func, ast.Name) and node.func.id in builtins_mapping_delete_aliases and node.args:
                    record_builtins_helper_delete(_static_getattr_member_name(node.args[0]))
                elif active_dict_update_reference(reference) and node.args and is_builtins_mapping(node.args[0]):
                    record_builtins_update(
                        node,
                        conditional=uncertain_dict_mutator_reference(reference),
                    )
                elif (
                    active_dict_setitem_reference(reference)
                    and len(node.args) >= 3
                    and is_builtins_mapping(node.args[0])
                ):
                    record_builtins_helper_assignment(
                        _static_getattr_member_name(node.args[1]),
                        node.args[2],
                        conditional=uncertain_dict_mutator_reference(reference),
                    )
                elif (
                    active_dict_delete_reference(reference)
                    and len(node.args) >= 2
                    and is_builtins_mapping(node.args[0])
                ):
                    record_builtins_helper_delete(_static_getattr_member_name(node.args[1]))
                elif (
                    active_dict_setdefault_reference(reference)
                    and len(node.args) >= 3
                    and is_builtins_mapping(node.args[0])
                ):
                    record_builtins_setdefault(_static_getattr_member_name(node.args[1]), node.args[2])
                elif (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"update", "__ior__"}
                    and is_builtins_mapping(node.func.value)
                ):
                    record_builtins_update(node)
                elif (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "__setitem__"
                    and is_builtins_mapping(node.func.value)
                    and len(node.args) >= 2
                ):
                    record_builtins_helper_assignment(_static_getattr_member_name(node.args[0]), node.args[1])
                elif (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"pop", "__delitem__"}
                    and is_builtins_mapping(node.func.value)
                    and node.args
                ):
                    record_builtins_helper_delete(_static_getattr_member_name(node.args[0]))
                elif (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "setdefault"
                    and is_builtins_mapping(node.func.value)
                    and len(node.args) >= 2
                ):
                    record_builtins_setdefault(_static_getattr_member_name(node.args[0]), node.args[1])
                elif active_setattr_reference(reference) and len(node.args) >= 3 and is_builtins_object(node.args[0]):
                    record_builtins_helper_assignment(
                        _static_getattr_member_name(node.args[1]),
                        node.args[2],
                        conditional=uncertain_setattr_reference(reference),
                    )
                elif (
                    reference in {"delattr", "builtins.delattr", "__builtins__.delattr"}
                    and reference not in shadowed_delattr_references_by_statement.get(id(statement), set())
                    and len(node.args) >= 2
                    and is_builtins_object(node.args[0])
                ):
                    record_builtins_helper_delete(_static_getattr_member_name(node.args[1]))

            def visit_For(self, node: ast.For | ast.AsyncFor) -> None:
                self.visit(node.iter)
                if _static_late_iter_truth(node.iter) is not False:
                    invalidate_rebound_target(node.target)
                for child in [*node.body, *node.orelse]:
                    self.visit(child)

            visit_AsyncFor = visit_For

            def visit_With(self, node: ast.With | ast.AsyncWith) -> None:
                for item in node.items:
                    self.visit(item.context_expr)
                    if item.optional_vars is not None:
                        invalidate_rebound_target(item.optional_vars)
                for child in node.body:
                    self.visit(child)

            visit_AsyncWith = visit_With

            def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
                if node.type is not None:
                    self.visit(node.type)
                if node.name is not None:
                    invalidate_rebound_target(ast.Name(id=node.name, ctx=ast.Store()))
                for child in node.body:
                    self.visit(child)

            def visit_Match(self, node: ast.Match) -> None:
                self.visit(node.subject)
                for case in node.cases:
                    invalidate_match_pattern(case.pattern)
                    if case.guard is not None:
                        self.visit(case.guard)
                    for child in case.body:
                        self.visit(child)

            def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
                invalidate_rebound_target(ast.Name(id=node.name, ctx=ast.Store()))
                for decorator in node.decorator_list:
                    self.visit(decorator)
                for default in [*node.args.defaults, *node.args.kw_defaults]:
                    if default is not None:
                        self.visit(default)

            visit_AsyncFunctionDef = visit_FunctionDef

            def visit_ClassDef(self, node: ast.ClassDef) -> None:
                nonlocal class_scope_depth
                invalidate_rebound_target(ast.Name(id=node.name, ctx=ast.Store()))
                for expression in [*node.decorator_list, *node.bases]:
                    self.visit(expression)
                for keyword in node.keywords:
                    self.visit(keyword.value)
                class_scope_depth += 1
                try:
                    for child in node.body:
                        self.visit(child)
                finally:
                    class_scope_depth -= 1

            visit_Lambda = _visit_lambda_defaults

        BindingVisitor().visit(statement)

    def lexical_scope_snapshot() -> tuple[Any, ...]:
        return (
            dict(typed_aliases),
            set(builtins_aliases),
            set(active_print_builtins_aliases),
            set(vars_helper_aliases),
            set(setattr_helper_aliases),
            set(dict_helper_aliases),
            set(dict_update_aliases),
            set(dict_setitem_aliases),
            set(dict_setdefault_aliases),
            set(builtins_mapping_aliases),
            set(builtins_mapping_update_aliases),
            set(builtins_mapping_setitem_aliases),
            dict(mapping_aliases),
            dict(typed_member_callable_aliases),
            set(importlib_aliases),
            set(reload_aliases),
            set(sys_aliases),
            set(sys_modules_aliases),
            set(sys_modules_pop_aliases),
            set(sys_modules_clear_aliases),
            set(safe_print_aliases),
            local_setattr_shadowed,
            local_vars_shadowed,
            local_dict_shadowed,
            builtins_setattr_shadowed,
            builtins_vars_shadowed,
            builtins_dict_shadowed,
            set(deleted_builtins_members),
            set(dict_delete_aliases),
            set(builtins_mapping_delete_aliases),
            set(definitely_deleted_builtins_members),
            set(eager_builtins_aliases),
            set(uncertain_helper_shadows),
        )

    def restore_lexical_scope(snapshot: tuple[Any, ...]) -> None:
        nonlocal local_setattr_shadowed, local_vars_shadowed, local_dict_shadowed
        nonlocal builtins_setattr_shadowed, builtins_vars_shadowed, builtins_dict_shadowed
        sets = (
            builtins_aliases,
            active_print_builtins_aliases,
            vars_helper_aliases,
            setattr_helper_aliases,
            dict_helper_aliases,
            dict_update_aliases,
            dict_setitem_aliases,
            dict_setdefault_aliases,
            builtins_mapping_aliases,
            builtins_mapping_update_aliases,
            builtins_mapping_setitem_aliases,
            importlib_aliases,
            reload_aliases,
            sys_aliases,
            sys_modules_aliases,
            sys_modules_pop_aliases,
            sys_modules_clear_aliases,
            safe_print_aliases,
        )
        for mapping, saved in (
            (typed_aliases, snapshot[0]),
            (mapping_aliases, snapshot[12]),
            (typed_member_callable_aliases, snapshot[13]),
        ):
            mapping.clear()
            mapping.update(saved)
        for current, saved in zip(sets, (*snapshot[1:12], *snapshot[14:21]), strict=True):
            current.clear()
            current.update(saved)
        local_setattr_shadowed, local_vars_shadowed, local_dict_shadowed = snapshot[21:24]
        builtins_setattr_shadowed, builtins_vars_shadowed, builtins_dict_shadowed = snapshot[24:27]
        deleted_builtins_members.clear()
        deleted_builtins_members.update(snapshot[27])
        dict_delete_aliases.clear()
        dict_delete_aliases.update(snapshot[28])
        builtins_mapping_delete_aliases.clear()
        builtins_mapping_delete_aliases.update(snapshot[29])
        definitely_deleted_builtins_members.clear()
        definitely_deleted_builtins_members.update(snapshot[30])
        eager_builtins_aliases.clear()
        eager_builtins_aliases.update(snapshot[31])
        uncertain_helper_shadows.clear()
        uncertain_helper_shadows.update(snapshot[32])

    def merge_lexical_branch_scopes(body: tuple[Any, ...], otherwise: tuple[Any, ...]) -> tuple[Any, ...]:
        merged_typed_aliases = {name: value for name, value in body[0].items() if otherwise[0].get(name) == value}

        merged_mapping_aliases = {name: value for name, value in body[12].items() if otherwise[12].get(name) == value}
        merged_member_aliases: dict[str, _TypedMemberCallableValue] = {}
        for name in body[13].keys() | otherwise[13].keys():
            values = [scope[name] for scope in (body[13], otherwise[13]) if name in scope]
            merged_member_aliases[name] = merge_typed_member_callable_values(*values)

        union_set_indexes = {1, *range(3, 12), *range(14, 20), 27, 28, 29}
        intersection_set_indexes = {2, 20, 30, 31}
        merged: list[Any] = [None] * 33
        merged[0] = merged_typed_aliases
        merged[12] = merged_mapping_aliases
        merged[13] = merged_member_aliases
        for index in union_set_indexes:
            merged[index] = set(body[index]).union(otherwise[index])
        for index in intersection_set_indexes:
            merged[index] = set(body[index]).intersection(otherwise[index])
        helper_names = (
            "local_setattr",
            "local_vars",
            "local_dict",
            "builtins_setattr",
            "builtins_vars",
            "builtins_dict",
        )
        merged_uncertain_helpers: set[str] = set()
        for index, helper_name in zip(range(21, 27), helper_names, strict=True):
            merged[index] = bool(body[index] and otherwise[index])
            helper_is_possible = bool(
                body[index] or otherwise[index] or helper_name in body[32] or helper_name in otherwise[32]
            )
            if helper_is_possible and not merged[index]:
                merged_uncertain_helpers.add(helper_name)
        merged[32] = merged_uncertain_helpers
        return tuple(merged)

    executed_statement_ids = {id(statement) for statement in executed_statements}
    shadowed_print_statement_ids = _compact_snippet_shadowed_print_statement_ids(executed_statements)
    shadowed_delattr_references_by_statement = _compact_snippet_shadowed_delattr_references_by_statement(
        executed_statements
    )
    first_print_shadow_index = next(
        (index for index, statement in enumerate(executed_statements) if id(statement) in shadowed_print_statement_ids),
        len(executed_statements),
    )
    class_scope_stack: list[tuple[ast.ClassDef, tuple[Any, ...]]] = []
    for statement_index, statement in enumerate(executed_statements):
        statement_scope = class_scope_path(statement)
        common_scope_length = 0
        while (
            common_scope_length < len(class_scope_stack)
            and common_scope_length < len(statement_scope)
            and class_scope_stack[common_scope_length][0] is statement_scope[common_scope_length]
        ):
            common_scope_length += 1
        while len(class_scope_stack) > common_scope_length:
            _scope, snapshot = class_scope_stack.pop()
            restore_lexical_scope(snapshot)
        for scope in statement_scope[common_scope_length:]:
            class_scope_stack.append((scope, lexical_scope_snapshot()))
        typed_aliases_before = dict(typed_aliases)
        typed_member_callable_aliases_before = dict(typed_member_callable_aliases)
        mapping_aliases_before = dict(mapping_aliases)
        reload_aliases_before = frozenset(reload_aliases)
        importlib_aliases_before = frozenset(importlib_aliases)
        sys_aliases_before = frozenset(sys_aliases)
        sys_modules_aliases_before = frozenset(sys_modules_aliases)
        sys_modules_pop_aliases_before = frozenset(sys_modules_pop_aliases)
        sys_modules_clear_aliases_before = frozenset(sys_modules_clear_aliases)
        uncertain_if = isinstance(statement, ast.If) and not isinstance(statement.test, ast.Constant)
        uncertain_try = statement.__class__.__name__ == "TryStar" or (
            isinstance(statement, ast.Try)
            and not any(
                id(child) in executed_statement_ids
                for child in [
                    *statement.body,
                    *statement.orelse,
                    *(handler_statement for handler in statement.handlers for handler_statement in handler.body),
                ]
            )
        )
        if uncertain_if or uncertain_try:
            invalidate_dynamic_bindings(statement)
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
                clear_local_mapping_alias(local_name)
                typed_aliases.pop(local_name, None)
                typed_member_callable_aliases.pop(local_name, None)
                reload_aliases.discard(local_name)
                clear_local_helper_alias(local_name)
                clear_module_helper_target(ast.Name(id=local_name))
                if alias.name == "webbrowser":
                    typed_aliases[local_name] = current_typed_identity("webbrowser")
                elif alias.name == "ctypes":
                    typed_aliases[local_name] = current_typed_identity("ctypes")
                elif alias.name == "builtins":
                    builtins_aliases.add(local_name)
                elif alias.name == "importlib":
                    importlib_aliases.add(local_name)
                elif alias.name == "sys":
                    sys_aliases.add(local_name)
        elif isinstance(statement, ast.ImportFrom):
            for alias in statement.names:
                local_name = alias.asname or alias.name
                typed_aliases.pop(local_name, None)
                typed_member_callable_aliases.pop(local_name, None)
                clear_local_mapping_alias(local_name)
                clear_module_helper_target(ast.Name(id=local_name))
                reload_aliases.discard(local_name)
                clear_local_helper_alias(local_name)
                if (
                    statement.module in {"webbrowser", "ctypes"}
                    and _typed_member_high_risk_call(statement.module, alias.name) is not None
                ):
                    identity = current_typed_identity(statement.module)
                    typed_member_callable_aliases[local_name] = frozenset(
                        {(statement.module, alias.name, (identity, alias.name) in safe_members)}
                    )
                elif statement.module == "importlib" and alias.name == "reload":
                    reload_aliases.add(local_name)
                elif statement.module == "sys" and alias.name == "modules":
                    sys_modules_aliases.add(local_name)
        elif isinstance(statement, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            typed_aliases.pop(statement.name, None)
            typed_member_callable_aliases.pop(statement.name, None)
            clear_local_mapping_alias(statement.name)
            clear_module_helper_target(ast.Name(id=statement.name))
            reload_aliases.discard(statement.name)
            clear_local_helper_alias(statement.name)
        elif isinstance(statement, ast.Assign):
            target_builtins_aliases = set(active_print_builtins_aliases)
            target_builtins_mapping_aliases = set(builtins_mapping_aliases)
            value_builtins_aliases = frozenset(active_print_builtins_aliases)
            value_builtins_mapping_aliases = frozenset(builtins_mapping_aliases)
            for target in statement.targets:
                bind_typed_alias(target, statement.value, typed_aliases_before)
                bind_typed_member_callable_alias(
                    target,
                    statement.value,
                    typed_member_callable_aliases_before,
                    typed_aliases_before,
                )
                record_setattr_shadow(target, statement.value)
                record_vars_shadow(target, statement.value)
                record_dict_shadow(target, statement.value)
                record_assignment_target(
                    target,
                    statement.value,
                    typed_aliases_before,
                    mapping_aliases_before,
                    target_builtins_aliases,
                    target_builtins_mapping_aliases,
                    value_builtins_aliases,
                    value_builtins_mapping_aliases,
                )
                bind_safe_print_alias(target, statement.value)
                invalidate_sys_modules_assignment(target, sys_aliases_before, sys_modules_aliases_before)
                if isinstance(target, ast.Name):
                    bind_local_helper_alias(target.id, statement.value)
                    bind_builtins_mapping_alias(target.id, statement.value)
                bind_module_helper_target(
                    target,
                    statement.value,
                    sys_aliases_before,
                    sys_modules_aliases_before,
                    sys_modules_pop_aliases_before,
                    sys_modules_clear_aliases_before,
                    importlib_aliases_before,
                )
                bind_reload_target(target, statement.value, reload_aliases_before, importlib_aliases_before)
                bind_mapping_alias(target, statement.value, mapping_aliases_before)
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            bind_typed_alias(statement.target, statement.value, typed_aliases_before)
            bind_typed_member_callable_alias(
                statement.target,
                statement.value,
                typed_member_callable_aliases_before,
                typed_aliases_before,
            )
            record_setattr_shadow(statement.target, statement.value)
            record_vars_shadow(statement.target, statement.value)
            record_dict_shadow(statement.target, statement.value)
            record_assignment_target(
                statement.target,
                statement.value,
                typed_aliases_before,
                mapping_aliases_before,
            )
            bind_safe_print_alias(statement.target, statement.value)
            invalidate_sys_modules_assignment(
                statement.target,
                sys_aliases_before,
                sys_modules_aliases_before,
            )
            if isinstance(statement.target, ast.Name):
                bind_local_helper_alias(statement.target.id, statement.value)
                bind_builtins_mapping_alias(statement.target.id, statement.value)
            bind_module_helper_target(
                statement.target,
                statement.value,
                sys_aliases_before,
                sys_modules_aliases_before,
                sys_modules_pop_aliases_before,
                sys_modules_clear_aliases_before,
                importlib_aliases_before,
            )
            bind_reload_target(
                statement.target,
                statement.value,
                reload_aliases_before,
                importlib_aliases_before,
            )
            bind_mapping_alias(statement.target, statement.value)
        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id in active_print_builtins_aliases
                ):
                    record_builtins_helper_delete(target.attr)
                elif isinstance(target, ast.Subscript) and is_builtins_mapping(target.value):
                    record_builtins_helper_delete(_static_getattr_member_name(target.slice))
                elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
                    record_member_delete(typed_aliases.get(target.value.id), target.attr)
                elif isinstance(target, ast.Subscript):
                    record_member_delete(
                        owner_name(target.value),
                        _static_getattr_member_name(target.slice),
                    )
                for target_name in _assignment_target_names(target):
                    typed_aliases.pop(target_name, None)
                    typed_member_callable_aliases.pop(target_name, None)
                    clear_local_mapping_alias(target_name)
                    clear_module_helper_target(ast.Name(id=target_name))
                    reload_aliases.discard(target_name)
                    clear_local_helper_alias(target_name)
                if (
                    isinstance(target, ast.Subscript)
                    and (
                        (isinstance(target.value, ast.Name) and target.value.id in sys_modules_aliases)
                        or (
                            isinstance(target.value, ast.Attribute)
                            and target.value.attr == "modules"
                            and isinstance(target.value.value, ast.Name)
                            and target.value.value.id in sys_aliases
                        )
                    )
                    and (module_name := _static_getattr_member_name(target.slice)) in {"webbrowser", "ctypes"}
                ):
                    cached_typed_identities.pop(module_name, None)
        elif isinstance(statement, ast.AugAssign) and isinstance(statement.op, ast.BitOr):
            if _is_sys_modules_mapping(statement.target, sys_aliases_before, sys_modules_aliases_before):
                _replay_static_update_items(
                    statement.value,
                    lambda key, _value: invalidate_cached_module_name(_static_getattr_member_name(key)),
                    cached_typed_identities.clear,
                )
            elif is_builtins_mapping(statement.target):
                _replay_static_update_items(
                    statement.value,
                    lambda key, value: record_builtins_helper_assignment(_static_getattr_member_name(key), value),
                    invalidate_builtins_mapping_helpers,
                )
            elif (target_owner := owner_name(statement.target)) is not None:

                def invalidate_target_owner() -> None:
                    safe_members.difference_update({member for member in safe_members if member[0] == target_owner})
                    deleted_members.difference_update(
                        {member for member in deleted_members if member[0] == target_owner}
                    )

                _replay_static_update_items(
                    statement.value,
                    lambda key, value: record_member(target_owner, _static_getattr_member_name(key), value),
                    invalidate_target_owner,
                )
        elif isinstance(statement, (ast.For, ast.AsyncFor)):
            if _static_late_iter_truth(statement.iter) is not False:
                invalidate_rebound_target(statement.target)
        elif isinstance(statement, (ast.With, ast.AsyncWith)):
            for item in statement.items:
                if item.optional_vars is not None:
                    invalidate_rebound_target(item.optional_vars)
        elif isinstance(statement, ast.Match):
            for case in statement.cases:
                invalidate_match_pattern(case.pattern)
        for value in _deterministically_evaluated_statement_expressions(
            statement,
            evaluate_annotations=not deferred_annotations,
        ):
            expression_typed_aliases = (
                typed_aliases_before if isinstance(statement, (ast.Assign, ast.AnnAssign)) else typed_aliases
            )
            expression_typed_member_callable_aliases = (
                typed_member_callable_aliases_before
                if isinstance(statement, (ast.Assign, ast.AnnAssign))
                else typed_member_callable_aliases
            )
            expression_mapping_aliases = (
                mapping_aliases_before if isinstance(statement, (ast.Assign, ast.AnnAssign)) else mapping_aliases
            )
            eager_generator_consumers = expression_eager_generator_consumer_aliases(value)
            for node in _deterministically_executed_expression_calls(
                value,
                eager_generator_consumers=eager_generator_consumers,
            ):
                reference = _simple_reference_name(node.func)
                active_typed_aliases = _name_aliases_before_call(
                    value,
                    node,
                    expression_typed_aliases,
                    eager_generator_consumers=eager_generator_consumers,
                )
                active_typed_member_callable_aliases = _name_aliases_before_call(
                    value,
                    node,
                    expression_typed_member_callable_aliases,
                    eager_generator_consumers=eager_generator_consumers,
                )
                active_mapping_aliases = _name_aliases_before_call(
                    value,
                    node,
                    expression_mapping_aliases,
                    eager_generator_consumers=eager_generator_consumers,
                )
                (
                    active_sys_aliases,
                    active_sys_modules_aliases,
                    active_sys_modules_pop_aliases,
                    active_sys_modules_clear_aliases,
                    active_importlib_aliases,
                ) = _module_helper_aliases_before_call(
                    value,
                    node,
                    sys_aliases_before,
                    sys_modules_aliases_before,
                    sys_modules_pop_aliases_before,
                    sys_modules_clear_aliases_before,
                    importlib_aliases_before,
                    eager_generator_consumers=eager_generator_consumers,
                )
                active_reload_aliases = _reload_aliases_before_call(
                    value,
                    node,
                    reload_aliases_before,
                    set(active_importlib_aliases),
                    eager_generator_consumers=eager_generator_consumers,
                )
                record_typed_call(node, active_typed_aliases)
                if isinstance(node.func, ast.Name) and node.func.id in active_typed_member_callable_aliases:
                    for owner_name_value, imported_member_name, imported_safe in active_typed_member_callable_aliases[
                        node.func.id
                    ]:
                        if imported_safe:
                            safe_called_members.add((owner_name_value, imported_member_name))
                        else:
                            unsafe_called_members.add((owner_name_value, imported_member_name))
                if invalidate_sys_modules_update(node, active_sys_aliases, active_sys_modules_aliases):
                    continue
                if (
                    (reload_argument := _static_call_argument(node, 0, "module")) is not None
                    and isinstance(reload_argument, ast.Name)
                    and reload_argument.id in active_typed_aliases
                    and (
                        reference in active_reload_aliases
                        or (
                            reference is not None
                            and reference.endswith(".reload")
                            and reference.removesuffix(".reload") in active_importlib_aliases
                        )
                    )
                ):
                    reload_owner = active_typed_aliases[reload_argument.id]
                    safe_members.difference_update({member for member in safe_members if member[0] == reload_owner})
                evicted_owner = _static_sys_modules_eviction_name(
                    node,
                    set(active_sys_aliases),
                    set(active_sys_modules_aliases),
                    set(active_sys_modules_pop_aliases),
                    set(active_sys_modules_clear_aliases),
                )
                if evicted_owner == "*":
                    cached_typed_identities.clear()
                    continue
                if evicted_owner in {
                    "webbrowser",
                    "ctypes",
                }:
                    cached_typed_identities.pop(evicted_owner, None)
                    continue
                if isinstance(node.func, ast.Name) and node.func.id in builtins_mapping_update_aliases:
                    record_builtins_update(node)
                    continue
                if (
                    isinstance(node.func, ast.Name)
                    and node.func.id in builtins_mapping_setitem_aliases
                    and len(node.args) >= 2
                ):
                    record_builtins_helper_assignment(_static_getattr_member_name(node.args[0]), node.args[1])
                    continue
                if isinstance(node.func, ast.Name) and node.func.id in builtins_mapping_delete_aliases and node.args:
                    record_builtins_helper_delete(_static_getattr_member_name(node.args[0]))
                    continue
                if active_dict_update_reference(reference) and node.args and is_builtins_mapping(node.args[0]):
                    record_builtins_update(
                        node,
                        conditional=uncertain_dict_mutator_reference(reference),
                    )
                    continue
                if (
                    active_dict_setitem_reference(reference)
                    and len(node.args) >= 3
                    and is_builtins_mapping(node.args[0])
                ):
                    record_builtins_helper_assignment(
                        _static_getattr_member_name(node.args[1]),
                        node.args[2],
                        conditional=uncertain_dict_mutator_reference(reference),
                    )
                    continue
                if (
                    active_dict_delete_reference(reference)
                    and len(node.args) >= 2
                    and is_builtins_mapping(node.args[0])
                ):
                    record_builtins_helper_delete(_static_getattr_member_name(node.args[1]))
                    continue
                if (
                    active_dict_setdefault_reference(reference)
                    and len(node.args) >= 3
                    and is_builtins_mapping(node.args[0])
                ):
                    record_builtins_setdefault(_static_getattr_member_name(node.args[1]), node.args[2])
                    continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"update", "__ior__"}
                    and is_builtins_mapping(node.func.value)
                ):
                    record_builtins_update(node)
                    continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "__setitem__"
                    and is_builtins_mapping(node.func.value)
                    and len(node.args) >= 2
                ):
                    record_builtins_helper_assignment(_static_getattr_member_name(node.args[0]), node.args[1])
                    continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"pop", "__delitem__"}
                    and is_builtins_mapping(node.func.value)
                    and node.args
                ):
                    record_builtins_helper_delete(_static_getattr_member_name(node.args[0]))
                    continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "setdefault"
                    and is_builtins_mapping(node.func.value)
                    and len(node.args) >= 2
                ):
                    record_builtins_setdefault(_static_getattr_member_name(node.args[0]), node.args[1])
                    continue
                if active_setattr_reference(reference) and len(node.args) >= 3 and is_builtins_object(node.args[0]):
                    record_builtins_helper_assignment(
                        _static_getattr_member_name(node.args[1]),
                        node.args[2],
                        conditional=uncertain_setattr_reference(reference),
                    )
                    continue
                if (
                    reference in {"delattr", "builtins.delattr", "__builtins__.delattr"}
                    and reference not in shadowed_delattr_references_by_statement.get(id(statement), set())
                    and len(node.args) >= 2
                    and is_builtins_object(node.args[0])
                ):
                    record_builtins_helper_delete(_static_getattr_member_name(node.args[1]))
                    continue
                if (
                    active_setattr_reference(reference)
                    and len(node.args) >= 3
                    and isinstance(node.args[0], ast.Name)
                    and node.args[0].id in active_typed_aliases
                ):
                    record_attribute(
                        active_typed_aliases[node.args[0].id],
                        _static_getattr_member_name(node.args[1]),
                        node.args[2],
                        conditional=(
                            is_conditionally_evaluated_typed_call(node) or uncertain_setattr_reference(reference)
                        ),
                    )
                    continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "__setattr__"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in active_typed_aliases
                    and len(node.args) >= 2
                ):
                    record_attribute(
                        active_typed_aliases[node.func.value.id],
                        _static_getattr_member_name(node.args[0]),
                        node.args[1],
                        conditional=is_conditionally_evaluated_typed_call(node),
                    )
                    continue
                if (
                    reference in {"object.__setattr__", "builtins.object.__setattr__"}
                    and len(node.args) >= 3
                    and isinstance(node.args[0], ast.Name)
                    and node.args[0].id in active_typed_aliases
                ):
                    record_attribute(
                        active_typed_aliases[node.args[0].id],
                        _static_getattr_member_name(node.args[1]),
                        node.args[2],
                        conditional=is_conditionally_evaluated_typed_call(node),
                    )
                    continue
                if (
                    reference in {"delattr", "builtins.delattr", "__builtins__.delattr"}
                    and reference not in shadowed_delattr_references_by_statement.get(id(statement), set())
                    and len(node.args) >= 2
                    and isinstance(node.args[0], ast.Name)
                    and node.args[0].id in active_typed_aliases
                ):
                    record_member_delete_call(
                        active_typed_aliases[node.args[0].id],
                        _static_getattr_member_name(node.args[1]),
                        conditional=is_conditionally_evaluated_typed_call(node),
                    )
                    continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "__delattr__"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in active_typed_aliases
                    and node.args
                ):
                    record_member_delete_call(
                        active_typed_aliases[node.func.value.id],
                        _static_getattr_member_name(node.args[0]),
                        conditional=is_conditionally_evaluated_typed_call(node),
                    )
                    continue
                if (
                    reference in {"object.__delattr__", "builtins.object.__delattr__"}
                    and len(node.args) >= 2
                    and isinstance(node.args[0], ast.Name)
                    and node.args[0].id in active_typed_aliases
                ):
                    record_member_delete_call(
                        active_typed_aliases[node.args[0].id],
                        _static_getattr_member_name(node.args[1]),
                        conditional=is_conditionally_evaluated_typed_call(node),
                    )
                    continue
                if (
                    active_dict_update_reference(reference)
                    and node.args
                    and (
                        update_owner := owner_name(
                            node.args[0],
                            active_mapping_aliases,
                            active_typed_aliases,
                        )
                    )
                    is not None
                ):
                    record_nested_typed_calls(node, active_typed_aliases)
                    record_update(
                        update_owner,
                        node,
                        conditional=(
                            is_conditionally_evaluated_typed_call(node) or uncertain_dict_mutator_reference(reference)
                        ),
                    )
                    continue
                if active_dict_setitem_reference(reference) and len(node.args) >= 3:
                    if (
                        setitem_owner := owner_name(
                            node.args[0],
                            active_mapping_aliases,
                            active_typed_aliases,
                        )
                    ) is not None:
                        member_name = _static_getattr_member_name(node.args[1])
                        if member_name is None:
                            safe_members.difference_update(
                                {member for member in safe_members if member[0] == setitem_owner}
                            )
                            deleted_members.difference_update(
                                {member for member in deleted_members if member[0] == setitem_owner}
                            )
                        else:
                            record_member(
                                setitem_owner,
                                member_name,
                                node.args[2],
                                conditional=(
                                    is_conditionally_evaluated_typed_call(node)
                                    or uncertain_dict_mutator_reference(reference)
                                ),
                            )
                    continue
                if active_dict_setdefault_reference(reference) and len(node.args) >= 3:
                    record_member_setdefault(
                        owner_name(node.args[0], active_mapping_aliases, active_typed_aliases),
                        _static_getattr_member_name(node.args[1]),
                        node.args[2],
                        conditional=(
                            is_conditionally_evaluated_typed_call(node) or uncertain_dict_mutator_reference(reference)
                        ),
                    )
                    continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "clear"
                    and (
                        clear_owner := owner_name(
                            node.func.value,
                            active_mapping_aliases,
                            active_typed_aliases,
                        )
                    )
                    is not None
                ):
                    invalidate_owner_state(clear_owner)
                    continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"update", "__ior__"}
                    and (
                        update_owner := owner_name(
                            node.func.value,
                            active_mapping_aliases,
                            active_typed_aliases,
                        )
                    )
                    is not None
                ):
                    record_nested_typed_calls(node, active_typed_aliases)
                    record_update(
                        update_owner,
                        node,
                        conditional=is_conditionally_evaluated_typed_call(node),
                    )
                    continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "__setitem__"
                    and (
                        setitem_owner := owner_name(
                            node.func.value,
                            active_mapping_aliases,
                            active_typed_aliases,
                        )
                    )
                    is not None
                    and len(node.args) >= 2
                ):
                    member_name = _static_getattr_member_name(node.args[0])
                    if member_name is None:
                        safe_members.difference_update(
                            {member for member in safe_members if member[0] == setitem_owner}
                        )
                        deleted_members.difference_update(
                            {member for member in deleted_members if member[0] == setitem_owner}
                        )
                    else:
                        record_member(
                            setitem_owner,
                            member_name,
                            node.args[1],
                            conditional=is_conditionally_evaluated_typed_call(node),
                        )
                    continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "setdefault"
                    and (
                        setdefault_owner := owner_name(
                            node.func.value,
                            active_mapping_aliases,
                            active_typed_aliases,
                        )
                    )
                    is not None
                    and len(node.args) >= 2
                ):
                    record_member_setdefault(
                        setdefault_owner,
                        _static_getattr_member_name(node.args[0]),
                        node.args[1],
                        conditional=is_conditionally_evaluated_typed_call(node),
                    )
                    continue
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"pop", "__delitem__"}
                    and (
                        delete_owner := owner_name(
                            node.func.value,
                            active_mapping_aliases,
                            active_typed_aliases,
                        )
                    )
                    is not None
                    and node.args
                    and not is_conditionally_evaluated_typed_call(node)
                ):
                    record_member_delete(delete_owner, _static_getattr_member_name(node.args[0]))
                    continue
            for named_expression in _deterministic_named_expressions(
                value,
                eager_generator_consumers=eager_generator_consumers,
            ):
                target_name = named_expression.target.id
                canonical_module = expression_typed_aliases.get(_simple_reference_name(named_expression.value) or "")
                if canonical_module is None:
                    typed_aliases.pop(target_name, None)
                else:
                    typed_aliases[target_name] = canonical_module
                bind_typed_member_callable_alias(
                    named_expression.target,
                    named_expression.value,
                    expression_typed_member_callable_aliases,
                    expression_typed_aliases,
                )
                bind_safe_print_alias(named_expression.target, named_expression.value)
                aliases_active_builtins = (
                    isinstance(named_expression.value, ast.Name)
                    and named_expression.value.id in active_print_builtins_aliases
                )
                active_print_builtins_aliases.discard(target_name)
                if aliases_active_builtins:
                    active_print_builtins_aliases.add(target_name)
                record_setattr_shadow(named_expression.target, named_expression.value)
                record_vars_shadow(named_expression.target, named_expression.value)
                record_dict_shadow(named_expression.target, named_expression.value)
                bind_local_helper_alias(target_name, named_expression.value)
                bind_builtins_mapping_alias(target_name, named_expression.value)
                bind_mapping_alias(named_expression.target, named_expression.value, expression_mapping_aliases)
                bind_module_helper_target(
                    named_expression.target,
                    named_expression.value,
                    sys_aliases_before,
                    sys_modules_aliases_before,
                    sys_modules_pop_aliases_before,
                    sys_modules_clear_aliases_before,
                    importlib_aliases_before,
                )
                bind_reload_target(
                    named_expression.target,
                    named_expression.value,
                    reload_aliases_before,
                    importlib_aliases_before,
                )
        _update_compact_builtins_aliases(statement, active_print_builtins_aliases)
        _update_compact_builtins_aliases(statement, eager_builtins_aliases)
        print_shadow_transition = _compact_statement_print_shadow_transition(statement, active_print_builtins_aliases)
        if print_shadow_transition is not None:
            current_print_is_shadowed = print_shadow_transition
        elif statement_index == first_print_shadow_index:
            current_print_is_shadowed = True
    high_risk_calls = {
        high_risk_call
        for owner_name, member_name in unsafe_called_members
        if (high_risk_call := _typed_member_high_risk_call(owner_name, member_name)) is not None
    }
    suppressed_calls = {
        high_risk_call
        for owner_name, member_name in safe_called_members
        if (high_risk_call := _typed_member_high_risk_call(owner_name, member_name)) is not None
        if high_risk_call not in high_risk_calls
    }
    suppressed_calls.update(
        high_risk_call
        for owner, member_name in safe_members
        if (owner[0], member_name) not in unsafe_called_members
        if (high_risk_call := _typed_member_high_risk_call(owner[0], member_name)) is not None
    )
    return suppressed_calls, high_risk_calls


def _compact_snippet_inactive_restore_high_risk_calls(
    code_str: str,
    inherited_runpy_aliases: frozenset[str] = frozenset(),
) -> set[tuple[str, str]]:
    source = textwrap.dedent(code_str)
    try:
        tree = ast.parse(source)
    except (RecursionError, SyntaxError, ValueError):
        return set()
    builtins_aliases = {"builtins"}
    runpy_aliases = set(inherited_runpy_aliases)
    proven_runpy_aliases = set(inherited_runpy_aliases)
    canonical_dict_names = {"dict"}
    builtins_mapping_names: set[str] = set()
    builtins_mapping_update_names: set[str] = set()
    builtins_mapping_setitem_names: set[str] = set()
    runpy_mapping_names: set[str] = set()
    runpy_mapping_update_names: set[str] = set()
    runpy_mapping_setitem_names: set[str] = set()
    runpy_mapping_setdefault_names: set[str] = set()
    runpy_mapping_delete_names: set[str] = set()
    dict_descriptor_update_names: set[str] = set()
    dict_descriptor_setitem_names: set[str] = set()
    dict_descriptor_setdefault_names: set[str] = set()
    dict_descriptor_delete_names: set[str] = set()
    builtins_dict_descriptor_update_names: set[str] = set()
    builtins_dict_descriptor_setitem_names: set[str] = set()
    builtins_dict_descriptor_setdefault_names: set[str] = set()
    builtins_dict_descriptor_delete_names: set[str] = set()
    inactive_builtins_dict_descriptor_update_names: set[str] = set()
    inactive_builtins_dict_descriptor_setitem_names: set[str] = set()
    inactive_builtins_dict_descriptor_setdefault_names: set[str] = set()
    inactive_builtins_dict_descriptor_delete_names: set[str] = set()
    builtins_dict_shadowed = False
    local_dict_shadowed = False
    getattr_shadowed = False
    builtins_getattr_shadowed = False
    vars_shadowed = False
    builtins_vars_shadowed = False
    canonical_getattr_names = {"getattr", "builtins.getattr"}
    vars_helper_names = {"vars", "builtins.vars"}
    importlib_aliases: set[str] = set()
    reload_aliases: set[str] = set()
    sys_aliases: set[str] = set()
    sys_modules_names: set[str] = set()
    safe_runpy_members: set[str] = set()
    deleted_runpy_members: set[str] = set()
    dangerous_runpy_value_names: dict[str, str] = {}
    high_risk_calls: set[tuple[str, str]] = set()
    pending_direct_calls: set[str] = set()
    active_state_members_seen: set[str] = set()
    runpy_cache_evicted = False
    parents, executed_statement_ids = _compact_module_scope_context(tree)
    has_local_runpy_import = any(
        isinstance(statement, ast.Import) and any(alias.name == "runpy" for alias in statement.names)
        for statement in tree.body
    )
    source_called_members = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.attr in _RUNPY_PRIORITY_MEMBER_NAMES
    }
    scoped_binding_names: set[str] = set()

    def is_active_vars_reference(reference: str | None) -> bool:
        if reference not in vars_helper_names:
            return False
        if reference == "vars":
            return not vars_shadowed and not builtins_vars_shadowed
        if reference == "builtins.vars":
            return not builtins_vars_shadowed
        return True

    def is_active_getattr_reference(reference: str | None) -> bool:
        if reference not in canonical_getattr_names:
            return False
        if reference == "getattr":
            return not getattr_shadowed and not builtins_getattr_shadowed
        if reference == "builtins.getattr":
            return not builtins_getattr_shadowed
        return True

    def is_shadowed_getattr_helper(reference: str | None) -> bool:
        if reference is None:
            return False
        if reference == "getattr":
            return getattr_shadowed or builtins_getattr_shadowed
        if reference == "builtins.getattr":
            return builtins_getattr_shadowed
        if reference.endswith(".getattr") and reference.removesuffix(".getattr") in builtins_aliases:
            return builtins_getattr_shadowed
        return reference not in canonical_getattr_names

    def builtins_member_name(node: ast.AST) -> str | None:
        member_name = _static_getattr_member_name(node)
        return member_name if member_name in {"dict", "getattr", "vars"} else None

    def mapping_owner_name(node: ast.AST) -> str | None:
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "__dict__"
            and isinstance(node.value, ast.Name)
            and node.value.id in proven_runpy_aliases
        ):
            return node.value.id
        if (
            isinstance(node, ast.Call)
            and is_active_vars_reference(_simple_reference_name(node.func))
            and len(node.args) == 1
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id in proven_runpy_aliases
        ):
            return node.args[0].id
        return None

    def is_builtins_mapping(node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in builtins_mapping_names
        return (
            isinstance(node, ast.Attribute)
            and node.attr == "__dict__"
            and isinstance(node.value, ast.Name)
            and node.value.id in builtins_aliases
        ) or (
            isinstance(node, ast.Call)
            and is_active_vars_reference(_simple_reference_name(node.func))
            and len(node.args) == 1
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id in builtins_aliases
        )

    def is_runpy_mapping(node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in runpy_mapping_names
        return mapping_owner_name(node) is not None

    def is_sys_modules_mapping(node: ast.AST) -> bool:
        return _is_sys_modules_mapping(node, sys_aliases, sys_modules_names)

    def mark_runpy_cache_replaced(module_name: str | None) -> None:
        nonlocal runpy_cache_evicted
        if module_name in {"runpy", None}:
            runpy_cache_evicted = True

    def record_sys_modules_update(call: ast.Call) -> bool:
        nonlocal runpy_cache_evicted
        if not isinstance(call.func, ast.Attribute) or not is_sys_modules_mapping(call.func.value):
            return False
        if call.func.attr == "__setitem__" and len(call.args) >= 2:
            mark_runpy_cache_replaced(_static_getattr_member_name(call.args[0]))
            return True
        if call.func.attr not in {"update", "__ior__"}:
            return False

        def record_item(key_node: ast.AST, _value_node: ast.AST) -> None:
            mark_runpy_cache_replaced(_static_getattr_member_name(key_node))

        def invalidate_all() -> None:
            nonlocal runpy_cache_evicted
            runpy_cache_evicted = True

        for argument in call.args:
            _replay_static_update_items(argument, record_item, invalidate_all)
        for keyword in call.keywords:
            if keyword.arg is None:
                _replay_static_update_items(keyword.value, record_item, invalidate_all)
            else:
                mark_runpy_cache_replaced(keyword.arg)
        return True

    def record_builtins_member_value(member_name: str, value: ast.AST) -> None:
        nonlocal builtins_dict_shadowed, builtins_getattr_shadowed, builtins_vars_shadowed
        value_reference = _simple_reference_name(value)
        if member_name == "dict":
            builtins_dict_shadowed = value_reference not in canonical_dict_names
        elif member_name == "getattr":
            builtins_getattr_shadowed = not is_active_getattr_reference(value_reference)
        elif member_name == "vars":
            builtins_vars_shadowed = not is_active_vars_reference(value_reference)

    def apply_builtins_mapping_update(call: ast.Call) -> None:
        for argument in call.args:
            for key_node, value_node in _runpy_static_update_items(argument) or []:
                if (member_name := builtins_member_name(key_node)) is not None:
                    record_builtins_member_value(member_name, value_node)
        for keyword in call.keywords:
            if keyword.arg in {"dict", "getattr", "vars"}:
                record_builtins_member_value(keyword.arg, keyword.value)
            elif keyword.arg is None and isinstance(keyword.value, ast.Dict):
                for dict_key_node, dict_value_node in zip(keyword.value.keys, keyword.value.values, strict=True):
                    if dict_key_node is not None and (member_name := builtins_member_name(dict_key_node)) is not None:
                        record_builtins_member_value(member_name, dict_value_node)

    def record_runpy_member_value(member_name: str, value: ast.AST, *, inactive: bool) -> None:
        if member_name not in _RUNPY_PRIORITY_MEMBER_NAMES:
            return
        if inactive:
            if (
                isinstance(value, ast.Name)
                and value.id == "print"
                and member_name not in safe_runpy_members
                and member_name in source_called_members
            ):
                high_risk_calls.add((f"runpy.{member_name}", "S108"))
            return
        if isinstance(value, ast.Name) and value.id == "print":
            active_state_members_seen.add(member_name)
            safe_runpy_members.add(member_name)
        elif isinstance(value, ast.Name) and value.id in dangerous_runpy_value_names:
            active_state_members_seen.add(member_name)
            safe_runpy_members.discard(member_name)
        else:
            safe_runpy_members.discard(member_name)
        deleted_runpy_members.discard(member_name)

    def record_runpy_delete(member_name: str) -> None:
        if member_name not in _RUNPY_PRIORITY_MEMBER_NAMES:
            return
        safe_runpy_members.discard(member_name)
        deleted_runpy_members.add(member_name)
        active_state_members_seen.add(member_name)

    def record_runpy_setdefault(member_name: str, value: ast.AST, *, inactive: bool) -> None:
        if member_name in deleted_runpy_members:
            record_runpy_member_value(member_name, value, inactive=inactive)

    def record_runpy_update(
        call: ast.Call,
        *,
        inactive: bool,
        arguments: list[ast.expr] | None = None,
    ) -> None:
        def invalidate_unknown() -> None:
            if not inactive:
                safe_runpy_members.clear()
                deleted_runpy_members.clear()
                active_state_members_seen.update(_RUNPY_PRIORITY_MEMBER_NAMES)

        def record_item(key_node: ast.AST, value_node: ast.AST) -> None:
            member_name = _runpy_static_member_key(key_node)
            if member_name is not None:
                record_runpy_member_value(member_name, value_node, inactive=inactive)

        update_arguments = call.args if arguments is None else arguments
        for argument in update_arguments:
            _replay_static_update_items(argument, record_item, invalidate_unknown)
        for keyword in call.keywords:
            if keyword.arg is not None:
                record_runpy_member_value(keyword.arg, keyword.value, inactive=inactive)
            else:
                _replay_static_update_items(keyword.value, record_item, invalidate_unknown)

    def invalidate_runpy_mapping_update() -> None:
        safe_runpy_members.clear()
        deleted_runpy_members.clear()
        active_state_members_seen.update(_RUNPY_PRIORITY_MEMBER_NAMES)

    def clear_local_alias_state(name: str) -> None:
        builtins_aliases.discard(name)
        canonical_dict_names.discard(name)
        builtins_mapping_names.discard(name)
        builtins_mapping_update_names.discard(name)
        builtins_mapping_setitem_names.discard(name)
        runpy_mapping_names.discard(name)
        runpy_mapping_update_names.discard(name)
        runpy_mapping_setitem_names.discard(name)
        runpy_mapping_setdefault_names.discard(name)
        runpy_mapping_delete_names.discard(name)
        dict_descriptor_update_names.discard(name)
        dict_descriptor_setitem_names.discard(name)
        dict_descriptor_setdefault_names.discard(name)
        dict_descriptor_delete_names.discard(name)
        builtins_dict_descriptor_update_names.discard(name)
        builtins_dict_descriptor_setitem_names.discard(name)
        builtins_dict_descriptor_setdefault_names.discard(name)
        builtins_dict_descriptor_delete_names.discard(name)
        inactive_builtins_dict_descriptor_update_names.discard(name)
        inactive_builtins_dict_descriptor_setitem_names.discard(name)
        inactive_builtins_dict_descriptor_setdefault_names.discard(name)
        inactive_builtins_dict_descriptor_delete_names.discard(name)
        canonical_getattr_names.discard(name)
        vars_helper_names.discard(name)
        importlib_aliases.discard(name)
        reload_aliases.discard(name)
        sys_aliases.discard(name)
        sys_modules_names.discard(name)
        dangerous_runpy_value_names.pop(name, None)

    def dangerous_runpy_member(value: ast.AST) -> str | None:
        if (
            isinstance(value, ast.Attribute)
            and isinstance(value.value, ast.Name)
            and value.value.id in runpy_aliases
            and value.attr in _RUNPY_PRIORITY_MEMBER_NAMES
            and value.attr not in safe_runpy_members
        ):
            return value.attr
        if isinstance(value, ast.Name):
            return dangerous_runpy_value_names.get(value.id)
        return None

    def bind_dangerous_runpy_target(target: ast.AST, value: ast.AST) -> None:
        if isinstance(target, ast.Name):
            if (member_name := dangerous_runpy_member(value)) is None:
                dangerous_runpy_value_names.pop(target.id, None)
            else:
                dangerous_runpy_value_names[target.id] = member_name
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
            for target_item, value_item in zip(target.elts, value.elts, strict=False):
                bind_dangerous_runpy_target(target_item, value_item)
        else:
            for target_name in _assignment_target_names(target):
                dangerous_runpy_value_names.pop(target_name, None)

    for statement in _deterministically_executed_statements(tree.body):
        is_module_scope = _is_compact_module_scope_node(statement, parents, executed_statement_ids)
        if is_module_scope and scoped_binding_names:
            for name in scoped_binding_names:
                clear_local_alias_state(name)
                runpy_aliases.discard(name)
                proven_runpy_aliases.discard(name)
            scoped_binding_names.clear()
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
                if not is_module_scope:
                    scoped_binding_names.add(local_name)
                clear_local_alias_state(local_name)
                if alias.name == "builtins":
                    builtins_aliases.add(local_name)
                elif alias.name == "sys":
                    sys_aliases.add(local_name)
                elif alias.name == "runpy" and runpy_cache_evicted:
                    safe_runpy_members.clear()
                    deleted_runpy_members.clear()
                    active_state_members_seen.update(_RUNPY_PRIORITY_MEMBER_NAMES)
                    runpy_cache_evicted = False
                if alias.name == "runpy":
                    runpy_aliases.add(local_name)
                    proven_runpy_aliases.add(local_name)
                elif alias.name == "importlib":
                    importlib_aliases.add(local_name)
        elif isinstance(statement, ast.ImportFrom):
            for alias in statement.names:
                local_name = alias.asname or alias.name
                clear_local_alias_state(local_name)
                if statement.module == "importlib" and alias.name == "reload":
                    reload_aliases.add(local_name)
                elif statement.module == "sys" and alias.name == "modules":
                    sys_modules_names.add(local_name)
        elif isinstance(statement, ast.Assign):
            for target in statement.targets:
                bind_dangerous_runpy_target(target, statement.value)
                value_reference = _simple_reference_name(statement.value)
                if isinstance(target, ast.Name):
                    if not is_module_scope:
                        scoped_binding_names.add(target.id)
                    source_dangerous_member = (
                        dangerous_runpy_value_names.get(statement.value.id)
                        if isinstance(statement.value, ast.Name)
                        else None
                    )
                    if not (isinstance(statement.value, ast.Name) and statement.value.id == target.id):
                        clear_local_alias_state(target.id)
                    if isinstance(statement.value, ast.Name) and statement.value.id in sys_aliases:
                        sys_aliases.add(target.id)
                    elif is_sys_modules_mapping(statement.value):
                        sys_modules_names.add(target.id)
                    if value_reference in reload_aliases or (
                        value_reference is not None
                        and value_reference.endswith(".reload")
                        and value_reference.removesuffix(".reload") in importlib_aliases
                    ):
                        reload_aliases.add(target.id)
                    if (
                        isinstance(statement.value, ast.Attribute)
                        and isinstance(statement.value.value, ast.Name)
                        and statement.value.value.id in runpy_aliases
                        and statement.value.attr in _RUNPY_PRIORITY_MEMBER_NAMES
                        and statement.value.attr not in safe_runpy_members
                    ):
                        dangerous_runpy_value_names[target.id] = statement.value.attr
                    elif source_dangerous_member is not None:
                        dangerous_runpy_value_names[target.id] = source_dangerous_member
                    else:
                        dangerous_runpy_value_names.pop(target.id, None)
                if isinstance(target, ast.Subscript) and is_sys_modules_mapping(target.value):
                    mark_runpy_cache_replaced(_static_getattr_member_name(target.slice))
                if (
                    isinstance(target, ast.Name)
                    and value_reference is not None
                    and (
                        (
                            value_reference.endswith(".dict")
                            and value_reference.removesuffix(".dict") in builtins_aliases
                        )
                        or (value_reference in canonical_dict_names and not local_dict_shadowed)
                    )
                    and not builtins_dict_shadowed
                ):
                    canonical_dict_names.add(target.id)
                elif isinstance(target, ast.Name) and is_builtins_mapping(statement.value):
                    builtins_mapping_names.add(target.id)
                elif (
                    isinstance(target, ast.Name)
                    and isinstance(statement.value, ast.Attribute)
                    and statement.value.attr in {"update", "__setitem__"}
                    and is_builtins_mapping(statement.value.value)
                ):
                    if statement.value.attr == "update":
                        builtins_mapping_update_names.add(target.id)
                    else:
                        builtins_mapping_setitem_names.add(target.id)
                elif isinstance(target, ast.Name) and is_runpy_mapping(statement.value):
                    runpy_mapping_names.add(target.id)
                elif isinstance(target, ast.Name) and isinstance(statement.value, ast.Name):
                    if statement.value.id in builtins_aliases:
                        builtins_aliases.add(target.id)
                    elif statement.value.id in builtins_mapping_names:
                        builtins_mapping_names.add(target.id)
                    elif statement.value.id in builtins_mapping_update_names:
                        builtins_mapping_update_names.add(target.id)
                    elif statement.value.id in builtins_mapping_setitem_names:
                        builtins_mapping_setitem_names.add(target.id)
                    elif statement.value.id in runpy_mapping_names:
                        runpy_mapping_names.add(target.id)
                    elif statement.value.id in runpy_mapping_update_names:
                        runpy_mapping_update_names.add(target.id)
                    elif statement.value.id in runpy_mapping_setitem_names:
                        runpy_mapping_setitem_names.add(target.id)
                    elif statement.value.id in runpy_mapping_setdefault_names:
                        runpy_mapping_setdefault_names.add(target.id)
                    elif statement.value.id in runpy_mapping_delete_names:
                        runpy_mapping_delete_names.add(target.id)
                    elif statement.value.id in dict_descriptor_update_names:
                        dict_descriptor_update_names.add(target.id)
                    elif statement.value.id in dict_descriptor_setitem_names:
                        dict_descriptor_setitem_names.add(target.id)
                    elif statement.value.id in dict_descriptor_setdefault_names:
                        dict_descriptor_setdefault_names.add(target.id)
                    elif statement.value.id in dict_descriptor_delete_names:
                        dict_descriptor_delete_names.add(target.id)
                    elif statement.value.id in builtins_dict_descriptor_update_names:
                        builtins_dict_descriptor_update_names.add(target.id)
                    elif statement.value.id in builtins_dict_descriptor_setitem_names:
                        builtins_dict_descriptor_setitem_names.add(target.id)
                    elif statement.value.id in builtins_dict_descriptor_setdefault_names:
                        builtins_dict_descriptor_setdefault_names.add(target.id)
                    elif statement.value.id in builtins_dict_descriptor_delete_names:
                        builtins_dict_descriptor_delete_names.add(target.id)
                    elif statement.value.id in inactive_builtins_dict_descriptor_update_names:
                        inactive_builtins_dict_descriptor_update_names.add(target.id)
                    elif statement.value.id in inactive_builtins_dict_descriptor_setitem_names:
                        inactive_builtins_dict_descriptor_setitem_names.add(target.id)
                    elif statement.value.id in inactive_builtins_dict_descriptor_setdefault_names:
                        inactive_builtins_dict_descriptor_setdefault_names.add(target.id)
                    elif statement.value.id in inactive_builtins_dict_descriptor_delete_names:
                        inactive_builtins_dict_descriptor_delete_names.add(target.id)
                    elif target.id == "dict":
                        local_dict_shadowed = statement.value.id not in canonical_dict_names
                    elif target.id == "getattr":
                        getattr_shadowed = not is_active_getattr_reference(statement.value.id)
                        if not getattr_shadowed:
                            canonical_getattr_names.add(target.id)
                    elif target.id == "vars":
                        vars_shadowed = not is_active_vars_reference(statement.value.id)
                        if vars_shadowed:
                            vars_helper_names.discard("vars")
                        else:
                            vars_helper_names.add(target.id)
                elif (
                    isinstance(target, ast.Name)
                    and value_reference is not None
                    and is_active_getattr_reference(value_reference)
                ):
                    canonical_getattr_names.add(target.id)
                    if target.id == "getattr":
                        getattr_shadowed = False
                elif (
                    isinstance(target, ast.Name)
                    and isinstance(statement.value, ast.Attribute)
                    and statement.value.attr in {"update", "__setitem__", "setdefault", "pop", "__delitem__"}
                    and is_runpy_mapping(statement.value.value)
                ):
                    if statement.value.attr == "update":
                        runpy_mapping_update_names.add(target.id)
                    elif statement.value.attr == "__setitem__":
                        runpy_mapping_setitem_names.add(target.id)
                    elif statement.value.attr == "setdefault":
                        runpy_mapping_setdefault_names.add(target.id)
                    else:
                        runpy_mapping_delete_names.add(target.id)
                elif (
                    isinstance(target, ast.Name)
                    and isinstance(statement.value, ast.Attribute)
                    and statement.value.attr in {"update", "__setitem__", "setdefault", "pop", "__delitem__"}
                    and isinstance(statement.value.value, ast.Name)
                    and statement.value.value.id == "dict"
                ):
                    if statement.value.attr == "update":
                        dict_descriptor_update_names.add(target.id)
                    elif statement.value.attr == "__setitem__":
                        dict_descriptor_setitem_names.add(target.id)
                    elif statement.value.attr == "setdefault":
                        dict_descriptor_setdefault_names.add(target.id)
                    else:
                        dict_descriptor_delete_names.add(target.id)
                elif (
                    isinstance(target, ast.Name)
                    and isinstance(statement.value, ast.Attribute)
                    and statement.value.attr in {"update", "__setitem__", "setdefault", "pop", "__delitem__"}
                    and isinstance(statement.value.value, ast.Attribute)
                    and statement.value.value.attr == "dict"
                    and isinstance(statement.value.value.value, ast.Name)
                    and statement.value.value.value.id in builtins_aliases
                ):
                    if statement.value.attr == "update":
                        builtins_dict_descriptor_update_names.add(target.id)
                    elif statement.value.attr == "__setitem__":
                        builtins_dict_descriptor_setitem_names.add(target.id)
                    elif statement.value.attr == "setdefault":
                        builtins_dict_descriptor_setdefault_names.add(target.id)
                    else:
                        builtins_dict_descriptor_delete_names.add(target.id)
                elif (
                    isinstance(target, ast.Name)
                    and isinstance(statement.value, ast.Attribute)
                    and statement.value.attr in {"update", "__setitem__", "setdefault", "pop", "__delitem__"}
                    and isinstance(statement.value.value, ast.Call)
                    and len(statement.value.value.args) >= 2
                    and isinstance(statement.value.value.args[0], ast.Name)
                    and statement.value.value.args[0].id in builtins_aliases
                    and _static_getattr_member_name(statement.value.value.args[1]) == "dict"
                ):
                    helper_shadowed = is_shadowed_getattr_helper(_simple_reference_name(statement.value.value.func))
                    if builtins_dict_shadowed or helper_shadowed:
                        if statement.value.attr == "update":
                            inactive_builtins_dict_descriptor_update_names.add(target.id)
                        elif statement.value.attr == "__setitem__":
                            inactive_builtins_dict_descriptor_setitem_names.add(target.id)
                        elif statement.value.attr == "setdefault":
                            inactive_builtins_dict_descriptor_setdefault_names.add(target.id)
                        else:
                            inactive_builtins_dict_descriptor_delete_names.add(target.id)
                    elif statement.value.attr == "update":
                        builtins_dict_descriptor_update_names.add(target.id)
                    elif statement.value.attr == "__setitem__":
                        builtins_dict_descriptor_setitem_names.add(target.id)
                    elif statement.value.attr == "setdefault":
                        builtins_dict_descriptor_setdefault_names.add(target.id)
                    else:
                        builtins_dict_descriptor_delete_names.add(target.id)
                elif (
                    isinstance(target, ast.Name)
                    and value_reference in vars_helper_names
                    and (value_reference != "vars" or not vars_shadowed)
                ):
                    vars_helper_names.add(target.id)
                elif (
                    isinstance(target, ast.Name)
                    and isinstance(statement.value, ast.Attribute)
                    and isinstance(statement.value.value, ast.Name)
                    and statement.value.value.id in runpy_aliases
                    and statement.value.attr in _RUNPY_PRIORITY_MEMBER_NAMES
                ):
                    if statement.value.attr not in safe_runpy_members:
                        dangerous_runpy_value_names[target.id] = statement.value.attr
                elif (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id in runpy_aliases
                    and target.attr in _RUNPY_PRIORITY_MEMBER_NAMES
                ):
                    active_state_members_seen.add(target.attr)
                    if target.value.id in proven_runpy_aliases:
                        record_runpy_member_value(target.attr, statement.value, inactive=False)
                elif isinstance(target, ast.Subscript) and is_runpy_mapping(target.value):
                    member_name = _runpy_static_member_key(target.slice)
                    if member_name is None:
                        invalidate_runpy_mapping_update()
                    else:
                        record_runpy_member_value(member_name, statement.value, inactive=False)
                elif (
                    isinstance(target, ast.Attribute)
                    and target.attr == "dict"
                    and isinstance(target.value, ast.Name)
                    and target.value.id in builtins_aliases
                ) or (
                    isinstance(target, ast.Subscript)
                    and is_builtins_mapping(target.value)
                    and _static_getattr_member_name(target.slice) == "dict"
                ):
                    builtins_dict_shadowed = value_reference not in canonical_dict_names
                elif (
                    isinstance(target, ast.Attribute)
                    and target.attr == "vars"
                    and isinstance(target.value, ast.Name)
                    and target.value.id in builtins_aliases
                ) or (
                    isinstance(target, ast.Subscript)
                    and is_builtins_mapping(target.value)
                    and _static_getattr_member_name(target.slice) == "vars"
                ):
                    record_builtins_member_value("vars", statement.value)
                elif isinstance(target, ast.Name) and target.id == "vars":
                    vars_shadowed = not is_active_vars_reference(value_reference)
                    if vars_shadowed:
                        vars_helper_names.discard("vars")
                    else:
                        vars_helper_names.add(target.id)
                elif isinstance(target, ast.Name) and target.id == "getattr":
                    getattr_shadowed = not is_active_getattr_reference(value_reference)
                    if not getattr_shadowed:
                        canonical_getattr_names.add(target.id)
                elif (
                    isinstance(target, ast.Attribute)
                    and target.attr == "getattr"
                    and isinstance(target.value, ast.Name)
                    and target.value.id in builtins_aliases
                ) or (
                    isinstance(target, ast.Subscript)
                    and is_builtins_mapping(target.value)
                    and _static_getattr_member_name(target.slice) == "getattr"
                ):
                    record_builtins_member_value("getattr", statement.value)
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            bind_dangerous_runpy_target(statement.target, statement.value)
            if isinstance(statement.target, ast.Name):
                sys_aliases.discard(statement.target.id)
                sys_modules_names.discard(statement.target.id)
                if isinstance(statement.value, ast.Name) and statement.value.id in sys_aliases:
                    sys_aliases.add(statement.target.id)
                elif is_sys_modules_mapping(statement.value):
                    sys_modules_names.add(statement.target.id)
            elif isinstance(statement.target, ast.Subscript) and is_sys_modules_mapping(statement.target.value):
                mark_runpy_cache_replaced(_static_getattr_member_name(statement.target.slice))
        elif isinstance(statement, ast.AugAssign) and isinstance(statement.op, ast.BitOr):
            if is_sys_modules_mapping(statement.target):
                _replay_static_update_items(
                    statement.value,
                    lambda key, _value: mark_runpy_cache_replaced(_static_getattr_member_name(key)),
                    lambda: mark_runpy_cache_replaced("runpy"),
                )
            elif is_builtins_mapping(statement.target):
                for key_node, value_node in _runpy_static_update_items(statement.value) or []:
                    if (member_name := builtins_member_name(key_node)) is not None:
                        record_builtins_member_value(member_name, value_node)
            elif is_runpy_mapping(statement.target):
                _replay_static_update_items(
                    statement.value,
                    lambda key, value: record_runpy_member_value(
                        _runpy_static_member_key(key) or "", value, inactive=False
                    ),
                    invalidate_runpy_mapping_update,
                )
        elif isinstance(statement, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            clear_local_alias_state(statement.name)
        elif isinstance(statement, ast.Delete):
            for target in statement.targets:
                for target_name in _assignment_target_names(target):
                    clear_local_alias_state(target_name)
                if isinstance(target, ast.Name):
                    if target.id == "vars":
                        vars_shadowed = False
                        vars_helper_names.add("vars")
                    elif target.id == "getattr":
                        getattr_shadowed = False
                        canonical_getattr_names.add("getattr")
                    elif target.id == "dict":
                        local_dict_shadowed = False
                        canonical_dict_names.add("dict")
                elif (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id in proven_runpy_aliases
                    and target.attr in _RUNPY_PRIORITY_MEMBER_NAMES
                ):
                    record_runpy_delete(target.attr)
                elif (
                    isinstance(target, ast.Subscript)
                    and is_sys_modules_mapping(target.value)
                    and _static_getattr_member_name(target.slice) == "runpy"
                ):
                    runpy_cache_evicted = True
                elif (
                    isinstance(target, ast.Subscript)
                    and is_runpy_mapping(target.value)
                    and (member_name := _runpy_static_member_key(target.slice)) is not None
                ):
                    record_runpy_delete(member_name)
        if isinstance(statement, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            dangerous_runpy_value_names.pop(statement.name, None)
        if isinstance(statement, (ast.If, ast.Try, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            _update_compact_runpy_aliases(statement, runpy_aliases)
            _update_compact_runpy_aliases(statement, proven_runpy_aliases, for_suppression=True)
            continue
        for node in ast.walk(statement):
            if not isinstance(node, ast.Call):
                continue
            conditionally_evaluated = _is_conditionally_evaluated_expression(node, parents)
            active_runpy_aliases = _name_aliases_before_call(
                statement,
                node,
                {alias_name: alias_name for alias_name in runpy_aliases},
            )
            if isinstance(node.func, ast.Name) and node.func.id in dangerous_runpy_value_names:
                member_name = dangerous_runpy_value_names[node.func.id]
                high_risk_calls.add((f"runpy.{member_name}", "S108"))
                continue
            reference = _simple_reference_name(node.func)
            if record_sys_modules_update(node):
                continue
            if (
                node.args
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id in active_runpy_aliases
                and (
                    reference in reload_aliases
                    or (
                        reference is not None
                        and reference.endswith(".reload")
                        and reference.removesuffix(".reload") in importlib_aliases
                    )
                )
            ):
                safe_runpy_members.clear()
                active_state_members_seen.update(_RUNPY_PRIORITY_MEMBER_NAMES)
                continue
            if isinstance(node.func, ast.Name) and node.func.id in builtins_mapping_update_names:
                apply_builtins_mapping_update(node)
                continue
            if isinstance(node.func, ast.Name) and node.func.id in builtins_mapping_setitem_names:
                if len(node.args) >= 2 and (member_name := builtins_member_name(node.args[0])) is not None:
                    record_builtins_member_value(member_name, node.args[1])
                continue
            if isinstance(node.func, ast.Name) and node.func.id in runpy_mapping_update_names:
                record_runpy_update(node, inactive=False)
                continue
            if isinstance(node.func, ast.Name) and node.func.id in runpy_mapping_setitem_names:
                if len(node.args) >= 2:
                    member_name = _runpy_static_member_key(node.args[0])
                    if member_name is None:
                        invalidate_runpy_mapping_update()
                    else:
                        record_runpy_member_value(member_name, node.args[1], inactive=False)
                continue
            if isinstance(node.func, ast.Name) and node.func.id in runpy_mapping_setdefault_names:
                if len(node.args) >= 2 and (member_name := _runpy_static_member_key(node.args[0])) is not None:
                    record_runpy_setdefault(member_name, node.args[1], inactive=False)
                continue
            if isinstance(node.func, ast.Name) and node.func.id in runpy_mapping_delete_names:
                if (
                    not conditionally_evaluated
                    and node.args
                    and (member_name := _runpy_static_member_key(node.args[0])) is not None
                ):
                    record_runpy_delete(member_name)
                continue
            if isinstance(node.func, ast.Name) and node.func.id in dict_descriptor_update_names:
                if node.args and mapping_owner_name(node.args[0]) in runpy_aliases:
                    record_runpy_update(node, inactive=local_dict_shadowed, arguments=node.args[1:])
                continue
            if isinstance(node.func, ast.Name) and node.func.id in dict_descriptor_setitem_names:
                if (
                    len(node.args) >= 3
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                    and (member_name := _runpy_static_member_key(node.args[1])) is not None
                ):
                    record_runpy_member_value(member_name, node.args[2], inactive=local_dict_shadowed)
                continue
            if isinstance(node.func, ast.Name) and node.func.id in dict_descriptor_setdefault_names:
                if (
                    len(node.args) >= 3
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                    and (member_name := _runpy_static_member_key(node.args[1])) is not None
                ):
                    record_runpy_setdefault(member_name, node.args[2], inactive=local_dict_shadowed)
                continue
            if isinstance(node.func, ast.Name) and node.func.id in dict_descriptor_delete_names:
                if (
                    not conditionally_evaluated
                    and len(node.args) >= 2
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                    and (member_name := _runpy_static_member_key(node.args[1])) is not None
                ):
                    record_runpy_delete(member_name)
                continue
            if isinstance(node.func, ast.Name) and node.func.id in builtins_dict_descriptor_update_names:
                if node.args and mapping_owner_name(node.args[0]) in runpy_aliases:
                    record_runpy_update(node, inactive=builtins_dict_shadowed, arguments=node.args[1:])
                continue
            if isinstance(node.func, ast.Name) and node.func.id in builtins_dict_descriptor_setitem_names:
                if (
                    len(node.args) >= 3
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                    and (member_name := _runpy_static_member_key(node.args[1])) is not None
                ):
                    record_runpy_member_value(member_name, node.args[2], inactive=builtins_dict_shadowed)
                continue
            if isinstance(node.func, ast.Name) and node.func.id in builtins_dict_descriptor_setdefault_names:
                if (
                    len(node.args) >= 3
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                    and (member_name := _runpy_static_member_key(node.args[1])) is not None
                ):
                    record_runpy_setdefault(member_name, node.args[2], inactive=builtins_dict_shadowed)
                continue
            if isinstance(node.func, ast.Name) and node.func.id in builtins_dict_descriptor_delete_names:
                if (
                    not conditionally_evaluated
                    and len(node.args) >= 2
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                    and (member_name := _runpy_static_member_key(node.args[1])) is not None
                ):
                    record_runpy_delete(member_name)
                continue
            if isinstance(node.func, ast.Name) and node.func.id in inactive_builtins_dict_descriptor_update_names:
                if node.args and mapping_owner_name(node.args[0]) in runpy_aliases:
                    record_runpy_update(node, inactive=True, arguments=node.args[1:])
                continue
            if isinstance(node.func, ast.Name) and node.func.id in inactive_builtins_dict_descriptor_setitem_names:
                if (
                    len(node.args) >= 3
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                    and (member_name := _runpy_static_member_key(node.args[1])) is not None
                ):
                    record_runpy_member_value(member_name, node.args[2], inactive=True)
                continue
            if isinstance(node.func, ast.Name) and node.func.id in inactive_builtins_dict_descriptor_setdefault_names:
                if (
                    len(node.args) >= 3
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                    and (member_name := _runpy_static_member_key(node.args[1])) is not None
                ):
                    record_runpy_setdefault(member_name, node.args[2], inactive=True)
                continue
            if isinstance(node.func, ast.Name) and node.func.id in inactive_builtins_dict_descriptor_delete_names:
                continue
            if not isinstance(node.func, ast.Attribute):
                continue
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.value.id in active_runpy_aliases
                and node.func.attr in _RUNPY_PRIORITY_MEMBER_NAMES
                and node.func.attr not in safe_runpy_members
                and node.func.attr not in deleted_runpy_members
            ):
                pending_direct_calls.add(node.func.attr)
                continue
            if node.func.attr == "__setitem__":
                descriptor = node.func.value
                if is_builtins_mapping(descriptor):
                    if len(node.args) >= 2 and (member_name := builtins_member_name(node.args[0])) is not None:
                        record_builtins_member_value(member_name, node.args[1])
                    continue
                if is_runpy_mapping(descriptor):
                    if len(node.args) >= 2:
                        member_name = _runpy_static_member_key(node.args[0])
                        if member_name is None:
                            invalidate_runpy_mapping_update()
                        else:
                            record_runpy_member_value(member_name, node.args[1], inactive=False)
                    continue
                if (
                    isinstance(descriptor, ast.Name)
                    and descriptor.id == "dict"
                    and len(node.args) >= 3
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                    and (member_name := _runpy_static_member_key(node.args[1])) is not None
                ):
                    record_runpy_member_value(member_name, node.args[2], inactive=local_dict_shadowed)
                    continue
                if (
                    isinstance(descriptor, ast.Attribute)
                    and descriptor.attr == "dict"
                    and isinstance(descriptor.value, ast.Name)
                    and descriptor.value.id in builtins_aliases
                    and len(node.args) >= 3
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                    and (member_name := _runpy_static_member_key(node.args[1])) is not None
                ):
                    record_runpy_member_value(member_name, node.args[2], inactive=builtins_dict_shadowed)
                    continue
                if (
                    isinstance(descriptor, ast.Call)
                    and len(descriptor.args) >= 2
                    and isinstance(descriptor.args[0], ast.Name)
                    and descriptor.args[0].id in builtins_aliases
                    and _static_getattr_member_name(descriptor.args[1]) == "dict"
                    and len(node.args) >= 3
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                    and (member_name := _runpy_static_member_key(node.args[1])) is not None
                ):
                    helper_shadowed = is_shadowed_getattr_helper(_simple_reference_name(descriptor.func))
                    record_runpy_member_value(
                        member_name,
                        node.args[2],
                        inactive=builtins_dict_shadowed or helper_shadowed,
                    )
                    continue
            if node.func.attr == "setdefault":
                descriptor = node.func.value
                if is_runpy_mapping(descriptor):
                    if len(node.args) >= 2 and (member_name := _runpy_static_member_key(node.args[0])) is not None:
                        record_runpy_setdefault(member_name, node.args[1], inactive=False)
                    continue
            if node.func.attr == "clear" and is_runpy_mapping(node.func.value):
                invalidate_runpy_mapping_update()
                deleted_runpy_members.update(_RUNPY_PRIORITY_MEMBER_NAMES)
                continue
            if node.func.attr in {"pop", "__delitem__"}:
                descriptor = node.func.value
                if is_runpy_mapping(descriptor):
                    if (
                        not conditionally_evaluated
                        and node.args
                        and (member_name := _runpy_static_member_key(node.args[0])) is not None
                    ):
                        record_runpy_delete(member_name)
                    continue
                if (
                    not conditionally_evaluated
                    and isinstance(descriptor, ast.Name)
                    and descriptor.id == "dict"
                    and len(node.args) >= 2
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                    and (member_name := _runpy_static_member_key(node.args[1])) is not None
                ):
                    record_runpy_delete(member_name)
                    continue
            if node.func.attr in {"update", "__ior__"}:
                descriptor = node.func.value
                if is_builtins_mapping(descriptor):
                    apply_builtins_mapping_update(node)
                elif is_runpy_mapping(descriptor):
                    record_runpy_update(node, inactive=False)
                elif (
                    isinstance(descriptor, ast.Name)
                    and descriptor.id == "dict"
                    and node.args
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                ):
                    record_runpy_update(node, inactive=local_dict_shadowed, arguments=node.args[1:])
                elif (
                    isinstance(descriptor, ast.Attribute)
                    and descriptor.attr == "dict"
                    and isinstance(descriptor.value, ast.Name)
                    and descriptor.value.id in builtins_aliases
                    and node.args
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                ):
                    record_runpy_update(node, inactive=builtins_dict_shadowed, arguments=node.args[1:])
                elif (
                    isinstance(descriptor, ast.Call)
                    and len(descriptor.args) >= 2
                    and isinstance(descriptor.args[0], ast.Name)
                    and descriptor.args[0].id in builtins_aliases
                    and _static_getattr_member_name(descriptor.args[1]) == "dict"
                    and node.args
                    and mapping_owner_name(node.args[0]) in runpy_aliases
                ):
                    helper_shadowed = is_shadowed_getattr_helper(_simple_reference_name(descriptor.func))
                    record_runpy_update(
                        node,
                        inactive=builtins_dict_shadowed or helper_shadowed,
                        arguments=node.args[1:],
                    )
                elif (
                    isinstance(descriptor, ast.Call)
                    and isinstance(descriptor.func, ast.Name)
                    and descriptor.func.id == "vars"
                    and descriptor.args
                    and isinstance(descriptor.args[0], ast.Name)
                    and descriptor.args[0].id in builtins_aliases
                ):
                    if not is_active_vars_reference(_simple_reference_name(descriptor.func)):
                        continue
                    for keyword in node.keywords:
                        if keyword.arg == "dict":
                            value_reference = _simple_reference_name(keyword.value)
                            builtins_dict_shadowed = value_reference not in canonical_dict_names
        _update_compact_runpy_aliases(statement, runpy_aliases)
        _update_compact_runpy_aliases(statement, proven_runpy_aliases, for_suppression=True)
    proved_safe_direct_members = {
        reference.rpartition(".")[2]
        for reference, _rule_code in _compact_snippet_runpy_print_overwrite_calls(
            code_str,
            inherited_runpy_aliases,
        )
    }
    high_risk_calls.update(
        (f"runpy.{member_name}", "S108")
        for member_name in pending_direct_calls
        if member_name not in proved_safe_direct_members
        if has_local_runpy_import or member_name in active_state_members_seen
    )
    return high_risk_calls


def _is_span_inside_parsed_spans(span: tuple[int, int], parsed_spans: list[tuple[int, int]]) -> bool:
    return any(parsed_start <= span[0] and span[1] <= parsed_end for parsed_start, parsed_end in parsed_spans)


def _decode_utf8_with_byte_offsets(data: bytes) -> tuple[str, list[int]]:
    """Decode UTF-8 like errors='ignore' while mapping decoded character offsets to byte offsets."""
    chars: list[str] = []
    byte_offsets = [0]
    offset = 0
    # Surrogate escapes preserve invalid-byte widths within bounded decoded chunks.
    chunks = (data[index : index + 4096] for index in range(0, len(data), 4096))
    for text in codecs.iterdecode(chunks, "utf-8", errors="surrogateescape"):
        for char in text:
            if "\udc80" <= char <= "\udcff":
                offset += 1
            else:
                offset += len(char.encode("utf-8"))
                chars.append(char)
                byte_offsets.append(offset)
    return "".join(chars), byte_offsets


# Patterns that indicate code execution attempts
_SUBPROCESS_CODE_EXECUTION_DESCRIPTION = "Subprocess execution detected"
_OS_CODE_EXECUTION_DESCRIPTION = "OS command execution detected"
_RUNPY_CODE_EXECUTION_DESCRIPTION = "Dynamic module execution detected"
_WEBBROWSER_LAUNCH_DESCRIPTION = "Web browser launch detected"
_CTYPES_NATIVE_LOADING_DESCRIPTION = "Native library loading detected"
CODE_EXECUTION_PATTERNS = [
    # Direct execution patterns
    (rb"exec\s*\(", "exec() call detected"),
    (rb"eval\s*\(", "eval() call detected"),
    (rb"compile\s*\(", "compile() call detected"),
    (rb"__import__\s*\(", "__import__() call detected"),
    # Process and dynamic execution patterns
    (
        rb"(?:subprocess\.(?:call|run|Popen|check_call|check_output|getoutput|getstatusoutput)"
        rb"|asyncio\.(?:subprocess\.)?create_subprocess_(?:exec|shell))",
        _SUBPROCESS_CODE_EXECUTION_DESCRIPTION,
    ),
    (rb"os\.(system|popen|exec\w*|spawn\w*|posix_spawnp?|startfile)", _OS_CODE_EXECUTION_DESCRIPTION),
    (rb"runpy\.(?:_run_module_as_main|run_module|run_path)", _RUNPY_CODE_EXECUTION_DESCRIPTION),
    (rb"webbrowser\.(?:get|open|open_new|open_new_tab)", _WEBBROWSER_LAUNCH_DESCRIPTION),
    (
        rb"ctypes\.(?:CDLL|OleDLL|PyDLL|WinDLL|LibraryLoader|cdll|oledll|pydll|windll)",
        _CTYPES_NATIVE_LOADING_DESCRIPTION,
    ),
    # Network patterns
    (rb"socket\.(socket|create_connection)", "Socket creation detected"),
    (rb"urllib\.(request|urlopen)", "URL request detected"),
    (rb"requests\.(get|post|put|delete)", "HTTP request detected"),
    # File operations
    (rb"open\s*\([^)]*['\"]w", "File write operation detected"),
    (rb"os\.(remove|unlink|rmdir)", "File deletion detected"),
    # Code generation
    (rb"lambda\s+.*:\s*exec", "Lambda with exec detected"),
    (rb"type\s*\(\s*['\"].*['\"],.*exec", "Dynamic type creation with exec"),
]
_CODE_EXECUTION_PATTERN_BUILTINS = {
    "exec() call detected": "exec",
    "eval() call detected": "eval",
    "compile() call detected": "compile",
    "__import__() call detected": "__import__",
}


class JITScriptDetector:
    """Detects dangerous JIT/Script code execution patterns in ML models."""

    def __init__(self, config: dict[str, Any] | None = None):
        """Initialize the JIT/Script detector.

        Args:
            config: Configuration dictionary with settings like:
                - strict_mode: If True, flag any JIT/script usage (default: False)
                - check_ast: If True, parse and check embedded Python AST (default: True)
                - custom_dangerous_ops: Additional operations to flag
        """
        self.config = config or {}
        self.strict_mode = self.config.get("strict_mode", False)
        self.check_ast = self.config.get("check_ast", True)

        # Combine default dangerous ops with custom ones
        self.dangerous_torch_ops = DANGEROUS_TORCH_OPS.copy()
        self.dangerous_tf_ops = DANGEROUS_TF_OPS.copy()

        if "custom_dangerous_ops" in self.config:
            custom_ops = self.config["custom_dangerous_ops"]
            if "torch" in custom_ops:
                self.dangerous_torch_ops.extend(custom_ops["torch"])
            if "tf" in custom_ops:
                self.dangerous_tf_ops.extend(custom_ops["tf"])

    @staticmethod
    def _looks_like_dangerous_python_source(data: bytes) -> bool:
        """Return whether marker-free bytes look like dangerous embedded Python source."""
        bounded = data
        try:
            source = textwrap.dedent(bounded.decode("utf-8"))
            full_tree = ast.parse(source)
        except (SyntaxError, UnicodeDecodeError, ValueError):
            return False

        return JITScriptDetector._ast_contains_dangerous_python(full_tree)

    @staticmethod
    def _looks_like_framed_dangerous_python_source(
        data: bytes,
        prioritized_snippets_by_window: dict[int, list[_SelectedEmbeddedPythonCandidate]] | None = None,
        *,
        extraction_windows: list[tuple[bytes, bool]] | None = None,
    ) -> bool:
        """Return whether a bounded binary blob has parseable dangerous Python framing."""
        if not any(marker in data for marker in _EMBEDDED_PYTHON_START_MARKERS):
            return False
        windows = extraction_windows if extraction_windows is not None else _embedded_python_extraction_windows(data)
        for window_index, (window, include_full_source) in enumerate(windows):
            bounded = window if include_full_source else window[:1000000]
            candidates = _candidate_embedded_python_snippets(bounded, include_full_source=include_full_source)
            prioritized_snippets = _select_prioritized_embedded_python_snippets(candidates, bounded)[0]
            if prioritized_snippets_by_window is not None:
                prioritized_snippets_by_window[window_index] = prioritized_snippets
            for candidate, span, real_ranges in prioritized_snippets:
                if any(probe in candidate for _name, probe in _PROVEN_HIGH_RISK_CALL_PROBES.values()):
                    if prioritized_snippets_by_window is not None:
                        prioritized_snippets_by_window[window_index] = [(candidate, span, real_ranges)]
                    return True
                code_str, _byte_offsets = _decode_utf8_with_byte_offsets(candidate)
                parsed_snippet = _parse_embedded_python_snippet(code_str)
                if parsed_snippet is None:
                    continue
                snippet_tree, _parsed_chars = parsed_snippet
                try:
                    if JITScriptDetector._ast_contains_dangerous_python(snippet_tree):
                        if prioritized_snippets_by_window is not None:
                            prioritized_snippets_by_window[window_index] = [(candidate, span, real_ranges)]
                        return True
                except RecursionError:
                    if any(probe in candidate for _name, probe in _PROVEN_HIGH_RISK_CALL_PROBES.values()):
                        if prioritized_snippets_by_window is not None:
                            prioritized_snippets_by_window[window_index] = [(candidate, span, real_ranges)]
                        return True
        return False

    @staticmethod
    def _ast_contains_dangerous_python(tree: ast.AST) -> bool:
        """Return whether parsed Python contains modeled dangerous operations."""
        if _resolve_alias_aware_high_risk_calls(tree):
            return True
        if JITScriptDetector._dangerous_builtin_calls_in_tree(tree):
            return True

        def is_dangerous_import(module_name: str) -> bool:
            return any(
                module_name == dangerous_import or module_name.startswith(f"{dangerous_import}.")
                for dangerous_import in DANGEROUS_IMPORTS
            )

        def dotted_name(node: ast.AST) -> str | None:
            if isinstance(node, ast.Name):
                return node.id
            if isinstance(node, ast.Attribute):
                parent = dotted_name(node.value)
                return f"{parent}.{node.attr}" if parent else None
            return None

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                if any(is_dangerous_import(alias.name) for alias in node.names):
                    return True
            elif isinstance(node, ast.ImportFrom):
                if node.module and is_dangerous_import(node.module):
                    return True
            elif isinstance(node, ast.Call):
                operation = dotted_name(node.func)
                if operation is None:
                    continue
                if operation in {
                    "socket.socket",
                    "socket.create_connection",
                    "urllib.urlopen",
                    "urllib.request.urlopen",
                    "requests.get",
                    "requests.post",
                    "requests.put",
                    "requests.delete",
                    "subprocess.call",
                    "subprocess.run",
                    "subprocess.Popen",
                    "subprocess.check_output",
                }:
                    return True
        return False

    @staticmethod
    def _contains_dangerous_import(source: str, dangerous_import: str) -> bool:
        """Return whether source imports the exact dangerous module or one of its submodules."""
        patterns = _DANGEROUS_IMPORT_PATTERNS.get(dangerous_import)
        import_pattern, from_pattern = patterns or _compile_dangerous_import_patterns(dangerous_import)
        return import_pattern.search(source) is not None or from_pattern.search(source) is not None

    @staticmethod
    def _dangerous_builtin_calls_in_tree(tree: ast.AST) -> set[str]:
        dangerous_builtins = set(DANGEROUS_BUILTINS)

        visitor = _DangerousBuiltinCallVisitor(dangerous_builtins)
        try:
            visitor.visit(tree)
        except RecursionError:
            return visitor.findings
        class_visitor = _ClassInstanceBuiltinVisitor(dangerous_builtins)
        try:
            class_visitor.visit(tree)
        except RecursionError:
            visitor.findings.update(class_visitor.findings)
            return visitor.findings
        visitor.findings.update(class_visitor.findings)
        return visitor.findings

    @staticmethod
    def _contextual_dangerous_builtin_sources(data: bytes) -> dict[str, str]:
        """Return builtin calls that require framed prefix alias context."""
        sources: dict[str, str] = {}
        if not any(builtin.encode("utf-8") in data for builtin in DANGEROUS_BUILTINS):
            return sources
        for contextual_source, include_full_source in _embedded_python_extraction_windows(data):
            if not include_full_source:
                continue
            code_str, _byte_offsets = _decode_utf8_with_byte_offsets(contextual_source)
            parsed_snippet = _parse_embedded_python_snippet(code_str)
            if parsed_snippet is None:
                continue
            for builtin in JITScriptDetector._dangerous_builtin_calls_in_tree(parsed_snippet[0]):
                sources.setdefault(builtin, code_str)
        return sources

    @staticmethod
    def _dangerous_imports_in_tree(tree: ast.AST) -> set[str]:
        dangerous_imports: set[str] = set()
        for node in ast.walk(tree):
            imported_modules: list[str] = []
            if isinstance(node, ast.Import):
                imported_modules.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                imported_modules.append(node.module)
            for module_name in imported_modules:
                dangerous_imports.update(
                    dangerous_import
                    for dangerous_import in DANGEROUS_IMPORTS
                    if module_name == dangerous_import or module_name.startswith(f"{dangerous_import}.")
                )
        return dangerous_imports

    def scan_torchscript(
        self,
        data: bytes,
        context: str = "",
        *,
        source_like_embedded_python: bool | None = None,
    ) -> list["JITScriptFinding"]:
        """Scan TorchScript model data for dangerous operations.

        Args:
            data: Binary model data
            context: Context string for reporting

        Returns:
            List of findings with details
        """
        findings = []

        # Convert to string for pattern matching
        try:
            text_data = data.decode("utf-8", errors="ignore")
        except Exception:
            text_data = str(data)

        # Check for dangerous Torch operations
        for op in self.dangerous_torch_ops:
            if op in text_data:
                findings.append(
                    create_jit_finding(
                        message=f"Dangerous TorchScript operation found: {op}",
                        severity="CRITICAL",
                        context=context,
                        pattern=op,
                        recommendation="Review the model source - this operation can execute arbitrary code",
                        confidence=1.0,
                        framework="TorchScript",
                        code_snippet=None,
                        type="dangerous_operation",
                        operation=op,
                        builtin=None,
                        import_=None,
                    )
                )

        # Check for TorchScript markers
        if self.strict_mode and (b"TorchScript" in data or b"torch.jit" in data):
            finding_data = {
                "message": "TorchScript JIT compilation detected",
                "severity": "WARNING",
                "context": context,
                "pattern": None,
                "recommendation": "JIT-compiled models can contain arbitrary code - verify source",
                "confidence": 0.8,
                "framework": "TorchScript",
                "code_snippet": None,
                "type": "jit_usage",
                "operation": None,
                "builtin": None,
                "import": None,
            }
            findings.append(create_jit_finding(**finding_data))

        # Look for embedded Python code even when framework markers are absent.
        # Scanner callers can hand us raw code-bearing blobs, and an attacker can
        # remove marker strings without removing the executable payload.
        if source_like_embedded_python is None:
            source_like_embedded_python = _has_source_like_embedded_python_start(data)
        if source_like_embedded_python:
            code_findings = self._extract_and_check_python_code(data, "TorchScript", context)
            findings.extend(code_findings)

        # Check for pickle within TorchScript (common attack vector)
        if b"GLOBAL" in data and b"torch" in data:
            findings.append(
                create_jit_finding(
                    message="Embedded pickle data in TorchScript model",
                    severity="WARNING",
                    context=context,
                    pattern=None,
                    recommendation="TorchScript with pickle can execute arbitrary code during loading",
                    confidence=0.9,
                    framework="TorchScript",
                    code_snippet=None,
                    type="embedded_pickle",
                    operation=None,
                    builtin=None,
                    import_=None,
                )
            )

        return findings

    def scan_tensorflow(self, data: bytes, context: str = "") -> list["JITScriptFinding"]:
        """Scan TensorFlow SavedModel for dangerous operations.

        Args:
            data: Binary model data or protobuf
            context: Context string for reporting

        Returns:
            List of findings with details
        """
        findings: list[JITScriptFinding] = []

        # Convert to string for pattern matching
        try:
            text_data = data.decode("utf-8", errors="ignore")
        except Exception:
            text_data = str(data)

        # Check for dangerous TF operations
        for op in self.dangerous_tf_ops:
            if op in text_data:
                findings.append(
                    create_jit_finding(
                        message=f"Dangerous TensorFlow operation found: {op}",
                        severity="CRITICAL",
                        context=context,
                        pattern=None,
                        recommendation="This operation can execute arbitrary Python code",
                        confidence=0.9,
                        framework="TensorFlow",
                        code_snippet=None,
                        type="dangerous_operation",
                        operation=op,
                        builtin=None,
                        import_=None,
                    )
                )

        # Check for SavedFunction markers
        if b"SavedFunction" in data or b"saved_model.pb" in data:
            if b"py_func" in data or b"numpy_function" in data:
                findings.append(
                    create_jit_finding(
                        message="TensorFlow py_func/numpy_function allows arbitrary code execution",
                        severity="CRITICAL",
                        context=context,
                        pattern=None,
                        recommendation="Remove py_func operations or verify their implementation",
                        confidence=0.9,
                        framework="TensorFlow",
                        code_snippet=None,
                        type="py_func_usage",
                        operation=None,
                        builtin=None,
                        import_=None,
                    )
                )

            # Check for embedded Python code in SavedFunction
            if b"python_function" in data or b"function_spec" in data:
                code_findings = self._extract_and_check_python_code(data, "TensorFlow", context)
                findings.extend(code_findings)

        # Check for Keras Lambda layers (can contain arbitrary code)
        if b"Lambda" in data and (b"keras" in data or b"tensorflow.keras" in data):
            findings.append(
                create_jit_finding(
                    message="Keras Lambda layer detected - may contain arbitrary code",
                    severity="WARNING",
                    context=context,
                    pattern=None,
                    recommendation="Lambda layers can execute arbitrary Python - verify implementation",
                    confidence=0.8,
                    framework="TensorFlow/Keras",
                    code_snippet=None,
                    type="lambda_layer",
                    operation=None,
                    builtin=None,
                    import_=None,
                )
            )

        return findings

    def scan_onnx(self, data: bytes, context: str = "") -> list["JITScriptFinding"]:
        """Scan ONNX model for custom operators and dangerous patterns.

        Args:
            data: Binary ONNX model data
            context: Context string for reporting

        Returns:
            List of findings with details
        """
        from modelaudit.models import JITScriptFinding

        findings: list[JITScriptFinding] = []

        # Check for custom operators (potential security risk)
        if b"custom_op" in data or b"ai.onnx.contrib" in data:
            findings.append(
                create_jit_finding(
                    message="Custom ONNX operator detected",
                    severity="WARNING",
                    context=context,
                    pattern=None,
                    recommendation="Custom operators can contain native code - verify implementation",
                    confidence=0.7,
                    framework="ONNX",
                    code_snippet=None,
                    type="custom_operator",
                    operation=None,
                    builtin=None,
                    import_=None,
                )
            )

        # Check for Python operators (ONNX-Script)
        python_op_pattern = re.compile(
            rb"(?<![A-Za-z0-9_])(?:PyFunc(?:Stateless)?|EagerPyFunc|PythonOp|PyOp)(?:V[0-9]+)?(?![A-Za-z0-9_])",
            re.IGNORECASE,
        )
        if python_op_pattern.search(data):
            findings.append(
                create_jit_finding(
                    message="Python operator in ONNX model - can execute arbitrary code",
                    severity="CRITICAL",
                    context=context,
                    pattern=None,
                    recommendation="Remove Python operators or thoroughly audit their code",
                    confidence=0.9,
                    framework="ONNX",
                    code_snippet=None,
                    type="python_operator",
                    operation=None,
                    builtin=None,
                    import_=None,
                )
            )

        # Check for function extensions
        if b"onnx.function" in data:
            findings.append(
                create_jit_finding(
                    message="ONNX function extension detected",
                    severity="INFO",
                    context=context,
                    pattern=None,
                    recommendation="Review function implementations for security",
                    confidence=0.5,
                    framework="ONNX",
                    code_snippet=None,
                    type="function_extension",
                    operation=None,
                    builtin=None,
                    import_=None,
                )
            )

        return findings

    def _extract_and_check_python_code(
        self,
        data: bytes,
        framework: str,
        context: str,
        *,
        include_full_source: bool = False,
        prioritized_snippets: list[_SelectedEmbeddedPythonCandidate] | None = None,
    ) -> list["JITScriptFinding"]:
        """Extract and analyze embedded Python code.

        Args:
            data: Binary data potentially containing Python code
            framework: The ML framework (for reporting)
            context: Context string

        Returns:
            List of findings from code analysis
        """
        from modelaudit.models import JITScriptFinding

        findings: list[JITScriptFinding] = []

        if not self.check_ast:
            return findings

        bounded = data if include_full_source else data[:_EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT]
        matches: Sequence[_EmbeddedPythonCandidate]
        if prioritized_snippets is None:
            matches = _candidate_embedded_python_snippets(bounded, include_full_source=include_full_source)
            prioritized_matches, omitted_budgeted_spans = _select_prioritized_embedded_python_snippets(
                matches, bounded=bounded
            )
        else:
            matches = prioritized_snippets
            prioritized_matches = prioritized_snippets
            omitted_budgeted_spans = []
        has_bounded_source = _has_source_like_embedded_python_start(bounded)
        source_start_budget_exceeded = _embedded_python_source_start_budget_exceeded(bounded)
        has_source_beyond_bound = (
            not include_full_source
            and len(data) > _EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT
            and _has_source_like_embedded_python_start(
                data,
                start_offset=max(
                    0,
                    _EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT - _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES,
                ),
            )
        )
        if (
            not include_full_source
            and len(data) > _EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT
            and (has_bounded_source or has_source_beyond_bound)
        ):
            findings.append(
                _embedded_python_analysis_incomplete_finding(
                    framework=framework,
                    context=context,
                    reason=_EMBEDDED_PYTHON_BYTE_LIMIT_REASON,
                    message=("Embedded Python/JIT analysis incomplete: payload exceeds the bounded byte scan window"),
                    max_scan_bytes=_EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT,
                )
            )
        bounded_high_risk_calls: set[tuple[str, str]] | None = None
        bounded_suppressed_calls: set[tuple[str, str]] = set()
        bounded_builtin_calls: set[str] | None = None
        snippet_high_risk_calls: set[tuple[str, str]] = set()
        snippet_builtin_calls: set[str] = set()
        inherited_runpy_aliases = _runpy_import_aliases(bounded)
        has_proven_priority_candidate = any(
            probe in match
            for match, _span, _real_ranges in prioritized_matches
            for _name, probe in _PROVEN_HIGH_RISK_CALL_PROBES.values()
        )
        contextual_builtin_sources = (
            {} if has_proven_priority_candidate else self._contextual_dangerous_builtin_sources(bounded)
        )
        parsed_snippet_spans: list[tuple[int, int]] = []
        skips_unbounded_ast_prepass = len(bounded) > _MAX_PRIORITY_EMBEDDED_PYTHON_SNIPPET_BYTES and (
            (include_full_source and _PRIORITY_EMBEDDED_PYTHON_IMPORT_PATTERN.search(bounded.lower()) is not None)
            or (not include_full_source and not any(marker in bounded for marker in _EMBEDDED_PYTHON_START_MARKERS))
        )
        if not skips_unbounded_ast_prepass:
            try:
                bounded_source = bounded.decode("utf-8")
                bounded_tree = ast.parse(textwrap.dedent(bounded_source))
                bounded_high_risk_calls = _resolve_alias_aware_high_risk_calls(bounded_tree)
                (
                    bounded_suppressed_calls,
                    bounded_typed_high_risk_calls,
                ) = _compact_snippet_typed_print_overwrite_replay(bounded_source)
                bounded_suppressed_calls.update(
                    _compact_snippet_shadowed_delattr_runpy_print_overwrite_calls(
                        bounded_source,
                        inherited_runpy_aliases,
                    )
                )
                bounded_suppressed_calls.update(
                    _compact_snippet_runpy_print_overwrite_calls(
                        bounded_source,
                        inherited_runpy_aliases,
                    )
                )
                bounded_suppressed_calls.update(
                    (f"runpy.{member_name}", "S108")
                    for member_name in _compact_snippet_deleted_print_setdefault_members(
                        bounded_source,
                        inherited_runpy_aliases,
                    )
                    if member_name in _RUNPY_PRIORITY_MEMBER_NAMES
                )
                bounded_explicit_high_risk_calls: set[tuple[str, str]] = set()
                bounded_explicit_high_risk_calls.update(bounded_typed_high_risk_calls)
                bounded_explicit_high_risk_calls.update(
                    _compact_snippet_shadowed_setattr_typed_high_risk_calls(bounded_source)
                )
                if "runpy" in bounded_source and any(
                    member_name in bounded_source for member_name in _RUNPY_PRIORITY_MEMBER_NAMES
                ):
                    bounded_explicit_high_risk_calls.update(
                        _compact_snippet_inactive_restore_high_risk_calls(
                            bounded_source,
                            inherited_runpy_aliases,
                        )
                    )
                    bounded_explicit_high_risk_calls.update(
                        _compact_snippet_captured_runpy_high_risk_calls(
                            bounded_source,
                            inherited_runpy_aliases,
                        )
                    )
                    bounded_explicit_high_risk_calls.update(
                        _compact_snippet_shadowed_helper_runpy_high_risk_calls(
                            bounded_source,
                            inherited_runpy_aliases,
                        )
                    )
                bounded_suppressed_calls.difference_update(bounded_explicit_high_risk_calls)
                if bounded_suppressed_calls:
                    replay_proven_codes = _compact_snippet_replay_proven_rule_codes(bounded_source)
                    bounded_suppressed_calls = {
                        call for call in bounded_suppressed_calls if call[1] not in replay_proven_codes
                    }
                bounded_high_risk_calls.difference_update(bounded_suppressed_calls)
                bounded_high_risk_calls.update(bounded_explicit_high_risk_calls)
                bounded_builtin_calls = self._dangerous_builtin_calls_in_tree(bounded_tree)
            except (SyntaxError, UnicodeDecodeError, ValueError):
                # Binary model blobs commonly contain non-Python framing bytes; keep
                # raw pattern detection active and fall back to extracted snippets.
                bounded_high_risk_calls = None
                bounded_builtin_calls = None

        for match, span, real_ranges in prioritized_matches:
            proven_high_risk_calls: set[tuple[str, str]] = set()
            for rule_code, (call_name, probe) in _PROVEN_HIGH_RISK_CALL_PROBES.items():
                if probe in match:
                    proven_high_risk_calls.add((call_name, rule_code))
            snippet_high_risk_calls.update(proven_high_risk_calls)
            try:
                if _is_span_inside_parsed_spans(span, parsed_snippet_spans):
                    continue
                code_str, byte_offsets = _decode_utf8_with_byte_offsets(match)
                parsed_snippet = _parse_embedded_python_snippet(code_str)
                if parsed_snippet is None or parsed_snippet[1] < len(code_str):
                    completed_candidate = _complete_brace_truncated_line_candidate(bounded, span)
                    if completed_candidate is not None:
                        completed_match, completed_span = completed_candidate
                        completed_code_str, completed_byte_offsets = _decode_utf8_with_byte_offsets(completed_match)
                        completed_parsed_snippet = _parse_embedded_python_snippet(completed_code_str)
                        if completed_parsed_snippet is not None:
                            code_str = completed_code_str
                            byte_offsets = completed_byte_offsets
                            parsed_snippet = completed_parsed_snippet
                            span = completed_span
                            real_ranges = (completed_span,)

                parsed_imports = (
                    self._dangerous_imports_in_tree(parsed_snippet[0]) if parsed_snippet is not None else None
                )
                parsed_builtin_calls = (
                    self._dangerous_builtin_calls_in_tree(parsed_snippet[0])
                    if parsed_snippet is not None and not proven_high_risk_calls
                    else set()
                    if parsed_snippet is not None
                    else None
                )
                parsed_high_risk_calls = (
                    proven_high_risk_calls
                    if parsed_snippet is not None and proven_high_risk_calls
                    else _resolve_alias_aware_high_risk_calls(parsed_snippet[0])
                    if parsed_snippet is not None
                    else None
                )
                # Check for dangerous imports
                for dangerous_import in DANGEROUS_IMPORTS:
                    has_dangerous_import = (
                        dangerous_import in parsed_imports
                        if parsed_imports is not None
                        else self._contains_dangerous_import(code_str, dangerous_import)
                    )
                    if has_dangerous_import:
                        findings.append(
                            create_jit_finding(
                                message=f"Dangerous import '{dangerous_import}' in embedded code",
                                severity="CRITICAL",
                                context=context,
                                pattern=None,
                                recommendation=f"Remove {dangerous_import} import - it can be used maliciously",
                                confidence=0.9,
                                framework=framework,
                                code_snippet=format_evidence_string(code_str, max_chars=200),
                                type="dangerous_import",
                                operation=None,
                                builtin=None,
                                import_=dangerous_import,
                            )
                        )

                # Check for dangerous builtins
                for builtin in DANGEROUS_BUILTINS:
                    has_builtin_call = (
                        builtin in parsed_builtin_calls
                        if parsed_builtin_calls is not None
                        else re.search(rf"(?<![.\w]){re.escape(builtin)}\s*\(", code_str) is not None
                    )
                    if has_builtin_call:
                        findings.append(
                            create_jit_finding(
                                message=f"Dangerous builtin '{builtin}' used in embedded code",
                                severity="CRITICAL",
                                context=context,
                                pattern=None,
                                recommendation=f"Remove {builtin} usage - it can execute arbitrary code",
                                confidence=0.9,
                                framework=framework,
                                code_snippet=format_evidence_string(code_str, max_chars=200),
                                type="dangerous_builtin",
                                operation=None,
                                builtin=builtin,
                                import_=None,
                            )
                        )

                # Use the parsed source, including a completed same-line candidate when applicable.
                if parsed_snippet is not None:
                    tree, parsed_chars = parsed_snippet
                    parsed_byte_length = byte_offsets[parsed_chars]
                    parsed_snippet_spans.extend(_parsed_real_spans(real_ranges, parsed_byte_length, len(match)))
                    ast_high_risk_calls = set(parsed_high_risk_calls or set())
                    (
                        builtins_aliases_before_snippet,
                        shadowed_builtins_aliases_before_snippet,
                    ) = _builtins_import_alias_state(bounded[: span[0]])
                    typed_aliases_before_snippet = _typed_import_aliases(bounded[: span[0]])
                    typed_member_aliases_before_snippet = _unsafe_typed_member_aliases(
                        bounded[: span[0]],
                        typed_aliases_before_snippet,
                    )
                    typed_suppressed_calls, typed_high_risk_calls = _compact_snippet_typed_print_overwrite_replay(
                        code_str,
                        builtins_aliases_before_snippet,
                        typed_member_aliases_before_snippet,
                        shadowed_builtins_aliases_before_snippet,
                    )
                    inactive_restore_high_risk_calls: set[tuple[str, str]] = set()
                    inactive_restore_high_risk_calls.update(typed_high_risk_calls)
                    inactive_restore_high_risk_calls.update(
                        _compact_snippet_shadowed_setattr_typed_high_risk_calls(code_str)
                    )
                    has_proven_high_risk_probe = any(
                        probe in match for _rule_code, (_call_name, probe) in _PROVEN_HIGH_RISK_CALL_PROBES.items()
                    )
                    if not has_proven_high_risk_probe and any(
                        member_name in code_str for member_name in _RUNPY_PRIORITY_MEMBER_NAMES
                    ):
                        inactive_restore_high_risk_calls.update(
                            _compact_snippet_inactive_restore_high_risk_calls(
                                code_str,
                                inherited_runpy_aliases,
                            )
                        )
                        inactive_restore_high_risk_calls.update(
                            _compact_snippet_captured_runpy_high_risk_calls(
                                code_str,
                                inherited_runpy_aliases,
                            )
                        )
                        inactive_restore_high_risk_calls.update(
                            _compact_snippet_shadowed_helper_runpy_high_risk_calls(
                                code_str,
                                inherited_runpy_aliases,
                            )
                        )
                    setdefault_suppressed_calls = {
                        (f"runpy.{member_name}", "S108")
                        for member_name in _compact_snippet_deleted_print_setdefault_members(
                            code_str,
                            inherited_runpy_aliases,
                        )
                        if member_name in _RUNPY_PRIORITY_MEMBER_NAMES
                    }
                    runpy_suppressed_calls = setdefault_suppressed_calls
                    runpy_suppressed_calls.update(
                        _compact_snippet_shadowed_delattr_runpy_print_overwrite_calls(
                            code_str,
                            inherited_runpy_aliases,
                        )
                    )
                    runpy_suppressed_calls.update(
                        _compact_snippet_runpy_print_overwrite_calls(
                            code_str,
                            inherited_runpy_aliases,
                        )
                    )
                    runpy_suppressed_calls.difference_update(inactive_restore_high_risk_calls)
                    candidate_suppressed_calls = typed_suppressed_calls | runpy_suppressed_calls
                    if candidate_suppressed_calls and not has_proven_high_risk_probe:
                        replay_proven_codes = _compact_snippet_replay_proven_rule_codes(code_str)
                        candidate_suppressed_calls = {
                            call for call in candidate_suppressed_calls if call[1] not in replay_proven_codes
                        }
                    else:
                        candidate_suppressed_calls = set()
                    ast_high_risk_calls.update(inactive_restore_high_risk_calls)
                    ast_high_risk_calls.difference_update(candidate_suppressed_calls)
                    snippet_high_risk_calls.update(ast_high_risk_calls)
                    snippet_builtin_calls.update(parsed_builtin_calls or set())
                    ast_findings = self._analyze_ast(
                        tree,
                        framework,
                        context,
                        resolved_dangerous_builtins=parsed_builtin_calls,
                    )
                    findings.extend(ast_findings)

            except Exception:
                # Failed to process this code snippet
                continue

        reported_builtins = {
            finding.builtin
            for finding in findings
            if finding.type == "dangerous_builtin" and finding.builtin is not None
        }
        for builtin, code_str in contextual_builtin_sources.items():
            snippet_builtin_calls.add(builtin)
            if builtin in reported_builtins:
                continue
            findings.append(
                create_jit_finding(
                    message=f"Dangerous builtin '{builtin}' used in embedded code",
                    severity="CRITICAL",
                    context=context,
                    pattern=None,
                    recommendation=f"Remove {builtin} usage - it can execute arbitrary code",
                    confidence=0.9,
                    framework=framework,
                    code_snippet=format_evidence_string(code_str, max_chars=200),
                    type="dangerous_builtin",
                    operation=None,
                    builtin=builtin,
                    import_=None,
                )
            )

        uncovered_omitted_spans = [
            span for span in omitted_budgeted_spans if not _is_span_inside_parsed_spans(span, parsed_snippet_spans)
        ]
        if source_start_budget_exceeded and bounded_high_risk_calls is None:
            findings.append(
                _embedded_python_analysis_incomplete_finding(
                    framework=framework,
                    context=context,
                    reason=_EMBEDDED_PYTHON_SNIPPET_LIMIT_REASON,
                    message=("Embedded Python/JIT analysis incomplete: source-start probe budget was exceeded"),
                    omitted_snippets=1,
                    candidates_count=len(matches) + 1,
                )
            )
        elif uncovered_omitted_spans:
            findings.append(
                _embedded_python_analysis_incomplete_finding(
                    framework=framework,
                    context=context,
                    reason=_EMBEDDED_PYTHON_SNIPPET_LIMIT_REASON,
                    message=("Embedded Python/JIT analysis incomplete: candidate snippet budget was exceeded"),
                    omitted_snippets=len(uncovered_omitted_spans),
                    candidates_count=len(matches),
                )
            )

        # Check for common code execution patterns in binary
        resolved_high_risk_calls = (bounded_high_risk_calls or set()) | snippet_high_risk_calls
        resolved_high_risk_calls.difference_update(bounded_suppressed_calls)
        resolved_builtin_calls = (bounded_builtin_calls or set()) | snippet_builtin_calls
        for pattern, description in CODE_EXECUTION_PATTERNS:
            raw_pattern_spans = [match.span() for match in re.finditer(pattern, bounded)]
            pattern_match = len(raw_pattern_spans) > 0
            raw_match_only_in_parsed_snippets = bool(parsed_snippet_spans) and not _has_raw_match_outside_parsed_spans(
                raw_pattern_spans, parsed_snippet_spans
            )
            pattern_builtin = _CODE_EXECUTION_PATTERN_BUILTINS.get(description)
            if pattern_builtin is not None:
                if pattern_builtin in resolved_builtin_calls:
                    pattern_match = True
                elif bounded_builtin_calls is not None or raw_match_only_in_parsed_snippets:
                    continue
            if description == _SUBPROCESS_CODE_EXECUTION_DESCRIPTION:
                resolved_subprocess_call = any(code == "S103" for _, code in resolved_high_risk_calls)
                if resolved_subprocess_call:
                    pattern_match = True
                elif bounded_high_risk_calls is not None or raw_match_only_in_parsed_snippets:
                    continue
            if description == _OS_CODE_EXECUTION_DESCRIPTION:
                resolved_os_process_call = any(code == "S101" for _, code in resolved_high_risk_calls)
                if resolved_os_process_call:
                    pattern_match = True
                elif bounded_high_risk_calls is not None or raw_match_only_in_parsed_snippets:
                    continue
            if description == _RUNPY_CODE_EXECUTION_DESCRIPTION:
                resolved_runpy_call = any(code == "S108" for _, code in resolved_high_risk_calls)
                if resolved_runpy_call:
                    pattern_match = True
                elif bounded_high_risk_calls is not None or raw_match_only_in_parsed_snippets:
                    continue
            if description == _WEBBROWSER_LAUNCH_DESCRIPTION:
                resolved_webbrowser_call = any(code == "S109" for _, code in resolved_high_risk_calls)
                if resolved_webbrowser_call:
                    pattern_match = True
                elif bounded_high_risk_calls is not None or raw_match_only_in_parsed_snippets:
                    continue
            if description == _CTYPES_NATIVE_LOADING_DESCRIPTION:
                resolved_ctypes_call = any(code == "S110" for _, code in resolved_high_risk_calls)
                if resolved_ctypes_call:
                    pattern_match = True
                elif bounded_high_risk_calls is not None or raw_match_only_in_parsed_snippets:
                    continue
            if pattern_match:  # Limit search size
                findings.append(
                    create_jit_finding(
                        message=description,
                        severity="CRITICAL",
                        context=context,
                        pattern=description,
                        recommendation="This pattern indicates potential code execution - review carefully",
                        confidence=0.8,
                        framework=framework,
                        code_snippet=None,
                        type="code_execution_pattern",
                        operation=None,
                        builtin=None,
                        import_=None,
                    )
                )

        return findings

    def _analyze_ast(
        self,
        tree: ast.AST,
        framework: str,
        context: str,
        *,
        resolved_dangerous_builtins: set[str] | None = None,
    ) -> list["JITScriptFinding"]:
        """Analyze Python AST for dangerous patterns.

        Args:
            tree: Python AST tree
            framework: The ML framework
            context: Context string

        Returns:
            List of findings from AST analysis
        """
        from modelaudit.models import JITScriptFinding

        findings: list[JITScriptFinding] = []
        dangerous_builtin_calls = (
            self._dangerous_builtin_calls_in_tree(tree)
            if resolved_dangerous_builtins is None
            else resolved_dangerous_builtins
        )

        class DangerousNodeVisitor(ast.NodeVisitor):
            def __init__(self) -> None:
                self.findings: list[JITScriptFinding] = []

            def visit_Import(self, node: ast.Import) -> None:
                for alias in node.names:
                    if alias.name in DANGEROUS_IMPORTS:
                        self.findings.append(
                            create_jit_finding(
                                message=f"AST analysis: Dangerous import '{alias.name}'",
                                severity="CRITICAL",
                                context=context,
                                pattern=None,
                                recommendation="Remove dangerous imports to prevent code execution",
                                confidence=0.9,
                                framework=framework,
                                code_snippet=None,
                                type="ast_dangerous_import",
                                operation=None,
                                builtin=None,
                                import_=alias.name,
                            )
                        )
                self.generic_visit(node)

            def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
                if node.module and node.module in DANGEROUS_IMPORTS:
                    self.findings.append(
                        create_jit_finding(
                            message=f"AST analysis: Dangerous import from '{node.module}'",
                            severity="CRITICAL",
                            context=context,
                            pattern=None,
                            recommendation="Remove dangerous imports to prevent code execution",
                            confidence=0.9,
                            framework=framework,
                            code_snippet=None,
                            type="ast_dangerous_import",
                            operation=None,
                            builtin=None,
                            import_=node.module,
                        )
                    )
                self.generic_visit(node)

            def visit_Call(self, node: ast.Call) -> None:
                # Check for dangerous function calls
                if isinstance(node.func, ast.Name) and node.func.id in dangerous_builtin_calls:
                    self.findings.append(
                        create_jit_finding(
                            message=f"AST analysis: Dangerous function call '{node.func.id}'",
                            severity="CRITICAL",
                            context=context,
                            pattern=None,
                            recommendation="Remove dangerous function calls to prevent code execution",
                            confidence=0.9,
                            framework=framework,
                            code_snippet=None,
                            type="ast_dangerous_call",
                            operation=None,
                            builtin=node.func.id,
                            import_=None,
                        )
                    )
                self.generic_visit(node)

        visitor = DangerousNodeVisitor()
        visitor.visit(tree)
        findings.extend(visitor.findings)

        return findings

    def scan_advanced_torchscript_vulnerabilities(self, data: bytes, context: str = "") -> list["JITScriptFinding"]:
        """Advanced TorchScript vulnerability scanning for sophisticated attacks"""
        findings: list[JITScriptFinding] = []

        try:
            text_data = data.decode("utf-8", errors="ignore")
        except Exception:
            text_data = str(data)

        # 1. TorchScript serialization injection attacks
        serialization_injection_patterns = [
            (r"torch\.jit\.save.*exec\s*\(", "TorchScript save with exec injection"),
            (r"torch\.jit\.load.*eval\s*\(", "TorchScript load with eval injection"),
            (r"torch\.save.*__reduce__", "PyTorch save with reduce injection"),
            (r"torch\.load.*weights_only\s*=\s*False", "Unsafe torch.load without weights_only protection"),
            (r"pickle\.loads.*torch", "Unsafe pickle deserialization with torch"),
        ]

        for pattern, description in serialization_injection_patterns:
            matches = re.findall(pattern, text_data, re.IGNORECASE)
            if matches:
                findings.append(
                    create_jit_finding(
                        type="torchscript_serialization_injection",
                        severity="CRITICAL",
                        pattern=pattern,
                        message=f"TorchScript serialization vulnerability: {description}",
                        context=context,
                        recommendation="Use safe serialization methods and validate all model sources",
                        confidence=0.9,
                        framework="TorchScript",
                        code_snippet=None,
                        operation=None,
                        builtin=None,
                        import_=None,
                    )
                )

        # 2. TorchScript module manipulation attacks
        module_manipulation_patterns = [
            (r"torch\.jit\.script\s*\(\s*lambda", "Lambda script compilation"),
            (r"torch\.jit\.trace.*exec", "Trace with exec injection"),
            (r"torch\.nn\.Module.*__getattr__.*exec", "Module attribute injection"),
            (r"torch\.jit\.CompilationUnit.*exec", "Compilation unit injection"),
            (r"torch\.jit\.script_method.*eval", "Script method with eval"),
            (r"torch\.jit\.unused.*__import__", "Unused decorator bypass"),
        ]

        for pattern, description in module_manipulation_patterns:
            matches = re.findall(pattern, text_data, re.IGNORECASE | re.DOTALL)
            if matches:
                findings.append(
                    create_jit_finding(
                        type="torchscript_module_manipulation",
                        severity="HIGH",
                        pattern=pattern,
                        message=f"TorchScript module manipulation: {description}",
                        context=context,
                        recommendation="Review model architecture for unauthorized module modifications",
                        confidence=0.8,
                        framework="TorchScript",
                        code_snippet=None,
                        operation=None,
                        builtin=None,
                        import_=None,
                    )
                )

        # 3. TorchScript graph manipulation
        graph_manipulation_patterns = [
            (r"torch\.jit\.freeze.*add_module", "Graph freeze with module injection"),
            (r"torch\.jit\.optimize_for_inference.*exec", "Inference optimization with exec"),
            (r"torch\.fx\.symbolic_trace.*eval", "FX tracing with eval injection"),
            (r"torch\.fx\.replace_pattern.*__import__", "FX pattern replacement with import"),
            (r"torch\.jit\.fuse.*system", "JIT fusion with system call"),
        ]

        for pattern, description in graph_manipulation_patterns:
            matches = re.findall(pattern, text_data, re.IGNORECASE | re.DOTALL)
            if matches:
                findings.append(
                    create_jit_finding(
                        type="torchscript_graph_manipulation",
                        severity="HIGH",
                        message=f"TorchScript graph manipulation: {description}",
                        pattern=pattern,
                        context=context,
                        recommendation="Validate model graph integrity and compilation process",
                        confidence=0.8,
                        framework="TorchScript",
                        code_snippet=None,
                        operation=None,
                    )
                )

        # 4. TorchScript bytecode injection
        bytecode_injection_patterns = [
            (r"torch\.jit\.get_jit_operator.*exec", "JIT operator with exec"),
            (r"torch\.ops\.aten\..*exec", "ATEN operator with exec"),
            (r"torch\.ops\.torchscript\..*eval", "TorchScript op with eval"),
            (r"torch\.jit\.ScriptFunction.*compile", "Script function with compile"),
            (r"torch\.jit\.mobile\..*exec", "Mobile JIT with exec"),
        ]

        for pattern, description in bytecode_injection_patterns:
            matches = re.findall(pattern, text_data, re.IGNORECASE)
            if matches:
                findings.append(
                    create_jit_finding(
                        type="torchscript_bytecode_injection",
                        severity="CRITICAL",
                        message=f"TorchScript bytecode injection: {description}",
                        pattern=pattern,
                        context=context,
                        recommendation="This indicates potential code injection at the bytecode level",
                        confidence=0.9,
                        framework="TorchScript",
                        code_snippet=None,
                        operation=None,
                    )
                )

        # 5. TorchScript CUDA/backend exploitation
        backend_exploitation_patterns = [
            (r"torch\.cuda\..*exec", "CUDA operations with exec"),
            (r"torch\.backends\..*eval", "Backend configuration with eval"),
            (r"torch\.distributed\..*system", "Distributed operations with system calls"),
            (r"torch\.multiprocessing\..*exec", "Multiprocessing with exec"),
            (r"torch\.profiler\..*eval", "Profiler with eval injection"),
        ]

        for pattern, description in backend_exploitation_patterns:
            matches = re.findall(pattern, text_data, re.IGNORECASE)
            if matches:
                findings.append(
                    create_jit_finding(
                        type="torchscript_backend_exploitation",
                        severity="HIGH",
                        message=f"TorchScript backend exploitation: {description}",
                        pattern=pattern,
                        context=context,
                        recommendation="Review backend operations for security vulnerabilities",
                        confidence=0.8,
                        framework="TorchScript",
                        code_snippet=None,
                        operation=None,
                    )
                )

        # 6. TorchScript hook and callback injection
        hook_injection_patterns = [
            (r"torch\.nn\.utils\.hooks\..*exec", "Hook with exec injection"),
            (r"register_.*_hook.*eval", "Hook registration with eval"),
            (r"register_forward_hook.*__import__", "Forward hook with import"),
            (r"register_backward_hook.*system", "Backward hook with system call"),
            (r"register_module_.*_hook.*exec", "Module hook with exec"),
        ]

        for pattern, description in hook_injection_patterns:
            matches = re.findall(pattern, text_data, re.IGNORECASE | re.DOTALL)
            if matches:
                findings.append(
                    create_jit_finding(
                        type="torchscript_hook_injection",
                        severity="CRITICAL",
                        message=f"TorchScript hook injection: {description}",
                        pattern=pattern,
                        context=context,
                        recommendation="Hooks can execute arbitrary code - review all hook registrations",
                        confidence=0.9,
                        framework="TorchScript",
                        code_snippet=None,
                        operation=None,
                    )
                )

        # 7. Check for obfuscated TorchScript code
        obfuscation_patterns = [
            (r"\\x[0-9a-fA-F]{2}.*torch", "Hex-encoded TorchScript references"),
            (r"base64.*decode.*torch", "Base64-encoded TorchScript code"),
            (r"chr\(.*\).*torch", "Character-encoded TorchScript strings"),
            (r"eval\(.*compile.*torch", "Double-encoded TorchScript execution"),
        ]

        for pattern, description in obfuscation_patterns:
            matches = re.findall(pattern, text_data, re.IGNORECASE | re.DOTALL)
            if matches:
                findings.append(
                    create_jit_finding(
                        type="torchscript_obfuscation",
                        severity="WARNING",
                        message=f"Obfuscated TorchScript code: {description}",
                        pattern=pattern,
                        context=context,
                        recommendation="Obfuscated code may hide malicious functionality",
                        confidence=0.7,
                        framework="TorchScript",
                        code_snippet=None,
                        operation=None,
                    )
                )

        # 8. TorchScript version-specific vulnerability patterns
        version_vulnerabilities = [
            (r"torch\.load.*map_location.*exec", "Map location with code execution"),
            (r"torch\.serialization\..*exec", "Serialization with exec pattern"),
            (r"torch\._C\..*eval", "Internal C++ interface with eval"),
        ]

        for pattern, description in version_vulnerabilities:
            matches = re.findall(pattern, text_data, re.IGNORECASE | re.DOTALL)
            if matches:
                findings.append(
                    create_jit_finding(
                        type="torchscript_version_vulnerability",
                        severity="CRITICAL",
                        message=f"Version-specific vulnerability: {description}",
                        pattern=pattern,
                        context=context,
                        recommendation="Update PyTorch version and review loading patterns",
                        confidence=0.9,
                        framework="TorchScript",
                        code_snippet=None,
                        operation=None,
                    )
                )

        return findings

    def scan_model(self, data: bytes, model_type: str = "unknown", context: str = "") -> list["JITScriptFinding"]:
        """Main entry point to scan a model for JIT/Script code execution risks.

        Args:
            data: Binary model data
            model_type: Type of model (pytorch, tensorflow, onnx, etc.)
            context: Context string for reporting

        Returns:
            List of all findings
        """
        findings = []

        # Auto-detect model type if unknown
        if model_type == "unknown":
            if b"TorchScript" in data or b"torch.jit" in data or b"pytorch" in data:
                model_type = "pytorch"
            elif b"tensorflow" in data or b"saved_model.pb" in data:
                model_type = "tensorflow"
            elif b"onnx" in data or b"ai.onnx" in data:
                model_type = "onnx"

        source_like_embedded_python = (
            _has_source_like_embedded_python_start(data)
            if model_type == "pickle"
            or (
                model_type in ["pytorch", "torchscript", "unknown"] and len(data) <= _EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT
            )
            else False
        )
        model_specific_embedded_python_fully_scanned = False
        model_specific_embedded_python_prefix_scanned = False

        # Scan based on model type
        if model_type in ["pytorch", "torchscript"]:
            torchscript_source_like_embedded_python = (
                source_like_embedded_python
                if len(data) <= _EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT
                else _has_source_like_embedded_python_start(data)
            )
            findings.extend(
                self.scan_torchscript(
                    data,
                    context,
                    source_like_embedded_python=torchscript_source_like_embedded_python,
                )
            )
            findings.extend(self.scan_advanced_torchscript_vulnerabilities(data, context))
            model_specific_embedded_python_prefix_scanned = torchscript_source_like_embedded_python
            model_specific_embedded_python_fully_scanned = (
                source_like_embedded_python and len(data) <= _EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT
            )

        if model_type in ["tensorflow", "tf", "keras"]:
            findings.extend(self.scan_tensorflow(data, context))
            model_specific_embedded_python_fully_scanned = (
                len(data) <= _EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT
                and (b"SavedFunction" in data or b"saved_model.pb" in data)
                and (b"python_function" in data or b"function_spec" in data)
                and _has_source_like_embedded_python_start(data)
            )

        if model_type == "onnx":
            findings.extend(self.scan_onnx(data, context))

        if model_type == "pickle" and source_like_embedded_python:
            findings.extend(self._extract_and_check_python_code(data, "Generic Python", context))
            model_specific_embedded_python_fully_scanned = len(data) <= _EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT

        # Always check for generic dangerous patterns
        # Only run fallback scanners if model type is truly unknown
        # Don't run fallback on known types (pytorch, tensorflow, onnx) even if they have no findings
        # because that causes false positives (e.g. TorchScript patterns matching ONNX metadata)
        if model_type == "unknown":
            # Check all frameworks if type is unknown
            findings.extend(self.scan_torchscript(data, context))
            findings.extend(self.scan_advanced_torchscript_vulnerabilities(data, context))
            findings.extend(self.scan_tensorflow(data, context))
            findings.extend(self.scan_onnx(data, context))
            model_specific_embedded_python_fully_scanned = len(data) <= _EMBEDDED_PYTHON_EXTRACT_BYTE_LIMIT and (
                source_like_embedded_python
                or (
                    (b"SavedFunction" in data or b"saved_model.pb" in data)
                    and (b"python_function" in data or b"function_spec" in data)
                    and _has_source_like_embedded_python_start(data)
                )
            )

        dangerous_python_source = self._looks_like_dangerous_python_source(data)
        if not model_specific_embedded_python_fully_scanned and dangerous_python_source:
            findings.extend(
                self._extract_and_check_python_code(
                    data,
                    "Generic Python",
                    context,
                    include_full_source=True,
                )
            )
        elif not dangerous_python_source and (
            not model_specific_embedded_python_fully_scanned or any(marker in data[2:] for marker in (b"\x00", b"\xff"))
        ):
            prioritized_snippets_by_window: dict[int, list[_SelectedEmbeddedPythonCandidate]] = {}
            extraction_windows = _embedded_python_extraction_windows(data)
            if self._looks_like_framed_dangerous_python_source(
                data,
                prioritized_snippets_by_window,
                extraction_windows=extraction_windows,
            ):
                for window_index, (window, include_full_source) in enumerate(extraction_windows):
                    if (
                        model_specific_embedded_python_prefix_scanned
                        and not include_full_source
                        and window == data[: len(window)]
                    ):
                        continue
                    findings.extend(
                        self._extract_and_check_python_code(
                            window,
                            "Generic Python",
                            context,
                            include_full_source=include_full_source,
                            prioritized_snippets=prioritized_snippets_by_window.get(window_index),
                        )
                    )

        return findings


def detect_jit_script_risks(file_path: str, max_size: int = 500 * 1024 * 1024) -> list["JITScriptFinding"]:
    """Convenience function to scan a file for JIT/Script execution risks.

    Args:
        file_path: Path to the model file to scan
        max_size: Maximum file size to scan (default 500MB)

    Returns:
        List of detected risks
    """
    import os

    if not os.path.exists(file_path):
        return [
            create_jit_finding(
                message=f"File not found: {file_path}",
                severity="WARNING",
                context=file_path,
                pattern=None,
                recommendation="Verify the file path is correct",
                confidence=1.0,
                framework=None,
                code_snippet=None,
                type="error",
                operation=None,
                builtin=None,
                import_=None,
            )
        ]

    file_size = os.path.getsize(file_path)
    if file_size > max_size:
        return [
            create_jit_finding(
                message=f"File too large: {file_size} bytes (max: {max_size})",
                severity="INFO",
                context=file_path,
                pattern=None,
                recommendation="Consider increasing the max_size parameter for large model files",
                confidence=1.0,
                framework=None,
                code_snippet=None,
                type="error",
                operation=None,
                builtin=None,
                import_=None,
            )
        ]

    # Detect model type from extension
    ext = os.path.splitext(file_path)[1].lower()
    model_type = "unknown"
    if ext in [".pt", ".pth", ".pts", ".torchscript"]:
        model_type = "pytorch"
    elif ext in [".pb", ".h5", ".keras", ".savedmodel"]:
        model_type = "tensorflow"
    elif ext in [".onnx"]:
        model_type = "onnx"

    detector = JITScriptDetector()

    with open(file_path, "rb") as f:
        data = f.read()

    return detector.scan_model(data, model_type, file_path)
