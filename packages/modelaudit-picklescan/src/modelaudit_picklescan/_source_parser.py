"""Parse companion text without exposing the caller's import path to CPython."""

from __future__ import annotations

import ast
import marshal
import os
import re
import subprocess
import symtable
import sys
import threading
from collections.abc import Iterator
from contextlib import closing, contextmanager, suppress
from contextvars import ContextVar
from time import monotonic
from typing import Any, NamedTuple, cast

_WORKER = os.path.abspath(__file__)
_FSDECODE = os.fsdecode
_MAX_SOURCE_CHARS = 1 << 20
_MAX_TERMS = 1 << 17
_MAX_LINES = 1 << 15
_MAX_NODES = 1 << 16
_MAX_FIELD_BYTES = 8 << 20
_MAX_REPLY = 64 << 20
# Probe the effective compiler setting, including PYTHONNODEBUGRANGES.
_DEBUG_FLAGS = (
    [] if any(pos[2] is not None for pos in compile("0", "", "eval").co_positions()) else ["-X", "no_debug_ranges"]
)


_DEADLINE: ContextVar[float | None] = ContextVar("source_analysis_deadline", default=None)


@contextmanager
def scan_budget(deadline: float) -> Iterator[None]:
    """Nested ZIP members share the outer scan's remaining time."""
    outer = _DEADLINE.get()
    token = _DEADLINE.set(deadline if outer is None else min(outer, deadline))
    try:
        yield
    finally:
        _DEADLINE.reset(token)


def worker_timeout() -> float:
    deadline = _DEADLINE.get()
    remaining = 10.0 if deadline is None else deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("source analysis exceeded the scan deadline")
    return min(10.0, remaining)


def compiler_helpers_unneeded(source: str) -> bool:
    # CPython may import _pylong on long decimal literals if the usual
    # integer conversion bound has been relaxed.
    digits = sys.get_int_max_str_digits()
    return source.isascii() and "\\N" not in source and (len(source) <= 4300 or 0 < digits <= 4300)


def check_source_size(source: str) -> None:
    """Bound dense input before CPython builds a syntax tree."""
    if len(source) > _MAX_SOURCE_CHARS:
        raise ValueError("source text exceeds analysis limit")
    if len(source) >= _MAX_LINES:
        lines = source.count("\n") + source.count("\r") - source.count("\r\n")
        if lines + int(not source.endswith(("\r", "\n"))) > _MAX_LINES:
            raise ValueError("source line count exceeds analysis limit")
    # Include punctuation in comments, but charge decorative hash marks
    # as a run. Tokenization here could itself load compiler helpers.
    if len(source) > _MAX_TERMS:
        for count, _ in enumerate(re.finditer(r"\w+|#+|[^\w\s]", source)):
            if count >= _MAX_TERMS:
                raise ValueError("source complexity exceeds analysis limit")


class InvalidSource(SyntaxError):
    """The worker completed and rejected the companion syntax."""


class Binding(NamedTuple):
    is_global: bool
    is_assigned: bool
    is_imported: bool


# AST fields contain scalars, child nodes, or flat lists of either. Store
# child indices in one-element tuples so marshal depth is independent of
# expression depth. Parents always precede their children.
def _pack(root: ast.AST) -> list[tuple[str, dict[str, Any]]]:
    nodes = [root]
    remaining = _MAX_FIELD_BYTES

    def charge(size: int) -> None:
        nonlocal remaining
        remaining -= size
        if remaining < 0:
            raise ValueError("source fields exceed analysis limit")

    def encode(item: Any) -> Any:
        if isinstance(item, ast.AST):
            if len(nodes) >= _MAX_NODES:
                raise ValueError("source tree exceeds analysis limit")
            nodes.append(item)
            return (len(nodes) - 1,)
        if isinstance(item, list):
            charge(8 * len(item))
            return [encode(child) for child in item]
        if isinstance(item, (str, bytes, int)):
            charge(sys.getsizeof(item))
        return item

    return [
        (
            type(node).__name__,
            {key: encode(value) for key, value in vars(node).items()},
        )
        for node in nodes
    ]


def _unpack(records: list[tuple[str, dict[str, Any]]]) -> ast.AST:
    if len(records) > _MAX_NODES:
        raise ValueError("source tree exceeds analysis limit")
    nodes: list[ast.AST] = []

    def decode(item: Any) -> Any:
        return nodes[len(records) - 1 - item[0]] if isinstance(item, tuple) else item

    for name, fields in reversed(records):
        node = getattr(ast, name)
        if not issubclass(node, ast.AST):
            raise ValueError("invalid syntax tree")
        nodes.append(
            node(
                **{
                    key: list(map(decode, value)) if isinstance(value, list) else decode(value)
                    for key, value in fields.items()
                }
            )
        )
    return nodes[-1]


# Wheel ownership needs only the rows describing the resolved module chain.
# Distribution.files imports csv lazily and can also read arbitrary special
# files. Keep discovery and decoding here, using the caller's paths as data.
_Records = tuple[str, dict[str, tuple[str, str]]]
_MAX_RECORD_BYTES = 8 << 20


def _distribution_records(root: str, paths: list[str], origins: tuple[str, ...]) -> _Records | None:
    import csv
    import io
    import stat
    from importlib.metadata import Distribution
    from pathlib import Path

    try:
        dist = next(iter(Distribution.discover(name=root, path=paths)), None)
        metadata = getattr(dist, "_path", None)
        if not isinstance(metadata, Path) or not metadata.name.endswith(".dist-info"):
            return None
        directory = metadata.parent.resolve()
        wanted = {Path(origin).resolve().relative_to(directory).as_posix() for origin in origins}
        if len(wanted) != len(origins) or metadata.resolve().parent != directory:
            return None
        record = metadata / "RECORD"
        if not record.is_file() or record.is_symlink():
            return None
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(record, flags), "rb") as fp:
            info = os.fstat(fp.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_RECORD_BYTES:
                return None
            data = fp.read(_MAX_RECORD_BYTES + 1)
            if len(data) != info.st_size or os.fstat(fp.fileno()).st_mtime_ns != info.st_mtime_ns:
                return None
        found: dict[str, tuple[str, str]] = {}
        for name, digest, size in csv.reader(io.StringIO(data.decode("utf-8"), newline=""), strict=True):
            if name in wanted:
                if name in found:
                    return None
                found[name] = digest, size
        return (str(directory), found) if found.keys() == wanted else None
    except (csv.Error, OSError, RuntimeError, ValueError):
        return None


def distribution_records(root: str, origins: tuple[str, ...]) -> _Records | None:
    if type(sys.path) is not list or any(type(path) is not str for path in sys.path):
        return None
    return cast(_Records | None, _run("records", "", root, (sys.path[:], origins)))


MAX_FINALLY_EXPANSION = 64 * 1024


def excessive_finally_expansion(source: str, tree: ast.Module, remaining: int) -> bool:
    lines = source.encode().splitlines()
    # Repeated compiler warnings can quote a whole decoded source line.
    base_cost = 1 + max(map(len, lines), default=0) // 1024

    def count(node: ast.AST) -> tuple[int, int, int]:
        nonlocal remaining
        size = base_cost
        returns = int(isinstance(node, ast.Return))
        jumps = int(isinstance(node, ast.Break | ast.Continue))
        final_size = final_returns = final_jumps = 0
        for field_name, value in ast.iter_fields(node):
            for child in value if isinstance(value, list) else (value,):
                if not isinstance(child, ast.AST):
                    # One node can contain many import components or nonlocal names.
                    if isinstance(child, str | bytes):
                        size += len(child)
                    elif isinstance(child, int):
                        size += child.bit_length() // 8
                    continue
                child_size, child_returns, child_jumps = count(child)
                if remaining < 0:
                    return 0, 0, 0
                if field_name == "finalbody":
                    final_size += child_size
                    final_returns += child_returns
                    final_jumps += child_jumps
                    continue
                size += child_size
                returns += child_returns
                # A loop consumes its body's jumps, but not jumps from its else clause.
                if field_name != "body" or not isinstance(node, ast.For | ast.AsyncFor | ast.While):
                    jumps += child_jumps
        # CPython emits the finalizer on normal and exceptional paths and
        # can inline it at each early exit. Nested copies multiply.
        if final_size:
            copies = 2 + returns + jumps
            remaining -= (copies - 1) * final_size
            size += copies * final_size
            returns += copies * final_returns
            jumps += copies * final_jumps
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            returns = jumps = 0
        return size, returns, jumps

    count(tree)
    return remaining < 0


def _validate(source: str, filename: str, tree: ast.Module | None = None) -> None:
    if "finally" in source:
        tree = tree or ast.parse(source, filename)
        if excessive_finally_expansion(source, tree, MAX_FINALLY_EXPANSION):
            raise ValueError("source finalizer expansion exceeds analysis limit")
    compile(tree or source, filename, "exec", dont_inherit=True)


def _analyze(operation: str, source: str, filename: str, argument: Any) -> Any:
    if operation == "records":
        return _distribution_records(filename, *argument)
    if operation == "validate":
        _validate(source, filename)
        return None
    if operation == "parse":
        tree = ast.parse(source, filename)
        if argument:
            _validate(source, filename, tree)
        return _pack(tree)
    if operation == "compile":
        optimize, retained = argument
        code = compile(source, filename, "exec", dont_inherit=True, optimize=optimize)
        # CPython 3.15 py_compile and importlib can differ in the root FLAG_REF.
        if retained:
            retained_code = code
            return marshal.dumps(retained_code)
        return marshal.dumps(code)

    if operation == "getter":
        getter = cast(ast.FunctionDef, _unpack(argument))
        scope = symtable.symtable(ast.unparse(getter), filename, "exec")
        while scope.get_type() != "function":
            children = [child for child in scope.get_children() if child.get_name() == getter.name]
            if not children:
                return None
            scope = children[0]
        return {
            symbol.get_name(): (symbol.is_global(), symbol.is_assigned(), symbol.is_imported())
            for symbol in scope.get_symbols()
        }

    if operation != "readers":
        raise ValueError("unknown source analysis operation")
    readers: set[tuple[str, int]] = set()
    pending = [symtable.symtable(source, filename, "exec")]
    while pending:
        scope = pending.pop()
        pending.extend(scope.get_children())
        if scope.get_type() == "function":
            for name in argument.intersection(scope.get_identifiers()):
                symbol = scope.lookup(name)
                if symbol.is_global() and symbol.is_referenced():
                    readers.add((scope.get_name(), scope.get_lineno()))
                    break
    return frozenset(readers)


def _command() -> list[str]:
    # Popen's Windows argument quoting invokes os.fsdecode even on strings.
    if os.fsdecode is not _FSDECODE:
        raise ValueError("untrusted process argument decoder")
    int_limit = f"int_max_str_digits={sys.get_int_max_str_digits()}"
    return [sys.executable, "-I", "-S", "-B", "-Wignore", "-X", int_limit, *_DEBUG_FLAGS, _WORKER]


class TextParser:
    """One isolated parser per model inspection. Use close() even after a failed request."""

    def __init__(self, deadline: float) -> None:
        self._deadline = deadline
        self._proc: subprocess.Popen[bytes] | None = None
        self._closed = False
        self._remaining = _MAX_REPLY
        self._lock = threading.Lock()

    def close(self) -> None:
        self._closed = True
        if self._proc is not None:
            self._proc.kill()
            self._proc.wait()
            if self._proc.stdin is not None:
                with suppress(BrokenPipeError):
                    self._proc.stdin.close()
            if self._proc.stdout is not None:
                self._proc.stdout.close()
            self._proc = None

    def parse(self, text: str, filename: str, *, validate: bool = False) -> ast.Module:
        return cast(ast.Module, self._request("parse", text, filename, validate))

    def validate(self, text: str, filename: str) -> None:
        """Check syntax and compiler restrictions without transporting an AST."""
        self._request("validate", text, filename)

    def _request(self, operation: str, text: str, filename: str, argument: Any = None) -> Any:
        # Contexts can be copied across threads. Never interleave requests.
        with self._lock, scan_budget(self._deadline):
            if self._closed or len(text) + len(filename) > self._remaining:
                raise ValueError("model text parser unavailable or over budget")
            worker_timeout()
            check_source_size(text)
            request = marshal.dumps((operation, text, filename, argument))
            self._remaining -= len(request)
            if self._remaining < 0:
                raise ValueError("source analysis request exceeds budget")
            if self._proc is None:
                self._proc = subprocess.Popen(
                    _command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
                )
            proc = self._proc
            assert proc.stdin is not None and proc.stdout is not None
            watchdog = threading.Timer(worker_timeout(), proc.kill)
            watchdog.start()
            try:
                proc.stdin.write(request)
                proc.stdin.flush()
                header = proc.stdout.read(4)
                size = int.from_bytes(header, "big")
                if len(header) != 4 or not 0 < size <= self._remaining:
                    raise ValueError("source analysis reply missing or too large")
                self._remaining -= size
                response = proc.stdout.read(size)
                if len(response) != size:
                    raise ValueError("truncated source analysis reply")
            except BaseException:
                self.close()
                raise
            finally:
                watchdog.cancel()
                watchdog.join()
            reply = _decode_reply(response)
            if operation == "parse":
                reply = _unpack(reply)
                if not isinstance(reply, ast.Module):
                    raise ValueError("invalid syntax tree")
            worker_timeout()
            return reply


def _run(operation: str, source: str, filename: str, argument: Any = None) -> Any:
    # Discovery paths and source are data, never part of the command line.
    with closing(TextParser(monotonic() + worker_timeout())) as parser:
        return parser._request(operation, source, filename, argument)


def _decode_reply(response: bytes) -> Any:
    valid, reply = marshal.loads(response)
    if not valid:
        message, lineno, offset = reply
        error = InvalidSource(message)
        error.lineno = lineno
        error.offset = offset
        raise error
    return reply


def parse(source: str, filename: str, *, validate: bool = False) -> ast.Module:
    return cast(ast.Module, _run("parse", source, filename, validate))


def compile_bytes(source: str, filename: str, optimize: int, retained: bool = False) -> bytes:
    return cast(bytes, _run("compile", source, filename, (optimize, retained)))


def lazy_readers(source: str, filename: str, names: frozenset[str]) -> frozenset[tuple[str, int]]:
    return cast(frozenset[tuple[str, int]], _run("readers", source, filename, names))


def getter_bindings(getter: ast.AST, filename: str) -> dict[str, Binding] | None:
    bindings = _run("getter", "", filename, _pack(getter))
    return None if bindings is None else {name: Binding(*flags) for name, flags in bindings.items()}


def _respond() -> bytes:
    try:
        response = marshal.dumps((True, _analyze(*marshal.load(sys.stdin.buffer))))
    except SyntaxError as exc:
        # Preserve prefix recovery without returning source text or a traceback.
        message = "".join(ch for ch in exc.msg[:240] if ch.isprintable())
        response = marshal.dumps((False, (message, exc.lineno, exc.offset)))
    if len(response) > _MAX_REPLY:
        raise ValueError("source analysis reply exceeds limit")
    return response


if __name__ == "__main__":
    while True:
        try:
            response = _respond()
        except EOFError:
            break
        sys.stdout.buffer.write(len(response).to_bytes(4, "big"))
        sys.stdout.buffer.write(response)
        sys.stdout.buffer.flush()
        del response
