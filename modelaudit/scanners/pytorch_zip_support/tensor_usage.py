"""Recognize plain protocol-2 PyTorch tensor and optimizer state without unpickling it."""

import pickletools
import re
from collections.abc import Callable, Iterator, Mapping

_INTEGER = {"BININT", "BININT1", "BININT2"}
_SCALAR = _INTEGER | {"BINUNICODE", "NONE", "NEWFALSE", "NEWTRUE", "BINFLOAT"}
_REBUILD = ("GLOBAL", "torch._utils _rebuild_tensor_v2")
_STORAGE_WIDTHS = {"torch ByteStorage": 1, "torch FloatStorage": 4, "torch HalfStorage": 2}
_Token = tuple[str, object]


def _tokens(data: bytes, check_timeout: Callable[[], bool]) -> Iterator[_Token]:
    # Only names and strings may be reused. In particular, a storage, hooks
    # object or argument tuple must not escape its tensor expression via GET.
    memo: dict[int, _Token] = {}
    token: _Token = ("", None)
    for count, (op, arg, pos) in enumerate(pickletools.genops(data)):
        if count % 1024 == 0:
            check_timeout()
        if op.name in {"BINPUT", "LONG_BINPUT"}:
            if arg != len(memo) or token[0] in {"PROTO", "MARK"}:
                raise ValueError
            memo[arg] = token
            continue
        if op.name in {"BINGET", "LONG_BINGET"}:
            if not isinstance(arg, int):
                raise ValueError
            token = memo[arg]
            if token[0] not in {"GLOBAL", "BINUNICODE"}:
                raise ValueError
        else:
            if op.name == "GLOBAL" and (
                not isinstance(arg, str) or not data.startswith(b"c" + arg.replace(" ", "\n").encode() + b"\n", pos)
            ):
                raise ValueError
            if op.name == "STOP" and pos != len(data) - 1:
                raise ValueError
            token = (op.name, arg)
        yield token


def _integer(token: _Token) -> int:
    op, value = token
    if op not in _INTEGER or not isinstance(value, int) or value < 0:
        raise ValueError
    return value


def _dimensions(tokens: Iterator[_Token]) -> list[int]:
    dims: list[int] = []
    token = next(tokens)
    if token[0] == "MARK":
        token = next(tokens)
        while token[0] in _INTEGER:
            dims.append(_integer(token))
            token = next(tokens)
        if not dims or token[0] != "TUPLE":
            raise ValueError
        return dims
    while token[0] in _INTEGER and len(dims) < 3:
        dims.append(_integer(token))
        token = next(tokens)
    if token[0] != ("EMPTY_TUPLE", "TUPLE1", "TUPLE2", "TUPLE3")[len(dims)]:
        raise ValueError
    return dims


def _tensor(tokens: Iterator[_Token], sizes: Mapping[str, int], *, legacy: bool = False) -> bool:
    # The only consumer of BINPERSID is _rebuild_tensor_v2. No custom hooks,
    # storage classes, device tags or out-of-bounds views qualify.
    if next(tokens)[0] != "MARK" or next(tokens)[0] != "MARK" or next(tokens) != ("BINUNICODE", "storage"):
        return False
    storage_op, storage_type = next(tokens)
    if storage_op != "GLOBAL" or not isinstance(storage_type, str) or storage_type not in _STORAGE_WIDTHS:
        return False
    key_op, key = next(tokens)
    loc_op, location = next(tokens)
    size = _integer(next(tokens))
    if (
        key_op != "BINUNICODE"
        or not isinstance(key, str)
        or sizes.get(key) != size * _STORAGE_WIDTHS[storage_type]
        or loc_op != "BINUNICODE"
        or not isinstance(location, str)
        # PyTorch device indices fit in three digits. Bound work on reused memo strings.
        or not re.fullmatch(r"cpu|cuda:[0-9]{1,3}", location)
        or (legacy and next(tokens)[0] != "NONE")  # No legacy storage view.
        or next(tokens)[0] != "TUPLE"
        or next(tokens)[0] != "BINPERSID"
    ):
        return False
    offset = _integer(next(tokens))
    dims, strides = _dimensions(tokens), _dimensions(tokens)
    if len(dims) != len(strides) or offset >= size or 0 in dims:
        return False
    if offset + sum((d - 1) * s for d, s in zip(dims, strides, strict=True)) >= size:
        return False
    if next(tokens)[0] not in {"NEWFALSE", "NEWTRUE"}:
        return False
    if legacy:
        if next(tokens)[0] != "NONE":
            return False
    elif not _empty_ordered_dict(tokens):
        return False
    return next(tokens)[0] == "TUPLE" and next(tokens)[0] == "REDUCE"


def _empty_ordered_dict(tokens: Iterator[_Token]) -> bool:
    return (
        next(tokens) == ("GLOBAL", "collections OrderedDict")
        and next(tokens)[0] == "EMPTY_TUPLE"
        and next(tokens)[0] == "REDUCE"
    )


def _is_tensor_state_dict(
    data: bytes, sizes: Mapping[str, int], check_timeout: Callable[[], bool], *, legacy: bool
) -> bool:
    """Verify the full state dict before trusting any of its storage members."""
    tokens = _tokens(data, check_timeout)
    try:
        if next(tokens) != ("PROTO", 2) or not _empty_ordered_dict(tokens) or next(tokens)[0] != "MARK":
            return False
        key = next(tokens)
        if key[0] != "BINUNICODE":
            return False
        while key[0] == "BINUNICODE":
            if next(tokens) != _REBUILD or not _tensor(tokens, sizes, legacy=legacy):
                return False
            key = next(tokens)
        if key[0] != "SETITEMS":
            return False
        state = next(tokens)
        if state[0] == "STOP":
            return True
        # Only OrderedDict._metadata with literal per-module versions may use BUILD.
        if (
            state[0] != "EMPTY_DICT"
            or next(tokens) != ("BINUNICODE", "_metadata")
            or not _empty_ordered_dict(tokens)
            or next(tokens)[0] != "MARK"
        ):
            return False
        while (key := next(tokens))[0] == "BINUNICODE":
            if next(tokens)[0] != "EMPTY_DICT" or next(tokens) != ("BINUNICODE", "version"):
                return False
            _integer(next(tokens))
            if next(tokens)[0] != "SETITEM":
                return False
        return (
            key[0] == "SETITEMS"
            and next(tokens)[0] == "SETITEM"
            and next(tokens)[0] == "BUILD"
            and next(tokens)[0] == "STOP"
        )
    except (ValueError, KeyError, IndexError, StopIteration, UnicodeError, OverflowError):
        return False


def is_legacy_tensor_state_dict(data: bytes, sizes: Mapping[str, int], check_timeout: Callable[[], bool]) -> bool:
    """Recognize the entire object stream after validating legacy storage records and boundaries."""
    return _is_tensor_state_dict(data, sizes, check_timeout, legacy=True)


def uses_only_raw_tensors(data: bytes, sizes: Mapping[str, int], check_timeout: Callable[[], bool]) -> bool:
    """Only called after bounded, complete PID/size validation of the same data.pkl."""
    # Outside a tensor expression accept only literal containers and scalars.
    # Unknown instructions, malformed stacks and additional streams fail closed.
    if not data.startswith(b"\x80\x02"):
        return False
    if data.startswith(b"\x80\x02ccollections\nOrderedDict\n") and _is_tensor_state_dict(
        data, sizes, check_timeout, legacy=False
    ):
        return True
    tokens = _tokens(data, check_timeout)
    stack: list[str] = []
    marks: list[int] = []
    found_tensor = False
    try:
        next(tokens)  # PROTO 2
        for token in tokens:
            op = token[0]
            if token == _REBUILD:
                if not _tensor(tokens, sizes):
                    return False
                found_tensor = True
                stack.append("tensor")
            elif op in _SCALAR or op in {"EMPTY_LIST", "EMPTY_DICT", "EMPTY_TUPLE"}:
                stack.append(op)
            elif op in {"TUPLE1", "TUPLE2", "TUPLE3"}:
                n = int(op[-1])
                if len(stack) - (marks[-1] if marks else 0) < n:
                    return False
                del stack[-n:]
                stack.append("tuple")
            elif op == "MARK":
                marks.append(len(stack))
            elif op in {"SETITEMS", "APPENDS"}:
                start = marks.pop()
                if start <= (marks[-1] if marks else 0):
                    return False
                if op == "SETITEMS":
                    if stack[start - 1] != "EMPTY_DICT" or (len(stack) - start) % 2:
                        return False
                    if any(k not in _INTEGER and k != "BINUNICODE" for k in stack[start::2]):
                        return False
                elif stack[start - 1] != "EMPTY_LIST":
                    return False
                del stack[start:]
            elif op == "STOP":
                return found_tensor and not marks and len(stack) == 1
            else:
                return False
    except (ValueError, KeyError, IndexError, StopIteration, UnicodeError, OverflowError):
        return False
    return False
