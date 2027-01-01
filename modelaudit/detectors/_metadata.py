"""Bounded, non-executing ownership checks for model metadata strings."""

import pickletools
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from io import BytesIO
from typing import Literal

from modelaudit.utils.file.detection import (
    _ONNX_MODEL_FIELD_WIRE_TYPES,
    _PICKLE_OPCODE_BY_BYTE,
    _looks_like_onnx_graph_proto_stream,
    _pickle_opcode_argument_end,
    _read_proto_varint,
    _skip_proto_value,
)

_MAX_PICKLE_BYTES = 10 * 1024 * 1024
_MAX_PICKLE_OPS = 100_000
_MAX_DATASET_PICKLE_OPS = 250_000
_MAX_DATASET_KEY_CHARS = 128
_PICKLE_NUMBER_OPS = frozenset({"INT", "BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4", "FLOAT", "BINFLOAT"})
_PICKLE_OTHER_SCALAR_OPS = frozenset({"NONE", "NEWTRUE", "NEWFALSE", "BINBYTES", "SHORT_BINBYTES", "BINBYTES8"})
_MAX_METADATA_VALUE_BYTES = 64 * 1024
_METADATA_KEYS = frozenset({"docs", "documentation", "license", "licence", "readme"})
_ONNX_METADATA_KEYS = _METADATA_KEYS | {"repository", "source", "url"}
_STRING_HEADERS = {"BINUNICODE": 5, "SHORT_BINUNICODE": 2, "BINUNICODE8": 9, "BINSTRING": 5, "SHORT_BINSTRING": 2}
_NON_TEXT_CONTROLS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


@dataclass(eq=False)
class _PickleValue:
    kind: str = "opaque"
    text: str | None = None
    span: tuple[int, int] | None = None
    children: list["_PickleValue"] = field(default_factory=list)
    metadata: bool = False
    escaped: bool = False


def _escape(value: _PickleValue) -> None:
    pending = [value]
    while pending:
        current = pending.pop()
        if not current.escaped:
            current.escaped = True
            pending.extend(current.children)


def _add_items(target: _PickleValue, values: list[_PickleValue]) -> None:
    target.children.extend(values)
    if target.escaped or target.kind not in {"dict", "list", "tuple", "set", "frozenset"}:
        for value in values:
            _escape(value)
    elif target.kind == "dict":
        for key, value in zip(values[::2], values[1::2], strict=True):
            _escape(key)
            key_name = key.text.lower() if key.text is not None and key.text.isascii() else None
            if key_name in _METADATA_KEYS and value.kind == "string":
                value.metadata = value.text is not None and _NON_TEXT_CONTROLS.search(value.text) is None
            elif key_name != "metadata" or value.kind not in {"dict", "list", "tuple"}:
                _escape(value)
    else:
        for value in values:
            if value.kind == "string":
                _escape(value)


class _DatasetPickleStream(BytesIO):
    # Protocol 0 encodes integers as decimal lines. Bound conversion even if the
    # interpreter's optional int-to-string digit limit has been disabled.
    def readline(self, size: int | None = -1) -> bytes:
        limit = 4096
        line = super().readline(min(limit + 1, size) if size is not None and size >= 0 else limit + 1)
        if len(line) > limit:
            raise ValueError("Pickle text operand exceeds dataset probe limit")
        return line


def pickle_literal_spans(data: bytes, prefixes: tuple[bytes, ...]) -> Iterator[tuple[int, int, bool]]:
    """Yield literal bounds and whether the operand uses protocol 0 escapes."""
    headers = {**_STRING_HEADERS, "SHORT_BINBYTES": 2, "BINBYTES": 5, "BINBYTES8": 9, "BYTEARRAY8": 9}
    sample = data[:_MAX_PICKLE_BYTES]
    stream = BytesIO(sample)
    segment = position = 0
    framed = False
    while position < len(sample):
        if position == segment:
            # Standard protocol 0/1 lists and dicts also have a distinctive
            # opening memo write. Their last visible literal may precede STOP.
            framed = sample.startswith(
                (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05", b"(lp0\n", b"(dp0\n", b"]q\x00", b"}q\x00"),
                position,
            )
        opcode = _PICKLE_OPCODE_BY_BYTE.get(sample[position])
        if opcode is None:
            return
        end, _, _ = _pickle_opcode_argument_end(
            stream, sample, opcode, position + 1, len(sample), remaining_line_probe_bytes=len(sample) - position - 1
        )
        if end is None:
            return
        if opcode.name == "STOP":
            # Headerless text (e.g. "Copyright") can look like opcodes. Only
            # trust a complete protocol 0/1 pickle, one segment at a time.
            if not framed and any(sample.find(prefix, segment, end) >= 0 for prefix in prefixes):
                structure = _pickle_structure(sample[segment:end], mode="framing")
                for value in structure[1] if structure else ():
                    if value.span is None:
                        continue
                    start, stop = value.span
                    # Only STRING and UNICODE end at quotes or newlines in a valid pickle.
                    yield segment + start, segment + stop, sample[segment + stop] in b"\n'\""
            segment = end
        elif framed:
            if opcode.name in headers:
                yield position + headers[opcode.name], end, False
            elif opcode.name == "UNICODE":
                yield position + 1, end - 1, True
            elif opcode.name == "STRING" and end >= position + 4:
                yield position + 2, end - 2, True
        position = end


def _pickle_structure(
    data: bytes, *, mode: Literal["metadata", "dataset", "framing"] = "metadata"
) -> tuple[_PickleValue, list[_PickleValue]] | None:
    """Inspect stack and memo references without importing or constructing serialized objects."""
    if len(data) > _MAX_PICKLE_BYTES:
        return None
    literal_only = mode == "dataset"
    max_ops = _MAX_DATASET_PICKLE_OPS if literal_only else _MAX_PICKLE_OPS
    stack: list[_PickleValue] = []
    memo: dict[int, _PickleValue] = {}
    strings: list[_PickleValue] = []
    mark = _PickleValue("mark")
    scalar = _PickleValue("scalar")
    number = _PickleValue("number")
    stream = _DatasetPickleStream(data) if literal_only else BytesIO(data)
    frame_end: int | None = None

    def add_items(target: _PickleValue, values: list[_PickleValue]) -> None:
        if target.kind == "dict" and len(values) % 2:
            raise ValueError("Incomplete dictionary entry")
        # Framing needs stack validity, not repeated classification of memoized strings.
        if literal_only:
            target.children.extend(values)
        elif mode == "metadata":
            _add_items(target, values)

    def take(count: int) -> list[_PickleValue]:
        if count > len(stack):
            raise ValueError("Incomplete pickle stack")
        if not count:
            return []
        values = stack[-count:]
        del stack[-count:]
        return values

    def take_mark() -> list[_PickleValue]:
        index = len(stack) - 1
        while index >= 0 and stack[index] is not mark:
            index -= 1
        if index < 0:
            raise ValueError("Missing pickle mark")
        values = stack[index + 1 :]
        del stack[index:]
        return values

    try:
        for count, (opcode, arg, position) in enumerate(pickletools.genops(stream)):
            if count >= max_ops or position is None:
                return None
            name = opcode.name
            end = stream.tell()
            if frame_end == position:
                frame_end = None
            if frame_end is not None and end > frame_end:
                return None
            if name == "FRAME":
                if not isinstance(arg, int) or frame_end is not None or end + arg > len(data):
                    return None
                frame_end = end + arg
            elif name == "PROTO":
                if not isinstance(arg, int) or arg > 5 or (literal_only and position != 0):
                    return None
            elif name == "STOP":
                if end != len(data) or len(stack) != 1:
                    return None
                return stack[0], strings
            elif isinstance(arg, str) and name in {*_STRING_HEADERS, "UNICODE", "STRING"}:
                if name in _STRING_HEADERS:
                    span = position + _STRING_HEADERS[name], end
                elif name == "UNICODE":
                    span = position + 1, end - 1
                else:
                    span = position + 2, end - 2
                value = _PickleValue("string", arg, span)
                if not literal_only:
                    strings.append(value)
                stack.append(value)
            elif name == "MARK":
                stack.append(mark)
            elif name == "MEMOIZE":
                memo[len(memo)] = stack[-1]
            elif name in {"PUT", "BINPUT", "LONG_BINPUT"}:
                if not isinstance(arg, int) or arg < 0:
                    return None
                memo[arg] = stack[-1]
            elif name in {"GET", "BINGET", "LONG_BINGET"}:
                if not isinstance(arg, int) or arg < 0:
                    return None
                stack.append(memo[arg])
            elif name == "DUP":
                stack.append(stack[-1])
            elif name in {"EMPTY_DICT", "EMPTY_LIST", "EMPTY_TUPLE", "EMPTY_SET"}:
                stack.append(_PickleValue(name.removeprefix("EMPTY_").lower()))
            elif name in {"DICT", "LIST", "TUPLE", "FROZENSET", "TUPLE1", "TUPLE2", "TUPLE3"}:
                values = take(int(name[-1])) if name[-1].isdigit() else take_mark()
                target = _PickleValue("tuple" if name.startswith("TUPLE") else name.lower())
                add_items(target, values)
                stack.append(target)
            elif name in {"SETITEM", "SETITEMS", "APPEND", "APPENDS", "ADDITEMS"}:
                values = take(2 if name == "SETITEM" else 1) if name in {"SETITEM", "APPEND"} else take_mark()
                expected = "dict" if name.startswith("SETITEM") else "set" if name == "ADDITEMS" else "list"
                if stack[-1].kind not in {expected, "opaque"}:
                    return None
                add_items(stack[-1], values)
            elif literal_only:
                if name in _PICKLE_NUMBER_OPS:
                    stack.append(number)
                elif name in _PICKLE_OTHER_SCALAR_OPS:
                    stack.append(scalar)
                else:
                    return None
            else:
                if pickletools.markobject in opcode.stack_before:
                    consumed = take_mark()
                    consumed.extend(take(opcode.stack_before.index(pickletools.markobject)))
                else:
                    consumed = take(len(opcode.stack_before))
                # Calls, BUILD, persistent IDs and discarded objects provide no passive ownership proof.
                if mode == "metadata":
                    for value in consumed:
                        _escape(value)
                stack.extend(_PickleValue() for _ in opcode.stack_after)
    except (ValueError, IndexError, KeyError, UnicodeError, OverflowError):
        # Incomplete or invalid serialization cannot prove passive ownership.
        return None
    return None


def _pickle_metadata(data: bytes) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    structure = _pickle_structure(data)
    if structure is None:
        return [], []
    _, strings = structure
    return (
        [value.span for value in strings if value.span is not None],
        [value.span for value in strings if value.span is not None and value.metadata and not value.escaped],
    )


def has_pickled_training_rows(data: bytes) -> bool:
    """Recognize a complete primitive record sequence with training-example columns."""
    if not data.startswith((b"\x80", b"]", b"(")):
        return False
    structure = _pickle_structure(data, mode="dataset")
    if structure is None:
        return False
    root, _ = structure
    if root.kind not in {"list", "tuple"} or not root.children:
        return False
    schema: set[str] | None = None
    numeric_vectors: set[_PickleValue] = set()
    for row in set(root.children):
        if row.kind != "dict" or not 2 <= len(row.children) <= 128 or len(row.children) % 2:
            return False
        fields: dict[str, str] = {}
        for key, value in zip(row.children[::2], row.children[1::2], strict=True):
            if key.kind != "string" or key.text is None or len(key.text) > _MAX_DATASET_KEY_CHARS or key.text in fields:
                return False
            if value.kind not in {"string", "number", "scalar"}:
                if key.text != "features" or value.kind not in {"list", "tuple"} or not value.children:
                    return False
                if value not in numeric_vectors:
                    if any(item.kind != "number" for item in value.children):
                        return False
                    numeric_vectors.add(value)
            fields[key.text] = value.kind
        if schema is None:
            schema = set(fields)
        elif fields.keys() != schema:
            return False
        if not (
            fields.get("text") == "string"
            or (fields.get("prompt") == "string" and fields.get("completion") == "string")
            or (fields.get("question") == "string" and fields.get("answer") == "string")
            or (fields.keys() & {"input", "feature", "features"} and fields.keys() & {"label", "target"})
        ):
            return False
    return True


def _proto_fields(data: bytes, start: int, end: int, budget: list[int]) -> list[tuple[int, int, int, int]]:
    fields = []
    while start < end:
        budget[0] -= 1
        tag = _read_proto_varint(data, start, end)
        if budget[0] < 0 or tag is None or tag[0] >> 3 == 0:
            raise ValueError("Invalid or oversized protobuf metadata")
        field_number, wire, value_start = tag[0] >> 3, tag[0] & 7, tag[1]
        next_offset = _skip_proto_value(data, value_start, wire, end)
        if next_offset is None:
            raise ValueError("Incomplete protobuf field")
        if wire == 2:
            length = _read_proto_varint(data, value_start, end)
            if length is None:
                raise ValueError("Missing protobuf length")
            value_start = length[1]
        fields.append((field_number, wire, value_start, next_offset))
        start = next_offset
    return fields


def _onnx_metadata(data: bytes) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    strings: list[tuple[int, int]] = []
    metadata: list[tuple[int, int]] = []
    has_ir_version = has_graph = False
    metadata_bytes = 0
    budget = [10_000]
    try:
        for number, wire, start, end in _proto_fields(data, 0, len(data), budget):
            if _ONNX_MODEL_FIELD_WIRE_TYPES.get(number, wire) != wire:
                return [], []
            if number == 1:
                version = _read_proto_varint(data, start, end)
                has_ir_version = version is not None and 0 < version[0] <= 1000
            elif number == 7:
                _proto_fields(data, start, end, budget)
                stream = BytesIO(data)
                stream.seek(start)
                if _looks_like_onnx_graph_proto_stream(stream, end, budget) is not True:
                    return [], []
                has_graph = True
            elif number == 14:
                metadata_bytes += end - start
                if metadata_bytes > _MAX_PICKLE_BYTES:
                    return [], []
                fields = _proto_fields(data, start, end, budget)
                if len(fields) != 2 or {(field, kind) for field, kind, _, _ in fields} != {(1, 2), (2, 2)}:
                    continue
                key_field, value_field = sorted(fields)
                if key_field[3] - key_field[2] > 128:
                    continue
                key = data[key_field[2] : key_field[3]].decode("utf-8").lower()
                span = value_field[2], value_field[3]
                strings.append(span)
                if (
                    span[1] - span[0] <= _MAX_METADATA_VALUE_BYTES
                    and key.isascii()
                    and (key in _ONNX_METADATA_KEYS or re.fullmatch(r"url_\d+", key))
                    and _NON_TEXT_CONTROLS.search(data[span[0] : span[1]].decode("utf-8")) is None
                ):
                    metadata.append(span)
    except (ValueError, UnicodeError):
        return [], []
    return (strings, metadata) if has_ir_version and has_graph else ([], [])


def metadata_string_spans(data: bytes) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """Return literal boundaries and proven metadata values; uncertainty preserves detections."""
    strings, metadata = _pickle_metadata(data)
    if not strings:
        strings, metadata = _onnx_metadata(data)
    return sorted(strings), sorted(span for span in metadata if span[1] - span[0] <= _MAX_METADATA_VALUE_BYTES)
