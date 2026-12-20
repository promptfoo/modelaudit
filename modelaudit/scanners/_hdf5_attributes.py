"""Bounded Keras HDF5 attribute reads, shared with the isolated large-file worker.

Run this file directly in the worker so we can set its memory cap before
importing h5py or NumPy. Don't import the rest of ModelAudit here.
"""

import base64
import json
import sys
from contextlib import suppress
from typing import Any


def attribute_size(value: Any) -> int | None:
    if isinstance(value, str):
        return len(value.encode("utf-8", errors="ignore"))
    if isinstance(value, bytes | bytearray | memoryview):
        return len(value)
    nbytes = getattr(value, "nbytes", None)
    return nbytes if isinstance(nbytes, int) else None


def _names(value: Any, limit: int) -> dict[str, Any]:
    if hasattr(value, "tolist"):
        value = value.tolist()
    scalar = isinstance(value, str | bytes)
    if scalar:
        value = [value]
    names: list[str] = []
    if isinstance(value, list | tuple):
        for item in value:
            if isinstance(item, bytes):
                item = item.decode("utf-8", errors="ignore")
            if isinstance(item, str) and (item or scalar):
                if len(names) >= limit:
                    return {"status": "value", "value": names, "truncated": True}
                names.append(item)
    return {"status": "value", "value": names, "truncated": False}


def _read_strings(
    attr_id: Any, space: Any, count: int, max_bytes: int, max_items: int, max_text_chars: int, names: bool
) -> dict[str, Any]:
    """Read variable-length strings through a fixed-width HDF5 conversion buffer."""
    import h5py
    import numpy as np

    # Reserve one extra byte per item to detect native conversion truncation.
    width = max(max_bytes // count, 1)
    width = (min(max_text_chars, width) if names else width) + 1
    if count * width > max_bytes + max_items:
        return {"status": "skipped", "storage_size": count * width}

    memory_type = h5py.h5t.C_S1.copy()
    memory_type.set_size(width)
    buffer = np.zeros(space.get_simple_extent_dims() or (), dtype=f"S{width}")
    attr_id.read(buffer, memory_type)
    raw = buffer.reshape(-1).tolist()
    total = sum(len(item) for item in raw)
    truncated = total > max_bytes or any(len(item) >= width for item in raw)
    if truncated and not names:
        return {"status": "skipped", "storage_size": total}
    values = [text for item in raw if (text := item.decode("utf-8", errors="ignore"))]
    if names:
        return {"status": "value", "value": values, "truncated": truncated}
    return {"status": "value", "value": values[0] if len(values) == 1 else values}


def read_attribute(
    attrs: Any,
    attr_name: str,
    mode: str,
    max_bytes: int,
    max_items: int,
    max_text_chars: int,
    *,
    isolated: bool = False,
) -> dict[str, Any]:
    """Inspect sizes and dtypes before any high-level attribute materialization."""
    import h5py

    if attr_name not in attrs:
        return {"status": "missing"}
    if mode == "exists":
        return {"status": "value", "value": True}
    attr_id = attrs.get_id(attr_name)
    space = attr_id.get_space()
    count = int(space.get_simple_extent_npoints())
    names = mode == "names"
    # Leave empty name arrays untouched. H5Aget_storage_size can raise on them.
    if names and count == 0 and isolated:
        return _names([], max_items)
    attr_type = attr_id.get_type()
    variable = attr_type.get_class() == h5py.h5t.STRING and attr_type.is_variable_str()
    # Fixed-width raw data is byte-bounded locally. Also bound the number
    # of items sent over the worker's JSON channel.
    if count > max_items and (names or variable or isolated):
        return {"status": "skipped", "reason": "point_count_exceeded"}
    if variable:
        if count <= 0:
            return _names([], max_items) if names and count == 0 else {"status": "skipped"}
        try:
            result = _read_strings(attr_id, space, count, max_bytes, max_items, max_text_chars, names)
        except Exception:
            if isolated:
                raise
            # An unreadable local string must not hide findings in sibling attributes.
            return {"status": "skipped"}
        if isolated and "storage_size" in result:
            result["storage_size"] = max(result["storage_size"], max_bytes + 1)
        if not isolated and result.get("value") == []:
            # Local legacy weights can use the empty name for the group itself.
            result["value"] = [""] if names else ""
        return result

    size = int(attr_id.get_storage_size()) if count or isolated else 0
    if size > max_bytes:
        return {"status": "skipped", "storage_size": size}
    # Reject nested compound/array object fields too.
    if attr_id.dtype.hasobject:
        return {"status": "unsafe_dtype", "attribute": attr_name}
    value = attrs[attr_name]
    actual = attribute_size(value)
    if actual is not None and actual > max_bytes:
        return {"status": "skipped", "storage_size": actual}
    return _names(value, max_items) if names else {"status": "value", "value": value}


def _jsonable(value: Any) -> Any:
    import numpy as np

    if isinstance(value, bytes):
        return {"__bytes__": base64.b64encode(value).decode("ascii")}
    if isinstance(value, np.ndarray):
        return _jsonable(value.reshape(-1).tolist())
    if isinstance(value, np.generic):
        return _jsonable(value.item())
    if isinstance(value, str | int | float | bool) or value is None:
        return value
    if isinstance(value, list | tuple):
        return [_jsonable(item) for item in value]
    return str(value)


def _read_one(h5_file: Any, max_text_chars: int, object_path: str, **request: Any) -> dict[str, Any]:
    try:
        import h5py

        # Recheck the hard-link path on the worker's newly opened file.
        obj = h5_file
        for part in object_path.split("/"):
            if not part or part == ".":
                continue
            if not isinstance(obj.get(part, getlink=True), h5py.HardLink):
                return {"status": "error", "reason": "object_missing"}
            obj = obj.get(part, getlink=False)
        result = read_attribute(obj.attrs, max_text_chars=max_text_chars, isolated=True, **request)
        if result["status"] == "value":
            if request["mode"] == "raw":
                result["value"] = _jsonable(result["value"])
            elif request["mode"] == "names":
                result["value"] = [item for item in result["value"] if item]
        return result
    except Exception as exc:
        return {"status": "error", "error_type": type(exc).__name__, "error": str(exc)[:200]}


def _run(request: dict[str, Any]) -> dict[str, Any]:
    limit = request["memory_limit_bytes"]
    with suppress(Exception):
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    try:
        import h5py

        with h5py.File(request["file_path"], "r") as h5_file:
            results = [_read_one(h5_file, request["max_text_chars"], **item) for item in request["attributes"]]
        return {"status": "batch", "results": results}
    except Exception as exc:
        return {"status": "error", "error_type": type(exc).__name__, "error": str(exc)[:200]}


if __name__ == "__main__":
    print(json.dumps(_run(json.load(sys.stdin)), separators=(",", ":")))
