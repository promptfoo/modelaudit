"""Parse SavedModel, GraphDef and tensor data without importing TensorFlow."""

from __future__ import annotations

import logging
import math
from typing import Any

import numpy as np

logger = logging.getLogger(__name__)
_HAS_PROTOBUF_STUBS: bool | None = None


# TensorFlow DataType enum values (from types.proto)
# These match tensorflow.core.framework.types_pb2.DataType
class DataType:
    """TensorFlow DataType enum constants."""

    DT_INVALID = 0
    DT_FLOAT = 1
    DT_DOUBLE = 2
    DT_INT32 = 3
    DT_UINT8 = 4
    DT_INT16 = 5
    DT_INT8 = 6
    DT_STRING = 7
    DT_COMPLEX64 = 8
    DT_INT64 = 9
    DT_BOOL = 10
    DT_QINT8 = 11
    DT_QUINT8 = 12
    DT_QINT32 = 13
    DT_BFLOAT16 = 14
    DT_QINT16 = 15
    DT_QUINT16 = 16
    DT_UINT16 = 17
    DT_COMPLEX128 = 18
    DT_HALF = 19
    DT_RESOURCE = 20
    DT_VARIANT = 21
    DT_UINT32 = 22
    DT_UINT64 = 23
    DT_FLOAT8_E5M2 = 24
    DT_FLOAT8_E4M3FN = 25


# Mapping from TensorFlow DataType to numpy dtype
DTYPE_MAP: dict[int, np.dtype[Any]] = {
    DataType.DT_FLOAT: np.dtype(np.float32),
    DataType.DT_DOUBLE: np.dtype(np.float64),
    DataType.DT_INT32: np.dtype(np.int32),
    DataType.DT_UINT8: np.dtype(np.uint8),
    DataType.DT_INT16: np.dtype(np.int16),
    DataType.DT_INT8: np.dtype(np.int8),
    DataType.DT_STRING: np.dtype(object),
    DataType.DT_COMPLEX64: np.dtype(np.complex64),
    DataType.DT_INT64: np.dtype(np.int64),
    DataType.DT_BOOL: np.dtype(np.bool_),
    DataType.DT_QINT8: np.dtype(np.int8),
    DataType.DT_QUINT8: np.dtype(np.uint8),
    DataType.DT_QINT32: np.dtype(np.int32),
    DataType.DT_BFLOAT16: np.dtype(np.uint16),  # bfloat16 stored as uint16
    DataType.DT_QINT16: np.dtype(np.int16),
    DataType.DT_QUINT16: np.dtype(np.uint16),
    DataType.DT_UINT16: np.dtype(np.uint16),
    DataType.DT_COMPLEX128: np.dtype(np.complex128),
    DataType.DT_HALF: np.dtype(np.float16),
    DataType.DT_UINT32: np.dtype(np.uint32),
    DataType.DT_UINT64: np.dtype(np.uint64),
    DataType.DT_FLOAT8_E5M2: np.dtype(np.uint8),  # float8 stored as uint8
    DataType.DT_FLOAT8_E4M3FN: np.dtype(np.uint8),  # float8 stored as uint8
}

# TensorProto fields and their storage types. Signed int_val tensors use their mapped dtype.
_TYPED_STORAGE: dict[int, tuple[str, type[np.generic] | None]] = {
    DataType.DT_STRING: ("string_val", np.object_),
    DataType.DT_FLOAT: ("float_val", np.float32),
    DataType.DT_DOUBLE: ("double_val", np.float64),
    DataType.DT_INT32: ("int_val", None),
    DataType.DT_INT16: ("int_val", None),
    DataType.DT_INT8: ("int_val", None),
    DataType.DT_INT64: ("int64_val", np.int64),
    DataType.DT_UINT8: ("int_val", np.uint8),
    DataType.DT_QUINT8: ("int_val", np.uint8),
    DataType.DT_UINT16: ("int_val", np.uint16),
    DataType.DT_QUINT16: ("int_val", np.uint16),
    DataType.DT_UINT32: ("uint32_val", np.uint32),
    DataType.DT_UINT64: ("uint64_val", np.uint64),
    DataType.DT_BOOL: ("bool_val", np.bool_),
    DataType.DT_COMPLEX64: ("scomplex_val", np.float32),
    DataType.DT_COMPLEX128: ("dcomplex_val", np.float64),
    DataType.DT_HALF: ("half_val", np.uint16),
    DataType.DT_BFLOAT16: ("half_val", np.uint16),
    DataType.DT_FLOAT8_E5M2: ("float8_val", np.uint8),
    DataType.DT_FLOAT8_E4M3FN: ("float8_val", np.uint8),
}


def tensor_proto_to_ndarray(tensor_proto: Any, *, max_tensor_bytes: int | None = None) -> np.ndarray[Any, Any]:
    """Decode tensor content or typed fields, bounding both input and padded array sizes."""

    def check_size(size: int) -> None:
        if max_tensor_bytes and max_tensor_bytes > 0 and size > max_tensor_bytes:
            raise ValueError(f"Tensor materialization size {size} exceeds configured limit {max_tensor_bytes}")

    if hasattr(tensor_proto, "tensor_shape") and tensor_proto.tensor_shape.dim:
        shape = tuple(d.size for d in tensor_proto.tensor_shape.dim)
    else:
        shape = ()

    if any(dim < 0 for dim in shape):
        raise ValueError(f"Invalid tensor shape with negative dimensions: {shape}")

    num_elements = math.prod(shape)

    dtype_enum = tensor_proto.dtype
    if dtype_enum not in DTYPE_MAP:
        raise ValueError(f"Unsupported TensorFlow dtype: {dtype_enum}")

    dtype = DTYPE_MAP[dtype_enum]

    # For object arrays dtype.itemsize is the pointer size.
    expected_bytes = num_elements * dtype.itemsize
    check_size(expected_bytes)

    content = tensor_proto.tensor_content
    if content:
        check_size(len(content))
        if len(content) != expected_bytes:
            raise ValueError(
                f"Tensor content size {len(content)} does not match expected size {expected_bytes} for shape {shape}"
            )
        arr = np.frombuffer(content, dtype=dtype).copy()
        return arr.reshape(shape) if shape else arr

    storage = _TYPED_STORAGE.get(dtype_enum)
    if storage is None:
        raise ValueError(f"Unsupported TensorFlow dtype for typed field extraction: {dtype_enum}")
    field, component_type = storage
    source = getattr(tensor_proto, field)
    component_dtype = dtype if component_type is None else np.dtype(component_type)
    check_size(len(source) * component_dtype.itemsize)

    values = np.array(list(source) if dtype_enum == DataType.DT_STRING else source, dtype=component_dtype)
    if dtype_enum in (DataType.DT_COMPLEX64, DataType.DT_COMPLEX128):
        # Complex fields alternate real and imaginary components.
        values = (values[0::2] + 1j * values[1::2]).astype(dtype)
    elif dtype_enum == DataType.DT_HALF:
        values = values.view(dtype)

    # Handle scalar broadcasting (TensorFlow pads with last value)
    if values.size > 0 and values.size < num_elements:
        values = np.pad(values, (0, num_elements - values.size), mode="edge")

    return values.reshape(shape) if shape else values


def get_protobuf_classes() -> tuple[Any, Any]:
    """
    Get SavedModel and GraphDef protobuf classes.

    Uses modelaudit.protos to initialize safe TensorFlow protobuf loading.

    Returns:
        Tuple of (SavedModel, GraphDef) classes

    Raises:
        ImportError: If neither vendored protos nor TensorFlow are available
    """
    if not has_tensorflow_protobuf_stubs():
        raise ImportError(
            "TensorFlow protobuf stubs not available. "
            "Vendored protos may be missing or corrupted. "
            "Reinstall modelaudit or install TensorFlow with: pip install modelaudit[tensorflow]"
        )

    import modelaudit.protos

    return modelaudit.protos.get_saved_model_class(), modelaudit.protos.get_graph_def_class()


def has_tensorflow_protobuf_stubs() -> bool:
    """Return True when safe TensorFlow protobuf stubs are available."""
    global _HAS_PROTOBUF_STUBS

    if _HAS_PROTOBUF_STUBS is None:
        try:
            import modelaudit.protos

            _HAS_PROTOBUF_STUBS = bool(modelaudit.protos._check_vendored_protos())
        except Exception as exc:
            logger.debug("TensorFlow protobuf stubs probe failed: %s", exc)
            _HAS_PROTOBUF_STUBS = False
    return _HAS_PROTOBUF_STUBS
