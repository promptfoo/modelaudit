"""Shared optional import for standalone and embedded Keras HDF5 files."""

H5PY_IMPORT_ERROR = ""
H5PY_MISSING = False
try:
    import h5py as h5py
except Exception as exc:
    h5py = None
    H5PY_IMPORT_ERROR = f"{type(exc).__name__}: {exc}"
    H5PY_MISSING = isinstance(exc, ModuleNotFoundError) and exc.name == "h5py"

HAS_H5PY = h5py is not None
