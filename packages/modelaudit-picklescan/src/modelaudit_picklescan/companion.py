"""Bounded, metadata-only services for scanners that inspect Python model text."""

import ast
import sys
from importlib.machinery import ModuleSpec
from pathlib import Path

from . import _source_parser
from ._source_parser import InvalidSource as InvalidSource
from ._source_parser import TextParser as TextParser
from .call_graph import _find_standard_path_spec, _interpreter_import_runtime_is_trusted


def parse_once(text: str, filename: str, *, validate: bool, deadline: float) -> ast.Module:
    with _source_parser.scan_budget(deadline):
        return _source_parser.parse(text, filename, validate=validate)


def find_import_origin(name: str) -> Path | None:
    """Resolve a top-level module without compiling ZIP members or calling custom loaders."""
    if not name.isidentifier() or not _interpreter_import_runtime_is_trusted():
        raise ImportError("Unverifiable import path")
    spec = _find_standard_path_spec(name, [item for item in sys.path if type(item) is str])
    if spec is None:
        return None
    if not isinstance(spec, ModuleSpec):
        raise ImportError("Unverifiable import path")
    if spec.origin:
        return Path(spec.origin).resolve()
    if spec.submodule_search_locations:
        return Path(spec.submodule_search_locations[0]).resolve()
    raise ImportError("Unverifiable import origin")
