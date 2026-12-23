"""Bounded, metadata-only services for scanners that inspect Python model text."""

import ast
import sys
from importlib.machinery import ModuleSpec
from pathlib import Path

from . import _source_parser
from ._source_parser import InvalidSource as InvalidSource
from ._source_parser import TextParser as TextParser
from ._source_parser import check_source_size as check_source_size
from ._source_parser import compiler_helpers_unneeded as compiler_helpers_unneeded
from .call_graph import _find_standard_path_spec, _interpreter_import_runtime_is_trusted


def parse_once(text: str, filename: str, *, validate: bool, deadline: float) -> ast.Module:
    with _source_parser.scan_budget(deadline):
        return _source_parser.parse(text, filename, validate=validate)


def validate_once(text: str, filename: str, *, deadline: float) -> None:
    with _source_parser.scan_budget(deadline):
        _source_parser._run("validate", text, filename)


def validate_local(text: str, filename: str, tree: ast.Module | None = None) -> None:
    """Compile helper-free text without executing the result."""
    if not compiler_helpers_unneeded(text):
        raise ValueError("source requires isolation")
    check_source_size(text)
    _source_parser._validate(text, filename, tree)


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
