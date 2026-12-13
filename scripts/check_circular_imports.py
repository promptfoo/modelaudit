#!/usr/bin/env python3
"""Check the scanner base and its helpers for direct imports of modelaudit.core."""

import ast
from importlib.util import resolve_name
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = "modelaudit/scanners/base.py"
HELPERS = (
    "modelaudit/utils/helpers/result_conversion.py",
    "modelaudit/utils/file/handlers.py",
    "modelaudit/utils/file/large_file_handler.py",
)


def check(*files: str) -> None:
    errors = []
    for filename in files:
        path = ROOT / filename
        package = ".".join(Path(filename).parent.parts)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                module = resolve_name("." * node.level + (node.module or ""), package)
            elif isinstance(node, ast.Import):
                module = ""
            else:
                continue
            for alias in node.names:
                name = f"{module}.{alias.name}" if module else alias.name
                if name == "modelaudit.core" or name.startswith("modelaudit.core."):
                    errors.append(f"{filename}:{node.lineno} imports modelaudit.core")
                    break

    if errors:
        raise SystemExit("\n".join(errors))
    print("No prohibited imports of modelaudit.core detected.")


if __name__ == "__main__":
    check(BASE, *HELPERS)
