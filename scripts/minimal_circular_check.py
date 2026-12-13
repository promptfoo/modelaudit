#!/usr/bin/env python3
"""Check the scanner base alone."""

from pathlib import Path
from runpy import run_path

if __name__ == "__main__":
    checker = run_path(str(Path(__file__).with_name("check_circular_imports.py")))
    checker["check"](checker["BASE"])
