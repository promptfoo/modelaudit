"""Types shared by file detection and scan orchestration."""

from collections.abc import Callable
from typing import TypeAlias

__all__ = ["FileExtension", "FileFormat", "FilePath", "MagicBytes", "ProgressCallback", "ProgressValue"]

FilePath: TypeAlias = str
FileFormat: TypeAlias = str
FileExtension: TypeAlias = str
MagicBytes: TypeAlias = bytes

ProgressValue: TypeAlias = float  # Scan progress is reported as a percentage.
ProgressCallback: TypeAlias = Callable[[str, ProgressValue], None]
