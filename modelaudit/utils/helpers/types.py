"""Types shared by file detection and scan orchestration."""

from collections.abc import Callable
from typing import TypeAlias

__all__ = ["FileExtension", "FileFormat", "FilePath", "MagicBytes", "ProgressCallback", "ProgressValue"]

FilePath: TypeAlias = str
FileFormat: TypeAlias = str
FileExtension: TypeAlias = str
MagicBytes: TypeAlias = bytes

ProgressValue: TypeAlias = float  # 0.0 to 1.0
ProgressCallback: TypeAlias = Callable[[str, ProgressValue], None]
