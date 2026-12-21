"""File metadata and source provenance for scanner findings."""

from dataclasses import dataclass
from pathlib import Path


@dataclass
class UnifiedMLContext:
    """A model ID alone does not establish a trusted source."""

    file_path: Path
    file_size: int
    file_type: str
    model_id: str | None = None
    model_source: str | None = None
