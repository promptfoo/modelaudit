"""Disk space display and caller-supplied safety margins."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from modelaudit.utils.helpers.disk_space import check_disk_space, format_bytes


def test_format_bytes() -> None:
    assert format_bytes(0) == "0.0 B"
    assert format_bytes(1023) == "1023.0 B"
    assert format_bytes(1024) == "1.0 KB"
    assert format_bytes(1024**2) == "1.0 MB"
    assert format_bytes(1024**3) == "1.0 GB"
    assert format_bytes(1024**4) == "1.0 TB"
    assert format_bytes(1024**5) == "1.0 PB"
    assert format_bytes(1536) == "1.5 KB"
    assert format_bytes(-1024) == "-1.0 KB"


def test_custom_margin_changes_disk_space_decision(tmp_path: Path) -> None:
    with patch("shutil.disk_usage", return_value=SimpleNamespace(free=14)):
        sufficient, available = check_disk_space(tmp_path, 10)
        enough_reserve, message = check_disk_space(tmp_path, 10, safety_margin=1.5)

    assert sufficient
    assert "14.0 B" in available
    assert not enough_reserve
    assert "Required: 15.0 B" in message
    assert "50% safety margin" in message
    assert "Available: 14.0 B" in message
