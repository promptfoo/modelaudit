"""Scan-only controls for cold parser dependencies on the import path."""

import subprocess
import sys
import threading
from pathlib import Path

import pytest

import modelaudit_picklescan
import modelaudit_picklescan._source_parser as _source_parser


def test_checkpoint_lookup_does_not_import_project_csv(tmp_path: Path) -> None:
    (tmp_path / "numpy.py").write_text("class dtype: pass\n", encoding="ascii")
    metadata = tmp_path / "numpy-1.dist-info"
    metadata.mkdir()
    (metadata / "RECORD").write_text("numpy.py,,\n", encoding="ascii")
    (tmp_path / "csv.py").write_text("import sys\nsys._project_csv = True\n", encoding="ascii")
    package = Path(modelaudit_picklescan.__file__).resolve().parent.parent
    script = """
import sys
sys.path.insert(0, sys.argv[1])
from modelaudit_picklescan import scan_bytes
sys.modules.pop('csv', None)
sys.path.insert(0, '')
assert scan_bytes(b'N.').is_clean
assert 'csv' not in sys.modules
result = scan_bytes(b'cnumpy\\ndtype\\n)R.')
assert not result.is_clean
assert not getattr(sys, '_project_csv', False)
assert 'csv' not in sys.modules
"""
    subprocess.run([sys.executable, "-ISB", "-c", script, str(package)], cwd=tmp_path, check=True, timeout=30)


def test_workers_share_scan_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from time import monotonic
    from typing import Any

    for name in ("left", "right"):
        (tmp_path / f"{name}.py").write_text("Token = 1\n", encoding="ascii")
    monkeypatch.syspath_prepend(str(tmp_path))
    payload = b"cleft\nToken\n0cright\nToken\n."
    timer = threading.Timer
    timeouts = []

    def advance_clock(interval: float, *args: Any, **kwargs: Any) -> threading.Timer:
        timeouts.append(interval)
        return timer(interval, *args, **kwargs)

    with modelaudit_picklescan.shared_source_sensitive_caches():
        with monkeypatch.context() as patch:
            patch.setattr(_source_parser, "monotonic", lambda: monotonic() + (10 if timeouts else 0))
            patch.setattr(threading, "Timer", advance_clock)
            r = modelaudit_picklescan.scan_bytes(payload, options=modelaudit_picklescan.ScanOptions(timeout_s=5))
        assert len(timeouts) == 1 and 0 < timeouts[0] <= 5
        assert r.status == modelaudit_picklescan.ScanStatus.INCONCLUSIVE
        assert r.verdict == modelaudit_picklescan.SafetyVerdict.SUSPICIOUS
        assert any(f.rule_code == "NON_ALLOWLISTED_GLOBAL" for f in r.findings)
        assert not r.private_metadata["call_graph_source_fingerprints"]["reusable"]
        assert modelaudit_picklescan.scan_bytes(payload).is_clean
