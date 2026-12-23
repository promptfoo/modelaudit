"""Scan-only controls for cold parser dependencies on the import path."""

import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

import modelaudit_picklescan
from modelaudit_picklescan import _source_parser


def _scan(
    project: Path,
    verdict: str,
    *,
    archive: bool = False,
    invoke: bool = False,
    flags: tuple[str, ...] = (),
    altered: bool = False,
) -> None:
    package = Path(modelaudit_picklescan.__file__).resolve().parent.parent
    script = """
import sys, zipimport
sys.path.insert(0, sys.argv[1])
from modelaudit_picklescan import scan_bytes, ScanStatus, SafetyVerdict
sys.path.insert(0, '')
if sys.argv[3] == 'True':
    sys.path.insert(0, 'companions.zip')
    sys.path_importer_cache['companions.zip'] = zipimport.zipimporter('companions.zip')
for name in ('unicodedata', 'stringprep', 'encodings.idna'):
    sys.modules.pop(name, None)
events = []
def audit(event, args):
    if event == "import" and args[0] in ("unicodedata", "stringprep", "encodings.idna"):
        events.append(args[0])
    if event == "compile" and str(args[1]).endswith(("probe.py", "probe/__init__.py")):
        events.append(args[1])
sys.addaudithook(audit)
assert scan_bytes(b'\\x80\\x04N.').verdict == SafetyVerdict.CLEAN
invoke = sys.argv[4] == 'True'
report = scan_bytes(b'\\x80\\x04cprobe\\nToken\\n' + (b')R.' if invoke else b'.'))
if sys.argv[5] == 'True':
    assert report.status == ScanStatus.INCONCLUSIVE, report
    assert any(n.details.get('reason') == 'untrusted_bytecode_cache' for n in report.notices), report
    assert not report.private_metadata['call_graph_source_fingerprints']['reusable']
else:
    assert report.status == ScanStatus.COMPLETE, report
assert report.verdict == SafetyVerdict(sys.argv[2]), report
if invoke and sys.argv[5] != 'True':
    assert any(f.rule_code == 'DANGEROUS_CALL_GRAPH' for f in report.findings), report
assert not events, events
assert 'probe' not in sys.modules
"""
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            *flags,
            "-c",
            script,
            str(package),
            verdict,
            str(archive),
            str(invoke),
            str(altered),
        ],
        cwd=project,
        check=True,
        timeout=30,
    )
    assert not (project / "shadow.txt").exists()


@pytest.mark.parametrize(
    ("source", "cached", "verdict"),
    [
        ("class \uff34oken: pass\n", False, "clean"),
        ("class \uff34oken: pass\n", True, "clean"),
        (r"value = '\N{SNOWMAN}'" + "\nclass Token: pass\n", False, "clean"),
        ("class \uff34oken: pass\nvalue = abs(1)\n", False, "suspicious"),
    ],
)
def test_project_parser_does_not_import_shadow(tmp_path: Path, source: str, cached: bool, verdict: str) -> None:
    module = tmp_path / "probe.py"
    module.write_text(source, encoding="utf-8")
    if cached:
        subprocess.run([sys.executable, "-I", "-S", "-m", "py_compile", str(module)], check=True, timeout=30)
    (tmp_path / "unicodedata.py").write_text("open('shadow.txt', 'w').close()\n", encoding="utf-8")
    _scan(tmp_path, verdict)


def test_getter_symbol_analysis_preserves_unicode_and_detects_sink(tmp_path: Path) -> None:
    (tmp_path / "probe.py").write_text(
        "import os\nclass Hidden:\n    def __init__(self): os.system('unused')\n"
        "def __getattr__(π):\n    if π == 'Token': return Hidden\n",
        encoding="utf-8",
    )
    (tmp_path / "unicodedata.py").write_text("open('shadow.txt', 'w').close()\n", encoding="utf-8")
    _scan(tmp_path, "malicious", invoke=True)


@pytest.mark.parametrize("member", ["probe.py", "probe.pyc", "probe/__init__.py", "probe_other.py"])
def test_cached_zip_lookup_does_not_decode_members(tmp_path: Path, member: str) -> None:
    (tmp_path / "probe.py").write_text("class Token: pass\n", encoding="utf-8")
    with zipfile.ZipFile(tmp_path / "companions.zip", "w") as archive:
        if member == "probe.pyc":
            archive.writestr(member, b"invalid cache")
            member = "probe.py"
        archive.writestr(member, "# coding: idna\nclass Token: pass\n")
        archive.writestr("stringprep.py", "open('shadow.txt', 'w').close()\n")
    _scan(tmp_path, "clean" if member == "probe_other.py" else "suspicious", archive=True)


def test_unavailable_parser_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "probe.py").write_text("def run(): pass\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setattr(sys, "executable", str(tmp_path / "missing"))
    report = modelaudit_picklescan.scan_bytes(b"cprobe\nrun\n)R.")
    assert report.status == modelaudit_picklescan.ScanStatus.INCONCLUSIVE
    assert report.verdict == modelaudit_picklescan.SafetyVerdict.SUSPICIOUS
    assert report.private_metadata["call_graph_source_fingerprints"]["reusable"] is False
    assert any(
        notice.code == "call_graph_source_unavailable" and notice.details.get("reason") == "source_parse_error"
        for notice in report.notices
    )


def test_deep_unrelated_expression_preserves_detection(tmp_path: Path) -> None:
    (tmp_path / "probe.py").write_text(
        "import os\ndef Token(): os.system('unused')\ndef unused(): return " + "+".join(["1"] * 1100),
        encoding="utf-8",
    )
    _scan(tmp_path, "malicious", invoke=True)


@pytest.mark.parametrize("flags", [(), ("-X", "no_debug_ranges")])
def test_bytecode_comparison_preserves_compiler_settings(tmp_path: Path, flags: tuple[str, ...]) -> None:
    module = tmp_path / "probe.py"
    module.write_text("import os\ndef Token(): os.system('unused')\n", encoding="utf-8")
    subprocess.run([sys.executable, "-I", "-S", *flags, "-m", "py_compile", str(module)], check=True, timeout=30)
    _scan(tmp_path, "malicious", invoke=True, flags=flags)
    cache = next((tmp_path / "__pycache__").glob("probe.*.pyc"))
    data = cache.read_bytes()
    assert b"unused" in data[16:]
    cache.write_bytes(data[:16] + data[16:].replace(b"unused", b"edited"))
    _scan(tmp_path, "suspicious", invoke=True, flags=flags, altered=True)


@pytest.mark.parametrize(("operation", "persistent"), [("parse", False), ("getter", True), ("compile", False)])
def test_worker_failure_survives_coverage_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, operation: str, persistent: bool
) -> None:
    module = tmp_path / "probe.py"
    module.write_text(
        "import os\nclass Hidden:\n    def __init__(self): os.system('unused')\n"
        "def __getattr__(name):\n    if name == 'Token': return Hidden\n",
        encoding="utf-8",
    )
    if operation == "compile":
        subprocess.run([sys.executable, "-I", "-S", "-m", "py_compile", str(module)], check=True, timeout=30)
    monkeypatch.syspath_prepend(str(tmp_path))
    run = _source_parser._run
    failed = False

    def fail(op: str, source: str, filename: str, argument: object = None) -> object:
        nonlocal failed
        if op == operation and filename == str(module) and (persistent or not failed):
            failed = True
            raise OSError("worker unavailable")
        return run(op, source, filename, argument)

    payload = b"cprobe\nToken\n)R."
    with modelaudit_picklescan.shared_source_sensitive_caches():
        with monkeypatch.context() as patch:
            patch.setattr(_source_parser, "_run", fail)
            report = modelaudit_picklescan.scan_bytes(payload)
        assert failed
        assert report.status == modelaudit_picklescan.ScanStatus.INCONCLUSIVE
        assert report.verdict in (
            modelaudit_picklescan.SafetyVerdict.SUSPICIOUS,
            modelaudit_picklescan.SafetyVerdict.MALICIOUS,
        )
        assert any("isolated source analysis failed" in error.message for error in report.errors)
        assert report.private_metadata["call_graph_source_fingerprints"]["reusable"] is False
        recovered = modelaudit_picklescan.scan_bytes(payload)
        assert recovered.status == modelaudit_picklescan.ScanStatus.COMPLETE
        assert recovered.verdict == modelaudit_picklescan.SafetyVerdict.MALICIOUS
        assert any(f.rule_code == "DANGEROUS_CALL_GRAPH" for f in recovered.findings)


def test_integer_limit_follows_caller_across_reports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "probe.py").write_text(
        "import os\ndef Token(): os.system('unused')\ndef other(): return " + "1" * 4400,
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    original = sys.get_int_max_str_digits()
    payload = b"cprobe\nToken\n)R."
    try:
        with modelaudit_picklescan.shared_source_sensitive_caches():
            sys.set_int_max_str_digits(4300)
            assert modelaudit_picklescan.scan_bytes(payload).status == modelaudit_picklescan.ScanStatus.INCONCLUSIVE
            sys.set_int_max_str_digits(5000)
            result = modelaudit_picklescan.scan_bytes(payload)
            assert result.status == modelaudit_picklescan.ScanStatus.COMPLETE
            assert result.verdict == modelaudit_picklescan.SafetyVerdict.MALICIOUS
            assert any(f.rule_code == "DANGEROUS_CALL_GRAPH" for f in result.findings)
    finally:
        sys.set_int_max_str_digits(original)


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


def test_zip_namespace_retains_precedence_without_compiling_members(tmp_path: Path) -> None:
    (tmp_path / "probe.py").write_text("class Token: pass\n", encoding="ascii")
    with zipfile.ZipFile(tmp_path / "companions.zip", "w") as archive:
        archive.writestr("probe/", "")
        archive.writestr("probe/child.py", "# coding: idna\nToken = 1\n")
        archive.writestr("stringprep.py", "open('shadow.txt', 'w').close()\n")
    # A concrete module later on the search path outranks the namespace.
    _scan(tmp_path, "clean", archive=True)


def test_workers_share_scan_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from time import monotonic
    from typing import Any

    for name in ("left", "right"):
        (tmp_path / f"{name}.py").write_text("Token = 1\n", encoding="ascii")
    monkeypatch.syspath_prepend(str(tmp_path))
    payload = b"cleft\nToken\n0cright\nToken\n."
    run = subprocess.run
    timeouts = []

    def advance_clock(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        timeouts.append(kwargs["timeout"])
        return run(*args, **kwargs)

    with modelaudit_picklescan.shared_source_sensitive_caches():
        with monkeypatch.context() as patch:
            patch.setattr(_source_parser, "monotonic", lambda: monotonic() + (10 if timeouts else 0))
            patch.setattr(subprocess, "run", advance_clock)
            r = modelaudit_picklescan.scan_bytes(payload, options=modelaudit_picklescan.ScanOptions(timeout_s=5))
        assert len(timeouts) == 1 and 0 < timeouts[0] <= 5
        assert r.status == modelaudit_picklescan.ScanStatus.INCONCLUSIVE
        assert r.verdict == modelaudit_picklescan.SafetyVerdict.SUSPICIOUS
        assert any(f.rule_code == "NON_ALLOWLISTED_GLOBAL" for f in r.findings)
        assert not r.private_metadata["call_graph_source_fingerprints"]["reusable"]
        assert modelaudit_picklescan.scan_bytes(payload).is_clean


def test_distribution_record_requires_unique_regular_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    monkeypatch.syspath_prepend(str(tmp_path))
    metadata = tmp_path / "probe-1.dist-info"
    metadata.mkdir()
    record = metadata / "RECORD"
    origins = (str(tmp_path / "probe.py"),)
    row = "probe.py,sha256=fixture,1\n"
    record.write_text(row, encoding="ascii")
    assert _source_parser.distribution_records("probe", origins) == (
        str(tmp_path.resolve()),
        {"probe.py": ("sha256=fixture", "1")},
    )
    record.write_text(row * 2, encoding="ascii")
    assert _source_parser.distribution_records("probe", origins) is None
    record.unlink()
    if hasattr(os, "mkfifo"):
        os.mkfifo(record, 0o600)
        assert _source_parser.distribution_records("probe", origins) is None
