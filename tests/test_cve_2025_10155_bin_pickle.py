"""CVE-2025-10155. Headerless pickles disguised as .bin must reach pickle analysis."""

import zipfile
from pathlib import Path

import pytest

from modelaudit.core import scan_file
from modelaudit.scanners.base import IssueSeverity
from modelaudit.utils.file.detection import detect_file_format


@pytest.mark.parametrize(
    ("payload", "symbol"),
    [
        pytest.param(b"cposix\nsystem\n(S'echo pwned'\ntR.", "posix.system", id="protocol0-posix"),
        pytest.param(b"cnt\nsystem\n(S'cmd /c whoami'\ntR.", "nt.system", id="protocol0-nt"),
        pytest.param(b"cposix\nsystem\nq\x00(X\x02\x00\x00\x00idq\x01tq\x02Rq\x03.", "posix.system", id="protocol1"),
        pytest.param(b"\x80\x02cposix\nsystem\n(S'id'\ntR.", "posix.system", id="protocol2"),
    ],
)
def test_bin_pickle_routes_to_critical_system_call(tmp_path: Path, payload: bytes, symbol: str) -> None:
    path = tmp_path / "model.bin"
    path.write_bytes(payload)
    assert detect_file_format(str(path)) == "pickle"
    result = scan_file(str(path))
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("pickle_rule_code") == "DANGEROUS_CALL"
        and issue.details.get("import_reference") == symbol
        for issue in result.issues
    )


def test_comment_after_bin_global_retains_critical_symbol(tmp_path: Path) -> None:
    path = tmp_path / "model.bin"
    path.write_bytes(b"cposix\nsystem\n#\n(S'echo pwned'\ntR.")
    result = scan_file(str(path))
    assert any(
        issue.severity == IssueSeverity.CRITICAL
        and issue.details.get("pickle_rule_code") == "DANGEROUS_GLOBAL"
        and issue.details.get("import_reference") == "posix.system"
        for issue in result.issues
    )


@pytest.mark.parametrize(
    ("prefix", "format_name"),
    [
        (b"(cposix\nsystem\nS'echo pwned'\ntR.", "pickle"),
        (b"]not a pickle content here", "pytorch_binary"),
        (b"}not a pickle content here", "pytorch_binary"),
    ],
)
def test_bin_container_opener_needs_pickle_evidence(tmp_path: Path, prefix: bytes, format_name: str) -> None:
    path = tmp_path / "model.bin"
    path.write_bytes(prefix)
    assert detect_file_format(str(path)) == format_name


def test_bin_safetensors_header_takes_precedence(tmp_path: Path) -> None:
    path = tmp_path / "model.bin"
    header = b'{"__metadata__": {}, "weight": {"dtype":"F32","shape":[1],"data_offsets":[0,4]}}'
    path.write_bytes(len(header).to_bytes(8, "little") + header + bytes(4))
    assert detect_file_format(str(path)) == "safetensors"


def test_bin_zip_header_takes_precedence(tmp_path: Path) -> None:
    path = tmp_path / "model.bin"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("data.pkl", b"test")
    assert detect_file_format(str(path)) == "zip"


def test_binary_fallback_reports_system_and_popen_aliases(tmp_path: Path) -> None:
    path = tmp_path / "model.bin"
    patterns = ["posix\nsystem", "nt\nsystem", "posix\npopen", "nt\npopen"]
    path.write_bytes(bytes(range(16)) + "\x00".join(patterns).encode())
    assert detect_file_format(str(path)) == "pytorch_binary"
    result = scan_file(str(path))
    warnings = {issue.details.get("pattern") for issue in result.issues if issue.severity == IssueSeverity.WARNING}
    assert warnings >= set(patterns)
