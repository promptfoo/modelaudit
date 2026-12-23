import io
import pickle
from pathlib import Path

import pytest

from modelaudit_picklescan import PickleScanner, SafetyVerdict, ScanOptions, ScanStatus


@pytest.mark.parametrize("escaped", ["é", "界", "🦀", "\r\n"])
def test_escaped_character_at_literal_overlap(tmp_path: Path, escaped: str) -> None:
    scanner = PickleScanner(ScanOptions(max_string_literal_scan_chars=8192))
    # The second window starts immediately after the backslash. A URL
    # requires copying the remainder of the quoted text from the saved offset.
    text = "'" + " " * 4094 + "\\" + escaped + " https://example.invalid/'" + " " * 4200
    data = pickle.dumps(text, protocol=4)
    path = tmp_path / "literal.pkl"
    path.write_bytes(data)
    for report in (
        scanner.scan_bytes(data),
        scanner.scan_stream(io.BytesIO(data), size=len(data)),
        scanner.scan_file(path),
    ):
        assert report.status == ScanStatus.INCONCLUSIVE
        assert report.verdict == SafetyVerdict.UNKNOWN
        assert any(n.code == "literal_scan_truncated" for n in report.notices)

    report = scanner.scan_bytes(pickle.dumps(text + "os.system('x')", protocol=4))
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    assert any(f.rule_code == "SUSPICIOUS_STRING" for f in report.findings)


def test_escape_inside_quoted_url_at_overlap() -> None:
    scanner = PickleScanner(ScanOptions(max_string_literal_scan_chars=8192))
    url = "'https://example.invalid/".ljust(4095, "x") + "\\界/path'"
    text = url + " " * 4200 + "os.system('x')"
    report = scanner.scan_bytes(pickle.dumps(text, protocol=4))
    assert report.verdict == SafetyVerdict.SUSPICIOUS
    assert any(f.rule_code == "SUSPICIOUS_STRING" for f in report.findings)
