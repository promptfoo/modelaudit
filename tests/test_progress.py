"""Exercise the progress callbacks used by local and streaming CLI scans."""

from pathlib import Path

import pytest

from modelaudit.core import determine_exit_code, scan_model_directory_or_file, scan_model_streaming


@pytest.mark.parametrize("mode", ["file", "directory", "stream"])
@pytest.mark.parametrize("malicious", [False, True])
def test_scan_progress_keeps_findings(tmp_path: Path, mode: str, malicious: bool) -> None:
    model = tmp_path / "model.pkl"
    model.write_bytes(b"cos\nsystem\n(Vtest\ntR." if malicious else b"\x80\x02N.")
    updates: list[tuple[str, float]] = []

    def record(message: str, percentage: float) -> None:
        updates.append((message, percentage))

    if mode == "stream":
        result = scan_model_streaming(
            iter([(model, True)]), delete_after_scan=False, progress_callback=record, cache_enabled=False
        )
        assert any("Scanning model.pkl" in message for message, _ in updates)
    else:
        path = model if mode == "file" else tmp_path
        result = scan_model_directory_or_file(str(path), progress_callback=record, cache_enabled=False)
        assert updates[-1][1] == 100
        assert any(model.name in message for message, _ in updates)

    assert updates[0][1] == 0
    assert result.files_scanned == 1
    assert determine_exit_code(result) == (1 if malicious else 0)
    assert any(issue.rule_code == "S201" for issue in result.issues) is malicious
    assert model.is_file()
