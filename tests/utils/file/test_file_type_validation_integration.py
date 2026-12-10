import pickle
from pathlib import Path

from modelaudit.core import determine_exit_code, scan_file, scan_model_directory_or_file
from modelaudit.scanners.base import IssueSeverity
from tests.helpers import create_mock_pytorch_zip


def test_directory_scan_attributes_format_warnings_to_spoofed_models(tmp_path: Path) -> None:
    spoofed = {
        "fake.h5": b"Not HDF5 format",
        "fake.gguf": b"FAKE" + bytes(100),
        "fake.safetensors": b"Not SafeTensors format",
        "fake.pkl": b"This is just text, not pickle data",
    }
    for name, payload in spoofed.items():
        (tmp_path / name).write_bytes(payload)

    # Both ZIP-backed .pt and pickle-backed .bin are legitimate PyTorch inputs.
    create_mock_pytorch_zip(tmp_path / "model.pt")
    (tmp_path / "weights.bin").write_bytes(pickle.dumps({"weights": [1, 2]}))

    result = scan_model_directory_or_file(str(tmp_path), cache_enabled=False)
    mismatches = {
        issue.location: (issue.rule_code, issue.severity)
        for issue in result.issues
        if issue.details.get("file_type_validation_failed")
    }
    assert mismatches == {str(tmp_path / name): ("S901", IssueSeverity.WARNING) for name in spoofed}
    legitimate = {str(tmp_path / "model.pt"), str(tmp_path / "weights.bin")}
    assert legitimate <= result.file_metadata.keys()
    assert not any(issue.rule_code == "S901" and issue.location in legitimate for issue in result.issues)
    assert not result.has_errors
    assert determine_exit_code(result) == 1


def test_scan_reports_executable_and_format_mismatch_for_pe_disguised_as_pickle(tmp_path: Path) -> None:
    path = tmp_path / "backdoor.pkl"
    path.write_bytes(b"MZ" + bytes(64) + b"This program cannot be run in DOS mode" + bytes(100))

    result = scan_file(str(path), config={"cache_enabled": False})

    assert not result.success
    assert any(
        issue.rule_code == "S901" and issue.details.get("file_type_validation_failed") for issue in result.issues
    )
    assert any(
        issue.rule_code == "S501" and issue.severity == IssueSeverity.CRITICAL and "Windows executable" in issue.message
        for issue in result.issues
    )
