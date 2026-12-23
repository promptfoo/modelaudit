"""Real dill/Joblib serialization and pickle scanner I/O errors."""

import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from modelaudit.scanners.base import INCONCLUSIVE_SCAN_OUTCOME, IssueSeverity
from modelaudit.scanners.pickle_scanner import PickleScanner
from tests.helpers.file_creators import trust_joblib_array_references


def _write_dill(path: Path, obj: object) -> None:
    dill = pytest.importorskip("dill")
    try:
        path.write_bytes(dill.dumps(obj))
    except AttributeError as exc:
        if exc.name == "co_lnotab" and sys.version_info >= (3, 15):
            pytest.skip("dill requires code.co_lnotab to generate these function fixtures")
        raise


class TestRealDillFiles:
    def test_real_dill_complex_object(self, tmp_path: Path) -> None:
        """Test scanning dill files with complex objects."""
        dill_file = tmp_path / "complex.dill"

        # Create a complex object that standard pickle can't handle
        class ComplexClass:
            def __init__(self):
                self.func = lambda x: x + 1
                self.data = {"nested": {"deep": "value"}}

        obj = ComplexClass()

        _write_dill(dill_file, obj)

        scanner = PickleScanner()
        result = scanner.scan(str(dill_file))

        assert result.bytes_scanned > 0
        # dill reconstructs the local class at load time. Its identity cannot
        # be established statically, even when the factory itself is flagged.
        assert result.success is False
        assert result.metadata["scan_outcome"] == INCONCLUSIVE_SCAN_OUTCOME
        assert any(check.details.get("notice_code") == "unresolved_dynamic_callable" for check in result.checks)
        if sys.version_info[:2] == (3, 14):
            # RESUME/LOAD_CONST bytecode overlaps PROTO/REDUCE. Keep nested
            # analysis fail-closed instead of exempting executable code bytes.
            assert ComplexClass.__init__.__code__.co_code.startswith(b"\x80\x00\x52")
            assert "nested_pickle_incomplete" in result.metadata["scan_outcome_reasons"]
            assert any(
                issue.severity == IssueSeverity.CRITICAL
                and issue.details.get("pickle_rule_code") == "S213"
                and issue.details.get("nested_encoding") == "raw"
                for issue in result.issues
            )
        assert any(
            issue.severity == IssueSeverity.CRITICAL
            and str(issue.details.get("import_reference", "")).startswith("dill._dill.")
            for issue in result.issues
        )

    def test_dill_function_reconstruction_is_critical(self, tmp_path: Path) -> None:
        path = tmp_path / "command.dill"

        def command() -> int:
            return os.system("echo malicious")

        _write_dill(path, command)
        result = PickleScanner().scan(str(path))
        assert any(
            issue.severity == IssueSeverity.CRITICAL
            and issue.details.get("import_reference") == "dill._dill._create_function"
            for issue in result.issues
        )


def test_pickle_scanner_reads_real_joblib_data_and_array_tails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    joblib = pytest.importorskip("joblib")
    import numpy as np

    scanner = PickleScanner()
    path = tmp_path / "model.joblib"
    joblib.dump({"params": list(range(1000))}, path)
    ordinary = scanner.scan(str(path))
    assert ordinary.success
    assert ordinary.bytes_scanned == path.stat().st_size
    assert not ordinary.has_errors
    assert "trusted_incomplete_tail" not in ordinary.metadata

    trust_joblib_array_references(monkeypatch)
    joblib.dump({"weights": np.arange(8), "bias": np.zeros(2)}, path)
    arrays = scanner.scan(str(path))
    assert arrays.success
    assert arrays.metadata["trusted_incomplete_tail_reason"] == "joblib_pickle_tail"
    assert not any(issue.severity == IssueSeverity.CRITICAL for issue in arrays.issues)


class TestErrorScenarios:
    """Test various error scenarios for robustness."""

    def test_permission_denied_handling(self, tmp_path: Path) -> None:
        """Test handling of files with permission issues."""
        if not hasattr(os, "chmod") or not hasattr(os, "geteuid"):
            # Skip on Windows - chmod exists but doesn't work the same way, geteuid doesn't exist
            pytest.skip("Test requires Unix-like file permissions")
        if os.geteuid() == 0:
            pytest.skip("Running as root, permission errors won't trigger")

        restricted_file = tmp_path / "restricted.joblib"
        restricted_file.write_bytes(b"joblib test")

        # Remove read permissions
        restricted_file.chmod(0o000)

        try:
            scanner = PickleScanner()
            result = scanner.scan(str(restricted_file))

            # Should handle permission errors gracefully
            assert not result.success
            assert len(result.issues) > 0
        finally:
            # Restore permissions for cleanup
            restricted_file.chmod(0o600)

    def test_network_file_timeout_simulation(self, tmp_path: Path) -> None:
        """Report an I/O timeout while opening an otherwise scannable file."""
        import pickle

        slow_file = tmp_path / "slow.joblib"
        slow_file.write_bytes(b"joblib" + pickle.dumps({"data": "test"}))
        scanner = PickleScanner()
        control = scanner.scan(str(slow_file))
        assert control.success
        assert control.bytes_scanned == slow_file.stat().st_size

        timeout = TimeoutError("network read timed out")
        with patch("modelaudit.scanners.pickle_scanner.open", side_effect=timeout) as open_file:
            result = scanner.scan(str(slow_file))

        open_file.assert_any_call(str(slow_file), "rb")
        assert not result.success
        assert any("network read timed out" in issue.message for issue in result.issues)
