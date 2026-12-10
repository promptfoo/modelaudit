"""Detection and false-positive checks on the committed regression corpus."""

from pathlib import Path

import pytest

from modelaudit.core import determine_exit_code, scan_file, scan_model_directory_or_file
from modelaudit.scanner_results import IssueSeverity
from tests.assets.generators.generate_safetensors_assets import generate_safetensors_assets

ASSETS = Path(__file__).parent / "assets"
SAMPLES = ASSETS / "samples"

# These files from #388 mix dangerous REDUCE targets with trusted-looking torch globals.
EXPLOIT_TARGETS = {
    "exploit1_basic_torch_bypass.pkl": "os.system",
    "exploit2_advanced_torch_bypass.pkl": "subprocess.call",
    "exploit3_sophisticated_hybrid.pkl": "os.system",
    "exploit4_supply_chain_attack.pkl": "os.system",
    "exploit5_ultra_high_confidence.pkl": "os.system",
    "exploit6_ordereddict_bypass.pkl": "os.system",
    "exploit7_nested_collections.pkl": "subprocess.Popen",
    "exploit9_manual_construction.pkl": "os.system",
    "exploit_ultimate_50pct.pkl": "os.system",
}


@pytest.mark.regression
def test_exploits_have_expected_targets() -> None:
    assert {p.name for p in (ASSETS / "exploits").glob("*.pkl")} == EXPLOIT_TARGETS.keys()


@pytest.mark.unit
@pytest.mark.regression
@pytest.mark.parametrize(("name", "target"), EXPLOIT_TARGETS.items())
def test_ml_context_keeps_dangerous_reduce_critical(name: str, target: str) -> None:
    result = scan_file(str(ASSETS / "exploits" / name))

    invocations = [issue for issue in result.issues if issue.rule_code == "S201"]
    assert target in {issue.details.get("associated_global") for issue in invocations}
    assert all(issue.severity == IssueSeverity.CRITICAL for issue in invocations)


@pytest.mark.regression
@pytest.mark.parametrize(
    ("sample", "finding"),
    [
        ("pickles/malicious_system_call.pkl", "S201"),
        ("pickles/malicious_model_realistic.pkl", "S601"),
        ("pickles/decode_exec_chain.pkl", "S604"),
        ("pickles/evil.pickle", "S201"),
        ("pickles/nested_pickle_raw.pkl", "S213"),
        ("pickles/nested_pickle_hex.pkl", "S602"),
        ("pickles/nested_pickle_base64.pkl", "S601"),
        ("pickles/nested_pickle_multistage.pkl", "S213"),
        ("pytorch/malicious_eval.pt", "S104"),
        ("archives/path_traversal.zip", "S405"),
        ("keras/malicious_lambda.h5", "S507"),
        ("safetensors/malicious_import.safetensors", "Potential code injection detected in metadata"),
    ],
)
def test_committed_attack_reaches_its_detector(sample: str, finding: str) -> None:
    if sample.endswith(".h5"):
        pytest.importorskip("h5py")
    result = scan_model_directory_or_file(str(SAMPLES / sample), cache_enabled=False)

    assert result.success
    assert determine_exit_code(result) == 1
    assert any(
        finding in (issue.rule_code, issue.message) and issue.severity == IssueSeverity.CRITICAL
        for issue in result.issues
    ), result.issues


@pytest.mark.regression
def test_saved_model_reports_pyfunc() -> None:
    result = scan_model_directory_or_file(str(SAMPLES / "tensorflow/malicious_pyfunc"), cache_enabled=False)

    assert result.success
    assert determine_exit_code(result) == 1
    assert any(
        issue.details.get("op_type") == "PyFunc" and issue.severity == IssueSeverity.CRITICAL for issue in result.issues
    )


@pytest.mark.regression
@pytest.mark.parametrize(
    "sample",
    [
        "pickles/safe_data.pkl",
        "pickles/safe_large_model.pkl",
        "pickles/safe_model_with_binary.pkl",
        "pickles/safe_model_with_encoding.pkl",
        "pickles/safe_model_with_tokens.pkl",
        "pickles/safe_nested_structure.pkl",
        "safetensors/safe_model.safetensors",
        "pytorch/safe_model.pt",
        "archives/safe_model.zip",
        "keras/safe_model.h5",
        "manifests/safe_config.json",
        "tensorflow/safe_savedmodel",
    ],
)
def test_committed_benign_sample_scans_cleanly(sample: str) -> None:
    if sample.endswith(".h5"):
        pytest.importorskip("h5py")
    result = scan_model_directory_or_file(str(SAMPLES / sample), cache_enabled=False)

    assert result.files_scanned == 1
    assert result.success
    assert determine_exit_code(result) == 0, result.issues
    assert all(issue.severity in {IssueSeverity.INFO, IssueSeverity.DEBUG} for issue in result.issues)


def test_committed_safetensors_assets_match_generator(tmp_path: Path) -> None:
    generate_safetensors_assets(tmp_path)

    for name in ("malicious_import.safetensors", "safe_model.safetensors"):
        assert (tmp_path / name).read_bytes() == (SAMPLES / "safetensors" / name).read_bytes()
