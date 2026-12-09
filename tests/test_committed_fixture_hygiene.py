"""Keep the tracked scanner corpus intentional and small."""

import os
import subprocess
from pathlib import Path, PurePosixPath

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

EXPECTED_SAFETENSORS_FIXTURES = {
    "tests/assets/samples/safetensors/malicious_import.safetensors",
    "tests/assets/samples/safetensors/safe_model.safetensors",
}
MAX_COMMITTED_SAFETENSORS_BYTES = 4 * 1024

EXPECTED_KERAS_BINARY_FIXTURES = {
    "tests/assets/samples/keras/custom_layer_attack.h5",
    "tests/assets/samples/keras/loss_injection.h5",
    "tests/assets/samples/keras/malicious_lambda.h5",
    "tests/assets/samples/keras/metric_injection.h5",
    "tests/assets/samples/keras/safe_model.h5",
}

EXPECTED_JINJA2_FIXTURES = {
    "tests/assets/samples/jinja2/benign/chatml_format.json",
    "tests/assets/samples/jinja2/benign/complex_legitimate.json",
    "tests/assets/samples/jinja2/benign/conditional_system.json",
    "tests/assets/samples/jinja2/benign/huggingface_llama.json",
    "tests/assets/samples/jinja2/benign/simple_roles.json",
    "tests/assets/samples/jinja2/benign/special_tokens.json",
    "tests/assets/samples/jinja2/edge_cases/empty_template.json",
    "tests/assets/samples/jinja2/edge_cases/malformed_template.json",
    "tests/assets/samples/jinja2/edge_cases/multiple_templates.json",
    "tests/assets/samples/jinja2/edge_cases/no_template.json",
    "tests/assets/samples/jinja2/edge_cases/oversized_template.json",
    "tests/assets/samples/jinja2/malicious/attr_bypass.json",
    "tests/assets/samples/jinja2/malicious/combined_attack.json",
    "tests/assets/samples/jinja2/malicious/config_exploit.json",
    "tests/assets/samples/jinja2/malicious/cve_2024_34359_original.json",
    "tests/assets/samples/jinja2/malicious/direct_eval.json",
    "tests/assets/samples/jinja2/malicious/env_extraction.json",
    "tests/assets/samples/jinja2/malicious/file_access.json",
    "tests/assets/samples/jinja2/malicious/hex_bypass.json",
    "tests/assets/samples/jinja2/malicious/loop_discovery.json",
    "tests/assets/samples/jinja2/malicious/network_exfil.json",
    "tests/assets/samples/jinja2/malicious/request_exploit.json",
    "tests/assets/samples/jinja2/malicious/subprocess_injection.json",
    "tests/assets/samples/jinja2/obfuscated/base64_payload.json",
    "tests/assets/samples/jinja2/obfuscated/char_construction.json",
    "tests/assets/samples/jinja2/obfuscated/format_bypass.json",
    "tests/assets/samples/jinja2/obfuscated/getattr_bypass.json",
    "tests/assets/samples/jinja2/standalone/benign_chat.j2",
    "tests/assets/samples/jinja2/standalone/flint_chat_template.jinja",
    "tests/assets/samples/jinja2/standalone/malicious_subprocess.template",
    "tests/assets/samples/jinja2/standalone/malicious_standalone.jinja",
    "tests/assets/samples/jinja2/standalone/suspicious_benign.template",
    "tests/assets/samples/jinja2/yaml/malicious_config.yaml",
    "tests/assets/samples/jinja2/yaml/model_config.yaml",
}

EXPECTED_SENTENCEPIECE_FIXTURES = {
    "tests/assets/samples/sentencepiece/custom_unknown_disabled_specials.model",
    "tests/assets/samples/sentencepiece/custom_unknown_disabled_specials_byte_fallback.model",
}

LARGE_ASSET_BYTES = 100 * 1024
LARGE_ASSET_ALLOWLIST = {
    "tests/assets/agent_review_pr1913.json": "18 triage regression cases with original scanner reports from PR #1913",
    "tests/assets/samples/pickles/safe_large_model.pkl": "safe pickle regression corpus large-file fixture",
    "tests/assets/scenarios/license_scenarios/agpl_component/agpl_model.pkl": "license scenario model fixture",
    "tests/assets/scenarios/license_scenarios/unlicensed_dataset/embeddings.npy": "license scenario dataset fixture",
}


@pytest.fixture(scope="module")
def tracked_assets() -> dict[str, int]:
    try:
        files = subprocess.check_output(["git", "ls-files", "-z", "tests/assets"], cwd=REPO_ROOT)
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        pytest.skip(f"git tracked-file inventory unavailable: {exc}")
    return {name: (REPO_ROOT / name).stat().st_size for name in os.fsdecode(files).split("\0") if name}


@pytest.mark.parametrize(
    ("corpus", "extensions", "expected"),
    [
        ("safetensors", (".safetensors",), EXPECTED_SAFETENSORS_FIXTURES),
        ("keras", (".h5", ".hdf5", ".keras"), EXPECTED_KERAS_BINARY_FIXTURES),
        ("jinja2", (), EXPECTED_JINJA2_FIXTURES),
        ("sentencepiece", (), EXPECTED_SENTENCEPIECE_FIXTURES),
    ],
)
def test_committed_samples_match_inventory(
    tracked_assets: dict[str, int], corpus: str, extensions: tuple[str, ...], expected: set[str]
) -> None:
    assert {
        name
        for name in tracked_assets
        if name.startswith(f"tests/assets/samples/{corpus}/") and (not extensions or name.lower().endswith(extensions))
    } == expected


def test_pickle_bypass_poc_generators_are_not_committed(tracked_assets: dict[str, int]) -> None:
    paths = map(PurePosixPath, tracked_assets)
    assert not {path for path in paths if "bypass_pocs" in path.parts or path.match("gen_bypass*.py")}


def test_large_committed_assets_are_allowlisted(tracked_assets: dict[str, int]) -> None:
    assert {name for name, size in tracked_assets.items() if size > LARGE_ASSET_BYTES} == LARGE_ASSET_ALLOWLIST.keys()
    for name in EXPECTED_SAFETENSORS_FIXTURES:
        assert tracked_assets[name] <= MAX_COMMITTED_SAFETENSORS_BYTES, name
