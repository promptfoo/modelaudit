import hashlib
import importlib
import importlib.util
import logging
import os
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.xdist_status import (
    WORKER_STATUS_DIR_KEY,
    XdistWorkerStatusReporter,
    clear_worker_status,
    status_file_for_worker,
    write_worker_status,
)

# ============================================================================
# Framework availability detection (cached for performance)
# ============================================================================
_FRAMEWORK_MODULES = {
    "tensorflow": "tensorflow",
    "pytorch": "torch",
    "onnx": "onnx",
    "h5py": "h5py",
    "msgpack": "msgpack",
    "xgboost": "xgboost",
    "safetensors": "safetensors",
    "joblib": "joblib",
    "dill": "dill",
}
_FRAMEWORK_AVAILABILITY: dict[str, bool] = {}

# Reduced CI lanes only install the dependency set needed for this curated test
# subset. Keep this centralized so adding a supported Python version requires one
# deliberate update instead of duplicating version checks in hook logic.
# Python 3.11, 3.14 and 3.15 exercise the broad test profile.
RESTRICTED_PYTHON_VERSIONS = frozenset({(3, 10), (3, 12), (3, 13)})


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register deterministic CI sharding options."""
    group = parser.getgroup("modelaudit sharding")
    group.addoption(
        "--modelaudit-shard-count",
        dest="modelaudit_shard_count",
        type=int,
        default=None,
        help="Split collected tests into this many deterministic shards.",
    )
    group.addoption(
        "--modelaudit-shard-index",
        dest="modelaudit_shard_index",
        type=int,
        default=None,
        help="Run this zero-based deterministic shard.",
    )


def _nodeid_shard(nodeid: str, shard_count: int) -> int:
    """Map a pytest node ID to one stable shard."""
    if shard_count <= 0:
        raise ValueError("shard_count must be positive")
    digest = hashlib.sha256(nodeid.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % shard_count


def _configured_shard(config: pytest.Config) -> tuple[int, int] | None:
    """Return the validated ``(index, count)`` requested by CI."""
    shard_count = config.getoption("modelaudit_shard_count")
    shard_index = config.getoption("modelaudit_shard_index")
    if shard_count is None and shard_index is None:
        return None
    if shard_count is None or shard_index is None:
        raise pytest.UsageError("--modelaudit-shard-count and --modelaudit-shard-index must be used together")
    if shard_count <= 0:
        raise pytest.UsageError("--modelaudit-shard-count must be positive")
    if shard_index < 0 or shard_index >= shard_count:
        raise pytest.UsageError(f"--modelaudit-shard-index must be between 0 and {shard_count - 1}")
    return shard_index, shard_count


def _check_framework(name: str) -> bool:
    """Check whether a framework package can be imported, with lazy caching."""
    cached_result = _FRAMEWORK_AVAILABILITY.get(name)
    if cached_result is not None:
        return cached_result

    try:
        is_available = importlib.util.find_spec(name) is not None
        if is_available:
            importlib.import_module(name)
    except Exception:
        is_available = False

    _FRAMEWORK_AVAILABILITY[name] = is_available
    return is_available


_xdist_status_reporter: XdistWorkerStatusReporter | None = None
_xdist_worker_status_file: Path | None = None
_xdist_workerid: str | None = None


def _detect_symlink_support() -> bool:
    if os.name != "nt":
        return True
    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            target = temp_path / "target.txt"
            target.write_text("data")
            link = temp_path / "link.txt"
            link.symlink_to(target)
        return True
    except (OSError, NotImplementedError):
        return False


HAS_SYMLINKS = _detect_symlink_support()


def pytest_runtest_setup(item):
    """Skip tests based on Python version and framework availability."""
    # Skip problematic tests on restricted Python versions to ensure CI passes
    if sys.version_info[:2] in RESTRICTED_PYTHON_VERSIONS:
        test_file = str(item.fspath)

        # Only allow core XGBoost scanner tests and basic unit tests on problematic Python versions
        allowed_test_files = [
            "test_triage.py",  # Optional API triage preserves scanner evidence and exits
            "test_python_compatibility.py",
            "test_xgboost_scanner.py",
            "test_pickle_scanner.py",
            "test_pickle_binunicode8_setitem.py",
            "test_picklescan_adapter.py",
            "test_nested_budget_limits.py",
            "test_basic.py",  # ScanResult private-metadata merge regressions
            "test_joblib_scanner.py",
            "test_scanner_registry.py",  # Scanner registry routing and metadata tests
            "test_scanner_selection.py",  # Scanner selection policy and routing tests
            "test_lazy_loading.py",  # Lazy scanner descriptor/catalog tests
            "test_graceful_degradation.py",  # Scanner dependency degradation tests
            "test_onnx_dependency_handling.py",  # ONNX optional dependency capability outcomes
            "test_joblib_scanner_codecs.py",  # Joblib raw/compressed pickle fallback regression tests
            "test_base_scanner.py",
            "test_core.py",
            "test_cli.py",
            "test_cli_cache_dir.py",
            "test_cli_default_command.py",
            "test_interrupt_handling.py",  # CLI startup and scan interruption regressions
            "test_sarif_formatter.py",  # SARIF output and credential-redaction regressions
            "test_directory_file_filtering.py",  # Directory prefilter regression tests
            "test_dependency_lock.py",  # Security-sensitive uv.lock dependency guardrails
            "test_perf_workflow.py",  # GitHub Actions workflow contract and benchmark regression tests
            "test_nightly_asset_contracts.py",  # committed Nightly asset coverage contracts
            "test_nightly_prerequisites.py",  # deterministic Nightly input proofs
            "test_bug1_confidence_exploit.py",  # Security bug test
            "test_gguf_scanner.py",  # GGUF scanner tests
            "test_jax_checkpoint_scanner.py",  # JAX checkpoint scanner tests
            "test_shebang_context.py",  # Shebang context verification tests
            "test_file_hash.py",  # SHA256 hashing utility tests
            "test_streaming_scan.py",  # Streaming scan tests
            "test_secure_hasher.py",  # Aggregate hash computation tests
            "test_advanced_file_handler.py",  # Large-file fail-closed handler regressions
            "test_huggingface_extensions.py",  # HuggingFace MODEL_EXTENSIONS tests
            "test_huggingface_inconclusive_coverage.py",  # Pinned HF incomplete-coverage regression
            "test_huggingface_symlinks.py",  # HuggingFace cache symlink routing tests
            "test_regular_scan_hash.py",  # Regular scan mode hash generation tests
            "test_core_asset_extraction.py",  # Check consolidation and location parsing regressions
            "test_manifest_scanner.py",  # Manifest scanner tests
            "test_text_scanner.py",  # ML-related text scanner outcome tests
            "test_tokenizer",  # Tokenizer parsing, privacy, and routing tests
            "test_metadata_scanner.py",  # Metadata scanner tests
            "test_metadata_extractor.py",  # Metadata extractor helper routing and CLI tests
            "test_weak_hash_detection.py",  # Weak hash detection tests
            "test_cloud_url_detection.py",  # Cloud storage URL detection tests
            "test_license_checker.py",  # License metadata and nearby-license caching tests
            "test_license_integration.py",  # End-to-end license metadata integration tests
            "tests/utils/sources/test_cloud_storage.py",  # Cloud storage source tests
            "tests/utils/sources/test_dvc_integration.py",  # DVC fail-closed resolution tests
            "test_skops_scanner.py",  # Skops scanner CVE detection tests
            "test_keras_zip_scanner.py",  # Keras ZIP scanner tests
            "test_flax_msgpack_scanner.py",  # Flax msgpack scanner performance and safety tests
            "test_keras_utils.py",  # Shared Keras scanner helper tests
            "test_nemo_scanner.py",  # NeMo scanner CVE-2025-23304 tests
            "test_numpy_scanner.py",  # NumPy scanner CVE-2019-6446 tests
            "test_onnx_scanner.py",  # ONNX scanner CVE-2025-51480 tests
            "test_pmml_scanner.py",  # PMML suspicious-content false-positive regressions
            "test_pmml_dependency_handling.py",  # PMML safe-parser fail-closed regressions
            "test_safetensors_scanner.py",  # SafeTensors scanner dtype and metadata tests
            "test_weight_distribution_scanner.py",  # Weight-distribution false-positive and coverage tests
            "test_rule_mapper.py",  # Rule mapper validity and network mapping tests
            "test_rule_code_registry_consistency.py",  # Scanner literal rule-code registry consistency
            "test_network_comm_detector.py",  # Network URL/path redaction tests
            "test_secrets_detector.py",  # Embedded secret detector redaction tests
            "test_jit_script_detector.py",  # JIT embedded Python execution regressions
            "test_keras_h5_scanner.py",  # Keras H5 scanner CVE-2025-9905 tests
            "test_keras_h5_lambda_helpers.py",  # Keras H5 Lambda callback classification tests
            "test_code_validation.py",  # In-memory Python syntax validation regressions
            "test_cve_detection.py",  # CVE detection tests
            "test_pytorch_zip_scanner.py",  # PyTorch ZIP scanner tests
            "test_pytorch_binary_scanner.py",  # PyTorch binary scanner outcome regressions
            "test_paddle_scanner.py",  # PaddlePaddle scanner tests
            "test_cve_2025_10155_bin_pickle.py",  # CVE-2025-10155 .bin pickle detection tests
            "test_compressed_scanner.py",  # standalone compressed wrapper scanner tests
            "test_catboost_scanner.py",  # CatBoost scanner tests
            "test_r_serialized_scanner.py",  # R serialized scanner tests
            "test_cntk_scanner.py",  # CNTK .dnn/.cmf scanner tests
            "test_rknn_scanner.py",  # RKNN scanner tests
            "test_torch7_scanner.py",  # Torch7 scanner tests
            "test_lightgbm_scanner.py",  # LightGBM native scanner tests
            "test_llamafile_scanner.py",  # Llamafile executable scanner tests
            "test_coreml_scanner.py",  # CoreML scanner tests
            "test_mxnet_scanner.py",  # MXNet scanner tests
            "test_openvino_scanner.py",  # OpenVINO namespace and sidecar safety tests
            "test_filetype.py",  # File type detection and validation tests
            "test_tf_metagraph_scanner.py",  # TensorFlow MetaGraph scanner tests
            "test_tf_savedmodel_scanner.py",  # TensorFlow SavedModel scanner tests
            "test_tflite_scanner.py",  # TFLite scanner guardrail tests
            "test_tensorrt_scanner.py",  # TensorRT scanner tests
            "test_torchserve_mar_scanner.py",  # TorchServe .mar scanner tests
            "test_jinja2_template_scanner.py",  # Jinja2 template parse fallback regression tests
            "test_retry.py",  # Retry keyword compatibility
            "test_evidence.py",  # Bounded evidence presentation
            "test_evidence_redaction.py",  # Shared scanner evidence redaction tests
            "test_evidence_redaction_authorization_continuation.py",  # Folded auth-header redaction regressions
            "test_executorch_scanner.py",  # ExecuTorch scanner tests
            "test_telemetry.py",  # telemetry payload and availability tests
            "test_telemetry_decoupling.py",  # telemetry failure-isolation tests
            "test_debug_command.py",  # debug output telemetry flags
            "test_auth_config.py",  # auth config path and secret-storage hardening tests
            "test_utils.py",  # archive path sanitization regression coverage
            "test_exit_codes.py",  # exit-code precedence regression tests
            "test_models.py",  # aggregate result model and exit-code propagation tests
            "test_file_filter.py",  # Directory file prefilter tests
            "test_huggingface.py",  # HuggingFace provenance and cache path tests
            "test_huggingface_fp_regression_harness.py",  # opt-in HuggingFace false-positive harness tests
            "test_pytorch_hub.py",  # PyTorch Hub artifact URL and download budget regression tests
            "test_oci_layer_scanner.py",  # OCI layer path safety regression tests
            "test_jfrog.py",  # JFrog utility tests
            "test_jfrog_integration.py",  # JFrog integration tests
            "test_jfrog_redirect_security.py",  # JFrog redirect SSRF regression tests
            "test_mlflow_integration.py",  # MLflow integration tests
            "test_streaming_analysis.py",  # signed stream routing and fallback regressions
            "test_tar_scanner.py",  # TAR archive scanner tests
            "test_zip_scanner.py",  # ZIP archive scanner tests
            "test_sevenzip_scanner.py",  # 7-Zip archive scanner tests
            "test_regression_corpus.py",  # malicious/safe fixture regression gate
            "test_committed_fixture_hygiene.py",  # committed fixture artifact inventory guardrails
            "test_nested_pickle_integration.py",  # nested pickle false-positive/true-positive integration tests
            "test_ml_context_false_positives.py",  # ML-context executable filtering regression tests
            "test_cache_cli.py",  # cache CLI command regression tests
            "test_cache_correctness.py",  # cache invalidation and persistence correctness tests
            "test_optimized_config.py",  # optimized cache config regression tests
            "test_large_file_handler.py",  # Large file handler regression tests
            "test_file_iterator.py",  # Streaming file iterator memory regression tests
            "test_large_pickle_corpus_qa.py",  # large PickleScan Rust corpus QA harness tests
            "test_hf_whitelist_generators.py",  # Hugging Face whitelist code-generation security tests
            "test_call_graph_click.py",  # standalone picklescan Click editor call-graph RCE regressions
            "test_call_graph_execnet.py",  # standalone picklescan execnet call-graph RCE regressions
            "test_call_graph_instance_defaults.py",  # standalone picklescan constructor-default alias RCE regressions
            "test_call_graph_import_statements.py",  # standalone picklescan import-statement call-graph RCE regressions
            "test_call_graph_local_imports.py",  # standalone picklescan function-local import RCE regressions
            "test_call_graph_six.py",  # standalone picklescan six.moves alias RCE regressions
            "test_call_graph_tkinter.py",  # standalone picklescan Tcl call-graph RCE regressions
            "test_call_graph_assignment_alias_cycle.py",  # standalone picklescan alias fixpoint termination regressions
            "test_dill_joblib_enhanced.py",  # Dill/joblib pickle routing regression tests
            "test_pickle_context_filtering.py",  # Pickle context filtering regression tests
            "test_xdist_status.py",  # xdist worker progress reporting tests
            "test_hooks_egress.py",  # progress hook egress allowlist regressions
            "test_release_workflow.py",  # release workflow regression tests
            "test_release_notes.py",  # per-package release note assembly and review
            "test_release_publication.py",  # release PR publication reports
            "test_docker_workflow.py",  # Docker workflow regression tests
            "test_process_provider_diagnostic.py",  # Nightly native artifact capture
            "test_sbom_symlink_containment.py",  # SBOM symlink containment regression tests
            "test_sbom_url_fixes.py",  # SBOM URL handling and credential-redaction regressions
        ]
        allowed_test_nodeids = [
            "tests/test_false_positive_fixes.py::TestFalsePositiveFixes::test_bert_model_no_false_positive_executables",
            "tests/scanners/test_weight_distribution_scanner.py::TestWeightDistributionScanner::test_blocks_torch_load_for_vulnerable_pytorch_prereleases",
            "tests/scanners/test_weight_distribution_scanner.py::TestWeightDistributionScanner::test_allows_torch_load_for_stable_patched_pytorch",
            "tests/scanners/test_weight_distribution_scanner.py::TestWeightDistributionScanner::test_blocks_torch_load_for_unknown_pytorch_version",
            "tests/scanners/test_weight_distribution_scanner.py::TestWeightDistributionScanner::test_blocks_torch_load_for_unknown_patched_version_suffixes",
            "tests/test_security_enhancements.py::TestNumPyScannerSecurity::test_negative_dimension_rejection",
        ]

        # Check if this is an allowed test file
        if any(allowed_file in test_file for allowed_file in allowed_test_files) or any(
            item.nodeid.startswith(allowed_nodeid) for allowed_nodeid in allowed_test_nodeids
        ):
            pass  # Allow these tests to continue to framework check
        else:
            # Skip all other tests on Python 3.10/3.12/3.13 to prevent CI issues
            pytest.skip(f"Skipping test on Python {sys.version_info[:2]} - only core functionality tested")

    # Auto-skip tests based on framework markers when framework is unavailable
    for marker_name, module_name in _FRAMEWORK_MODULES.items():
        marker = item.get_closest_marker(marker_name)
        if marker is not None and not _check_framework(module_name):
            pytest.skip(f"{marker_name} is not installed")


@pytest.fixture(autouse=True)
def disable_live_triage(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ordinary tests must never use a developer's API credentials."""
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("MODELAUDIT_TRIAGE_MODEL", raising=False)


@pytest.fixture(autouse=True)
def reset_rule_config_between_tests() -> Iterator[None]:
    """Keep CLI rule suppressions from leaking between tests."""
    from modelaudit.config import reset_config

    reset_config()
    yield
    reset_config()


@pytest.fixture(autouse=True)
def setup_logging():
    """Set up logging for tests."""
    logging.basicConfig(
        level=logging.DEBUG,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )
    # Suppress excessive logging during tests
    logging.getLogger("modelaudit").setLevel(logging.CRITICAL)

    yield

    # Reset logging after test
    logging.getLogger("modelaudit").setLevel(logging.NOTSET)


@pytest.fixture
def requires_symlinks():
    """Skip tests when symlink creation is not supported."""
    if not HAS_SYMLINKS:
        pytest.skip("Symlinks are not supported on this platform")


# Configure pytest to handle missing optional dependencies gracefully
def pytest_configure(config):
    """Configure pytest with custom markers."""
    global _xdist_worker_status_file, _xdist_workerid

    for marker in (
        # Test category markers
        "slow: mark test as slow (deselect with '-m \"not slow\"')",
        "integration: mark test as integration test",
        "performance: mark test as performance benchmark",
        # Framework-specific markers (tests auto-skip if framework unavailable)
        "tensorflow: mark test as requiring TensorFlow",
        "pytorch: mark test as requiring PyTorch",
        "onnx: mark test as requiring ONNX",
        "h5py: mark test as requiring h5py",
        "msgpack: mark test as requiring msgpack",
        "xgboost: mark test as requiring XGBoost",
        "safetensors: mark test as requiring safetensors",
        "joblib: mark test as requiring joblib",
        "dill: mark test as requiring dill",
    ):
        config.addinivalue_line("markers", marker)

    workerinput = getattr(config, "workerinput", None)
    if not workerinput:
        return

    status_dir = workerinput.get(WORKER_STATUS_DIR_KEY)
    workerid = workerinput.get("workerid")
    if status_dir and workerid:
        _xdist_workerid = str(workerid)
        _xdist_worker_status_file = status_file_for_worker(Path(status_dir), _xdist_workerid)


@pytest.hookimpl(optionalhook=True)
def pytest_configure_node(node: Any) -> None:
    """Pass the shared xdist worker-status directory to each worker."""
    global _xdist_status_reporter

    if _xdist_status_reporter is None:
        # pytest does not expose a public API at this xdist hook point for creating
        # a controller-owned temp directory. Pytest 8.4+ provides this internal
        # factory; fail clearly if a future pytest release removes it.
        tmp_path_factory = getattr(node.config, "_tmp_path_factory", None)
        if tmp_path_factory is None:
            raise RuntimeError(
                "pytest internal API changed: '_tmp_path_factory' is unavailable in pytest_configure_node"
            )

        status_dir = tmp_path_factory.mktemp("modelaudit-pytest-xdist")
        _xdist_status_reporter = XdistWorkerStatusReporter.from_environment(status_dir)
        if _xdist_status_reporter is None:
            return
        _xdist_status_reporter.start()

    node.workerinput[WORKER_STATUS_DIR_KEY] = str(_xdist_status_reporter.status_dir)


@pytest.hookimpl(optionalhook=True)
def pytest_testnodedown(node: Any, error: object | None) -> None:
    """Remove stale xdist worker-status files when a worker exits or crashes."""
    if _xdist_status_reporter is None:
        return

    workerid = node.workerinput.get("workerid")
    if workerid:
        _xdist_status_reporter.remove_worker_status(str(workerid))


def pytest_runtest_logstart(
    nodeid: str,
    location: tuple[str, int | None, str],
) -> None:
    """Record the test currently running in this worker process."""
    if _xdist_worker_status_file is None or _xdist_workerid is None:
        return

    write_worker_status(
        _xdist_worker_status_file,
        _xdist_workerid,
        nodeid,
    )


def pytest_runtest_logfinish(
    nodeid: str,
    location: tuple[str, int | None, str],
) -> None:
    """Clear this worker's running-test status after the test finishes."""
    if _xdist_worker_status_file is None:
        return

    clear_worker_status(_xdist_worker_status_file)


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Stop controller-side xdist status reporting and clear worker status files."""
    global _xdist_status_reporter

    if _xdist_worker_status_file is not None:
        clear_worker_status(_xdist_worker_status_file)

    if _xdist_status_reporter is not None:
        _xdist_status_reporter.stop()
        _xdist_status_reporter = None


def pytest_collection_modifyitems(config, items):
    """Auto-mark tests based on their file names (not test function names).

    Using file names instead of test function names avoids false positives
    like marking test_multiple_issues as slow just because 'multiple' appears
    in the name.
    """
    for item in items:
        test_file = str(item.fspath).lower()

        # Mark performance tests by file name
        if "performance" in test_file or "benchmark" in test_file:
            item.add_marker(pytest.mark.performance)

        # Mark integration tests by file name
        if "integration" in test_file:
            item.add_marker(pytest.mark.integration)

    configured_shard = _configured_shard(config)
    if configured_shard is None:
        return

    shard_index, shard_count = configured_shard
    selected: list[pytest.Item] = []
    deselected: list[pytest.Item] = []
    for item in items:
        destination = selected if _nodeid_shard(item.nodeid, shard_count) == shard_index else deselected
        destination.append(item)
    items[:] = selected
    config.hook.pytest_deselected(items=deselected)
