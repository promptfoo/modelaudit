"""CLI diagnostics for a private installation with synthetic credentials and scanner failures."""

import json
import platform
import sys
from importlib.metadata import version
from pathlib import Path
from time import perf_counter
from typing import Any
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from modelaudit import __version__, scanners
from modelaudit.auth import config as auth_config
from modelaudit.cache import cache_manager
from modelaudit.cli import cli

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def private_installation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path.resolve() / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr(auth_config, "user_config_dir", lambda _: str(home / "shared"))
    monkeypatch.setattr("modelaudit.cli.config", auth_config.ModelAuditConfig())
    monkeypatch.setattr(cache_manager, "_global_cache_manager", None)
    monkeypatch.setenv("PROMPTFOO_DISABLE_TELEMETRY", "1")
    for name in (
        "CI",
        "NO_COLOR",
        "JFROG_API_TOKEN",
        "JFROG_ACCESS_TOKEN",
        "MLFLOW_TRACKING_URI",
        "MODELAUDIT_API_KEY",
        "PROMPTFOO_DELEGATED",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
    ):
        monkeypatch.delenv(name, raising=False)
    return home


@pytest.fixture(autouse=True)
def registry(monkeypatch: pytest.MonkeyPatch) -> scanners.ScannerRegistry:
    selected = scanners.ScannerRegistry()
    selected._scanners = {"pickle": selected._scanners["pickle"]}
    monkeypatch.setattr(scanners, "_registry", selected)
    return selected


def _run(*args: str) -> str:
    result = CliRunner().invoke(cli, list(args), catch_exceptions=False)
    assert result.exit_code == 0, result.output
    assert "hidden-" not in result.output
    return result.stdout


def _report(*args: str) -> dict[str, Any]:
    report: dict[str, Any] = json.loads(_run("debug", "--json", *args))
    return report


def test_debug_loads_the_installed_registry_within_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scanners, "_registry", scanners.ScannerRegistry())
    start = perf_counter()
    inventory = _report()["scanners"]
    assert perf_counter() - start < 10
    assert {"pickle", "zip", "gguf"} <= set(inventory["availableList"])


def test_debug_identifies_interpreter_packages_and_available_scanner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Loading PyTorch just to report its version can fail during native initialization.
    metadata = tmp_path / "torch-1.2.3.dist-info"
    metadata.mkdir()
    (metadata / "METADATA").write_text("Name: torch\nVersion: 1.2.3\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setitem(sys.modules, "torch", None)
    report = _report()
    assert report["version"] == __version__
    system = report["platform"]
    assert system["os"] == sys.platform
    assert system["release"] == platform.release()
    assert system["arch"] == platform.machine()
    assert system["pythonVersion"] == platform.python_version()
    assert system["pythonExecutable"] == sys.executable
    assert system["pythonRecursionLimit"] == sys.getrecursionlimit()
    assert "editable" in report["install"]
    packages = report["dependencies"]
    assert packages["mlFrameworks"]["torch"] == "1.2.3"
    assert packages["core"]["click"] == version("click")
    assert packages["mlFrameworks"]["numpy"] == version("numpy")
    assert packages["utilities"]["huggingface_hub"] == version("huggingface-hub")
    assert isinstance(packages["serialization"], dict)
    inventory = report["scanners"]
    assert inventory["availableList"] == ["pickle"]
    assert inventory["available"] == inventory["total"] == 1
    assert inventory["failed"] == 0
    assert inventory["successRate"] == 100
    assert report["auth"]["authenticated"] is False


@pytest.mark.parametrize(
    ("setting", "field"),
    [
        ("CI", "ciEnvironment"),
        ("NO_COLOR", "noColor"),
        ("JFROG_ACCESS_TOKEN", "jfrogConfigured"),
        ("MLFLOW_TRACKING_URI", "mlflowConfigured"),
    ],
)
def test_debug_flags_identify_only_the_configured_service(
    setting: str, field: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(setting, "1")
    env = _report()["env"]
    for flag in ("ciEnvironment", "noColor", "jfrogConfigured", "mlflowConfigured"):
        assert env[flag] is (flag == field)


def test_debug_displays_raw_proxy_but_only_presence_of_service_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    proxy = "http://user:secret@proxy:8080"
    monkeypatch.setenv("HTTP_PROXY", proxy)
    monkeypatch.setenv("https_proxy", "https://proxy:8080")
    monkeypatch.setenv("MODELAUDIT_API_KEY", "hidden-api-key")
    monkeypatch.setenv("JFROG_API_TOKEN", "hidden-jfrog-token")
    monkeypatch.setenv("MLFLOW_TRACKING_URI", "https://hidden-mlflow.example")
    report = _report()
    assert report["auth"]["authenticated"] is True
    assert report["auth"]["authSource"] == "modelaudit-env"
    assert report["auth"]["delegatedFromPromptfoo"] is False
    env = report["env"]
    assert env["telemetryDisabled"] is True
    assert env["jfrogConfigured"] is True
    assert env["httpProxy"] == proxy
    assert env["httpsProxy"] == "https://proxy:8080"

    pretty = _run("debug")
    assert proxy in pretty
    assert "Inspect this output and remove sensitive values before sharing" in pretty
    assert "https://github.com/promptfoo/modelaudit/issues" in pretty
    diagnosis = pretty.split("Quick diagnosis:", 1)[1]
    assert f"Python {platform.python_version()}" in diagnosis
    assert "ML frameworks" in diagnosis
    assert "1/1 scanners available" in diagnosis
    assert f"✅ NumPy {version('numpy')}" in diagnosis
    assert "Authenticated via modelaudit-env" in diagnosis


def test_debug_help_warns_before_sharing_raw_configuration() -> None:
    help_text = " ".join(_run("debug", "--help").split())
    assert "raw configuration values" in help_text
    assert "remove sensitive values" in help_text


@pytest.mark.parametrize("outside_home", [False, True])
def test_debug_reports_actual_config_and_cache_without_credential_values(
    outside_home: bool, private_installation: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = private_installation
    base = home.parent if outside_home else home
    shared = base / "shared" / "promptfoo.yaml"
    shared.parent.mkdir(exist_ok=True)
    shared.write_text(
        "id: hidden-id\ncloud:\n  apiKey: hidden-key\n  apiHost: https://hidden-host.example\n  appUrl: https://hidden-app.example\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(auth_config, "user_config_dir", lambda _: str(shared.parent))
    monkeypatch.setattr("modelaudit.cli.config", auth_config.ModelAuditConfig())
    user_config = home / ".modelaudit" / "user_config.json"
    user_config.parent.mkdir(exist_ok=True)
    user_config.write_text('{"email":"hidden-email@example.org"}', encoding="utf-8")
    manager = cache_manager.CacheManager(str(base / "cache"))
    manager.cached_scan(str(user_config), lambda _: {"success": True, "scanner": "manifest"})
    with patch("modelaudit.cache.get_cache_manager", return_value=manager):
        report = _report()
    config = report["config"]
    assert config["sharedConfigPath"] == str(shared)
    assert config["sharedConfigExists"] is True
    assert config["modelauditConfigPath"] == str(user_config)
    assert config["modelauditConfigExists"] is True
    assert report["auth"]["authSource"] == "modelaudit-config"
    assert report["cache"]["enabled"] is True
    assert report["cache"]["directory"] == str(base / "cache")
    assert report["cache"]["entries"] == 1
    assert report["cache"]["sizeMb"] >= 0


def test_failed_scanner_names_installable_dependency_when_verbose(
    registry: scanners.ScannerRegistry, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry._scanners["tf_savedmodel"] = scanners.ScannerRegistry()._scanners["tf_savedmodel"]
    monkeypatch.setitem(sys.modules, "modelaudit.scanners.tf_savedmodel_scanner", None)
    plain = _report()["scanners"]
    assert plain["failed"] == 1
    assert plain["failedList"] == ["tf_savedmodel"]
    assert plain["successRate"] == 50
    assert "failedDetails" not in plain
    detailed = _report("--verbose")["scanners"]
    install = "pip install modelaudit[tensorflow]"
    assert install in detailed["failedDetails"]["tf_savedmodel"]
    assert detailed["dependencyErrors"]["tf_savedmodel"]["install_command"] == install

    diagnosis = _run("debug").split("Quick diagnosis:", 1)[1]
    assert "1/2 scanners available (1 unavailable)" in diagnosis
    assert "--verbose" in diagnosis
    assert "Not authenticated" in diagnosis


def test_failed_cache_and_auth_still_allow_scanner_diagnostics() -> None:
    with (
        patch("modelaudit.cache.get_cache_manager", side_effect=OSError("cannot read cache")),
        patch("modelaudit.cli.config.is_authenticated", side_effect=OSError("invalid config")),
    ):
        report = _report()
    assert report["cache"]["enabled"] is False
    assert "cannot read cache" in report["cache"]["error"]
    assert "invalid config" in report["auth"]["error"]
    assert report["scanners"]["availableList"] == ["pickle"]


def test_doctor_summarizes_healthy_registry() -> None:
    output = _run("doctor")
    assert f"Python version: {sys.version.split()[0]}" in output
    assert f"NumPy status: NumPy {version('numpy')} detected." in output.splitlines()
    assert "Total scanners: 1" in output
    assert "Loaded successfully: 1" in output
    assert "Failed to load: 0" in output
    assert "pickle" in output
    assert "All scanners loaded successfully" in output


def test_doctor_still_reports_an_unavailable_numpy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "numpy", None)
    assert "NumPy not available" in _run("doctor")
