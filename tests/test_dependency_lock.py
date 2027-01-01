"""Regression tests for security-sensitive dependency lock entries."""

import re
import tomllib
from functools import cache
from pathlib import Path
from typing import Any

import pytest
import yaml
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import Version

ROOT_DIR = Path(__file__).resolve().parents[1]
LOCKFILE = ROOT_DIR / "uv.lock"
ROOT_PYPROJECT = ROOT_DIR / "pyproject.toml"
DEPENDABOT_CONFIG = ROOT_DIR / ".github" / "dependabot.yml"
PICKLESCAN_PYPROJECT = ROOT_DIR / "packages" / "modelaudit-picklescan" / "pyproject.toml"
PATCHED_GITPYTHON_FLOOR = (3, 2, 0)
PATCHED_ANYIO_FLOOR = (4, 14, 2)
PATCHED_GITPYTHON_REQUIREMENT = "gitpython>=3.2.0"
PATCHED_ANYIO_REQUIREMENT = "anyio>=4.14.2"
PINNED_MATURIN_BACKEND = "maturin===1.13.3"
PATCHED_PY7ZR_REQUIREMENT = "py7zr>=1.1.3"
PATCHED_MLFLOW_CLIENT_REQUIREMENT = "mlflow-skinny>=3.13.0"
MLFLOW_SQL_STORAGE_REQUIREMENTS = ("sqlalchemy>=2.0.49", "alembic>=1.18.4")
PATCHED_SQLPARSE_REQUIREMENT = "sqlparse>=0.6.0"
NUMPY_REQUIREMENTS = {
    "numpy>=2.4.3,<2.5; python_version == '3.11'",
    "numpy>=2.5,<2.6; python_version >= '3.12' and python_version < '3.14'",
    "numpy>=2.6,<2.7; python_version >= '3.14'",
}
XGBOOST_REQUIREMENTS = {
    "xgboost>=3.2,<3.3; python_version < '3.12'",
    "xgboost>=3.5,<3.6; python_version >= '3.12'",
}


@cache
def _toml(path: Path) -> dict[str, Any]:
    with path.open("rb") as file:
        return tomllib.load(file)


def _locked(name: str) -> list[dict[str, Any]]:
    packages = [p for p in _toml(LOCKFILE)["package"] if p["name"] == name]
    assert packages, f"Package {name!r} is not present in uv.lock"
    return packages


def _locked_version(package: dict[str, Any]) -> tuple[int, ...]:
    version = package["version"]
    assert re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", version)
    return tuple(map(int, version.split(".")))


def test_gitpython_lock_stays_on_patched_release_floor() -> None:
    for package in _locked("gitpython"):
        assert _locked_version(package) >= PATCHED_GITPYTHON_FLOOR
        assert "gitpython-3.1.49" not in str(package)


@pytest.mark.parametrize(
    ("package_name", "patched_floor"),
    [
        ("aiohttp", (3, 14, 3)),
        ("anyio", PATCHED_ANYIO_FLOOR),
        ("brotli", (1, 2, 1)),
        ("certifi", (2026, 10, 19)),
        ("cryptography", (50, 0, 0)),
        ("keras", (3, 15, 0)),
        ("setuptools", (84, 1, 0)),
        ("sqlparse", (0, 6, 0)),
    ],
)
def test_security_sensitive_dependencies_stay_on_patched_release_floors(
    package_name: str,
    patched_floor: tuple[int, ...],
) -> None:
    for package in _locked(package_name):
        assert _locked_version(package) >= patched_floor


def test_mlflow_skinny_transitive_gitpython_dependency_is_guarded() -> None:
    for package in _locked("mlflow-skinny"):
        assert _locked_version(package) >= (3, 13, 0)
        assert any(dep["name"] == "gitpython" for dep in package["dependencies"])


def test_mlflow_extras_use_the_hardened_tracking_client() -> None:
    optional_dependencies = _toml(ROOT_PYPROJECT)["project"]["optional-dependencies"]

    assert PATCHED_MLFLOW_CLIENT_REQUIREMENT in optional_dependencies["mlflow"]
    assert PATCHED_GITPYTHON_REQUIREMENT in optional_dependencies["mlflow"]


def test_base_install_requires_patched_anyio() -> None:

    assert PATCHED_ANYIO_REQUIREMENT in _toml(ROOT_PYPROJECT)["project"]["dependencies"]


def test_filelock_requirement_avoids_affected_releases() -> None:
    project = _toml(ROOT_PYPROJECT)["project"]
    (requirement,) = [req for req in map(Requirement, project["dependencies"]) if req.name == "filelock"]

    assert requirement.marker is None
    (floor,) = requirement.specifier
    assert floor.operator == ">="
    assert Version(floor.version) >= Version("4.3.3")
    (package,) = _locked("filelock")
    assert package["version"] in requirement.specifier


def test_mlflow_extras_preserve_sql_backed_model_registries() -> None:
    optional_dependencies = _toml(ROOT_PYPROJECT)["project"]["optional-dependencies"]["mlflow"]

    for requirement in MLFLOW_SQL_STORAGE_REQUIREMENTS:
        assert requirement in optional_dependencies
        req = Requirement(requirement)
        assert all(p["version"] in req.specifier for p in _locked(req.name))


def test_mlflow_extras_require_patched_sqlparse() -> None:
    optional_dependencies = _toml(ROOT_PYPROJECT)["project"]["optional-dependencies"]["mlflow"]

    assert PATCHED_SQLPARSE_REQUIREMENT in optional_dependencies


def test_picklescan_build_backend_is_exactly_pinned() -> None:
    package_config = _toml(PICKLESCAN_PYPROJECT)
    build_system = package_config["build-system"]

    assert build_system["build-backend"] == "maturin"
    # PEP 440 `==1.13.3` also accepts local versions such as `1.13.3+local`.
    assert build_system["requires"] == [PINNED_MATURIN_BACKEND]


def test_picklescan_msrv_supports_locked_pyo3() -> None:
    package_dir = PICKLESCAN_PYPROJECT.parent
    cargo_config = _toml(package_dir / "Cargo.toml")
    cargo_lock = _toml(package_dir / "Cargo.lock")
    pyo3 = next(package for package in cargo_lock["package"] if package["name"] == "pyo3")

    # PyO3 0.30 uses Rust 2024: https://github.com/PyO3/pyo3/blob/v0.30.1/Cargo.toml
    if Version(pyo3["version"]) >= Version("0.30.0"):
        assert Version(cargo_config["package"]["rust-version"]) >= Version("1.85")


def test_root_requires_hardened_picklescan_release() -> None:
    project = _toml(ROOT_PYPROJECT)["project"]
    (dependency,) = [req for req in map(Requirement, project["dependencies"]) if req.name == "modelaudit-picklescan"]

    assert dependency.marker is None
    # Older ModelAudit releases can merge distinct critical findings in duplicate archive members.
    # Keep the new reporting format outside their dependency range.
    bounds = {specifier.operator: specifier.version for specifier in dependency.specifier}
    assert len(dependency.specifier) == 2
    assert set(bounds) == {">=", "<"}
    assert Version(bounds[">="]) >= Version("0.3.0")
    assert Version(bounds["<"]) == Version("0.4.0")
    (sibling,) = _locked("modelaudit-picklescan")
    assert len(_locked_version(sibling)) == 3
    assert sibling["version"] in dependency.specifier
    assert sibling["version"] == _toml(PICKLESCAN_PYPROJECT)["project"]["version"]
    assert sibling["version"] not in SpecifierSet(">=0.2.1,<0.3.0")


def test_py7zr_extras_require_patched_release() -> None:
    optional_dependencies = _toml(ROOT_PYPROJECT)["project"]["optional-dependencies"]

    assert PATCHED_PY7ZR_REQUIREMENT in optional_dependencies["sevenzip"]


def test_numpy_requirements_follow_supported_python_versions() -> None:
    project = _toml(ROOT_PYPROJECT)["project"]

    root_requirements = {requirement for requirement in project["dependencies"] if requirement.startswith("numpy")}
    assert root_requirements == NUMPY_REQUIREMENTS


@pytest.mark.parametrize(
    ("ecosystem", "dependency"),
    [("uv", "numpy"), ("uv", "xgboost"), ("uv", "tensorflow"), ("docker", "python")],
)
def test_dependabot_preserves_runtime_specific_minor_versions(ecosystem: str, dependency: str) -> None:
    config = yaml.safe_load(DEPENDABOT_CONFIG.read_text(encoding="utf-8"))
    (update,) = [
        job
        for job in config["updates"]
        if job["package-ecosystem"] == ecosystem and "/" in job.get("directories", [job.get("directory")])
    ]
    (rule,) = [rule for rule in update["ignore"] if rule["dependency-name"] == dependency]
    assert set(rule["update-types"]) == {"version-update:semver-major", "version-update:semver-minor"}
    assert "versions" not in rule


def test_native_xgboost_is_only_installed_for_ci_fixtures() -> None:
    (root,) = _locked("modelaudit")
    for extra in ("xgboost", "all", "all-ci"):
        names = {entry["name"] for entry in root["optional-dependencies"][extra]}
        assert "py-ubjson" in names
        assert ("xgboost" in names) == (extra == "all-ci")


def test_optional_bundles_reuse_framework_constraints() -> None:
    extras = _toml(ROOT_PYPROJECT)["project"]["optional-dependencies"]
    assert "modelaudit[dill,joblib,onnx,pytorch,safetensors,tflite]" in extras["numpy1"]
    assert extras["all"] == ["modelaudit[mlflow,numpy1,sevenzip,xgboost]"]
    assert set(extras["all-ci"]) == {"modelaudit[all]", *XGBOOST_REQUIREMENTS}


@pytest.mark.parametrize("extra", ["h5", "numpy1"])
@pytest.mark.parametrize("python_version", ["3.11", "3.12", "3.13", "3.14", "3.15"])
def test_h5py_requirements_preserve_older_python_floors(extra: str, python_version: str) -> None:
    project = _toml(ROOT_PYPROJECT)["project"]
    requirements = [
        requirement
        for entry in project["optional-dependencies"][extra]
        if (requirement := Requirement(entry)).name == "h5py"
        and (requirement.marker is None or requirement.marker.evaluate({"python_version": python_version}))
    ]

    if extra == "numpy1" and python_version == "3.15":
        assert not requirements
        return
    (requirement,) = requirements
    assert requirement.specifier.contains("3.15.0")
    assert not requirement.specifier.contains("4.0.0")
    assert requirement.specifier.contains("3.14.0") is (Version(python_version) < Version("3.14"))


def test_python_images_follow_runtime_support() -> None:
    project = _toml(ROOT_PYPROJECT)["project"]
    supported_versions = sorted(
        Version(match.group(1))
        for classifier in project["classifiers"]
        if (match := re.fullmatch(r"Programming Language :: Python :: (3\.\d+)", classifier))
    )
    assert supported_versions[0] == Version("3.11")
    last_supported = supported_versions[-1]
    next_minor = Version(f"{last_supported.major}.{last_supported.minor + 1}")
    runtime_support = SpecifierSet(project["requires-python"])
    assert Version("3.10") not in runtime_support
    assert all(version in runtime_support for version in supported_versions)
    assert next_minor not in runtime_support
    tools = _toml(ROOT_DIR / "scripts/release-tools/pyproject.toml")
    assert SpecifierSet(tools["project"]["requires-python"]) == runtime_support

    # The full and TensorFlow images need compatible wheels before a runtime bump.
    for filename, expected in (
        ("Dockerfile", last_supported),
        ("Dockerfile.full", Version("3.13")),
        ("Dockerfile.tensorflow", Version("3.12")),
    ):
        image = (ROOT_DIR / filename).read_text(encoding="utf-8")
        image_match = re.search(r"(?m)^ARG PYTHON_IMAGE=python:(\d+\.\d+)", image)
        assert image_match is not None
        assert Version(image_match.group(1)) == expected
        assert expected in runtime_support

    (tensorflow,) = [
        requirement
        for entry in project["optional-dependencies"]["tensorflow"]
        if (requirement := Requirement(entry)).name == "tensorflow"
    ]
    assert tensorflow.marker is not None
    for version in supported_versions:
        assert tensorflow.marker.evaluate({"python_version": str(version)}) == (version < Version("3.13"))
