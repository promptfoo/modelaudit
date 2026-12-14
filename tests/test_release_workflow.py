from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
import time
import tomllib
import urllib.error
import urllib.request
import zipfile
import zlib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from packaging.requirements import Requirement

from tests.helpers.tar import add_tar_bytes, make_tar_link
from tests.helpers.workflows import _jobs, _load_workflow, _step_by_name, _workflow_triggers

_TRUSTED_CHECKOUT_V6_PINS = frozenset(
    {
        "actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd",
        "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803",
    },
)


def _is_trusted_checkout_v6_pin(uses: object) -> bool:
    return isinstance(uses, str) and uses in _TRUSTED_CHECKOUT_V6_PINS


def _load_release_workflow() -> dict[str, Any]:
    return _load_workflow("release-please.yml")


def _job_steps(workflow: dict[str, Any], job_name: str) -> list[dict[str, Any]]:
    jobs = workflow["jobs"]
    assert isinstance(jobs, dict)
    job = jobs[job_name]
    assert isinstance(job, dict)
    steps = job["steps"]
    assert isinstance(steps, list)
    return steps


def _run_manual_release_step(
    *,
    root_version: str,
    picklescan_version: str,
    source_run_id: str,
    output_path: Path,
) -> subprocess.CompletedProcess[str]:
    workflow = _load_release_workflow()
    script = _step_by_name(_job_steps(workflow, "release-please"), "Resolve manual release inputs")["run"]
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-euo", "pipefail", "-c", script],
        env={
            **os.environ,
            "GITHUB_OUTPUT": str(output_path),
            "ROOT_VERSION": root_version,
            "PICKLESCAN_VERSION": picklescan_version,
            "ROOT_PROVENANCE_RUN_ID": source_run_id,
        },
        capture_output=True,
        text=True,
        check=False,
    )


def test_release_please_keeps_root_componentless_for_grouped_root_only_releases() -> None:
    root_dir = Path(__file__).resolve().parents[1]
    release_config = json.loads((root_dir / "release-please-config.json").read_text(encoding="utf-8"))
    root_package = release_config["packages"]["."]
    picklescan_package = release_config["packages"]["packages/modelaudit-picklescan"]
    pyproject = tomllib.loads((root_dir / "pyproject.toml").read_text(encoding="utf-8"))

    assert release_config["include-component-in-tag"] is False
    assert release_config["include-v-in-tag"] is True
    assert release_config.get("separate-pull-requests", False) is False
    assert root_package["release-type"] == "python"
    assert "component" not in root_package
    assert "package-name" not in root_package
    assert root_package.get("separate-pull-requests", False) is False
    assert pyproject["project"]["name"] == "modelaudit"
    assert picklescan_package["component"] == "modelaudit-picklescan"
    assert picklescan_package["include-component-in-tag"] is True
    assert picklescan_package.get("separate-pull-requests", False) is False


def test_root_release_accepts_current_picklescan_version() -> None:
    root_dir = Path(__file__).resolve().parents[1]
    root_project = tomllib.loads((root_dir / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    picklescan_project = tomllib.loads(
        (root_dir / "packages/modelaudit-picklescan/pyproject.toml").read_text(encoding="utf-8"),
    )["project"]
    picklescan_requirements = [
        requirement for requirement in root_project["dependencies"] if requirement.startswith("modelaudit-picklescan")
    ]

    assert len(picklescan_requirements) == 1
    assert Requirement(picklescan_requirements[0]).specifier.contains(picklescan_project["version"])


def test_standalone_cpython_support_covers_release_platforms_and_preserves_abi() -> None:
    root_dir = Path(__file__).resolve().parents[1]
    package_dir = root_dir / "packages/modelaudit-picklescan"
    project = tomllib.loads((package_dir / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    cargo = tomllib.loads((package_dir / "Cargo.toml").read_text(encoding="utf-8"))
    workflow = _load_workflow("test.yml")
    job = _jobs(workflow)["picklescan-package"]
    matrix = job["strategy"]["matrix"]
    release_platforms = {
        lane["os"]
        for lane in _jobs(_load_release_workflow())["build-picklescan-package"]["strategy"]["matrix"]["include"]
    }
    assert set(matrix["os"]) == release_platforms
    assert release_platforms == {"ubuntu-latest", "ubuntu-24.04-arm", "macos-15", "macos-15-intel", "windows-latest"}
    assert matrix["python-version"] == ["3.14", "3.15"]
    assert not matrix.get("exclude")
    assert job["timeout-minutes"] == "${{ matrix.timeout-minutes || 30 }}"
    # Entries without a version apply to both recent releases. The rest add individual jobs.
    included = {(lane["os"], lane.get("python-version")): lane.get("timeout-minutes", 30) for lane in matrix["include"]}
    assert len(included) == len(matrix["include"])
    assert included == {
        ("macos-15", None): 60,
        ("macos-15-intel", None): 75,
        ("windows-latest", None): 90,
        ("ubuntu-latest", "3.11"): 30,
        ("ubuntu-latest", "3.12"): 30,
        ("ubuntu-latest", "3.13"): 30,
        ("macos-15-intel", "3.11"): 45,
        ("macos-15-intel", "3.12"): 45,
    }
    versions = set(matrix["python-version"]) | {version for _, version in included if version is not None}
    assert project["requires-python"] == ">=3.11"
    assert cargo["features"]["abi3"] == ["pyo3/abi3-py310"]
    assert {f"Programming Language :: Python :: {version}" for version in versions} == {
        classifier
        for classifier in project["classifiers"]
        if classifier.startswith("Programming Language :: Python :: 3.")
    }

    steps = _job_steps(workflow, "picklescan-package")
    assert "${{ matrix.python-version }}" in _step_by_name(steps, "Pin Python version")["run"]
    assert job["defaults"]["run"]["working-directory"] == "packages/modelaudit-picklescan"
    assert job["defaults"]["run"]["shell"] == "bash"
    rust = _step_by_name(steps, "Check and test the Rust scanner")
    assert rust["if"] == f"matrix.python-version == '{matrix['python-version'][0]}'"
    assert "cargo test" in rust["run"] and "cargo +1.85.0 check --locked" in rust["run"]
    test_run = _step_by_name(steps, "Run standalone package tests")["run"]
    assert '--junitxml="$RUNNER_TEMP/picklescan-test-results.xml"' in test_run
    evidence = _step_by_name(steps, "Preserve Windows standalone test evidence")
    assert evidence["if"] == "always() && runner.os == 'Windows'"
    assert evidence["uses"].startswith("actions/upload-artifact@")
    build = _step_by_name(steps, "Build standalone package")
    output_dir = "/tmp/modelaudit-picklescan-dist"
    primary, retry = build["run"].split("||")
    assert shlex.split(primary, comments=True) == ["uv", "build", "--out-dir", output_dir]
    assert shlex.split(retry) == ["uv", "build", "--offline", "--out-dir", output_dir]
    assert not build.get("continue-on-error")
    smoke = _step_by_name(steps, "Smoke test standalone package wheel install")["run"]
    assert 'uv pip install --python "$SMOKE_PYTHON"' in smoke
    assert "/Scripts/python.exe" in smoke
    assert 'cd "$smoke_dir"' in smoke
    assert '"$SMOKE_PYTHON" -I -' in smoke
    assert "import modelaudit_picklescan._rust as native" in smoke
    assert "origin.is_relative_to(Path(sys.prefix).resolve())" in smoke
    assert 'string.Template("warm").substitute({})' in smoke
    assert 'assert template.status.value == "complete"' in smoke
    assert 'assert template.verdict.value == "clean"' in smoke
    assert 'for method in ("Template.is_valid", "Template.get_identifiers")' in smoke
    assert 'assert helper.verdict.value == "clean"' in smoke


def test_standalone_package_lint_uses_locked_root_ruff_version() -> None:
    root_dir = Path(__file__).resolve().parents[1]
    groups = tomllib.loads((root_dir / "pyproject.toml").read_text(encoding="utf-8"))["dependency-groups"]
    assert {"include-group": "lint"} in groups["dev"]
    assert [Requirement(entry).name for entry in groups["lint"]] == ["ruff"]
    ci = _load_workflow("test.yml")
    checks = ("check", "format --check")
    ruff = "uv run --project ../.. --locked --isolated --only-group lint ruff"
    standalone = {f"{ruff} {check} src tests" for check in checks}
    targets = "modelaudit/ packages/modelaudit-picklescan/src packages/modelaudit-picklescan/tests tests/"

    for workflow, job_name, expected in (
        (ci, "lint", {f"uv run --locked --only-group lint ruff {check} {targets}" for check in checks}),
        (ci, "picklescan-package", standalone),
        (_load_release_workflow(), "build-picklescan-package", standalone),
    ):
        runs = (step.get("run", "").strip() for step in _job_steps(workflow, job_name))
        assert {run for run in runs if "ruff " in run} == expected

    for guide in (
        root_dir / "packages/modelaudit-picklescan/AGENTS.md",
        root_dir / "docs/agents/picklescan-package-split.md",
    ):
        assert standalone.issubset(guide.read_text(encoding="utf-8").splitlines())


@pytest.mark.parametrize(
    ("workflow_name", "job_name"),
    [("test.yml", "picklescan-package"), ("release-please.yml", "build-picklescan-package")],
)
def test_standalone_type_check_uses_supported_mypy(workflow_name: str, job_name: str) -> None:
    root_dir = Path(__file__).resolve().parents[1]
    root_project = tomllib.loads((root_dir / "pyproject.toml").read_text(encoding="utf-8"))
    root_requirement = next(
        requirement
        for entry in root_project["dependency-groups"]["dev"]
        if isinstance(entry, str) and (requirement := Requirement(entry)).name == "mypy"
    )
    workflow = _load_workflow(workflow_name)
    step = _step_by_name(_job_steps(workflow, job_name), "Type check standalone package with mypy")
    command = shlex.split(step["run"])
    requirements = [Requirement(command[index + 1]) for index, arg in enumerate(command) if arg == "--with"]
    standalone_requirement = next(requirement for requirement in requirements if requirement.name == "mypy")

    assert standalone_requirement.specifier == root_requirement.specifier
    assert not standalone_requirement.specifier.contains("2.3.1")
    assert standalone_requirement.specifier.contains("2.4.0")
    assert not standalone_requirement.specifier.contains("2.5.0")
    assert any(requirement.name == "pytest" for requirement in requirements)

    for guide in (
        root_dir / "packages/modelaudit-picklescan/AGENTS.md",
        root_dir / "docs/agents/picklescan-package-split.md",
    ):
        guide_commands = [
            shlex.split(line)
            for line in guide.read_text(encoding="utf-8").splitlines()
            if line.startswith("uv run --with ") and " mypy src tests" in line
        ]
        assert guide_commands, f"{guide.name} must document standalone Mypy validation"
        for guide_command in guide_commands:
            guide_requirements = [
                Requirement(guide_command[index + 1]) for index, arg in enumerate(guide_command) if arg == "--with"
            ]
            guide_mypy = next(requirement for requirement in guide_requirements if requirement.name == "mypy")
            assert guide_mypy.specifier == root_requirement.specifier
            assert any(requirement.name == "pytest" for requirement in guide_requirements)


def test_release_workflow_manual_dispatch_inputs_and_guardrails() -> None:
    workflow = _load_release_workflow()

    triggers = _workflow_triggers(workflow)
    assert triggers["repository_dispatch"] == {"types": ["release-metadata-retry"]}
    dispatch_inputs = triggers["workflow_dispatch"]["inputs"]
    assert dispatch_inputs == {
        "root_version": {
            "description": "Publish an already-versioned root modelaudit release, for example 0.2.39",
            "required": False,
            "type": "string",
        },
        "picklescan_version": {
            "description": "Publish an already-versioned modelaudit-picklescan release, for example 0.1.2",
            "required": False,
            "type": "string",
        },
        "root_provenance_run_id": {
            "description": "Recover root provenance from the original verified publish run, for example 29787069929",
            "required": False,
            "type": "string",
        },
    }

    release_steps = _job_steps(workflow, "release-please")
    manual_step = _step_by_name(release_steps, "Resolve manual release inputs")
    assert manual_step["id"] == "manual"
    assert manual_step["env"] == {
        "ROOT_VERSION": "${{ github.event.inputs.root_version || '' }}",
        "PICKLESCAN_VERSION": "${{ github.event.inputs.picklescan_version || '' }}",
        "ROOT_PROVENANCE_RUN_ID": "${{ github.event.inputs.root_provenance_run_id || '' }}",
    }

    release_action_step = next(
        step for step in release_steps if step.get("uses", "").startswith("googleapis/release-please-action@")
    )
    assert (
        release_action_step["if"]
        == "steps.manual.outputs.manual_release != 'true' && github.event_name != 'repository_dispatch'"
    )

    publish_notes = _step_by_name(release_steps, "Publish notes from the tagged changelogs")
    assert "root_provenance_recovery != 'true'" in publish_notes["if"]
    notes_run = publish_notes["run"]
    assert 'extract --package "$package" --version "$version" --ref "$source"' in notes_run
    assert 'gh release create "$tag" --verify-tag' in notes_run
    assert 'gh release edit "$tag" --repo "$GITHUB_REPOSITORY" --notes-file "$notes"' in notes_run
    assert 'publish_notes modelaudit "$ROOT_VERSION" v' in notes_run
    assert 'publish_notes modelaudit-picklescan "$PICKLESCAN_VERSION" modelaudit-picklescan-v' in notes_run

    check_pr_step = _step_by_name(release_steps, "Check if PR exists")
    assert check_pr_step["env"] == {
        "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
        "PR_OUTPUT": "${{ steps.release.outputs.pr || '' }}",
        "RETRY_EVENT": "${{ github.event.action || '' }}",
        "RETRY_BRANCH": "${{ github.event.client_payload.pr_branch || '' }}",
    }
    check_pr_run = check_pr_step["run"]
    assert '"$branch" != "release-please--branches--main"' in check_pr_run
    assert ".headRefName == $branch" in check_pr_run
    assert '.state == "OPEN" and .baseRefName == "main" and .isCrossRepository == false' in check_pr_run
    assert "Refusing release metadata for an unexpected branch." in check_pr_run


@pytest.mark.skipif(os.name == "nt" or shutil.which("jq") is None, reason="Release PR admission uses Bash and jq")
@pytest.mark.parametrize("event", ["release", "retry"])
def test_release_metadata_requires_open_same_repo_release_branch(tmp_path: Path, event: str) -> None:
    branch = "release-please--branches--main"
    head = "1" * 40
    steps = _job_steps(_load_release_workflow(), "release-please")
    mock = """
gh() {
  if [[ $1 == api ]]; then
    [[ $2 == "repos/$GITHUB_REPOSITORY/git/ref/heads/$RETRY_BRANCH" ]] || return 1
    echo "$REF_HEAD"
  elif [[ -f "$STALE_PR" ]]; then
    cat "$STALE_PR"
    rm "$STALE_PR"
  else
    echo "$MOCK_PR"
  fi
}
sleep() { :; }
"""
    shell = mock + _step_by_name(steps, "Check if PR exists")["run"]
    pr = {"number": 7, "state": "OPEN", "baseRefName": "main", "headRefName": branch, "isCrossRepository": False}
    current = json.dumps({**pr, "headRefOid": head})
    previous = json.dumps({**pr, "headRefOid": "2" * 40})
    output = tmp_path / "output"
    stale = tmp_path / "stale.json"
    env = {
        **os.environ,
        "REF_HEAD": head,
        "MOCK_PR": current,
        "STALE_PR": str(stale),
        "GITHUB_OUTPUT": str(output),
        "GITHUB_REPOSITORY": "example/modelaudit",
        "PR_OUTPUT": json.dumps({"headBranchName": branch}) if event == "release" else "",
        "RETRY_EVENT": "release-metadata-retry" if event == "retry" else "",
        "RETRY_BRANCH": branch,
    }
    for override in (
        {"state": "CLOSED"},
        {"headRefName": "other"},
        {"baseRefName": "other"},
        {"isCrossRepository": True},
        {"headRefOid": None},
        {"headRefOid": "invalid"},
        {"headRefOid": head + "\n"},
        {"number": "7\npr_head=other"},
    ):
        stale.write_text(json.dumps({**pr, "headRefOid": head, **override}))
        assert subprocess.run(["bash", "-c", shell], env=env, capture_output=True, timeout=30).returncode != 0
        assert not output.exists()
    mismatch = subprocess.run(["bash", "-c", shell], env={**env, "MOCK_PR": previous}, capture_output=True, timeout=30)
    assert mismatch.returncode != 0 and not output.exists()
    stale.write_text(previous)
    subprocess.run(["bash", "-c", shell], env=env, capture_output=True, check=True, timeout=30)
    assert not stale.exists()
    assert output.read_text().splitlines() == [f"pr_branch={branch}", "pr_number=7", f"pr_head={head}"]


@pytest.mark.skipif(os.name == "nt", reason="Release workflow Bash execution requires POSIX filesystem semantics")
@pytest.mark.parametrize(
    ("root_version", "picklescan_version", "source_run_id", "expected_code", "expected_fragment"),
    [
        ("0.2.50", "", "29787069929", 0, "root_provenance_recovery=true"),
        ("", "", "29787069929", 1, "requires root_version in X.Y.Z format"),
        ("v0.2.50", "", "29787069929", 1, "requires root_version in X.Y.Z format"),
        ("0.2.50", "", "not-a-run", 1, "requires a numeric source run ID"),
        ("0.2.50", "0.1.9", "29787069929", 1, "cannot publish modelaudit-picklescan"),
        ("0.2.50", "", "", 0, "release_created=true"),
        ("", "0.1.9", "", 0, "picklescan_release_created=true"),
        ("", "", "", 0, "manual_release=false"),
    ],
)
def test_release_workflow_resolves_provenance_only_recovery_inputs(
    root_version: str,
    picklescan_version: str,
    source_run_id: str,
    expected_code: int,
    expected_fragment: str,
    tmp_path: Path,
) -> None:
    output_path = tmp_path / "github-output"

    result = _run_manual_release_step(
        root_version=root_version,
        picklescan_version=picklescan_version,
        source_run_id=source_run_id,
        output_path=output_path,
    )

    assert result.returncode == expected_code
    output = output_path.read_text(encoding="utf-8") if output_path.exists() else result.stdout
    assert expected_fragment in output
    if source_run_id and expected_code == 0:
        assert "manual_release=true" in output
        assert "release_created=false" in output
        assert "picklescan_release_created=false" in output
        assert f"root_provenance_run_id={source_run_id}" in output
        assert f"version={root_version}" in output
        assert f"tag_name=v{root_version}" in output


@pytest.mark.skipif(os.name == "nt", reason="Release workflow Bash execution requires POSIX filesystem semantics")
@pytest.mark.parametrize(
    ("root_version", "picklescan_version", "source_run_id", "expected_error"),
    [
        pytest.param("v0.2.52", "", "", "Invalid root_version", id="root-version-prefix"),
        pytest.param("0.2", "", "", "Invalid root_version", id="root-version-incomplete"),
        pytest.param("01.2.3", "", "", "Invalid root_version", id="root-version-leading-zero"),
        pytest.param("0.02.3", "", "", "Invalid root_version", id="root-minor-leading-zero"),
        pytest.param("0.2.03", "", "", "Invalid root_version", id="root-patch-leading-zero"),
        pytest.param("0.2.52rc1", "", "", "Invalid root_version", id="root-prerelease"),
        pytest.param("0.2.52;echo injected", "", "", "Invalid root_version", id="root-shell-metacharacters"),
        pytest.param(
            "0.2.52\nrelease_created=false",
            "",
            "",
            "Invalid root_version",
            id="root-output-injection",
        ),
        pytest.param("", "v0.1.10", "", "Invalid picklescan_version", id="picklescan-version-prefix"),
        pytest.param("", "0.1", "", "Invalid picklescan_version", id="picklescan-version-incomplete"),
        pytest.param("", "00.1.10", "", "Invalid picklescan_version", id="picklescan-version-leading-zero"),
        pytest.param("", "0.1.10.post1", "", "Invalid picklescan_version", id="picklescan-prerelease"),
        pytest.param(
            "",
            "0.1.10\nmanual_release=false",
            "",
            "Invalid picklescan_version",
            id="picklescan-output-injection",
        ),
        pytest.param(
            "01.2.3",
            "",
            "29787069929",
            "requires root_version in X.Y.Z format",
            id="provenance-root-leading-zero",
        ),
    ],
)
def test_release_workflow_rejects_invalid_manual_release_versions_before_writing_outputs(
    root_version: str,
    picklescan_version: str,
    source_run_id: str,
    expected_error: str,
    tmp_path: Path,
) -> None:
    output_path = tmp_path / "github-output"

    result = _run_manual_release_step(
        root_version=root_version,
        picklescan_version=picklescan_version,
        source_run_id=source_run_id,
        output_path=output_path,
    )

    assert result.returncode == 1
    assert expected_error in result.stdout
    assert not output_path.exists()


@pytest.mark.skipif(os.name == "nt", reason="Release workflow Bash execution requires POSIX filesystem semantics")
@pytest.mark.parametrize(
    ("root_version", "picklescan_version", "expected_outputs"),
    [
        pytest.param(
            "0.2.52",
            "0.1.10",
            (
                "release_created=true",
                "version=0.2.52",
                "tag_name=v0.2.52",
                "picklescan_release_created=true",
                "picklescan_version=0.1.10",
                "picklescan_tag_name=modelaudit-picklescan-v0.1.10",
                "manual_release=true",
            ),
            id="both-current-release-versions",
        ),
        pytest.param(
            "0.0.0",
            "10.20.30",
            (
                "release_created=true",
                "version=0.0.0",
                "tag_name=v0.0.0",
                "picklescan_release_created=true",
                "picklescan_version=10.20.30",
                "picklescan_tag_name=modelaudit-picklescan-v10.20.30",
                "manual_release=true",
            ),
            id="zero-and-multidigit-components",
        ),
    ],
)
def test_release_workflow_preserves_valid_manual_release_versions(
    root_version: str,
    picklescan_version: str,
    expected_outputs: tuple[str, ...],
    tmp_path: Path,
) -> None:
    output_path = tmp_path / "github-output"

    result = _run_manual_release_step(
        root_version=root_version,
        picklescan_version=picklescan_version,
        source_run_id="",
        output_path=output_path,
    )

    assert result.returncode == 0, result.stderr
    assert output_path.read_text(encoding="utf-8").splitlines() == list(expected_outputs)


def test_release_workflow_picklescan_artifacts_stay_in_package_workspace() -> None:
    workflow = _load_release_workflow()

    jobs = workflow["jobs"]
    assert isinstance(jobs, dict)
    build_job = jobs["build-picklescan-package"]
    assert isinstance(build_job, dict)
    run_defaults = build_job["defaults"]["run"]
    assert run_defaults["working-directory"] == "packages/modelaudit-picklescan"

    build_steps = _job_steps(workflow, "build-picklescan-package")

    build_sdist_step = _step_by_name(build_steps, "Build standalone package sdist")
    assert "uv build --sdist --out-dir dist" in build_sdist_step["run"]

    build_manylinux_step = _step_by_name(build_steps, "Build standalone package manylinux wheel")
    assert build_manylinux_step["with"]["args"] == "--release --out dist"
    assert build_manylinux_step["with"]["manylinux"] == "2_28"
    assert "compatibility" not in build_manylinux_step["with"]["args"]

    validate_step = _step_by_name(build_steps, "Validate standalone package metadata")
    assert validate_step["run"] == "uvx twine check dist/*"

    version_check_step = _step_by_name(build_steps, "Verify standalone artifact version consistency")
    assert (
        "artifacts=(dist/modelaudit_picklescan-*.whl dist/modelaudit_picklescan-*.tar.gz)" in version_check_step["run"]
    )
    assert "ls -la dist/" in version_check_step["run"]

    smoke_step = _step_by_name(build_steps, "Smoke test standalone package wheel install")
    assert "picklescan_wheels=(dist/modelaudit_picklescan-*.whl)" in smoke_step["run"]

    upload_step = _step_by_name(build_steps, "Upload standalone package artifacts")
    assert upload_step["with"]["path"] == "packages/modelaudit-picklescan/dist/"

    publish_job = jobs["publish-picklescan-pypi"]
    assert isinstance(publish_job, dict)
    publish_steps = publish_job["steps"]
    assert isinstance(publish_steps, list)
    download_step = _step_by_name(publish_steps, "Download standalone pickle package artifacts")
    assert download_step["with"] == {
        "pattern": "modelaudit-picklescan-dist-*",
        "path": "dist/",
        "merge-multiple": True,
    }


@pytest.mark.skipif(os.name == "nt", reason="Release workflow Bash execution requires POSIX filesystem semantics")
@pytest.mark.parametrize(
    ("job", "step_name", "version_output"),
    [
        ("build", "Verify distribution artifacts and version consistency", "version"),
        ("build-picklescan-package", "Verify standalone artifact version consistency", "picklescan_version"),
    ],
)
@pytest.mark.parametrize("missing_version", [None, "wheel", "sdist"])
def test_release_workflow_reads_artifact_metadata(
    tmp_path: Path, job: str, step_name: str, version_output: str, missing_version: str | None
) -> None:
    step = _step_by_name(_job_steps(_load_release_workflow(), job), step_name)
    version = "1.2.3"
    metadata = f"Version: {version}\n".encode()
    package = "modelaudit" if job == "build" else "modelaudit_picklescan"
    dist = tmp_path / "dist"
    dist.mkdir()
    # A different filename version makes the metadata check observable.
    with zipfile.ZipFile(dist / f"{package}-9.9.9-py3-none-any.whl", "w") as wheel:
        wheel.writestr(f"{package}-9.9.9.dist-info/METADATA", b"" if missing_version == "wheel" else metadata)
    pkg_info = tmp_path / "PKG-INFO"
    pkg_info.write_bytes(b"" if missing_version == "sdist" else metadata)
    with tarfile.open(dist / f"{package}-9.9.9.tar.gz", "w:gz") as sdist:
        sdist.add(pkg_info, arcname=f"{package}-9.9.9/PKG-INFO")

    command = step["run"].replace("${{ needs.release-please.outputs." + version_output + " }}", version)
    result = subprocess.run(
        ["bash", "-c", command],
        cwd=tmp_path,
        env={**os.environ, **step["env"], "EXPECTED_PICKLESCAN_VERSION": "independent"},
        capture_output=True,
        text=True,
    )
    if missing_version is None:
        assert result.returncode == 0, result.stderr
        assert f"validation passed for version {version}" in result.stdout
    else:
        assert result.returncode == 1
        assert "Could not find Version header" in result.stderr


@pytest.mark.parametrize(
    ("artifact", "requirement", "joint", "valid"),
    [
        ("wheel", "modelaudit-picklescan<0.2.0,>=0.1.18", True, True),
        ("sdist", "modelaudit-picklescan>=0.1.18,<0.2.0", True, True),
        ("wheel", "modelaudit-picklescan<0.2.0,>=0.1.17", True, False),
        ("sdist", "modelaudit-picklescan>=0.1.17,<0.2.0", True, False),
        ("wheel", "modelaudit-picklescan>=0.1.18,<0.2.0; python_version>'3.10'", True, False),
        ("sdist", "modelaudit-picklescan>=0.1.18,<0.1.18", True, False),
        ("wheel", "modelaudit-picklescan>=0.1.18", True, False),
        ("sdist", "modelaudit-picklescan>=0.1.18,<0.2.0\nDynamic: Requires-Dist", True, False),
        ("wheel", "modelaudit-picklescan>=0.1.18,<0.2.0\nRequires-Dist: modelaudit_picklescan", True, False),
        ("sdist", "modelaudit-picklescan>=0.1.17,<0.2.0", False, True),
    ],
)
def test_joint_release_requires_accompanying_picklescan_in_root_artifacts(
    tmp_path: Path, artifact: str, requirement: str, joint: bool, valid: bool
) -> None:
    steps = _job_steps(_load_release_workflow(), "build")
    step = _step_by_name(steps, "Verify distribution artifacts and version consistency")
    assert steps.index(step) < steps.index(_step_by_name(steps, "Upload build artifacts"))
    assert step["env"]["EXPECTED_PICKLESCAN_VERSION"] == "${{ needs.release-please.outputs.required_picklescan }}"
    metadata = f"Version: 0.2.62\nRequires-Dist: {requirement}\n".encode()
    if artifact == "wheel":
        path = tmp_path / "modelaudit-0.2.62-py3-none-any.whl"
        with zipfile.ZipFile(path, "w") as wheel:
            wheel.writestr("modelaudit-0.2.62.dist-info/METADATA", metadata)
    else:
        path = tmp_path / "modelaudit-0.2.62.tar.gz"
        with tarfile.open(path, "w:gz") as sdist:
            add_tar_bytes(sdist, "modelaudit-0.2.62/PKG-INFO", metadata)
    result = subprocess.run(
        [sys.executable, "-I", "-", str(path), "root"],
        input=step["env"]["ARTIFACT_VERSION_READER"],
        env={**os.environ, "EXPECTED_PICKLESCAN_VERSION": "0.1.18" if joint else "independent"},
        capture_output=True,
        text=True,
    )
    if valid:
        assert result.returncode == 0 and result.stdout.strip() == "0.2.62", result.stderr
    else:
        assert result.returncode == 1 and "modelaudit-picklescan" in result.stderr


def test_release_workflow_restores_root_runtime_python_after_type_check() -> None:
    workflow = _load_release_workflow()
    steps = _job_steps(workflow, "build")

    type_check_step = _step_by_name(steps, "Type check root package with mypy")
    sync_step = _step_by_name(steps, "Sync dependencies for root runtime checks")
    lint_step = _step_by_name(steps, "Lint root package with Ruff")
    test_step = _step_by_name(steps, "Run root package tests")
    build_step = _step_by_name(steps, "Build package")

    assert "uv sync --python 3.11 --locked --extra all-ci" in type_check_step["run"]
    assert "uv run --python 3.11 --locked mypy modelaudit/ tests/" in type_check_step["run"]
    assert type_check_step["run"].index("uv run --python 3.11 --locked mypy") < type_check_step["run"].index(
        "uv cache prune --ci"
    )
    assert "UV_PROJECT_ENVIRONMENT" not in type_check_step.get("env", {})
    assert "uv python pin 3.12" in sync_step["run"]
    assert "uv sync --locked --extra all-ci" in sync_step["run"]
    assert "uv python pin 3.11" not in "\n".join(step.get("run", "") for step in steps)
    assert steps.index(type_check_step) < steps.index(sync_step) < steps.index(lint_step) < steps.index(test_step)
    assert steps.index(test_step) < steps.index(build_step)


def test_release_workflow_refreshes_both_standalone_package_locks() -> None:
    workflow = _load_release_workflow()
    sync_job = _jobs(workflow)["sync-release-metadata"]
    assert isinstance(sync_job, dict)
    assert sync_job["permissions"] == {"contents": "read", "pull-requests": "read"}
    assert sync_job["needs"] == "release-please"
    assert sync_job["if"] == "needs.release-please.outputs.pr_branch != ''"
    assert sync_job["outputs"] == {"source_sha": "${{ steps.source.outputs.sha }}"}
    sync_steps = _job_steps(workflow, "sync-release-metadata")

    sync_step = _step_by_name(sync_steps, "Sync standalone package lock with pyproject.toml")
    assert sync_step["working-directory"] == "packages/modelaudit-picklescan"
    sync_run = sync_step["run"]
    assert "uv lock" in sync_run
    assert "cargo update --workspace --manifest-path Cargo.toml" in sync_run
    assert "cargo metadata --manifest-path Cargo.toml --locked --no-deps --format-version 1" in sync_run
    assert "cargo check" not in sync_run
    assert "git push" not in sync_run


def test_release_changelogs_keep_one_unreleased_section() -> None:
    root_dir = Path(__file__).resolve().parents[1]
    changelogs = (root_dir / "CHANGELOG.md", root_dir / "packages" / "modelaudit-picklescan" / "CHANGELOG.md")

    for changelog in changelogs:
        headings = [line for line in changelog.read_text(encoding="utf-8").splitlines() if line.startswith("## ")]
        assert headings[0] == "## [Unreleased]"
        assert headings.count("## [Unreleased]") == 1


def test_release_metadata_generation_does_not_keep_write_credentials() -> None:
    workflow = _load_release_workflow()
    sync_steps = _job_steps(workflow, "sync-release-metadata")
    checkout_step = next(step for step in sync_steps if step.get("uses", "").startswith("actions/checkout@"))
    assert checkout_step["with"] == {"ref": "refs/heads/main", "fetch-depth": 0, "persist-credentials": False}
    assert _step_by_name(sync_steps, "Install uv")["with"]["enable-cache"] is False
    assert _step_by_name(sync_steps, "Setup Node.js")["with"]["package-manager-cache"] is False

    source_step = _step_by_name(sync_steps, "Prepare release metadata inputs")
    assert source_step["id"] == "source"
    assert source_step["env"] == {"EXPECTED_HEAD": "${{ needs.release-please.outputs.pr_head }}"}
    assert sync_steps.index(source_step) < sync_steps.index(_step_by_name(sync_steps, "Install uv"))
    assert 'echo "sha=$head" >> "$GITHUB_OUTPUT"' in source_step["run"]

    for name in (
        "Sync uv.lock with pyproject.toml",
        "Sync standalone package lock with pyproject.toml",
        "Install Node dependencies",
        "Format changelogs with Prettier",
    ):
        step = _step_by_name(sync_steps, name)
        assert "GH_TOKEN" not in step.get("env", {})
        assert "git push" not in step["run"]

    upload_step = _step_by_name(sync_steps, "Upload release metadata")
    assert upload_step["with"]["name"] == "modelaudit-release-metadata-${{ github.run_attempt }}"
    assert upload_step["with"]["if-no-files-found"] == "error"
    assert upload_step["with"]["path"].splitlines() == [
        "uv.lock",
        "CHANGELOG.md",
        "packages/modelaudit-picklescan/uv.lock",
        "packages/modelaudit-picklescan/Cargo.lock",
        "packages/modelaudit-picklescan/CHANGELOG.md",
    ]

    push_job = _jobs(workflow)["push-release-metadata"]
    assert isinstance(push_job, dict)
    assert push_job["permissions"] == {"contents": "write", "pull-requests": "read"}
    assert push_job["needs"] == ["release-please", "sync-release-metadata"]
    assert push_job["if"] == "needs.release-please.outputs.pr_branch != ''"
    push_steps = _job_steps(workflow, "push-release-metadata")
    push_checkout = next(step for step in push_steps if step.get("uses", "").startswith("actions/checkout@"))
    assert push_checkout == checkout_step

    download_step = _step_by_name(push_steps, "Download release metadata")
    assert download_step["id"] == "download-metadata"
    assert download_step["continue-on-error"] is True
    assert download_step["with"] == {
        "name": "modelaudit-release-metadata-${{ github.run_attempt }}",
        "path": "${{ runner.temp }}/modelaudit-release-metadata",
    }

    retry_step = _step_by_name(push_steps, "Regenerate missing release metadata")
    assert retry_step["if"] == "steps.download-metadata.outcome != 'success'"
    assert retry_step["env"] == {
        "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
        "PR_BRANCH": "${{ needs.release-please.outputs.pr_branch }}",
        "RETRY_EVENT": "${{ github.event.action || '' }}",
    }
    retry_run = retry_step["run"]
    assert '"$RETRY_EVENT" == "release-metadata-retry"' in retry_run
    assert '"$PR_BRANCH" != "release-please--branches--main"' in retry_run
    assert (
        'gh api "repos/${GITHUB_REPOSITORY}/dispatches" -f event_type=release-metadata-retry '
        '-f "client_payload[pr_branch]=$PR_BRANCH"' in retry_run
    )
    assert "Re-run all jobs" in retry_run
    assert "uv lock" not in retry_run
    assert "git push" not in retry_run
    assert "exit 1" in retry_run

    push_step = _step_by_name(push_steps, "Push release metadata updates")
    assert push_step["env"] == {
        "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
        "PR_BRANCH": "${{ needs.release-please.outputs.pr_branch }}",
        "PR_NUMBER": "${{ needs.release-please.outputs.pr_number }}",
        "EXPECTED_HEAD": "${{ needs.sync-release-metadata.outputs.source_sha }}",
    }
    assert 'git read-tree "$EXPECTED_HEAD"' in push_step["run"]
    assert 'git commit-tree "$tree" -p "$EXPECTED_HEAD"' in push_step["run"]
    assert 'git push --force-with-lease="$ref:$EXPECTED_HEAD"' in push_step["run"]


def _picklescan_release_filenames(version: str) -> tuple[str, ...]:
    return (
        f"modelaudit_picklescan-{version}-cp310-abi3-macosx_10_12_x86_64.whl",
        f"modelaudit_picklescan-{version}-cp310-abi3-macosx_11_0_arm64.whl",
        f"modelaudit_picklescan-{version}-cp310-abi3-manylinux_2_28_aarch64.whl",
        f"modelaudit_picklescan-{version}-cp310-abi3-manylinux_2_28_x86_64.whl",
        f"modelaudit_picklescan-{version}-cp310-abi3-win_amd64.whl",
        f"modelaudit_picklescan-{version}.tar.gz",
    )


def _python_heredoc(command: str) -> str:
    lines = command.splitlines()
    assert lines[0] == "python - <<'PY'"
    assert lines[-1] == "PY"
    return "\n".join(lines[1:-1])


def test_release_workflow_verifies_published_picklescan_package() -> None:
    workflow = _load_release_workflow()

    job = _jobs(workflow)["verify-picklescan-pypi"]
    assert isinstance(job, dict)
    assert job["if"] == "needs.release-please.outputs.picklescan_release_created == 'true'"
    assert job["needs"] == ["publish-picklescan-pypi", "release-please"]
    assert job["permissions"] == {"contents": "read"}
    assert job["env"] == {"EXPECTED_VERSION": "${{ needs.release-please.outputs.picklescan_version }}"}

    steps = _job_steps(workflow, "verify-picklescan-pypi")
    wait_step = _step_by_name(steps, "Wait for modelaudit-picklescan files on PyPI")
    assert wait_step["env"] == {"PYPI_PROJECT": "modelaudit-picklescan"}
    wait_run = wait_step["run"]
    assert "deadline = time.monotonic() + 600" in wait_run
    assert "missing_simple={missing_simple}" in wait_run
    for expected_fragment in _picklescan_release_filenames("{version}"):
        assert expected_fragment in wait_run

    smoke_step = _step_by_name(steps, "Install published modelaudit-picklescan and smoke test API")
    smoke_run = smoke_step["run"]
    assert "--no-cache-dir" in smoke_run
    assert '"modelaudit-picklescan==${EXPECTED_VERSION}"' in smoke_run
    assert 'md.version("modelaudit-picklescan")' in smoke_run
    assert 'find_spec("modelaudit_picklescan._rust")' in smoke_run
    assert 'clean_report.status.value != "complete"' in smoke_run
    assert 'malicious_report.verdict.value != "malicious"' in smoke_run
    assert 'finding.rule_code == "DANGEROUS_CALL"' in smoke_run


@pytest.mark.parametrize(
    ("job_name", "step_name", "project", "version", "expected_files"),
    [
        (
            "verify-picklescan-pypi",
            "Wait for modelaudit-picklescan files on PyPI",
            "modelaudit-picklescan",
            "0.1.9",
            _picklescan_release_filenames("0.1.9"),
        ),
        (
            "verify-pypi",
            "Wait for modelaudit files on PyPI",
            "modelaudit",
            "0.2.50",
            ("modelaudit-0.2.50-py3-none-any.whl", "modelaudit-0.2.50.tar.gz"),
        ),
    ],
)
@pytest.mark.parametrize("content_encoding", ["gzip", "deflate"])
def test_release_workflow_waits_for_compressed_pypi_simple_index(
    job_name: str,
    step_name: str,
    project: str,
    version: str,
    expected_files: tuple[str, ...],
    content_encoding: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workflow = _load_release_workflow()
    wait_run = _step_by_name(_job_steps(workflow, job_name), step_name)["run"]
    script = _python_heredoc(wait_run)

    class EncodedResponse(io.BytesIO):
        def __init__(self, body: bytes, encoding: str) -> None:
            super().__init__(body)
            self.headers = {"Content-Encoding": encoding}

    calls = {"api": 0, "simple": 0}
    api_payload = {"info": {"version": version}, "urls": [{"filename": name} for name in expected_files]}

    def fake_urlopen(url: str | urllib.request.Request, timeout: int = 20) -> io.BytesIO:
        assert timeout == 20
        if isinstance(url, str):
            assert url == f"https://pypi.org/pypi/{project}/{version}/json"
            calls["api"] += 1
            return io.BytesIO(json.dumps(api_payload).encode())

        assert url.full_url == f"https://pypi.org/simple/{project}/"
        assert url.get_header("Accept") == (
            "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01"
        )
        assert url.get_header("Accept-encoding") == "gzip, deflate"
        assert url.get_header("Cache-control") == "max-age=0"
        calls["simple"] += 1
        files: list[dict[str, str | bool]] = [{"filename": name} for name in expected_files]
        files[0]["yanked"] = calls["simple"] == 1
        body = json.dumps({"files": files}).encode()
        encoded_body = gzip.compress(body) if content_encoding == "gzip" else zlib.compress(body)
        return EncodedResponse(encoded_body, content_encoding)

    ticks = iter((0.0, 1.0, 2.0, 3.0))
    monkeypatch.setenv("EXPECTED_VERSION", version)
    monkeypatch.setenv("PYPI_PROJECT", project)
    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks, 601.0))
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)

    exec(compile(script, "release-pypi-propagation-step", "exec"), {})
    assert calls == {"api": 2, "simple": 2}


def test_release_workflow_publishes_picklescan_before_dependent_root() -> None:
    workflow = _load_release_workflow()

    job = _jobs(workflow)["publish-pypi"]
    assert isinstance(job, dict)
    job_condition = job["if"]
    assert "always()" in job_condition
    assert "needs.release-please.outputs.release_created == 'true'" in job_condition
    assert "needs.build.result == 'success'" in job_condition
    assert "needs.release-please.outputs.picklescan_release_created != 'true'" in job_condition
    assert "needs.verify-picklescan-pypi.result == 'success'" in job_condition
    assert job["needs"] == ["build", "release-please", "verify-picklescan-pypi"]

    steps = _job_steps(workflow, "publish-pypi")
    dependency_step = _step_by_name(steps, "Verify the root picklescan dependency is available on PyPI")
    dependency_run = dependency_step["run"]
    assert 'Path("dist").glob("modelaudit-*.whl")' in dependency_run
    assert 'metadata.get_all("Requires-Dist")' in dependency_run
    assert 're.sub(r"^modelaudit[-_]picklescan"' in dependency_run
    assert 're.fullmatch(r"(?:==|!=|>=|<=|>|<)' in dependency_run
    assert "https://pypi.org/pypi/modelaudit-picklescan/json" in dependency_run
    assert 'entry.get("yanked", False)' in dependency_run
    assert "deadline = time.monotonic() + 600" in dependency_run
    assert "Refusing to publish modelaudit with an unavailable picklescan dependency" in dependency_run
    assert "pip install" not in dependency_run
    assert "uv lock" not in dependency_run
    assert "git push" not in dependency_run
    assert steps.index(dependency_step) < steps.index(_step_by_name(steps, "Publish to PyPI"))


@pytest.mark.parametrize(
    ("requirement", "published_version", "missing_wheel", "missing_sdist", "yanked_wheel", "should_pass"),
    [
        ("modelaudit-picklescan<0.2.0,>=0.1.9", "0.1.8", False, False, False, False),
        ("modelaudit-picklescan<0.2.0,>=0.1.9", "0.1.9", True, False, False, False),
        ("modelaudit-picklescan<0.2.0,>=0.1.9", "0.1.9", False, True, False, False),
        ("modelaudit-picklescan<0.2.0,>=0.1.9", "0.1.9", False, False, True, False),
        ("modelaudit-picklescan<0.2.0,>=0.1.9", "0.1.9", False, False, False, True),
        ("modelaudit-picklescan<0.2.0,>=0.1.9", "0.1.9.post1", False, False, False, True),
        ("modelaudit-picklescan>0.1.9,<0.2.0", "0.1.9.post1", False, False, False, False),
        ("modelaudit-picklescan==0.1.9", "0.1.9.post1", False, False, False, False),
        ("modelaudit-picklescan!=0.1.9,<0.2.0", "0.1.9.post1", False, False, False, True),
        ("modelaudit-picklescan<0.2.0,>=0.1.9", "0.1.9rc1", False, False, False, False),
        ("modelaudit-picklescan<0.2.0,>=0.1.9", "0.2.0.post1", False, False, False, False),
        ("modelaudit-picklescan (>=0.1.9, <0.2.0)", "0.1.9", False, False, False, True),
        ("modelaudit-picklescan>=0.1.9rc1,<0.2.0", "0.1.9", False, False, False, False),
    ],
)
def test_root_publish_fails_closed_until_picklescan_is_available(
    requirement: str,
    published_version: str,
    missing_wheel: bool,
    missing_sdist: bool,
    yanked_wheel: bool,
    should_pass: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workflow = _load_release_workflow()
    step = _step_by_name(
        _job_steps(workflow, "publish-pypi"),
        "Verify the root picklescan dependency is available on PyPI",
    )
    script = _python_heredoc(step["run"])

    dist = tmp_path / "dist"
    dist.mkdir()
    with zipfile.ZipFile(dist / "modelaudit-0.2.50-py3-none-any.whl", "w") as archive:
        archive.writestr(
            "modelaudit-0.2.50.dist-info/METADATA",
            f"Metadata-Version: 2.4\nName: modelaudit\nVersion: 0.2.50\nRequires-Dist: {requirement}\n",
        )

    expected_files = list(_picklescan_release_filenames(published_version))
    if missing_wheel:
        expected_files.pop(0)
    if missing_sdist:
        expected_files.pop()
    payload = {
        "releases": {
            published_version: [
                {"filename": filename, "yanked": yanked_wheel and index == 0}
                for index, filename in enumerate(expected_files)
            ]
        }
    }
    ticks = iter((0.0, 1.0, 601.0, 602.0))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda _url, timeout=20: io.BytesIO(json.dumps(payload).encode()),
    )
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks, 602.0))
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)

    if should_pass:
        exec(compile(script, "release-availability-step", "exec"), {})
    else:
        with pytest.raises(SystemExit) as exc_info:
            exec(compile(script, "release-availability-step", "exec"), {})
        assert exc_info.value.code not in (0, None)


def test_release_workflow_verifies_published_root_package_after_picklescan() -> None:
    workflow = _load_release_workflow()

    job = _jobs(workflow)["verify-pypi"]
    assert isinstance(job, dict)
    job_condition = job["if"]
    assert "always()" in job_condition
    assert "needs.release-please.outputs.release_created == 'true'" in job_condition
    assert "needs.publish-pypi.result == 'success'" in job_condition
    assert "needs.release-please.outputs.picklescan_release_created != 'true'" in job_condition
    assert "needs.verify-picklescan-pypi.result == 'success'" in job_condition
    assert job["needs"] == [
        "publish-pypi",
        "publish-picklescan-pypi",
        "release-please",
        "verify-picklescan-pypi",
    ]
    assert job["permissions"] == {"contents": "read"}
    assert job["env"] == {
        "EXPECTED_VERSION": "${{ needs.release-please.outputs.version }}",
        "EXPECTED_PICKLESCAN_VERSION": "${{ needs.release-please.outputs.picklescan_version }}",
        "PICKLESCAN_RELEASE_CREATED": "${{ needs.release-please.outputs.picklescan_release_created }}",
        "PROMPTFOO_DISABLE_TELEMETRY": "1",
    }

    steps = _job_steps(workflow, "verify-pypi")
    wait_step = _step_by_name(steps, "Wait for modelaudit files on PyPI")
    assert wait_step["env"] == {"PYPI_PROJECT": "modelaudit"}
    wait_run = wait_step["run"]
    assert "deadline = time.monotonic() + 600" in wait_run
    assert "missing_simple={missing_simple}" in wait_run
    assert "modelaudit-{version}-py3-none-any.whl" in wait_run
    assert "modelaudit-{version}.tar.gz" in wait_run

    smoke_step = _step_by_name(steps, "Install published modelaudit and run end-to-end smoke tests")
    smoke_run = smoke_step["run"]
    assert "--no-cache-dir" in smoke_run
    assert '"modelaudit[all]==${EXPECTED_VERSION}"' in smoke_run
    assert 'md.version("modelaudit")' in smoke_run
    assert 'md.version("modelaudit-picklescan")' in smoke_run
    assert 'os.environ.get("PICKLESCAN_RELEASE_CREATED") == "true"' in smoke_run
    assert 'env["PROMPTFOO_DISABLE_TELEMETRY"] = "1"' in smoke_run
    assert 'run([modelaudit, "--version"], 0)' in smoke_run
    assert 'run([modelaudit, "doctor", "--show-failed"], 0)' in smoke_run
    assert 'run([modelaudit, "scan", benign, "--format", "json", "--output", benign_json, "--no-cache"], 0)' in (
        smoke_run
    )
    assert 'run([modelaudit, "scan", malicious, "--format", "json", "--output", malicious_json, "--no-cache"], 1)' in (
        smoke_run
    )
    assert 'run([modelaudit, "scan", malicious_zip, "--format", "json", "--output", zip_json, "--no-cache"], 1)' in (
        smoke_run
    )
    assert 'result.get("ruleId") == "S201"' in smoke_run
    assert 'sbom_report.get("bomFormat") != "CycloneDX"' in smoke_run
    assert "Malicious pickle payload executed during scan" in smoke_run


def test_release_workflow_generates_root_provenance_after_successful_publish() -> None:
    workflow = _load_release_workflow()

    job = _jobs(workflow)["provenance"]
    assert isinstance(job, dict)
    job_condition = job["if"]
    assert "always()" in job_condition
    assert "!cancelled()" in job_condition
    assert "needs.release-please.outputs.release_created == 'true'" in job_condition
    assert "needs.build.result == 'success'" in job_condition
    assert "needs.publish-pypi.result == 'success'" in job_condition
    assert "needs.verify-pypi.result == 'success'" in job_condition
    assert job["needs"] == ["build", "publish-pypi", "verify-pypi", "release-please"]


@pytest.mark.parametrize(
    ("uses", "expected"),
    [
        pytest.param(
            "actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd",
            True,
            id="previous-v6-digest",
        ),
        pytest.param(
            "actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803",
            True,
            id="rotated-v6-digest",
        ),
        pytest.param("actions/checkout@0000000000000000000000000000000000000000", False, id="arbitrary-digest"),
        pytest.param("actions/checkout@v6", False, id="mutable-tag"),
        pytest.param(
            "untrusted/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd",
            False,
            id="different-action",
        ),
        pytest.param(None, False, id="non-string"),
    ],
)
def test_checkout_v6_pin_validator(uses: object, expected: bool) -> None:
    assert _is_trusted_checkout_v6_pin(uses) is expected


def test_release_workflow_recovers_root_provenance_without_republishing() -> None:
    workflow = _load_release_workflow()

    release_job = _jobs(workflow)["release-please"]
    assert isinstance(release_job, dict)
    assert release_job["outputs"]["root_provenance_recovery"] == "${{ steps.manual.outputs.root_provenance_recovery }}"
    assert release_job["outputs"]["root_provenance_run_id"] == "${{ steps.manual.outputs.root_provenance_run_id }}"

    job = _jobs(workflow)["root-provenance-recovery"]
    assert isinstance(job, dict)
    job_condition = job["if"]
    assert "!cancelled()" in job_condition
    assert "needs.release-please.result == 'success'" in job_condition
    assert "needs.release-please.outputs.root_provenance_recovery == 'true'" in job_condition
    assert job["needs"] == "release-please"
    assert job["permissions"] == {
        "actions": "read",
        "contents": "write",
        "id-token": "write",
        "attestations": "write",
    }

    steps = _job_steps(workflow, "root-provenance-recovery")
    checkout_step = _step_by_name(steps, "Checkout tagged root release")
    assert _is_trusted_checkout_v6_pin(checkout_step["uses"])
    assert checkout_step["with"] == {
        "ref": "refs/tags/${{ needs.release-please.outputs.tag_name }}",
        "sparse-checkout": "pyproject.toml\nuv.lock\n",
        "persist-credentials": False,
    }

    source_run_step = _step_by_name(steps, "Verify original root publish run")
    source_run = source_run_step["run"]
    assert source_run_step["id"] == "verify-source"
    assert source_run_step["env"] == {
        "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
        "SOURCE_RUN_ID": "${{ needs.release-please.outputs.root_provenance_run_id }}",
    }
    assert '[[ ! "$SOURCE_RUN_ID" =~ ^[1-9][0-9]*$ ]]' in source_run
    assert "tag_commit_sha=$(git rev-parse --verify 'HEAD^{commit}')" in source_run
    assert '[[ ! "$tag_commit_sha" =~ ^[0-9a-f]{40}$ ]]' in source_run
    assert 'gh api "repos/${GITHUB_REPOSITORY}/actions/runs/${SOURCE_RUN_ID}"' in source_run
    assert "gh api --paginate --slurp" in source_run
    assert '"repos/${GITHUB_REPOSITORY}/actions/runs/${SOURCE_RUN_ID}/jobs?per_page=100"' in source_run
    assert 'gh api "repos/${GITHUB_REPOSITORY}"' in source_run
    assert 'run.get("path") != ".github/workflows/release-please.yml"' in source_run
    assert 'run.get("event") not in {"push", "workflow_dispatch"}' in source_run
    assert 'run.get("status") != "completed" or run.get("conclusion") not in {"success", "failure"}' in source_run
    assert 'source_repository.get("full_name") != repository' in source_run
    assert 'repository_metadata.get("full_name") != repository' in source_run
    assert 'repository_metadata.get("default_branch") != "main"' in source_run
    assert 'head_repository.get("full_name") != repository' in source_run
    assert 're.fullmatch(r"[0-9a-f]{40}", head_sha)' in source_run
    assert '"repos/${GITHUB_REPOSITORY}/compare/${source_head_sha}...main"' in source_run
    assert '"repos/${GITHUB_REPOSITORY}/compare/${tag_commit_sha}...main"' in source_run
    assert '"repos/${GITHUB_REPOSITORY}/compare/${tag_commit_sha}...${source_head_sha}"' in source_run
    assert 'comparison.get("status") not in {"ahead", "identical"}' in source_run
    assert "not isinstance(behind_by, int) or isinstance(behind_by, bool) or behind_by != 0" in source_run
    assert 'merge_base.get("sha") != expected_sha' in source_run
    assert (
        'allowed_source_changes = {".github/workflows/release-please.yml", "tests/test_release_workflow.py"}'
        in source_run
    )
    assert 'entry.get("status") in {"added", "modified", "removed", "renamed"}' in source_run
    assert 'entry.get("previous_filename") in allowed_source_changes' in source_run
    assert 'if entry.get("status") == "renamed"' in source_run
    assert 'else entry.get("previous_filename") is None' in source_run
    assert 'echo "source_head_sha=$source_head_sha"' in source_run
    assert 'echo "tag_commit_sha=$tag_commit_sha"' in source_run
    assert '("build", "publish-pypi", "verify-pypi")' in source_run
    assert "if len(matching) != 1" in source_run
    assert 'job.get("status") != "completed" or job.get("conclusion") != "success"' in source_run

    download_step = _step_by_name(steps, "Download original root build artifacts")
    assert download_step["uses"] == "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"
    assert download_step["with"] == {
        "name": "dist",
        "path": "dist/",
        "github-token": "${{ secrets.GITHUB_TOKEN }}",
        "repository": "${{ github.repository }}",
        "run-id": "${{ needs.release-please.outputs.root_provenance_run_id }}",
    }

    verify_step = _step_by_name(steps, "Verify recovered root artifacts match PyPI")
    verify_run = verify_step["run"]
    assert verify_step["env"] == {"EXPECTED_VERSION": "${{ needs.release-please.outputs.version }}"}
    assert 're.fullmatch(r"[0-9]+\\.[0-9]+\\.[0-9]+", version)' in verify_run
    assert 'for filename in ("pyproject.toml", "uv.lock")' in verify_run
    assert "tagged_path.stat().st_size" in verify_run
    assert "tagged_path.read_bytes()" in verify_run
    assert "max_metadata_bytes = 10 * 1024 * 1024" in verify_run
    assert "max_sdist_members = 10_000" in verify_run
    assert "max_sdist_member_bytes = 16 * 1024 * 1024" in verify_run
    assert "max_sdist_bytes = 256 * 1024 * 1024" in verify_run
    assert "Could not parse tagged root pyproject.toml" in verify_run
    assert "Tagged root pyproject.toml has no valid [project] table" in verify_run
    assert 'f"modelaudit-{version}-py3-none-any.whl"' in verify_run
    assert 'f"modelaudit-{version}.tar.gz"' in verify_run
    assert 'paths = list(Path("dist").iterdir())' in verify_run
    assert "Could not inspect recovered root artifacts" in verify_run
    assert "path.is_symlink()" in verify_run
    assert "https://pypi.org/pypi/modelaudit/{version}/json" in verify_run
    assert "pypi_metadata = response.read(max_metadata_bytes + 1)" in verify_run
    assert "len(pypi_metadata) > max_metadata_bytes" in verify_run
    assert "payload = json.loads(pypi_metadata)" in verify_run
    assert "except (OSError, ValueError) as error:" in verify_run
    assert "Could not verify PyPI metadata for modelaudit" in verify_run
    assert 'not isinstance(payload, dict) or not isinstance(payload.get("info"), dict)' in verify_run
    assert 'not isinstance(entry, dict) or not isinstance(entry.get("filename"), str) for entry in urls' in verify_run
    assert 'entry.get("yanked", False)' in verify_run
    assert 'digests = entry.get("digests")' in verify_run
    assert "not isinstance(digests, dict)" in verify_run
    assert 'expected_digest = digests.get("sha256")' in verify_run
    assert "hashlib.sha256(path.read_bytes())" not in verify_run
    assert 'with path.open("rb") as artifact_file:' in verify_run
    assert "artifact_file.read(1024 * 1024)" in verify_run
    assert "digest.update(chunk)" in verify_run
    assert 'f"modelaudit-{version}/{filename}"' in verify_run
    assert 'tarfile.open(Path("dist", f"modelaudit-{version}.tar.gz"), "r|gz")' in verify_run
    assert "member_count > max_sdist_members" in verify_run
    assert "member.size < 0 or member.size > max_sdist_member_bytes" in verify_run
    assert "declared_size > max_sdist_bytes" in verify_run
    assert "member.issym() or member.islnk()" in verify_run
    assert 'member_name = member.name.removesuffix("/") if member.isdir() else member.name' in verify_run
    assert "not member.isreg() and not member.isdir()" in verify_run
    assert 'member.name.startswith("/")' in verify_run
    assert 're.match(r"^[A-Za-z]:", member.name)' in verify_run
    assert '"\\\\" in member.name' in verify_run
    assert 'any(part in {"", ".", ".."} for part in member_parts)' in verify_run
    assert 'any(part.endswith((".", " ")) or ":" in part for part in member_parts)' in verify_run
    assert 'unicodedata.normalize("NFC", posixpath.normpath(member.name)).casefold()' in verify_run
    assert '"NFC", unicodedata.normalize("NFC", posixpath.normpath(member.name)).casefold()' in verify_run
    assert "normalized_name in seen_paths" in verify_run
    assert "parent_paths & seen_files" in verify_run
    assert "normalized_name in seen_parent_paths" in verify_run
    assert "member.name != canonical_name" in verify_run
    assert "member.name in seen_members" in verify_run
    assert "if not member.isreg():" in verify_run
    assert "member.size > max_metadata_bytes or member.size != len(expected_content)" in verify_run
    assert "member_file.read(member.size + 1) != expected_content" in verify_run

    attest_step = _step_by_name(steps, "Generate recovery integrity attestation")
    assert attest_step["uses"] == "actions/attest@59d89421af93a897026c735860bf21b6eb4f7b26"
    assert attest_step["with"]["subject-path"] == (
        "dist/modelaudit-${{ needs.release-please.outputs.version }}-py3-none-any.whl\n"
        "dist/modelaudit-${{ needs.release-please.outputs.version }}.tar.gz\n"
    )
    assert attest_step["with"]["predicate-type"] == "https://promptfoo.dev/modelaudit/attestations/recovery/v1"
    assert json.loads(attest_step["with"]["predicate"]) == {
        "package": "modelaudit",
        "version": "${{ needs.release-please.outputs.version }}",
        "tag": "${{ needs.release-please.outputs.tag_name }}",
        "source_run_id": "${{ needs.release-please.outputs.root_provenance_run_id }}",
        "source_commit": "${{ steps.verify-source.outputs.source_head_sha }}",
        "tag_commit": "${{ steps.verify-source.outputs.tag_commit_sha }}",
        "pypi_json_url": "https://pypi.org/pypi/modelaudit/${{ needs.release-please.outputs.version }}/json",
    }

    sbom_step = _step_by_name(steps, "Generate SBOM from tagged root lockfile")
    assert sbom_step["env"] == {"EXPECTED_VERSION": "${{ needs.release-please.outputs.version }}"}
    assert "--frozen" in sbom_step["run"]
    assert '--output-file "dist/modelaudit-${EXPECTED_VERSION}.cdx.json"' in sbom_step["run"]

    upload_step = _step_by_name(steps, "Upload recovered root artifacts to GitHub Release")
    assert upload_step["env"] == {
        "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
        "ROOT_TAG": "${{ needs.release-please.outputs.tag_name }}",
    }
    assert 'gh release view "$ROOT_TAG" --repo "$GITHUB_REPOSITORY"' in upload_step["run"]
    assert 'gh release upload "$ROOT_TAG" dist/*' in upload_step["run"]
    assert steps.index(source_run_step) < steps.index(download_step) < steps.index(verify_step)
    assert steps.index(verify_step) < steps.index(attest_step) < steps.index(sbom_step)
    assert steps.index(sbom_step) < steps.index(upload_step)
    assert not any(step.get("uses", "").startswith("pypa/gh-action-pypi-publish@") for step in steps)


@pytest.mark.skipif(os.name == "nt", reason="Release workflow Bash mocks require POSIX filesystem semantics")
@pytest.mark.parametrize(
    ("mutation", "should_pass", "expect_comparisons"),
    [
        pytest.param(mutation, should_pass, expect_comparisons, id=f"{mutation}-{should_pass}")
        for mutation, should_pass, expect_comparisons in [
            ("workflow-dispatch", True, True),
            ("push", True, True),
            ("wrong-workflow", False, False),
            ("pull-request", False, False),
            ("wrong-repository", False, False),
            ("wrong-head-repository", False, False),
            ("wrong-default-branch", False, False),
            ("invalid-head-sha", False, False),
            ("run-in-progress", False, False),
            ("provenance-failed", True, True),
            ("run-cancelled", False, False),
            ("missing-job", False, False),
            ("duplicate-job", False, False),
            ("job-in-progress", False, False),
            ("job-failed", False, False),
            ("diverged-head", False, True),
            ("behind-head", False, True),
            ("wrong-merge-base", False, True),
            ("invalid-compare-metadata", False, True),
            ("diverged-tag", False, True),
            ("behind-tag", False, True),
            ("wrong-tag-merge-base", False, True),
            ("invalid-tag-compare-metadata", False, True),
            ("diverged-source-tag", False, True),
            ("behind-source-tag", False, True),
            ("wrong-source-tag-merge-base", False, True),
            ("allowed-renamed-source-tag-file", True, True),
            ("unexpected-source-tag-file", False, True),
            ("unexpected-renamed-source-tag-file", False, True),
            ("unexpected-renamed-destination-tag-file", False, True),
            ("invalid-renamed-source-tag-file", False, True),
            ("unexpected-previous-source-tag-file", False, True),
            ("invalid-source-tag-file-status", False, True),
            ("too-many-source-tag-files", False, True),
            ("invalid-source-tag-compare-metadata", False, True),
            ("invalid-tag-sha", False, False),
            ("invalid-run-id", False, False),
        ]
    ],
)
def test_root_provenance_recovery_rejects_untrusted_source_runs(
    mutation: str,
    should_pass: bool,
    expect_comparisons: bool,
    tmp_path: Path,
) -> None:
    workflow = _load_release_workflow()
    script = _step_by_name(_job_steps(workflow, "root-provenance-recovery"), "Verify original root publish run")["run"]
    repository = "promptfoo/modelaudit"
    source_run_id = "not-a-run" if mutation == "invalid-run-id" else "29787069929"
    source_head_sha = "fa350d96d2e00e0d54c47f282b7f8e0f9660e077"
    tag_commit_sha = "not-a-sha" if mutation == "invalid-tag-sha" else "2f3bb1656318cd5c53c80da5e2cb78b6de7e1b1b"
    run_metadata: dict[str, Any] = {
        "path": ".github/workflows/release-please.yml",
        "event": "push" if mutation == "push" else "workflow_dispatch",
        "status": "completed",
        "conclusion": "success",
        "repository": {"full_name": repository, "default_branch": None},
        "head_repository": {"full_name": repository},
        "head_sha": source_head_sha,
    }
    compare_metadata: dict[str, Any] = {
        "status": "identical" if mutation == "push" else "ahead",
        "behind_by": 0,
        "merge_base_commit": {"sha": source_head_sha},
    }
    tag_compare_metadata: dict[str, Any] = {
        "status": "ahead",
        "behind_by": 0,
        "merge_base_commit": {"sha": tag_commit_sha},
    }
    source_relation_metadata: dict[str, Any] = {
        "status": "ahead",
        "behind_by": 0,
        "merge_base_commit": {"sha": tag_commit_sha},
        "files": [
            {"filename": ".github/workflows/release-please.yml", "status": "modified"},
            {"filename": "tests/test_release_workflow.py", "status": "modified"},
        ],
    }
    repository_metadata: dict[str, Any] = {"full_name": repository, "default_branch": "main"}
    jobs: list[dict[str, Any]] = [
        {"name": job_name, "status": "completed", "conclusion": "success"}
        for job_name in ("release-please", "build", "publish-pypi", "verify-pypi", "provenance")
    ]
    if mutation == "wrong-workflow":
        run_metadata["path"] = ".github/workflows/test.yml"
    elif mutation == "pull-request":
        run_metadata["event"] = "pull_request"
    elif mutation == "wrong-repository":
        run_metadata["repository"]["full_name"] = "attacker/modelaudit"
    elif mutation == "wrong-head-repository":
        run_metadata["head_repository"]["full_name"] = "attacker/modelaudit"
    elif mutation == "wrong-default-branch":
        repository_metadata["default_branch"] = "develop"
    elif mutation == "invalid-head-sha":
        run_metadata["head_sha"] = "not-a-sha"
    elif mutation == "run-in-progress":
        run_metadata["status"] = "in_progress"
        run_metadata["conclusion"] = None
    elif mutation == "provenance-failed":
        run_metadata["conclusion"] = "failure"
        jobs[4]["conclusion"] = "failure"
    elif mutation == "run-cancelled":
        run_metadata["conclusion"] = "cancelled"
        jobs[4]["conclusion"] = "cancelled"
    elif mutation == "missing-job":
        jobs = [job for job in jobs if job["name"] != "verify-pypi"]
    elif mutation == "duplicate-job":
        jobs.append({"name": "publish-pypi", "status": "completed", "conclusion": "success"})
    elif mutation == "job-in-progress":
        jobs[2]["status"] = "in_progress"
        jobs[2]["conclusion"] = None
    elif mutation == "job-failed":
        jobs[1]["conclusion"] = "failure"
    elif mutation == "diverged-head":
        compare_metadata["status"] = "diverged"
    elif mutation == "behind-head":
        compare_metadata["behind_by"] = 1
    elif mutation == "wrong-merge-base":
        compare_metadata["merge_base_commit"]["sha"] = "0" * 40
    elif mutation == "diverged-tag":
        tag_compare_metadata["status"] = "diverged"
    elif mutation == "behind-tag":
        tag_compare_metadata["behind_by"] = 1
    elif mutation == "wrong-tag-merge-base":
        tag_compare_metadata["merge_base_commit"]["sha"] = "0" * 40
    elif mutation == "diverged-source-tag":
        source_relation_metadata["status"] = "diverged"
    elif mutation == "behind-source-tag":
        source_relation_metadata["behind_by"] = 1
    elif mutation == "wrong-source-tag-merge-base":
        source_relation_metadata["merge_base_commit"]["sha"] = "0" * 40
    elif mutation == "allowed-renamed-source-tag-file":
        source_relation_metadata["files"] = [
            {
                "filename": ".github/workflows/release-please.yml",
                "status": "renamed",
                "previous_filename": "tests/test_release_workflow.py",
            }
        ]
    elif mutation == "unexpected-source-tag-file":
        source_relation_metadata["files"] = [{"filename": "modelaudit/core.py", "status": "modified"}]
    elif mutation == "unexpected-renamed-source-tag-file":
        source_relation_metadata["files"] = [
            {
                "filename": ".github/workflows/release-please.yml",
                "status": "renamed",
                "previous_filename": "modelaudit/core.py",
            }
        ]
    elif mutation == "unexpected-renamed-destination-tag-file":
        source_relation_metadata["files"] = [
            {
                "filename": "modelaudit/core.py",
                "status": "renamed",
                "previous_filename": ".github/workflows/release-please.yml",
            }
        ]
    elif mutation == "invalid-renamed-source-tag-file":
        source_relation_metadata["files"] = [{"filename": ".github/workflows/release-please.yml", "status": "renamed"}]
    elif mutation == "unexpected-previous-source-tag-file":
        source_relation_metadata["files"] = [
            {
                "filename": ".github/workflows/release-please.yml",
                "status": "modified",
                "previous_filename": "modelaudit/core.py",
            }
        ]
    elif mutation == "invalid-source-tag-file-status":
        source_relation_metadata["files"] = [{"filename": ".github/workflows/release-please.yml", "status": "copied"}]
    elif mutation == "too-many-source-tag-files":
        source_relation_metadata["files"].append(
            {"filename": ".github/workflows/release-please.yml", "status": "modified"}
        )

    run_path = tmp_path / "run.json"
    jobs_path = tmp_path / "jobs.json"
    repository_path = tmp_path / "repository.json"
    compare_path = tmp_path / "compare.json"
    tag_compare_path = tmp_path / "tag-compare.json"
    source_relation_path = tmp_path / "source-relation.json"
    outputs_path = tmp_path / "outputs.txt"
    calls_path = tmp_path / "calls.jsonl"
    run_path.write_text(json.dumps(run_metadata), encoding="utf-8")
    jobs_path.write_text(json.dumps([{"jobs": jobs[:2]}, {"jobs": jobs[2:]}]), encoding="utf-8")
    repository_path.write_text(json.dumps(repository_metadata), encoding="utf-8")
    compare_payload: dict[str, Any] | list[object] = [] if mutation == "invalid-compare-metadata" else compare_metadata
    compare_path.write_text(json.dumps(compare_payload), encoding="utf-8")
    tag_compare_payload: dict[str, Any] | list[object] = (
        [] if mutation == "invalid-tag-compare-metadata" else tag_compare_metadata
    )
    tag_compare_path.write_text(json.dumps(tag_compare_payload), encoding="utf-8")
    source_relation_payload: dict[str, Any] | list[object] = (
        [] if mutation == "invalid-source-tag-compare-metadata" else source_relation_metadata
    )
    source_relation_path.write_text(json.dumps(source_relation_payload), encoding="utf-8")
    bin_path = tmp_path / "bin"
    bin_path.mkdir()
    gh_path = bin_path / "gh"
    gh_path.write_text(
        "#!/usr/bin/env python3\n"
        "import json\n"
        "import os\n"
        "import sys\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "with Path(os.environ['CALLS_PATH']).open('a', encoding='utf-8') as handle:\n"
        "    handle.write(json.dumps(args) + '\\n')\n"
        "source = (\n"
        "    'SOURCE_RELATION_PATH' "
        "if f\"/compare/{os.environ['TAG_COMMIT_SHA']}...{os.environ['SOURCE_HEAD_SHA']}\" in args[-1]\n"
        "    else 'TAG_COMPARE_PATH' if f\"/compare/{os.environ['TAG_COMMIT_SHA']}...main\" in args[-1]\n"
        "    else 'COMPARE_PATH' if '/compare/' in args[-1]\n"
        "    else 'JOBS_PATH' if '/jobs?' in args[-1]\n"
        "    else 'RUN_PATH' if '/actions/runs/' in args[-1]\n"
        "    else 'REPOSITORY_PATH'\n"
        ")\n"
        "print(Path(os.environ[source]).read_text(encoding='utf-8'))\n",
        encoding="utf-8",
    )
    gh_path.chmod(0o755)
    git_path = bin_path / "git"
    git_path.write_text(
        "#!/usr/bin/env python3\n"
        "import os\n"
        "import sys\n"
        "assert sys.argv[1:] == ['rev-parse', '--verify', 'HEAD^{commit}']\n"
        "print(os.environ['TAG_COMMIT_SHA'])\n",
        encoding="utf-8",
    )
    git_path.chmod(0o755)

    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-euo", "pipefail", "-c", script],
        env={
            "PATH": f"{bin_path}{os.pathsep}{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
            "GH_TOKEN": "test-token",
            "GITHUB_REPOSITORY": repository,
            "SOURCE_RUN_ID": source_run_id,
            "RUN_PATH": str(run_path),
            "JOBS_PATH": str(jobs_path),
            "REPOSITORY_PATH": str(repository_path),
            "COMPARE_PATH": str(compare_path),
            "TAG_COMPARE_PATH": str(tag_compare_path),
            "SOURCE_RELATION_PATH": str(source_relation_path),
            "SOURCE_HEAD_SHA": source_head_sha,
            "TAG_COMMIT_SHA": tag_commit_sha,
            "GITHUB_OUTPUT": str(outputs_path),
            "CALLS_PATH": str(calls_path),
        },
        capture_output=True,
        text=True,
        check=False,
    )

    assert (result.returncode == 0) is should_pass, result.stdout + result.stderr
    if mutation in {"invalid-run-id", "invalid-tag-sha"}:
        assert not calls_path.exists()
        expected_message = (
            "requires a numeric source run ID" if mutation == "invalid-run-id" else "requires a valid tagged commit SHA"
        )
        assert expected_message in result.stdout
        return
    calls = [json.loads(line) for line in calls_path.read_text(encoding="utf-8").splitlines()]
    expected_calls = [
        ["api", f"repos/{repository}/actions/runs/{source_run_id}"],
        ["api", "--paginate", "--slurp", f"repos/{repository}/actions/runs/{source_run_id}/jobs?per_page=100"],
        ["api", f"repos/{repository}"],
    ]
    if expect_comparisons:
        expected_calls.append(["api", f"repos/{repository}/compare/{source_head_sha}...main"])
        expected_calls.append(["api", f"repos/{repository}/compare/{tag_commit_sha}...main"])
        expected_calls.append(["api", f"repos/{repository}/compare/{tag_commit_sha}...{source_head_sha}"])
    assert calls == expected_calls
    if should_pass:
        assert outputs_path.read_text(encoding="utf-8").splitlines() == [
            f"source_head_sha={source_head_sha}",
            f"tag_commit_sha={tag_commit_sha}",
        ]


@pytest.mark.parametrize(
    ("mutation", "should_pass", "expected_error"),
    [
        pytest.param(mutation, should_pass, expected_error, id=f"{mutation}-{should_pass}")
        for mutation, should_pass, expected_error in [
            ("valid", True, None),
            ("directory-sdist-member", True, None),
            ("invalid-version", False, None),
            ("wrong-tag-version", False, None),
            ("invalid-tag-toml", False, "Could not parse tagged root pyproject.toml"),
            ("invalid-tag-utf8", False, "Could not parse tagged root pyproject.toml"),
            ("missing-tag-project", False, "Tagged root pyproject.toml has no valid [project] table"),
            ("invalid-tag-project", False, "Tagged root pyproject.toml has no valid [project] table"),
            ("missing-dist-directory", False, "Could not inspect recovered root artifacts"),
            ("unreadable-dist-directory", False, "Could not inspect recovered root artifacts"),
            ("missing-local", False, None),
            ("extra-local", False, None),
            ("wrong-pypi-version", False, None),
            ("pypi-error", False, "Could not verify PyPI metadata"),
            ("invalid-pypi-json", False, "Could not verify PyPI metadata"),
            ("oversized-pypi-metadata", False, "PyPI metadata for modelaudit 0.2.50 exceeds 10485760 bytes"),
            ("invalid-pypi-metadata", False, "PyPI returned invalid modelaudit metadata"),
            ("invalid-pypi-info", False, "PyPI returned invalid modelaudit metadata"),
            ("invalid-pypi-urls", False, "PyPI returned an invalid artifact list"),
            ("invalid-pypi-entry", False, "PyPI returned an invalid artifact list"),
            ("invalid-pypi-filename", False, "PyPI returned an invalid artifact list"),
            ("missing-pypi-file", False, None),
            ("yanked", False, None),
            ("invalid-pypi-digests", False, "PyPI did not return valid digests"),
            ("invalid-digest", False, None),
            ("hash-mismatch", False, None),
            ("lock-mismatch", False, None),
            ("pyproject-mismatch", False, None),
            ("missing-sdist-metadata", False, None),
            ("duplicate-sdist-metadata", False, None),
            ("linked-sdist-metadata", False, None),
            ("oversized-sdist-metadata", False, None),
            ("traversal-sdist-metadata-alias", False, "contains an unsafe member path"),
            ("symlink-sdist-metadata-alias", False, "contains a linked member"),
            ("hardlink-sdist-member", False, "contains a linked member"),
            ("absolute-sdist-member", False, "contains an unsafe member path"),
            ("drive-sdist-member", False, "contains an unsafe member path"),
            ("backslash-sdist-member", False, "contains an unsafe member path"),
            ("dot-sdist-member", False, "contains an unsafe member path"),
            ("empty-segment-sdist-directory", False, "contains an unsafe member path"),
            ("case-sdist-metadata-alias", False, "contains a metadata path alias"),
            ("trailing-dot-sdist-metadata-alias", False, "contains an unsafe member path"),
            ("trailing-space-sdist-directory-alias", False, "contains an unsafe member path"),
            ("ads-sdist-member", False, "contains an unsafe member path"),
            ("special-sdist-member", False, "contains a non-file member"),
            ("oversized-sdist-member", False, "member has an unsafe size"),
            ("too-many-sdist-members", False, "exceeds 10000 members"),
            ("duplicate-nonmetadata", False, "contains a duplicate or case-normalized path"),
            ("case-alias-nonmetadata", False, "contains a duplicate or case-normalized path"),
            ("case-alias-directory", False, "contains a duplicate or case-normalized path"),
            ("unicode-alias-nonmetadata", False, "contains a duplicate or case-normalized path"),
            ("unicode-casefold-alias-nonmetadata", False, "contains a duplicate or case-normalized path"),
            ("file-before-child", False, "contains a file/directory path conflict"),
            ("child-before-file", False, "contains a file/directory path conflict"),
            ("unicode-file-before-child", False, "contains a file/directory path conflict"),
            ("unicode-child-before-file", False, "contains a file/directory path conflict"),
        ]
    ],
)
def test_root_provenance_recovery_fails_closed_for_unverified_artifacts(
    mutation: str,
    should_pass: bool,
    expected_error: str | None,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    workflow = _load_release_workflow()
    verify_run = _step_by_name(
        _job_steps(workflow, "root-provenance-recovery"), "Verify recovered root artifacts match PyPI"
    )["run"]
    script = _python_heredoc(verify_run)

    version = "0.2.50"
    wheel_name = f"modelaudit-{version}-py3-none-any.whl"
    sdist_name = f"modelaudit-{version}.tar.gz"
    dist_path = tmp_path / "dist"
    dist_path.mkdir()
    (dist_path / wheel_name).write_bytes(b"original wheel")
    project_version = "0.2.49" if mutation == "wrong-tag-version" else version
    project_content = f'[project]\nname = "modelaudit"\nversion = "{project_version}"\n'.encode()
    if mutation == "invalid-tag-toml":
        project_content = b"[project\n"
    elif mutation == "invalid-tag-utf8":
        project_content = b"\xff"
    elif mutation == "missing-tag-project":
        project_content = b'[tool]\nname = "modelaudit"\n'
    elif mutation == "invalid-tag-project":
        project_content = b"project = []\n"
    lock_content = b'version = 1\nrevision = 3\nrequires-python = ">=3.10"\n'
    (tmp_path / "pyproject.toml").write_bytes(project_content)
    (tmp_path / "uv.lock").write_bytes(lock_content)

    metadata_contents = {
        f"modelaudit-{version}/pyproject.toml": project_content,
        f"modelaudit-{version}/uv.lock": lock_content,
    }
    if mutation == "lock-mismatch":
        metadata_contents[f"modelaudit-{version}/uv.lock"] = lock_content.replace(b"revision = 3", b"revision = 4")
    elif mutation == "pyproject-mismatch":
        metadata_contents[f"modelaudit-{version}/pyproject.toml"] = project_content.replace(
            b"modelaudit", b"modelaudix"
        )
    elif mutation in {"missing-sdist-metadata", "linked-sdist-metadata"}:
        metadata_contents.pop(f"modelaudit-{version}/uv.lock")
    elif mutation == "oversized-sdist-metadata":
        metadata_contents[f"modelaudit-{version}/uv.lock"] = b"0" * (10 * 1024 * 1024 + 1)

    with tarfile.open(dist_path / sdist_name, "w:gz") as archive:
        for member_name, content in metadata_contents.items():
            add_tar_bytes(archive, member_name, content)
        if mutation == "duplicate-sdist-metadata":
            add_tar_bytes(archive, f"modelaudit-{version}/uv.lock", lock_content)
        elif mutation == "linked-sdist-metadata":
            archive.addfile(
                make_tar_link(f"modelaudit-{version}/uv.lock", f"modelaudit-{version}/pyproject.toml", tarfile.SYMTYPE)
            )
        elif mutation == "traversal-sdist-metadata-alias":
            add_tar_bytes(archive, f"modelaudit-{version}/sub/../uv.lock", lock_content)
        elif mutation == "symlink-sdist-metadata-alias":
            archive.addfile(make_tar_link(f"modelaudit-{version}/sub", ".", tarfile.SYMTYPE))
            add_tar_bytes(archive, f"modelaudit-{version}/sub/uv.lock", lock_content)
        elif mutation == "hardlink-sdist-member":
            archive.addfile(
                make_tar_link(f"modelaudit-{version}/other.lock", f"modelaudit-{version}/uv.lock", tarfile.LNKTYPE)
            )
        elif mutation == "absolute-sdist-member":
            add_tar_bytes(archive, f"/modelaudit-{version}/other.lock", lock_content)
        elif mutation == "drive-sdist-member":
            add_tar_bytes(archive, f"C:/modelaudit-{version}/other.lock", lock_content)
        elif mutation == "backslash-sdist-member":
            add_tar_bytes(archive, f"modelaudit-{version}\\other.lock", lock_content)
        elif mutation == "dot-sdist-member":
            add_tar_bytes(archive, f"modelaudit-{version}/./other.lock", lock_content)
        elif mutation == "directory-sdist-member":
            directory = tarfile.TarInfo(f"modelaudit-{version}/modelaudit/")
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
        elif mutation == "empty-segment-sdist-directory":
            directory = tarfile.TarInfo(f"modelaudit-{version}/modelaudit//nested/")
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
        elif mutation == "case-sdist-metadata-alias":
            add_tar_bytes(archive, f"modelaudit-{version}/UV.LOCK", lock_content)
        elif mutation == "trailing-dot-sdist-metadata-alias":
            add_tar_bytes(archive, f"modelaudit-{version}/uv.lock.", lock_content)
        elif mutation == "trailing-space-sdist-directory-alias":
            add_tar_bytes(archive, f"modelaudit-{version} /uv.lock", lock_content)
        elif mutation == "ads-sdist-member":
            add_tar_bytes(archive, f"modelaudit-{version}/uv.lock:stream", lock_content)
        elif mutation == "special-sdist-member":
            member = tarfile.TarInfo(f"modelaudit-{version}/device")
            member.type = tarfile.CHRTYPE
            archive.addfile(member)
        elif mutation == "oversized-sdist-member":
            content = b"0" * (16 * 1024 * 1024 + 1)
            add_tar_bytes(archive, f"modelaudit-{version}/large.bin", content)
        elif mutation == "too-many-sdist-members":
            for index in range(10_000):
                archive.addfile(tarfile.TarInfo(f"modelaudit-{version}/extra-{index}"))
        elif mutation in {
            "duplicate-nonmetadata",
            "case-alias-nonmetadata",
            "unicode-alias-nonmetadata",
            "unicode-casefold-alias-nonmetadata",
        }:
            first_name = f"modelaudit-{version}/modelaudit/entry.py"
            second_name = first_name
            if mutation == "case-alias-nonmetadata":
                second_name = f"modelaudit-{version}/modelaudit/ENTRY.py"
            elif mutation == "unicode-alias-nonmetadata":
                first_name = f"modelaudit-{version}/modelaudit/caf\u00e9.py"
                second_name = f"modelaudit-{version}/modelaudit/cafe\u0301.py"
            elif mutation == "unicode-casefold-alias-nonmetadata":
                first_name = f"modelaudit-{version}/modelaudit/S\u0301.py"
                second_name = f"modelaudit-{version}/modelaudit/\u017f\u0301.py"
            for member_name, content in ((first_name, b"safe"), (second_name, b"replaced")):
                add_tar_bytes(archive, member_name, content)
        elif mutation == "case-alias-directory":
            for member_name in (
                f"modelaudit-{version}/modelaudit/package",
                f"modelaudit-{version}/modelaudit/PACKAGE",
            ):
                directory = tarfile.TarInfo(member_name)
                directory.type = tarfile.DIRTYPE
                archive.addfile(directory)
        elif mutation in {
            "file-before-child",
            "child-before-file",
            "unicode-file-before-child",
            "unicode-child-before-file",
        }:
            parent_name = f"modelaudit-{version}/modelaudit/parent"
            child_name = f"{parent_name}/entry.py"
            if mutation.startswith("unicode-"):
                parent_name = f"modelaudit-{version}/modelaudit/S\u0301"
                child_name = f"modelaudit-{version}/modelaudit/\u017f\u0301/entry.py"
            entries: list[tuple[str, bytes]] = [(parent_name, b"file"), (child_name, b"child")]
            if mutation in {"child-before-file", "unicode-child-before-file"}:
                entries.reverse()
            for member_name, content in entries:
                add_tar_bytes(archive, member_name, content)

    contents = {filename: (dist_path / filename).read_bytes() for filename in (wheel_name, sdist_name)}

    urls: list[dict[str, Any]] = [
        {"filename": filename, "yanked": False, "digests": {"sha256": hashlib.sha256(content).hexdigest()}}
        for filename, content in contents.items()
    ]
    payload: Any = {"info": {"version": version}, "urls": urls}
    if mutation == "missing-dist-directory":
        for artifact_path in dist_path.iterdir():
            artifact_path.unlink()
        dist_path.rmdir()
    elif mutation == "unreadable-dist-directory":
        original_iterdir = Path.iterdir

        def reject_artifact_directory(path: Path) -> Iterator[Path]:
            if path.name == "dist":
                raise PermissionError("simulated unreadable artifact directory")
            return original_iterdir(path)

        monkeypatch.setattr(Path, "iterdir", reject_artifact_directory)
    elif mutation == "missing-local":
        (dist_path / sdist_name).unlink()
    elif mutation == "extra-local":
        (dist_path / "unexpected.txt").write_text("unexpected", encoding="utf-8")
    elif mutation == "wrong-pypi-version":
        payload["info"]["version"] = "0.2.49"
    elif mutation == "invalid-pypi-metadata":
        payload = []
    elif mutation == "invalid-pypi-info":
        payload["info"] = []
    elif mutation == "invalid-pypi-urls":
        payload["urls"] = {}
    elif mutation == "invalid-pypi-entry":
        payload["urls"] = ["not-an-artifact"]
    elif mutation == "invalid-pypi-filename":
        payload["urls"] = [{"filename": []}]
    elif mutation == "missing-pypi-file":
        urls.pop()
    elif mutation == "yanked":
        urls[0]["yanked"] = True
    elif mutation == "invalid-digest":
        urls[0]["digests"]["sha256"] = "not-a-sha256"
    elif mutation == "invalid-pypi-digests":
        urls[0]["digests"] = []
    elif mutation == "hash-mismatch":
        urls[0]["digests"]["sha256"] = "0" * 64

    def fake_urlopen(url: str, timeout: int = 20) -> io.BytesIO:
        assert url == f"https://pypi.org/pypi/modelaudit/{version}/json"
        assert timeout == 20
        if mutation == "pypi-error":
            raise urllib.error.URLError("simulated PyPI outage")
        if mutation == "invalid-pypi-json":
            return io.BytesIO(b"not-json")
        if mutation == "oversized-pypi-metadata":
            return io.BytesIO(b" " * (10 * 1024 * 1024 + 1))
        return io.BytesIO(json.dumps(payload).encode())

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("EXPECTED_VERSION", "v0.2.50" if mutation == "invalid-version" else version)
    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    original_read_bytes = Path.read_bytes

    def reject_whole_artifact_read(path: Path) -> bytes:
        if path.parent == dist_path:
            raise AssertionError(f"Recovered artifact was read into memory: {path.name}")
        return original_read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", reject_whole_artifact_read)

    if mutation == "directory-sdist-member":
        original_tar_next = tarfile.TarFile.next

        def preserve_directory_suffix(archive: tarfile.TarFile) -> tarfile.TarInfo | None:
            member = original_tar_next(archive)
            if member is not None and member.isdir():
                member.name += "/"
            return member

        monkeypatch.setattr(tarfile.TarFile, "next", preserve_directory_suffix)

    if should_pass:
        exec(compile(script, "root-provenance-recovery-step", "exec"), {})
    else:
        with pytest.raises(SystemExit) as error:
            exec(compile(script, "root-provenance-recovery-step", "exec"), {})
        if expected_error is not None:
            assert expected_error in str(error.value)
