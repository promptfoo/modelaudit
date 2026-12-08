from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.helpers.workflows import _jobs, _step_by_name, _workflow_triggers

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _load_docker_workflow() -> dict[str, Any]:
    workflow_path = _REPO_ROOT / ".github" / "workflows" / "docker-image-test.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    assert isinstance(workflow, dict)
    return workflow


def _load_docker_publish_workflow() -> dict[str, Any]:
    workflow_path = _REPO_ROOT / ".github" / "workflows" / "docker-publish.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    assert isinstance(workflow, dict)
    return workflow


def _run_tag_validator(tag: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(_REPO_ROOT / "scripts" / "validate_docker_publish_tag.py"), tag],
        check=False,
        capture_output=True,
        text=True,
    )


def _dockerfile_lines(path: str) -> list[str]:
    content = (_REPO_ROOT / path).read_text(encoding="utf-8")
    source_command = "    && . ./docker-install-rust.sh \\"
    if source_command in content:
        copy_command = "COPY . ." if path == "Dockerfile.full" else "COPY docker-install-rust.sh ./"
        assert content.index(copy_command) < content.index(source_command)
        installer = (_REPO_ROOT / "docker-install-rust.sh").read_text(encoding="utf-8")
        content = content.replace(source_command, installer)
    return content.splitlines()


def _dockerfile_arg(path: str, name: str) -> str:
    lines = _dockerfile_lines(path)
    prefix = f"ARG {name}="
    for line in lines:
        if line.startswith(prefix):
            return line.removeprefix(prefix)
    raise AssertionError(f"{path} does not define {name}")


def _job_steps(workflow: dict[str, Any], job_name: str) -> list[dict[str, Any]]:
    job = _jobs(workflow)[job_name]
    assert isinstance(job, dict)
    steps = job["steps"]
    assert isinstance(steps, list)
    return steps


@pytest.mark.parametrize("image", ("lightweight", "full", "tensorflow"))
def test_image_scans_use_the_verified_trivy_binary(image: str) -> None:
    steps = _job_steps(_load_docker_workflow(), f"build-test-{image}")
    installer = _step_by_name(steps, "Install verified Trivy")
    scan = next(step for step in steps if step.get("uses", "").startswith("aquasecurity/trivy-action@"))
    assert steps.index(installer) < steps.index(scan)
    assert "fetch-verified-release.sh" in installer["run"]
    assert scan["with"] == {
        "skip-setup-trivy": True,
        "image-ref": f"modelaudit:{image}",
        "format": "table",
        "exit-code": "1",
        "severity": "CRITICAL,HIGH",
        "ignore-unfixed": True,
    }


@pytest.mark.parametrize(
    ("path", "version"), [("Dockerfile", "3.15"), ("Dockerfile.full", "3.13"), ("Dockerfile.tensorflow", "3.12")]
)
def test_dockerfiles_pin_python_base_images_by_digest(path: str, version: str) -> None:
    tag, digest = _dockerfile_arg(path, "PYTHON_IMAGE").split("@sha256:")
    assert tag == f"python:{version}-slim"
    assert _SHA256_RE.fullmatch(digest)
    lines = _dockerfile_lines(path)
    assert lines.count("FROM ${PYTHON_IMAGE} AS builder") == 1
    assert lines.count("FROM ${PYTHON_IMAGE} AS runtime") == 1


@pytest.mark.parametrize("dockerfile", ("Dockerfile", "Dockerfile.full", "Dockerfile.tensorflow"))
def test_docker_runtime_images_upgrade_vulnerable_debian_packages(dockerfile: str) -> None:
    content = (_REPO_ROOT / dockerfile).read_text(encoding="utf-8")
    runtime_stage = content.split("FROM ${PYTHON_IMAGE} AS runtime", maxsplit=1)[1]
    normalized_stage = re.sub(r"\\\s*\n\s*", " ", runtime_stage)
    upgrade_commands = re.findall(r"apt-get install[^&\n]*--only-upgrade\s+([^&\n]+)", normalized_stage)
    upgraded_packages = {package for command in upgrade_commands for package in command.split()}

    assert {
        "apt",
        "bsdutils",
        "gzip",
        "libapt-pkg7.0",
        "libblkid1",
        "liblastlog2-2",
        "libmount1",
        "libpcre2-8-0",
        "libsmartcols1",
        "libsqlite3-0",
        "libuuid1",
        "libzstd1",
        "login",
        "mount",
        "perl-base",
        "util-linux",
        "zlib1g",
    } <= upgraded_packages


def test_release_please_calls_docker_publisher_for_root_releases() -> None:
    caller_path = _REPO_ROOT / ".github" / "workflows" / "release-please.yml"
    jobs = _jobs(yaml.safe_load(caller_path.read_text(encoding="utf-8")))
    caller = jobs["publish-docker"]
    assert caller["uses"] == "./.github/workflows/docker-publish.yml"
    assert caller["needs"] == "release-please"
    assert caller["if"] == "needs.release-please.outputs.release_created == 'true' && !inputs.root_version"
    assert caller["permissions"] == {"contents": "read", "packages": "write"}
    assert jobs["release-please"]["outputs"]["release_sha"] == "${{ steps.release.outputs.sha }}"
    assert caller["with"] == {
        "release_tag": "${{ needs.release-please.outputs.tag_name }}",
        "release_sha": "${{ needs.release-please.outputs.release_sha }}",
    }
    inputs = _workflow_triggers(_load_docker_publish_workflow())["workflow_call"]["inputs"]
    assert all(inputs[name]["required"] for name in caller["with"])


def _run_publish_script(directory: Path, script: str, **env: str) -> subprocess.CompletedProcess[str]:
    output = directory / "github-output"
    output.write_text("", encoding="utf-8")
    return subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=directory,
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "GITHUB_OUTPUT": str(output), **env},
    )


@pytest.mark.skipif(os.name == "nt", reason="Docker publisher runs Bash on Linux")
def test_docker_publish_validates_root_tag_and_commit_before_push(tmp_path: Path) -> None:
    workflow = _load_docker_publish_workflow()
    source = _REPO_ROOT / "scripts" / "validate_docker_publish_tag.py"
    (tmp_path / "scripts").mkdir()
    shutil.copy(source, tmp_path / "scripts")

    # The annotated tag targets an earlier commit than HEAD.
    setup = _run_publish_script(
        tmp_path,
        """
git init -q
git remote add origin .
git config user.email test@example.com
git config user.name Test
git commit --allow-empty --no-gpg-sign -qm release
git tag -a --no-sign v0.2.10 -m release
git rev-parse HEAD
git commit --allow-empty --no-gpg-sign -qm next
""",
    )
    assert setup.returncode == 0, setup.stderr
    sha = setup.stdout.strip()
    expected = {"image_tag=0.2.10", "source_ref=refs/tags/v0.2.10", f"source_sha={sha}"}
    for mode, tag in (("release", "v0.2.10"), ("manual", "0.2.10")):
        steps = _job_steps(workflow, f"validate-{mode}-publish")
        script = _step_by_name(steps, f"Validate {mode} image tag")["run"]
        result = _run_publish_script(tmp_path, script, IMAGE_TAG=tag, RELEASE_SHA=sha)
        assert result.returncode == 0, result.stderr
        assert set((tmp_path / "github-output").read_text().splitlines()) == expected
        assert _run_publish_script(tmp_path, script, IMAGE_TAG="latest", RELEASE_SHA=sha).returncode != 0
        if mode == "release":
            assert _run_publish_script(tmp_path, script, IMAGE_TAG=tag, RELEASE_SHA="1" * 40).returncode != 0
            assert _run_publish_script(tmp_path, script, IMAGE_TAG="0.2.10", RELEASE_SHA=sha).returncode != 0


def test_docker_publish_manual_dispatch_is_guarded_before_push() -> None:
    workflow = _load_docker_publish_workflow()
    dispatch_inputs = _workflow_triggers(workflow)["workflow_dispatch"]["inputs"]
    assert dispatch_inputs["tag"]["required"]
    assert dispatch_inputs["restore_latest"]["type"] == "boolean"
    assert dispatch_inputs["restore_latest"]["default"] is False
    jobs = _jobs(workflow)
    assert jobs["validate-manual-publish"]["if"] == "github.event_name == 'workflow_dispatch' && !inputs.release_tag"
    assert jobs["validate-manual-publish"]["environment"] == {"name": "ghcr-manual-publish"}
    assert jobs["validate-release-publish"]["if"] == (
        "inputs.release_tag || (github.event_name == 'release' && startsWith(github.event.release.tag_name, 'v'))"
    )
    publish = jobs["publish"]
    checkout = _step_by_name(publish["steps"], "Checkout repo")
    publish_steps = _job_steps(workflow, "publish")
    source_step = _step_by_name(publish_steps, "Resolve source commit")
    assert 'SOURCE_SHA="$(git rev-parse HEAD)"' in source_step["run"]
    assert '[[ "$SOURCE_SHA" != "$EXPECTED_SOURCE_SHA" ]]' in source_step["run"]
    assert "exit 1" in source_step["run"]
    for validator in ("validate-manual-publish", "validate-release-publish"):
        steps = _job_steps(workflow, validator)
        assert _step_by_name(steps, "Checkout repo")["with"]["ref"] == "${{ github.event.repository.default_branch }}"
        assert validator in publish["needs"]
        assert f"needs.{validator}.result == 'success'" in publish["if"]
        assert f"needs.{validator}.outputs.source_ref" in checkout["with"]["ref"]
        assert f"needs.{validator}.outputs.source_sha" in source_step["env"]["EXPECTED_SOURCE_SHA"]

    build = _step_by_name(publish["steps"], "Build and push lightweight image")["with"]
    assert build["platforms"] == "linux/amd64,linux/arm64"
    assert build["tags"] == "${{ steps.meta.outputs.tags }}"

    aliases = _step_by_name(publish["steps"], "Select release aliases")
    assert aliases["if"] == "needs.validate-release-publish.result == 'success' || inputs.restore_latest"
    assert aliases["env"]["RESTORE_LATEST"] == "${{ inputs.restore_latest }}"
    metadata_step = _step_by_name(publish_steps, "Extract metadata")
    assert metadata_step["with"]["context"] == "git"
    assert metadata_step["with"]["flavor"] == "latest=false"
    metadata_tags = metadata_step["with"]["tags"]
    assert set(metadata_tags.splitlines()) == {
        "type=raw,value=${{ env.IMAGE_TAG }}",
        "type=sha",
        "type=raw,value=${{ steps.aliases.outputs.minor }},enable=${{ steps.aliases.outputs.minor != '' }}",
        "type=raw,value=latest,enable=${{ steps.aliases.outputs.latest == 'true' }}",
    }


@pytest.mark.skipif(os.name == "nt" or shutil.which("jq") is None, reason="Docker publisher uses Bash and jq")
def test_docker_publish_aliases_follow_newest_stable_root_versions(tmp_path: Path) -> None:
    tags = ["v0.10.0", "v0.2.10", "v0.2.9", "modelaudit-picklescan-v1.0.0", "v0.10.1-rc.1", "v0.10.2", "v0.10.3"]
    sha = "1" * 40
    releases = [
        {"tag_name": tag, "target_commitish": sha, "draft": tag == "v0.10.2", "prerelease": tag == "v0.10.3"}
        for tag in tags
    ]
    steps = _job_steps(_load_docker_publish_workflow(), "publish")
    mock = """
gh() {
  [[ "$*" == *--paginate* ]] || return 1
  while [[ "$1" != "--jq" ]]; do shift || return 1; done
  jq -r "$2" <<< "$RELEASES"
}
git() { [[ "$*" == "rev-parse HEAD" ]] && echo "$HEAD_SHA"; }
"""
    script = mock + _step_by_name(steps, "Select release aliases")["run"]
    latest = {"latest=true", "minor=0.10"}
    env = {"GITHUB_REPOSITORY": "example/modelaudit", "RELEASES": json.dumps(releases)}
    for tag, restore, head, expected in (
        ("0.10.0", "", sha, latest),
        ("0.2.10", "", sha, {"minor=0.2"}),
        ("0.2.9", "", sha, set()),
        ("0.10.1-rc.1", "", sha, set()),
        ("0.10.0", "true", sha, latest),
        ("0.2.10", "true", sha, None),
        ("0.10.0", "true", "2" * 40, None),
    ):
        result = _run_publish_script(tmp_path, script, IMAGE_TAG=tag, RESTORE_LATEST=restore, HEAD_SHA=head, **env)
        assert (result.returncode == 0) == (expected is not None), (tag, restore, head, result.stderr)
        assert set((tmp_path / "github-output").read_text().splitlines()) == (expected or set()), tag


def test_docker_publish_checks_public_tags_and_runs_both_platforms_by_digest() -> None:
    jobs = _jobs(_load_docker_publish_workflow())
    outputs = jobs["publish"]["outputs"]
    assert outputs["tags"] == "${{ steps.meta.outputs.tags }}"
    assert outputs["digest"] == "${{ steps.build.outputs.digest }}"
    verify = jobs["verify"]
    assert verify["needs"] == "publish"
    assert verify["if"] == "${{ !cancelled() && needs.publish.result == 'success' }}"
    assert verify["permissions"] == {}
    assert set(verify["strategy"]["matrix"]["arch"]) == {"amd64", "arm64"}
    step = _step_by_name(verify["steps"], "Verify published image")
    assert step["env"]["DOCKER_CONFIG"].startswith("${{ runner.temp }}/")
    assert step["env"]["TAGS"] == "${{ needs.publish.outputs.tags }}"
    assert step["env"]["DIGEST"] == "${{ needs.publish.outputs.digest }}"
    assert step["env"]["PLATFORM"] == "linux/${{ matrix.arch }}"
    script = step["run"]
    assert "docker buildx imagetools inspect" in script and '"$actual" != "$DIGEST"' in script
    assert "@${DIGEST}" in script
    assert 'docker run --rm --pull=always --platform "$PLATFORM" "$image" --version' in script


@pytest.mark.parametrize(
    ("tag", "expected_tag"),
    [
        ("0.2.26", "0.2.26"),
        ("v0.2.26", "0.2.26"),
        ("1.0.0-rc.1", "1.0.0-rc.1"),
        ("2.10.0-alpha.1", "2.10.0-alpha.1"),
        ("1.2.3--", "1.2.3--"),
        (f"1.2.3-{'a' * 122}", f"1.2.3-{'a' * 122}"),
    ],
)
def test_docker_publish_tag_validator_allows_immutable_version_tags(tag: str, expected_tag: str) -> None:
    result = _run_tag_validator(tag)

    assert result.returncode == 0
    assert result.stdout == f"{expected_tag}\n"


@pytest.mark.parametrize(
    "tag",
    [
        "",
        "latest",
        "main",
        "sha-abcdef0",
        "0.2",
        "01.2.3",
        "0.02.3",
        "0.2.03",
        "0.2.3+build.1",
        "0.2.3/evil",
        "0.2.3-",
        "0.2.3-01",
        "0.2.3-rc..1",
        "0.2.3-\nlatest",
        " 0.2.3",
        f"1.2.3-{'a' * 123}",
    ],
)
def test_docker_publish_tag_validator_rejects_mutable_or_non_version_tags(tag: str) -> None:
    result = _run_tag_validator(tag)

    assert result.returncode != 0
    assert "only accept immutable version tags" in result.stderr


def test_dockerfiles_verify_pinned_rustup_init_instead_of_streaming_shell() -> None:
    expected_rustup_version = _dockerfile_arg("Dockerfile", "RUSTUP_VERSION")
    expected_amd64_sha256 = _dockerfile_arg("Dockerfile", "RUSTUP_INIT_X86_64_UNKNOWN_LINUX_GNU_SHA256")
    expected_arm64_sha256 = _dockerfile_arg("Dockerfile", "RUSTUP_INIT_AARCH64_UNKNOWN_LINUX_GNU_SHA256")

    assert re.fullmatch(r"\d+\.\d+\.\d+", expected_rustup_version)
    assert _SHA256_RE.fullmatch(expected_amd64_sha256)
    assert _SHA256_RE.fullmatch(expected_arm64_sha256)

    for path in ("Dockerfile", "Dockerfile.full", "Dockerfile.tensorflow"):
        content = "\n".join(_dockerfile_lines(path))
        assert "https://sh.rustup.rs" not in content
        assert "| sh" not in content
        assert "sh -s --" not in content
        assert _dockerfile_arg(path, "RUSTUP_VERSION") == expected_rustup_version
        assert _dockerfile_arg(path, "RUSTUP_INIT_X86_64_UNKNOWN_LINUX_GNU_SHA256") == expected_amd64_sha256
        assert _dockerfile_arg(path, "RUSTUP_INIT_AARCH64_UNKNOWN_LINUX_GNU_SHA256") == expected_arm64_sha256
        assert "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${rustup_target}/rustup-init" in content
        assert "printf '%s  %s\\n' \"${rustup_sha256}\" /tmp/rustup-init > /tmp/rustup-init.sha256" in content
        assert "sha256sum -c /tmp/rustup-init.sha256" in content
        assert content.index("sha256sum -c /tmp/rustup-init.sha256") < content.index(
            "/tmp/rustup-init -y --profile minimal --default-toolchain"
        )


@pytest.mark.parametrize("dockerfile", ("Dockerfile", "Dockerfile.full", "Dockerfile.tensorflow"))
def test_dockerfiles_fallback_to_native_architecture_without_buildkit(dockerfile: str) -> None:
    lines = _dockerfile_lines(dockerfile)
    content = "\n".join(lines)
    architecture_case = 'case "${TARGETARCH:=$(dpkg --print-architecture)}" in'

    assert lines.count("ARG TARGETARCH") == 1
    assert not any(line.startswith("ARG TARGETARCH=") for line in lines)
    assert architecture_case in content
    assert 'amd64) rustup_target="x86_64-unknown-linux-gnu"' in content
    assert 'arm64) rustup_target="aarch64-unknown-linux-gnu"' in content
    assert '*) echo "Unsupported Docker build architecture: ${TARGETARCH}" >&2; exit 1 ;;' in content


@pytest.mark.parametrize("dockerfile", ("Dockerfile", "Dockerfile.full", "Dockerfile.tensorflow"))
def test_dockerfiles_copy_installed_runtime_without_buildkit(dockerfile: str) -> None:
    content = (_REPO_ROOT / dockerfile).read_text(encoding="utf-8")
    wheel_build = content.index("pip wheel")
    staged_install = content.index("pip install --no-cache-dir --prefix=/install")
    runtime_stage = content.index("FROM ${PYTHON_IMAGE} AS runtime")
    installed_copy = content.index("COPY --from=builder /install /usr/local")

    assert wheel_build < staged_install < runtime_stage < installed_copy
    assert "RUN --mount=" not in content
    assert "COPY --from=builder /wheels /wheels" not in content
    assert "rm -rf /wheels" not in content


def test_tensorflow_dockerfile_builds_coordinated_picklescan_wheel() -> None:
    content = (_REPO_ROOT / "Dockerfile.tensorflow").read_text(encoding="utf-8")

    assert "COPY packages/modelaudit-picklescan ./packages/modelaudit-picklescan" in content
    assert "pip wheel --no-cache-dir --no-deps --wheel-dir /wheels" in content
    assert "./packages/modelaudit-picklescan" in content
    assert "pip install --no-cache-dir --prefix=/install -c requirements-tensorflow.txt" in content
    assert "COPY --from=builder /install /usr/local" in content
    assert "/wheels/modelaudit_picklescan-*.whl" in content
    assert content.index("/wheels/modelaudit_picklescan-*.whl") < content.index('".[tensorflow]"')


def test_docker_success_job_waits_for_all_image_results() -> None:
    workflow = _load_docker_workflow()

    success_job = _jobs(workflow)["docker-ci-success"]
    assert isinstance(success_job, dict)
    assert success_job["needs"] == ["build-test-lightweight", "build-test-full", "build-test-tensorflow"]
    assert success_job["if"] == "always()"

    steps = _job_steps(workflow, "docker-ci-success")
    check_step = _step_by_name(steps, "Check if required jobs succeeded")
    check_run = check_step["run"]
    assert 'LIGHTWEIGHT_RESULT="${{ needs.build-test-lightweight.result }}"' in check_run
    assert 'FULL_RESULT="${{ needs.build-test-full.result }}"' in check_run
    assert 'TENSORFLOW_RESULT="${{ needs.build-test-tensorflow.result }}"' in check_run
    assert 'echo "Full Docker build result: $FULL_RESULT"' in check_run
    assert 'echo "TensorFlow Docker build result: $TENSORFLOW_RESULT"' in check_run
    assert '"$LIGHTWEIGHT_RESULT" == "success" || "$LIGHTWEIGHT_RESULT" == "skipped"' in check_run
    assert '"$FULL_RESULT" == "success" || "$FULL_RESULT" == "skipped"' in check_run
    assert '"$TENSORFLOW_RESULT" == "success" || "$TENSORFLOW_RESULT" == "skipped"' in check_run


def test_full_image_ml_dependency_probe_fails_hard() -> None:
    workflow = _load_docker_workflow()

    full_job = _jobs(workflow)["build-test-full"]
    assert isinstance(full_job, dict)
    assert full_job["needs"] == ["changes", "build-test-lightweight"]
    assert full_job["if"] == "needs.changes.outputs.full-image == 'true'"

    steps = _job_steps(workflow, "build-test-full")
    dependency_step = _step_by_name(steps, "Verify ML dependencies in full image")
    dependency_run = dependency_step["run"]
    assert (
        'docker run --rm modelaudit:full python -c "import tensorflow, torch, onnx; '
        "print('All ML dependencies available')\""
    ) in dependency_run
    assert "|| echo" not in dependency_run
    assert "Some ML dependencies missing" not in dependency_run


def test_docker_image_filters_ignore_standalone_release_fragments() -> None:
    steps = _job_steps(_load_docker_workflow(), "changes")
    filter_step = next(step for step in steps if step.get("id") == "filter")
    filters = yaml.safe_load(filter_step["with"]["filters"])
    for image in ("docker", "full-image", "tensorflow-image"):
        sibling = [path for path in filters[image] if path.startswith("packages/modelaudit-picklescan/")]
        assert sibling == ["packages/modelaudit-picklescan/!(changes/**)"]


def test_tensorflow_image_changes_are_built_and_probed() -> None:
    workflow = _load_docker_workflow()
    tensorflow_job = _jobs(workflow)["build-test-tensorflow"]
    assert isinstance(tensorflow_job, dict)
    assert tensorflow_job["needs"] == "changes"
    assert tensorflow_job["if"] == "needs.changes.outputs.tensorflow-image == 'true'"

    steps = _job_steps(workflow, "build-test-tensorflow")
    build_step = _step_by_name(steps, "Build TensorFlow image")
    assert build_step["with"]["file"] == "Dockerfile.tensorflow"
    dependency_step = _step_by_name(steps, "Verify TensorFlow dependency and non-root runtime")
    dependency_run = dependency_step["run"]
    assert "import os, tensorflow" in dependency_run
    assert "assert os.getuid() == 10001" in dependency_run
