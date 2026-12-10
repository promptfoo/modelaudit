from __future__ import annotations

import json
import os
import re
import runpy
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import yaml

from tests.helpers.workflows import _jobs, _load_workflow, _step_by_name, _workflow_triggers

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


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
        copy_command = "COPY docker-install-rust.sh ./"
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
    workflow = _load_workflow("docker-image-test.yml")
    job = _jobs(workflow)[f"build-test-{image}"]
    steps = job["steps"]
    installer = _step_by_name(steps, "Install verified Trivy")
    scan = _step_by_name(steps, "Scan image for vulnerabilities")
    assert steps.index(installer) < steps.index(scan)
    assert "fetch-verified-release.sh" in installer["run"]
    assert job["env"]["IMAGE"] == f"modelaudit:{image}"
    build = next(step for step in steps if step.get("uses", "").startswith("docker/build-push-action@"))
    assert build["with"]["tags"] == "${{ env.IMAGE }}"
    assert build["with"]["load"] is True
    assert scan["working-directory"] == "${{ runner.temp }}/trivy-bin"
    assert [line.strip() for line in scan["run"].splitlines() if "trivy image" in line] == [
        './trivy image --timeout 15m --image-src docker --exit-code 1 --severity CRITICAL "$IMAGE"',
        './trivy image --timeout 15m --image-src docker --exit-code 1 --severity HIGH --ignore-unfixed "$IMAGE"',
    ]


@pytest.mark.parametrize("image", ("lightweight", "full"))
def test_container_scan_uses_only_a_read_only_fixture(image: str) -> None:
    steps = _job_steps(_load_workflow("docker-image-test.yml"), f"build-test-{image}")
    run = _step_by_name(steps, "Test scanning a read-only model")["run"]
    assert "python3 -I" in run
    assert ' -v "$fixture:/data/test.pkl:ro" "$IMAGE" /data/test.pkl' in run
    for restriction in ("--cap-drop ALL", "--read-only", "--network none", "--security-opt no-new-privileges"):
        assert restriction in run


def test_lightweight_scan_covers_both_published_architectures() -> None:
    workflow = _load_workflow("docker-image-test.yml")
    job = _jobs(workflow)["build-test-lightweight"]
    assert job["strategy"]["matrix"]["arch"] == ["amd64", "arm64"]
    assert "ubuntu-24.04-arm" in job["runs-on"]
    installer = _step_by_name(job["steps"], "Install verified Trivy")["run"]
    assert "X64)" in installer and "ARM64)" in installer
    assert len(set(re.findall(r"sha256=([a-f0-9]{64})", installer))) == 2


@pytest.mark.parametrize(
    ("path", "version"), [("Dockerfile", "3.15"), ("Dockerfile.full", "3.13"), ("Dockerfile.tensorflow", "3.12")]
)
def test_dockerfiles_pin_python_base_images_by_digest(path: str, version: str) -> None:
    tag, digest = _dockerfile_arg(path, "PYTHON_IMAGE").split("@sha256:")
    assert tag == f"python:{version}-slim"
    assert _SHA256_RE.fullmatch(digest)
    lines = _dockerfile_lines(path)
    assert lines.count("FROM ${PYTHON_IMAGE} AS builder") == 1
    assert lines.count("FROM ${PYTHON_IMAGE} AS prepare") == 1
    assert [line for line in lines if line.startswith("FROM ")][-1] == "FROM scratch AS runtime"


@pytest.mark.parametrize("dockerfile", ("Dockerfile", "Dockerfile.full", "Dockerfile.tensorflow"))
def test_docker_runtime_images_upgrade_vulnerable_debian_packages(dockerfile: str) -> None:
    content = (_REPO_ROOT / dockerfile).read_text(encoding="utf-8")
    runtime_stage = content.split("FROM ${PYTHON_IMAGE} AS prepare", maxsplit=1)[1].split("FROM scratch")[0]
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
        "login.defs",
        "mount",
        "passwd",
        "perl-base",
        "util-linux",
        "zlib1g",
    } <= upgraded_packages


@pytest.mark.parametrize("dockerfile", ("Dockerfile", "Dockerfile.full", "Dockerfile.tensorflow"))
def test_runtime_checks_dependencies_before_removing_installers(dockerfile: str) -> None:
    content = (_REPO_ROOT / dockerfile).read_text(encoding="utf-8")
    assert "COPY . ." not in content
    assert content.index("COPY pyproject.toml README.md LICENSE ./") < content.index("pip wheel")
    if dockerfile != "Dockerfile.tensorflow":
        assert "--no-index /wheels/*.whl" in content
    prepare, runtime = content.split("FROM scratch AS runtime")
    check = prepare.index("python -m pip check")
    assert prepare.index("COPY --from=builder /install") < check
    assert prepare.rfind("pip install") < check
    assert check < prepare.index("python -m pip uninstall --yes pip") < prepare.index("RUN sh /tmp/docker-runtime.sh")
    assert "rm -rf /usr/local/lib/python*/ensurepip" in prepare
    assert "USER appuser" in runtime
    assert [line for line in runtime.splitlines() if line.startswith("COPY ")] == [
        "COPY --from=prepare /rootfs/ /",
        "COPY --from=prepare /usr/local/ /usr/local/",
    ]


@pytest.mark.parametrize(
    ("dockerfile", "extra_modules"),
    [
        ("Dockerfile", set()),
        ("Dockerfile.tensorflow", {"tensorflow", "h5py"}),
        ("Dockerfile.full", {"tensorflow", "h5py", "torch", "onnx", "sklearn"}),
    ],
)
def test_final_stage_loads_native_libraries_as_appuser(dockerfile: str, extra_modules: set[str]) -> None:
    lines = _dockerfile_lines(dockerfile)
    runtime = lines[lines.index("FROM scratch AS runtime") :]
    checks = [line for line in runtime if line.startswith("RUN ")]
    assert len(checks) == 1
    assert runtime.index("USER appuser") < runtime.index(checks[0])
    *command, imports = json.loads(checks[0].removeprefix("RUN "))
    assert command == ["/usr/local/bin/python", "-I", "-B", "-c"]
    assert imports.startswith("import ")
    expected = {"sqlite3", "ssl", "numpy", "scipy.linalg", "modelaudit_picklescan._rust"} | extra_modules
    assert expected <= set(imports.removeprefix("import ").split(", "))


def test_minimal_runtime_changes_check_every_image() -> None:
    workflow = _load_workflow("docker-image-test.yml")
    filter_step = next(step for step in _job_steps(workflow, "changes") if step.get("id") == "filter")
    filters = yaml.safe_load(filter_step["with"]["filters"])
    triggers = _workflow_triggers(workflow)["pull_request"]["paths"]
    for paths in (triggers, filters["docker"], filters["full-image"]):
        assert "docker-entrypoint.py" in paths
    for paths in [triggers, *filters.values()]:
        assert {"docker-runtime.sh", "tests/docker_runtime.py"} <= set(paths)
    for image in ("lightweight", "full", "tensorflow"):
        steps = _job_steps(workflow, f"build-test-{image}")
        check = _step_by_name(steps, "Check minimal runtime")
        assert check["env"]["VARIANT"] == image
        assert "--network none --read-only --tmpfs /tmp --cap-drop ALL" in check["run"]
        assert "--security-opt no-new-privileges" in check["run"]
        assert '--entrypoint python "modelaudit:$VARIANT" -I - "$VARIANT" < tests/docker_runtime.py' in check["run"]


def test_compose_protects_model_inputs_and_limits_privileges() -> None:
    services = yaml.safe_load((_REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    assert set(services) == {"modelaudit-base", "modelaudit-full", "modelaudit-tensorflow"}
    for service in services.values():
        assert service["read_only"] is True
        assert service["volumes"] == ["./models:/models:ro"]
        assert "/tmp" in service["tmpfs"]
        assert service["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in service["security_opt"]


def test_full_entrypoint_uses_isolated_python() -> None:
    # Docker CI also watches the retired entrypoint path for reintroductions.
    assert not (_REPO_ROOT / "docker-entrypoint.sh").exists()
    lines = _dockerfile_lines("Dockerfile.full")
    assert 'ENTRYPOINT ["/usr/local/bin/python", "-I", "/usr/local/bin/docker-entrypoint.py"]' in lines


@pytest.mark.parametrize(
    ("args", "command", "forwarded"),
    [
        ([], "modelaudit", []),
        (["--help"], "modelaudit", ["--help"]),
        (["scan", "a b; $(echo x)*.pkl"], "modelaudit", ["scan", "a b; $(echo x)*.pkl"]),
        (["python.pkl"], "modelaudit", ["python.pkl"]),
        (["python"], "python", []),
        (["python", "-c", "print('a b')", ""], "python", ["-c", "print('a b')", ""]),
        (["-m", "module", "--flag"], "python", ["-m", "module", "--flag"]),
        (["-c", "print('$HOME; *')"], "python", ["-c", "print('$HOME; *')"]),
    ],
)
def test_full_entrypoint_dispatch(
    monkeypatch: pytest.MonkeyPatch, args: list[str], command: str, forwarded: list[str]
) -> None:
    script = _REPO_ROOT / "docker-entrypoint.py"
    monkeypatch.setattr(sys, "argv", [str(script), *args])
    with patch.object(os, "execv") as execute:
        runpy.run_path(str(script), run_name="__main__")
    executable = f"/usr/local/bin/{command}"
    execute.assert_called_once_with(executable, [executable, *forwarded])


def test_release_please_calls_docker_publisher_for_root_releases() -> None:
    caller_path = _REPO_ROOT / ".github" / "workflows" / "release-please.yml"
    jobs = _jobs(yaml.safe_load(caller_path.read_text(encoding="utf-8")))
    caller = jobs["publish-docker"]
    assert caller["uses"] == "./.github/workflows/docker-publish.yml"
    assert caller["if"] == "needs.release-please.outputs.release_created == 'true' && !inputs.root_version"
    assert caller["with"] == {
        "release_tag": "${{ needs.release-please.outputs.tag_name }}",
        "release_sha": "${{ needs.release-please.outputs.release_sha }}",
    }


def test_docker_publish_manual_dispatch_is_guarded_before_push() -> None:
    workflow = _load_workflow("docker-publish.yml")

    dispatch_inputs = _workflow_triggers(workflow)["workflow_dispatch"]["inputs"]
    assert dispatch_inputs["tag"]["required"]
    assert dispatch_inputs["restore_latest"]["default"] is False

    validation_job = _jobs(workflow)["validate-manual-publish"]
    assert validation_job["environment"] == {"name": "ghcr-manual-publish"}

    validation_steps = _job_steps(workflow, "validate-manual-publish")
    validation_checkout = _step_by_name(validation_steps, "Checkout repo")
    assert validation_checkout["with"] == {"ref": "${{ github.event.repository.default_branch }}"}
    validation_run = _step_by_name(validation_steps, "Validate image tag")["run"]
    assert "scripts/validate_docker_publish_tag.py" in validation_run
    assert '"$SOURCE_SHA" != "$RELEASE_SHA"' in validation_run

    release_validation_job = _jobs(workflow)["validate-release-publish"]
    assert release_validation_job["if"] == (
        "inputs.release_tag || (github.event_name == 'release' && startsWith(github.event.release.tag_name, 'v'))"
    )
    assert release_validation_job["steps"] == validation_steps

    publish_job = _jobs(workflow)["publish"]
    assert publish_job["needs"] == ["validate-manual-publish", "validate-release-publish"]
    for job in publish_job["needs"]:
        assert f"needs.{job}.result == 'success'" in publish_job["if"]

    publish_steps = _job_steps(workflow, "publish")
    source_step = _step_by_name(publish_steps, "Resolve source commit")
    assert '"$(git rev-parse HEAD)" != "$EXPECTED_SOURCE_SHA"' in source_step["run"]
    assert "exit 1" in source_step["run"]
    aliases = _step_by_name(publish_steps, "Select release aliases")
    assert aliases["if"] == "needs.validate-release-publish.result == 'success' || inputs.restore_latest"

    metadata_step = _step_by_name(publish_steps, "Extract metadata")
    assert metadata_step["with"]["context"] == "git"
    assert metadata_step["with"]["flavor"] == "latest=false"

    verify = _jobs(workflow)["verify"]
    assert verify["needs"] == "publish" and verify["permissions"] == {}
    assert set(verify["strategy"]["matrix"]["arch"]) == {"amd64", "arm64"}


@pytest.mark.skipif(os.name == "nt" or shutil.which("jq") is None, reason="Docker publisher uses Bash and jq")
def test_docker_publish_aliases_follow_newest_stable_root_versions(tmp_path: Path) -> None:
    tags = ["v0.10.0", "v0.2.10", "v0.2.9", "modelaudit-picklescan-v1.0.0", "v0.10.1-rc.1", "v0.10.2", "v0.10.3"]
    sha = "1" * 40
    releases = [
        {"tag_name": tag, "target_commitish": sha, "draft": tag == "v0.10.2", "prerelease": tag == "v0.10.3"}
        for tag in tags
    ]
    steps = _job_steps(_load_workflow("docker-publish.yml"), "publish")
    script = 'gh() { echo "$RELEASES"; }; git() { echo "$HEAD_SHA"; }\n'
    script += _step_by_name(steps, "Select release aliases")["run"]
    latest = {"latest=true", "minor=0.10"}
    output = tmp_path / "github-output"
    env = {
        **os.environ,
        "GITHUB_REPOSITORY": "example/modelaudit",
        "RELEASES": json.dumps(releases),
        "GITHUB_OUTPUT": str(output),
    }
    for tag, restore, head, expected in (
        ("0.10.0", "", sha, latest),
        ("0.2.10", "", sha, {"minor=0.2"}),
        ("0.2.9", "", sha, set()),
        ("0.10.1-rc.1", "", sha, set()),
        ("0.10.0", "true", sha, latest),
        ("0.2.10", "true", sha, None),
        ("0.10.0", "true", "2" * 40, None),
    ):
        output.write_text("", encoding="utf-8")
        result = subprocess.run(
            ["bash", "-e", "-c", script],
            env=dict(env, IMAGE_TAG=tag, RESTORE_LATEST=restore, HEAD_SHA=head),
            timeout=10,
        )
        assert (result.returncode == 0) == (expected is not None), (tag, restore, head)
        assert set(output.read_text().splitlines()) == (expected or set())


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
    runtime_stage = content.index("FROM ${PYTHON_IMAGE} AS prepare")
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


@pytest.mark.skipif(os.name == "nt", reason="Docker CI uses Bash")
def test_docker_success_requires_successful_detection_and_every_requested_build() -> None:
    job = _jobs(_load_workflow("docker-image-test.yml"))["docker-ci-success"]
    assert job["needs"] == ["changes", "build-test-lightweight", "build-test-full", "build-test-tensorflow"]
    assert job["if"] == "always()"
    step = _step_by_name(job["steps"], "Check if required jobs succeeded")
    assert step["env"] == {
        "CHANGES": "${{ needs.changes.result }}",
        "LIGHTWEIGHT": "${{ needs.changes.outputs.docker }}:${{ needs.build-test-lightweight.result }}",
        "FULL": "${{ needs.changes.outputs.full-image }}:${{ needs.build-test-full.result }}",
        "TENSORFLOW": "${{ needs.changes.outputs.tensorflow-image }}:${{ needs.build-test-tensorflow.result }}",
    }
    env = dict(
        os.environ, CHANGES="success", LIGHTWEIGHT="true:success", FULL="false:skipped", TENSORFLOW="true:success"
    )
    command = ["bash", "-e", "-c", step["run"]]
    subprocess.run(command, env=env, check=True, timeout=10)
    for key, invalid in (
        ("CHANGES", "failure"),
        ("LIGHTWEIGHT", "true:failure"),
        ("FULL", "true:skipped"),
        ("FULL", ":skipped"),
        ("TENSORFLOW", "true:cancelled"),
    ):
        result = subprocess.run(command, env={**env, key: invalid}, check=False, timeout=10)
        assert result.returncode != 0, (key, invalid)


def test_full_image_ml_dependency_probe_fails_hard() -> None:
    workflow = _load_workflow("docker-image-test.yml")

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


def test_docker_image_filters_cover_build_inputs_and_ignore_release_fragments() -> None:
    workflow = _load_workflow("docker-image-test.yml")
    paths = _workflow_triggers(workflow)["pull_request"]["paths"]
    steps = _job_steps(workflow, "changes")
    filters = yaml.safe_load(next(step for step in steps if step.get("id") == "filter")["with"]["filters"])
    for inputs in [paths, *filters.values()]:
        assert {"pyproject.toml", "modelaudit/**", ".dockerignore", "docker-install-rust.sh"} <= set(inputs)
    # The full job depends on lightweight, which must also run for entrypoint changes.
    for inputs in (paths, filters["docker"], filters["full-image"]):
        assert "docker-entrypoint.sh" in inputs
    for image in ("docker", "full-image", "tensorflow-image"):
        sibling = [path for path in filters[image] if path.startswith("packages/modelaudit-picklescan/")]
        assert sibling == ["packages/modelaudit-picklescan/!(changes/**)"]
        assert "LICENSE" in filters[image]
    assert "LICENSE" in _workflow_triggers(_load_workflow("docker-image-test.yml"))["pull_request"]["paths"]


def test_tensorflow_image_changes_are_built_and_probed() -> None:
    workflow = _load_workflow("docker-image-test.yml")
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
