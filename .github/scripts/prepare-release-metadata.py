"""Prepare a protected release base for the lock generators and changelog renderer."""

import json
import re
import subprocess
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]

SIBLING = "packages/modelaudit-picklescan"
MANIFEST = ".release-please-manifest.json"
VERSION = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")


def release_file(head: str, path: str) -> bytes:
    mode = subprocess.check_output(["git", "ls-tree", "--format=%(objectmode)", head, "--", path]).strip()
    if mode != b"100644":
        raise ValueError(f"Expected a regular release file at {path}")
    return subprocess.check_output(["git", "cat-file", "blob", f"{head}:{path}"])


def version_parts(version: str) -> tuple[int, ...]:
    return tuple(map(int, version.split(".")))


def paired_release(previous: dict[str, str], current: dict[str, str]) -> bool:
    if not isinstance(current, dict) or current.keys() != {".", SIBLING}:
        raise ValueError("Unexpected packages in the release manifest")
    for package, version in current.items():
        if not isinstance(version, str) or not VERSION.fullmatch(version):
            raise ValueError("Invalid release version")
        if version_parts(version) < version_parts(previous[package]):
            raise ValueError(f"Release version decreased for {package} from {previous[package]} to {version}")
    return all(current[package] != previous[package] for package in current)


def manual_floor(source: str, root: str, requested: str) -> str:
    """Recover the original pair even when only the root is being retried."""
    if source.startswith("refs/tags/") and version_parts(root) <= (0, 2, 61):
        return "independent"  # Tagged releases before the joint minimum policy.
    current: dict[str, str] = json.loads(release_file(source, MANIFEST))
    if current["."] != root:
        raise ValueError(f"{source} does not declare modelaudit {root}")
    # A missing tag may be restored at a later commit, even after a sibling-only release.
    changes = subprocess.check_output(["git", "rev-list", "--first-parent", source, "--", MANIFEST], text=True)
    for commit in changes.splitlines():
        previous = json.loads(release_file(f"{commit}^", MANIFEST))
        if previous["."] != root:
            if not paired_release(previous, current):
                if requested:
                    raise ValueError("Retry independently released packages in separate runs")
                return "independent"
            sibling = current[SIBLING]
            if requested and requested != sibling:
                raise ValueError(f"ModelAudit {root} was released with PickleScan {sibling}")
            return sibling
        current = previous
    raise ValueError(f"Cannot find the manifest change for modelaudit {root}")


def align_sibling_requirement(project: bytes, version: str, *, explicit: bool) -> bytes:
    """Raise the minimum within the reviewed range unless the PR explicitly changes it."""
    dependencies = tomllib.loads(project.decode())["project"].get("dependencies", [])
    for dependency in dependencies:
        bounds = re.fullmatch(r"modelaudit-picklescan>=([0-9.]+),<([0-9.]+)", dependency)
        if bounds:
            floor, ceiling = bounds.groups()
            released = version_parts(version)
            if released < version_parts(floor):
                raise ValueError(f"Cannot lower the modelaudit-picklescan minimum from {floor} to {version}")
            if released >= version_parts(ceiling):
                if not explicit:
                    raise ValueError(f"Review and widen {dependency} before releasing modelaudit-picklescan {version}")
                major, minor, _ = released
                ceiling = f"{major + 1}.0.0" if major else f"0.{minor + 1}.0"
            new = f"modelaudit-picklescan>={version},<{ceiling}"
            updated = project.replace(f'"{dependency}"'.encode(), f'"{new}"'.encode(), 1)
            if new in tomllib.loads(updated.decode())["project"]["dependencies"]:
                return updated
    raise ValueError("Expected a bounded modelaudit-picklescan requirement in pyproject.toml")


def release_projects(base: str, head: str) -> dict[str, bytes]:
    """Reconstruct release configuration from Git objects without checking out the candidate."""
    candidate = release_file(head, MANIFEST)
    current = json.loads(candidate)
    previous = json.loads(release_file(base, MANIFEST))
    projects = {".": ["pyproject.toml"], SIBLING: [f"{SIBLING}/pyproject.toml", f"{SIBLING}/Cargo.toml"]}
    paired = paired_release(previous, current)
    files = {MANIFEST: candidate}
    for package, paths in projects.items():
        version = current[package]
        for path in paths:
            original = release_file(base, path)
            table = "package" if path.endswith("/Cargo.toml") else "project"
            protected_version = tomllib.loads(original.decode())[table]["version"]
            # Main can already carry a future version for a component outside this release.
            target_version = protected_version if previous.get(package) == version else version
            before = f'version = "{protected_version}"'.encode()
            after = f'version = "{target_version}"'.encode()
            contents, count = re.subn(rb"^" + re.escape(before) + rb"(?=[ \t]*(?:#|\r?$))", after, original, flags=re.M)
            proposed = release_file(head, path)
            if path == "pyproject.toml" and proposed != contents:
                contents = align_sibling_requirement(contents, current[SIBLING], explicit=True)
            if count != 1 or proposed != contents:
                raise ValueError(f"Unexpected release configuration change in {path}")
            if path == "pyproject.toml" and paired:
                contents = align_sibling_requirement(contents, current[SIBLING], explicit=False)
            files[path] = contents
    return files


def prepare(base: str, head: str) -> None:
    # Only the merge base with protected main supplies tools, config, fragments and dependency locks.
    subprocess.run(["git", "switch", "--detach", base], check=True)
    if subprocess.run(["git", "diff", "--quiet", base, head, "--", "changes", f"{SIBLING}/changes"]).returncode:
        raise ValueError("Release candidate fragments differ from main; merge fragment edits on main first")

    for path, contents in release_projects(base, head).items():
        Path(path).write_bytes(contents)
    for changelog in ("CHANGELOG.md", f"{SIBLING}/CHANGELOG.md"):
        Path(changelog).write_bytes(release_file(head, changelog))


if __name__ == "__main__":
    if sys.argv[1] == "--root-project":
        sys.stdout.buffer.write(release_projects(*sys.argv[2:])["pyproject.toml"])
    elif sys.argv[1] == "--manual-floor":
        print(manual_floor(*sys.argv[2:]))
    else:
        prepare(*sys.argv[1:])
