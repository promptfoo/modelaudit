"""Replay the PR diffs and non-merge commits for #2238 without changing refs or the worktree."""

import json
import re
import subprocess
from pathlib import Path


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def oid(value: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        raise ValueError(value)
    return value


def verify() -> None:
    manifest = json.loads(Path(__file__).with_name("review-2238.json").read_text(encoding="utf-8"))
    seen: set[int] = set()
    steps: list[int] = []
    replayed: set[str] = set()
    tree = oid(manifest["main"])
    for row in manifest["pull_requests"]:
        number = row["number"]
        if number in seen or not set(row["prerequisites"]) <= seen:
            raise SystemExit(f"Invalid order at #{number}")
        seen.add(number)
        steps.extend(row["steps"])
        before = oid(row["merge_base"])
        after = oid(row["head"])
        git("merge-base", "--is-ancestor", before, after)
        try:
            squash = git("merge-tree", "--write-tree", f"--merge-base={before}", tree, after)
            commits = git("rev-list", "--reverse", "--topo-order", "--no-merges", f"{before}..{after}")
            for commit in commits.splitlines():
                if commit in replayed:
                    raise SystemExit(f"Duplicate commit in #{number}: {commit}")
                replayed.add(commit)
                tree = git("merge-tree", "--write-tree", f"--merge-base={commit}^", tree, commit)
            if tree != squash:
                raise SystemExit(f"Replaying individual commits disagrees with the PR diff at #{number}")
        except subprocess.CalledProcessError as error:
            raise SystemExit(f"Could not apply #{number}\n{error.output}") from error
    if sorted(steps) != list(range(1, 175)):
        raise SystemExit("Expected exactly one occurrence of every follow-up step")
    expected = git("rev-parse", oid(manifest["target"]) + "^{tree}")
    if tree != expected:
        print(git("diff", "--stat", tree, expected))
        raise SystemExit("PRs do not reconstruct the expected tree")
    print(f"Verified {len(seen)} PR diffs, {len(replayed)} commits, {len(steps)} follow-up steps and tree {tree}")


if __name__ == "__main__":
    verify()
