"""Reconstruct the #2238 comparison from complete PR diffs without changing refs or the worktree."""

import argparse
import json
import re
import subprocess
from pathlib import Path


def git(*args: str) -> str:
    return subprocess.check_output(["git", "--no-replace-objects", *args], text=True).strip()


def oid(value: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        raise SystemExit(f"Invalid object ID {value!r}")
    return value


def verify(path: Path) -> None:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    main = oid(manifest["main"])
    target = oid(manifest["target"])
    oid(manifest["source"])  # The original monolith is not needed to reconstruct the revised queue.
    rows = manifest["pull_requests"]
    heads = {row["number"]: oid(row["head"]) for row in rows}
    companion = 2357
    expected_numbers = set(range(2240, 2246)) | set(range(2251, 2356)) | {companion}
    if heads.keys() != expected_numbers or len(rows) != len(set(heads.values())):
        raise SystemExit(f"Expected one distinct head for each of the 111 original PRs and #{companion}")
    if rows[-1]["number"] != companion or rows[-1]["steps"] != [] or rows[-1]["prerequisites"] != [2279]:
        raise SystemExit(f"Expected #{companion} last, based on #2279, without any original steps")
    steps = [step for row in rows for step in row["steps"]]
    if sorted(steps) != list(range(1, 175)):
        raise SystemExit("Expected exactly one occurrence of every follow-up step")

    dependencies: dict[int, set[int]] = {}
    seen_commits: set[str] = set()
    previous = main
    for row in rows:
        number = row["number"]
        head = heads[number]
        base = oid(row["merge_base"])
        replay = oid(row["replay"])
        direct = set(row["prerequisites"])
        if len(direct) != len(row["prerequisites"]) or not direct <= dependencies.keys():
            raise SystemExit(f"Invalid prerequisite list or order at #{number}")
        required = direct.union(*(dependencies[n] for n in direct))

        try:
            git("merge-base", "--is-ancestor", base, head)
            if not direct:
                if row["base_branch"] != "main" or base != git("merge-base", "--all", main, head):
                    raise SystemExit(f"Wrong comparison with main at #{number}")
            else:
                if row["base_branch"] == "main" or (len(direct) == 1 and base != heads[next(iter(direct))]):
                    raise SystemExit(f"Wrong prerequisite base at #{number}")
                ancestors = set(git("rev-list", base, "^" + main).splitlines())
                included = {n for n, commit in heads.items() if commit in ancestors}
                if included != required:
                    raise SystemExit(f"Prerequisites disagree with the pinned base at #{number}")

            commits = set(git("rev-list", "--no-merges", f"{base}..{head}").splitlines())
            if not commits or commits & seen_commits:
                raise SystemExit(f"Empty or overlapping commit range at #{number}")
            if row.get("followup") and oid(row["followup"]) not in commits:
                raise SystemExit(f"Follow-up commit is outside the PR at #{number}")

            # A prerequisite merge can contain a conflict resolution absent from all non-merge commits.
            if git("rev-list", "-1", "--parents", replay).split() != [replay, previous]:
                raise SystemExit(f"Broken replay chain at #{number}")
            tree = git("merge-tree", "--write-tree", f"--merge-base={base}", previous, head)
            if tree != git("rev-parse", replay + "^{tree}"):
                raise SystemExit(f"Replay tree disagrees with the complete PR diff at #{number}")
            # A replay must also work without the unrelated PRs earlier in the sequence.
            destination = base if direct else main
            isolated = git("merge-tree", "--write-tree", f"--merge-base={previous}", destination, replay)
            expected_diff = git("merge-tree", "--write-tree", f"--merge-base={base}", destination, head)
            if isolated != expected_diff:
                raise SystemExit(f"Replay draws in other changes at #{number}")
        except subprocess.CalledProcessError as error:
            raise SystemExit(f"Could not verify #{number}\n{error.output}") from error

        dependencies[number] = required
        seen_commits.update(commits)
        previous = replay

    git("merge-base", "--is-ancestor", previous, target)
    expected = git("rev-parse", target + "^{tree}")
    if tree != expected:
        print(git("diff", "--stat", tree, expected))
        raise SystemExit("PRs do not reconstruct the expected tree")

    # The landing guide places the companion immediately after #2279.
    boundary = next(i for i, row in enumerate(rows) if row["number"] == 2279)
    early = oid(rows[boundary]["replay"])
    for row in [rows[-1], *rows[boundary + 1 : -1]]:
        replay = oid(row["replay"])
        early = git("merge-tree", "--write-tree", f"--merge-base={replay}^", early, replay)
    if early != expected:
        raise SystemExit(f"Applying #{companion} immediately after #2279 changed the final tree")
    print(
        f"Verified {len(rows)} PR diffs and replay commits, {len(seen_commits)} distinct non-merge commits, "
        f"{len(steps)} follow-up steps and tree {tree}"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", nargs="?", type=Path, default=Path(__file__).with_name("review-2238.json"))
    verify(parser.parse_args().manifest)
