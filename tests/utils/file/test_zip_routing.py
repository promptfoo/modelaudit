"""Compare explicit ZIP scans with directory discovery of the same bytes."""

import random
import zipfile
from pathlib import Path

import pytest

from modelaudit.core import determine_exit_code, scan_model_directory_or_file
from modelaudit.core_results import results_have_inconclusive_outcome
from modelaudit.scanner_results import IssueSeverity


@pytest.mark.regression
@pytest.mark.parametrize("seed", [*range(6), *(pytest.param(i, marks=pytest.mark.slow) for i in range(6, 24))])
def test_model_zip_directory_discovery_preserves_traversal_findings(tmp_path: Path, seed: int) -> None:
    rng = random.Random(seed)
    suffix = (".jpg", ".txt", ".bin", ".pt", "", ".zip")[seed % 6]
    depth = rng.randrange(4)
    prefix = "part/" * depth
    leaf = f"layer-{seed}.txt"
    # Keep a model member so directory discovery should select even a disguised ZIP.
    members = [("model.pkl", b"\x80\x02N."), ("notes.txt", b"weights")]
    rng.shuffle(members)
    index = rng.randrange(len(members) + 1)
    compression = rng.choice((zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED))
    comment = b"x" * rng.randrange(256)

    for traversal in (False, True):
        name = prefix + ("../" * (depth + 1) if traversal else "v..1/") + leaf
        root = tmp_path / ("unsafe" if traversal else "safe")
        root.mkdir()
        archive = root / "original.zip"
        with zipfile.ZipFile(archive, "w", compression=compression) as z:
            z.comment = comment
            for entry, data in [*members[:index], (name, b"test"), *members[index:]]:
                z.writestr(entry, data)

        direct = scan_model_directory_or_file(str(archive), cache_enabled=False)
        archive.rename(root / f"renamed{suffix}")
        discovered = scan_model_directory_or_file(str(root), cache_enabled=False)
        expected = [(name, IssueSeverity.CRITICAL)] if traversal else []
        for result in (direct, discovered):
            assert result.success
            assert result.files_scanned == 1
            assert not results_have_inconclusive_outcome(result)
            assert determine_exit_code(result) == int(traversal)
            assert [(i.details.get("entry"), i.severity) for i in result.issues if i.rule_code == "S405"] == expected
