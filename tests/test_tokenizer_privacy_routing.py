import gzip
import tarfile
import zipfile
from pathlib import Path

import pytest

from modelaudit.core import scan_file, scan_model_directory_or_file, scan_model_streaming
from modelaudit.core_results import determine_exit_code
from modelaudit.scanners import get_scanner_for_file
from modelaudit.scanners.archive_dispatch import scan_nested_file
from modelaudit.scanners.base import CheckStatus, IssueSeverity
from tests.helpers.file_creators import write_hf_tokenizer_json

_EMAIL = "sample.person@example.org"


@pytest.mark.parametrize("bundle", ["directory", ".zip", ".tar.gz"])
def test_tokenizer_privacy_findings_follow_artifacts_through_bundle_scan(tmp_path: Path, bundle: str) -> None:
    folder = tmp_path / "release"
    folder.mkdir()
    write_hf_tokenizer_json(folder / "tokenizer.json", {"model": {"type": "BPE", "vocab": {_EMAIL: 0}, "merges": []}})
    (folder / "spiece.vocab").write_text(f"<unk>\t0\n▁{_EMAIL}\t-2.5\n", encoding="utf-8")
    (folder / "benign.vocab").write_text("<unk>\t0\n▁example.org\t-1\n", encoding="utf-8")

    target = tmp_path / ("release" + bundle)
    if bundle == ".zip":
        with zipfile.ZipFile(target, "w") as archive:
            for path in folder.iterdir():
                archive.write(path, path.relative_to(tmp_path))
    elif bundle == ".tar.gz":
        with tarfile.open(target, "w:gz") as archive_tar:
            archive_tar.add(folder, folder.name)
    else:
        target = folder

    result = scan_model_directory_or_file(str(target), cache_enabled=False)
    assert determine_exit_code(result) == 1
    findings = [issue for issue in result.issues if issue.details.get("indicator") == "email"]
    assert sorted(Path(issue.location or "").name for issue in findings) == ["spiece.vocab", "tokenizer.json"]
    assert all(issue.severity == IssueSeverity.WARNING for issue in findings)
    assert not any((issue.location or "").endswith("benign.vocab") for issue in result.issues)


def test_wrapped_tokenizer_json_keeps_its_routing_name(tmp_path: Path) -> None:
    tokenizer = write_hf_tokenizer_json(tmp_path / "tokenizer.json", {"model": {"type": "BPE", "vocab": {_EMAIL: 0}}})
    wrapped = tmp_path / "tokenizer.json.gz"
    wrapped.write_bytes(gzip.compress(tokenizer.read_bytes()))
    bundle = tmp_path / "release.zip"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.write(wrapped, wrapped.name)
    for path in (wrapped, bundle):
        result = scan_file(str(path), {"cache_enabled": False})
        issue = next(issue for issue in result.issues if issue.details.get("indicator") == "email")
        assert (issue.location or "").startswith(str(path))


def test_tokenizer_privacy_preserves_template_checks_and_scanner_selection(tmp_path: Path) -> None:
    tokenizer = write_hf_tokenizer_json(
        tmp_path / "tokenizer.json",
        {
            "model": {"type": "BPE", "vocab": {_EMAIL: 0}, "merges": []},
            "chat_template": "{{ ''.__class__.__mro__[1].__subclasses__() }}",
        },
    )
    for scan in (scan_file, scan_nested_file):
        result = scan(str(tokenizer), {"cache_enabled": False})
        assert result.scanner_name == "jinja2_template"
        assert any(
            check.name == "Jinja2 Template Injection Detection" and check.status == CheckStatus.FAILED
            for check in result.checks
        )
        assert sum(issue.details.get("indicator") == "email" for issue in result.issues) == 1
        selected = scan(str(tokenizer), {"cache_enabled": False, "scanners": ["jinja2_template"]})
        assert selected.scanner_name == "jinja2_template"
        assert not any(issue.details.get("indicator") == "email" for issue in selected.issues)


@pytest.mark.parametrize(
    ("payload", "owner"),
    [
        (b"cos\nsystem\n(S'echo fixture'\ntR.", "pickle"),
        (b'{"framework":"jax","params":{"a":1}}', "jax_checkpoint"),
        (b"\x81\xa6params\x81\xa6target\xa9os.system", "flax_msgpack"),
    ],
)
def test_vocab_suffix_preserves_renamed_model_owner(tmp_path: Path, payload: bytes, owner: str) -> None:
    artifact = tmp_path / "model.vocab"
    artifact.write_bytes(payload)
    scanner = get_scanner_for_file(str(artifact))
    assert scanner is not None and scanner.name == owner
    result = scan_file(str(artifact), {"cache_enabled": False})
    assert result.scanner_name == owner
    if owner == "pickle":
        assert any(issue.details.get("associated_global") == "os.system" for issue in result.issues)


def test_tokenizer_audit_observes_reference_changes_inside_cached_archive(tmp_path: Path) -> None:
    target = write_hf_tokenizer_json(tmp_path / "tokenizer.json", {"padding": " " * 16384})
    member = write_hf_tokenizer_json(tmp_path / "member.json")
    nonmember = write_hf_tokenizer_json(
        tmp_path / "nonmember.json", {"model": {"type": "BPE", "vocab": {"world": 0}, "merges": []}}
    )
    bundle = tmp_path / "release.zip"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.write(target, target.name)
    config = {"tokenizer_audit": (str(member), str(nonmember)), "cache_dir": str(tmp_path / "cache")}

    def score() -> float:
        result = scan_file(str(bundle), config)
        check = next(check for check in result.checks if check.name == "Tokenizer Vocabulary Audit")
        assert check.location == f"{bundle}:tokenizer.json"
        return float(check.details["score"])

    assert score() == 1.0
    member.write_bytes(nonmember.read_bytes())
    write_hf_tokenizer_json(nonmember)
    assert score() == 0.0


def test_hf_snapshot_keeps_tokenizer_alias_names_for_routing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, requires_symlinks: None
) -> None:
    monkeypatch.setenv("HF_HOME", str(tmp_path))
    repo = tmp_path / "hub" / "models--test--model"
    snapshot = repo / "snapshots" / ("a" * 40)
    snapshot.mkdir(parents=True)
    blobs = repo / "blobs"
    blobs.mkdir()
    write_hf_tokenizer_json(blobs / ("b" * 40), {"model": {"type": "BPE", "vocab": {_EMAIL: 0}}})
    (blobs / ("c" * 40)).write_text(f"▁{_EMAIL}\t-1\n", encoding="utf-8")
    for alias, blob in (("tokenizer.json", "b"), ("spiece.vocab", "c")):
        (snapshot / alias).symlink_to(Path("../../blobs") / (blob * 40))
    directory = scan_model_directory_or_file(str(snapshot), cache_enabled=False)
    streamed = scan_model_streaming(
        ((alias, False) for alias in snapshot.iterdir()),
        scan_root=str(snapshot),
        delete_after_scan=False,
        cache_enabled=False,
        scanners=["tokenizer_privacy"],
    )
    for result in (directory, streamed):
        assert determine_exit_code(result) == 1
        assert {issue.location for issue in result.issues if issue.details.get("indicator") == "email"} == {
            str(snapshot / "tokenizer.json"),
            str(snapshot / "spiece.vocab"),
        }
    assert directory.content_hash is not None and directory.content_hash == streamed.content_hash
