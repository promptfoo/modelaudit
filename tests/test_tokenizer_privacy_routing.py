import gzip
import shutil
import zipfile
from pathlib import Path
from unittest.mock import Mock

import pytest

from modelaudit.core import scan_file, scan_model_directory_or_file, scan_model_streaming
from modelaudit.core_results import determine_exit_code
from modelaudit.scanners import get_scanner_for_file
from modelaudit.scanners.archive_dispatch import scan_nested_file
from modelaudit.scanners.base import CheckStatus
from modelaudit.scanners.zip_scanner import ZipScanner
from modelaudit.utils import tokenizer_audit
from tests.helpers.file_creators import write_hf_tokenizer_json

_EMAIL = "sample.person@example.org"
_MODEL = {"type": "BPE", "vocab": {_EMAIL: 0}}


@pytest.mark.parametrize("bundle", ["directory", "zip", "gztar"])
def test_tokenizer_privacy_findings_follow_artifacts_through_bundle_scan(tmp_path: Path, bundle: str) -> None:
    folder = tmp_path / "release"
    folder.mkdir()
    write_hf_tokenizer_json(folder / "tokenizer.json", {"model": _MODEL})
    (folder / "spiece.vocab").write_text(f"<unk>\t0\n▁{_EMAIL}\t-2.5\n", encoding="utf-8")
    (folder / "benign.vocab").write_text("<unk>\t0\n▁example.org\t-1\n", encoding="utf-8")

    wrapped = folder / "tokenizer.json.gz"
    wrapped.write_bytes(gzip.compress((folder / "tokenizer.json").read_bytes()))
    target = str(folder) if bundle == "directory" else shutil.make_archive(str(folder), bundle, tmp_path, folder.name)
    reference = tmp_path / "ref.vocab"
    reference.write_text(_EMAIL)
    result = scan_model_directory_or_file(target, cache_enabled=False, tokenizer_audit=reference)
    scores = [c.details["score"] for c in result.checks if c.name == tokenizer_audit.TOKENIZER_AUDIT_CHECK]
    assert sorted(scores) == [0.0, 0.0, 1.0, 1.0]
    assert determine_exit_code(result) == 1
    locations = [issue.location or "" for issue in result.issues if issue.details.get("indicator") == "email"]
    assert sorted(Path(loc.split(" -> ")[0]).name for loc in locations) == [
        "spiece.vocab",
        "tokenizer.json",
        "tokenizer.json.gz",
    ]
    assert all(loc.startswith(target) for loc in locations)
    assert not any((issue.location or "").endswith("benign.vocab") for issue in result.issues)


def test_tokenizer_privacy_preserves_template_checks_and_scanner_selection(tmp_path: Path) -> None:
    tokenizer = write_hf_tokenizer_json(
        tmp_path / "tokenizer.json",
        {
            "model": _MODEL,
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


@pytest.mark.parametrize("bundle", ["zip", "gztar", "double-gzip"])
@pytest.mark.parametrize("malicious", [True, False], ids=["malicious", "benign"])
def test_compressed_tokenizer_keeps_its_name_across_archive_members(
    tmp_path: Path, bundle: str, malicious: bool
) -> None:
    token = _EMAIL if malicious else "sample.person.example.org"
    template = "{{ ''.__class__.__mro__[1].__subclasses__() }}" if malicious else "{{ messages }}"
    tokenizer = write_hf_tokenizer_json(
        tmp_path / "tokenizer.json",
        {"model": {"type": "BPE", "vocab": {token: 0}}, "chat_template": template},
    )
    folder = tmp_path / "release"
    folder.mkdir()
    member = folder / "tokenizer.json.gz"
    member.write_bytes(gzip.compress(tokenizer.read_bytes(), mtime=0))
    archive = member if bundle == "double-gzip" else Path(shutil.make_archive(str(tmp_path / "bundle"), bundle, folder))
    wrapped = tmp_path / f"{archive.name}.gz"
    wrapped.write_bytes(gzip.compress(archive.read_bytes(), mtime=0))

    for target in (member, wrapped):
        result = scan_model_directory_or_file(str(target), cache_enabled=False)
        assert result.success
        assert determine_exit_code(result) == int(malicious)
        privacy_checks = [check for check in result.checks if check.name.startswith("Tokenizer Privacy")]
        assert len(privacy_checks) == 1
        assert privacy_checks[0].status == (CheckStatus.FAILED if malicious else CheckStatus.PASSED)
        assert sum(issue.details.get("indicator") == "email" for issue in result.issues) == int(malicious)
        template_checks = [check for check in result.checks if check.name == "Jinja2 Template Injection Detection"]
        assert any(check.status == CheckStatus.FAILED for check in template_checks) == malicious
        assert all(
            (check.location or "").startswith(str(target)) and "tokenizer.json" in (check.location or "")
            for check in [*privacy_checks, *template_checks]
        )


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


@pytest.mark.parametrize("direct", [False, True])
def test_archive_shares_references_only_within_one_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, direct: bool
) -> None:
    member, control = tmp_path / "member.vocab", tmp_path / "control.vocab"
    target = write_hf_tokenizer_json(tmp_path / "tokenizer.json", {"padding": " " * 16384})
    bundle = tmp_path / "release.zip"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.write(target, target.name)
        archive.writestr("spiece.vocab", "hello")
    read = Mock(wraps=tokenizer_audit.read_tokenizer)
    monkeypatch.setattr(tokenizer_audit, "read_tokenizer", read)
    config = {"tokenizer_audit": (member, control), "cache_dir": str(tmp_path / "cache")}
    scanner = ZipScanner(config)
    for first, second, score in [("hello", "world", 1.0), ("world", "hello", 0.0)]:
        member.write_text(first)
        control.write_text(second)
        result = scanner.scan(str(bundle)) if direct else scan_file(str(bundle), config)
        scores = {
            c.location: c.details["score"] for c in result.checks if c.name == tokenizer_audit.TOKENIZER_AUDIT_CHECK
        }
        assert scores == {f"{bundle}:tokenizer.json": score, f"{bundle}:spiece.vocab": score}
    assert [call.args[0] for call in read.call_args_list] == [member, control] * 2


def test_hf_snapshot_keeps_tokenizer_alias_names_for_routing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, requires_symlinks: None
) -> None:
    monkeypatch.setenv("HF_HOME", str(tmp_path))
    repo = tmp_path / "hub" / "models--test--model"
    snapshot = repo / "snapshots" / ("a" * 40)
    snapshot.mkdir(parents=True)
    blobs = repo / "blobs"
    blobs.mkdir()
    write_hf_tokenizer_json(blobs / ("b" * 40), {"model": _MODEL})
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
