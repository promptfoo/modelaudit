import bz2
import gzip
import shutil
import zipfile
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

import modelaudit.core as core_module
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


@pytest.mark.parametrize("streaming", [False, True])
def test_hf_compressed_aliases_preserve_raw_evidence_with_shared_cached_blob(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, requires_symlinks: None, streaming: bool
) -> None:
    monkeypatch.setenv("HF_HOME", str(tmp_path / "hf"))
    repo = tmp_path / "hf" / "hub" / "models--test--model"
    snapshot = repo / "snapshots" / ("a" * 40)
    snapshot.mkdir(parents=True)
    blobs = repo / "blobs"
    blobs.mkdir()
    blob = blobs / ("b" * 40)
    token = f"{blob}/{_EMAIL}"
    source = write_hf_tokenizer_json(tmp_path / "tokenizer.json", {"model": {"type": "BPE", "vocab": {token: 0}}})
    blob.write_bytes(gzip.compress(source.read_bytes(), mtime=0))
    aliases = [snapshot / name for name in ("config.json.gz", "tokenizer.json.gz")]
    for alias in aliases:
        alias.symlink_to(Path("../../blobs") / blob.name)
    config: dict[str, Any] = {"cache_enabled": True, "cache_dir": str(tmp_path / "cache"), "min_cache_file_size": 1}
    for _ in range(2):
        if streaming:
            result = scan_model_streaming(
                ((alias, False) for alias in aliases), scan_root=str(snapshot), delete_after_scan=False, **config
            )
        else:
            result = scan_model_directory_or_file(str(snapshot), **config)
        assert result.success
        assert determine_exit_code(result) == 1
        email_checks = [check for check in result.checks if check.details.get("indicator") == "email"]
        assert len(email_checks) == 1
        assert email_checks[0].details["examples"] == [{"token": token, "source": "vocab"}]
        assert (email_checks[0].location or "").startswith(str(aliases[1]))


@pytest.mark.parametrize("streaming", [False, True])
def test_hf_compressed_alias_does_not_follow_retargeted_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, requires_symlinks: None, streaming: bool
) -> None:
    monkeypatch.setenv("HF_HOME", str(tmp_path / "hf"))
    repo = tmp_path / "hf" / "hub" / "models--test--model"
    snapshot = repo / "snapshots" / ("a" * 40)
    snapshot.mkdir(parents=True)
    blobs = repo / "blobs"
    blobs.mkdir()
    source = write_hf_tokenizer_json(tmp_path / "tokenizer.json", {"model": _MODEL})
    blob = blobs / ("b" * 40)
    blob.write_bytes(gzip.compress(source.read_bytes(), mtime=0))
    outside = tmp_path / "outside.json.gz"
    write_hf_tokenizer_json(source, {"model": {"type": "BPE", "vocab": {"outside.person@example.org": 0}}})
    outside.write_bytes(gzip.compress(source.read_bytes(), mtime=0))
    alias = snapshot / "tokenizer.json.gz"
    alias.symlink_to(Path("../../blobs") / blob.name)
    resolve = core_module._resolve_directory_scan_target

    def retarget_after_validation(*args: Any, **kwargs: Any) -> tuple[Path | None, bool, bool]:
        resolved = resolve(*args, **kwargs)
        if args[0] == alias:
            alias.unlink()
            alias.symlink_to(outside)
        return resolved

    monkeypatch.setattr(core_module, "_resolve_directory_scan_target", retarget_after_validation)
    if streaming:
        result = scan_model_streaming(
            iter([(alias, False)]), scan_root=str(snapshot), delete_after_scan=False, cache_enabled=False
        )
    else:
        result = scan_model_directory_or_file(str(snapshot), cache_enabled=False)
    assert result.success
    assert determine_exit_code(result) == 1
    email_checks = [check for check in result.checks if check.details.get("indicator") == "email"]
    assert len(email_checks) == 1
    assert email_checks[0].details["examples"] == [{"token": _EMAIL, "source": "vocab"}]
    assert (email_checks[0].location or "").startswith(str(alias))


@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize("malicious", [False, True])
@pytest.mark.parametrize(
    "alias_name", ["tokenizer.json.gz", "tokenizer.json.gz.gz", "tokenizer.json.bz2", "spiece.vocab.gz"]
)
def test_hf_compressed_tokenizer_alias_preserves_findings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    requires_symlinks: None,
    streaming: bool,
    malicious: bool,
    alias_name: str,
) -> None:
    monkeypatch.setenv("HF_HOME", str(tmp_path))
    repo = tmp_path / "hub" / "models--test--model"
    snapshot = repo / "snapshots" / ("a" * 40)
    snapshot.mkdir(parents=True)
    blobs = repo / "blobs"
    blobs.mkdir()
    token = _EMAIL if malicious else "example.org"
    if alias_name.startswith("tokenizer.json"):
        source = write_hf_tokenizer_json(
            tmp_path / "tokenizer.json",
            {
                "model": {"type": "BPE", "vocab": {token: 0}},
                "chat_template": "{{ ''.__class__.__mro__[1].__subclasses__() }}" if malicious else "{{ messages }}",
            },
        )
        payload = source.read_bytes()
    else:
        payload = f"<unk>\t0\n▁{token}\t-1\n".encode()
    if alias_name.endswith(".bz2"):
        payload = bz2.compress(payload)
    for _ in range(alias_name.count(".gz")):
        payload = gzip.compress(payload, mtime=0)
    (blobs / ("b" * 40)).write_bytes(payload)
    alias = snapshot / alias_name
    alias.symlink_to(Path("../../blobs") / ("b" * 40))

    direct = scan_model_directory_or_file(str(alias), cache_enabled=False)
    if streaming:
        result = scan_model_streaming(
            iter([(alias, False)]), scan_root=str(snapshot), delete_after_scan=False, cache_enabled=False
        )
    else:
        result = scan_model_directory_or_file(str(snapshot), cache_enabled=False)
    for scanned in (direct, result):
        assert scanned.success
        assert determine_exit_code(scanned) == int(malicious)
        assert sum(check.name.startswith("Tokenizer Privacy") for check in scanned.checks) == 1
        email_issues = [issue for issue in scanned.issues if issue.details.get("indicator") == "email"]
        assert len(email_issues) == int(malicious)
        assert all((issue.location or "").startswith(str(alias)) for issue in email_issues)
        if alias_name.startswith("tokenizer.json"):
            assert (
                any(
                    check.name == "Jinja2 Template Injection Detection" and check.status == CheckStatus.FAILED
                    for check in scanned.checks
                )
                is malicious
            )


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
