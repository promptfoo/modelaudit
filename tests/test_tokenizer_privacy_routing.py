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
from modelaudit.models import ModelAuditResultModel
from modelaudit.scanners import get_scanner_for_file
from modelaudit.scanners.archive_dispatch import scan_nested_file
from modelaudit.scanners.base import CheckStatus
from modelaudit.scanners.zip_scanner import ZipScanner
from modelaudit.utils import tokenizer_audit
from tests.helpers.file_creators import create_v7_tar_archive, malicious_pickle_bytes, write_hf_tokenizer_json

_EMAIL = "sample.person@example.org"
_MODEL = {"type": "BPE", "vocab": {_EMAIL: 0}}


@pytest.fixture
def hf_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, requires_symlinks: None) -> tuple[Path, Path]:
    monkeypatch.setenv("HF_HOME", str(tmp_path))
    repo = tmp_path / "hub" / "models--test--model"
    snapshot = repo / "snapshots" / ("a" * 40)
    snapshot.mkdir(parents=True)
    blob = repo / "blobs" / ("b" * 40)
    blob.parent.mkdir()
    return snapshot, blob


def _write_alias(hf_snapshot: tuple[Path, Path], name: str, payload: bytes) -> Path:
    snapshot, blob = hf_snapshot
    blob.write_bytes(payload)
    alias = snapshot / name
    alias.symlink_to(Path("../../blobs") / blob.name)
    return alias


def _scan_snapshot(snapshot: Path, streaming: bool, **config: Any) -> ModelAuditResultModel:
    if streaming:
        return scan_model_streaming(
            ((alias, False) for alias in sorted(snapshot.iterdir())),
            scan_root=str(snapshot),
            delete_after_scan=False,
            **config,
        )
    return scan_model_directory_or_file(str(snapshot), **config)


def _assert_email(result: ModelAuditResultModel, alias: Path, token: str) -> None:
    assert result.success
    assert determine_exit_code(result) == 1
    email_checks = [check for check in result.checks if check.details.get("indicator") == "email"]
    assert len(email_checks) == 1
    assert email_checks[0].details["examples"] == [{"token": token, "source": "vocab"}]
    assert (email_checks[0].location or "").startswith(str(alias))


@pytest.mark.parametrize("streaming", [False, True])
def test_hf_compressed_aliases_preserve_raw_evidence_with_shared_cached_blob(
    tmp_path: Path, hf_snapshot: tuple[Path, Path], streaming: bool
) -> None:
    snapshot, blob = hf_snapshot
    token = f"{blob}/{_EMAIL}"
    source = write_hf_tokenizer_json(tmp_path / "tokenizer.json", {"model": {"type": "BPE", "vocab": {token: 0}}})
    alias = _write_alias(hf_snapshot, "tokenizer.json.gz", gzip.compress(source.read_bytes(), mtime=0))
    (snapshot / "config.json.gz").symlink_to(alias.readlink())
    for _ in range(2):
        result = _scan_snapshot(
            snapshot, streaming, cache_enabled=True, cache_dir=str(tmp_path / "cache"), min_cache_file_size=1
        )
        _assert_email(result, alias, token)


@pytest.mark.parametrize("streaming", [False, True])
def test_hf_compressed_alias_does_not_follow_retargeted_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hf_snapshot: tuple[Path, Path], streaming: bool
) -> None:
    source = write_hf_tokenizer_json(tmp_path / "tokenizer.json", {"model": _MODEL})
    alias = _write_alias(hf_snapshot, "tokenizer.json.gz", gzip.compress(source.read_bytes(), mtime=0))
    outside = tmp_path / "outside.json.gz"
    outside.write_bytes(gzip.compress(source.read_bytes().replace(_EMAIL.encode(), b"outside.person@example.org")))
    resolve = core_module._resolve_directory_scan_target

    def retarget_after_validation(*args: Any, **kwargs: Any) -> tuple[Path | None, bool, bool]:
        resolved = resolve(*args, **kwargs)
        if args[0] == alias:
            alias.unlink()
            alias.symlink_to(outside)
        return resolved

    monkeypatch.setattr(core_module, "_resolve_directory_scan_target", retarget_after_validation)
    _assert_email(_scan_snapshot(alias.parent, streaming, cache_enabled=False), alias, _EMAIL)


@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize("content", ["plain", "bzip2", "pickle", "nested_pickle"])
def test_hf_mislabeled_wrapper_still_checks_format_and_payload(
    tmp_path: Path, hf_snapshot: tuple[Path, Path], streaming: bool, content: str
) -> None:
    tokenizer = write_hf_tokenizer_json(tmp_path / "tokenizer.json", {"model": _MODEL}).read_bytes()
    payload = {
        "plain": tokenizer,
        "bzip2": bz2.compress(tokenizer),
        "pickle": malicious_pickle_bytes(),
        "nested_pickle": gzip.compress(bz2.compress(malicious_pickle_bytes())),
    }[content]
    alias = _write_alias(
        hf_snapshot, "tokenizer.json.gz.gz" if content == "nested_pickle" else "tokenizer.json.gz", payload
    )
    result = _scan_snapshot(alias.parent, streaming, cache_enabled=False)
    assert result.success
    assert determine_exit_code(result) == 1
    assert any(issue.rule_code == "S901" and (issue.location or "").startswith(str(alias)) for issue in result.issues)
    if content == "bzip2":
        assert any(issue.details.get("indicator") == "email" for issue in result.issues)
    elif content.endswith("pickle"):
        assert any(issue.rule_code == "S201" for issue in result.issues)


@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize(
    ("name", "payload", "expected"),
    [
        ("spiece.vocab.gz", b"__import__('os').system('id') CONFIDENTIAL", {"S902", "S1001"}),
        ("tokenizer.json.gz.gz", b"\x00__import__('os').system('id') CONFIDENTIAL", {"S901", "S902", "S1001"}),
        ("tokenizer.json.gz.gz", b"\x1f\x8b", {"S901"}),
        ("spiece.vocab.gz", b"cos\nsystem\n(S'fixture'\ntR0I0x1\n.", {"S201"}),
        ("spiece.model.gz.gz", gzip.compress(b"from builtins import exec as x\nx('print(1)')", mtime=0), {"S104"}),
        ("tokenizer.json.gz", b"""{"k":"__import__('os').system('id')","chat_template":"{{ messages }}"}""", {"S902"}),
    ],
)
def test_hf_compressed_tokenizer_alias_keeps_binary_checks(
    hf_snapshot: tuple[Path, Path], streaming: bool, name: str, payload: bytes, expected: set[str]
) -> None:
    alias = _write_alias(hf_snapshot, name, gzip.compress(payload))
    patterns = ["CONFIDENTIAL"] if "S1001" in expected else []
    result = _scan_snapshot(alias.parent, streaming, cache_enabled=False, blacklist_patterns=patterns)
    assert determine_exit_code(result) == 1
    assert expected <= {issue.rule_code for issue in result.issues if (issue.location or "").startswith(str(alias))}


def test_nested_wrappers_preserve_codec_checks_and_scanner_selection(tmp_path: Path) -> None:
    payload = malicious_pickle_bytes()
    wrapper = tmp_path / "weights.pkl.gz.gz.gz"
    wrapper.write_bytes(gzip.compress(gzip.compress(bz2.compress(payload))))
    for scanners in (None, ["compressed"]):
        result = scan_model_directory_or_file(str(wrapper), scanners=scanners, cache_enabled=False)
        assert result.success
        codes = {issue.rule_code for issue in result.issues}
        assert "S901" in codes
        assert ("S201" in codes) == (scanners is None)

    archive = create_v7_tar_archive(tmp_path / "weights.tar", member_name="weights.pkl", payload=payload)
    wrapper = tmp_path / "weights.tar.gz.gz"
    wrapper.write_bytes(gzip.compress(gzip.compress(archive.read_bytes())))
    result = scan_model_directory_or_file(str(wrapper), cache_enabled=False)
    assert result.success
    assert {issue.rule_code for issue in result.issues} == {"S201"}


@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize("malicious", [False, True])
@pytest.mark.parametrize(
    "alias_name", ["tokenizer.json.gz", "tokenizer.json.gz.gz", "tokenizer.json.bz2", "spiece.vocab.gz"]
)
def test_hf_compressed_tokenizer_alias_preserves_findings(
    tmp_path: Path, hf_snapshot: tuple[Path, Path], streaming: bool, malicious: bool, alias_name: str
) -> None:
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
    alias = _write_alias(hf_snapshot, alias_name, payload)
    result = _scan_snapshot(alias.parent, streaming, cache_enabled=False, sandbox_render_timeout_seconds=5)
    assert result.success
    assert determine_exit_code(result) == int(malicious)
    assert sum(check.name.startswith("Tokenizer Privacy") for check in result.checks) == 1
    email_issues = [issue for issue in result.issues if issue.details.get("indicator") == "email"]
    assert len(email_issues) == int(malicious)
    assert all((issue.location or "").startswith(str(alias)) for issue in email_issues)
    if alias_name.startswith("tokenizer.json"):
        name = "Jinja2 Template Injection Detection" if malicious else "Jinja2 SSTI Analysis"
        status = CheckStatus.FAILED if malicious else CheckStatus.PASSED
        assert any(check.name == name and check.status == status for check in result.checks)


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


@pytest.mark.parametrize("bundle", ["zip", "gztar", "double-gzip", "double-gzip-mxnet"])
@pytest.mark.parametrize("malicious", [True, False], ids=["malicious", "benign"])
def test_compressed_tokenizer_keeps_its_name_across_archive_members(
    tmp_path: Path, bundle: str, malicious: bool
) -> None:
    token = _EMAIL if malicious else "sample.person.example.org"
    template = "{{ ''.__class__.__mro__[1].__subclasses__() }}" if malicious else "{{ messages }}"
    # Put the target token and template past the 64 KiB probe for nested gzip.
    vocab = {f"word{i}": i for i in range(4500)} if bundle == "double-gzip" else {}
    vocab[token] = len(vocab)
    fields: dict[str, object] = {"model": {"type": "BPE", "vocab": vocab}, "chat_template": template}
    mxnet = bundle == "double-gzip-mxnet"
    if mxnet:
        fields.update(nodes=[{"op": "null", "name": "x", "inputs": []}], arg_nodes=[0], heads=[[0, 0, 0]])
    tokenizer = write_hf_tokenizer_json(tmp_path / "tokenizer.json", fields)
    folder = tmp_path / "release"
    folder.mkdir()
    member = folder / "tokenizer.json.gz"
    member.write_bytes(gzip.compress(tokenizer.read_bytes(), mtime=0))
    archive = (
        Path(shutil.make_archive(str(tmp_path / "bundle"), bundle, folder)) if bundle in {"zip", "gztar"} else member
    )
    wrapped = tmp_path / f"{archive.name}.gz"
    wrapped.write_bytes(gzip.compress(archive.read_bytes(), mtime=0))

    result = scan_model_directory_or_file(str(wrapped), cache_enabled=False, sandbox_render_timeout_seconds=5)
    assert result.success
    assert determine_exit_code(result) == int(malicious)
    assert sum(issue.details.get("indicator") == "email" for issue in result.issues) == int(malicious)

    assert sum(check.name == "MXNet Companion Artifact Check" for check in result.checks) == int(mxnet)
    expected = CheckStatus.FAILED if malicious else CheckStatus.PASSED
    template_check = "Jinja2 Template Injection Detection" if malicious else "Jinja2 SSTI Analysis"
    for prefix in ("Tokenizer Privacy", template_check):
        matches = [check for check in result.checks if check.name.startswith(prefix)]
        assert [check.status for check in matches] == [expected]
        location = matches[0].location or ""
        assert location.startswith(str(wrapped))
        assert member.name in location.removeprefix(str(wrapped))


@pytest.mark.parametrize("name", ["tokenizer.json", "spiece.vocab", "tokenizer.model"])
@pytest.mark.parametrize("malicious", [True, False], ids=["malicious", "benign"])
def test_nested_vocabulary_keeps_privacy_and_binary_checks(tmp_path: Path, name: str, malicious: bool) -> None:
    address = _EMAIL if malicious else "example.org"
    token = "__import__('os').system('id')" if malicious else "import"
    if name == "tokenizer.json":
        payload = write_hf_tokenizer_json(
            tmp_path / name, {"model": {"type": "BPE", "vocab": {address: 0, token: 1}}}
        ).read_bytes()
    elif name == "tokenizer.model":
        payload = (
            Path(__file__).parent / "assets/samples/sentencepiece/custom_unknown_disabled_specials.model"
        ).read_bytes()
        if malicious:
            # Keep both ModelProto fields the same length.
            payload = payload.replace("▁token".encode(), b"a@b.test").replace(b"corpus.txt", b"__import__")
    else:
        payload = f"<unk>\t0\n▁{address}\t-1\n{token}\t-2\n".encode()
    wrapper = tmp_path / f"{name}.gz.gz"
    wrapper.write_bytes(gzip.compress(gzip.compress(payload, mtime=0), mtime=0))

    result = scan_model_directory_or_file(str(wrapper), cache_enabled=False)
    assert result.success
    assert determine_exit_code(result) == int(malicious)
    assert sum(check.name.startswith("Tokenizer Privacy") for check in result.checks) == 1
    assert any(issue.details.get("indicator") == "email" for issue in result.issues) == malicious
    assert any(issue.rule_code == "S902" and "__import__" in issue.message for issue in result.issues) == malicious


@pytest.mark.parametrize("name", ["tokenizer.json", "spiece.vocab"])
def test_nested_tokenizer_name_cannot_hide_protocol_zero_pickle(tmp_path: Path, name: str) -> None:
    # The hexadecimal INT is valid protocol 0 but evades the text-file pickle probe.
    payload = b"cos\nsystem\n(S'echo fixture'\ntR0I0x1\n."
    wrapper = tmp_path / f"{name}.gz.gz"
    wrapper.write_bytes(gzip.compress(gzip.compress(payload, mtime=0), mtime=0))
    result = scan_model_directory_or_file(str(wrapper), cache_enabled=False)
    assert determine_exit_code(result) == 1
    assert any(
        issue.rule_code == "S201" and issue.details.get("associated_global") == "os.system" for issue in result.issues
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
