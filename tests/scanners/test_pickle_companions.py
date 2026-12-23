"""Model text and ZIP import metadata must not compile caller-path helpers."""

import sys
import zipfile
import zipimport
from pathlib import Path

import pytest

from modelaudit.scanners.pickle_scanner import _parse_model_text
from modelaudit.scanners.pytorch_zip_scanner import PyTorchZipScanner


def test_model_text_uses_isolated_parser_for_non_ascii(monkeypatch: pytest.MonkeyPatch) -> None:
    import ast

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("host AST parser received model text")

    with monkeypatch.context() as isolated:
        isolated.setattr(ast, "parse", refuse)
        assert _parse_model_text('\uff34oken = "url"').body
        assert _parse_model_text(r'word = "\N{LATIN SMALL LETTER A}"').body


def test_torch_lookup_does_not_compile_zip_members(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "project.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("torch/__init__.py", "# coding: idna\n")
    calls: list[str] = []

    def find_spec(*args: object, **kwargs: object) -> None:
        calls.append("compiled")

    monkeypatch.setitem(sys.path_importer_cache, str(path), zipimport.zipimporter(str(path)))
    monkeypatch.setattr(zipimport.zipimporter, "find_spec", find_spec)
    monkeypatch.setattr(sys, "path", [str(path), *sys.path])
    assert PyTorchZipScanner()._resolve_installed_pytorch_version()[0] is None
    assert not calls


def test_worker_failure_preserves_url_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    from modelaudit_picklescan import _source_parser

    from modelaudit.scanners.pickle_scanner import _pickle_literal_url_is_proven_inert

    def fail(*args: object, **kwargs: object) -> None:
        raise OSError("worker unavailable")

    monkeypatch.setattr(_source_parser, "_run", fail)
    text = 'fetch("https://example.org/", "caf\u00e9")'
    assert not _pickle_literal_url_is_proven_inert(text, 7, text.index('",'))


def test_relaxed_integer_limit_requires_isolation(monkeypatch: pytest.MonkeyPatch) -> None:
    from modelaudit_picklescan.call_graph import _compiler_helpers_unneeded

    monkeypatch.setattr(sys, "get_int_max_str_digits", lambda: 9000)
    assert not _compiler_helpers_unneeded("x = " + "1" * 7000)
    assert _compiler_helpers_unneeded("x = 1")


def test_jit_model_text_stays_off_host_parser(tmp_path: Path) -> None:
    import ast
    from unittest.mock import patch

    path = tmp_path / "jit.pt"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", "3")
        archive.writestr("archive/data.pkl", b"N.")
        archive.writestr("archive/constants.pkl", b"N.")
        archive.writestr("archive/code/__torch__.py", "class \uff34oken:\n    pass\n")
    with patch.object(ast, "parse", wraps=ast.parse) as parser:
        PyTorchZipScanner().scan(str(path))
    assert not any("\uff34oken" in str(call.args[0]) for call in parser.call_args_list if call.args)


def test_jit_missing_worker_is_visible(monkeypatch: pytest.MonkeyPatch) -> None:
    from modelaudit.detectors.jit_script import JITScriptDetector
    from modelaudit.utils.helpers.code_validation import validate_python_syntax

    monkeypatch.setattr(sys, "executable", "")
    findings = JITScriptDetector().scan_model("\uff45\uff56\uff41\uff4c('1')".encode(), "pytorch")
    assert any(f.type == "analysis_incomplete" for f in findings)
    assert validate_python_syntax("eval(\uff34oken)") == (False, "isolated parser unavailable")


def test_many_unicode_metadata_literals_do_not_exhaust_parse_budget() -> None:
    import io
    import pickle

    from modelaudit.scanners.pickle_scanner import PickleScanner

    data = pickle.dumps([f'"caf\u00e9 {i} https://example.org/"' for i in range(40)], protocol=4)
    assert PickleScanner().scan_stream(io.BytesIO(data), len(data), "control.pkl").success


def test_network_line_extraction_ignores_codec_cookie() -> None:
    from unittest.mock import patch

    from modelaudit.detectors.network_comm import _contains_executable_requests_reference

    with patch("tokenize.detect_encoding", side_effect=AssertionError("model codec lookup")):
        assert not _contains_executable_requests_reference(b"\xff\n# coding: idna requests.get(\n")
        assert _contains_executable_requests_reference(b"\xff\nrequests.get('example')\n")


@pytest.mark.parametrize("comment", ["cafe", "caf\u00e9"])
def test_jit_recovers_source_before_invalid_framing(comment: str) -> None:
    import ast
    from unittest.mock import patch

    from modelaudit.detectors.jit_script import _parse_embedded_python_snippet

    prefix = f"import os  # {comment}\nos.system(x)\n"
    # More padding than the blind suffix trim permits. Recovery needs the error line.
    snippet = prefix + "!\n" + "# padding\n" * 12
    with patch.object(ast, "parse", wraps=ast.parse) as host_parser:
        recovered = _parse_embedded_python_snippet(snippet)
    if not comment.isascii():
        host_parser.assert_not_called()
    assert recovered is not None
    tree, end = recovered
    assert end == len(prefix)
    assert any(isinstance(node, ast.Call) and ast.unparse(node.func) == "os.system" for node in ast.walk(tree))


def test_isolated_validation_can_reuse_one_worker_for_many_literals() -> None:
    from modelaudit.scanner_results import ScanResult
    from modelaudit.utils.helpers.model_text import bounded_parsing, parse_model_text

    @bounded_parsing
    def check(_: object) -> ScanResult:
        for i in range(40):
            assert parse_model_text(f"caf\u00e9 = {i}", validate=True).body
        return ScanResult(scanner_name="test")

    assert not check(object()).issues
