import pytest

from modelaudit.utils.helpers.code_validation import is_code_potentially_dangerous, validate_python_syntax
from modelaudit.utils.helpers.model_text import ParserUnavailable, parse_model_text


def test_syntax_check_uses_validation_only_request(monkeypatch: pytest.MonkeyPatch) -> None:
    from modelaudit_picklescan import _source_parser

    def refuse_tree(*args: object, **kwargs: object) -> None:
        pytest.fail("syntax check unpacked a tree")

    monkeypatch.setattr(_source_parser, "_unpack", refuse_tree)
    assert validate_python_syntax("é = 42") == (True, None)
    assert validate_python_syntax("return 'é'")[0] is False


def test_local_parser_rejects_excessive_dense_input() -> None:
    source = "0\n" * 200_000
    with pytest.raises(ParserUnavailable):
        parse_model_text(source)
    with pytest.raises(ParserUnavailable):
        is_code_potentially_dangerous(source)
    assert validate_python_syntax(source) == (False, "isolated parser unavailable")


def test_compiler_helpers_follow_integer_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    from modelaudit_picklescan import companion

    monkeypatch.setattr(sys, "get_int_max_str_digits", lambda: 0)
    assert not companion.compiler_helpers_unneeded("1" * 5000)
    assert not companion.compiler_helpers_unneeded(r'"\N{LATIN SMALL LETTER A}"')
    assert companion.compiler_helpers_unneeded("42")
