"""Streaming directory enumeration and the final-file signal."""

import logging
from collections.abc import Iterator
from pathlib import Path

import pytest

from modelaudit.utils.helpers.file_iterator import iterate_files_streaming


def test_explicit_file_is_returned_even_if_it_does_not_match_the_directory_glob(tmp_path: Path) -> None:
    path = tmp_path / "weights.bin"
    path.touch()
    assert list(iterate_files_streaming(str(path), "*.pkl")) == [(path, True)]


def test_recursive_filter_marks_only_the_last_match(tmp_path: Path) -> None:
    root = tmp_path / "model.pkl"
    nested = tmp_path / "weights" / "model.pkl"
    nested.parent.mkdir()
    root.touch()
    nested.touch()
    notes = tmp_path / "notes.txt"
    notes.touch()

    assert list(iterate_files_streaming(tmp_path, "*.pkl")) == [(root, True)]
    recursive = list(iterate_files_streaming(tmp_path, "**/*.pkl"))
    assert {name for name, _ in recursive} == {root, nested}
    assert [last for _, last in recursive] == [False, True]
    assert {name for name, _ in iterate_files_streaming(tmp_path)} == {root, nested, notes}


def test_directory_lookahead_skips_folders_and_stays_lazy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first, second, third = [tmp_path / name for name in ("one", "two", "three")]
    for path in (first, second, third):
        path.touch()
    directory = tmp_path / "nested"
    trailing = directory / "empty"
    trailing.mkdir(parents=True)
    visited: list[Path] = []

    def entries(_root: Path, _pattern: str) -> Iterator[Path]:
        for entry in (first, directory, second, third, trailing):
            visited.append(entry)
            yield entry

    monkeypatch.setattr(Path, "glob", entries)
    files = iterate_files_streaming(tmp_path)
    assert next(files) == (first, False)
    assert third not in visited
    assert list(files) == [(second, False), (third, True)]


def test_unmatched_glob_reports_the_directory_and_pattern(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    (tmp_path / "notes.txt").touch()
    caplog.set_level(logging.WARNING, logger="modelaudit.utils.helpers.file_iterator")
    assert list(iterate_files_streaming(tmp_path, "*.pkl")) == []
    assert f"No files found in {tmp_path} matching pattern *.pkl" in caplog.text


def test_missing_source_reports_the_path(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    missing = tmp_path / "absent"
    caplog.set_level(logging.WARNING, logger="modelaudit.utils.helpers.file_iterator")
    assert list(iterate_files_streaming(missing)) == []
    assert f"Path {missing} is neither a file nor directory" in caplog.text
