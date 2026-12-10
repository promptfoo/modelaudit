"""Artifactory acquisition, staging, and handoff to a local scan."""

import json
import logging
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
import requests

from modelaudit.core import scan_model_directory_or_file
from modelaudit.integrations.jfrog import scan_jfrog_artifact
from tests.helpers.http import FakeStreamingResponse

_FOLDER = "https://company.jfrog.io/artifactory/repo/models/"
_STORAGE = "https://company.jfrog.io/artifactory/api/storage/repo/models/"
_FILE = _FOLDER + "model.pkl"
_PAYLOAD = b"\x80\x04N."


def _metadata(data: dict[str, object]) -> FakeStreamingResponse:
    return FakeStreamingResponse(json.dumps(data).encode())


def test_artifact_reaches_scan_with_source_and_remaining_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MODELAUDIT_JFROG_ALLOWED_HOSTS", "company.jfrog.io")
    previous = tmp_path / "jfrog" / "another-run"
    previous.mkdir(parents=True)
    responses = [_metadata({"size": "4", "repo": "registry"}), FakeStreamingResponse(_PAYLOAD)]
    with (
        patch("requests.get", side_effect=responses) as get,
        patch("modelaudit.integrations.jfrog.time") as clock,
        patch("modelaudit.core.scan_model_directory_or_file", wraps=scan_model_directory_or_file) as scan,
    ):
        clock.time.side_effect = [10, 50]
        result = scan_jfrog_artifact(
            _FILE,
            api_token="secret",
            timeout=200,
            max_file_size=4,
            max_total_size=8,
            blacklist_patterns=["blocked"],
            cache_dir=str(tmp_path),
        )

    lookup, download = get.call_args_list
    assert lookup.args[0] == _STORAGE + "model.pkl"
    assert lookup.kwargs["timeout"] == 30
    assert download.args[0] == _FILE
    assert download.kwargs["timeout"] == 200
    assert lookup.kwargs["headers"]["X-JFrog-Art-Api"] == download.kwargs["headers"]["X-JFrog-Art-Api"] == "secret"
    assert scan.call_args.kwargs["timeout"] == 160
    assert scan.call_args.kwargs["blacklist_patterns"] == ["blocked"]
    assert scan.call_args.kwargs["max_file_size"] == 4
    assert scan.call_args.kwargs["max_total_size"] == 8
    assert scan.call_args.kwargs["cache_enabled"] is True
    assert scan.call_args.kwargs["cache_dir"] == str(tmp_path)

    assert result.model_extra is not None
    assert result.model_extra["metadata"]["jfrog_source"] == {"url": _FILE, "type": "file", "repo": "registry"}
    assert result.content_hash == "f8cf8e63862d53f82e786158bdfdb8d3a9c3f11a2ac20f7f7074d5a34935b702"
    assert "pickle" in result.scanner_names
    path = Path(scan.call_args.args[0])
    assert path.name == "model.pkl"
    assert path.parent.parent == tmp_path / "jfrog"
    assert list((tmp_path / "jfrog").iterdir()) == [previous]


@pytest.mark.parametrize(
    ("declared", "limits", "message"),
    [
        (None, {"max_download_size": 5}, "Cannot verify JFrog artifact size"),
        (10**400, {"max_download_size": 5}, "exceeds maximum allowed size"),
        (6, {"max_file_size": 5}, "exceeds maximum allowed size"),
        (6, {"max_total_size": 5}, "exceeds maximum allowed size"),
    ],
)
def test_artifact_preflight_stops_before_transfer(
    tmp_path: Path, declared: int | None, limits: dict[str, Any], message: str
) -> None:
    with (
        patch("requests.get", return_value=_metadata({"size": declared})) as get,
        patch("modelaudit.core.scan_model_directory_or_file") as scan,
        pytest.raises(ValueError, match=message),
    ):
        scan_jfrog_artifact(_FILE, cache_dir=str(tmp_path), **limits)

    assert [call.args[0] for call in get.call_args_list] == [_STORAGE + "model.pkl"]
    scan.assert_not_called()
    assert not list((tmp_path / "jfrog").iterdir())


def test_actual_transfer_enforces_limit_after_preflight(tmp_path: Path) -> None:
    responses = [_metadata({"size": 3}), FakeStreamingResponse(_PAYLOAD)]
    with patch("requests.get", side_effect=responses), pytest.raises(Exception, match="exceeds maximum allowed size"):
        scan_jfrog_artifact(_FILE, max_total_size=3, cache_dir=str(tmp_path))
    assert not list((tmp_path / "jfrog").iterdir())


def test_source_url_is_raw_and_log_messages_escape_controls(caplog: pytest.LogCaptureFixture) -> None:
    raw = "https://user:leaky-pass@company.jfrog.io/artifactory/repo/model.pkl?token=\x1b]52;c;leaky-token\r\n\tFORGED\x07"
    responses = [_metadata({"size": 4}), FakeStreamingResponse(_PAYLOAD)]
    with (
        caplog.at_level(logging.DEBUG, logger="modelaudit.integrations.jfrog"),
        patch("requests.get", side_effect=responses) as get,
    ):
        result = scan_jfrog_artifact(raw)

    assert get.call_args.args[0] == raw
    assert result.model_extra is not None
    assert result.model_extra["metadata"]["jfrog_source"]["url"] == raw
    messages = [record.message for record in caplog.records if record.name == "modelaudit.integrations.jfrog"]
    assert any("user:leaky-pass" in message and "leaky-token" in message for message in messages)
    assert all(not any(c in message for c in "\x1b\x07\r\n\t") for message in messages)


def _folder_get(url: str, **_kwargs: object) -> FakeStreamingResponse:
    contents = {"model.pkl": _PAYLOAD, "notes.unknown": b"# ok"}
    if url.rstrip("/") == _STORAGE.rstrip("/"):
        children = [{"uri": "/" + name, "folder": False, "size": len(body)} for name, body in contents.items()]
        return _metadata({"repo": "registry", "children": children})
    return FakeStreamingResponse(contents[url.removeprefix(_FOLDER)])


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ({}, {"model.pkl"}),
        ({"selective_download": False}, {"model.pkl", "notes.unknown"}),
        ({"scannable_extensions": {".unknown"}, "scannable_filenames": {"model.pkl"}}, {"model.pkl", "notes.unknown"}),
    ],
)
def test_folder_selection_controls_staged_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, options: dict[str, Any], expected: set[str]
) -> None:
    monkeypatch.setenv("MODELAUDIT_JFROG_ALLOWED_HOSTS", "company.jfrog.io")
    staged: set[str] = set()

    def capture(path: str, **options: Any) -> object:
        staged.update(item.name for item in Path(path).iterdir())
        return scan_model_directory_or_file(path, **options)

    with (
        patch("requests.get", side_effect=_folder_get) as get,
        patch("modelaudit.core.scan_model_directory_or_file", side_effect=capture),
    ):
        result = scan_jfrog_artifact(
            _FOLDER,
            access_token="token",
            timeout=90,
            cache_enabled=False,
            cache_dir=str(tmp_path),
            **options,
        )

    assert staged == expected
    assert "pickle" in result.scanner_names
    assert result.model_extra is not None
    assert result.model_extra["metadata"]["jfrog_source"] == {"url": _FOLDER, "type": "folder", "repo": "registry"}
    transfer = next(call for call in get.call_args_list if call.args[0] == _FILE)
    assert transfer.kwargs["headers"]["Authorization"] == "Bearer token"
    assert transfer.kwargs["timeout"] == 90
    assert not (tmp_path / "jfrog").exists()


@pytest.mark.parametrize("limits", [{"max_download_size": 7}, {"max_total_size": 7}, {"max_file_size": 3}])
def test_folder_limits_reject_listing_before_transfer(limits: dict[str, Any]) -> None:
    with (
        patch("requests.get", side_effect=_folder_get) as get,
        pytest.raises(ValueError, match="exceeds maximum allowed size"),
    ):
        scan_jfrog_artifact(_FOLDER, selective_download=False, **limits)
    assert all(call.args[0].startswith(_STORAGE.rstrip("/")) for call in get.call_args_list)


def test_interrupted_folder_transfer_never_scans_partial_tree(tmp_path: Path) -> None:
    def interrupt(url: str, **options: object) -> FakeStreamingResponse:
        if url == _FOLDER + "notes.unknown":
            raise requests.ConnectionError("second transfer interrupted")
        return _folder_get(url, **options)

    with (
        patch("requests.get", side_effect=interrupt),
        patch("modelaudit.core.scan_model_directory_or_file") as scan,
        pytest.raises(Exception, match=r"JFrog folder download failed after 1 of 2.*second transfer interrupted"),
    ):
        scan_jfrog_artifact(_FOLDER, selective_download=False, cache_dir=str(tmp_path))
    scan.assert_not_called()
    assert not list((tmp_path / "jfrog").iterdir())


def test_detection_error_cleans_staging(tmp_path: Path) -> None:
    with (
        patch("requests.get", side_effect=requests.ConnectionError("offline")),
        pytest.raises(Exception, match="offline"),
    ):
        scan_jfrog_artifact(_FILE, cache_dir=str(tmp_path))
    assert not list((tmp_path / "jfrog").iterdir())
