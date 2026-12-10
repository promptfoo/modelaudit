"""Exercise telemetry policy, persisted identity and the events prepared for delivery."""

import json
from functools import partial
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch
from uuid import UUID

import pytest
import yaml
from click.testing import CliRunner
from posthog import Posthog

from modelaudit import telemetry
from modelaudit.cli import cli

Events = list[dict[str, Any]]
PROMPTFOO = Path(".promptfoo/promptfoo.yaml")
LEGACY = Path(".modelaudit/user_config.json")


@pytest.fixture(autouse=True)
def events(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Events:
    """Use the real client and SDK, with a private home and no workers or network delivery."""
    for name in (
        *telemetry._CI_TRUTHY_ENV_VARS,
        *telemetry._CI_PRESENCE_ENV_VARS,
        *telemetry._BEHAVIOR_GATING_ENV_VARS,
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(telemetry, "_telemetry_client", None)
    monkeypatch.setattr(telemetry, "_IS_DEVELOPMENT", False)
    monkeypatch.setattr(telemetry, "POSTHOG_PROJECT_KEY", "phc_test")
    monkeypatch.setattr(telemetry, "atexit", Mock())
    messages: Events = []
    monkeypatch.setattr(telemetry, "Posthog", partial(Posthog, send=False, sync_mode=True, before_send=messages.append))
    return messages


def _event(events: Events, name: str) -> dict[str, Any]:
    [event] = [message for message in events if message["event"] == name]
    return event


def _assert_omitted(events: Events, *values: str) -> None:
    payload = json.dumps(events, default=str).lower()
    for value in values:
        assert value.lower() not in payload


def _write(path: Path, contents: str) -> None:
    path.parent.mkdir(exist_ok=True)
    path.write_text(contents, encoding="utf-8")


def test_first_use_identifies_and_records_with_persisted_uuid(events: Events, tmp_path: Path) -> None:
    telemetry.record_event(telemetry.TelemetryEvent.COMMAND_USED, {"command": "doctor"})
    telemetry.record_feature_used("large_model_support")

    identity = yaml.safe_load((tmp_path / PROMPTFOO).read_text())["id"]
    assert str(UUID(identity)) == identity
    assert telemetry.UserConfig().user_id == identity
    assert not (tmp_path / LEGACY).exists()
    profile = _event(events, "$set")
    command = _event(events, "modelaudit_command_used")
    feature = _event(events, "modelaudit_feature_used")
    assert profile["distinct_id"] == command["distinct_id"] == command["properties"]["user_id"] == identity
    assert profile["$set"]["isRunningInCi"] is False
    assert command["properties"]["isRunningInCi"] is False
    assert command["properties"]["command"] == "doctor"
    assert feature["properties"]["feature"] == "large_model_support"
    assert command["properties"]["session_id"] == feature["properties"]["session_id"]


def test_promptfoo_identity_takes_precedence_and_preserves_legacy_email(events: Events, tmp_path: Path) -> None:
    _write(tmp_path / LEGACY, '{"user_id": "legacy"}')
    original = "id: promptfoo\ncloud: {apiKey: canary-key}\n"
    _write(tmp_path / PROMPTFOO, original)
    telemetry.UserConfig().email = "legacy@example.invalid"

    telemetry.record_command_used("doctor")
    profile = _event(events, "$set")
    assert profile["distinct_id"] == "promptfoo"
    assert profile["$set"]["email"] == "legacy@example.invalid"
    assert (tmp_path / PROMPTFOO).read_text() == original
    assert json.loads((tmp_path / LEGACY).read_text())["user_id"] == "legacy"
    _assert_omitted(events, "canary-key")
    telemetry.UserConfig().email = None
    assert telemetry.UserConfig().email is None


@pytest.mark.parametrize("settings", [{}, {"cloud": {"apiKey": "test-key"}, "hasHarmfulRedteamConsent": True}])
def test_migrate_legacy_id_preserves_promptfoo_settings(tmp_path: Path, settings: dict[str, Any]) -> None:
    _write(tmp_path / LEGACY, '{"user_id": "legacy-id"}')
    if settings:
        _write(tmp_path / PROMPTFOO, yaml.safe_dump(settings))

    assert telemetry.UserConfig().user_id == "legacy-id"
    assert yaml.safe_load((tmp_path / PROMPTFOO).read_text()) == {**settings, "id": "legacy-id"}


@pytest.mark.parametrize("invalid", ["{not: valid: yaml: ::", "[non-mapping]"])
def test_invalid_promptfoo_config_is_preserved_and_id_persists_locally(tmp_path: Path, invalid: str) -> None:
    _write(tmp_path / PROMPTFOO, invalid)
    identity = telemetry.UserConfig().user_id
    assert str(UUID(identity)) == identity
    assert json.loads((tmp_path / LEGACY).read_text())["user_id"] == identity
    assert (tmp_path / PROMPTFOO).read_text() == invalid


def test_id_falls_back_to_legacy_store_when_promptfoo_cannot_be_written(tmp_path: Path) -> None:
    (tmp_path / ".promptfoo").touch()
    identity = telemetry.UserConfig().user_id
    assert str(UUID(identity)) == identity
    assert json.loads((tmp_path / LEGACY).read_text())["user_id"] == identity


def test_corrupt_legacy_config_still_allows_first_run(tmp_path: Path, events: Events) -> None:
    _write(tmp_path / LEGACY, "invalid json{")
    telemetry.record_command_used("doctor")
    identity = yaml.safe_load((tmp_path / PROMPTFOO).read_text())["id"]
    assert _event(events, "modelaudit_command_used")["distinct_id"] == identity


def test_home_change_uses_new_identity_and_session(
    events: Events, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    telemetry.record_command_used("first")
    first = _event(events, "modelaudit_command_used")
    events.clear()
    other = tmp_path / "other"
    other.mkdir()
    _write(other / PROMPTFOO, "id: another-user")
    monkeypatch.setattr(Path, "home", lambda: other)
    telemetry.record_command_used("second")
    second = _event(events, "modelaudit_command_used")
    assert second["distinct_id"] == "another-user"
    assert second["properties"]["session_id"] != first["properties"]["session_id"]


@pytest.mark.parametrize(
    ("name", "value"),
    [("PROMPTFOO_DISABLE_TELEMETRY", "1"), ("NO_ANALYTICS", "yeppers"), ("CI", "true"), ("IS_TESTING", "1")],
)
def test_environment_opt_out_prevents_transport_creation(
    name: str, value: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(name, value)
    with patch.object(telemetry, "Posthog") as transport:
        telemetry.record_command_used("doctor")
        assert not telemetry.is_telemetry_enabled()
        assert not telemetry.is_telemetry_available()
        transport.assert_not_called()
    assert not (tmp_path / PROMPTFOO).exists()


def test_editable_install_requires_opt_in(events: Events, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(telemetry, "_IS_DEVELOPMENT", True)
    telemetry.record_command_used("before")
    assert events == []
    monkeypatch.setenv("MODELAUDIT_TELEMETRY_DEV", "1")
    telemetry.record_command_used("after")
    assert _event(events, "modelaudit_command_used")["properties"]["command"] == "after"


def test_disabling_stops_live_events_and_persists_across_clients(
    events: Events, monkeypatch: pytest.MonkeyPatch
) -> None:
    telemetry.record_command_used("before")
    assert _event(events, "modelaudit_command_used")["properties"]["command"] == "before"
    events.clear()
    telemetry.disable_telemetry()
    telemetry.record_command_used("disabled")
    assert not telemetry.is_telemetry_enabled()
    assert not telemetry.UserConfig().telemetry_enabled

    monkeypatch.setattr(telemetry, "_telemetry_client", None)
    telemetry.record_command_used("still disabled")
    assert not telemetry.is_telemetry_available()
    assert events == []
    telemetry.enable_telemetry()
    assert _event(events, "$set")["distinct_id"] == telemetry.UserConfig().user_id
    assert telemetry.UserConfig().telemetry_enabled
    assert telemetry.is_telemetry_available()
    telemetry.record_command_used("enabled")
    assert _event(events, "modelaudit_command_used")["properties"]["command"] == "enabled"


@pytest.mark.parametrize(
    ("provider", "value"),
    [
        ("GITHUB_ACTIONS", "true"),
        ("TEAMCITY_VERSION", "2024.07.1"),
        ("CODEBUILD_BUILD_ID", "codebuild:abc-123"),
        ("BITBUCKET_COMMIT", "deadbeefcafef00ddeadbeefcafef00ddeadbeef"),
        ("JENKINS", "/var/jenkins_home"),
    ],
)
def test_ci_provider_tags_profile_and_events(
    events: Events, monkeypatch: pytest.MonkeyPatch, provider: str, value: str
) -> None:
    monkeypatch.setenv(provider, value)
    telemetry.record_command_used("scan")
    assert _event(events, "$set")["$set"]["isRunningInCi"] is True
    assert _event(events, "modelaudit_command_used")["properties"]["isRunningInCi"] is True


def test_immediate_flush_applies_to_each_event(monkeypatch: pytest.MonkeyPatch) -> None:
    flush = Mock()
    monkeypatch.setattr(Posthog, "flush", flush)
    telemetry.record_command_used("batched")
    flush.assert_not_called()
    monkeypatch.setenv("MODELAUDIT_TELEMETRY_FLUSH_IMMEDIATELY", "true")
    telemetry.record_command_used("first")
    flush.reset_mock()
    telemetry.record_command_used("second")
    flush.assert_called_once()


def test_scan_start_groups_paths_without_identifiers(events: Events, tmp_path: Path) -> None:
    local = tmp_path / "canary-huggingface.pkl"
    local.touch()
    paths = [str(local), "hf://canary-owner/canary-repo", "weights.canary-extension", str(tmp_path)]
    telemetry.record_scan_started(paths, {"format": "json"})

    props = _event(events, "modelaudit_scan_started")["properties"]
    assert props["num_paths"] == 4
    assert props["source_types"] == ["local", "huggingface", "local", "local"]
    assert props["source_type_counts"] == {"local": 3, "huggingface": 1}
    assert props["path_types"] == ["file", "huggingface_shorthand", "unknown", "directory"]
    assert props["model_reference_types"] == [
        "file:.pkl",
        "huggingface:no_extension",
        "unknown:other_extension",
        "directory:no_extension",
    ]
    assert props["file_extensions"] == [".pkl", "", "other_extension", ""]
    assert props["file_extension_counts"] == {".pkl": 1, "other_extension": 1}
    assert {"paths", "model_names", "model_references", "path_identifiers"}.isdisjoint(props)
    _assert_omitted(events, "canary", tmp_path.name)


def test_provider_classification_uses_hostname_and_scheme(events: Events) -> None:
    sources = {
        "https://cdn.huggingface.co/canary/model.pt": "huggingface",
        "https://huggingface.co.canary.example/model.pt": "http",
        "https://canary.example/pytorch/model.pt": "http",
        "https://download.pytorch.org/canary.pt": "pytorch_hub",
        "pytorch://canary/repo/model.pt": "pytorch_hub",
        "azure://canary/model.pt": "azure",
        "gs://canary/model.pt": "gcs",
        "ftp://canary.example/model.pt": "other_remote",
    }
    telemetry.record_scan_started(list(sources), {})
    props = _event(events, "modelaudit_scan_started")["properties"]
    assert props["source_types"] == list(sources.values())
    _assert_omitted(events, "canary")


@pytest.mark.parametrize(
    ("uri", "integration", "source", "extension", "domain"),
    [
        ("https://canary:canary@canary.test/canary.bin?token=canary", "http", "http", ".bin", "custom"),
        ("s3://canary:canary@canary/canary.pt?X-Amz-Signature=CANARY#canary", "cloud_storage", "s3", ".pt", "s3"),
        ("https://canary.jfrog.io/canary.safetensors", "jfrog", "jfrog", ".safetensors", "jfrog"),
        ("https://canary.test/model.canary-extension", "http", "http", "other_extension", "custom"),
        ("models:/access_token=CANARYSECRET1234567890@canary-champion", "mlflow", "mlflow", "", "unknown"),
        ("models:////canary:CANARYPASS@canary/canary?token=CANARYQUERY", "mlflow", "mlflow", "", "unknown"),
        ("models:/CanaryModel/1?auth=CANARYAUTH&session=CANARYSESSION", "mlflow", "mlflow", "", "unknown"),
    ],
    ids=["userinfo", "signed-s3", "jfrog-tenant", "private-suffix", "mlflow-alias", "mlflow-userinfo", "mlflow-query"],
)
def test_remote_events_omit_credentials_and_model_identity(
    events: Events, uri: str, integration: str, source: str, extension: str, domain: str
) -> None:
    telemetry.record_scan_started([uri], {})
    telemetry.record_file_type_detected(uri, "weights")
    telemetry.record_download_started(integration, uri)
    telemetry.record_download_completed(integration, 2.0, 2048, uri)

    reference = f"{source}:{extension or 'no_extension'}"
    scan = _event(events, "modelaudit_scan_started")["properties"]
    assert scan["source_types"] == [source]
    assert scan["model_reference_types"] == [reference]
    assert scan["file_extensions"] == [extension]
    file = _event(events, "modelaudit_file_type_detected")["properties"]
    assert file["source_type"] == source
    assert file["model_reference_type"] == reference
    assert file["file_extension"] == extension
    for name in ("modelaudit_download_started", "modelaudit_download_completed"):
        props = _event(events, name)["properties"]
        assert props["source_type"] == integration
        assert props["domain"] == domain
        assert props["model_reference_type"] == reference
        assert props["file_extension"] == extension
        assert {"url", "url_identifier", "model_name", "model_reference"}.isdisjoint(props)
    _assert_omitted(events, "canary", "access_token=", "X-Amz-Signature")


def test_completed_scan_counts_assets_and_stable_findings(events: Events, tmp_path: Path) -> None:
    model = tmp_path / "canary.pkl"
    model.touch()
    telemetry.record_scan_completed(
        1.5,
        {
            "files_scanned": 3,
            "scanner_names": ["pickle", "zip", "pickle"],
            "assets": [
                {"path": str(model), "type": "pickle"},
                {"path": "s3://canary-bucket/canary.zip", "type": "zip"},
            ],
            "issues": [
                {
                    "severity": "critical",
                    "rule_code": "S1101",
                    "message": "CVE-2025-23304: canary",
                    "details": {"cve_id": "CVE-2025-23304"},
                    "location": str(model),
                },
                {
                    "severity": "warning",
                    "type": "pickle_dangerous_global",
                    "message": "canary",
                    "location": "model.pb (node: company.canary)",
                },
                {"severity": "warning", "details": {"rule_code": "s1101"}, "location": None},
            ],
        },
    )

    props = _event(events, "modelaudit_scan_completed")["properties"]
    assert props["total_files"] == 3
    assert props["total_issues"] == 3
    assert props["scanners_used"] == ["pickle", "zip"]
    assert props["file_types"] == {"pickle": 1, "zip": 1}
    assert props["asset_reference_types"] == ["file:.pkl", "s3:.zip"]
    assert props["issue_severities"] == {"critical": 1, "warning": 2}
    assert props["issue_types"] == {"rule:S1101": 2, "pickle_dangerous_global": 1}
    assert props["issue_details"] == [
        {"severity": "critical", "type": "rule:S1101", "location_type": "file"},
        {"severity": "warning", "type": "pickle_dangerous_global", "location_type": "unknown"},
        {"severity": "warning", "type": "rule:S1101", "location_type": "unknown"},
    ]
    assert {"files_scanned", "model_references", "file_identifiers"}.isdisjoint(props)
    _assert_omitted(events, "canary")


def test_issue_detail_limit_keeps_full_aggregate(events: Events) -> None:
    issues = [{"rule_code": "S201"}] * 50 + [{"rule_code": "S1101"}]
    telemetry.record_scan_completed(1.0, {"issues": issues})
    props = _event(events, "modelaudit_scan_completed")["properties"]
    assert props["issue_types"] == {"rule:S201": 50, "rule:S1101": 1}
    assert [detail["type"] for detail in props["issue_details"]] == ["rule:S201"] * 50


def test_legacy_messages_provide_only_rule_and_cve_tokens(events: Events) -> None:
    secrets = [
        "private-model.pkl",
        "secret-token-abc123",
        "sk_live_1234567890abcdef",
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_1234567890abcdef1234567890abcdef1234",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature",
    ]
    telemetry.record_scan_completed(
        0.1,
        {
            "issues": [
                *[{"message": value} for value in secrets],
                {"message": "canary_project_key", "rule_code": None, "cve_id": "", "details": ["canary"]},
                {"message": "CVE-2025-23304: canary file"},
                {"message": "S1101: canary token"},
            ]
        },
    )
    props = _event(events, "modelaudit_scan_completed")["properties"]
    assert props["issue_types"] == {"unknown_issue": 7, "cve:CVE-2025-23304": 1, "rule:S1101": 1}
    _assert_omitted(events, "canary", *secrets)


@pytest.mark.parametrize(
    ("issue_type", "message", "expected"),
    [
        ("private-model.pkl", None, "unknown_issue"),
        ("secret-token-abc123", None, "unknown_issue"),
        ("sk_live_1234567890abcdef", None, "unknown_issue"),
        ("Unsafe pickle at canary.pkl, token=canary, Authorization: Bearer canary", None, "unknown_issue"),
        ("pickle_dangerous_global", "canary", "pickle_dangerous_global"),
        ("unknown_issue", "canary CVE-2025-23304", "cve:CVE-2025-23304"),
        ("unknown_issue", "canary S1101", "rule:S1101"),
    ],
)
def test_individual_issue_reports_stable_identifier(
    events: Events, issue_type: str, message: str | None, expected: str
) -> None:
    telemetry.record_issue_found(issue_type, "critical", "pickle", issue_message=message)
    props = _event(events, "modelaudit_issue_found")["properties"]
    assert props["issue_type"] == expected
    assert "issue_message" not in props
    _assert_omitted(events, "canary", "private-model.pkl", "secret-token-abc123", "sk_live_1234567890abcdef")


@pytest.mark.parametrize(
    ("error", "category", "error_type"),
    [
        ("Invalid scanner selection: canary", "invalid_scanner_selection", "str"),
        ("canary error text", "other", "str"),
        (ValueError("canary message"), "exception", "ValueError"),
    ],
)
def test_scan_failure_has_category_without_error_text(
    events: Events, error: str | Exception, category: str, error_type: str
) -> None:
    telemetry.record_scan_failed(0.5, error)
    props = _event(events, "modelaudit_scan_failed")["properties"]
    assert props["error_type"] == error_type
    assert props["error_category"] == category
    assert "error_message" not in props
    _assert_omitted(events, "canary")


def test_error_event_excludes_exception_and_context_text(events: Events) -> None:
    telemetry.TelemetryClient().record_error(ValueError("password=canary"), "s3://canary-bucket/model.pt")
    props = _event(events, "modelaudit_error_occurred")["properties"]
    assert props["error_type"] == "ValueError"
    assert props["has_context"] is True
    assert {"context", "error_message"}.isdisjoint(props)
    _assert_omitted(events, "canary", "model.pt")


def test_cli_scan_sends_rule_but_keeps_path_and_content_local(tmp_path: Path, events: Events) -> None:
    model = tmp_path / "canary-model.pkl"
    model.write_bytes(b"cos\nsystem\n(Vecho canary-content\ntR.")
    result = CliRunner().invoke(cli, ["scan", "--no-cache", "--format", "json", str(model)], catch_exceptions=False)
    assert result.exit_code == 1, result.output
    report = json.loads(result.stdout)
    assert report["assets"][0]["path"] == str(model)
    assert any(issue["rule_code"] == "S201" for issue in report["issues"])

    findings = [msg["properties"] for msg in events if msg["event"] == "modelaudit_issue_found"]
    assert any(
        f["issue_type"] == "rule:S201" and f["severity"] == "critical" and f["scanner"] == "pickle" for f in findings
    )
    complete = _event(events, "modelaudit_scan_completed")["properties"]
    assert complete["issue_types"]["rule:S201"] > 0
    file = _event(events, "modelaudit_file_type_detected")["properties"]
    for props in [file, *findings]:
        assert props["model_reference_type"] == "file:.pkl"
        assert props["source_type"] == "local"
        assert {"file_path", "path_identifier", "model_name", "model_reference"}.isdisjoint(props)
    _assert_omitted(events, "canary", tmp_path.name)


@pytest.mark.parametrize(
    ("args", "category", "message", "has_size"),
    [
        (["*.canary-extension"], "no_matching_paths", "did not match", False),
        (["canary.pkl", "--max-size", "canary-size"], "invalid_max_size", "Error parsing --max-size", True),
    ],
)
def test_cli_validation_failure_flushes_category_without_input(
    args: list[str],
    category: str,
    message: str,
    has_size: bool,
    events: Events,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "canary.pkl").touch()
    with patch.object(Posthog, "flush") as flush:
        result = CliRunner().invoke(cli, ["scan", *args], catch_exceptions=False)
        assert result.exit_code == 2
        assert message in result.output
        failure = _event(events, "modelaudit_scan_failed")["properties"]
        assert failure["error_category"] == category
        assert failure["duration"] >= 0
        assert _event(events, "modelaudit_command_used")["properties"]["has_max_file_size"] is has_size
        assert _event(events, "modelaudit_scan_started")["properties"]["has_max_file_size"] is has_size
        flush.assert_called_once()
    _assert_omitted(events, "canary")


@pytest.mark.parametrize(("name", "value"), [("POSTHOG_AVAILABLE", False), ("POSTHOG_PROJECT_KEY", "")])
def test_unconfigured_transport_is_unavailable(name: str, value: object, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(telemetry, name, value)
    with patch.object(telemetry, "Posthog") as constructor:
        telemetry.record_command_used("scan")
        telemetry.flush_telemetry()
        assert telemetry.is_telemetry_enabled()
        assert not telemetry.is_telemetry_available()
        constructor.assert_not_called()


def test_transport_can_recover_after_initialization_failure(events: Events) -> None:
    with patch.object(telemetry, "Posthog", side_effect=OSError("unavailable")):
        assert not telemetry.is_telemetry_available()
    telemetry.record_command_used("doctor")
    assert _event(events, "modelaudit_command_used")["properties"]["command"] == "doctor"


def test_no_home_is_safe_for_telemetry_callers(events: Events) -> None:
    with patch.object(Path, "home", side_effect=RuntimeError("no home")):
        assert telemetry.get_telemetry_client() is None
        assert not telemetry.is_telemetry_enabled()
        assert not telemetry.is_telemetry_available()
        telemetry.record_event(telemetry.TelemetryEvent.COMMAND_USED)
        telemetry.record_command_used("scan")
        telemetry.record_feature_used("large_model_support")
        telemetry.record_scanner_used("pickle", "pickle", 0.1)
        telemetry.record_file_type_detected("model.pkl", "pickle")
        telemetry.record_issue_found("pickle_check", "critical", "pickle")
        telemetry.disable_telemetry()
        telemetry.enable_telemetry()
        telemetry.flush_telemetry()
    assert events == []


def test_broken_client_reports_unavailable_and_suppresses_recording_errors(events: Events) -> None:
    with patch.object(telemetry, "get_telemetry_client", side_effect=RuntimeError("client failure")):
        assert not telemetry.is_telemetry_enabled()
        assert not telemetry.is_telemetry_available()
        telemetry.record_event(telemetry.TelemetryEvent.COMMAND_USED)
        telemetry.record_command_used("scan")
    assert events == []


def test_unwritable_home_keeps_identity_for_session(events: Events, tmp_path: Path) -> None:
    (tmp_path / ".promptfoo").touch()
    (tmp_path / ".modelaudit").touch()
    telemetry.record_command_used("doctor")
    assert _event(events, "$set")["distinct_id"] == _event(events, "modelaudit_command_used")["distinct_id"]


def test_transport_errors_preserve_cli_security_result(tmp_path: Path) -> None:
    model = tmp_path / "config.json"
    model.write_text('{"name": "blocked"}')
    with (
        patch.object(Posthog, "set", side_effect=ConnectionError) as identify,
        patch.object(Posthog, "capture", side_effect=ConnectionError) as capture,
        patch.object(Posthog, "flush", side_effect=ConnectionError) as flush,
    ):
        result = CliRunner().invoke(
            cli, ["scan", "--format", "json", "--no-cache", "--blacklist", "blocked", str(model)]
        )
        assert identify.called and capture.called and flush.called
    assert result.exit_code == 1, result.output
    assert any(issue["rule_code"] == "S1001" for issue in json.loads(result.stdout)["issues"])


def test_safe_telemetry_preserves_return_value_and_suppresses_exceptions() -> None:
    parse = telemetry.safe_telemetry(int)
    assert parse("42") == 42
    assert parse("invalid") is None


def test_telemetry_context_suppresses_delivery_error() -> None:
    with telemetry.telemetry_context():
        raise ConnectionError("offline")
