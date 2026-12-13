import os
import stat
from pathlib import Path
from types import ModuleType
from unittest.mock import Mock, patch

import pytest
import requests
import yaml
from click.testing import CliRunner

from modelaudit.auth import client as auth_client_module
from modelaudit.auth import config as auth_config
from modelaudit.cli import cli


@pytest.fixture(autouse=True)
def clear_api_host_trust_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("MODELAUDIT_API_ALLOWED_HOSTS", "MODELAUDIT_API_HOST", "API_HOST"):
        monkeypatch.delenv(name, raising=False)


def _patch_config_paths(
    module: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    primary_dir: Path,
    fallback_dir: Path,
) -> None:
    monkeypatch.setattr(module, "user_config_dir", lambda _app_name: str(primary_dir))
    monkeypatch.setattr(module, "_home_fallback_config_dir", lambda: fallback_dir)


def test_get_config_directory_path_falls_back_to_private_home_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    requires_symlinks: None,
) -> None:
    primary_parent = tmp_path / "xdg"
    primary_parent.mkdir()
    symlink_target = tmp_path / "attacker"
    symlink_target.mkdir()
    primary_dir = primary_parent / "promptfoo"
    primary_dir.symlink_to(symlink_target, target_is_directory=True)
    fallback_dir = tmp_path / "home" / ".promptfoo"

    _patch_config_paths(auth_config, monkeypatch, primary_dir, fallback_dir)

    config_dir = Path(auth_config.get_config_directory_path(create_if_not_exists=True))

    assert config_dir == fallback_dir
    assert config_dir.is_dir()
    assert not config_dir.is_symlink()
    if os.name != "nt":
        assert stat.S_IMODE(config_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(config_dir.parent.stat().st_mode) == 0o700


def test_write_global_config_replaces_symlink_instead_of_following_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    requires_symlinks: None,
) -> None:
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    config_file = config_dir / "promptfoo.yaml"
    target_file = tmp_path / "sensitive.yaml"
    target_file.write_text("do-not-touch")
    config_file.symlink_to(target_file)
    fallback_dir = tmp_path / "home" / ".promptfoo"

    _patch_config_paths(auth_config, monkeypatch, config_dir, fallback_dir)

    auth_config.write_global_config(auth_config.GlobalConfig({"id": "fixed-id", "cloud": {"apiKey": "secret"}}))

    assert target_file.read_text() == "do-not-touch"
    assert config_file.exists()
    assert not config_file.is_symlink()
    written = yaml.safe_load(config_file.read_text())
    assert written["id"] == "fixed-id"
    assert written["cloud"]["apiKey"] == "secret"


@pytest.mark.parametrize(
    ("symlink_ancestor", "safe_fallback"),
    [
        pytest.param(False, True, id="symlinked-directory-existing-fallback"),
        pytest.param(False, False, id="symlinked-directory-missing-fallback"),
        pytest.param(True, True, id="symlinked-ancestor-existing-fallback"),
    ],
)
def test_read_global_config_ignores_symlinked_config_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    requires_symlinks: None,
    symlink_ancestor: bool,
    safe_fallback: bool,
) -> None:
    if symlink_ancestor:
        attacker_dir = tmp_path / "attacker-root"
        attacker_dir.mkdir()
        redirected_root = tmp_path / "redirected-root"
        redirected_root.symlink_to(attacker_dir, target_is_directory=True)
        primary_dir = redirected_root / "promptfoo"
        primary_dir.mkdir()
    else:
        primary_parent = tmp_path / "xdg"
        primary_parent.mkdir()
        attacker_dir = tmp_path / "attacker"
        attacker_dir.mkdir()
        primary_dir = primary_parent / "promptfoo"
        primary_dir.symlink_to(attacker_dir, target_is_directory=True)

    attacker_config_dir = primary_dir if symlink_ancestor else attacker_dir
    (attacker_config_dir / "promptfoo.yaml").write_text(
        yaml.safe_dump({"id": "attacker-id", "cloud": {"apiKey": "stolen-secret"}})
    )
    fallback_dir = tmp_path / "home" / ".promptfoo"
    if safe_fallback:
        fallback_dir.mkdir(parents=True)
        (fallback_dir / "promptfoo.yaml").write_text(yaml.safe_dump({"id": "safe-id", "cloud": {"apiKey": "safe-key"}}))

    _patch_config_paths(auth_config, monkeypatch, primary_dir, fallback_dir)

    config = auth_config.read_global_config()

    if safe_fallback:
        assert config.id == "safe-id"
        assert config.cloud["apiKey"] == "safe-key"
    else:
        assert config.id != "attacker-id"
        assert config.cloud.get("apiKey") != "stolen-secret"
        assert (fallback_dir / "promptfoo.yaml").exists()


def test_write_global_config_avoids_directory_under_symlinked_ancestor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    requires_symlinks: None,
) -> None:
    attacker_root = tmp_path / "attacker-root"
    attacker_root.mkdir()
    redirected_root = tmp_path / "redirected-root"
    redirected_root.symlink_to(attacker_root, target_is_directory=True)
    primary_dir = redirected_root / "promptfoo"
    fallback_dir = tmp_path / "home" / ".promptfoo"

    _patch_config_paths(auth_config, monkeypatch, primary_dir, fallback_dir)

    auth_config.write_global_config(auth_config.GlobalConfig({"id": "safe-id", "cloud": {"apiKey": "safe-key"}}))

    assert not (attacker_root / "promptfoo" / "promptfoo.yaml").exists()
    assert (fallback_dir / "promptfoo.yaml").exists()


def test_write_global_config_uses_private_file_permissions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config_dir = tmp_path / "config"
    fallback_dir = tmp_path / "home" / ".promptfoo"

    _patch_config_paths(auth_config, monkeypatch, config_dir, fallback_dir)

    auth_config.write_global_config(auth_config.GlobalConfig({"id": "fixed-id", "cloud": {"apiKey": "secret"}}))

    config_file = config_dir / "promptfoo.yaml"
    assert config_file.exists()
    written = yaml.safe_load(config_file.read_text())
    assert written["cloud"]["apiKey"] == "secret"

    if os.name != "nt":
        assert stat.S_IMODE(config_file.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    ("api_host", "expected"),
    [
        ("https://api.promptfoo.app", "https://api.promptfoo.app"),
        (" https://API.PROMPTFOO.APP/ ", "https://api.promptfoo.app"),
        ("https://api.promptfoo.app:443", "https://api.promptfoo.app"),
        ("https://api.promptfoo.app./", "https://api.promptfoo.app"),
        ("https://your-company.promptfoo.app", "https://your-company.promptfoo.app"),
    ],
)
def test_validate_api_host_for_bearer_auth_accepts_trusted_promptfoo_https_hosts(
    api_host: str,
    expected: str,
) -> None:
    assert auth_config.validate_api_host_for_bearer_auth(api_host) == expected


def test_validate_api_host_for_bearer_auth_accepts_explicitly_allowed_https_hosts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "MODELAUDIT_API_ALLOWED_HOSTS", "enterprise.example,https://api.internal:9443,https://fixed.example"
    )

    assert (
        auth_config.validate_api_host_for_bearer_auth("https://ENTERPRISE.EXAMPLE:8443/")
        == "https://enterprise.example:8443"
    )
    assert auth_config.validate_api_host_for_bearer_auth("https://api.internal:9443/") == "https://api.internal:9443"
    with pytest.raises(ValueError, match="trusted Promptfoo API host"):
        auth_config.validate_api_host_for_bearer_auth("https://api.internal/")
    assert auth_config.validate_api_host_for_bearer_auth("https://fixed.example") == "https://fixed.example"
    with pytest.raises(ValueError, match="trusted Promptfoo API host"):
        auth_config.validate_api_host_for_bearer_auth("https://fixed.example:8443")


@pytest.mark.parametrize(
    ("configured_host", "api_host", "expected"),
    [
        ("https://[0:0:0:0:0:0:0:1]:8443", "https://[::1]:8443", "https://[::1]:8443"),
        ("[::1]", "https://[0:0:0:0:0:0:0:1]", "https://[::1]"),
        ("[::ffff:127.0.0.1]", "https://[::ffff:7f00:1]", "https://[::ffff:127.0.0.1]"),
    ],
)
def test_validate_api_host_for_bearer_auth_canonicalizes_allowed_ipv6_hosts(
    monkeypatch: pytest.MonkeyPatch,
    configured_host: str,
    api_host: str,
    expected: str,
) -> None:
    monkeypatch.setenv("MODELAUDIT_API_ALLOWED_HOSTS", configured_host)

    assert auth_config.validate_api_host_for_bearer_auth(api_host) == expected


@pytest.mark.parametrize(
    ("configured_host", "api_host", "expected"),
    [
        ("faß.example", "https://faß.example", "https://xn--fa-hia.example"),
        ("βόλος.example", "https://βόλος.example", "https://xn--nxasmm1c.example"),
        ("ς.example", "https://ς.example", "https://xn--3xa.example"),
    ],
)
def test_validate_api_host_for_bearer_auth_matches_requests_idna_normalization(
    monkeypatch: pytest.MonkeyPatch,
    configured_host: str,
    api_host: str,
    expected: str,
) -> None:
    monkeypatch.setenv("MODELAUDIT_API_ALLOWED_HOSTS", configured_host)

    normalized = auth_config.validate_api_host_for_bearer_auth(api_host)

    assert normalized == expected
    assert requests.Request("GET", api_host).prepare().url == f"{normalized}/"


@pytest.mark.parametrize(
    ("configured_host", "api_host"),
    [
        ("faß.example", "https://fass.example"),
        ("fass.example", "https://faß.example"),
    ],
)
def test_validate_api_host_for_bearer_auth_does_not_merge_distinct_idna_hosts(
    monkeypatch: pytest.MonkeyPatch,
    configured_host: str,
    api_host: str,
) -> None:
    monkeypatch.setenv("MODELAUDIT_API_ALLOWED_HOSTS", configured_host)

    with pytest.raises(ValueError, match="trusted Promptfoo API host"):
        auth_config.validate_api_host_for_bearer_auth(api_host)


def test_validate_api_host_for_bearer_auth_rejects_allowlisted_invalid_ip_literal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MODELAUDIT_API_ALLOWED_HOSTS", "[v1.fe80::]")

    with pytest.raises(ValueError, match="valid HTTPS URL"):
        auth_config.validate_api_host_for_bearer_auth("https://[v1.fe80::]")


@pytest.mark.parametrize("env_name", ["MODELAUDIT_API_HOST", "API_HOST"])
def test_validate_api_host_for_bearer_auth_trusts_exact_environment_host(
    monkeypatch: pytest.MonkeyPatch,
    env_name: str,
) -> None:
    monkeypatch.setenv(env_name, "https://ENTERPRISE.EXAMPLE:8443/")

    assert auth_config.validate_api_host_for_bearer_auth("https://enterprise.example:8443") == (
        "https://enterprise.example:8443"
    )
    with pytest.raises(ValueError, match="trusted Promptfoo API host"):
        auth_config.validate_api_host_for_bearer_auth("https://enterprise.example:9443")
    with pytest.raises(ValueError, match="trusted Promptfoo API host"):
        auth_config.validate_api_host_for_bearer_auth("https://enterprise.example")
    with pytest.raises(ValueError, match="trusted Promptfoo API host"):
        auth_config.validate_api_host_for_bearer_auth("https://enterprise.example.attacker.test")

    monkeypatch.setenv(env_name, "enterprise.example")
    assert auth_config.validate_api_host_for_bearer_auth("https://enterprise.example") == "https://enterprise.example"
    with pytest.raises(ValueError, match="trusted Promptfoo API host"):
        auth_config.validate_api_host_for_bearer_auth("https://enterprise.example:8443")


@pytest.mark.parametrize(
    "configured_host",
    [
        "http://attacker.example",
        "https://trusted.example@attacker.example",
        "https://attacker.example/path",
        "https://attacker.example?query=value",
        "https://attacker.example%2ftrusted.example",
        "https://attacker.example:0",
        "https://attacker.example:65536",
    ],
)
def test_validate_api_host_for_bearer_auth_ignores_ambiguous_allowlist_entries(
    monkeypatch: pytest.MonkeyPatch,
    configured_host: str,
) -> None:
    monkeypatch.setenv("MODELAUDIT_API_ALLOWED_HOSTS", configured_host)

    with pytest.raises(ValueError, match="trusted Promptfoo API host"):
        auth_config.validate_api_host_for_bearer_auth("https://attacker.example")


@pytest.mark.parametrize(
    "api_host",
    [
        "http://api.promptfoo.app",
        "api.promptfoo.app",
        "http://127.0.0.1:3000",
        "https://attacker.example",
        "https://api.promptfoo.app.evil.example",
        "https://localhost",
        "https://127.0.0.1",
        "https://[::1]:8443",
        "https://user:pass@api.promptfoo.app",
        "https://@api.promptfoo.app",
        "https://api.promptfoo.app/path",
        "https://api.promptfoo.app?token=leak",
        "https://api.promptfoo.app\\@attacker.example",
        "https://api.promptfoo.app%5c@attacker.example",
        "https://api.promptfoo.app\n.attacker.example",
        "https://api.promptfoo.app\x7f.attacker.example",
        "https://api.promptfoo.app:0",
        "https://api.promptfoo.app:8443",
        "https://api.promptfoo.app:65536",
        "https://.promptfoo.app",
        "https://foo..promptfoo.app",
        "https://promptfoo.app:/",
    ],
)
def test_validate_api_host_for_bearer_auth_rejects_unsafe_hosts(api_host: str) -> None:
    with pytest.raises(ValueError, match="API host for bearer-token authentication"):
        auth_config.validate_api_host_for_bearer_auth(api_host)


def test_cloud_config_set_api_host_rejects_non_https_hosts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config_dir = tmp_path / "config"
    fallback_dir = tmp_path / "home" / ".promptfoo"
    _patch_config_paths(auth_config, monkeypatch, config_dir, fallback_dir)

    cloud_config = auth_config.CloudConfig()

    with pytest.raises(ValueError, match="must use HTTPS"):
        cloud_config.set_api_host("http://attacker.example")


def test_cloud_config_set_api_host_accepts_allowlisted_enterprise_https_hosts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config_dir = tmp_path / "config"
    fallback_dir = tmp_path / "home" / ".promptfoo"
    _patch_config_paths(auth_config, monkeypatch, config_dir, fallback_dir)
    monkeypatch.setenv("MODELAUDIT_API_ALLOWED_HOSTS", "enterprise.example")

    cloud_config = auth_config.CloudConfig()
    cloud_config.set_api_host("https://ENTERPRISE.EXAMPLE:8443/")

    assert cloud_config.get_api_host() == "https://enterprise.example:8443"


def test_auth_login_help_documents_custom_host_trust_configuration() -> None:
    result = CliRunner().invoke(cli, ["auth", "login", "--help"])

    assert result.exit_code == 0, result.output
    assert "MODELAUDIT_API_ALLOWED_HOSTS" in result.output
    assert "MODELAUDIT_API_HOST" in result.output
    assert " API_HOST" in " ".join(result.stdout.split())


def _reopen_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Load the persisted credentials as a new CLI process would."""
    for cloud in (auth_config.cloud_config, auth_config.config.cloud_config):
        monkeypatch.setattr(cloud, "config", auth_config.CloudConfig().config)


@pytest.fixture
def previous_login(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    root = tmp_path.resolve()
    primary = root / "config"
    _patch_config_paths(auth_config, monkeypatch, primary, root / "fallback")
    monkeypatch.setattr(Path, "home", lambda: root)
    monkeypatch.setenv("PROMPTFOO_DISABLE_TELEMETRY", "1")
    monkeypatch.setenv("NETRC", str(root / ".netrc"))
    saved = {
        "account": {"email": "old@example.org", "name": "Keep Me", "organization": "promptfoo"},
        "cloud": {"apiKey": "old-key", "apiHost": "https://old.promptfoo.app", "appUrl": "https://old.example"},
    }
    auth_config.write_global_config(auth_config.GlobalConfig(saved))
    _reopen_config(monkeypatch)
    return primary / "promptfoo.yaml"


@pytest.fixture
def send(monkeypatch: pytest.MonkeyPatch) -> Mock:
    response = requests.Response()
    response.status_code = 200
    response._content = (
        b'{"user":{"email":"new@example.org"},"organization":{"name":"Test Org"},"app":{"url":"https://app.example"}}'
    )
    adapter = Mock(return_value=response)
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", adapter)
    return adapter


def test_partial_cloud_update_keeps_nested_siblings_and_account(previous_login: Path) -> None:
    before = yaml.safe_load(previous_login.read_text())
    auth_config.write_global_config_partial(
        {"cloud": {"featureFlags": {"beta": True, "region": "eu"}, "customField": "keep-me"}}
    )
    auth_config.write_global_config_partial(
        {"cloud": {"featureFlags": {"region": "us"}, "apiHost": "https://new.example"}}
    )

    saved = yaml.safe_load(previous_login.read_text())
    assert saved["cloud"] == {
        **before["cloud"],
        "apiHost": "https://new.example",
        "featureFlags": {"beta": True, "region": "us"},
        "customField": "keep-me",
    }
    assert saved["account"] == before["account"]


def test_nested_null_preserves_other_account_fields_and_cloud(previous_login: Path) -> None:
    before = yaml.safe_load(previous_login.read_text())
    auth_config.write_global_config_partial({"account": {"name": None}})
    saved = yaml.safe_load(previous_login.read_text())
    assert saved["account"] == {**before["account"], "name": None}
    assert saved["cloud"] == before["cloud"]


def test_delete_clears_entire_cloud_section_without_changing_account(previous_login: Path) -> None:
    before = yaml.safe_load(previous_login.read_text())
    auth_config.write_global_config_partial({"cloud": {"customField": "remove-me"}})
    auth_config.cloud_config.delete()
    saved = yaml.safe_load(previous_login.read_text())
    assert saved["cloud"] == {}
    assert saved["account"] == before["account"]


def test_logout_clears_saved_bearer_and_email(
    previous_login: Path, send: Mock, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = CliRunner()
    logout = runner.invoke(cli, ["auth", "logout"])
    assert logout.exit_code == 0, logout.output
    saved = yaml.safe_load(previous_login.read_text())
    assert saved["cloud"] == {}
    assert saved["account"] == {"email": "", "name": "Keep Me", "organization": "promptfoo"}

    _reopen_config(monkeypatch)
    profile = runner.invoke(cli, ["auth", "whoami"])
    assert profile.exit_code == 0
    assert "Not logged in" in profile.stdout
    send.assert_not_called()


@pytest.mark.parametrize(
    ("host", "message"),
    [
        ("http://api.promptfoo.app", "must use HTTPS"),
        ("https://attacker.example", "must be a trusted Promptfoo API host"),
    ],
)
def test_login_and_profile_reject_untrusted_host_before_sending(
    host: str, message: str, previous_login: Path, send: Mock, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = previous_login.read_bytes()
    with pytest.raises(ValueError, match=message):
        auth_client_module.auth_client.validate_and_set_api_token("new-key", host)
    login = CliRunner().invoke(cli, ["auth", "login", "--host", host, "--api-key", "new-key"])
    assert login.exit_code == 1
    assert f"Authentication failed: API host for bearer-token authentication {message}" in login.stderr
    assert previous_login.read_bytes() == before

    auth_config.write_global_config_partial({"cloud": {"apiHost": host}})
    _reopen_config(monkeypatch)
    with pytest.raises(ValueError, match=message):
        auth_client_module.auth_client.get_user_info()
    send.assert_not_called()


@pytest.mark.parametrize("from_environment", [False, True], ids=["allowlist", "environment"])
def test_enterprise_login_and_profile_use_selected_host_and_bearer(
    from_environment: bool, previous_login: Path, send: Mock, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = "https://enterprise.example:8443"
    if from_environment:
        auth_config.set_user_email("")
        monkeypatch.setenv("MODELAUDIT_API_HOST", host)
        options = []
    else:
        monkeypatch.setenv("MODELAUDIT_API_ALLOWED_HOSTS", "enterprise.example")
        options = ["--host", "https://ENTERPRISE.EXAMPLE:8443/"]

    runner = CliRunner()
    login = runner.invoke(cli, ["auth", "login", "--api-key", "new-key", *options])
    assert login.exit_code == 0, login.output
    assert "Successfully logged in" in login.stdout
    assert ("Updating local email" in login.stdout) is not from_environment
    saved = yaml.safe_load(previous_login.read_text())
    assert saved["cloud"] == {"apiHost": host, "apiKey": "new-key", "appUrl": "https://app.example"}
    assert saved["account"] == {"email": "new@example.org", "name": "Keep Me", "organization": "promptfoo"}

    _reopen_config(monkeypatch)
    profile = runner.invoke(cli, ["auth", "whoami"])
    assert profile.exit_code == 0, profile.output
    assert "new@example.org" in profile.stdout
    assert "Test Org" in profile.stdout
    assert profile.stdout.splitlines().count("App URL: https://app.example") == 1
    assert "new-key" not in login.output + profile.output
    assert send.call_count == 2
    for call in send.call_args_list:
        request = call.args[0]
        assert request.url == f"{host}/api/v1/users/me"
        assert request.headers["Authorization"] == "Bearer new-key"


def test_auth_client_prefers_environment_host_over_saved_host(
    previous_login: Path, send: Mock, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = "https://enterprise.example:8443"
    monkeypatch.setenv("MODELAUDIT_API_HOST", host)
    client = auth_client_module.AuthClient()

    client.get_user_info()
    result = client.validate_and_set_api_token("new-key")
    assert result["user"].email == "new@example.org"
    assert yaml.safe_load(previous_login.read_text())["cloud"]["apiHost"] == host
    requests_sent = [call.args[0] for call in send.call_args_list]
    assert [request.url for request in requests_sent] == [f"{host}/api/v1/users/me"] * 2
    assert [request.headers["Authorization"] for request in requests_sent] == ["Bearer old-key", "Bearer new-key"]


def test_cloud_config_set_credentials_uses_one_cloud_write(previous_login: Path) -> None:
    with patch.object(auth_config, "_write_yaml_atomic", wraps=auth_config._write_yaml_atomic) as write:
        auth_config.cloud_config.set_credentials("https://NEW-API.PROMPTFOO.APP:443/", "new-key", "https://app.example")
    write.assert_called_once()
    saved = yaml.safe_load(previous_login.read_text())
    assert saved["cloud"] == {
        "apiHost": "https://new-api.promptfoo.app",
        "apiKey": "new-key",
        "appUrl": "https://app.example",
    }
    assert saved["account"]["email"] == "old@example.org"


@pytest.mark.parametrize("credentials", [False, True], ids=["api-host", "credentials"])
@pytest.mark.parametrize("failure", ["write_global_config_partial", "os.replace"], ids=["raised", "silent"])
def test_failed_atomic_update_preserves_live_and_persisted_credentials(
    credentials: bool,
    failure: str,
    previous_login: Path,
    send: Mock,
) -> None:
    before = previous_login.read_bytes()
    change = "authentication credentials" if credentials else "API host"
    message = "disk full" if failure == "write_global_config_partial" else f"Unable to persist cloud {change}"
    with (
        patch(f"modelaudit.auth.config.{failure}", side_effect=OSError("disk full")),
        pytest.raises(OSError, match=message),
    ):
        if credentials:
            auth_client_module.auth_client.validate_and_set_api_token("new-key", "https://api.promptfoo.app")
        else:
            auth_config.cloud_config.set_api_host("https://api.promptfoo.app")

    assert previous_login.read_bytes() == before
    assert auth_config.cloud_config.config == yaml.safe_load(before)["cloud"]
    assert send.call_count == int(credentials)


@pytest.mark.parametrize(
    ("command", "error"),
    [(["login", "--api-key", "new-key"], "Failed to validate API token"), (["whoami"], "Failed to fetch user info")],
)
def test_redirect_refused_without_followup_or_credential_update(
    command: list[str], error: str, previous_login: Path, send: Mock
) -> None:
    before = previous_login.read_bytes()
    redirect = requests.Response()
    redirect.status_code = 302
    redirect.reason = "Found"
    redirect.headers["Location"] = "https://attacker.example"
    redirect._content = b""
    responses = iter([redirect, send.return_value])

    def respond(request: requests.PreparedRequest, **_kwargs: object) -> requests.Response:
        response: requests.Response = next(responses)
        response.url = request.url or ""
        response.request = request
        return response

    send.side_effect = respond
    result = CliRunner().invoke(cli, ["auth", *command])
    send.assert_called_once()
    assert result.exit_code == 1, result.output
    assert f"{error}: Found" in result.stderr
    assert previous_login.read_bytes() == before
    assert auth_config.cloud_config.config == yaml.safe_load(before)["cloud"]
