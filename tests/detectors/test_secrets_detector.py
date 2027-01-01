"""Tests for embedded secrets detection in ML models."""

import base64
import json
import pickle
import string

import pytest

from modelaudit.detectors.secrets import (
    BASIC_AUTH_HEADER_COLLECTION_CONTEXT_MAX_CHARS,
    BASIC_AUTH_TOKEN_MAX_LENGTH,
    SecretsDetector,
    detect_secrets_in_file,
)
from modelaudit.scanners.pickle_scanner import PickleScanner

_NANO_GENESIS = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"
_XRB_GENESIS = _NANO_GENESIS.replace("nano_", "xrb_")
_UUID_V4 = "8bf64a2c-4ac8-43e1-8a4b-8cf49df0850a"
_UUID_V1 = "550e8400-e29b-11d4-a716-446655440000"
_HF_TOKEN = "hf_" + "aB3dE6gH9k" * 3 + "Lm4N"
_PROJECT_KEY = "sk-proj-" + (string.ascii_letters + string.digits + "-_") * 2 + string.ascii_letters[:28]


def _assert_binary_credentials(data: bytes, *expected: str) -> None:
    findings = SecretsDetector().scan_bytes(data)
    assert sorted((f["position"], f["redacted_value"]) for f in findings if "secret_type" in f) == sorted(
        (data.index(value.encode()), value) for value in expected
    )


def _basic_auth_token(credentials: bytes) -> str:
    return base64.b64encode(credentials).decode("ascii")


def _basic_auth_findings(findings: list[dict[str, object]]) -> list[dict[str, object]]:
    return [finding for finding in findings if finding.get("secret_type") == "Basic Auth Credentials"]


def _padded_basic_auth_header_pairs(count: int = 20) -> str:
    return ", ".join(f'["X-Filler-{index}", "application/json"]' for index in range(count))


class TestSecretsDetector:
    """Test the SecretsDetector class."""

    @pytest.mark.parametrize(
        ("text", "secret_type", "secret_length", "prefix"),
        [
            ("password=" + "abCDef12345_" * 25000, "Hardcoded Password", 300000, "abCDef12345_"),
            ("Authorization: Basic" + " " * 300000 + "dXNlcjpwYXNz", "Basic Auth Credentials", 12, "Basic "),
        ],
        ids=["long-password", "padded-basic-auth"],
    )
    def test_raw_secret_preview_is_bounded(self, text: str, secret_type: str, secret_length: int, prefix: str) -> None:
        findings = SecretsDetector().scan_text(text)
        assert len(findings) == 1
        finding = findings[0]
        assert finding["secret_type"] == secret_type
        assert finding["length"] == secret_length
        assert len(finding["redacted_value"]) <= 180
        assert finding["redacted_value"].startswith(prefix)
        assert finding["redacted_value"].endswith("...")

    def test_default_detector_reuses_precompiled_patterns(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Default detector construction should not rebuild static regex banks."""

        def fail_compile(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("unexpected regex compilation")

        monkeypatch.setattr("modelaudit.detectors.secrets.re.compile", fail_compile)

        detector = SecretsDetector()

        assert detector.scan_text("normal model metadata") == []

    def test_detect_nano_address_requires_valid_checksum(self) -> None:
        detector = SecretsDetector()
        genesis = _NANO_GENESIS
        burn = "nano_" + "1" * 52 + "hifc8npp"
        for address in (genesis, _XRB_GENESIS, burn):
            [finding] = detector.scan_text(f"Donations (XNO): {address}", context=address)
            assert finding["secret_type"] == "Nano Address"
            assert finding["position"] == len("Donations (XNO): ")
            assert finding["context"] == f"{address} pos:{finding['position']}"

        for invalid in (genesis[:-1] + "4", genesis.replace("_3", "_5"), genesis.upper(), "x" + genesis, genesis + "x"):
            assert not detector.scan_text(invalid, context="token-model/README.md")

        assert not SecretsDetector({"whitelist": [genesis]}).scan_text(genesis)
        assert not SecretsDetector({"min_secret_length": 66}).scan_text(genesis)

    @pytest.mark.parametrize(
        "data",
        [
            b"S'\\n" + _NANO_GENESIS.encode() + b"\\\\x41'\n.",
            rb"V\\\u000a" + _NANO_GENESIS.encode() + b"\n.",
            pickle.dumps("\n" + _NANO_GENESIS, 0),
            pickle.dumps(["€" + _NANO_GENESIS], 0),
            *(pickle.dumps({"donate": _NANO_GENESIS.encode()}, protocol=p) for p in (3, 4, 5)),
            b"\xff" + _NANO_GENESIS.encode() + b"\xff",
            pickle.dumps(None, protocol=4) + b"Copyright".ljust(90) + _NANO_GENESIS.encode() + b"\n",
        ],
        ids=["quoted", "odd", "newline", "unicode", "protocol3", "protocol4", "protocol5", "non-utf8", "post-stop"],
    )
    def test_nano_bytes_have_exact_boundaries(self, data: bytes) -> None:
        [finding] = SecretsDetector().scan_bytes(data)
        assert finding["secret_type"] == "Nano Address"
        assert finding["position"] == data.index(_NANO_GENESIS.encode())
        assert finding["redacted_value"] == _NANO_GENESIS

    def test_nano_legacy_framing_skips_metadata_ownership(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def reject_ownership(*_args: object) -> None:
            raise AssertionError("Framing should not classify memoized values")

        monkeypatch.setattr("modelaudit.detectors._metadata._add_items", reject_ownership)
        data = pickle.dumps(({"docs": _NANO_GENESIS}, {"docs": _NANO_GENESIS}), protocol=1)
        [finding] = SecretsDetector().scan_bytes(data)
        assert finding["position"] == data.index(_NANO_GENESIS.encode())
        # A dictionary with a dangling key cannot prove literal boundaries.
        assert not SecretsDetector().scan_bytes(b"(UA" + _NANO_GENESIS.encode() + b"d.")

    def test_nano_payload_bytes_do_not_make_boundaries(self) -> None:
        # A and @ can be payload bytes even though they match the encoded address lengths.
        data = pickle.dumps(["A" + _NANO_GENESIS, "A" + _NANO_GENESIS + "Z", b"@" + _XRB_GENESIS.encode() + b"Z"])
        assert not SecretsDetector().scan_bytes(data)
        address = _NANO_GENESIS.encode()
        # The ASCII V in this truncated stream is a byte length, not UNICODE.
        assert not SecretsDetector().scan_bytes(b"\x80\x04CV" + (rb"\u000a" + address).ljust(86) + b"\n")
        for prefix in (rb"\u000a", rb"V\u0041", rb"V\\u000a", rb"V\u000g", rb"V\U00110000"):
            assert not SecretsDetector().scan_bytes(prefix + address + b"\n.")
        for suffix in (rb"\u0041", rb"\u005f"):
            assert not SecretsDetector().scan_bytes(rb"V\u000a" + address + suffix + b"\n.")
        for suffix in (rb"\x41", rb"\101"):
            assert not SecretsDetector().scan_bytes(b"S'" + address + suffix + b"'\n.")

    @pytest.mark.parametrize("protocol", [0, 1, 4])
    @pytest.mark.parametrize("padding", [0, 100_000])
    def test_nano_concatenated_pickles_across_opcode_budget(self, protocol: int, padding: int) -> None:
        address = _NANO_GENESIS
        data = pickle.dumps([0] * padding + [address, address.encode(), address[:-1] + "4"], protocol=protocol)
        data += pickle.dumps([_XRB_GENESIS], protocol=4)
        findings = SecretsDetector().scan_bytes(data)
        assert [(f["secret_type"], f["position"], f["redacted_value"]) for f in findings] == [
            ("Nano Address", data.index(address.encode()), address),
            ("Nano Address", data.rindex(address.encode()), address),
            ("Nano Address", data.index(b"xrb_"), _XRB_GENESIS),
        ]

    def test_detect_aws_keys(self):
        """Test detection of AWS access keys."""
        detector = SecretsDetector()

        # Test AWS access key
        text = "aws_access_key_id=AKIAIOSFODNN7EXAMPLE"
        findings = detector.scan_text(text)
        assert len(findings) > 0
        assert any("AWS" in f["secret_type"] for f in findings)

        # Test AWS secret key
        text = "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        findings = detector.scan_text(text)
        assert len(findings) > 0

    def test_detect_openai_keys(self):
        """Test detection of OpenAI API keys."""
        # Test OpenAI API key (48 chars after sk-)
        _assert_secret_type_detection(
            ("OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ12"), ("OpenAI")
        )

    @pytest.mark.parametrize(
        ("template", "token", "kind"),
        [
            ('{{"hf_token": "{}"}}', _HF_TOKEN, "Hugging Face Token"),
            ("HF_TOKEN={}", _HF_TOKEN, "Hugging Face Token"),
            ("login(token='{}')", _HF_TOKEN, "Hugging Face Token"),
            ("see {} for access", _HF_TOKEN, "Hugging Face Token"),
            ('{{"project_key": "{}"}}', _PROJECT_KEY, "OpenAI Project Key"),
            ("OPENAI_API_KEY={}", _PROJECT_KEY, "OpenAI Project Key"),
            ('client = OpenAI("{}")', _PROJECT_KEY, "OpenAI Project Key"),
        ],
    )
    def test_provider_credentials(self, template: str, token: str, kind: str) -> None:
        [finding] = SecretsDetector().scan_text(template.format(token))
        assert finding["secret_type"] == kind
        assert finding["length"] == len(token)
        assert finding["confidence"] >= 0.8

    @pytest.mark.parametrize(
        "text", [_HF_TOKEN[:-1], _HF_TOKEN + "5", "x" + _HF_TOKEN, "hf_hub_download_and_cache_the_model_files_locally"]
    )
    def test_hugging_face_token_shape_is_exact(self, text: str) -> None:
        assert not SecretsDetector().scan_text(text)

    def test_hugging_face_token_requires_a_known_end(self) -> None:
        text = "HF_TOKEN=" + _HF_TOKEN
        assert not SecretsDetector(complete_input=False).scan_text(text)
        assert not SecretsDetector(complete_input=False).scan_bytes(b"\xff" + _HF_TOKEN.encode())
        assert SecretsDetector().scan_text(text)[0]["secret_type"] == "Hugging Face Token"

    @pytest.mark.parametrize("protocol", range(6))
    def test_pickle_opcodes_cannot_extend_credentials(self, protocol: int) -> None:
        for token in (_HF_TOKEN, _PROJECT_KEY):
            _assert_binary_credentials(pickle.dumps({"credential": token}, protocol), token)
        _assert_binary_credentials(pickle.dumps({"hf_token": _HF_TOKEN, "format": "v1"}, protocol), _HF_TOKEN)
        for invalid in (_HF_TOKEN[:-1], _HF_TOKEN + "5"):
            _assert_binary_credentials(pickle.dumps({"credential": invalid}, protocol))

    def test_protocol_zero_escaped_separators_preserve_hf_offsets(self) -> None:
        _assert_binary_credentials(pickle.dumps("\n" + _HF_TOKEN, 0), _HF_TOKEN)
        _assert_binary_credentials(pickle.dumps(["\U0001f996" + _HF_TOKEN], 0), _HF_TOKEN)
        _assert_binary_credentials(pickle.dumps(r"\u000a" + _HF_TOKEN, 0))
        _assert_binary_credentials(rb"V\\\u000a" + _HF_TOKEN.encode() + b"\n.", _HF_TOKEN)
        _assert_binary_credentials(rb"V\\u000a" + _HF_TOKEN.encode() + b"\n.")
        _assert_binary_credentials(b"V\\u0041" + _HF_TOKEN.encode() + b"\n.")
        _assert_binary_credentials(b"V\\u000a" + _HF_TOKEN.encode() + b"\\u0041\n.")
        _assert_binary_credentials(b"V\\u005f" + _HF_TOKEN.encode() + b"\\u005f\n.", _HF_TOKEN)
        _assert_binary_credentials(b"S'\\n" + _HF_TOKEN.encode() + b"\\\\x41'\n.", _HF_TOKEN)
        _assert_binary_credentials(b"S'" + _HF_TOKEN.encode() + b"\\x41'\n.")
        _assert_binary_credentials(b'(lp0\nS"' + _HF_TOKEN.encode() + b'\\101"\na.')
        _assert_binary_credentials(b"\x80\x04CV" + (rb"\u000a" + _HF_TOKEN.encode()).ljust(86) + b"\n")

    def test_base64_window_cannot_join_or_truncate_hf_tokens(self) -> None:
        token = _HF_TOKEN.encode()
        complete = b"field_name=" + token
        for value, valid in (
            (complete, True),
            (pickle.dumps([" " + _HF_TOKEN], 2), True),
            (complete + b"\nnext", True),
            (complete + b"777", False),
            (b"bin=" + token[:20] + b"\xff" + token[20:] + b"; end!", False),
            (b"x" * 24 + token + b";recipient context", False),
        ):
            findings = SecretsDetector().scan_bytes(base64.b64encode(value))
            matches = [f["redacted_value"] for f in findings if f.get("secret_type") == "Hugging Face Token"]
            assert matches == ([_HF_TOKEN] if valid else [])

    def test_base64_window_checks_adjacent_lines(self) -> None:
        window = base64.b64encode(_HF_TOKEN.encode() + b"; end note!")
        # The last four letters of the heading also form a valid Base64 quantum.
        [finding] = SecretsDetector().scan_bytes(b" ## Current project credentials\n" + window)
        assert finding["redacted_value"] == _HF_TOKEN
        for prefix in (b"YWJj\n", b"YWJj\r\n  "):
            assert not SecretsDetector().scan_bytes(prefix.rjust(32, b"\n") + window)

        window = base64.b64encode(b"field_name=" + _HF_TOKEN.encode())
        for suffix in (b"WA", b"WA\n", b"\r\nWA==", b"\r\nWA\r\n", b"\n WA==", b"\r\n\tWA==  "):
            assert not SecretsDetector().scan_bytes(window + suffix)  # X extends the token
        assert SecretsDetector().scan_bytes(window + b"\nNext steps")[0]["redacted_value"] == _HF_TOKEN
        [finding] = SecretsDetector(complete_input=False).scan_bytes(window + b"Cg==")
        assert finding["redacted_value"] == _HF_TOKEN

    @pytest.mark.parametrize("protocol", [3, 4, 5])
    def test_binary_credentials_in_concatenated_pickles(self, protocol: int) -> None:
        token, key = _HF_TOKEN.encode(), _PROJECT_KEY.encode()
        data = pickle.dumps({"short": token[:-1]}, protocol) + pickle.dumps([token, key], protocol)
        _assert_binary_credentials(data, _HF_TOKEN, _PROJECT_KEY)

    @pytest.mark.parametrize("protocol", range(4))
    def test_credentials_after_large_pickle_prefix(self, protocol: int) -> None:
        data = pickle.dumps([0] * 100_000 + [_HF_TOKEN[:-1], _HF_TOKEN, _PROJECT_KEY], protocol)
        _assert_binary_credentials(data, _HF_TOKEN, _PROJECT_KEY)

    @pytest.mark.parametrize("header", [b"", *(pickle.dumps(None, p) for p in (2, 4, 5))])
    def test_plaintext_preserves_credentials(self, header: bytes) -> None:
        _assert_binary_credentials(header + b"0V" + _HF_TOKEN.encode() + b"\n.")
        # Interpreting "Co" as SHORT_BINBYTES would put a boundary inside the credential.
        for value in (_HF_TOKEN, "sk-proj-" + string.ascii_letters[:48]):
            _assert_binary_credentials(header + b"Copyright".ljust(90) + value.encode() + b"\n", value)

    def test_legacy_pickle_framing_skips_metadata_classification(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def reject_ownership(*_: object) -> None:
            pytest.fail("Literal framing must not classify memoized dictionary keys")

        monkeypatch.setattr("modelaudit.detectors._metadata._add_items", reject_ownership)
        data = pickle.dumps(({_HF_TOKEN: 1}, {_HF_TOKEN: 2}), protocol=1)
        _assert_binary_credentials(data, _HF_TOKEN)
        _assert_binary_credentials(b"(V" + _HF_TOKEN.encode() + b"\nd.")  # Missing dictionary value

    @pytest.mark.parametrize("protocol", [0, 1])
    def test_incomplete_legacy_pickle_keeps_literal_boundaries(self, protocol: int) -> None:
        data = pickle.dumps([_HF_TOKEN[:-1], _HF_TOKEN, _PROJECT_KEY, "x" * 4096], protocol)
        _assert_binary_credentials(data[:300], _HF_TOKEN, _PROJECT_KEY)

    @pytest.mark.parametrize("first", [0, 1, 2])
    @pytest.mark.parametrize("second", range(6))
    def test_pickle_stop_followed_by_another_pickle(self, first: int, second: int) -> None:
        data = pickle.dumps([_PROJECT_KEY], first) + pickle.dumps([_HF_TOKEN], second)
        _assert_binary_credentials(data, _PROJECT_KEY, _HF_TOKEN)

    @pytest.mark.parametrize("token", [_HF_TOKEN, _PROJECT_KEY])
    def test_binary_token_requires_contiguous_bytes(self, token: str) -> None:
        raw = token.encode()
        _assert_binary_credentials(raw[:10] + b"\xff" + raw[10:])
        [finding] = SecretsDetector().scan_bytes(b"\xff" + raw + b"\xff", context=token)
        assert finding["context"] == f"{token} pos:1"
        assert finding["redacted_value"] == token

    def test_openai_project_key_candidate_is_bounded(self) -> None:
        [finding] = SecretsDetector().scan_text("sk-proj-" + "A" * 32_000 + "1", "config")
        assert finding["secret_type"] == "OpenAI Project Key"
        assert finding["length"] == len("sk-proj-") + 256

    def test_detect_github_tokens(self):
        """Test detection of GitHub tokens."""
        # Test GitHub personal token
        _assert_secret_type_detection(("github_token=ghp_abcdefghijklmnopqrstuvwxyz0123456789"), ("GitHub"))

    def test_detect_jwt_tokens(self):
        """Test detection of JWT tokens."""
        # Test a non-example JWT-shaped token. The well-known JWT.io sample is
        # intentionally suppressed as documentation/test data.
        _assert_secret_type_detection(
            (
                "token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                "eyJzdWIiOiJ1c2VyMTIzIiwic2NvcGUiOiJhZG1pbiIsImlhdCI6MTcwMDAwMDAwMH0."
                "q1w2e3r4t5y6u7i8o9p0asdfghjklzxcvbnmQWERty"
            ),
            ("JWT"),
        )

    def test_known_example_jwt_is_suppressed_by_default(self) -> None:
        """The JWT.io example token should not produce warning-level noise."""
        detector = SecretsDetector()

        text = (
            "token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )

        findings = detector.scan_text(text)

        assert not any(finding["secret_type"] == "JWT Token" for finding in findings)

    def test_modified_jwt_with_comment_prefix_is_still_detected(self) -> None:
        """A changed JWT must still be detected even with a leading comment token."""
        detector = SecretsDetector()

        text = (
            "# token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJ1c2VyMTIzIiwic2NvcGUiOiJhZG1pbiIsImlhdCI6MTcwMDAwMDAwMH0."
            "q1w2e3r4t5y6u7i8o9p0asdfghjklzxcvbnmQWERty"
        )

        findings = detector.scan_text(text)

        assert any(finding["secret_type"] == "JWT Token" for finding in findings)

    @pytest.mark.parametrize(
        "context",
        [
            "audio_tokenizer/README.md",
            "tokenizer_config.json",
            "auth/README.md",
            "credential_notes.txt",
        ],
    )
    def test_basic_auth_ignores_prose_without_suppressing_other_secrets(self, context: str) -> None:
        detector = SecretsDetector()

        findings = detector.scan_text(
            "Provide the basic links for the model\naws_access_key_id=AKIAABCDEFGHIJKLMNOP\n",
            context=context,
        )

        assert _basic_auth_findings(findings) == []
        assert any(finding["secret_type"] == "AWS Access Key ID" for finding in findings)

    @pytest.mark.parametrize(
        "text",
        [
            "Basic links are available for this model.",
            "Basic authentication is documented here.",
            "The basic links section lists model files.",
            "Authorization notes mention Basic links without a header value.",
        ],
    )
    def test_basic_auth_ignores_benign_prose_controls(self, text: str) -> None:
        detector = SecretsDetector()

        findings = detector.scan_text(text, context="audio_tokenizer/README.md")

        assert _basic_auth_findings(findings) == []

    @pytest.mark.parametrize(
        ("text", "token"),
        [
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Authorization: Basic\n dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Authorization: Basic\n  dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Authorization: Basic \r\n dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Authorization: Basic\r\n\tdXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Authorization: Basic\r\n\t dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            (f"Authorization: Basic {_basic_auth_token(b'sentence:pass')}.", _basic_auth_token(b"sentence:pass")),
            (f'BASIC_AUTH="Basic {_basic_auth_token(b"basic-var:pass")}"', _basic_auth_token(b"basic-var:pass")),
            (f'auth_header = "Basic {_basic_auth_token(b"auth-header:pass")}"', _basic_auth_token(b"auth-header:pass")),
            (
                f"Authorization: Basic {_basic_auth_token(b'escaped-crlf:pass')}\\r\\n",
                _basic_auth_token(b"escaped-crlf:pass"),
            ),
            (
                ("x" * 1000) + f" Authorization: Basic {_basic_auth_token(b'long-line:pass')}",
                _basic_auth_token(b"long-line:pass"),
            ),
            (f"HTTP_AUTHORIZATION=Basic {_basic_auth_token(b'env-user:pass')}", _basic_auth_token(b"env-user:pass")),
            (
                f"HTTP_PROXY_AUTHORIZATION=Basic {_basic_auth_token(b'proxy-env:pass')}",
                _basic_auth_token(b"proxy-env:pass"),
            ),
            (
                f"HTTP_BASIC_AUTH=Basic {_basic_auth_token(b'http-basic:pass')}",
                _basic_auth_token(b"http-basic:pass"),
            ),
            (
                f"HTTP_AUTH_HEADER=Basic {_basic_auth_token(b'http-auth-header:pass')}",
                _basic_auth_token(b"http-auth-header:pass"),
            ),
            (
                f"HTTP_AUTHORIZATION_HEADER=Basic {_basic_auth_token(b'http-authorization-header:pass')}",
                _basic_auth_token(b"http-authorization-header:pass"),
            ),
            (
                f"HTTP_PROXY_AUTH_HEADER=Basic {_basic_auth_token(b'http-proxy-auth-header:pass')}",
                _basic_auth_token(b"http-proxy-auth-header:pass"),
            ),
            (
                f"proxy_authorization_header: Basic {_basic_auth_token(b'proxy-authorization-header:pass')}",
                _basic_auth_token(b"proxy-authorization-header:pass"),
            ),
            ("Proxy-Authorization:\tBasic\tQWxhZGRpbjpvcGVuIHNlc2FtZQ==", "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
            ("aUtHoRiZaTiOn: bAsIc dTpw", "dTpw"),
            ("GET / HTTP/1.1\r\nHost: example.test\r\nAuthorization: Basic YTo/Pz8/\r\n", "YTo/Pz8/"),
            ('{"Authorization": "Basic YTp+fn5+"}', "YTp+fn5+"),
            (f"Authorization: Basic {_basic_auth_token(b'api-token:')}", _basic_auth_token(b"api-token:")),
            (f"Authorization: Basic {_basic_auth_token(b':password')}", _basic_auth_token(b":password")),
            (f"Authorization:\n  Basic {_basic_auth_token(b'wrapped:pass')}", _basic_auth_token(b"wrapped:pass")),
            (
                f"Proxy-Authorization:\r\n\tBasic {_basic_auth_token(b'wrapped-proxy:pass')}",
                _basic_auth_token(b"wrapped-proxy:pass"),
            ),
            (f"Authorization:\n  - Basic {_basic_auth_token(b'listed:pass')}", _basic_auth_token(b"listed:pass")),
            (
                f'"Authorization": ["Basic {_basic_auth_token(b"json-list:pass")}"]',
                _basic_auth_token(b"json-list:pass"),
            ),
            (
                f'"Authorization": ["Bearer placeholder", "Basic {_basic_auth_token(b"json-list-second:pass")}"]',
                _basic_auth_token(b"json-list-second:pass"),
            ),
            (
                f'"Authorization": [\n  "Basic {_basic_auth_token(b"json-multiline:pass")}"\n]',
                _basic_auth_token(b"json-multiline:pass"),
            ),
            (
                f"Authorization:\n  - Bearer placeholder\n  - Basic {_basic_auth_token(b'yaml-list-second:pass')}\n",
                _basic_auth_token(b"yaml-list-second:pass"),
            ),
            (f"Authorization: >\n  Basic {_basic_auth_token(b'block:pass')}", _basic_auth_token(b"block:pass")),
            (f"Authorization: |-\n  Basic {_basic_auth_token(b'chomp:pass')}", _basic_auth_token(b"chomp:pass")),
            (
                f"Proxy-Authorization: >+\n  Basic {_basic_auth_token(b'folded:pass')}",
                _basic_auth_token(b"folded:pass"),
            ),
            (
                f"`Authorization: Basic {_basic_auth_token(b'markdown:pass')}`",
                _basic_auth_token(b"markdown:pass"),
            ),
            (
                f"<code>Authorization: Basic {_basic_auth_token(b'html:pass')}</code>",
                _basic_auth_token(b"html:pass"),
            ),
            (
                f"<Authorization>Basic {_basic_auth_token(b'xml-header:pass')}</Authorization>",
                _basic_auth_token(b"xml-header:pass"),
            ),
            (
                f"<Authorization>\n  Basic {_basic_auth_token(b'xml-header-multiline:pass')}\n</Authorization>",
                _basic_auth_token(b"xml-header-multiline:pass"),
            ),
            (
                f"<Proxy-Authorization>Basic {_basic_auth_token(b'xml-proxy:pass')}</Proxy-Authorization>",
                _basic_auth_token(b"xml-proxy:pass"),
            ),
            (
                f"<Proxy-Authorization>\n  Basic "
                f"{_basic_auth_token(b'xml-proxy-multiline:pass')}\n</Proxy-Authorization>",
                _basic_auth_token(b"xml-proxy-multiline:pass"),
            ),
            (
                f'headers["Authorization"] = "Basic {_basic_auth_token(b"bracket:pass")}"',
                _basic_auth_token(b"bracket:pass"),
            ),
            (
                f'http.Header{{"Authorization": []string{{"Basic {_basic_auth_token(b"go-header:pass")}"}}}}',
                _basic_auth_token(b"go-header:pass"),
            ),
            (
                f'headers["Authorization"] = f"Basic {_basic_auth_token(b"prefixed-fstring:pass")}"',
                _basic_auth_token(b"prefixed-fstring:pass"),
            ),
            (
                f"headers['Proxy-Authorization'] = b'Basic {_basic_auth_token(b'prefixed-bytes:pass')}'",
                _basic_auth_token(b"prefixed-bytes:pass"),
            ),
            (
                f"headers['Authorization'] = `Basic {_basic_auth_token(b'js-template-value:pass')}`",
                _basic_auth_token(b"js-template-value:pass"),
            ),
            (
                f"headers['Proxy-Authorization'] = 'Basic {_basic_auth_token(b'proxy-bracket:pass')}'",
                _basic_auth_token(b"proxy-bracket:pass"),
            ),
            (
                f'"Authorization" => "Basic {_basic_auth_token(b"hash-rocket:pass")}"',
                _basic_auth_token(b"hash-rocket:pass"),
            ),
            (
                f'AUTH_HEADER = f"Authorization: Basic {_basic_auth_token(b"py-fstring:pass")}"',
                _basic_auth_token(b"py-fstring:pass"),
            ),
            (
                f'AUTH_HEADER = b"Authorization: Basic {_basic_auth_token(b"py-bytes:pass")}"',
                _basic_auth_token(b"py-bytes:pass"),
            ),
            (
                f"AUTH_HEADER = r'Authorization: Basic {_basic_auth_token(b'py-raw:pass')}'",
                _basic_auth_token(b"py-raw:pass"),
            ),
            (
                f"const auth = `Authorization: Basic {_basic_auth_token(b'js-template:pass')}`;",
                _basic_auth_token(b"js-template:pass"),
            ),
            (
                f'ENV AUTH_HEADER="Authorization: Basic {_basic_auth_token(b"docker-env:pass")}"',
                _basic_auth_token(b"docker-env:pass"),
            ),
            (
                f'env:\n- name: AUTH_HEADER\n  value: "Authorization: Basic {_basic_auth_token(b"k8s-env:pass")}"',
                _basic_auth_token(b"k8s-env:pass"),
            ),
            (
                f"proxy_authorization: Basic {_basic_auth_token(b'raw-alias:pass')}",
                _basic_auth_token(b"raw-alias:pass"),
            ),
            (
                f"proxyAuthorization: Basic {_basic_auth_token(b'raw-camel:pass')}",
                _basic_auth_token(b"raw-camel:pass"),
            ),
            (
                f'"proxy_authorization": "Basic {_basic_auth_token(b"json-alias:pass")}"',
                _basic_auth_token(b"json-alias:pass"),
            ),
            (
                f'payload = {{\\"Authorization\\": \\"Basic {_basic_auth_token(b"escaped-json:pass")}\\"}}',
                _basic_auth_token(b"escaped-json:pass"),
            ),
            (
                f'headers[\\"Authorization\\"] = \\"Basic {_basic_auth_token(b"escaped-bracket:pass")}\\"',
                _basic_auth_token(b"escaped-bracket:pass"),
            ),
            (
                f'headers.set("Authorization", "Basic {_basic_auth_token(b"headers-set:pass")}")',
                _basic_auth_token(b"headers-set:pass"),
            ),
            (
                f'headers.set("Authorization", /* default */ "Basic {_basic_auth_token(b"headers-set-comment:pass")}")',
                _basic_auth_token(b"headers-set-comment:pass"),
            ),
            (
                f'headers.add("Authorization", "Basic {_basic_auth_token(b"headers-add:pass")}")',
                _basic_auth_token(b"headers-add:pass"),
            ),
            (
                f'request.headers.add("Authorization", "Basic {_basic_auth_token(b"request-headers-add:pass")}")',
                _basic_auth_token(b"request-headers-add:pass"),
            ),
            (
                f"request.setRequestHeader('Authorization', 'Basic {_basic_auth_token(b'set-request-header:pass')}')",
                _basic_auth_token(b"set-request-header:pass"),
            ),
            (
                f'request.setHeader("Authorization", "Basic {_basic_auth_token(b"set-header:pass")}")',
                _basic_auth_token(b"set-header:pass"),
            ),
            (
                f'headers.append("Proxy-Authorization", "Basic {_basic_auth_token(b"headers-append:pass")}")',
                _basic_auth_token(b"headers-append:pass"),
            ),
            (
                f'headers["Authorization"].append("Basic {_basic_auth_token(b"property-append:pass")}")',
                _basic_auth_token(b"property-append:pass"),
            ),
            (
                f'headers.put("Authorization", "Basic {_basic_auth_token(b"headers-put:pass")}")',
                _basic_auth_token(b"headers-put:pass"),
            ),
            (
                "connection.setRequestProperty("
                f'"Proxy-Authorization", "Basic {_basic_auth_token(b"request-property:pass")}")',
                _basic_auth_token(b"request-property:pass"),
            ),
            (
                f'proxy_set_header Authorization "Basic {_basic_auth_token(b"proxy-set-header:pass")}";',
                _basic_auth_token(b"proxy-set-header:pass"),
            ),
            (
                f'headers.set(\n  "Authorization",\n  "Basic {_basic_auth_token(b"headers-set-multiline:pass")}"\n)',
                _basic_auth_token(b"headers-set-multiline:pass"),
            ),
            (
                "request.setRequestHeader(\n"
                "  'Authorization',\n"
                f"  'Basic {_basic_auth_token(b'set-header-multiline:pass')}'\n"
                ")",
                _basic_auth_token(b"set-header-multiline:pass"),
            ),
            (
                "headers.append(\n"
                '  "Proxy-Authorization",\n'
                f'  "Basic {_basic_auth_token(b"append-multiline:pass")}"\n'
                ")",
                _basic_auth_token(b"append-multiline:pass"),
            ),
            (
                f'new Headers([\n  ["Authorization", "Basic {_basic_auth_token(b"headers-constructor:pass")}"]\n])',
                _basic_auth_token(b"headers-constructor:pass"),
            ),
            (
                'new Headers([["Accept", "application/json"], '
                f'["Authorization", "Basic {_basic_auth_token(b"headers-constructor-nonfirst:pass")}"]])',
                _basic_auth_token(b"headers-constructor-nonfirst:pass"),
            ),
            (
                'new Headers([["Accept", "application/json"], '
                f'["Proxy-Authorization", "Basic {_basic_auth_token(b"headers-constructor-proxy:pass")}"]])',
                _basic_auth_token(b"headers-constructor-proxy:pass"),
            ),
            (
                'fetch("/model", { headers: [["Authorization", "Basic '
                f'{_basic_auth_token(b"fetch-headers:pass")}"]] }})',
                _basic_auth_token(b"fetch-headers:pass"),
            ),
            (
                f'const init = {{ headers: [["Authorization", "Basic {_basic_auth_token(b"init-headers:pass")}"]] }}',
                _basic_auth_token(b"init-headers:pass"),
            ),
            (
                f'fetch("/model", {{ headers: [{{ name: "Authorization", value: "Basic '
                f'{_basic_auth_token(b"object-list:pass")}" }}] }})',
                _basic_auth_token(b"object-list:pass"),
            ),
            (
                f'fetch("/model", {{ headers: [{{ value: "Basic {_basic_auth_token(b"object-list-reordered:pass")}", '
                'name: "Authorization" }] })',
                _basic_auth_token(b"object-list-reordered:pass"),
            ),
            (
                "headers:\n"
                "  - name: Proxy-Authorization\n"
                f"    value: Basic {_basic_auth_token(b'yaml-object-list:pass')}\n",
                _basic_auth_token(b"yaml-object-list:pass"),
            ),
            (
                "headers:\n"
                f"  - value: Basic {_basic_auth_token(b'yaml-object-reordered:pass')}\n"
                "    name: Proxy-Authorization\n",
                _basic_auth_token(b"yaml-object-reordered:pass"),
            ),
            (
                f'{{"headers":[{{"headerName":"proxy_authorization_header","headerValue":"Basic '
                f'{_basic_auth_token(b"json-header-object:pass")}"}}]}}',
                _basic_auth_token(b"json-header-object:pass"),
            ),
            (
                f'{{"headers":[{{"headerValue":"Basic {_basic_auth_token(b"json-header-object-reordered:pass")}",'
                '"headerName":"proxy_authorization_header"}]}}',
                _basic_auth_token(b"json-header-object-reordered:pass"),
            ),
            (
                f'{{"headers":[{{"value":["Basic {_basic_auth_token(b"json-object-array-first:pass")}"],'
                '"name":"Authorization"}]}}',
                _basic_auth_token(b"json-object-array-first:pass"),
            ),
            (
                'headers: [{ value: ["Bearer placeholder", "Basic '
                f'{_basic_auth_token(b"js-object-array-second:pass")}"], name: "Proxy-Authorization" }}]',
                _basic_auth_token(b"js-object-array-second:pass"),
            ),
            (
                f'{{"headers":[{{"name":"Authorization","value":["Bearer placeholder","Basic '
                f'{_basic_auth_token(b"json-object-list-second:pass")}"]}}]}}',
                _basic_auth_token(b"json-object-list-second:pass"),
            ),
            (
                f'{{"headers":[{{"name":"Authorization","values":["Basic '
                f'{_basic_auth_token(b"json-object-values:pass")}"]}}]}}',
                _basic_auth_token(b"json-object-values:pass"),
            ),
            (
                f'{{"headers":[{{"name":"Authorization","headerValues":["Basic '
                f'{_basic_auth_token(b"json-object-header-values:pass")}"]}}]}}',
                _basic_auth_token(b"json-object-header-values:pass"),
            ),
            (
                "headers:\n"
                "  - name: Authorization\n"
                "    value:\n"
                "      - Bearer placeholder\n"
                f"      - Basic {_basic_auth_token(b'yaml-object-list-second:pass')}\n",
                _basic_auth_token(b"yaml-object-list-second:pass"),
            ),
            (
                "headers:\n"
                "  - name: Authorization\n"
                "    values:\n"
                f"      - Basic {_basic_auth_token(b'yaml-object-values:pass')}\n",
                _basic_auth_token(b"yaml-object-values:pass"),
            ),
            (
                "headers:\n"
                "  - name: Authorization\n"
                "    headerValues:\n"
                f"      - Basic {_basic_auth_token(b'yaml-object-header-values:pass')}\n",
                _basic_auth_token(b"yaml-object-header-values:pass"),
            ),
            (
                f"headers=[('Authorization', 'Basic {_basic_auth_token(b'assignment-tuple:pass')}')]",
                _basic_auth_token(b"assignment-tuple:pass"),
            ),
            (
                'fetch("/model", { headers: [["Accept", "application/json"], '
                f'["Proxy-Authorization", "Basic {_basic_auth_token(b"fetch-proxy-headers:pass")}"]] }})',
                _basic_auth_token(b"fetch-proxy-headers:pass"),
            ),
            (
                f"Authorization: Basic {_basic_auth_token(bytes.fromhex('ceb4cebfcebaceb9cebcceae3a70c3a47373'))}",
                _basic_auth_token(bytes.fromhex("ceb4cebfcebaceb9cebcceae3a70c3a47373")),
            ),
        ],
    )
    def test_basic_auth_valid_headers_are_detected(self, text: str, token: str) -> None:
        detector = SecretsDetector()

        findings = detector.scan_text(text, context="headers.txt")
        basic_findings = _basic_auth_findings(findings)

        assert basic_findings
        assert isinstance(basic_findings[0]["redacted_value"], str)
        assert token in basic_findings[0]["redacted_value"]
        serialized = json.dumps(basic_findings, sort_keys=True)
        assert token in serialized

    @pytest.mark.parametrize(
        ("text", "token", "opener"),
        [
            (
                "new Headers(["
                + _padded_basic_auth_header_pairs()
                + ', ["Authorization", "Basic '
                + _basic_auth_token(b"padded-headers-constructor:pass")
                + '"]])',
                _basic_auth_token(b"padded-headers-constructor:pass"),
                "new Headers([",
            ),
            (
                'fetch("/model", { headers: ['
                + _padded_basic_auth_header_pairs()
                + ', ["Authorization", "Basic '
                + _basic_auth_token(b"padded-fetch-headers:pass")
                + '"]] })',
                _basic_auth_token(b"padded-fetch-headers:pass"),
                "headers: [",
            ),
        ],
    )
    def test_basic_auth_padded_headers_tuple_arrays_are_detected(
        self,
        text: str,
        token: str,
        opener: str,
    ) -> None:
        detector = SecretsDetector()

        assert text.index("Basic ") - text.index(opener) > 256
        findings = detector.scan_text(text, context="headers.txt")

        _assert_basic_auth_findings(findings, token)

    def test_basic_auth_source_tuple_headers_container_is_detected(self) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"source-tuple-headers:pass")
        text = f'requests.get(url, headers=(("Authorization", "Basic {token}"),))'

        findings = detector.scan_text(text, context="client.py")

        _assert_basic_auth_findings(findings, token)

    @pytest.mark.parametrize("container_name", ["params", "metadata"])
    def test_basic_auth_source_tuple_non_headers_container_is_ignored(self, container_name: str) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"source-tuple-non-header:pass")
        text = f'requests.get(url, {container_name}=(("Authorization", "Basic {token}"),))'

        findings = detector.scan_text(text, context="client.py")

        assert _basic_auth_findings(findings) == []

    def test_basic_auth_many_yaml_header_value_list_entries_are_detected(self) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"many-yaml-list:pass")
        filler = "".join(f"  - Bearer placeholder-{index:03d}-padding-padding\n" for index in range(176))
        text = f"Authorization:\n{filler}  - Basic {token}\n"

        assert text.index("Basic ") - text.index("Authorization:") > BASIC_AUTH_HEADER_COLLECTION_CONTEXT_MAX_CHARS
        _assert_basic_auth_findings(detector.scan_text(text, context="headers.yaml"), token)

    def test_basic_auth_many_yaml_quoted_header_value_list_entries_are_detected(self) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"many-yaml-quoted-list:pass")
        filler = "".join(f"  - Bearer placeholder-{index:03d}-padding-padding\n" for index in range(176))
        text = f'"Authorization":\n{filler}  - Basic {token}\n'

        assert text.index("Basic ") - text.index('"Authorization":') > BASIC_AUTH_HEADER_COLLECTION_CONTEXT_MAX_CHARS
        _assert_basic_auth_findings(detector.scan_text(text, context="headers.yaml"), token)

    def test_basic_auth_many_yaml_header_object_value_list_entries_are_detected(self) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"many-yaml-object-list:pass")
        filler = "".join(f"      - Bearer placeholder-{index:03d}-padding-padding\n" for index in range(176))
        text = f"headers:\n  - name: Proxy-Authorization\n    value:\n{filler}      - Basic {token}\n"

        assert text.index("Basic ") - text.index("value:") > BASIC_AUTH_HEADER_COLLECTION_CONTEXT_MAX_CHARS
        _assert_basic_auth_findings(detector.scan_text(text, context="headers.yaml"), token)

    @pytest.mark.parametrize("value_key", ["value", "headerValue"])
    @pytest.mark.parametrize("header_name", ["Authorization", "Proxy-Authorization"])
    def test_basic_auth_many_yaml_header_object_list_item_value_key_entries_are_detected(
        self,
        value_key: str,
        header_name: str,
    ) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(f"many-yaml-list-item-{value_key}:pass".encode())
        filler = "".join(f"      - Bearer placeholder-{index:03d}-padding-padding\n" for index in range(128))
        text = f"headers:\n  - {value_key}:\n{filler}      - Basic {token}\n    name: {header_name}\n"

        assert text.index("Basic ") - text.index(f"- {value_key}:") > BASIC_AUTH_HEADER_COLLECTION_CONTEXT_MAX_CHARS
        findings = detector.scan_text(text, context="headers.yaml")

        _assert_basic_auth_findings(findings, token)

    def test_basic_auth_yaml_header_value_list_context_stops_at_next_key(self) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"next-key-list:pass")
        text = f"Authorization:\n  - Bearer placeholder\nmetadata:\n  - Basic {token}\n"

        findings = detector.scan_text(text, context="headers.yaml")

        assert _basic_auth_findings(findings) == []

    @pytest.mark.parametrize("header_name", ["Authorization", "Proxy-Authorization"])
    def test_basic_auth_yaml_header_value_list_detects_after_comment_only_lines(self, header_name: str) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"yaml-comment-gap:pass")
        text = f"{header_name}:\n  # generated header list\n  # primary credential\n  - Basic {token}\n"

        _assert_basic_auth_findings(detector.scan_text(text, context="headers.yaml"), token)

    @pytest.mark.parametrize(
        "body",
        [
            "\n  - Basic {token}\n",
            "  documented placeholder\n  - Basic {token}\n",
            "  - metadata:\n      # comment-only nested line\n      - Basic {token}\n",
        ],
    )
    def test_basic_auth_yaml_header_value_list_ignores_non_direct_gaps(self, body: str) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"yaml-nondirect-gap:pass")
        text = "Authorization:\n" + body.format(token=token)

        findings = detector.scan_text(text, context="headers.yaml")

        assert _basic_auth_findings(findings) == []

    @pytest.mark.parametrize("header_name", ["Authorization", "Proxy-Authorization"])
    def test_basic_auth_yaml_header_value_list_detects_after_mapping_sibling(self, header_name: str) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"direct-mapping-sibling:pass")
        text = f"{header_name}:\n  - metadata: placeholder\n  - Basic {token}\n"

        _assert_basic_auth_findings(detector.scan_text(text, context="headers.yaml"), token)

    @pytest.mark.parametrize("header_name", ["Authorization", "Proxy-Authorization"])
    def test_basic_auth_yaml_header_value_list_detects_after_block_mapping_sibling(self, header_name: str) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"direct-block-mapping-sibling:pass")
        text = f"{header_name}:\n  - metadata:\n      note: placeholder\n  - Basic {token}\n"

        _assert_basic_auth_findings(detector.scan_text(text, context="headers.yaml"), token)

    @pytest.mark.parametrize("header_name", ["Authorization", "Proxy-Authorization"])
    def test_basic_auth_yaml_header_value_list_ignores_nested_metadata(self, header_name: str) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"nested-direct-metadata-list:pass")
        text = f"{header_name}:\n  - metadata:\n      - Basic {token}\n"

        findings = detector.scan_text(text, context="headers.yaml")

        assert _basic_auth_findings(findings) == []

    def test_basic_auth_yaml_header_object_value_list_ignores_nested_metadata(self) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"nested-metadata-list:pass")
        text = f"headers:\n  - name: Authorization\n    metadata:\n      value:\n        - Basic {token}\n"

        findings = detector.scan_text(text, context="headers.yaml")

        assert _basic_auth_findings(findings) == []

    def test_basic_auth_yaml_header_object_value_list_ignores_reordered_nested_metadata(self) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"nested-metadata-after:pass")
        text = f"headers:\n  - metadata:\n      value:\n        - Basic {token}\n    name: Authorization\n"

        findings = detector.scan_text(text, context="headers.yaml")

        assert _basic_auth_findings(findings) == []

    @pytest.mark.parametrize("value_key", ["value", "headerValue"])
    def test_basic_auth_yaml_header_object_list_item_value_key_ignores_nested_metadata_name_before(
        self,
        value_key: str,
    ) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(f"nested-metadata-name-before-{value_key}:pass".encode())
        filler = "".join(f"          - Bearer placeholder-{index:03d}-padding-padding\n" for index in range(128))
        text = (
            f"headers:\n  - name: Authorization\n    metadata:\n      - {value_key}:\n"
            f"{filler}          - Basic {token}\n"
        )

        findings = detector.scan_text(text, context="headers.yaml")

        assert _basic_auth_findings(findings) == []

    @pytest.mark.parametrize("value_key", ["value", "headerValue"])
    def test_basic_auth_yaml_header_object_list_item_value_key_ignores_reordered_nested_metadata(
        self,
        value_key: str,
    ) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(f"nested-metadata-reordered-{value_key}:pass".encode())
        filler = "".join(f"          - Bearer placeholder-{index:03d}-padding-padding\n" for index in range(128))
        text = (
            f"headers:\n  - metadata:\n      - {value_key}:\n"
            f"{filler}          - Basic {token}\n    name: Authorization\n"
        )

        findings = detector.scan_text(text, context="headers.yaml")

        assert _basic_auth_findings(findings) == []

    @pytest.mark.parametrize(
        "text",
        [
            "Basic dXNlcjpwYXNz",
            "Authorization Basic dXNlcjpwYXNz",
            "Authorization: Basic not_base64",
            "Authorization: Basic bGlua3M=",
            "Authorization: Basic dXNlci1wYXNz",
            "Authorization: Basic dXNlcjpwYXNz====",
            "Authorization: Basic AAAAA",
            "Authorization: Basic dXNl cjpwYXNz",
            "Proxy-Authorization: Basic Og==",
            "X-Authorization: Basic dXNlcjpwYXNz",
            "Authorization: Basic dXNlcjpwYXNz-extra",
            "Authorization: Basic%20dXNlcjpwYXNz",
            "Authorization%3A%20Basic%20dXNlcjpwYXNz",
            "Authorization: \u0412asic dXNlcjpwYXNz",
            f"Authorization notes:\n  Basic {_basic_auth_token(b'wrapped:pass')}",
            f"Authorization: documented value\n  Basic {_basic_auth_token(b'wrapped:pass')}",
            f"Authorization notes:\n  - Basic {_basic_auth_token(b'listed:pass')}",
            f"Authorization:\n\n  Basic {_basic_auth_token(b'gap:pass')}",
            f"Authorization: Basic\r\nX-Trace: {_basic_auth_token(b'not-continuation:pass')}",
            "Authorization: Basic\n" + ("padding\n" * 300) + _basic_auth_token(b"far-away:pass"),
            f"<X-Trace>Basic {_basic_auth_token(b'xml-non-header:pass')}</X-Trace>",
            f"<X-Trace>\n  Basic {_basic_auth_token(b'xml-non-header-multiline:pass')}\n</X-Trace>",
            f"Authorization: Basic {'A' * (BASIC_AUTH_TOKEN_MAX_LENGTH + 1)}",
            "https://user:pass@example.test/model.bin",
            f"https://example.test/?header=Authorization%3A%20Basic%20{_basic_auth_token(b'percent:pass')}",
            f'("Authorization", "Basic {_basic_auth_token(b"tuple:pass")}")',
            f'[["Authorization", "Basic {_basic_auth_token(b"array:pass")}"]]',
            (
                'const pairs = [["Accept", "application/json"], '
                f'["Proxy-Authorization", "Basic {_basic_auth_token(b"array-proxy:pass")}"]]'
            ),
            (f'metadata: [{{ name: "Authorization", value: "Basic {_basic_auth_token(b"metadata-object:pass")}" }}]'),
            (
                "headers:\n"
                "  - name: Authorization\n"
                f"    description: Basic {_basic_auth_token(b'description-object:pass')}\n"
            ),
            (
                'headers: [{ name: "Authorization", description: "documented" }, '
                f'{{ name: "Accept", value: "Basic {_basic_auth_token(b"wrong-object:pass")}" }}]'
            ),
            (
                f'headers: [{{ value: "Basic {_basic_auth_token(b"wrong-object-reordered:pass")}" }}, '
                '{ name: "Authorization" }]'
            ),
            (
                "headers:\n"
                f"  - value: Basic {_basic_auth_token(b'wrong-yaml-object-reordered:pass')}\n"
                "  - name: Authorization\n"
            ),
            (
                f'headers: [{{ value: "Basic {_basic_auth_token(b"nested-metadata-name:pass")}", '
                'metadata: { name: "Authorization" } }]'
            ),
            (
                f'headers: [{{ value: ["Basic {_basic_auth_token(b"nested-metadata-array-name:pass")}"], '
                'metadata: { name: "Authorization" } }]'
            ),
            (
                f'headers: [{{ value: ["Basic {_basic_auth_token(b"next-object-array-name:pass")}"] }}, '
                '{ name: "Authorization" }]'
            ),
            (
                "headers:\n"
                f"  - value: Basic {_basic_auth_token(b'yaml-nested-metadata-name:pass')}\n"
                "    metadata:\n"
                "      name: Authorization\n"
            ),
            (f'Authorization: ["Bearer placeholder"]\nNotes: ["Basic {_basic_auth_token(b"closed-list:pass")}"]'),
            f'notes.append("Authorization notes", "Basic {_basic_auth_token(b"notes:pass")}")',
            f'cache.add("Authorization", "Basic {_basic_auth_token(b"cache-add:pass")}")',
            f'cache.set("Authorization", /* default */ "Basic {_basic_auth_token(b"cache-set-comment:pass")}")',
            f'data.set("Proxy-Authorization", /* default */ "Basic {_basic_auth_token(b"data-set-comment:pass")}")',
            f'cache["Authorization"].append("Basic {_basic_auth_token(b"cache-property-append:pass")}")',
            f'data["Proxy-Authorization"].append("Basic {_basic_auth_token(b"data-property-append:pass")}")',
            f'http.Header{{"X-Trace": []string{{"Basic {_basic_auth_token(b"go-non-header:pass")}"}}}}',
            f"\u0391uthorization: Basic {_basic_auth_token(b'confusable-alpha:pass')}",
            f"Authorizati\u043en: Basic {_basic_auth_token(b'confusable-o:pass')}",
            (
                f'{{"headers":[{{"values":["Basic {_basic_auth_token(b"json-values-metadata-name:pass")}"],'
                '"metadata":{"name":"Authorization"}}]}}'
            ),
            (
                f'{{"headers":[{{"headerValues":["Basic {_basic_auth_token(b"json-header-values-meta:pass")}"],'
                '"metadata":{"name":"Authorization"}}]}}'
            ),
            (
                f'{{"headers":[{{"values":["Basic {_basic_auth_token(b"json-values-next-name:pass")}"]}},'
                '{"name":"Authorization"}]}'
            ),
            (
                f'{{"headers":[{{"headerValues":["Basic {_basic_auth_token(b"json-header-values-next-name:pass")}"]}},'
                '{"name":"Authorization"}]}'
            ),
            (
                "headers:\n"
                "  - values:\n"
                f"      - Basic {_basic_auth_token(b'yaml-values-metadata-name:pass')}\n"
                "    metadata:\n"
                "      name: Authorization\n"
            ),
            (
                "headers:\n"
                "  - headerValues:\n"
                f"      - Basic {_basic_auth_token(b'yaml-header-values-metadata-name:pass')}\n"
                "    metadata:\n"
                "      name: Authorization\n"
            ),
            (
                "headers:\n"
                "  - values:\n"
                f"      - Basic {_basic_auth_token(b'yaml-values-next-name:pass')}\n"
                "  - name: Authorization\n"
            ),
            (
                "headers:\n"
                "  - headerValues:\n"
                f"      - Basic {_basic_auth_token(b'yaml-header-values-next-name:pass')}\n"
                "  - name: Authorization\n"
            ),
        ],
    )
    def test_basic_auth_malformed_or_unbounded_values_are_ignored(self, text: str) -> None:
        detector = SecretsDetector()

        findings = detector.scan_text(text, context="headers.txt")

        assert _basic_auth_findings(findings) == []

    @pytest.mark.parametrize("quote", ["'", '"', "`"])
    def test_basic_auth_ignores_quoted_delimiters_in_headers(self, quote: str) -> None:
        token = _basic_auth_token(b"delimiters:pass")
        quoted = f"{quote}escaped\\{quote}]}}){quote}"
        pair = f'["Authorization", "Basic {token}"]'
        value = f'value: "Basic {token}", note: {quoted}'
        detector = SecretsDetector()

        _assert_basic_auth_findings(detector.scan_text(f'Headers([["X", {quoted}], {pair}])'), token)
        _assert_basic_auth_findings(detector.scan_text(f'headers: [{{{value}, name: "Authorization"}}]'), token)
        assert not _basic_auth_findings(detector.scan_text(f'Headers([["X", {quoted}]]); {pair}'))
        assert not _basic_auth_findings(detector.scan_text(f'headers: [{{{value}}}, {{name: "Authorization"}}]'))

    def test_basic_auth_rejects_invalid_tokens_before_context_scan(self, monkeypatch: pytest.MonkeyPatch) -> None:
        detector = SecretsDetector()

        def fail_context_scan(*_args: object, **_kwargs: object) -> bool:
            raise AssertionError("invalid Basic token should not run header context checks")

        monkeypatch.setattr(
            SecretsDetector,
            "_basic_auth_match_has_header_context",
            staticmethod(fail_context_scan),
        )

        findings = detector.scan_text("Notes: Basic AAAAA", context="headers.txt")

        assert _basic_auth_findings(findings) == []

    @pytest.mark.parametrize(
        "token_phrase",
        [
            "Basic dXNlcjpwYXNz",
            "auth Basic dXNlcjpwYXNz",
            "headers Basic dXNlcjpwYXNz",
        ],
    )
    def test_basic_auth_contextless_dense_tokens_skip_broad_context_scans(
        self,
        monkeypatch: pytest.MonkeyPatch,
        token_phrase: str,
    ) -> None:
        detector = SecretsDetector()

        def fail_broad_context_scan(*_args: object, **_kwargs: object) -> bool:
            raise AssertionError("contextless Basic tokens should not run broad collection context checks")

        for helper_name in (
            "_basic_auth_match_has_yaml_list_header_context",
            "_basic_auth_prefix_has_header_value_array_context",
            "_basic_auth_prefix_has_headers_object_context",
        ):
            monkeypatch.setattr(SecretsDetector, helper_name, staticmethod(fail_broad_context_scan))

        findings = detector.scan_text(" ".join([token_phrase] * 1000), context="README.md")

        assert _basic_auth_findings(findings) == []

    @pytest.mark.parametrize(
        "header_name",
        [
            "Authorization",
            "HTTP_AUTHORIZATION",
            "BASIC_AUTH",
            "auth_header",
            "authorization_header",
            "proxy_authorization",
            "proxyAuthorization",
            "HTTP_PROXY_AUTHORIZATION",
        ],
    )
    def test_basic_auth_structured_header_values_are_detected(self, header_name: str) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"structured:s3cr3t")

        findings = detector.scan_dict({"headers": {header_name: f"Basic {token}"}})

        assert _basic_auth_findings(findings)

    @pytest.mark.parametrize(
        "data",
        [
            {"Authorization": b"Basic c3RydWN0dXJlZC1ieXRlczpzM2NyM3Q="},
            {"HTTP_AUTHORIZATION": b"Basic aHR0cC1zdHJ1Y3R1cmVkOnMzY3IzdA=="},
            {b"Authorization": b"Basic c3RydWN0dXJlZC1ieXRlLWtleTpzM2NyM3Q="},
            {b"HTTP_AUTHORIZATION": b"Basic aHR0cC1ieXRlLWtleTpzM2NyM3Q="},
            {"Authorization": ("Basic c3RydWN0dXJlZC10dXBsZTpzM2NyM3Q=",)},
            {"Authorization": {"value": "Basic c3RydWN0dXJlZC13cmFwcGVkOnMzY3IzdA=="}},
            {"headers": [{"name": "Authorization", "values": ["Basic cGx1cmFsLXZhbHVlczpzM2NyM3Q="]}]},
            {"headers": {"proxy_authorization": ["Basic c3RydWN0dXJlZC1saXN0OnMzY3IzdA=="]}},
        ],
    )
    def test_basic_auth_structured_non_scalar_header_values_are_detected(self, data: dict[str, object]) -> None:
        detector = SecretsDetector()

        findings = detector.scan_dict(data)

        assert _basic_auth_findings(findings)

    @pytest.mark.parametrize(
        ("name_key", "value_key", "header_name"),
        [
            ("name", "value", "Authorization"),
            ("header", "value", "Proxy-Authorization"),
            ("header_name", "header_value", "authorization"),
            ("headerName", "headerValue", "proxy_authorization_header"),
            ("key", "value", "HTTP_PROXY_AUTHORIZATION_HEADER"),
        ],
    )
    def test_basic_auth_structured_header_objects_are_detected(
        self,
        name_key: str,
        value_key: str,
        header_name: str,
    ) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"header-object:pass")

        findings = detector.scan_dict({"headers": [{name_key: header_name, value_key: f"Basic {token}"}]})

        _assert_basic_auth_findings(findings, token)

    @pytest.mark.parametrize(
        "data",
        [
            {"metadata": [{"name": "Authorization", "value": f"Basic {_basic_auth_token(b'object-leak:pass')}"}]},
            {"headers": [{"name": "Authorization", "description": f"Basic {_basic_auth_token(b'field-leak:pass')}"}]},
            {"headers": {"Authorization": {"description": f"Basic {_basic_auth_token(b'description-leak:pass')}"}}},
            {
                "headers": {
                    "Authorization": {
                        "metadata": {"description": f"Basic {_basic_auth_token(b'nested-description-leak:pass')}"}
                    }
                }
            },
            {
                "headers": [
                    {
                        "values": [f"Basic {_basic_auth_token(b'plural-values-metadata-name:pass')}"],
                        "metadata": {"name": "Authorization"},
                    }
                ]
            },
            {
                "headers": [
                    {
                        "headerValues": [f"Basic {_basic_auth_token(b'plural-header-values-metadata-name:pass')}"],
                        "metadata": {"name": "Authorization"},
                    }
                ]
            },
            {
                "headers": [
                    {"values": [f"Basic {_basic_auth_token(b'plural-values-next-name:pass')}"]},
                    {"name": "Authorization"},
                ]
            },
            {
                "headers": [
                    {"headerValues": [f"Basic {_basic_auth_token(b'plural-header-values-next-name:pass')}"]},
                    {"name": "Authorization"},
                ]
            },
        ],
    )
    def test_basic_auth_structured_header_object_context_does_not_leak(
        self,
        data: dict[str, object],
    ) -> None:
        detector = SecretsDetector()

        findings = detector.scan_dict(data)

        assert _basic_auth_findings(findings) == []

    @pytest.mark.parametrize(
        "data",
        [
            {"config": [["aws_access_key_id=AKIA1234567890ABCDEF"]]},
            {"config": [("aws_access_key_id=AKIA1234567890ABCDEF",)]},
        ],
    )
    def test_structured_nested_list_and_tuple_values_detect_ordinary_secrets(
        self,
        data: dict[str, object],
    ) -> None:
        detector = SecretsDetector()

        findings = detector.scan_dict(data)

        assert any(finding.get("secret_type") == "AWS Access Key" for finding in findings)

    @pytest.mark.parametrize(
        "data",
        [
            {"headers": [["Authorization", f"Basic {_basic_auth_token(b'pair-list:pass')}"]]},
            {"headers": [("Authorization", f"Basic {_basic_auth_token(b'pair-tuple:pass')}")]},
            {
                "headers": [
                    ("Accept", "application/json"),
                    ("Proxy-Authorization", f"Basic {_basic_auth_token(b'proxy-pair:pass')}"),
                ]
            },
        ],
    )
    def test_basic_auth_structured_headers_pair_arrays_are_detected(self, data: dict[str, object]) -> None:
        detector = SecretsDetector()

        findings = detector.scan_dict(data)

        basic_findings = _basic_auth_findings(findings)
        assert len(basic_findings) == 1
        assert isinstance(basic_findings[0]["redacted_value"], str)
        assert basic_findings[0]["redacted_value"] in str(data)

    @pytest.mark.parametrize(
        "data",
        [
            {"pairs": [["Authorization", f"Basic {_basic_auth_token(b'pair-list:pass')}"]]},
            {"pairs": [("Proxy-Authorization", f"Basic {_basic_auth_token(b'proxy-pair:pass')}")]},
            {"pairs": [[["Authorization", f"Basic {_basic_auth_token(b'nested-pair-list:pass')}"]]]},
            {"pairs": [((("Proxy-Authorization", f"Basic {_basic_auth_token(b'nested-pair-tuple:pass')}"),))]},
        ],
    )
    def test_basic_auth_structured_non_header_pair_arrays_do_not_gain_header_context(
        self,
        data: dict[str, object],
    ) -> None:
        detector = SecretsDetector()

        findings = detector.scan_dict(data)

        assert _basic_auth_findings(findings) == []

    def test_basic_auth_structured_long_bytes_header_value_is_detected(self) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"long-bytes:pass")
        value = b"Basic " + token.encode("ascii") + b" " + (b"x" * 9000)

        findings = detector.scan_dict({"Authorization": value})

        basic_findings = _basic_auth_findings(findings)
        assert basic_findings
        assert token in json.dumps(basic_findings, sort_keys=True)

    def test_basic_auth_structured_long_bytes_header_value_keeps_trailing_secret_coverage(self) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"long-bytes:pass")
        aws_key = "AKIA1234567890ABCDEF"
        value = b"Basic " + token.encode("ascii") + b" " + (b"x" * 9000) + f"\naws_key={aws_key}\n".encode()

        findings = detector.scan_dict({"Authorization": value})

        assert _basic_auth_findings(findings)
        assert any(finding.get("secret_type") == "AWS Access Key" for finding in findings)
        assert aws_key in json.dumps(findings, sort_keys=True)

    def test_basic_auth_structured_bytes_header_value_scans_adjacent_secret_once(self) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"bytes:pass")
        password = "super_secret_password_123"
        value = f"Basic {token} password={password}".encode("ascii")

        findings = detector.scan_dict({"Authorization": value})

        assert _basic_auth_findings(findings)
        password_findings = [finding for finding in findings if finding.get("secret_type") == "Hardcoded Password"]
        assert len(password_findings) == 1
        assert password in json.dumps(findings, sort_keys=True)

    def test_basic_auth_full_value_whitelist_still_suppresses_detection(self) -> None:
        token = _basic_auth_token(b"user:pass")
        detector = SecretsDetector(config={"whitelist": [f"Basic {token}"]})

        findings = detector.scan_text(f"Authorization: Basic {token}", context="headers.txt")

        assert _basic_auth_findings(findings) == []

    def test_basic_auth_token_value_whitelist_still_suppresses_detection(self) -> None:
        token = _basic_auth_token(b"user:pass")
        detector = SecretsDetector(config={"whitelist": [token]})

        findings = detector.scan_text(f"Authorization: Basic {token}", context="headers.txt")

        assert _basic_auth_findings(findings) == []

    @pytest.mark.parametrize("binary", [True, False])
    def test_basic_auth_short_token_keeps_header_evidence_in_weights(self, binary: bool) -> None:
        text = "Authorization: Basic YTo="
        findings = SecretsDetector().scan_text(text, context="model.weights", is_binary_source=binary)

        (finding,) = _basic_auth_findings(findings)
        assert (finding["position"], finding["length"]) == (text.index("YTo="), 4)
        assert finding["redacted_value"] == "Basic YTo="
        assert (finding["confidence"], finding["severity"]) == (0.8, "CRITICAL")

    def test_basic_auth_honors_min_secret_length_override(self) -> None:
        token = _basic_auth_token(b"user:pass")
        detector = SecretsDetector(config={"min_secret_length": 100})

        findings = detector.scan_text(f"Authorization: Basic {token}", context="headers.txt")

        assert _basic_auth_findings(findings) == []

    def test_basic_auth_custom_pattern_without_capture_group_reports_the_full_match(self) -> None:
        detector = SecretsDetector(
            config={"patterns": [(r"Basic +[A-Za-z]+", "Basic Auth Credentials")], "require_high_confidence": False}
        )
        (finding,) = detector.scan_text("Authorization: Basic prose", context="auth-config")
        assert finding["secret_type"] == "Basic Auth Credentials"
        assert (finding["position"], finding["length"]) == (len("Authorization: "), len("Basic prose"))

    def test_basic_auth_valid_token_without_header_key_is_ignored_in_structured_data(self) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"structured:s3cr3t")

        findings = detector.scan_dict({"audio_tokenizer": f"Basic {token}"})

        assert _basic_auth_findings(findings) == []

    def test_basic_auth_near_match_does_not_suppress_url_userinfo_credentials(self) -> None:
        detector = SecretsDetector()

        findings = detector.scan_text(
            "Basic links:\nmongodb+srv://username:password123@cluster.mongodb.net/database\n",
            context="README.md",
        )

        assert _basic_auth_findings(findings) == []
        assert any(finding["secret_type"] == "MongoDB Connection String" for finding in findings)

    def test_basic_auth_binary_polyglot_header_is_detected(self) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"polyglot:p@ssw0rd")

        findings = detector.scan_bytes(b"\x89PNG\r\nAuthorization: Basic " + token.encode("ascii") + b"\r\n\x00")

        assert _basic_auth_findings(findings)

    def test_basic_auth_binary_bare_token_is_ignored(self) -> None:
        detector = SecretsDetector()
        token = _basic_auth_token(b"polyglot:p@ssw0rd")

        findings = detector.scan_bytes(b"\x89PNG\r\nBasic " + token.encode("ascii") + b"\r\n\x00")

        assert _basic_auth_findings(findings) == []

    def test_detect_database_connections(self):
        """Test detection of database connection strings."""
        detector = SecretsDetector()

        # Test MongoDB connection with srv
        text = "mongodb+srv://username:password123@cluster.mongodb.net/database"
        findings = detector.scan_text(text)
        assert len(findings) > 0
        assert any("MongoDB" in f["secret_type"] for f in findings)

        # Test PostgreSQL connection
        text = "postgres://user:pass@localhost:5432/mydb"
        findings = detector.scan_text(text)
        assert len(findings) > 0
        assert any("PostgreSQL" in f["secret_type"] for f in findings)

    def test_detect_private_keys(self):
        """Test detection of private keys."""
        # Test RSA private key header
        _assert_secret_type_detection(("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA..."), ("Private Key"))

    @pytest.mark.parametrize("label", ["PRIVATE KEY", "ENCRYPTED PRIVATE KEY"])
    def test_detect_pkcs8_private_keys(self, label: str) -> None:
        (finding,) = SecretsDetector().scan_text(f"-----BEGIN {label}-----")
        assert finding["secret_type"] == "PKCS#8 Private Key"
        assert (finding["severity"], finding["position"]) == ("CRITICAL", 0)

    @pytest.mark.parametrize("label", ["PUBLIC KEY", "CERTIFICATE"])
    def test_public_pem_blocks_are_not_private_keys(self, label: str) -> None:
        assert SecretsDetector().scan_text(f"-----BEGIN {label}-----\nMCowBQYDK2VwAyEA\n-----END {label}-----\n") == []

    @pytest.mark.parametrize(("size", "positions"), [(1_048_575, [0]), (1_048_576, [])])
    def test_entropy_scan_size_limit_does_not_hide_explicit_credentials(self, size: int, positions: list[int]) -> None:
        encoded = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        sample = encoded + b"\npassword=super_secret_password_123\n"
        findings = SecretsDetector().scan_bytes(sample.ljust(size, b"\xff"))

        assert [f["position"] for f in findings if f["type"] == "high_entropy_region"] == positions
        assert any(f.get("secret_type") == "Hardcoded Password" and f["severity"] == "CRITICAL" for f in findings)

    def test_detect_password_in_text_backed_bytes(self) -> None:
        """Structured credentials inside bytes should not be dropped wholesale."""
        detector = SecretsDetector()

        findings = detector.scan_bytes(b"password=super_secret_password_123")

        assert any(finding["secret_type"] == "Hardcoded Password" for finding in findings)

    def test_default_high_entropy_threshold_is_reachable(self) -> None:
        """The default entropy threshold should surface encoded-looking byte regions."""
        detector = SecretsDetector()
        data = (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" * 2)[:64]

        findings = detector.scan_bytes(data)

        assert any(finding["type"] == "high_entropy_region" for finding in findings)

    def test_high_entropy_binary_noise_is_not_reported_as_encoded_secret(self) -> None:
        """Lossy decoding should not turn binary noise into an encoded-secret finding."""
        detector = SecretsDetector()
        data = bytes(range(128, 184)) + b"ABCDEFGH"

        findings = detector.scan_bytes(data)

        assert not [finding for finding in findings if finding["type"] == "high_entropy_region"]

    def test_no_false_positives_on_normal_text(self):
        """Test that normal text doesn't trigger false positives."""
        detector = SecretsDetector()

        # Normal model documentation text
        text = """
        This is a BERT model trained on the WikiText dataset.
        The model achieves 92% accuracy on the validation set.
        It uses a transformer architecture with 12 layers.
        """
        findings = detector.scan_text(text)
        assert len(findings) == 0

        # Test ML-specific terms that might match patterns
        ml_text = """
        layer_0_weight: 0.123456789
        embedding_1024: initialized
        checkpoint_5000: saved
        model_v1.2.3: loaded
        """
        findings = detector.scan_text(ml_text, context="model/weights")
        assert len(findings) == 0, "Should not flag ML terms as secrets"

    @pytest.mark.parametrize(
        "placeholder",
        [
            "YOUR_CLIENT_SECRET",
            "<CLIENT_SECRET>",
            "<CLIENT_SECRET_VALUE>",
            "${CLIENT_SECRET}",
            "${CLIENT_SECRET_VALUE}",
            "$CLIENT_SECRET_VALUE",
            "${AWS_SECRET_ACCESS_KEY}",
            "${OPENAI_API_KEY}",
            "process.env.OPENAI_API_KEY",
            "$env:AZURE_CLIENT_SECRET",
            "{{CLIENT_SECRET}}",
            "%CLIENT_SECRET%",
            "[CLIENT_SECRET]",
            "REPLACE_WITH_CLIENT_SECRET",
            "CLIENT_SECRET_HERE",
            "INSERT_CLIENT_SECRET_HERE",
            "process.env.CLIENT_SECRET",
            "$env:CLIENT_SECRET",
            "dummy_secret_value",
            "clientSecretValue",
            "clientsecretvalue",
            "examplepassword",
            "<clientSecretValue>",
            "xxxxxxxxxxxxxxxx",
        ],
    )
    def test_obvious_secret_placeholders_are_ignored(self, placeholder: str) -> None:
        detector = SecretsDetector()

        findings = detector.scan_text(f"client_secret = {placeholder}", context="README.md")

        assert findings == []

    def test_realistic_client_secret_is_not_treated_as_placeholder(self) -> None:
        detector = SecretsDetector()

        findings = detector.scan_text(
            "client_secret = Z9Y8X7W6V5U4T3S2R1Q0P9O8",
            context="README.md",
        )

        assert any(finding.get("secret_type") == "Client Secret" for finding in findings)

    @pytest.mark.parametrize(
        "secret",
        [
            "<Z9Y8X7W6V5U4T3S2R1Q0P9O8>",
            "<SECRETZ9Y8X7W6V5U4T3S2R1Q0>",
            "CLIENT_SECRET_ABCD1234EFGH5678",
            "TOKEN_9Z8Y7X6W5V4U3T2S1R0Q",
            "<SECRET_ABCD1234EFGH5678>",
            "${CLIENT_SECRET_Z9Y8X7W6V5U4T3S2R1Q0P9O8}",
            "${OPENAI_API_KEY_Z9Y8X7W6V5U4T3S2R1Q0P9O8}",
            "clientSecretAbcd1234Efgh5678",
        ],
    )
    def test_bracketed_realistic_client_secret_is_not_treated_as_placeholder(self, secret: str) -> None:
        detector = SecretsDetector()

        findings = detector.scan_text(
            f"client_secret = {secret}",
            context="README.md",
        )

        assert any(finding.get("secret_type") == "Client Secret" for finding in findings)

    def test_whitelist(self):
        """Test that whitelisted patterns are ignored."""
        config = {"whitelist": [r"test_key_\d+"]}
        detector = SecretsDetector(config)

        # This should be detected without whitelist
        text = "api_key=test_key_12345678901234567890123456"
        findings = detector.scan_text(text)
        # Should be whitelisted
        assert len(findings) == 0

    def test_scan_dict(self):
        """Test scanning dictionary structures."""
        detector = SecretsDetector()

        data = {
            "model_config": {
                "api_key": "sk-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ12",
                "database": "mongodb+srv://user:pass@host/db",
            },
            "weights": b"some binary data",
        }

        findings = detector.scan_dict(data)
        assert len(findings) >= 2
        assert any("OpenAI" in f["secret_type"] for f in findings)
        assert any("MongoDB" in f["secret_type"] for f in findings)

    def test_scan_dict_preserves_secret_keys_in_context(self) -> None:
        """Detector patterns must not rewrite raw local finding locations."""
        detector = SecretsDetector()
        raw_key = "sk-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ12"
        nested_password = "super_secret_password_123"

        findings = detector.scan_dict({raw_key: {"nested": f"password={nested_password}"}})

        assert any(finding["secret_type"] == "OpenAI API Key" for finding in findings)
        assert any(finding["secret_type"] == "Hardcoded Password" for finding in findings)
        serialized = json.dumps(findings, sort_keys=True)
        assert raw_key in serialized
        assert nested_password in serialized
        assert all(raw_key in finding["context"] for finding in findings)

    def test_scan_dict_preserves_secret_values_in_serialized_findings(self) -> None:
        """Detected secret values are retained in the legacy output field."""
        detector = SecretsDetector()
        raw_secret = "sk-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ12"

        findings = detector.scan_dict({"config": {"api_key": raw_secret}})

        assert any(finding["secret_type"] == "OpenAI API Key" for finding in findings)
        serialized = json.dumps(findings, sort_keys=True)
        assert raw_secret in serialized

    @pytest.mark.parametrize(
        "header",
        [
            "Authorization: Bearer {value}",
            "préface\r\nPROXY-AUTHORIZATION:\tBeArEr {value} \r\n",
            "HEADER='Authorization: Bearer {value}'",
            'curl -H "Authorization: Bearer {value}"',
        ],
    )
    def test_uuid_bearer_in_explicit_header(self, header: str) -> None:
        value = _UUID_V4
        text = header.format(value=value)
        [finding] = SecretsDetector().scan_text(text, "README.md")
        expected = text[text.lower().index("bearer") : text.index(value) + len(value)]
        assert finding["secret_type"] == "Bearer Token"
        assert finding["severity"] == "WARNING"
        assert text[finding["position"] : finding["position"] + finding["length"]] == expected
        assert finding["redacted_value"] == expected
        assert value not in finding["context"]

    @pytest.mark.parametrize(
        "header",
        [
            "model ID {value}",
            "Bearer {value}",
            "X-Authorization: Bearer {value}",
            "Authorization: Bearer\n{value}",
            "Authorization: Bearer {value}!longer",
            "Authorization: Bearer {value} trailing text",
            'Authorization: Bearer {value}"bad',
            "curl -H 'Authorization: Bearer {value}\"",
            "X-Description: 'Authorization: Bearer {value}'",
            "curl -h 'Authorization: Bearer {value}'",
            "curl -H 'Authorization: Bearer {value}'-suffix",
            """curl -H 'X-'"Authorization: Bearer {value}" """,
            "Authorization: Bearer <your-token>",
            f"Authorization: Bearer {_UUID_V1}",
        ],
    )
    def test_uuid_bearer_requires_complete_field_and_value(self, header: str) -> None:
        assert SecretsDetector().scan_text(header.format(value=_UUID_V4), "README.md") == []

    @pytest.mark.parametrize("offset", [6, 18, 29])
    def test_lossy_byte_decoding_does_not_invent_uuid_bearer_header(self, offset: int) -> None:
        text = f"Authorization: Bearer {_UUID_V4}".encode("ascii")
        binary = text[:offset] + b"\xff" + text[offset:]
        assert not any(f["secret_type"] == "Bearer Token" for f in SecretsDetector().scan_bytes(binary))

    def test_partial_uuid_bearer_only_loses_context_boost_at_boundary(self) -> None:
        detector = SecretsDetector({"require_high_confidence": False}, complete_input=False)
        ordinary = "abcde12345" * 3
        text = f"Bearer {ordinary}\r\nAuthorization: Bearer {_UUID_V4}"
        first, last = detector.scan_text(text, "auth/README.md")
        assert (first["secret_type"], first["severity"]) == ("Bearer Token", "WARNING")
        assert (last["secret_type"], last["severity"]) == ("Bearer Token", "INFO")
        assert last["redacted_value"] == f"Bearer {_UUID_V4}"
        assert "auth/README.md" in last["context"]

    @pytest.mark.parametrize("prefix", ["", "X-Other: "])
    def test_unframed_bearer_retains_path_confidence_at_boundary(self, prefix: str) -> None:
        detector = SecretsDetector(complete_input=False)
        findings = detector.scan_text(f"{prefix}Bearer {_UUID_V4}", "auth/README.md")
        assert {finding["secret_type"] for finding in findings} == {"Bearer Token", "UUID (potential secret)"}

    def test_uuid_bearer_respects_detector_settings(self) -> None:
        value = _UUID_V4
        header = f"Authorization: Bearer {value}"
        assert SecretsDetector({"whitelist": [f"^{value}$"]}).scan_text(header) == []
        assert SecretsDetector({"min_secret_length": len(value) + 1}).scan_text(header) == []

    def test_secret_context_does_not_change_uuid_false_positive_filtering(self) -> None:
        """Secret-bearing paths must not turn an ordinary UUID into a finding."""
        detector = SecretsDetector()
        raw_key = "sk-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ12"
        benign_uuid = "550e8400-e29b-41d4-a716-446655440000"

        findings = detector.scan_dict({raw_key: {"id": benign_uuid}})

        assert not any(finding["secret_type"] == "UUID (potential secret)" for finding in findings)
        serialized = json.dumps(findings, sort_keys=True)
        assert raw_key in serialized


class TestPickleScannerWithSecrets:
    """Test the PickleScanner with embedded secrets detection."""

    def test_pickle_with_embedded_secret(self, tmp_path):
        """Test that secrets are detected in pickle files."""
        # Create a pickle file with an embedded secret
        data = {
            "model_weights": [1.0, 2.0, 3.0],
            "config": {
                "api_key": "sk-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ12",
                "training_params": {"lr": 0.001},
            },
        }

        pickle_file = tmp_path / "model_with_secret.pkl"
        with open(pickle_file, "wb") as f:
            pickle.dump(data, f)

        # Scan the file
        scanner = PickleScanner({"check_secrets": True})
        result = scanner.scan(str(pickle_file))

        # Check that the secret was detected
        secret_checks = [c for c in result.checks if "Embedded Secrets" in c.name]
        assert any(c.status.value == "failed" for c in secret_checks), "Should detect embedded secret"

        # Check that OpenAI key specifically was found
        failed_checks = [c for c in secret_checks if c.status.value == "failed"]
        assert any("OpenAI" in str(c.details) for c in failed_checks)
        assert any(c.rule_code == "S701" for c in failed_checks), "API-key secret findings should map to S701"

    def test_pickle_without_secrets(self, tmp_path):
        """Test that clean pickle files pass secrets check."""
        # Create a clean pickle file
        data = {
            "model_weights": [1.0, 2.0, 3.0],
            "config": {
                "learning_rate": 0.001,
                "batch_size": 32,
            },
        }

        pickle_file = tmp_path / "clean_model.pkl"
        with open(pickle_file, "wb") as f:
            pickle.dump(data, f)

        # Scan the file
        scanner = PickleScanner({"check_secrets": True})
        result = scanner.scan(str(pickle_file))

        # Check that no secrets were detected
        secret_checks = [c for c in result.checks if "Embedded Secrets" in c.name]
        if secret_checks:
            # Should have a passing check
            assert any(c.status.value == "passed" for c in secret_checks), "Should pass secrets check"

    def test_secrets_check_disabled(self, tmp_path):
        """Test that secrets check can be disabled."""
        # Create a pickle file with a secret
        data = {"api_key": "sk-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ12"}

        pickle_file = tmp_path / "model_with_secret.pkl"
        with open(pickle_file, "wb") as f:
            pickle.dump(data, f)

        # Scan with secrets check disabled
        scanner = PickleScanner({"check_secrets": False})
        result = scanner.scan(str(pickle_file))

        # Should not have any secrets checks
        secret_checks = [c for c in result.checks if "Embedded Secrets" in c.name]
        assert len(secret_checks) == 0, "Secrets check should be disabled"

    def test_secret_detector_failure_does_not_report_clean_check(self, monkeypatch: pytest.MonkeyPatch) -> None:
        scanner = PickleScanner()
        result = scanner._create_result()

        def raise_detector_error(*_args: object, **_kwargs: object) -> list[dict[str, object]]:
            raise RuntimeError("simulated secret detector failure")

        monkeypatch.setattr(scanner, "collect_embedded_secret_findings", raise_detector_error)

        assert scanner.check_for_embedded_secrets(b"safe", result, "model.pkl") == 0
        assert not any(check.name == "Embedded Secrets Detection" for check in result.checks)


class TestDetectSecretsInFile:
    """Test the convenience function for file scanning."""

    def test_detect_secrets_in_file(self, tmp_path):
        """Test the detect_secrets_in_file convenience function."""
        # Create a test file with secrets
        test_file = tmp_path / "test_file.txt"
        test_file.write_text("aws_access_key_id=AKIAIOSFODNN7EXAMPLE\npassword=super_secret_password_123\n")

        findings = detect_secrets_in_file(str(test_file))
        assert len(findings) >= 1  # At least AWS key should be detected
        assert any("AWS" in str(f) for f in findings)
        # Password detection from binary source is now filtered to avoid false positives
        # in model weight files, so we don't check for password detection here

    def test_file_not_found(self):
        """Test handling of non-existent files."""
        findings = detect_secrets_in_file("/non/existent/file.txt")
        assert len(findings) == 1
        assert findings[0]["type"] == "error"
        assert "not found" in findings[0]["message"]

    def test_file_too_large(self, tmp_path):
        """Test handling of files that are too large."""
        # Create a dummy large file
        large_file = tmp_path / "large_file.bin"
        large_file.write_bytes(b"x" * 100)

        # Test with very small max_size
        findings = detect_secrets_in_file(str(large_file), max_size=50)
        assert len(findings) == 1
        assert findings[0]["type"] == "info"
        assert "too large" in findings[0]["message"]


def test_secret_finding_limit_is_explicit() -> None:
    detector = SecretsDetector({"max_findings": 2})

    findings = detector.scan_model_weights(b"AKIAABCDEFGHIJKLMNOP\n" * 10, "vocab.txt")

    reported = [finding for finding in findings if finding["type"] != "detector_finding_limit"]
    assert len(reported) == 2
    assert findings[-1]["type"] == "detector_finding_limit"
    assert findings[-1]["max_findings"] == 2
    assert findings[-1]["analysis_incomplete"] is True


def test_basic_auth_finding_limit_is_explicit() -> None:
    detector = SecretsDetector({"max_findings": 2})
    tokens = [_basic_auth_token(f"user{index}:pass{index}".encode()) for index in range(5)]

    findings = detector.scan_model_weights(
        "\n".join(f"Authorization: Basic {token}" for token in tokens),
        "headers.txt",
    )

    reported = _basic_auth_findings(findings)
    assert len(reported) == 2
    assert findings[-1]["type"] == "detector_finding_limit"
    assert findings[-1]["max_findings"] == 2
    assert findings[-1]["analysis_incomplete"] is True
    serialized = json.dumps(findings, sort_keys=True)
    assert all(token in serialized for token in tokens[:2])
    assert all(token not in serialized for token in tokens[2:])


def _assert_secret_type_detection(case_text: str, case_secret_type: str) -> None:
    detector = SecretsDetector()

    text = case_text
    findings = detector.scan_text(text)
    assert len(findings) > 0
    assert any(case_secret_type in f["secret_type"] for f in findings)


def _assert_basic_auth_findings(findings: list[dict[str, object]], token: str) -> None:
    basic_findings = _basic_auth_findings(findings)
    assert len(basic_findings) == 1
    assert isinstance(basic_findings[0]["redacted_value"], str)
    assert token in basic_findings[0]["redacted_value"]
    assert token in json.dumps(basic_findings, sort_keys=True)
