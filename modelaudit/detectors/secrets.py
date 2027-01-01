"""
Embedded Secrets Detection for ML Models
=========================================

Detects API keys, passwords, tokens, and other sensitive data embedded in model weights.
Part of ModelAudit's critical security validation suite.
"""

import base64
import binascii
import codecs
import hashlib
import logging
import math
import re
from contextlib import suppress
from typing import Any

from modelaudit.detectors._metadata import pickle_literal_spans
from modelaudit.utils.helpers.evidence import format_evidence_string

logger: logging.Logger = logging.getLogger(__name__)

BEARER_PATTERN = r"Bearer\s+[a-zA-Z0-9\-._~+/]+=*"
UUID_V4_PATTERN = r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"
UUID_BEARER_VALUE = re.compile(rf"Bearer[ \t]+({UUID_V4_PATTERN})", re.IGNORECASE | re.ASCII)
UUID_BEARER_AT_BOUNDARY = re.compile(UUID_BEARER_VALUE.pattern + r"""[ \t]*["']?\Z""", UUID_BEARER_VALUE.flags)
HTTP_LINE_START = r"(?:\A|(?<=[\r\n]))[ \t]*"
UUID_BEARER_HEADER_PREFIX = re.compile(
    rf"""(?:{HTTP_LINE_START}|(?:{HTTP_LINE_START}(?:(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*)?"""
    r"""|(?<!\S)(?:-H[ \t]+|--header(?:[ \t]+|=)))(?P<quote>["']))(?i:(?:proxy-)?authorization):[ \t]*\Z""",
    re.ASCII,
)
UUID_BEARER_VALUE_END = re.compile(r"""[ \t]*(?P<end>[\r\n]|\Z|["'](?=\s|\Z))""")
BASIC_AUTH_SECRET_TYPE = "Basic Auth Credentials"
BASIC_AUTH_TOKEN_MAX_LENGTH = 8192
BASIC_AUTH_CONFIDENCE = 0.8
BASIC_AUTH_TOKEN_TERMINATOR = r"(?=$|[\s\"'`,.;<\]\)}]|\\(?:[\"']|r|n))"
BASIC_AUTH_SCHEME_SEPARATOR = r"(?:[ \t]*(?:\r\n|\r|\n)[ \t]+|[ \t]+)"
BASIC_AUTH_PATTERN = (
    rf"\bBasic{BASIC_AUTH_SCHEME_SEPARATOR}"
    rf"([A-Za-z0-9+/]{{2,{BASIC_AUTH_TOKEN_MAX_LENGTH}}}={{0,2}}){BASIC_AUTH_TOKEN_TERMINATOR}"
)
BASIC_AUTH_HEADER_VALUE_CONTEXT_MAX_BYTES = BASIC_AUTH_TOKEN_MAX_LENGTH + 64
# Only these ASCII formats require byte-exact string boundaries in binary inputs.
_BINARY_LITERAL_PREFIXES: dict[str, tuple[bytes, ...]] = {}
BITCOIN_ADDRESS_PATTERN = r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b"
HUGGING_FACE_TOKEN_PATTERN = r"(?a-i:(?<![a-zA-Z0-9])hf_[a-zA-Z0-9]{34}(?![a-zA-Z0-9]))"
OPENAI_PROJECT_KEY_PATTERN = r"(?a:sk-proj-[a-zA-Z0-9_-]{48,256})"
_BINARY_LITERAL_PREFIXES[HUGGING_FACE_TOKEN_PATTERN] = (b"hf_",)
_BINARY_LITERAL_PREFIXES[OPENAI_PROJECT_KEY_PATTERN] = (b"sk-", b"Sk-", b"sK-", b"SK-")
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
NANO_ADDRESS_PATTERN = r"(?a-i:\b(?:nano|xrb)_[13][13-9a-km-uw-z]{59}\b)"
_NANO_TO_BASE32 = str.maketrans("13456789abcdefghijkmnopqrstuwxyz", "0123456789abcdefghijklmnopqrstuv")
_BINARY_LITERAL_PREFIXES[NANO_ADDRESS_PATTERN] = (b"nano_", b"xrb_")


def _is_mainnet_bitcoin_address(address: str) -> bool:
    """Validate the Base58Check payload of a candidate P2PKH or P2SH address."""
    value = 0
    for char in address:
        digit = BASE58_ALPHABET.find(char)
        if digit < 0:
            return False
        value = value * 58 + digit

    leading_zeros = len(address) - len(address.lstrip("1"))
    decoded = bytes(leading_zeros) + value.to_bytes((value.bit_length() + 7) // 8, "big")
    if len(decoded) != 25 or decoded[0] not in (0x00, 0x05):
        return False
    checksum = hashlib.sha256(hashlib.sha256(decoded[:-4]).digest()).digest()[:4]
    return decoded[-4:] == checksum


def _nano_checksum_matches(address: str) -> bool:
    # The pattern restricts the first base32 digit to 0 or 1, leaving 37 bytes after padding.
    payload = address.partition("_")[2].translate(_NANO_TO_BASE32)
    decoded = int(payload, 32).to_bytes(37, "big")
    return hashlib.blake2b(decoded[:32], digest_size=5).digest()[::-1] == decoded[32:]


# High-priority secret patterns with descriptions
SECRET_PATTERNS: list[tuple[str, str]] = [
    # API Keys
    (r"AIza[0-9A-Za-z\-_]{35}", "Google API Key"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key"),
    (r"sk-[a-zA-Z0-9]{48}", "OpenAI API Key"),
    # Project keys are longer than 48 characters and contain "-" and "_". The upper bound keeps a long
    # run of key characters from reaching the placeholder check, which is quadratic on such input.
    (OPENAI_PROJECT_KEY_PATTERN, "OpenAI Project Key"),
    (HUGGING_FACE_TOKEN_PATTERN, "Hugging Face Token"),
    (r"aws_access_key_id\s*=\s*['\"]?([A-Z0-9]{20})['\"]?", "AWS Access Key ID"),
    (r"aws_secret_access_key\s*=\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?", "AWS Secret Key"),
    (r"ghp_[a-zA-Z0-9]{36}", "GitHub Personal Token"),
    (r"ghs_[a-zA-Z0-9]{36}", "GitHub OAuth Token"),
    (r"github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}", "GitHub Fine-grained PAT"),
    (r"glpat-[a-zA-Z0-9\-_]{20}", "GitLab Personal Token"),
    (r"sq0atp-[0-9A-Za-z\-_]{22}", "Square Access Token"),
    (r"sq0csp-[0-9A-Za-z\-_]{43}", "Square Secret"),
    (r"stripe_live_[a-zA-Z0-9]{24}", "Stripe Live Key"),
    (r"sk_live_[a-zA-Z0-9]{24}", "Stripe Secret Key"),
    (r"rk_live_[a-zA-Z0-9]{24}", "Stripe Restricted Key"),
    # Cloud Provider Keys
    (r"AZURE_[A-Z_]+_KEY\s*=\s*['\"]?([a-zA-Z0-9+/]{40,}={0,2})['\"]?", "Azure Key"),
    (r"AZ[a-zA-Z0-9]{34}", "Azure Client Secret"),
    (r"gcp_api_key\s*=\s*['\"]?([a-zA-Z0-9\-_]{39})['\"]?", "GCP API Key"),
    (r"-----BEGIN RSA PRIVATE KEY-----", "RSA Private Key"),
    (r"-----BEGIN (?:ENCRYPTED )?PRIVATE KEY-----", "PKCS#8 Private Key"),
    (r"-----BEGIN OPENSSH PRIVATE KEY-----", "SSH Private Key"),
    (r"-----BEGIN EC PRIVATE KEY-----", "EC Private Key"),
    (r"-----BEGIN DSA PRIVATE KEY-----", "DSA Private Key"),
    (r"-----BEGIN PGP PRIVATE KEY BLOCK-----", "PGP Private Key"),
    # Database Connection Strings
    (r"mongodb\+srv://[^:]+:[^@]+@[^/\s]+", "MongoDB Connection String"),
    (r"postgres://[^:]+:[^@]+@[^/\s]+", "PostgreSQL Connection String"),
    (r"mysql://[^:]+:[^@]+@[^/\s]+", "MySQL Connection String"),
    (r"redis://[^:]+:[^@]+@[^/\s]+", "Redis Connection String"),
    (r"amqp://[^:]+:[^@]+@[^/\s]+", "RabbitMQ Connection String"),
    # Tokens and Secrets
    (r"eyJ[A-Za-z0-9-_=]+\.eyJ[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*", "JWT Token"),
    (BEARER_PATTERN, "Bearer Token"),
    (BASIC_AUTH_PATTERN, BASIC_AUTH_SECRET_TYPE),
    (UUID_V4_PATTERN, "UUID (potential secret)"),
    # Passwords and Auth
    (r"password\s*[:=]\s*['\"]?([^'\"\s]{8,})['\"]?", "Hardcoded Password"),
    (r"passwd\s*[:=]\s*['\"]?([^'\"\s]{8,})['\"]?", "Hardcoded Password"),
    (r"pwd\s*[:=]\s*['\"]?([^'\"\s]{8,})['\"]?", "Hardcoded Password"),
    (r"secret\s*[:=]\s*['\"]?([^'\"\s]{8,})['\"]?", "Hardcoded Secret"),
    (r"api[_-]?key\s*[:=]\s*['\"]?([^'\"\s]{16,})['\"]?", "API Key"),
    (r"auth[_-]?token\s*[:=]\s*['\"]?([^'\"\s]{16,})['\"]?", "Auth Token"),
    (r"client[_-]?secret\s*[:=]\s*['\"]?([^'\"\s]{16,})['\"]?", "Client Secret"),
    (r"OPENAI_API_KEY\s*=\s*['\"]?(sk-[a-zA-Z0-9]{48})['\"]?", "OpenAI API Key"),
    # Slack/Discord/Telegram
    (r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,32}", "Slack Token"),
    (r"slack://[a-zA-Z0-9_]{8,}/[a-zA-Z0-9_]{8,}/[a-zA-Z0-9]{24}", "Slack Webhook"),
    (r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}", "Slack Webhook URL"),
    (r"[0-9]{17,19}\.[a-zA-Z0-9_-]{6}\.[a-zA-Z0-9_-]{27}", "Discord Bot Token"),
    (r"[0-9]{9,10}:[a-zA-Z0-9_-]{35}", "Telegram Bot Token"),
    # Cryptocurrency - with word boundaries to avoid false matches
    (BITCOIN_ADDRESS_PATTERN, "Bitcoin Address"),
    (r"\b0x[a-fA-F0-9]{40}\b", "Ethereum Address"),
    (r"\b[LM][a-km-zA-HJ-NP-Z1-9]{26,33}\b", "Litecoin Address"),
    (NANO_ADDRESS_PATTERN, "Nano Address"),
    (r"seed\s+phrase[:=]\s*['\"]([a-z\s]{20,})['\"]", "Crypto Seed Phrase"),
    # Other Services
    (r"twilio_[a-zA-Z_]+\s*=\s*['\"]?([a-zA-Z0-9]{32})['\"]?", "Twilio Key"),
    (r"sendgrid_api_key\s*=\s*['\"]?(SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43})['\"]?", "SendGrid API Key"),
    (r"mailgun_api_key\s*=\s*['\"]?(key-[a-f0-9]{32})['\"]?", "Mailgun API Key"),
    (r"npm_[a-zA-Z0-9]{36}", "NPM Token"),
    (r"rg_[a-zA-Z0-9]{32}", "Rollbar Token"),
    (r"sq0atp-[0-9A-Za-z\-_]{22}", "Square OAuth Token"),
]
ML_FALSE_POSITIVE_PATTERNS = (
    r"^[a-f0-9]{32}$",  # MD5 hashes (common in model checksums)
    r"^[a-f0-9]{40}$",  # SHA1 hashes
    r"^[a-f0-9]{64}$",  # SHA256 hashes
    r"^model_[a-z0-9_]+$",  # Model layer names
    r"^layer_[0-9]+$",  # Layer identifiers
    r"^weight_[a-z0-9_]+$",  # Weight names
    r"^bias_[a-z0-9_]+$",  # Bias names
    r"^embedding_[0-9]+$",  # Embedding identifiers
    r"^checkpoint_[0-9]+$",  # Checkpoint names
    r"^[0-9]+\.[0-9]+\.[0-9]+$",  # Version numbers
    r"^v[0-9]+\.[0-9]+\.[0-9]+$",  # Version tags
)
_COMPILED_DEFAULT_PATTERNS = tuple((re.compile(pattern, re.IGNORECASE), desc) for pattern, desc in SECRET_PATTERNS)
_COMPILED_ML_FALSE_POSITIVES = tuple(re.compile(pattern, re.IGNORECASE) for pattern in ML_FALSE_POSITIVE_PATTERNS)

ML_CONTEXT_HINTS = (
    "weight",
    "bias",
    "layer",
    "embedding",
    "attention",
    "conv",
    "batch_norm",
    "dropout",
    "activation",
    "pooling",
    "dense",
    "lstm",
    "gru",
    "transformer",
    "encoder",
    "decoder",
)
COMMON_ML_WORDS = frozenset(
    {
        "training",
        "validation",
        "testing",
        "model",
        "checkpoint",
        "optimizer",
        "learning_rate",
        "batch_size",
        "epochs",
        "steps",
        "accuracy",
        "loss",
        "metric",
        "score",
        "performance",
    }
)
FALSE_POSITIVE_SECRET_CONTEXTS = ("key", "token", "secret", "password", "auth")
UUID_LIKE_PATTERN = re.compile(r"^[a-f0-9]{8}-?[a-f0-9]{4}-?[a-f0-9]{4}-?[a-f0-9]{4}-?[a-f0-9]{12}$")
ML_PARAMETER_VALUE_PATTERN = re.compile(r"^[\d\.\-e]+$")
PLACEHOLDER_SECRET_TERM_PATTERN = re.compile(
    r"(?:(?:^|[_-])(?:api|auth|client|credential|key|password|secret|token)(?=$|[_-])"
    r"|^(?:apikey|clientsecret|credentialkey|passwordvalue|secrettoken)$)",
    re.IGNORECASE,
)
PLACEHOLDER_IDENTIFIER_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
PLACEHOLDER_SECRET_TERMS = frozenset({"credential", "key", "password", "secret", "token"})
PLACEHOLDER_MARKER_TERMS = frozenset(
    {
        "changeme",
        "dummy",
        "example",
        "fake",
        "here",
        "insert",
        "placeholder",
        "redacted",
        "replace",
        "sample",
        "value",
        "your",
    }
)
PLACEHOLDER_COMPOUND_TERMS: dict[str, tuple[str, ...]] = {
    "apikey": ("api", "key"),
    "clientsecret": ("client", "secret"),
    "credentialkey": ("credential", "key"),
    "passwordvalue": ("password", "value"),
    "secrettoken": ("secret", "token"),
}
PLACEHOLDER_IDENTIFIER_TERMS = frozenset(
    {
        "access",
        "account",
        "anthropic",
        "api",
        "auth",
        "aws",
        "azure",
        "bearer",
        "bot",
        "changeme",
        "client",
        "cohere",
        "credential",
        "db",
        "discord",
        "dummy",
        "example",
        "fake",
        "gcp",
        "github",
        "gitlab",
        "google",
        "here",
        "hf",
        "huggingface",
        "id",
        "insert",
        "key",
        "mailgun",
        "me",
        "mongodb",
        "mysql",
        "name",
        "npm",
        "oauth",
        "openai",
        "password",
        "placeholder",
        "postgres",
        "private",
        "public",
        "rabbitmq",
        "redacted",
        "redis",
        "replace",
        "rollbar",
        "sample",
        "secret",
        "sendgrid",
        "service",
        "signing",
        "slack",
        "square",
        "stripe",
        "telegram",
        "token",
        "twilio",
        "value",
        "var",
        "variable",
        "webhook",
        "with",
        "your",
    }
)
PLACEHOLDER_IDENTIFIER_TERMS_BY_LENGTH = tuple(sorted(PLACEHOLDER_IDENTIFIER_TERMS, key=len, reverse=True))


def _split_lowercase_placeholder_compound(segment: str) -> tuple[str, ...]:
    if not segment.islower() or len(segment) > 128:
        return ()

    matches: dict[int, tuple[str, ...]] = {0: ()}
    for start in range(len(segment)):
        prefix = matches.get(start)
        if prefix is None:
            continue
        for term in PLACEHOLDER_IDENTIFIER_TERMS_BY_LENGTH:
            if segment.startswith(term, start):
                matches.setdefault(start + len(term), (*prefix, term))
    parts = matches.get(len(segment), ())
    return parts if len(parts) > 1 else ()


PLACEHOLDER_MARKER_PATTERN = re.compile(
    r"(?:^|[_-])(?:your|example|sample|placeholder|dummy|fake|changeme|replace(?:_me|_with)?|insert|redacted|here)"
    r"(?=$|[_-])",
    re.IGNORECASE,
)


def _is_obvious_placeholder_secret(text: str) -> bool:
    candidate = text.strip()
    if re.fullmatch(r"[x*]{8,}", candidate, re.IGNORECASE):
        return True

    wrappers = (("{{", "}}"), ("${", "}"), ("<", ">"), ("[", "]"), ("%", "%"))
    was_wrapped = False
    was_environment_reference = False
    for opening, closing in wrappers:
        if candidate.startswith(opening) and candidate.endswith(closing):
            candidate = candidate[len(opening) : -len(closing)]
            was_wrapped = True
            break

    for prefix in ("process.env.", "$env:", "$"):
        if candidate.casefold().startswith(prefix):
            candidate = candidate[len(prefix) :]
            was_environment_reference = True
            break

    if PLACEHOLDER_IDENTIFIER_PATTERN.fullmatch(candidate) is None:
        return False

    identifier_terms: set[str] = set()
    for segment in re.split(r"[_-]+", candidate):
        segment_terms = re.findall(r"[A-Z]+(?=[A-Z][a-z]|$)|[A-Z]?[a-z]+|[0-9]+", segment)
        compound_terms = PLACEHOLDER_COMPOUND_TERMS.get(segment.casefold()) or _split_lowercase_placeholder_compound(
            segment
        )
        if len(segment_terms) == 1 and compound_terms:
            identifier_terms.update(compound_terms)
        else:
            identifier_terms.update(term.casefold() for term in segment_terms)
    if not identifier_terms or not (
        PLACEHOLDER_SECRET_TERM_PATTERN.search(candidate) is not None or identifier_terms & PLACEHOLDER_SECRET_TERMS
    ):
        return False

    has_placeholder_grammar = identifier_terms <= PLACEHOLDER_IDENTIFIER_TERMS
    return has_placeholder_grammar and (
        PLACEHOLDER_MARKER_PATTERN.search(candidate) is not None
        or bool(identifier_terms & PLACEHOLDER_MARKER_TERMS)
        or was_wrapped
        or was_environment_reference
        or candidate.isupper()
    )


HIGH_CONFIDENCE_PATTERN_HINTS = (
    "AWS Access Key",
    "OpenAI API Key",
    "OpenAI Project Key",
    "Hugging Face Token",
    "GitHub Personal Token",
    "Private Key",
    "JWT Token",
    "Connection String",
    "Password",
    "Secret",
)
SECRET_CONTEXT_HINTS = ("key", "token", "secret", "password", "auth", "credential", "api")
TEST_INDICATORS = frozenset({"test", "example", "sample", "demo", "fake", "dummy", "placeholder"})
EXAMPLE_SECRETS = (
    "AKIAIOSFODNN7EXAMPLE",  # AWS example access key
    "bPxRfiCYEXAMPLEKEY",  # AWS example secret key
    # JWT.io example token (without signature part)
    ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"),
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",  # JWT.io example signature
)

BINARY_FALSE_POSITIVE_TYPES = frozenset(
    {
        "Hardcoded Password",
        "Bitcoin Address",
        "Ethereum Address",
        "Litecoin Address",
        "Azure Client Secret",
        "AWS Access Key",  # AKIA + 16 uppercase alphanums matches random bytes
        "Basic Auth Credentials",  # "Basic " + base64 matches binary data
        "Bearer Token",  # "Bearer " + alphanums matches binary data
        "UUID (potential secret)",  # Random bytes form valid UUID patterns
    }
)
FLOAT_LIKE_PATTERN = re.compile(r"[-+]?[0-9]*\.?[0-9]+([eE][-+]?[0-9]+)?")
BASIC_AUTH_ARGUMENT_GAP = r"(?:\s|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/)*"
BASIC_AUTH_HEADER_PREFIX_PATTERN = re.compile(
    r"(?:^|[^\w-])(?:"
    r"(?:http[-_]?)?(?:"
    r"proxy[-_]?authorization|proxyauthorization|authorization"
    r"|basic[-_]?auth|auth[-_]?header|authorization[-_]?header"
    r"|proxy[-_]?(?:auth|authorization)[-_]?header"
    r")"
    r")"
    r"\s*(?:\\?[\"'])?\s*(?:\\?\])?\s*(?:=>|[:=])\s*"
    r"(?:[rRuUbBfF]{0,3}\\?[\"'`]|\[\s*(?:[rRuUbBfF]{0,3}\\?[\"'`])?"
    r"|\(\s*(?:[rRuUbBfF]{0,3}\\?[\"'`])?"
    r"|(?:\[\]\s*)?[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*"
    r"\s*\{\s*(?:[rRuUbBfF]{0,3}\\?[\"'`])?)?\s*(?:[>|][+-]?\s*)?$",
    re.IGNORECASE,
)
BASIC_AUTH_SPLIT_HEADER_PREFIX_PATTERN = re.compile(
    r"(?:^|[^\w$])(?:"
    r"(?:[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*)*(?:setRequest(?:Header|Property)|setHeader)"
    r"|(?:[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*)*"
    r"(?:headers?|[A-Za-z_$][A-Za-z0-9_$]*Headers?)\s*\.\s*(?:set|append|put|add)"
    rf")\s*\(\s*\\?[\"']\s*(?:proxy-authorization|authorization)\s*\\?[\"']\s*,{BASIC_AUTH_ARGUMENT_GAP}"
    r"(?:[rRuUbBfF]{0,3}\\?[\"'`])?\s*$",
    re.IGNORECASE,
)
BASIC_AUTH_HEADER_PROPERTY_APPEND_PREFIX_PATTERN = re.compile(
    r"(?:^|[^\w$])(?:[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*)*"
    r"(?:headers?|[A-Za-z_$][A-Za-z0-9_$]*Headers?)"
    r"\s*\[\s*\\?[\"']\s*(?:proxy-authorization|authorization)\s*\\?[\"']\s*\]\s*"
    r"\.\s*append\s*\(\s*(?:[rRuUbBfF]{0,3}\\?[\"'`])?\s*$",
    re.IGNORECASE,
)
BASIC_AUTH_SERVER_HEADER_DIRECTIVE_PREFIX_PATTERN = re.compile(
    r"(?:^|[^\w$])proxy[-_]?set[-_]?header\s+(?:proxy-authorization|authorization)\s+"
    r"(?:[rRuUbBfF]{0,3}\\?[\"'`])?\s*$",
    re.IGNORECASE,
)
BASIC_AUTH_XML_HEADER_PREFIX_PATTERN = re.compile(
    r"<\s*(?:authorization|proxy-authorization)(?:\s+[^<>]*)?>\s*$",
    re.IGNORECASE,
)
# Match bounded header strings, including escapes and unfinished quotes.
# No extra Python generator frame when scanning deeply nested weights.
_HEADER_STRING = (
    r'"(?:[^"\\]|\\.)*+"?'
    r"|'(?:[^'\\]|\\.)*+'?"
    r"|`(?:[^`\\]|\\.)*+`?"
)
_HEADER_OBJECT_TOKENS = re.compile(_HEADER_STRING + r"""|[^"'`{},\r\n]++|.""", re.DOTALL)
_HEADER_DELIMITERS = re.compile(_HEADER_STRING + r"|[\[\]()]", re.DOTALL)
BASIC_AUTH_HEADERS_CONSTRUCTOR_START_PATTERN = re.compile(
    r"(?:^|[^\w$])(?:new\s+)?Headers\s*\(\s*\[",
    re.IGNORECASE,
)
BASIC_AUTH_HEADERS_CONSTRUCTOR_TUPLE_PREFIX_PATTERN = re.compile(
    r"[\[(]\s*\\?[\"']\s*"
    r"(?:proxy-authorization|authorization)\s*\\?[\"']\s*,\s*(?:[rRuUbBfF]{0,3}\\?[\"'`])?\s*$",
    re.IGNORECASE,
)
BASIC_AUTH_HEADERS_INIT_START_PATTERN = re.compile(
    r"(?:^|[^\w$])(?:\\?[\"']\s*)?headers\s*(?:\\?[\"'])?\s*[:=]\s*(?P<opener>[\[(])",
    re.IGNORECASE,
)
BASIC_AUTH_HEADERS_OBJECT_CONTEXT_START_PATTERN = re.compile(
    r"(?:^|[^\w$])(?:\\?[\"']\s*)?headers\s*(?:\\?[\"'])?\s*(?:=>|[:=])",
    re.IGNORECASE,
)
BASIC_AUTH_HEADER_OBJECT_VALUE_PREFIX_PATTERN = re.compile(
    r"(?:^|[^\w$])(?:\\?[\"']\s*)?(?:header[-_]?values?|values?)\s*(?:\\?[\"'])?\s*(?:=>|[:=])\s*"
    r"(?:[rRuUbBfF]{0,3}\\?[\"'`])?\s*$",
    re.IGNORECASE,
)
BASIC_AUTH_HEADER_VALUE_ARRAY_START_PATTERN = re.compile(
    r"(?:^|[^\w-])(?:\\?[\"']\s*)?"
    r"(?:http[-_]?)?(?:proxy[-_]?authorization|proxyauthorization|authorization|basic[-_]?auth"
    r"|auth[-_]?header|authorization[-_]?header|proxy[-_]?(?:auth|authorization)[-_]?header)"
    r"\s*(?:\\?[\"'])?\s*(?:=>|[:=])\s*\[",
    re.IGNORECASE,
)
BASIC_AUTH_HEADER_VALUE_YAML_KEY_PATTERN = re.compile(
    r"\s*"
    r"(?:\\?[\"']\s*)?"
    r"(?:proxy[-_]?authorization|proxyauthorization|authorization|basic[-_]?auth"
    r"|auth[-_]?header|authorization[-_]?header|proxy[-_]?(?:auth|authorization)[-_]?header)"
    r"\s*(?:\\?[\"'])?\s*:\s*",
    re.IGNORECASE,
)
BASIC_AUTH_HEADER_OBJECT_VALUE_ARRAY_START_PATTERN = re.compile(
    r"(?:^|[^\w$])(?:\\?[\"']\s*)?(?:header[-_]?values?|values?)\s*(?:\\?[\"'])?\s*(?:=>|[:=])\s*\[",
    re.IGNORECASE,
)
BASIC_AUTH_HEADER_OBJECT_VALUE_YAML_KEY_PATTERN = re.compile(
    r"\s*(?:header[-_]?values?|values?)\s*:\s*",
    re.IGNORECASE,
)
BASIC_AUTH_HEADER_OBJECT_NAME_FIELD_PATTERN = re.compile(
    r"(?:^|[^\w$])(?:\\?[\"']\s*)?(?:header[-_]?name|header|key|name)\s*(?:\\?[\"'])?\s*(?:=>|[:=])\s*"
    r"(?:[rRuUbBfF]{0,3}\\?[\"'`])?\s*(?P<name>[A-Za-z0-9_. -]{1,96})",
    re.IGNORECASE,
)
BASIC_AUTH_HEADER_OBJECT_ITEM_START_PATTERN = re.compile(r"[\r\n](?P<indent>[ \t]*)-\s*")
BASIC_AUTH_HEADER_CONTEXT_MAX_CHARS = 256
BASIC_AUTH_HEADER_COLLECTION_CONTEXT_MAX_CHARS = 4096
BASIC_AUTH_YAML_LIST_CONTEXT_MAX_CHARS = 64 * 1024
BASIC_AUTH_YAML_LIST_CONTEXT_MAX_LINES = 512
BASIC_AUTH_HEADER_NAMES = {
    "authorization": "Authorization",
    "proxyauthorization": "Proxy-Authorization",
    "basicauth": "Authorization",
    "authheader": "Authorization",
    "authorizationheader": "Authorization",
    "proxyauthheader": "Proxy-Authorization",
    "proxyauthorizationheader": "Proxy-Authorization",
}
BASIC_AUTH_HEADER_OBJECT_NAME_KEYS = frozenset({"header", "headername", "key", "name"})
BASIC_AUTH_HEADER_OBJECT_VALUE_KEYS = frozenset({"headervalue", "headervalues", "value", "values"})
BASIC_AUTH_STRING_PREFIX_CHARS = frozenset("rRuUbBfF")
BASIC_AUTH_QUOTE_CHARS = frozenset({'"', "'", "`"})
BASIC_AUTH_CONTINUATION_PREFIX_PATTERN = re.compile(r"^\s*(?:-\s*)?[\"']?$")
BASIC_AUTH_HEADER_VALUE_PATTERN = re.compile(rf"^\s*{BASIC_AUTH_PATTERN}", re.IGNORECASE)
BASIC_AUTH_VALUE_PREFIX_PATTERN = re.compile(r"^\s*Basic\s+", re.IGNORECASE)
BASIC_AUTH_VALUE_PREFIX_BYTES_PATTERN = re.compile(rb"^\s*Basic\s+", re.IGNORECASE)


def _normalize_basic_auth_header_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _canonical_basic_auth_header_name(value: str) -> str | None:
    normalized = _normalize_basic_auth_header_name(value)
    if normalized.startswith("http"):
        without_http_prefix = normalized[4:]
        if without_http_prefix in BASIC_AUTH_HEADER_NAMES:
            normalized = without_http_prefix
    return BASIC_AUTH_HEADER_NAMES.get(normalized)


def _normalize_basic_auth_structured_key(value: object) -> str | None:
    if isinstance(value, bytes):
        try:
            value = value.decode("ascii")
        except UnicodeDecodeError:
            return None
    return _normalize_basic_auth_header_name(str(value))


def _canonical_basic_auth_header_key(value: object) -> str | None:
    if isinstance(value, bytes):
        try:
            value = value.decode("ascii")
        except UnicodeDecodeError:
            return None
    return _canonical_basic_auth_header_name(str(value))


def _is_basic_auth_headers_container_key(value: object) -> bool:
    return _normalize_basic_auth_structured_key(value) == "headers"


def _is_basic_auth_header_object_name_key(value: object) -> bool:
    return _normalize_basic_auth_structured_key(value) in BASIC_AUTH_HEADER_OBJECT_NAME_KEYS


def _is_basic_auth_header_object_value_key(value: object) -> bool:
    return _normalize_basic_auth_structured_key(value) in BASIC_AUTH_HEADER_OBJECT_VALUE_KEYS


def _canonical_basic_auth_header_object_name_value(value: object) -> str | None:
    if not isinstance(value, str | bytes):
        return None
    return _canonical_basic_auth_header_key(value)


_PICKLE_STRING_ESCAPE = re.compile(rb"\\(?:x[0-9a-fA-F]{2}|[0-7]{1,3}|[abfnrtv\\])")
_PICKLE_UNICODE_ESCAPE = re.compile(rb"\\(?:\\|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})")


def _binary_literal_text(data: bytes) -> str:
    """Keep one character per byte and separate strings from adjacent opcodes."""
    framed: bytearray | None = None
    prefixes = tuple(p for values in _BINARY_LITERAL_PREFIXES.values() for p in values)
    for start, end, escaped in pickle_literal_spans(data, prefixes):
        if framed is None:
            framed = bytearray(data)
        if start:
            framed[start - 1] = ord(" ")
        if escaped:
            unicode_escape = data[end] == ord("\n")
            pattern = _PICKLE_UNICODE_ESCAPE if unicode_escape else _PICKLE_STRING_ESCAPE
            for escape in pattern.finditer(data, start, end):
                if escape[0] == b"\\\\":  # Consume pairs so only odd backslash runs introduce escapes.
                    continue
                code = int(escape[0][2:], 16) if unicode_escape else codecs.escape_decode(escape[0])[0][0]
                # Mark escaped word continuations without adding them to credential evidence.
                if code < 128 and chr(code).isalnum():
                    framed[escape.start()] = 0
                elif code == ord("_"):
                    framed[escape.start()] = 1
                    framed[escape.end() - 1] = code
                elif code <= 0x10FFFF:
                    framed[escape.end() - 1] = ord(" ")
        # Append a boundary when a complete literal ends exactly at the scan limit.
        framed[end : end + 1] = b" "
    return (framed if framed is not None else data).decode("latin-1")


class SecretsDetector:
    """Detects embedded secrets, API keys, and credentials in model data."""

    def __init__(self, config: dict[str, Any] | None = None, *, complete_input: bool = True):
        """Initialize the secrets detector with optional configuration.

        Args:
            config: Optional configuration dictionary with settings like:
                - min_entropy: Minimum entropy threshold for high-entropy detection (default: 4.5)
                - max_entropy: Maximum entropy threshold for flagging (default: 7.5)
                - patterns: Additional regex patterns to check
                - whitelist: Patterns to exclude from detection
                - min_secret_length: Minimum length for a string to be considered a secret (default: 8)
                - require_high_confidence: Only report high-confidence matches (default: True)
        """
        self.complete_input = complete_input
        self.config = config or {}
        self.min_entropy = self.config.get("min_entropy", 4.5)
        self.max_entropy = self.config.get("max_entropy", 7.5)
        self.min_secret_length = self.config.get("min_secret_length", 8)
        self.require_high_confidence = self.config.get("require_high_confidence", True)
        configured_max_findings = self.config.get("max_findings")
        self.max_findings = (
            configured_max_findings
            if isinstance(configured_max_findings, int)
            and not isinstance(configured_max_findings, bool)
            and configured_max_findings > 0
            else None
        )
        self._active_findings_count = 0
        self._findings_truncated = False
        self._scan_depth = 0

        # Combine default patterns with any custom patterns
        self.patterns = SECRET_PATTERNS.copy()
        if "patterns" in self.config:
            self.patterns.extend(self.config["patterns"])

        # Whitelist patterns that should be ignored
        self.whitelist = self.config.get("whitelist", [])

        # Common false positive patterns in ML models
        self.ml_false_positives = list(ML_FALSE_POSITIVE_PATTERNS)

        # Compiled regex patterns for efficiency
        self._compiled_patterns = (
            [(re.compile(pattern, re.IGNORECASE), desc) for pattern, desc in self.patterns]
            if "patterns" in self.config
            else _COMPILED_DEFAULT_PATTERNS
        )
        self._compiled_whitelist = [re.compile(pattern, re.IGNORECASE) for pattern in self.whitelist]
        self._compiled_ml_fps = _COMPILED_ML_FALSE_POSITIVES

    def _record_finding(self, findings: list[dict[str, Any]], finding: dict[str, Any]) -> bool:
        if self.max_findings is not None and self._active_findings_count >= self.max_findings:
            self._findings_truncated = True
            return False
        self._active_findings_count += 1
        findings.append(finding)
        return True

    def _finding_limit_marker(self, context: str) -> dict[str, Any]:
        return {
            "type": "detector_finding_limit",
            "detector": "secrets",
            "severity": "INFO",
            "message": "Embedded secret findings exceeded the configured reporting limit",
            "max_findings": self.max_findings,
            "analysis_incomplete": True,
            "context": context,
        }

    @staticmethod
    def calculate_shannon_entropy(data: bytes, window_size: int = 64) -> float:
        """Calculate Shannon entropy for a byte sequence.

        Shannon entropy measures the randomness in data. High entropy often indicates
        encrypted or encoded secrets.

        Args:
            data: Byte sequence to analyze
            window_size: Size of the sliding window for entropy calculation

        Returns:
            Float between 0 and 8 representing the entropy in bits
        """
        if len(data) < window_size:
            return 0.0

        # Count byte frequencies
        freq: dict[int, int] = {}
        for byte in data[:window_size]:
            freq[byte] = freq.get(byte, 0) + 1

        # Calculate entropy
        entropy = 0.0
        for count in freq.values():
            if count > 0:
                p = count / window_size
                entropy -= p * math.log2(p)

        return entropy

    def _is_whitelisted(self, text: str) -> bool:
        """Check if a detected secret should be whitelisted."""
        return any(whitelist_pattern.search(text) for whitelist_pattern in self._compiled_whitelist)

    def _is_likely_false_positive(self, text: str, context: str = "") -> bool:
        """Check if a detected secret is likely a false positive in ML context.

        This significantly reduces false positives by checking for common patterns
        in ML models that might match secret patterns but aren't actually secrets.
        """
        # Check against ML-specific false positive patterns
        for fp_pattern in self._compiled_ml_fps:
            if fp_pattern.match(text):
                return True

        context_lower = context.lower()
        if any(ml_ctx in context_lower for ml_ctx in ML_CONTEXT_HINTS):
            # In ML context, be more strict about what we consider a secret
            # Must have high entropy or match very specific patterns
            if len(text) < 20:  # Short strings in ML context are likely parameters
                return True

            # Check if it looks like a parameter value (all numbers, decimals, scientific notation)
            if ML_PARAMETER_VALUE_PATTERN.match(text):
                return True

        # Check if it's a common word or phrase (not a secret)
        text_lower = text.lower()
        if _is_obvious_placeholder_secret(text):
            return True
        if text_lower in COMMON_ML_WORDS:
            return True

        # If it's all lowercase or all uppercase letters (likely a constant/config)
        if text.isalpha() and (text.islower() or text.isupper()) and len(text) < 20:
            return True

        # Check for sequences that look like UUIDs but aren't secrets
        # (common in model versioning)
        # This is a UUID - only flag if it's not in a secret-like context
        match = UUID_LIKE_PATTERN.match(text_lower)
        return bool(match and not any(word in context_lower for word in FALSE_POSITIVE_SECRET_CONTEXTS))

    def _calculate_confidence(self, text: str, pattern_desc: str, context: str = "") -> float:
        """Calculate confidence score for a detected secret (0.0 to 1.0).

        Higher confidence means more likely to be a real secret.
        """
        confidence = 0.5  # Base confidence

        # Increase confidence for specific high-value patterns
        if any(pattern in pattern_desc for pattern in HIGH_CONFIDENCE_PATTERN_HINTS):
            confidence += 0.3

        # Increase confidence if in a secret-like context
        context_lower = context.lower()
        if any(ctx in context_lower for ctx in SECRET_CONTEXT_HINTS):
            confidence += 0.2

        # Heuristic handling of test/example indicators
        text_lower = text.lower()

        # Special case: Well-known example/test secrets
        # These are commonly used in documentation and testing
        if any(example in text for example in EXAMPLE_SECRETS):
            # The JWT.io sample appears in benign fixtures and documentation, so
            # suppress that one by default. Keep other canned examples at the
            # minimum warning threshold because they are useful test signals.
            confidence = 0.4 if pattern_desc == "JWT Token" else 0.6
        elif any(indicator in text_lower for indicator in TEST_INDICATORS):
            # Check if it's JUST a test indicator or part of real data
            # If the entire string is "test" or "example", it's definitely fake
            if text_lower in TEST_INDICATORS:
                confidence = 0.0  # Definitely not a secret
            else:
                # Partial match - might be real key with unfortunate naming
                confidence -= 0.2  # Reduce but don't eliminate

        # Increase confidence based on entropy (randomness)
        if len(text) >= 16:
            # Simple entropy check - high randomness increases confidence
            unique_chars = len(set(text))
            entropy_ratio = unique_chars / len(text)
            if entropy_ratio > 0.7:  # High entropy
                confidence += 0.1
            elif entropy_ratio < 0.3:  # Low entropy (like "aaaaaaaa")
                confidence -= 0.2

        # Decrease confidence for very short secrets
        if len(text) < self.min_secret_length:
            confidence -= 0.3

        return max(0.0, min(1.0, confidence))  # Clamp to [0, 1]

    @staticmethod
    def _uuid_bearer_header_prefix(text: str, start: int) -> re.Match[str] | None:
        return UUID_BEARER_HEADER_PREFIX.search(text, max(0, start - BASIC_AUTH_HEADER_CONTEXT_MAX_CHARS), start)

    @staticmethod
    def _uuid_bearer_in_header(text: str, match: re.Match[str], *, complete_input: bool) -> str | None:
        # Use the real header field and a complete value to distinguish a
        # credential from a model ID or an ordinary mention of the word Bearer.
        value = UUID_BEARER_VALUE.fullmatch(text, match.start(), match.end())
        if value is None:
            return None
        header = SecretsDetector._uuid_bearer_header_prefix(text, match.start())
        if header is None:
            return None
        ending = UUID_BEARER_VALUE_END.match(text, match.end())
        quote = header.group("quote")
        allowed_endings = {quote} if quote else {"", "\r", "\n"}
        if ending is None or ending.group("end") not in allowed_endings:
            return None
        if not complete_input and ending.end() == len(text) and ending.group("end") not in {"\r", "\n"}:
            return None
        return value.group(1)

    @staticmethod
    def _basic_auth_match_has_header_context(text: str, position: int, match_end: int | None = None) -> bool:
        search_start = max(0, position - BASIC_AUTH_HEADER_CONTEXT_MAX_CHARS)
        last_newline = max(text.rfind("\n", search_start, position), text.rfind("\r", search_start, position))
        line_start = search_start if last_newline == -1 else last_newline + 1

        line_prefix = text[line_start:position]
        if len(line_prefix) > BASIC_AUTH_HEADER_CONTEXT_MAX_CHARS:
            return False
        if BASIC_AUTH_HEADER_PREFIX_PATTERN.search(line_prefix) is not None:
            return True
        if BASIC_AUTH_SPLIT_HEADER_PREFIX_PATTERN.search(line_prefix) is not None:
            return True
        if BASIC_AUTH_HEADER_PROPERTY_APPEND_PREFIX_PATTERN.search(line_prefix) is not None:
            return True
        if BASIC_AUTH_SERVER_HEADER_DIRECTIVE_PREFIX_PATTERN.search(line_prefix) is not None:
            return True
        if BASIC_AUTH_XML_HEADER_PREFIX_PATTERN.search(line_prefix) is not None:
            return True
        bounded_prefix = text[search_start:position]
        if BASIC_AUTH_SPLIT_HEADER_PREFIX_PATTERN.search(bounded_prefix) is not None:
            return True
        if BASIC_AUTH_HEADER_PROPERTY_APPEND_PREFIX_PATTERN.search(bounded_prefix) is not None:
            return True
        collection_start = max(0, position - BASIC_AUTH_HEADER_COLLECTION_CONTEXT_MAX_CHARS)
        collection_prefix = text[collection_start:position]
        # Only widen the search if the key itself fits in the short window.
        pair = BASIC_AUTH_HEADERS_CONSTRUCTOR_TUPLE_PREFIX_PATTERN.search(bounded_prefix)
        if pair is not None:
            if SecretsDetector._in_headers_collection(bounded_prefix[: pair.start()]):
                return True
            if collection_start < search_start:
                pair = BASIC_AUTH_HEADERS_CONSTRUCTOR_TUPLE_PREFIX_PATTERN.search(collection_prefix)
                if pair is not None and SecretsDetector._in_headers_collection(collection_prefix[: pair.start()]):
                    return True
        collection_suffix = (
            text[match_end : min(len(text), match_end + BASIC_AUTH_HEADER_COLLECTION_CONTEXT_MAX_CHARS)]
            if match_end is not None
            else ""
        )
        if SecretsDetector._basic_auth_yaml_list_current_value_prefix(
            line_prefix
        ) and SecretsDetector._basic_auth_match_has_yaml_list_header_context(text, position):
            return True
        if SecretsDetector._basic_auth_prefix_may_have_header_value_array_context(
            collection_prefix,
            line_prefix,
        ) and SecretsDetector._basic_auth_prefix_has_header_value_array_context(collection_prefix):
            return True
        if SecretsDetector._basic_auth_prefix_may_have_headers_object_context(
            collection_prefix
        ) and SecretsDetector._basic_auth_prefix_has_headers_object_context(collection_prefix, collection_suffix):
            return True
        if BASIC_AUTH_CONTINUATION_PREFIX_PATTERN.fullmatch(line_prefix) is None:
            return False

        previous_end = line_start - 1
        if previous_end < 0:
            return False
        if text[previous_end] == "\n" and previous_end > 0 and text[previous_end - 1] == "\r":
            previous_end -= 1

        previous_search_start = max(0, previous_end - BASIC_AUTH_HEADER_CONTEXT_MAX_CHARS)
        previous_break = max(
            text.rfind("\n", previous_search_start, previous_end),
            text.rfind("\r", previous_search_start, previous_end),
        )
        previous_start = previous_search_start if previous_break == -1 else previous_break + 1

        previous_line = text[previous_start:previous_end]
        if len(previous_line) > BASIC_AUTH_HEADER_CONTEXT_MAX_CHARS:
            return False
        return (
            BASIC_AUTH_HEADER_PREFIX_PATTERN.search(previous_line) is not None
            or BASIC_AUTH_SPLIT_HEADER_PREFIX_PATTERN.search(previous_line) is not None
            or BASIC_AUTH_SERVER_HEADER_DIRECTIVE_PREFIX_PATTERN.search(previous_line) is not None
            or BASIC_AUTH_XML_HEADER_PREFIX_PATTERN.search(previous_line) is not None
        )

    @staticmethod
    def _basic_auth_match_has_yaml_list_header_context(text: str, position: int) -> bool:
        lines = SecretsDetector._basic_auth_yaml_list_context_lines(text, position)
        if not lines:
            return False
        if (
            SecretsDetector._basic_auth_yaml_list_context_key_line_index_from_lines(
                lines,
                BASIC_AUTH_HEADER_VALUE_YAML_KEY_PATTERN,
            )
            is not None
        ):
            return True
        return SecretsDetector._basic_auth_yaml_list_has_header_object_context(text, position, lines)

    @staticmethod
    def _basic_auth_yaml_list_context_lines(text: str, position: int) -> list[str]:
        context_start = max(0, position - BASIC_AUTH_YAML_LIST_CONTEXT_MAX_CHARS)
        lines = text[context_start:position].splitlines()
        return lines[-BASIC_AUTH_YAML_LIST_CONTEXT_MAX_LINES:]

    @staticmethod
    def _basic_auth_yaml_list_suffix_lines(text: str, position: int) -> list[str]:
        next_line_start = SecretsDetector._basic_auth_next_line_start(text, position)
        if next_line_start is None:
            return []
        context_end = min(len(text), next_line_start + BASIC_AUTH_YAML_LIST_CONTEXT_MAX_CHARS)
        return text[next_line_start:context_end].splitlines()[:BASIC_AUTH_YAML_LIST_CONTEXT_MAX_LINES]

    @staticmethod
    def _basic_auth_next_line_start(text: str, position: int) -> int | None:
        search_end = min(len(text), position + BASIC_AUTH_TOKEN_MAX_LENGTH + BASIC_AUTH_HEADER_CONTEXT_MAX_CHARS)
        newline_positions = [
            index
            for index in (text.find("\n", position, search_end), text.find("\r", position, search_end))
            if index != -1
        ]
        if not newline_positions:
            return None
        line_end = min(newline_positions)
        if text[line_end : line_end + 2] == "\r\n":
            return line_end + 2
        return line_end + 1

    @staticmethod
    def _basic_auth_yaml_list_has_header_object_context(text: str, position: int, lines: list[str]) -> bool:
        key_line_index = SecretsDetector._basic_auth_yaml_list_context_key_line_index_from_lines(
            lines,
            BASIC_AUTH_HEADER_OBJECT_VALUE_YAML_KEY_PATTERN,
            allow_list_item_value_key=True,
        )
        if key_line_index is None:
            return False

        key_indent = SecretsDetector._basic_auth_yaml_list_item_value_indent(
            lines[key_line_index],
        ) or SecretsDetector._basic_auth_line_indent(lines[key_line_index])
        item_start_index = SecretsDetector._basic_auth_yaml_header_object_item_start_line_index(lines, key_line_index)
        if item_start_index is None:
            return False

        direct_field_indent = SecretsDetector._basic_auth_yaml_header_object_direct_field_indent(
            lines,
            item_start_index,
        )
        if direct_field_indent is None or key_indent > direct_field_indent:
            return False
        if not SecretsDetector._basic_auth_yaml_header_object_has_headers_container(lines, item_start_index):
            return False

        direct_fields = SecretsDetector._basic_auth_yaml_header_object_direct_field_lines(
            lines,
            SecretsDetector._basic_auth_yaml_list_suffix_lines(text, position),
            item_start_index,
            direct_field_indent,
        )
        for field_line in direct_fields:
            match = BASIC_AUTH_HEADER_OBJECT_NAME_FIELD_PATTERN.match(field_line.strip())
            if match is not None and _canonical_basic_auth_header_key(match.group("name")) is not None:
                return True
        return False

    @staticmethod
    def _basic_auth_yaml_header_object_item_start_line_index(lines: list[str], key_line_index: int) -> int | None:
        if SecretsDetector._basic_auth_yaml_list_line_starts_item(lines[key_line_index]):
            return key_line_index

        key_indent = SecretsDetector._basic_auth_line_indent(lines[key_line_index])
        for line_index in range(key_line_index, -1, -1):
            line = lines[line_index]
            if not line.strip():
                continue
            line_indent = SecretsDetector._basic_auth_line_indent(line)
            if line_indent >= key_indent:
                continue
            if SecretsDetector._basic_auth_yaml_list_line_starts_item(line):
                return line_index
            return None
        return None

    @staticmethod
    def _basic_auth_yaml_header_object_direct_field_indent(lines: list[str], item_start_index: int) -> int | None:
        item_line = lines[item_start_index]
        item_indent = SecretsDetector._basic_auth_line_indent(item_line)
        direct_field_indent = SecretsDetector._basic_auth_yaml_list_item_value_indent(item_line)
        for line in lines[item_start_index + 1 :]:
            if not line.strip():
                continue
            line_indent = SecretsDetector._basic_auth_line_indent(line)
            if line_indent <= item_indent:
                break
            direct_field_indent = line_indent if direct_field_indent is None else min(direct_field_indent, line_indent)
        return direct_field_indent

    @staticmethod
    def _basic_auth_yaml_header_object_has_headers_container(lines: list[str], item_start_index: int) -> bool:
        item_indent = SecretsDetector._basic_auth_line_indent(lines[item_start_index])
        for line_index in range(item_start_index - 1, -1, -1):
            line = lines[line_index]
            if not line.strip():
                continue
            line_indent = SecretsDetector._basic_auth_line_indent(line)
            if line_indent >= item_indent:
                continue
            return SecretsDetector._basic_auth_yaml_line_is_headers_key(line)
        return False

    @staticmethod
    def _basic_auth_yaml_header_object_direct_field_lines(
        lines: list[str],
        suffix_lines: list[str],
        item_start_index: int,
        direct_field_indent: int,
    ) -> list[str]:
        item_line = lines[item_start_index]
        item_indent = SecretsDetector._basic_auth_line_indent(item_line)
        direct_fields: list[str] = []
        item_value = SecretsDetector._basic_auth_yaml_list_item_value_text(item_line)
        if item_value and SecretsDetector._basic_auth_yaml_list_item_value_indent(item_line) == direct_field_indent:
            direct_fields.append(item_value)

        for line in lines[item_start_index + 1 : -1]:
            if line.strip() and SecretsDetector._basic_auth_line_indent(line) == direct_field_indent:
                direct_fields.append(line.strip())

        for line in suffix_lines:
            if not line.strip():
                continue
            line_indent = SecretsDetector._basic_auth_line_indent(line)
            if line_indent <= item_indent and SecretsDetector._basic_auth_yaml_list_line_starts_item(line):
                break
            if line_indent < direct_field_indent:
                break
            if line_indent == direct_field_indent:
                direct_fields.append(line.strip())
        return direct_fields

    @staticmethod
    def _basic_auth_yaml_line_is_headers_key(line: str) -> bool:
        key, separator, value = line.strip().partition(":")
        if not separator or value.strip():
            return False
        key = key.strip().strip("\"'")
        return _normalize_basic_auth_structured_key(key) == "headers"

    @staticmethod
    def _basic_auth_yaml_list_line_starts_item(line: str) -> bool:
        stripped = line.lstrip(" \t")
        return stripped.startswith("-") and (len(stripped) == 1 or stripped[1].isspace())

    @staticmethod
    def _basic_auth_yaml_list_item_value_text(line: str) -> str:
        if not SecretsDetector._basic_auth_yaml_list_line_starts_item(line):
            return ""
        return line.lstrip(" \t")[1:].strip()

    @staticmethod
    def _basic_auth_yaml_list_item_value_indent(line: str) -> int | None:
        item_value = SecretsDetector._basic_auth_yaml_list_item_value_text(line)
        if not item_value:
            return None
        return line.index(item_value)

    @staticmethod
    def _basic_auth_prefix_has_headers_object_context(prefix: str, suffix: str = "") -> bool:
        headers_match: re.Match[str] | None = None
        for match in BASIC_AUTH_HEADERS_OBJECT_CONTEXT_START_PATTERN.finditer(prefix):
            headers_match = match
        if headers_match is None:
            return False

        headers_prefix = prefix[headers_match.end() :]
        item_start = headers_prefix.rfind("{")
        yaml_item_indent: int | None = None
        yaml_item_direct_field_indent: int | None = None
        item_matches = list(BASIC_AUTH_HEADER_OBJECT_ITEM_START_PATTERN.finditer(headers_prefix))
        if item_matches:
            direct_item_indent = min(len(match.group("indent")) for match in item_matches)
            yaml_item_start = -1
            for match in item_matches:
                if len(match.group("indent")) == direct_item_indent and match.end() > yaml_item_start:
                    yaml_item_start = match.end()
                    yaml_item_indent = len(match.group("indent"))
                    yaml_item_direct_field_indent = SecretsDetector._basic_auth_text_column_at(
                        headers_prefix,
                        match.end(),
                    )
            item_start = max(item_start, yaml_item_start)
        item_prefix = headers_prefix[item_start if item_start >= 0 else 0 :]
        item_suffix = SecretsDetector._basic_auth_header_object_item_suffix(item_prefix, suffix)
        item_text = item_prefix + item_suffix
        if yaml_item_indent is not None and yaml_item_direct_field_indent is not None and "{" not in item_prefix:
            direct_item_prefix = SecretsDetector._basic_auth_yaml_header_object_direct_field_text(
                item_prefix,
                yaml_item_indent,
                yaml_item_direct_field_indent,
            )
            direct_item_text = SecretsDetector._basic_auth_yaml_header_object_direct_field_text(
                item_text,
                yaml_item_indent,
                yaml_item_direct_field_indent,
            )
        else:
            direct_item_prefix = SecretsDetector._basic_auth_header_object_direct_field_text(item_prefix)
            direct_item_text = SecretsDetector._basic_auth_header_object_direct_field_text(item_text)

        if not (
            BASIC_AUTH_HEADER_OBJECT_VALUE_PREFIX_PATTERN.search(direct_item_prefix) is not None
            or SecretsDetector._basic_auth_prefix_has_header_object_value_array_context(direct_item_prefix)
            or SecretsDetector._basic_auth_prefix_has_header_object_value_yaml_list_context(item_prefix, item_text)
        ):
            return False

        for match in BASIC_AUTH_HEADER_OBJECT_NAME_FIELD_PATTERN.finditer(direct_item_text):
            if _canonical_basic_auth_header_key(match.group("name")) is not None:
                return True
        return False

    @staticmethod
    def _basic_auth_prefix_has_header_value_array_context(prefix: str) -> bool:
        if SecretsDetector._basic_auth_prefix_has_header_value_yaml_list_context(prefix):
            return True
        for match in BASIC_AUTH_HEADER_VALUE_ARRAY_START_PATTERN.finditer(prefix):
            if SecretsDetector._header_collection_open(prefix[match.end() :]):
                return True
        return False

    @staticmethod
    def _basic_auth_prefix_has_header_value_yaml_list_context(prefix: str) -> bool:
        return (
            SecretsDetector._basic_auth_yaml_list_context_key_line_index(
                prefix,
                BASIC_AUTH_HEADER_VALUE_YAML_KEY_PATTERN,
            )
            is not None
        )

    @staticmethod
    def _basic_auth_prefix_has_header_object_value_array_context(prefix: str) -> bool:
        for match in BASIC_AUTH_HEADER_OBJECT_VALUE_ARRAY_START_PATTERN.finditer(prefix):
            if SecretsDetector._header_collection_open(prefix[match.end() :]):
                return True
        return False

    @staticmethod
    def _basic_auth_prefix_has_header_object_value_yaml_list_context(item_prefix: str, item_text: str) -> bool:
        key_line_index = SecretsDetector._basic_auth_yaml_list_context_key_line_index(
            item_prefix,
            BASIC_AUTH_HEADER_OBJECT_VALUE_YAML_KEY_PATTERN,
        )
        if key_line_index is None:
            return False
        if key_line_index == 0:
            return True

        lines = item_prefix.splitlines()
        key_indent = SecretsDetector._basic_auth_line_indent(lines[key_line_index])
        return key_indent <= SecretsDetector._basic_auth_header_object_direct_field_indent(item_text)

    @staticmethod
    def _basic_auth_yaml_list_context_key_line_index(prefix: str, key_pattern: re.Pattern[str]) -> int | None:
        return SecretsDetector._basic_auth_yaml_list_context_key_line_index_from_lines(
            prefix.splitlines(),
            key_pattern,
        )

    @staticmethod
    def _basic_auth_yaml_list_context_key_line_index_from_lines(
        lines: list[str],
        key_pattern: re.Pattern[str],
        allow_list_item_value_key: bool = False,
    ) -> int | None:
        if not lines or not SecretsDetector._basic_auth_yaml_list_current_value_prefix(lines[-1]):
            return None

        current_item_indent = SecretsDetector._basic_auth_line_indent(lines[-1])
        for line_index in range(len(lines) - 2, -1, -1):
            line = lines[line_index]
            line_indent = SecretsDetector._basic_auth_line_indent(line)
            if line.strip().startswith("#"):
                continue
            if line_indent > current_item_indent:
                continue
            if key_pattern.fullmatch(line) is not None:
                return line_index
            if (
                allow_list_item_value_key
                and key_pattern.fullmatch(SecretsDetector._basic_auth_yaml_list_item_value_text(line)) is not None
            ):
                return line_index
            if line_indent != current_item_indent or not SecretsDetector._basic_auth_yaml_list_item_has_value(line):
                return None
        return None

    @staticmethod
    def _basic_auth_yaml_list_current_value_prefix(line: str) -> bool:
        stripped = line.strip()
        if not stripped.startswith("-"):
            return False

        value_prefix = stripped[1:].strip()
        if not value_prefix:
            return True

        prefix_length = 0
        while (
            prefix_length < len(value_prefix)
            and prefix_length < 3
            and value_prefix[prefix_length] in BASIC_AUTH_STRING_PREFIX_CHARS
        ):
            prefix_length += 1

        quote_prefix = value_prefix[prefix_length:]
        if quote_prefix.startswith("\\"):
            quote_prefix = quote_prefix[1:]
        return len(quote_prefix) == 1 and quote_prefix in BASIC_AUTH_QUOTE_CHARS

    @staticmethod
    def _basic_auth_yaml_list_item_has_value(line: str) -> bool:
        stripped = line.lstrip(" \t")
        return len(stripped) >= 2 and stripped[0] == "-" and stripped[1].isspace()

    @staticmethod
    def _basic_auth_line_indent(line: str) -> int:
        return len(line) - len(line.lstrip(" "))

    @staticmethod
    def _basic_auth_header_object_direct_field_indent(value: str) -> int:
        indents = [SecretsDetector._basic_auth_line_indent(line) for line in value.splitlines()[1:] if line.strip()]
        return min(indents) if indents else 0

    @staticmethod
    def _basic_auth_text_column_at(value: str, index: int) -> int:
        line_start = max(value.rfind("\n", 0, index), value.rfind("\r", 0, index)) + 1
        return index - line_start

    @staticmethod
    def _basic_auth_yaml_header_object_direct_field_text(
        value: str,
        item_indent: int,
        direct_field_indent: int,
    ) -> str:
        lines = value.splitlines(keepends=True)
        if len(lines) <= 1:
            return value

        direct_lines = [lines[0]]
        for line in lines[1:]:
            if not line.strip():
                direct_lines.append(line)
                continue

            line_indent = SecretsDetector._basic_auth_line_indent(line)
            if line_indent <= item_indent and SecretsDetector._basic_auth_yaml_list_line_starts_item(line):
                break
            if line_indent < direct_field_indent:
                break
            if line_indent == direct_field_indent:
                direct_lines.append(line)
        return "".join(direct_lines)

    @staticmethod
    def _basic_auth_header_object_direct_field_text(value: str) -> str:
        if "{" not in value:
            lines = value.splitlines(keepends=True)
            if len(lines) <= 1:
                return value
            indents = [len(line) - len(line.lstrip(" ")) for line in lines[1:] if line.strip()]
            direct_indent = min(indents) if indents else 0
            direct_lines = [lines[0]]
            for line in lines[1:]:
                if not line.strip() or len(line) - len(line.lstrip(" ")) <= direct_indent:
                    direct_lines.append(line)
            return "".join(direct_lines)

        direct: list[str] = []
        depth = 0
        for match in _HEADER_OBJECT_TOKENS.finditer(value):
            token = match[0]
            if token == "{":
                depth += 1
            if depth <= 1 or token in {",", "\n", "\r"}:
                direct.append(token)
            if token == "}":
                depth = max(0, depth - 1)
        return "".join(direct)

    @staticmethod
    def _basic_auth_header_object_item_suffix(item_prefix: str, suffix: str) -> str:
        if not suffix:
            return ""

        # Scan across the boundary so escaped quotes in the prefix carry over.
        depth = 0
        boundary = len(item_prefix)
        for match in _HEADER_OBJECT_TOKENS.finditer(item_prefix + suffix):
            if match.start() >= boundary and not depth:
                break
            if match[0] == "{":
                depth += 1
            elif match[0] == "}":
                depth = max(0, depth - 1)
                if match.start() >= boundary and not depth:
                    return suffix[: match.start() - boundary]
        if depth:
            return suffix
        item = BASIC_AUTH_HEADER_OBJECT_ITEM_START_PATTERN.search(suffix)
        return suffix[: item.start()] if item else suffix

    @staticmethod
    def _basic_auth_prefix_may_have_header_value_array_context(prefix: str, line_prefix: str) -> bool:
        return "[" in prefix or SecretsDetector._basic_auth_yaml_list_current_value_prefix(line_prefix)

    @staticmethod
    def _basic_auth_prefix_may_have_headers_object_context(prefix: str) -> bool:
        prefix_lower = prefix.lower()
        if "headers" not in prefix_lower or (":" not in prefix and "=" not in prefix):
            return False
        return (
            "{" in prefix
            or BASIC_AUTH_HEADER_OBJECT_ITEM_START_PATTERN.search(prefix) is not None
            or BASIC_AUTH_HEADER_OBJECT_VALUE_PREFIX_PATTERN.search(prefix) is not None
            or BASIC_AUTH_HEADER_OBJECT_VALUE_ARRAY_START_PATTERN.search(prefix) is not None
            or BASIC_AUTH_HEADER_OBJECT_VALUE_YAML_KEY_PATTERN.search(prefix) is not None
        )

    @staticmethod
    def _in_headers_collection(prefix: str) -> bool:
        for match in BASIC_AUTH_HEADERS_CONSTRUCTOR_START_PATTERN.finditer(prefix):
            if SecretsDetector._header_collection_open(prefix[match.end() :], "(["):
                return True
        for match in BASIC_AUTH_HEADERS_INIT_START_PATTERN.finditer(prefix):
            if SecretsDetector._header_collection_open(prefix[match.end() :], match.group("opener")):
                return True
        return False

    @staticmethod
    def _header_collection_open(value: str, openers: str = "[") -> bool:
        # Headers([...]) requires both delimiters to stay open. Assignment
        # syntax only requires the delimiter introducing the collection.
        depth = dict.fromkeys(openers, 1)
        closing = {"]": "[", ")": "("}
        # Stop at the first close. Repeated closed headers share a long suffix.
        for match in _HEADER_DELIMITERS.finditer(value):
            token = value[match.start()]
            if token in depth:
                depth[token] += 1
            elif token in closing and closing[token] in depth:
                opener = closing[token]
                depth[opener] -= 1
                if depth[opener] == 0:
                    return False
        return True

    @staticmethod
    def _basic_auth_token_decodes_to_credentials(token: str) -> bool:
        if not token or len(token) > BASIC_AUTH_TOKEN_MAX_LENGTH or len(token) % 4 == 1:
            return False
        padding_start = token.find("=")
        if padding_start != -1 and any(character != "=" for character in token[padding_start:]):
            return False

        padded_token = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            decoded = base64.b64decode(padded_token.encode("ascii"), validate=True)
        except (binascii.Error, UnicodeEncodeError, ValueError):
            return False

        username, separator, password = decoded.partition(b":")
        return bool(separator and (username or password))

    def _basic_auth_match_is_valid(self, text: str, match: re.Match[str], token: str) -> bool:
        return self._basic_auth_token_decodes_to_credentials(token) and self._basic_auth_match_has_header_context(
            text,
            match.start(),
            match.end(),
        )

    def _scan_basic_auth_header_text_value(
        self,
        value: str,
        header_name: str | None,
        context: str,
    ) -> list[dict[str, Any]]:
        if header_name is not None and BASIC_AUTH_VALUE_PREFIX_PATTERN.match(value):
            return self.scan_text(f"{header_name}: {value}", context, is_binary_source=False)
        return self.scan_text(value, context, is_binary_source=False)

    def _scan_basic_auth_header_bytes_value(
        self,
        value: bytes,
        header_name: str | None,
        context: str,
    ) -> list[dict[str, Any]]:
        if header_name is not None and BASIC_AUTH_VALUE_PREFIX_BYTES_PATTERN.match(value):
            value_text = value[:BASIC_AUTH_HEADER_VALUE_CONTEXT_MAX_BYTES].decode("ascii", errors="ignore")
            header_value_match = BASIC_AUTH_HEADER_VALUE_PATTERN.match(value_text)
            findings: list[dict[str, Any]] = []
            if header_value_match is not None:
                findings = self.scan_text(
                    f"{header_name}: {value_text[: header_value_match.end()]}",
                    context,
                    is_binary_source=False,
                )
                if self._findings_truncated:
                    return findings
            findings.extend(self.scan_bytes(value, context))
            return findings
        return self.scan_bytes(value, context)

    def _scan_basic_auth_structured_header_value(
        self,
        value: Any,
        header_name: str | None,
        context: str,
    ) -> list[dict[str, Any]]:
        if isinstance(value, str):
            return self._scan_basic_auth_header_text_value(value, header_name, context)
        if isinstance(value, bytes):
            return self._scan_basic_auth_header_bytes_value(value, header_name, context)
        if isinstance(value, dict):
            if header_name is None:
                return self.scan_dict(value, context)
            findings: list[dict[str, Any]] = []
            for key, item in value.items():
                if self._findings_truncated:
                    break
                key_context = f"{context}/{key}" if context else str(key)
                findings.extend(self.scan_text(str(key), f"{key_context}[key]"))
                value_header_name = header_name if _is_basic_auth_header_object_value_key(key) else None
                findings.extend(self._scan_basic_auth_structured_header_value(item, value_header_name, key_context))
            return findings
        if isinstance(value, list | tuple):
            list_findings: list[dict[str, Any]] = []
            for i, item in enumerate(value):
                if self._findings_truncated:
                    break
                list_findings.extend(
                    self._scan_basic_auth_structured_header_value(item, header_name, f"{context}[{i}]")
                )
            return list_findings
        return []

    def _scan_basic_auth_structured_header_object(
        self,
        data: dict[Any, Any],
        context: str,
    ) -> list[dict[str, Any]] | None:
        header_name = next(
            (
                candidate
                for key, value in data.items()
                if _is_basic_auth_header_object_name_key(key)
                for candidate in [_canonical_basic_auth_header_object_name_value(value)]
                if candidate is not None
            ),
            None,
        )
        if header_name is None:
            return None

        findings: list[dict[str, Any]] = []
        for key, value in data.items():
            if self._findings_truncated:
                break
            key_context = f"{context}/{key}" if context else str(key)
            findings.extend(self.scan_text(str(key), f"{key_context}[key]"))
            value_header_name = (
                header_name if _is_basic_auth_header_object_value_key(key) else _canonical_basic_auth_header_key(key)
            )
            findings.extend(self._scan_basic_auth_structured_header_value(value, value_header_name, key_context))
        return findings

    def scan_bytes(self, data: bytes, context: str = "") -> list[dict[str, Any]]:
        """Scan binary data for embedded secrets.

        Args:
            data: Binary data to scan
            context: Context string for better error reporting

        Returns:
            List of detected secrets with details
        """
        findings: list[dict[str, Any]] = []

        # First, try to detect secrets in decoded text
        try:
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                text = data.decode("utf-8", errors="ignore")
                # Dropping bytes can manufacture a field name or credential.
                text_findings = self.scan_text(text, context, is_binary_source=True, exact_text=False, raw_data=data)
            else:
                text_findings = self.scan_text(text, context, is_binary_source=True, raw_data=data)
            findings.extend(text_findings)
            if self._findings_truncated:
                return findings
        except Exception as e:
            logger.debug("Failed to decode binary data as UTF-8 for secrets scanning: %s", e)

        # Check for high-entropy regions that might be encrypted/encoded secrets
        # Only check if data is not too large (to avoid flagging compressed model weights)
        if len(data) < 1024 * 1024:  # Only for files < 1MB
            window_size = 64
            stride = 32  # Sliding window stride
            high_entropy_threshold = min(self.max_entropy, math.log2(window_size) - 0.25)

            for i in range(0, min(len(data) - window_size, 10000) + 1, stride):  # Check first 10KB max
                window = data[i : i + window_size]
                entropy = self.calculate_shannon_entropy(window, window_size)

                if entropy > high_entropy_threshold:
                    # Very high entropy - check if it's actually suspicious
                    # Try to decode as text to see if it contains patterns
                    try:
                        decoded_text = window.decode("ascii")
                        # If it decodes to mostly printable ASCII, it might be base64/hex
                        if (
                            len(decoded_text) > 0
                            and sum(c.isprintable() for c in decoded_text) / len(decoded_text) > 0.9
                            and (
                                re.match(r"^[A-Za-z0-9+/=]+$", decoded_text)
                                or re.match(r"^[0-9a-fA-F]+$", decoded_text)
                            )
                        ):
                            if not self._record_finding(
                                findings,
                                {
                                    "type": "high_entropy_region",
                                    "severity": "INFO",  # Lower severity as it's just suspicious
                                    "position": i,
                                    "entropy": round(entropy, 2),
                                    "confidence": 0.4,  # Low confidence for entropy-only detection
                                    "message": f"High entropy region detected (entropy: {entropy:.2f}) - "
                                    "possible encoded secret",
                                    "context": f"{context} offset:{i}" if context else f"offset:{i}",
                                    "recommendation": "Review this region for base64/hex encoded secrets",
                                },
                            ):
                                return findings
                            break  # Only report first high-entropy region to avoid spam
                    except Exception as e:
                        logger.debug("Error analyzing high-entropy region at offset %d: %s", i, e)
                elif entropy > self.min_entropy:
                    try:
                        decoded = base64.b64decode(window, validate=True)
                        text = decoded.decode("utf-8", errors="ignore")
                        if len(text) > 10:
                            literal = _base64_literal_bytes(data, i, i + window_size, decoded)
                            findings.extend(self.scan_text(text, f"{context} (base64 decoded)", raw_data=literal))
                    except Exception as e:
                        logger.debug("Failed to decode/analyze base64 content: %s", e)

        return findings

    def _is_likely_binary_context(self, text: str, position: int, window: int = 100) -> bool:
        """Check if the text around a position looks like binary data rather than text.

        Args:
            text: Full text being scanned
            position: Position of the potential secret
            window: Size of context window to check

        Returns:
            True if context appears to be binary data
        """
        # Get surrounding context
        start = max(0, position - window)
        end = min(len(text), position + window)
        context = text[start:end]

        # Count various character types
        printable_count = sum(1 for c in context if c.isprintable() or c.isspace())
        null_count = context.count("\x00")
        control_chars = sum(1 for c in context if ord(c) < 32 and c not in "\n\r\t")

        # Calculate ratios
        total_chars = len(context)
        if total_chars == 0:
            return False

        printable_ratio = printable_count / total_chars
        null_ratio = null_count / total_chars
        control_ratio = control_chars / total_chars

        # Binary data indicators:
        # - Low printable ratio (< 70%)
        # - High null byte ratio (> 10%)
        # - High control character ratio (> 20%)
        is_binary = printable_ratio < 0.7 or null_ratio > 0.1 or control_ratio > 0.2

        # Additional check: if we're looking at password patterns in what appears to be
        # weight data (lots of numbers, scientific notation), it's likely a false positive
        if "pwd" in text[position : position + 10].lower() or "password" in text[position : position + 20].lower():
            # Check if surrounded by float-like patterns (common in weights)
            float_matches = len(FLOAT_LIKE_PATTERN.findall(context))
            if float_matches > 5:  # Many float-like values nearby
                return True

        return is_binary

    def scan_text(
        self,
        text: str,
        context: str = "",
        is_binary_source: bool = False,
        *,
        exact_text: bool = True,
        raw_data: bytes | None = None,
    ) -> list[dict[str, Any]]:
        """Scan text content for embedded secrets using regex patterns.

        Args:
            text: Text content to scan
            context: Context string for better error reporting
            is_binary_source: Whether the input came from a binary artifact
            exact_text: Whether decoding preserved the original text
            raw_data: Original bytes for patterns requiring literal boundaries

        Returns:
            List of detected secrets with details
        """
        findings: list[dict[str, Any]] = []

        # Limit text size to prevent DoS
        max_text_size = 100 * 1024 * 1024  # 100MB text analysis limit
        complete_input = self.complete_input and len(text) <= max_text_size
        if len(text) > max_text_size:
            text = text[:max_text_size]

        # A truncated header may be the prefix of a longer token. A path hint
        # cannot prove that either the Bearer match or its UUID is complete.
        partial_bearer = UUID_BEARER_AT_BOUNDARY.search(text) if exact_text and not complete_input else None
        if partial_bearer and not self._uuid_bearer_header_prefix(text, partial_bearer.start()):
            partial_bearer = None
        literal_text: str | None = None
        for pattern, description in self._compiled_patterns:
            match_text = text
            if raw_data is not None and (prefixes := _BINARY_LITERAL_PREFIXES.get(pattern.pattern)):
                if not any(prefix in raw_data for prefix in prefixes):
                    continue
                if literal_text is None:
                    literal_text = _binary_literal_text(raw_data[:max_text_size])
                match_text = literal_text
            group = 1 if pattern.groups else 0
            for match in pattern.finditer(match_text):
                secret_text = match.group(group)
                position = match.start(group)

                if description == BASIC_AUTH_SECRET_TYPE and pattern.pattern == BASIC_AUTH_PATTERN and match.lastindex:
                    # Validated headers also count in binary weights. The token locates
                    # the credential, but evidence and the minimum length include Basic.
                    if not self._basic_auth_match_is_valid(text, match, secret_text):
                        continue
                    evidence = match.group(0)
                    if len(evidence) < self.min_secret_length:
                        continue
                    if self._is_whitelisted(secret_text) or self._is_whitelisted(evidence):
                        continue
                    confidence = max(
                        self._calculate_confidence(secret_text, description, context), BASIC_AUTH_CONFIDENCE
                    )
                else:
                    evidence = secret_text
                    is_nano = description == "Nano Address" and pattern.pattern == NANO_ADDRESS_PATTERN
                    if is_nano:
                        end = match.end()
                        if raw_data and raw_data.startswith(b"\\", end) and match_text.startswith(("\0", "\1"), end):
                            continue
                        if end == len(match_text) and (
                            not complete_input or (raw_data is not None and len(raw_data) > max_text_size)
                        ):
                            continue
                        if not _nano_checksum_matches(secret_text):
                            continue
                    if (
                        description == "Bitcoin Address"
                        and pattern.pattern == BITCOIN_ADDRESS_PATTERN
                        and not _is_mainnet_bitcoin_address(secret_text)
                    ):
                        continue

                    if pattern.pattern == HUGGING_FACE_TOKEN_PATTERN:
                        # A truncated prefix cannot prove the token's right boundary.
                        end = match.end()
                        if end == len(match_text) and (
                            not complete_input or (raw_data is not None and len(raw_data) > max_text_size)
                        ):
                            continue
                        if raw_data and raw_data.startswith(b"\\", end) and match_text.startswith("\x00", end):
                            continue

                    if len(secret_text) < self.min_secret_length or self._is_whitelisted(secret_text):
                        continue

                    confidence_context = context
                    if (
                        partial_bearer
                        and match.end() == partial_bearer.end(1)
                        and pattern.pattern in (BEARER_PATTERN, UUID_V4_PATTERN)
                    ):
                        confidence_context = ""

                    if self._is_likely_false_positive(secret_text, confidence_context):
                        continue

                    # Compare whole pattern names so an AWS Access Key ID is not treated like a raw AWS Access Key.
                    if description in BINARY_FALSE_POSITIVE_TYPES and self._is_likely_binary_context(text, position):
                        continue

                    if exact_text and description == "Bearer Token" and pattern.pattern == BEARER_PATTERN:
                        token = self._uuid_bearer_in_header(text, match, complete_input=complete_input)
                        if token is not None:
                            if len(token) < self.min_secret_length or self._is_whitelisted(token):
                                continue
                            confidence_context = "Authorization"
                    confidence = self._calculate_confidence(secret_text, description, confidence_context)

                    # A valid checksum also confirms low-entropy keys like the Nano burn address.
                    if is_nano:
                        confidence = max(confidence, 0.6)

                    if self.require_high_confidence and confidence < 0.6:
                        continue

                # Determine severity based on confidence and pattern type
                if confidence >= 0.8:
                    severity = "CRITICAL"
                elif confidence >= 0.6:
                    severity = "WARNING"
                else:
                    severity = "INFO"

                if not self._record_finding(
                    findings,
                    {
                        "type": "embedded_secret",
                        "severity": severity,
                        "secret_type": description,
                        "position": position,
                        "length": len(secret_text),
                        "confidence": round(confidence, 2),
                        "pattern": pattern.pattern[:50] + "..." if len(pattern.pattern) > 50 else pattern.pattern,
                        "redacted_value": format_evidence_string(evidence),
                        "message": f"{description} detected (confidence: {confidence:.0%})",
                        "context": f"{context} pos:{position}" if context else f"pos:{position}",
                        "recommendation": f"Remove {description} from model data immediately"
                        if confidence >= 0.8
                        else f"Review and remove {description} if not intentional",
                    },
                ):
                    return findings

        return findings

    def scan_dict(
        self,
        data: dict[str, Any],
        context: str = "",
        basic_auth_header_name: str | None = None,
    ) -> list[dict[str, Any]]:
        """Recursively scan dictionary structures for secrets.

        Args:
            data: Dictionary to scan
            context: Context path for error reporting

        Returns:
            List of detected secrets
        """
        findings = []

        for key, value in data.items():
            if self._findings_truncated:
                break
            key_context = f"{context}/{key}" if context else str(key)

            # Check the key itself for secrets
            key_findings = self.scan_text(str(key), f"{key_context}[key]")
            findings.extend(key_findings)

            # Check the value
            header_name = _canonical_basic_auth_header_key(key) or basic_auth_header_name
            if isinstance(value, list | tuple):
                headers_container = _is_basic_auth_headers_container_key(key)
                for i, item in enumerate(value):
                    item_context = f"{key_context}[{i}]"
                    if headers_container and isinstance(item, list | tuple) and len(item) == 2:
                        pair_header_name = _canonical_basic_auth_header_key(item[0])
                        if pair_header_name is not None:
                            findings.extend(
                                self._scan_basic_auth_structured_header_value(
                                    item[1],
                                    pair_header_name,
                                    f"{item_context}[1]",
                                )
                            )
                            continue
                    if headers_container and isinstance(item, dict):
                        header_object_findings = self._scan_basic_auth_structured_header_object(item, item_context)
                        if header_object_findings is not None:
                            findings.extend(header_object_findings)
                            continue
                    findings.extend(self._scan_basic_auth_structured_header_value(item, header_name, item_context))
            else:
                findings.extend(self._scan_basic_auth_structured_header_value(value, header_name, key_context))

        return findings

    def scan_model_weights(self, weights: Any, context: str = "weights") -> list[dict[str, Any]]:
        """Scan model weights for embedded secrets.

        This is the main entry point for scanning model weight data.

        Args:
            weights: Model weights in various formats (dict, bytes, arrays, etc.)
            context: Context string for reporting

        Returns:
            List of detected secrets with full details
        """
        root_scan = self._scan_depth == 0
        if root_scan:
            self._active_findings_count = 0
            self._findings_truncated = False
        self._scan_depth += 1
        findings: list[dict[str, Any]] = []
        try:
            if isinstance(weights, dict):
                findings.extend(self.scan_dict(weights, context))
            elif isinstance(weights, bytes):
                findings.extend(self.scan_bytes(weights, context))
            elif isinstance(weights, str):
                findings.extend(self.scan_text(weights, context))
            elif hasattr(weights, "tobytes"):
                # NumPy arrays and similar
                try:
                    byte_data = weights.tobytes()
                    findings.extend(self.scan_bytes(byte_data, f"{context}[array]"))
                except Exception as e:
                    logger.debug("Failed to convert model weights to bytes for scanning: %s", e)
            elif isinstance(weights, list | tuple):
                for i, item in enumerate(weights):
                    if self._findings_truncated:
                        break
                    findings.extend(self.scan_model_weights(item, f"{context}[{i}]"))
        finally:
            self._scan_depth -= 1

        if root_scan and self._findings_truncated:
            findings.append(self._finding_limit_marker(context))
        return findings


def _base64_literal_bytes(data: bytes, start: int, end: int, decoded: bytes) -> bytes:
    # A 64-byte Base64 window fits at most one HF token and no project key.
    # Check adjacent quanta without adding them to the evidence.
    if b"hf_" not in decoded or not (token := re.search(HUGGING_FACE_TOKEN_PATTERN, _binary_literal_text(decoded))):
        return decoded
    # Across whitespace, validate the neighboring line (up to one window)
    # so that four Base64 letters in a heading do not extend the token.
    with suppress(binascii.Error):
        if token.start() == 0 and start >= 4:
            before = data[:start].rstrip()
            if before and not before.endswith(b"="):
                size = end - start if len(before) < start else 4
                line = before[-size:].splitlines()[-1].lstrip()
                if base64.b64decode(line, validate=True)[-1:].isalnum():
                    return b""
        elif token.end() == len(token.string):
            if data[end - 1] == ord("="):
                return decoded + b" "
            if following := re.compile(rb"\S").search(data, end):
                offset = following.start()
                size = end - start if offset > end else 4
                line = data[offset : offset + size].splitlines()[0].rstrip()
                neighbor = base64.b64decode(line + b"=" * (-len(line) % 4), validate=True)[:1]
                return b"" if neighbor.isalnum() else decoded + b" "
    return decoded


def detect_secrets_in_file(file_path: str, max_size: int = 500 * 1024 * 1024) -> list[dict[str, Any]]:
    """Convenience function to scan a file for embedded secrets.

    Args:
        file_path: Path to the file to scan
        max_size: Maximum file size to scan (default 500MB)

    Returns:
        List of detected secrets
    """
    import os

    if not os.path.exists(file_path):
        return [{"type": "error", "message": f"File not found: {file_path}"}]

    file_size = os.path.getsize(file_path)
    if file_size > max_size:
        return [{"type": "info", "severity": "INFO", "message": f"File too large: {file_size} bytes (max: {max_size})"}]

    detector = SecretsDetector()

    with open(file_path, "rb") as f:
        data = f.read()

    return detector.scan_bytes(data, file_path)
