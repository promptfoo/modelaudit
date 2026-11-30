"""GGUF/GGML scanner that combines comprehensive parsing with security checks."""

from __future__ import annotations

import os
import re
import struct
import zipfile
from bisect import bisect_left
from collections.abc import Iterable
from typing import Any, BinaryIO, ClassVar, NamedTuple
from urllib.parse import unquote

from modelaudit.config.explanations import get_cve_2026_126974_explanation
from modelaudit.detectors.suspicious_symbols import JINJA2_SSTI_PATTERNS
from modelaudit.utils._path_hardening import _file_stat_matches

from .base import INCONCLUSIVE_SCAN_OUTCOME, BaseScanner, IssueSeverity, ScanResult

# Map ggml_type enum to (block_size, type_size) for comprehensive validation
# Values derived from ggml source: every type in `enum ggml_type` is listed. Of the
# IDs ggml has retired, 31-33 are kept because published files still use them; they
# store the Q4_0 blocks of several rows together. 4, 5 and 36-38 stay unknown.
_GGML_TYPE_INFO = {
    0: (1, 4),  # F32
    1: (1, 2),  # F16
    2: (32, 18),  # Q4_0
    3: (32, 20),  # Q4_1
    6: (32, 22),  # Q5_0
    7: (32, 24),  # Q5_1
    8: (32, 34),  # Q8_0
    9: (32, 36),  # Q8_1
    10: (256, 84),  # Q2_K
    11: (256, 110),  # Q3_K
    12: (256, 144),  # Q4_K
    13: (256, 176),  # Q5_K
    14: (256, 210),  # Q6_K
    15: (256, 292),  # Q8_K
    16: (256, 66),  # IQ2_XXS
    17: (256, 74),  # IQ2_XS
    18: (256, 98),  # IQ3_XXS
    19: (256, 50),  # IQ1_S
    20: (32, 18),  # IQ4_NL
    21: (256, 110),  # IQ3_S
    22: (256, 82),  # IQ2_S
    23: (256, 136),  # IQ4_XS
    24: (1, 1),  # I8
    25: (1, 2),  # I16
    26: (1, 4),  # I32
    27: (1, 8),  # I64
    28: (1, 8),  # F64
    29: (256, 56),  # IQ1_M
    30: (1, 2),  # BF16
    31: (32, 18),  # Q4_0_4_4 (retired)
    32: (32, 18),  # Q4_0_4_8 (retired)
    33: (32, 18),  # Q4_0_8_8 (retired)
    34: (256, 54),  # TQ1_0
    35: (256, 66),  # TQ2_0
    39: (32, 17),  # MXFP4
    40: (64, 36),  # NVFP4
    41: (128, 18),  # Q1_0
    42: (64, 18),  # Q2_0
    43: (1, 1),  # F8_E4M3
}
# Rows that the retired Q4_0 layouts pack into one on-disk block (block_q4_0x4 and
# block_q4_0x8 in ggml): a tensor of these types holds whole groups of rows.
_GGML_INTERLEAVED_ROW_GROUPS = {
    31: 4,  # Q4_0_4_4
    32: 4,  # Q4_0_4_8
    33: 8,  # Q4_0_8_8
}
_UINT64_MAX: int = 2**64 - 1
_INT32_MAX: int = 2**31 - 1
# std::stoi accepts leading whitespace, a plus sign, and trailing non-digits.
_CONTROL_VECTOR_LAYER = re.compile(r"direction\.[ \t\n\r\f\v]*\+?0*([1-9][0-9]{0,9})(?![0-9])")

# Accepted GGML variant magic bytes
GGML_VARIANT_MAGICS = {
    b"GGML",
    b"GGMF",
    b"GGJT",
    b"GGLA",
    b"GGSA",
}
GGUF_PARSE_INCONCLUSIVE_REASON = "gguf_parse_incomplete"
GGUF_INVALID_HEADER_REASON = "gguf_invalid_header"
GGUF_STRUCTURE_INCONCLUSIVE_REASON = "gguf_structure_validation_failed"
GGUF_DUPLICATE_METADATA_INCONCLUSIVE_REASON = "gguf_duplicate_metadata_keys"
GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON = "gguf_metadata_limit_exceeded"
GGUF_TENSOR_LIMIT_INCONCLUSIVE_REASON = "gguf_tensor_limit_exceeded"
GGUF_SOURCE_CHANGED_REASON = "gguf_source_changed"
_GGUF_CONTAINER_OWNED_TRAILING_CONFIG_KEY = "_modelaudit_gguf_container_owned_trailing"
_GGUF_CONTAINER_OWNED_TRAILING_TOKEN = object()
_GGUF_MAX_METADATA_VALUE_SECURITY_CHECKS = 64
_GGUF_NETWORK_REFERENCE_LIMIT = 64
_GGUF_INERT_TOKENIZER_ARRAY_KEYS = frozenset({"tokenizer.ggml.merges", "tokenizer.ggml.tokens"})
_GGUF_REPORT_BOUNDED_TOKENIZER_ARRAY_KEYS = frozenset(
    {
        "tokenizer.ggml.merges",
        "tokenizer.ggml.scores",
        "tokenizer.ggml.token_type",
        "tokenizer.ggml.tokens",
    }
)
_GGUF_METADATA_COMMAND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "python_command_api",
        re.compile(
            r"(?i)(?:\b(?:os\.system|os\.popen|subprocess\."
            r"(?:popen|call|run|check_call|check_output|getoutput|getstatusoutput)))\s*\(",
        ),
    ),
    (
        "shell_command",
        re.compile(
            r"(?i)(?:^|[;&|`$()]\s*)"
            r"(?:(?:(?:[a-z]:)?[\\/](?:[^\\/\s]+[\\/])*)?"
            r"(?:sudo|doas|command|env|nohup|nice|setsid)\s+"
            r"(?:(?:[a-z_][a-z0-9_]*=\S+|-\S+)\s+)*)*"
            r"(?:(?:[a-z]:)?[\\/](?:[^\\/\s]+[\\/])*)?"
            r"(?:bash|sh|zsh|fish|cmd(?:\.exe)?|powershell|pwsh|python(?:3)?|perl|ruby|node)\s+(?:-[ce]|/c)\b",
        ),
    ),
    ("backtick_command", re.compile(r"(?i)`\s*(?:rm|curl|wget|bash|sh|python(?:3)?|powershell|pwsh|cmd(?:\.exe)?)\b")),
)
_GGUF_DESTRUCTIVE_COMMAND_PREFIXES = ("sudo", "doas", "command", "env", "nohup", "nice", "setsid", "timeout")
_GGUF_METADATA_COMMAND_API_PREFILTERS = (
    "`",
    "__import__",
    "cmd",
    "eval",
    "exec",
    "os.popen",
    "os.system",
    "subprocess.",
)
_GGUF_PREFIX_OPTIONS_WITH_VALUE = frozenset(
    {"-c", "--close-from", "-g", "--group", "-h", "--host", "-p", "--prompt", "-t", "--command-timeout", "-u", "--user"}
)
_GGUF_METADATA_SHELL_FETCH_COMMANDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("shell_download", ("curl", "fetch", "wget")),
    ("powershell_download", ("invoke-restmethod", "invoke-webrequest", "irm", "iwr")),
)
_GGUF_POWERSHELL_FETCH_COMMANDS = frozenset({"invoke-restmethod", "invoke-webrequest", "irm", "iwr"})
_GGUF_SHELL_FETCH_COMMAND_PATTERN = re.compile(
    r"(?i)(?:^|[\s;&|`()/'\"\\])"
    r"(?:curl|fetch|wget|invoke-restmethod|invoke-webrequest|irm|iwr)"
    r"(?=$|\s|\$\{ifs(?:[^}]*)?\}|\$ifs\b)"
)
_GGUF_FETCH_OPTIONS_WITH_VALUE = frozenset(
    {
        "-a",
        "--append-output",
        "-d",
        "--data",
        "--data-ascii",
        "--data-binary",
        "--data-raw",
        "--data-urlencode",
        "-F",
        "--form",
        "--form-string",
        "-A",
        "--user-agent",
        "-h",
        "--header",
        "-e",
        "--referer",
        "-m",
        "--connect-timeout",
        "--limit-rate",
        "--max-time",
        "-o",
        "--output",
        "--output-document",
        "--post-data",
        "--post-file",
        "--proto",
        "--proto-default",
        "--proto-redir",
        "--proxy",
        "--retry",
        "--retry-delay",
        "--retry-max-time",
        "--speed-limit",
        "--speed-time",
        "-u",
        "--user",
        "-x",
        "--request",
        "--url",
        "-K",
        "--config",
        "-headers",
        "-method",
        "-uri",
        "-outfile",
    }
)
_GGUF_FETCH_DESTINATION_OPTIONS_WITH_VALUE = frozenset({"--url", "-uri"})
_GGUF_CURL_FETCH_SHORT_OPTIONS_WITH_VALUE = frozenset({"A", "a", "d", "e", "F", "H", "K", "m", "o", "u", "x", "X"})
_GGUF_WGET_FETCH_SHORT_OPTIONS_WITH_VALUE = frozenset({"O", "U", "a", "d", "h", "m", "o", "u", "x"})
_GGUF_POWERSHELL_FETCH_SHORT_OPTIONS_WITH_VALUE: frozenset[str] = frozenset()
_GGUF_PYTHON_EXEC_CALLS = ("eval", "exec", "__import__")
_GGUF_METADATA_NETWORK_APIS = (
    "httpx.get",
    "httpx.post",
    "httpx.put",
    "httpx.patch",
    "httpx.delete",
    "httpx.head",
    "httpx.options",
    "httpx.request",
    "httpx.stream",
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.patch",
    "requests.delete",
    "requests.head",
    "requests.options",
    "requests.request",
    "urllib.request.urlopen",
    "urllib.request.urlretrieve",
    "urlopen",
    "urlretrieve",
    "fetch",
)
_GGUF_NETWORK_API_PREFILTERS = ("requests", "httpx", "urllib", "urlopen", "urlretrieve", "fetch")
_GGUF_NETWORK_CLIENT_ALIAS_METHODS = {
    "httpx": ("get", "post", "put", "patch", "delete", "head", "options", "request", "stream"),
    "requests": ("get", "post", "put", "patch", "delete", "head", "options", "request"),
    "urllib.request": ("urlopen", "urlretrieve"),
}
_GGUF_NETWORK_CLIENT_ALIAS_PATTERN = re.compile(
    r"(?is)\bimport\s+(?P<module>requests|httpx|urllib\.request)\s+as\s+(?P<alias>[a-z_][a-z0-9_]*)",
)
_GGUF_URLLIB_REQUEST_ALIAS_PATTERN = re.compile(
    r"(?is)\bfrom\s+urllib\s+import\s+request\s+as\s+(?P<alias>[a-z_][a-z0-9_]*)",
)
_GGUF_NETWORK_FUNCTION_IMPORT_PATTERN = re.compile(
    r"(?is)\bfrom\s+(?P<module>requests|httpx|urllib\.request)\s+import\s+(?P<imports>[^;\n]+)",
)
_GGUF_NETWORK_URL_ASSIGNMENT_PATTERN = re.compile(
    r"""(?is)\b(?P<name>[a-z_][a-z0-9_]*)\s*=\s*(?:[rubf]{0,2})?(?P<quote>['"])(?:https?|ftp)://[^'"\s<>]+(?P=quote)""",
)
_GGUF_REMOTE_URL_PATTERN = re.compile(r"(?i)\b(?:https?|ftp)://[^\s'\"<>)\]}]+")
_GGUF_REMOTE_URL_POSITION_LIMIT = 512
_GGUF_EXECUTION_SINK_COMMANDS = frozenset(
    {"bash", "sh", "zsh", "fish", "cmd", "powershell", "pwsh", "python", "python3", "perl", "ruby", "node"}
)
_GGUF_DOCUMENTATION_URL_HOSTS = frozenset({"hf.co", "huggingface.co", "www.huggingface.co"})
_GGUF_SHELL_IFS_PATTERN = re.compile(r"(?i)\$\{ifs(?:[^}]*)?\}|\$ifs\b")
_GGUF_SHELL_VARIABLE_NAME_PATTERN = re.compile(r"^[a-z_][a-z0-9_]*$")
_GGUF_DEFAULT_MAX_TEMPLATE_SIZE = 50000
_GGUF_CHAT_TEMPLATE_METADATA_PATTERNS = tuple(
    (category, re.compile(pattern, re.IGNORECASE | re.MULTILINE))
    for category, patterns in JINJA2_SSTI_PATTERNS.items()
    for pattern in patterns
    if pattern != r"{% macro .+ %}"  # Declaring a chat formatter is routine. Its default arguments and body still run.
)
# These two signatures also match sentence punctuation and prose such as "format (brief)".
# Keep unambiguous member references and calls even in captured text or quoted source.
_GGUF_TEMPLATE_PROSE_PATTERNS = {
    r"commands\.": re.compile(r"commands\.(?=\w|\s*(?:getoutput|getstatusoutput|getstatus|mkarg|mk2arg)\b)", re.I),
    r"format\s*\(": re.compile(r"format\(|[.|]\s*format\s*\(", re.I),
}
_GGUF_TEMPLATE_COMPILER = re.compile(r"\b(?:from_string|render_template_string|compile_expression)\b")
_GGUF_LITERAL_OUTPUT_START = re.compile(r"""{{[-+]?\s*(?=['"])""")
_GGUF_TIMEOUT_OPTIONS_WITH_VALUE = frozenset({"-k", "--kill-after"})
_GGUF_TIMEOUT_DURATION_PATTERN = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")
_GGUF_REMOTE_URL_SCHEMES = ("http://", "https://", "ftp://")
_GGUF_SHELL_SEGMENT_SEPARATORS = ";&|`()"


class _GgufMetadataLimitExceeded(ValueError):
    """Raised when declared GGUF metadata would exceed bounded parsing."""


class _GgufTensorLimitExceeded(ValueError):
    """Raised when declared GGUF tensor information would exceed bounded parsing."""


class _GgufByteBudget:
    """Track bounded parser input before allocating decoded GGUF values."""

    def __init__(self, limit: int, section: str, error_type: type[ValueError]) -> None:
        self.limit = limit
        self.section = section
        self.error_type = error_type
        self.consumed = 0

    def consume(self, size: int) -> None:
        if size > self.limit - self.consumed:
            raise self.error_type(f"{self.section.capitalize()} bytes exceed limit {self.limit}")
        self.consumed += size


class _GgufTensorInfo(NamedTuple):
    name: str
    dims: tuple[int, ...]
    tensor_type: int
    offset: int


class _GgufRemoteUrlAssignments(NamedTuple):
    items: tuple[tuple[int, str], ...]
    truncated_after_position: int | None


class _GgufNetworkApiAliases(NamedTuple):
    tokens: tuple[str, ...]
    truncated_after_position: int | None
    truncated_tokens: tuple[str, ...]
    truncated_client_aliases: tuple[tuple[str, tuple[str, ...]], ...]
    truncated_function_aliases: tuple[str, ...]


def _with_container_owned_gguf_trailing(config: dict[str, Any] | None) -> dict[str, Any]:
    """Mark trusted GGUF children whose enclosing container owns their outer boundary."""
    nested_config = dict(config or {})
    nested_config[_GGUF_CONTAINER_OWNED_TRAILING_CONFIG_KEY] = _GGUF_CONTAINER_OWNED_TRAILING_TOKEN
    return nested_config


class GgufScanner(BaseScanner):
    """Scanner for GGUF/GGML model files with comprehensive parsing and security checks."""

    name = "gguf"
    description = "Validates GGUF/GGML model file headers, metadata, and tensor integrity"
    default_max_file_read_size: ClassVar[int] = 0
    DEFAULT_MAX_METADATA_KEYS: ClassVar[int] = 100_000
    DEFAULT_MAX_METADATA_BYTES: ClassVar[int] = 256 * 1024 * 1024
    DEFAULT_MAX_METADATA_ARRAY_ITEMS: ClassVar[int] = 1_000_000
    DEFAULT_MAX_TOTAL_METADATA_ARRAY_ITEMS: ClassVar[int] = 2_000_000
    DEFAULT_MAX_METADATA_ARRAY_DEPTH: ClassVar[int] = 32
    DEFAULT_MAX_TENSORS: ClassVar[int] = 50_000
    DEFAULT_MAX_TENSOR_INFO_BYTES: ClassVar[int] = 16 * 1024 * 1024
    DEFAULT_MAX_REPORTED_TENSORS: ClassVar[int] = 1024
    DEFAULT_MAX_REPORTED_TOKENIZER_METADATA_ARRAY_ITEMS: ClassVar[int] = 1024
    MAX_TRAILING_PADDING_BYTES: ClassVar[int] = 64 * 1024
    # Include common GGML variant extensions as well
    supported_extensions: ClassVar[list[str]] = [
        ".gguf",
        ".ggml",
        ".ggmf",
        ".ggjt",
        ".ggla",
        ".ggsa",
    ]

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(config)
        self.max_uncompressed = self.config.get(
            "max_uncompressed",
            100 * 1024 * 1024 * 1024,
        )  # 100GB for large GGUF models
        self.max_metadata_keys = self._normalize_positive_int_config(
            self.config.get("gguf_max_metadata_keys"),
            self.DEFAULT_MAX_METADATA_KEYS,
        )
        self.max_metadata_bytes = self._normalize_positive_int_config(
            self.config.get("gguf_max_metadata_bytes"),
            self.DEFAULT_MAX_METADATA_BYTES,
        )
        self.max_metadata_array_items = self._normalize_positive_int_config(
            self.config.get("gguf_max_metadata_array_items"),
            self.DEFAULT_MAX_METADATA_ARRAY_ITEMS,
        )
        self.max_total_metadata_array_items = self._normalize_positive_int_config(
            self.config.get("gguf_max_total_metadata_array_items"),
            self.DEFAULT_MAX_TOTAL_METADATA_ARRAY_ITEMS,
        )
        self.max_metadata_array_depth = self._normalize_positive_int_config(
            self.config.get("gguf_max_metadata_array_depth"),
            self.DEFAULT_MAX_METADATA_ARRAY_DEPTH,
        )
        self.max_tensors = self._normalize_positive_int_config(
            self.config.get("gguf_max_tensors"),
            self.DEFAULT_MAX_TENSORS,
        )
        self.max_tensor_info_bytes = self._normalize_positive_int_config(
            self.config.get("gguf_max_tensor_info_bytes"),
            self.DEFAULT_MAX_TENSOR_INFO_BYTES,
        )
        self.max_reported_tensors = self._normalize_positive_int_config(
            self.config.get("gguf_max_reported_tensors"),
            self.DEFAULT_MAX_REPORTED_TENSORS,
        )
        self.max_reported_tokenizer_metadata_array_items = self._normalize_positive_int_config(
            self.config.get("gguf_max_reported_tokenizer_metadata_array_items"),
            self.DEFAULT_MAX_REPORTED_TOKENIZER_METADATA_ARRAY_ITEMS,
        )

    @staticmethod
    def _mark_inconclusive(result: ScanResult, reason: str) -> None:
        """Mark malformed GGUF/GGML framing as an explicit inconclusive scan."""
        BaseScanner._mark_inconclusive_metadata_first(result, reason, INCONCLUSIVE_SCAN_OUTCOME)

    @staticmethod
    def _has_security_findings(result: ScanResult) -> bool:
        """Return True when GGUF scanning found WARNING/CRITICAL security findings."""
        return any(issue.severity in {IssueSeverity.WARNING, IssueSeverity.CRITICAL} for issue in result.issues)

    def _finish_result(self, result: ScanResult) -> None:
        """Finalize success so inconclusive/no-finding scans fail closed."""
        if result.metadata.get("scan_outcome") == INCONCLUSIVE_SCAN_OUTCOME and not self._has_security_findings(result):
            result.finish(success=False)
            return

        result.finish(success=not any(issue.severity == IssueSeverity.CRITICAL for issue in result.issues))

    @classmethod
    def can_handle(cls, path: str) -> bool:
        if not os.path.isfile(path):
            return False

        ext = os.path.splitext(path)[1].lower()
        if ext not in cls.supported_extensions:
            return False

        try:
            with open(path, "rb") as f:
                magic = f.read(4)
            return magic == b"GGUF" or magic in GGML_VARIANT_MAGICS
        except Exception:
            return False

    def scan(self, path: str) -> ScanResult:
        path_check_result = self._check_path(path)
        if path_check_result:
            return path_check_result

        size_check = self._check_size_limit(path)
        if size_check:
            return size_check

        result = self._create_result()
        file_size = self.get_file_size(path)
        result.metadata["file_size"] = file_size

        # Add file integrity check for compliance
        self.add_file_integrity_check(path, result)

        try:
            self.current_file_path = path
            with open(path, "rb") as f:
                opened_stat = os.fstat(f.fileno())
                magic = f.read(4)
                if magic == b"GGUF":
                    self._scan_gguf(f, file_size, result)
                elif magic in GGML_VARIANT_MAGICS:
                    self._scan_ggml(f, file_size, magic, result)
                else:
                    result.add_check(
                        name="File Format Recognition",
                        passed=False,
                        message="Invalid GGUF/GGML file header. Scan stopped before reading model metadata or tensors.",
                        severity=IssueSeverity.INFO,
                        location=path,
                        details={"magic_bytes": magic.hex(), "scan_outcome_reason": GGUF_INVALID_HEADER_REASON},
                        rule_code="S903",
                    )
                    self._mark_inconclusive(result, GGUF_INVALID_HEADER_REASON)
                    result.finish(success=False)
                    return result
                # Nested scanners reopen the path, so coverage requires every view to match this source.
                try:
                    final_handle_stat = os.fstat(f.fileno())
                    final_path_stat = os.stat(path)
                    source_changed = not _file_stat_matches(opened_stat, final_handle_stat) or not _file_stat_matches(
                        final_handle_stat, final_path_stat, cross_view=True
                    )
                except OSError:
                    source_changed = True
                if source_changed:
                    result.add_check(
                        name="GGUF/GGML Source Stability",
                        passed=False,
                        message="File changed during GGUF/GGML analysis; coverage is incomplete",
                        severity=IssueSeverity.INFO,
                        location=path,
                        details={
                            "analysis_incomplete": True,
                            "scan_outcome_reason": GGUF_SOURCE_CHANGED_REASON,
                        },
                    )
                    self._mark_inconclusive(result, GGUF_SOURCE_CHANGED_REASON)
        except Exception as e:
            result.add_check(
                name="GGUF/GGML File Scan",
                passed=False,
                message=f"Error scanning GGUF/GGML file: {e!s}",
                severity=IssueSeverity.INFO,
                location=path,
                details={"exception": str(e), "exception_type": type(e).__name__},
                rule_code="S1005",  # Invalid signature/corrupted file
            )
            self._mark_inconclusive(result, GGUF_PARSE_INCONCLUSIVE_REASON)
            result.finish(success=False)
            return result

        self._finish_result(result)
        return result

    @staticmethod
    def _read_bytes(f: BinaryIO, size: int, budget: _GgufByteBudget | None = None) -> bytes:
        if budget is not None:
            budget.consume(size)
        return f.read(size)

    def _read_string(
        self,
        f: BinaryIO,
        max_length: int = 1024 * 1024,
        budget: _GgufByteBudget | None = None,
    ) -> str:
        """Read a string with length checking for security.

        Args:
            f: Binary file to read from
            max_length: Maximum allowed string length (default 1MB)

        Returns:
            Decoded UTF-8 string

        Raises:
            ValueError: String length exceeds limit, unexpected EOF, or other parsing error
        """
        (length,) = struct.unpack("<Q", self._read_bytes(f, 8, budget))
        if length > max_length:
            raise ValueError(f"String length {length} exceeds maximum {max_length}")
        data = self._read_bytes(f, length, budget)
        if len(data) != length:
            raise ValueError("Unexpected end of file while reading string")
        return data.decode("utf-8")

    def _scan_gguf(self, f: BinaryIO, file_size: int, result: ScanResult) -> None:
        """Comprehensive GGUF file scanning with security checks."""
        is_zip_polyglot = self._scan_zip_polyglot(result)

        if file_size < 24:
            result.add_check(
                name="GGUF File Size Validation",
                passed=False,
                message="File too small to contain GGUF metadata",
                severity=IssueSeverity.INFO,
                location=self.current_file_path,
                details={"file_size": file_size, "min_required": 24},
                rule_code="S902",
            )
            self._mark_inconclusive(result, GGUF_PARSE_INCONCLUSIVE_REASON)
            return

        # Read header
        version = struct.unpack("<I", f.read(4))[0]
        n_tensors = struct.unpack("<Q", f.read(8))[0]
        n_kv = struct.unpack("<Q", f.read(8))[0]

        result.metadata.update(
            {
                "format": "gguf",
                "version": version,
                "n_tensors": n_tensors,
                "n_kv": n_kv,
            },
        )

        metadata_key_limit_exceeded = n_kv > self.max_metadata_keys
        if metadata_key_limit_exceeded:
            self._report_metadata_limit(
                result,
                f"File declares {n_kv} metadata keys, exceeding limit {self.max_metadata_keys}",
                declared_metadata_keys=n_kv,
            )

        # Parse metadata with security checks
        metadata: dict[str, Any] = {}
        chat_templates: dict[str, str] = {}
        metadata_key_occurrences: dict[str, int] = {}
        metadata_array_items_read = [0]
        metadata_byte_budget = _GgufByteBudget(
            self.max_metadata_bytes,
            "metadata",
            _GgufMetadataLimitExceeded,
        )
        try:
            for _i in range(min(n_kv, self.max_metadata_keys)):
                key = self._read_string(f, budget=metadata_byte_budget)
                occurrence = metadata_key_occurrences.get(key, 0) + 1
                metadata_key_occurrences[key] = occurrence

                # Security check for suspicious keys
                if self._contains_path_traversal(key):
                    result.add_check(
                        name="Metadata Key Security Check",
                        passed=False,
                        message=f"Suspicious metadata key with path traversal: {key}",
                        severity=IssueSeverity.WARNING,
                        location=self.current_file_path,
                        details={"suspicious_key": key},
                        rule_code="S405",
                    )

                (value_type,) = struct.unpack("<I", self._read_bytes(f, 4, metadata_byte_budget))
                value = self._read_value(
                    f,
                    value_type,
                    array_items_read=metadata_array_items_read,
                    byte_budget=metadata_byte_budget,
                )
                if self._is_chat_template_key(key) and isinstance(value, str) and value.strip():
                    self._record_chat_template_occurrence(chat_templates, key, value, occurrence)
                metadata[key] = value

                self._report_metadata_value_security_checks(key, value, result)

            result.metadata["metadata"] = self._metadata_for_reporting(metadata, result)
            self._report_duplicate_metadata_keys(metadata_key_occurrences, result)
            self._scan_embedded_chat_templates(chat_templates, result)
            if metadata_key_limit_exceeded:
                return
        except _GgufMetadataLimitExceeded as e:
            self._report_metadata_limit(result, str(e))
            self._report_duplicate_metadata_keys(metadata_key_occurrences, result)
            self._scan_embedded_chat_templates(chat_templates, result)
            return
        except Exception as e:
            # Parsing errors are informational - indicate corruption/format issues, not security threats
            result.add_check(
                name="GGUF Metadata Parsing",
                passed=False,
                message=f"GGUF metadata parse error: {e}",
                severity=IssueSeverity.INFO,
                location=self.current_file_path,
                details={"error": str(e), "error_type": type(e).__name__},
                rule_code="S902",
            )
            self._mark_inconclusive(result, GGUF_PARSE_INCONCLUSIVE_REASON)
            self._report_duplicate_metadata_keys(metadata_key_occurrences, result)
            self._scan_embedded_chat_templates(chat_templates, result)
            return

        if n_tensors > self.max_tensors:
            self._report_tensor_limit(result, n_tensors)
            return

        # Align to tensor data
        # Note: general.alignment may be absent in files created by some tools (e.g., llama.cpp).
        # Only apply alignment if explicitly specified in metadata.
        metadata_end = f.tell()
        tensor_data_alignment = 32
        alignment = metadata.get("general.alignment")

        if alignment is not None:
            # Accept only positive power-of-two integers
            if (
                isinstance(alignment, int)
                and not isinstance(alignment, bool)
                and alignment > 0
                and (alignment & (alignment - 1)) == 0
            ):
                # Explicit alignment specified - apply it
                tensor_data_alignment = alignment
                pad = (alignment - (metadata_end % alignment)) % alignment
                if pad:
                    f.seek(pad, os.SEEK_CUR)
            else:
                result.add_check(
                    name="GGUF Alignment Validation",
                    passed=False,
                    message=f"Invalid alignment value: {alignment}",
                    severity=IssueSeverity.WARNING,
                    location=self.current_file_path,
                    details={"alignment": alignment, "requirement": "power-of-two positive integer"},
                    rule_code="S902",
                )

        # Parse tensor information once to establish section bounds and retain a capped summary.
        tensor_info_start = f.tell()
        reported_tensors: list[dict[str, Any]] = []
        tensor_metadata_truncated = False
        tensor_byte_budget = _GgufByteBudget(
            self.max_tensor_info_bytes,
            "tensor information",
            _GgufTensorLimitExceeded,
        )
        try:
            for _i in range(n_tensors):
                tensor = self._read_tensor_info(f, tensor_byte_budget, result, record_checks=False)
                if tensor is None:
                    continue
                if len(reported_tensors) < self.max_reported_tensors:
                    reported_tensors.append(self._tensor_metadata_summary(tensor))
                else:
                    tensor_metadata_truncated = True

            result.metadata["tensors"] = reported_tensors
            result.metadata["tensor_count_reported"] = len(reported_tensors)
            if tensor_metadata_truncated:
                result.metadata["tensor_metadata_truncated"] = True
                result.metadata["max_reported_tensors"] = self.max_reported_tensors
        except _GgufTensorLimitExceeded as e:
            self._report_tensor_limit(result, n_tensors, message=str(e))
            return
        except Exception as e:
            # Parsing errors are informational - indicate corruption/format issues, not security threats
            result.add_check(
                name="GGUF Tensor Parsing",
                passed=False,
                message=f"GGUF tensor parse error: {e}",
                severity=IssueSeverity.INFO,
                location=self.current_file_path,
                details={"error": str(e), "error_type": type(e).__name__},
                rule_code="S902",
            )
            self._mark_inconclusive(result, GGUF_PARSE_INCONCLUSIVE_REASON)
            return

        # Calculate tensor data section start (offsets in tensor info are relative to this)
        # According to GGUF spec, tensor data is aligned after tensor info section
        tensor_info_end = f.tell()
        # Use default 32-byte alignment if not specified (GGUF spec default)
        pad_to_tensor_data = (tensor_data_alignment - (tensor_info_end % tensor_data_alignment)) % tensor_data_alignment
        tensor_data_start = tensor_info_end + pad_to_tensor_data
        # Only check bounds if there are tensors (empty models don't have tensor data)
        tensor_data_section_out_of_bounds = n_tensors > 0 and tensor_data_start > file_size
        if tensor_data_section_out_of_bounds:
            result.add_check(
                name="Tensor Data Section Bounds",
                passed=False,
                message="Tensor data start exceeds file size",
                severity=IssueSeverity.INFO,
                location=self.current_file_path,
                details={"tensor_data_start": tensor_data_start, "file_size": file_size},
            )
            self._mark_inconclusive(result, GGUF_STRUCTURE_INCONCLUSIVE_REASON)

        # Validate tensor sizes and offsets in a second streaming pass so large
        # GGUFs do not require retaining every tensor record in memory.
        f.seek(tensor_info_start)
        validation_budget = _GgufByteBudget(
            self.max_tensor_info_bytes,
            "tensor information",
            _GgufTensorLimitExceeded,
        )
        previous_tensor: _GgufTensorInfo | None = None
        control_vector_candidate = True
        control_vector_width: int | None = None
        try:
            for _i in range(n_tensors):
                tensor = self._read_tensor_info(f, validation_budget, result, record_checks=True)
                if tensor is None:
                    control_vector_candidate = False
                    continue
                if tensor_data_section_out_of_bounds:
                    continue
                if control_vector_candidate:
                    control_vector = self._control_vector_tensor(tensor, tensor_data_start, file_size)
                    if control_vector is None or (
                        control_vector_width is not None and control_vector[0] != control_vector_width
                    ):
                        control_vector_candidate = False
                    else:
                        control_vector_width, layer_index = control_vector
                        if control_vector_width * layer_index > _INT32_MAX:
                            self._report_control_vector_overflow(tensor, control_vector_width, layer_index, result)
                if previous_tensor is not None:
                    self._validate_tensor_info(
                        previous_tensor,
                        next_offset=tensor.offset,
                        tensor_data_start=tensor_data_start,
                        file_size=file_size,
                        tensor_data_alignment=tensor_data_alignment,
                        result=result,
                    )
                previous_tensor = tensor

            if previous_tensor is not None:
                self._validate_tensor_info(
                    previous_tensor,
                    next_offset=None,
                    tensor_data_start=tensor_data_start,
                    file_size=file_size,
                    tensor_data_alignment=tensor_data_alignment,
                    result=result,
                )
        except _GgufTensorLimitExceeded as e:
            self._report_tensor_limit(result, n_tensors, message=str(e))
            return
        except Exception as e:
            result.add_check(
                name="GGUF Tensor Parsing",
                passed=False,
                message=f"GGUF tensor parse error: {e}",
                severity=IssueSeverity.INFO,
                location=self.current_file_path,
                details={"error": str(e), "error_type": type(e).__name__},
                rule_code="S902",
            )
            self._mark_inconclusive(result, GGUF_PARSE_INCONCLUSIVE_REASON)
            return

        if tensor_data_section_out_of_bounds:
            return

        logical_end = metadata_end
        if previous_tensor is not None:
            logical_end = file_size
            type_info = _GGML_TYPE_INFO.get(previous_tensor.tensor_type)
            if type_info is not None and all(0 < dimension <= 2**31 for dimension in previous_tensor.dims):
                block_size, type_size = type_info
                tensor_abs_start = tensor_data_start + previous_tensor.offset
                available_bytes = max(0, file_size - tensor_abs_start)
                max_elements = (available_bytes // type_size) * block_size
                element_count = 1
                for dimension in previous_tensor.dims:
                    if element_count > max_elements // dimension:
                        break
                    element_count *= dimension
                else:
                    tensor_size = ((element_count + block_size - 1) // block_size) * type_size
                    logical_end = tensor_abs_start + tensor_size
        elif n_tensors > 0:
            logical_end = file_size

        self._validate_trailing_content(
            f,
            file_size,
            result,
            logical_end=logical_end,
            tensor_data_alignment=tensor_data_alignment,
            is_zip_polyglot=is_zip_polyglot,
        )
        result.bytes_scanned = max(result.bytes_scanned, f.tell())

    def _scan_zip_polyglot(self, result: ScanResult, *, format_name: str = "GGUF") -> bool:
        """Inspect ZIP members even when GGUF/GGML header parsing fails."""
        from ._archive_outcomes import mark_archive_scan_incomplete
        from .archive_dispatch import (
            _ZIP_CONTAINER_PREFLIGHT_REJECTED_PATHS_PRIVATE_METADATA_KEY,
            _mark_zip_container_dispatched,
            _mark_zip_container_preflight_rejected,
            merge_executable_zip_container_findings,
        )
        from .zip_scanner import ZipPreflightRejected, _open_preflighted_zip_handle

        archive_config = dict(self.config)
        archive_config.pop(_GGUF_CONTAINER_OWNED_TRAILING_CONFIG_KEY, None)

        preflight_accepted = False
        try:
            with _open_preflighted_zip_handle(
                self.current_file_path,
                archive_config,
                require_zip=False,
            ) as (archive_handle, preflight_entry_count):
                if preflight_entry_count is None:
                    return False
                preflight_accepted = True
                with zipfile.ZipFile(archive_handle, "r") as embedded_archive:
                    parsed_entry_count = len(embedded_archive.infolist())
        except ZipPreflightRejected as exc:
            result.merge(exc.result)
            _mark_zip_container_dispatched(result, self.current_file_path)
            _mark_zip_container_preflight_rejected(result, self.current_file_path)
            return False
        except (OSError, zipfile.BadZipFile, UnicodeError, NotImplementedError) as exc:
            if not preflight_accepted:
                return False
            result.add_check(
                name="ZIP File Format Validation",
                passed=False,
                message=f"Unable to parse ZIP archive: {self.current_file_path}",
                severity=IssueSeverity.INFO,
                rule_code="S902",
                location=self.current_file_path,
                details={
                    "path": self.current_file_path,
                    "exception": str(exc),
                    "exception_type": type(exc).__name__,
                },
            )
            mark_archive_scan_incomplete(result, "zip_analysis_incomplete")
            return False

        # Compare counts even when nested ZIP scanning is excluded.
        if parsed_entry_count != preflight_entry_count:
            result.add_check(
                name="ZIP Central Directory Preflight",
                passed=False,
                message=(
                    "ZIP central directory changed between preflight and parsing "
                    f"({preflight_entry_count} != {parsed_entry_count})"
                ),
                severity=IssueSeverity.INFO,
                rule_code="S902",
                location=self.current_file_path,
                details={
                    "preflight_entries": preflight_entry_count,
                    "parsed_entries": parsed_entry_count,
                    "analysis_incomplete": True,
                    "scan_outcome_reason": "zip_analysis_incomplete",
                },
            )
            mark_archive_scan_incomplete(result, "zip_analysis_incomplete")
            return False

        merge_executable_zip_container_findings(
            self.current_file_path,
            result,
            archive_config,
            context=f"{format_name} trailing ZIP polyglot",
        )
        rejected_paths = result._private_metadata.get(
            _ZIP_CONTAINER_PREFLIGHT_REJECTED_PATHS_PRIVATE_METADATA_KEY,
            (),
        )
        if (
            isinstance(rejected_paths, (list, tuple, set, frozenset))
            and os.path.realpath(self.current_file_path) in rejected_paths
        ):
            return False
        if parsed_entry_count == 0:
            return False

        result.add_check(
            name=f"{format_name} ZIP Polyglot Detection",
            passed=False,
            message=f"{format_name} file is also a valid ZIP archive and may contain hidden archive content",
            severity=IssueSeverity.CRITICAL,
            location=self.current_file_path,
            details={"embedded_format": "zip"},
            rule_code="S908",
        )
        return True

    def _validate_trailing_content(
        self,
        f: BinaryIO,
        file_size: int,
        result: ScanResult,
        *,
        logical_end: int,
        tensor_data_alignment: int,
        is_zip_polyglot: bool,
    ) -> None:
        """Inspect unexplained bytes without letting file-controlled alignment hide content."""
        trailing_size = file_size - logical_end
        if trailing_size <= 0 and not is_zip_polyglot:
            return

        padding_limit = min(tensor_data_alignment, self.MAX_TRAILING_PADDING_BYTES)
        if 0 < trailing_size <= padding_limit and not is_zip_polyglot:
            position = f.tell()
            f.seek(logical_end)
            padding = f.read(trailing_size)
            f.seek(position)
            if len(padding) == trailing_size and not any(padding):
                return

        if (
            not is_zip_polyglot
            and self.config.get(_GGUF_CONTAINER_OWNED_TRAILING_CONFIG_KEY) is _GGUF_CONTAINER_OWNED_TRAILING_TOKEN
        ):
            return

        details: dict[str, Any] = {
            "logical_end": logical_end,
            "trailing_bytes": trailing_size,
            "alignment_tolerance": padding_limit,
            "declared_alignment": tensor_data_alignment,
        }
        if is_zip_polyglot:
            details["embedded_format"] = "zip"

        if trailing_size > 0:
            result.add_check(
                name="GGUF Trailing Content Validation",
                passed=False,
                message=f"GGUF file contains {trailing_size} unexplained bytes after its declared content",
                severity=IssueSeverity.WARNING,
                location=self.current_file_path,
                details=details,
                rule_code="S902",
            )

    @staticmethod
    def _tensor_metadata_summary(tensor: _GgufTensorInfo) -> dict[str, Any]:
        return {"name": tensor.name, "type": tensor.tensor_type, "dims": list(tensor.dims)}

    @staticmethod
    def _control_vector_tensor(tensor: _GgufTensorInfo, data_start: int, file_size: int) -> tuple[int, int] | None:
        if tensor.tensor_type != 0 or not tensor.dims or any(dim != 1 for dim in tensor.dims[1:]):
            return None
        width = tensor.dims[0]
        match = _CONTROL_VECTOR_LAYER.match(tensor.name)
        if match is None or not 0 < width <= _INT32_MAX or data_start + tensor.offset + width * 4 > file_size:
            return None
        layer_index = int(match.group(1))
        return (width, layer_index) if layer_index <= _INT32_MAX else None

    def _report_control_vector_overflow(
        self, tensor: _GgufTensorInfo, width: int, layer_index: int, result: ScanResult
    ) -> None:
        description = get_cve_2026_126974_explanation()
        result.add_check(
            name="CVE-2026-126974: Control Vector Integer Overflow",
            passed=False,
            message=f"CVE-2026-126974: control tensor {tensor.name} overflows the llama.cpp layer buffer calculation",
            severity=IssueSeverity.CRITICAL,
            location=self.current_file_path,
            details={
                "cve_id": "CVE-2026-126974",
                "cvss": 7.8,
                "cwe": "CWE-190",
                "description": description,
                "remediation": "Update llama.cpp to include PR #31336. Do not load this GGUF as a control vector.",
                "tensor_name": tensor.name,
                "embedding_width": width,
                "layer_index": layer_index,
            },
            why=description,
            rule_code="S804",
        )

    def _read_tensor_info(
        self,
        f: BinaryIO,
        budget: _GgufByteBudget,
        result: ScanResult,
        *,
        record_checks: bool,
    ) -> _GgufTensorInfo | None:
        t_name = self._read_string(f, budget=budget)
        (nd,) = struct.unpack("<I", self._read_bytes(f, 4, budget))

        if nd > 1000:
            if record_checks:
                result.add_check(
                    name="Tensor Dimension Validation",
                    passed=False,
                    message=f"Tensor {t_name} has excessive dimensions ({nd}), skipping for security",
                    rule_code="S804",
                    severity=IssueSeverity.CRITICAL,
                    location=self.current_file_path,
                    details={"tensor_name": t_name, "dimensions": nd, "max_allowed": 1000},
                )
            budget.consume(nd * 8 + 4 + 8)
            f.seek(nd * 8 + 4 + 8, os.SEEK_CUR)
            return None

        if nd > 8 and record_checks:
            result.add_check(
                name="Tensor Dimension Count Check",
                passed=False,
                message=f"Tensor {t_name} has suspicious number of dimensions: {nd}",
                severity=IssueSeverity.WARNING,
                location=self.current_file_path,
                details={"tensor_name": t_name, "dimensions": nd, "max_normal": 8},
                rule_code="S804",
            )

        dims = tuple(struct.unpack("<Q", self._read_bytes(f, 8, budget))[0] for _ in range(nd))
        (tensor_type,) = struct.unpack("<I", self._read_bytes(f, 4, budget))
        (offset,) = struct.unpack("<Q", self._read_bytes(f, 8, budget))
        return _GgufTensorInfo(name=t_name, dims=dims, tensor_type=tensor_type, offset=offset)

    def _validate_tensor_info(
        self,
        tensor: _GgufTensorInfo,
        *,
        next_offset: int | None,
        tensor_data_start: int,
        file_size: int,
        tensor_data_alignment: int,
        result: ScanResult,
    ) -> None:
        try:
            nelements = 1
            for dimension in tensor.dims:
                if dimension <= 0 or dimension > 2**31:
                    result.add_check(
                        name="Tensor Dimension Value Validation",
                        passed=False,
                        message=f"Tensor {tensor.name} has invalid dimension: {dimension}",
                        severity=IssueSeverity.INFO,
                        location=self.current_file_path,
                        details={"tensor_name": tensor.name, "invalid_dimension": dimension},
                        rule_code="S902",
                    )
                    self._mark_inconclusive(result, GGUF_STRUCTURE_INCONCLUSIVE_REASON)
                    return
                nelements *= dimension

            info = _GGML_TYPE_INFO.get(tensor.tensor_type)
            if info is None:
                result.add_check(
                    name="Tensor Type Validation",
                    passed=False,
                    message=f"Tensor {tensor.name} uses unknown GGML type {tensor.tensor_type}",
                    severity=IssueSeverity.INFO,
                    location=self.current_file_path,
                    details={"tensor_name": tensor.name, "tensor_type": tensor.tensor_type},
                    rule_code="S902",
                )
                self._mark_inconclusive(result, GGUF_STRUCTURE_INCONCLUSIVE_REASON)
                return

            blck, ts = info
            estimated_size = ((nelements + blck - 1) // blck) * ts

            if estimated_size > self.max_uncompressed:
                result.add_check(
                    name="Tensor Size Limit Check",
                    passed=False,
                    message=f"Tensor {tensor.name} estimated size ({estimated_size}) exceeds limit",
                    rule_code="S902",
                    severity=IssueSeverity.CRITICAL,
                    location=self.current_file_path,
                    details={
                        "tensor_name": tensor.name,
                        "estimated_size": estimated_size,
                        "limit": self.max_uncompressed,
                    },
                )

            # ggml stores whole blocks per row, so it rejects a tensor whose first
            # dimension is not a multiple of the block size even when its total is.
            row_width = tensor.dims[0] if tensor.dims else 1
            if row_width % blck != 0:
                result.add_check(
                    name="Tensor Block Alignment Check",
                    passed=False,
                    message=f"Tensor {tensor.name} not aligned to block size {blck}",
                    severity=IssueSeverity.WARNING,
                    location=self.current_file_path,
                    details={
                        "tensor_name": tensor.name,
                        "block_size": blck,
                        "elements": nelements,
                        "row_width": row_width,
                    },
                    rule_code="S804",
                )

            row_group = _GGML_INTERLEAVED_ROW_GROUPS.get(tensor.tensor_type)
            # Interleaved groups stay within each matrix, including in batched tensors.
            rows = tensor.dims[1] if len(tensor.dims) > 1 else 1
            if row_group is not None and rows % row_group != 0:
                result.add_check(
                    name="Tensor Block Alignment Check",
                    passed=False,
                    message=f"Tensor {tensor.name} not aligned to its {row_group}-row block groups",
                    severity=IssueSeverity.WARNING,
                    location=self.current_file_path,
                    details={
                        "tensor_name": tensor.name,
                        "block_size": blck,
                        "elements": nelements,
                        "rows": rows,
                        "row_group": row_group,
                    },
                    rule_code="S804",
                )

            expected = ((nelements + blck - 1) // blck) * ts
            tensor_abs_start = tensor_data_start + tensor.offset
            tensor_abs_end = tensor_abs_start + expected
            offset_overflows_uint64 = tensor.offset > _UINT64_MAX - tensor_data_start
            end_overflows_uint64 = tensor_abs_start > _UINT64_MAX - expected

            if (
                offset_overflows_uint64
                or end_overflows_uint64
                or tensor_abs_start > file_size
                or tensor_abs_end > file_size
            ):
                result.add_check(
                    name="Tensor Data Bounds Check",
                    passed=False,
                    message=f"Tensor {tensor.name} data extends outside file bounds",
                    severity=IssueSeverity.WARNING,
                    location=self.current_file_path,
                    details={
                        "tensor_name": tensor.name,
                        "offset": tensor.offset,
                        "expected": expected,
                        "tensor_data_start": tensor_data_start,
                        "tensor_abs_start": tensor_abs_start,
                        "tensor_abs_end": tensor_abs_end,
                        "file_size": file_size,
                        "offset_overflows_uint64": offset_overflows_uint64,
                        "end_overflows_uint64": end_overflows_uint64,
                    },
                    rule_code="S902",
                )
                return

            if next_offset is not None:
                if next_offset < tensor.offset:
                    result.add_check(
                        name="Tensor Offset Order Validation",
                        passed=False,
                        message=f"Non-monotonic offsets for tensor {tensor.name}",
                        severity=IssueSeverity.WARNING,
                        location=self.current_file_path,
                        details={"current_offset": tensor.offset, "next_offset": next_offset},
                    )
                    return
                actual = next_offset - tensor.offset
            else:
                actual = file_size - tensor_abs_start

            if abs(expected - actual) > tensor_data_alignment:
                result.add_check(
                    name="Tensor Size Consistency Check",
                    passed=False,
                    message=f"Size mismatch for tensor {tensor.name}",
                    severity=IssueSeverity.WARNING,
                    location=self.current_file_path,
                    details={
                        "tensor_name": tensor.name,
                        "expected": expected,
                        "actual": actual,
                        "alignment_tolerance": tensor_data_alignment,
                    },
                    rule_code="S902",
                )
        except (OverflowError, ValueError) as e:
            result.add_check(
                name="Tensor Validation Error",
                passed=False,
                message=f"Error validating tensor {tensor.name}: {e}",
                severity=IssueSeverity.INFO,
                location=self.current_file_path,
                details={"tensor_name": tensor.name, "error": str(e)},
                rule_code="S804",
            )
            self._mark_inconclusive(result, GGUF_STRUCTURE_INCONCLUSIVE_REASON)

    def _scan_ggml(
        self,
        f: BinaryIO,
        file_size: int,
        magic: bytes,
        result: ScanResult,
    ) -> None:
        """Basic GGML file validation with security checks."""
        self._scan_zip_polyglot(result, format_name="GGML")
        result.metadata["format"] = "ggml"
        result.metadata["magic"] = magic.decode("ascii", "ignore")
        result.bytes_scanned = max(result.bytes_scanned, file_size)

        if file_size < 32:
            result.add_check(
                name="GGML File Size Validation",
                passed=False,
                message="File too small to be valid GGML",
                severity=IssueSeverity.INFO,
                location=self.current_file_path,
                details={"file_size": file_size, "min_required": 32},
                rule_code="S1005",  # Invalid signature/corrupted file
            )
            self._mark_inconclusive(result, GGUF_PARSE_INCONCLUSIVE_REASON)
            return

        # Basic heuristic validation
        try:
            version_bytes = f.read(4)
            if len(version_bytes) < 4:
                result.add_check(
                    name="GGML Header Integrity Check",
                    passed=False,
                    message="Truncated GGML header",
                    severity=IssueSeverity.INFO,
                    location=self.current_file_path,
                    details={"header_bytes_read": len(version_bytes), "expected": 4},
                    rule_code="S902",
                )
                self._mark_inconclusive(result, GGUF_PARSE_INCONCLUSIVE_REASON)
                return

            version = struct.unpack("<I", version_bytes)[0]
            result.metadata["version"] = version

            if version > 10000:  # Reasonable upper bound
                result.add_check(
                    name="GGML Version Check",
                    passed=False,
                    message=f"Suspicious GGML version: {version}",
                    severity=IssueSeverity.WARNING,
                    location=self.current_file_path,
                    details={"version": version, "max_expected": 10000},
                    rule_code="S902",
                )
        except Exception as e:
            result.add_check(
                name="GGML Header Parsing",
                passed=False,
                message=f"Error parsing GGML header: {e}",
                severity=IssueSeverity.CRITICAL,
                location=self.current_file_path,
                details={"error": str(e), "error_type": type(e).__name__},
                rule_code="S902",
            )

    def _read_value(
        self,
        f: BinaryIO,
        vtype: int,
        *,
        array_depth: int = 0,
        array_items_read: list[int] | None = None,
        byte_budget: _GgufByteBudget | None = None,
    ) -> Any:
        """Read a value of the specified type with security checks."""
        if vtype == 0:  # UINT8
            return struct.unpack("<B", self._read_bytes(f, 1, byte_budget))[0]
        if vtype == 1:  # INT8
            return struct.unpack("<b", self._read_bytes(f, 1, byte_budget))[0]
        if vtype == 2:  # UINT16
            return struct.unpack("<H", self._read_bytes(f, 2, byte_budget))[0]
        if vtype == 3:  # INT16
            return struct.unpack("<h", self._read_bytes(f, 2, byte_budget))[0]
        if vtype == 4:  # UINT32
            return struct.unpack("<I", self._read_bytes(f, 4, byte_budget))[0]
        if vtype == 5:  # INT32
            return struct.unpack("<i", self._read_bytes(f, 4, byte_budget))[0]
        if vtype == 6:  # FLOAT32
            return struct.unpack("<f", self._read_bytes(f, 4, byte_budget))[0]
        if vtype == 7:  # BOOL
            return struct.unpack("<B", self._read_bytes(f, 1, byte_budget))[0] != 0
        if vtype == 8:  # STRING
            return self._read_string(f, budget=byte_budget)
        if vtype == 9:  # ARRAY
            subtype = struct.unpack("<I", self._read_bytes(f, 4, byte_budget))[0]
            (count,) = struct.unpack("<Q", self._read_bytes(f, 8, byte_budget))
            next_depth = array_depth + 1
            if next_depth > self.max_metadata_array_depth:
                raise _GgufMetadataLimitExceeded(
                    f"Metadata array depth {next_depth} exceeds limit {self.max_metadata_array_depth}"
                )
            if count > self.max_metadata_array_items:
                raise _GgufMetadataLimitExceeded(
                    f"Metadata array item count {count} exceeds per-array limit {self.max_metadata_array_items}"
                )

            if array_items_read is None:
                array_items_read = [0]
            if count > self.max_total_metadata_array_items - array_items_read[0]:
                raise _GgufMetadataLimitExceeded(
                    f"Metadata array item count exceeds aggregate limit {self.max_total_metadata_array_items}"
                )
            array_items_read[0] += count
            return [
                self._read_value(
                    f,
                    subtype,
                    array_depth=next_depth,
                    array_items_read=array_items_read,
                    byte_budget=byte_budget,
                )
                for _ in range(count)
            ]
        if vtype == 10:  # UINT64
            return struct.unpack("<Q", self._read_bytes(f, 8, byte_budget))[0]
        if vtype == 11:  # INT64
            return struct.unpack("<q", self._read_bytes(f, 8, byte_budget))[0]
        if vtype == 12:  # FLOAT64
            return struct.unpack("<d", self._read_bytes(f, 8, byte_budget))[0]

        raise ValueError(f"Unknown metadata type {vtype}")

    @staticmethod
    def _is_chat_template_key(key: str) -> bool:
        return key == "tokenizer.chat_template" or key.startswith("tokenizer.chat_template.")

    @staticmethod
    def _is_inert_tokenizer_array_key(key: str, value: Any) -> bool:
        return key in _GGUF_INERT_TOKENIZER_ARRAY_KEYS and isinstance(value, list)

    def _metadata_report_view(self, metadata: dict[str, Any]) -> tuple[dict[str, Any], dict[str, dict[str, int]]]:
        reported: dict[str, Any] = {}
        truncation: dict[str, dict[str, int]] = {}
        limit = self.max_reported_tokenizer_metadata_array_items

        for key, value in metadata.items():
            if key in _GGUF_REPORT_BOUNDED_TOKENIZER_ARRAY_KEYS and isinstance(value, list) and len(value) > limit:
                reported[key] = value[:limit]
                truncation[key] = {
                    "original_count": len(value),
                    "reported_count": limit,
                    "truncated_count": len(value) - limit,
                    "max_reported_items": limit,
                }
                continue
            reported[key] = value

        return reported, truncation

    def _metadata_for_reporting(self, metadata: dict[str, Any], result: ScanResult) -> dict[str, Any]:
        reported, truncation = self._metadata_report_view(metadata)
        if truncation:
            result.metadata["metadata_arrays_truncated"] = True
            result.metadata["metadata_array_truncation"] = truncation
            result.metadata["max_reported_tokenizer_metadata_array_items"] = (
                self.max_reported_tokenizer_metadata_array_items
            )

        return reported

    @staticmethod
    def _metadata_decode_variants(value: str) -> tuple[str, ...]:
        variants: list[str] = []
        current = value
        for _ in range(3):
            if current not in variants:
                variants.append(current)
            decoded = unquote(current)
            if decoded == current:
                break
            current = decoded
        if current not in variants:
            variants.append(current)
        return tuple(variants)

    @classmethod
    def _contains_path_traversal(cls, value: str) -> bool:
        for candidate in cls._metadata_decode_variants(value):
            if ".." not in candidate:
                continue
            normalized = candidate.replace("\\", "/")
            if normalized == ".." or normalized.startswith("../") or normalized.endswith("/..") or "/../" in normalized:
                return True
        return False

    @staticmethod
    def _shell_command_segments(value: str) -> list[list[str]]:
        value = _GGUF_SHELL_IFS_PATTERN.sub(" ", value)
        segments: list[list[str]] = []
        current_segment: list[str] = []
        current_word: list[str] = []
        quote: str | None = None

        for character in value:
            if quote is not None:
                if character == quote:
                    quote = None
                    continue
                current_word.append(character)
                continue
            if character in {"'", '"'}:
                quote = character
                continue
            if character in "\r\n":
                if current_word:
                    current_segment.append("".join(current_word))
                    current_word = []
                if current_segment:
                    segments.append(current_segment)
                    current_segment = []
                continue
            if character.isspace():
                if current_word:
                    current_segment.append("".join(current_word))
                    current_word = []
                continue
            if character in _GGUF_SHELL_SEGMENT_SEPARATORS:
                if current_word:
                    current_segment.append("".join(current_word))
                    current_word = []
                if current_segment:
                    segments.append(current_segment)
                    current_segment = []
                continue
            current_word.append(character)

        if current_word:
            current_segment.append("".join(current_word))
        if current_segment:
            segments.append(current_segment)
        return segments

    @staticmethod
    def _is_documentation_metadata_key(key: str) -> bool:
        lowered = key.lower()
        return any(
            marker in lowered
            for marker in (
                "description",
                "documentation",
                "instructions",
                "readme",
                "model_card",
                "license",
                "author",
            )
        )

    @classmethod
    def _metadata_value_looks_like_documentation(cls, key: str, value: str) -> bool:
        if not cls._is_documentation_metadata_key(key):
            return False

        lines = [line.strip() for line in value.splitlines() if line.strip()]
        if not lines:
            return False

        doc_lines = 0
        in_fence = False
        fenced_lines: list[str] = []
        possible_evidence_lines: list[str] = []
        for line in lines:
            lowered = line.lower()
            if lowered.startswith(("```", "~~~")):
                if in_fence:
                    fenced_text = "\n".join(fenced_lines)
                    if cls._text_contains_actionable_fenced_evidence(fenced_text):
                        return False
                    doc_lines += len(fenced_lines)
                    fenced_lines = []
                in_fence = not in_fence
                doc_lines += 1
                continue
            if in_fence:
                fenced_lines.append(line)
                continue
            if lowered.startswith(("#", "//", "*", "-", ">")) or cls._line_looks_like_documentation(lowered):
                if cls._line_contains_security_evidence(line):
                    if cls._text_contains_only_benign_documentation_fetch(line):
                        doc_lines += 1
                    else:
                        possible_evidence_lines.append(line)
                    continue
                doc_lines += 1
                continue
            if cls._line_may_contain_security_evidence(lowered):
                possible_evidence_lines.append(line)

        if in_fence:
            fenced_text = "\n".join(fenced_lines)
            if cls._text_contains_actionable_fenced_evidence(fenced_text):
                return False
            doc_lines += len(fenced_lines)

        if doc_lines <= len(lines) / 2:
            return False

        if not possible_evidence_lines:
            return True

        possible_evidence_text = "\n".join(possible_evidence_lines)
        if not cls._line_contains_security_evidence(possible_evidence_text):
            return True
        return cls._text_contains_only_benign_documentation_fetch(possible_evidence_text)

    @classmethod
    def _line_may_contain_security_evidence(cls, lowered_line: str) -> bool:
        if any(
            marker in lowered_line
            for marker in (
                "..",
                "curl",
                "invoke-restmethod",
                "irm",
                "wget",
                "invoke-webrequest",
                "iwr",
                "http://",
                "https://",
                "ftp://",
                "requests.",
                "httpx.",
                "urllib",
                "urlopen",
                "urlretrieve",
                "fetch",
                "subprocess",
                "os.system",
                "os.popen",
                "eval(",
                "exec(",
                "__import__(",
                "bash",
                "powershell",
                "pwsh",
                "cmd",
            )
        ):
            return True

        return any(
            cls._has_token_boundary(lowered_line, position, "rm")
            for position in cls._iter_substring_positions(lowered_line, "rm")
        )

    @classmethod
    def _text_contains_actionable_fenced_evidence(cls, text: str) -> bool:
        if not cls._line_contains_security_evidence(text):
            return False
        return not cls._text_contains_only_benign_documentation_fetch(text)

    @classmethod
    def _line_contains_security_evidence(cls, line: str) -> bool:
        return (
            cls._contains_path_traversal(line)
            or cls._destructive_rm_pattern(line)
            or cls._shell_remote_fetch_pattern(line) is not None
            or cls._network_api_remote_fetch_pattern(line) is not None
            or cls._metadata_command_pattern(line) is not None
        )

    @classmethod
    def _text_contains_only_benign_documentation_fetch(cls, text: str) -> bool:
        if (
            cls._contains_path_traversal(text)
            or cls._destructive_rm_pattern(text)
            or cls._metadata_command_pattern(text) is not None
            or cls._text_pipes_to_execution_sink(text)
        ):
            return False
        if cls._shell_remote_fetch_pattern(text) is None and cls._network_api_remote_fetch_pattern(text) is None:
            return False
        return cls._text_contains_only_documentation_reference_urls(text)

    @staticmethod
    def _is_documentation_reference_url(url: str) -> bool:
        _scheme, separator, remainder = url.lower().partition("://")
        if not separator:
            return False
        hostname = remainder.split("/", 1)[0].split(":", 1)[0]
        return hostname in _GGUF_DOCUMENTATION_URL_HOSTS

    @classmethod
    def _text_contains_only_documentation_reference_urls(cls, text: str) -> bool:
        saw_url = False
        for match in _GGUF_REMOTE_URL_PATTERN.finditer(text):
            saw_url = True
            if not cls._is_documentation_reference_url(match.group(0).rstrip(".,;:")):
                return False
        return saw_url

    @staticmethod
    def _line_looks_like_documentation(lowered_line: str) -> bool:
        return lowered_line.startswith(
            (
                "example:",
                "examples:",
                "documentation:",
                "instructions:",
                "model card",
                "repository instructions:",
                "usage:",
            )
        ) or any(
            marker in lowered_line
            for marker in (
                " example is documentation",
                " examples are documented",
                " examples are listed",
                " model card ",
            )
        )

    @classmethod
    def _text_may_contain_execution_sink(cls, value_lower: str) -> bool:
        for command in _GGUF_EXECUTION_SINK_COMMANDS:
            for position in cls._iter_substring_positions(value_lower, command):
                if cls._has_token_boundary(value_lower, position, command):
                    return True
        return False

    @classmethod
    def _text_pipes_to_execution_sink(cls, text: str) -> bool:
        for piped_part in text.split("|")[1:]:
            segments = cls._shell_command_segments(piped_part)
            if segments and cls._segment_starts_with_execution_sink(segments[0]):
                return True
        return False

    @classmethod
    def _segment_starts_with_execution_sink(cls, words: list[str]) -> bool:
        index = 0
        while index < len(words):
            word = words[index]
            command_name = cls._shell_command_name(word)
            if command_name in _GGUF_DESTRUCTIVE_COMMAND_PREFIXES:
                index += 1
                if command_name == "timeout":
                    index = cls._skip_timeout_prefix_arguments(words, index)
                    continue
                index = cls._skip_command_prefix_arguments(command_name, words, index)
                continue
            if "=" in word and not word.startswith("-"):
                index += 1
                continue
            break

        return index < len(words) and cls._shell_command_name(words[index]) in _GGUF_EXECUTION_SINK_COMMANDS

    @staticmethod
    def _shell_command_name(word: str) -> str:
        command = word.strip("\"'").replace("\\", "/").rsplit("/", 1)[-1]
        if command.endswith(".exe"):
            return command[:-4]
        return command.lower()

    @staticmethod
    def _is_destructive_rm_target(word: str) -> bool:
        target = word.strip("\"'").replace("\\", "/")
        return bool(target)

    @staticmethod
    def _rm_option_flags(word: str) -> tuple[bool, bool]:
        option = word.lower().split("=", 1)[0]
        if option in {"--recursive", "--force"}:
            return option == "--recursive", option == "--force"
        if option.startswith("--"):
            return False, False
        short_options = option.lstrip("-")
        return "r" in short_options, "f" in short_options

    @staticmethod
    def _is_timeout_duration(word: str) -> bool:
        return bool(_GGUF_TIMEOUT_DURATION_PATTERN.fullmatch(word.strip("\"'")))

    @classmethod
    def _skip_timeout_prefix_arguments(cls, words: list[str], index: int) -> int:
        while index < len(words):
            word = words[index]
            option = word.split("=", 1)[0]
            if option in _GGUF_TIMEOUT_OPTIONS_WITH_VALUE:
                index += 1 if "=" in word else 2
                continue
            if word.startswith("-"):
                index += 1
                continue
            if cls._is_timeout_duration(word):
                return index + 1
            return index
        return index

    @staticmethod
    def _skip_command_prefix_arguments(command_name: str, words: list[str], index: int) -> int:
        while index < len(words):
            word = words[index]
            option = word.split("=", 1)[0]
            if word.startswith("-"):
                if command_name in {"sudo", "doas"} and option in _GGUF_PREFIX_OPTIONS_WITH_VALUE:
                    index += 1 if "=" in word else 2
                    continue
                index += 1
                continue
            if "=" in word:
                index += 1
                continue
            break
        return index

    @classmethod
    def _destructive_rm_segment(cls, words: list[str]) -> bool:
        index = 0
        while index < len(words):
            word = words[index]
            command_name = cls._shell_command_name(word)
            if command_name in _GGUF_DESTRUCTIVE_COMMAND_PREFIXES:
                index += 1
                if command_name == "timeout":
                    index = cls._skip_timeout_prefix_arguments(words, index)
                    continue
                index = cls._skip_command_prefix_arguments(command_name, words, index)
                continue
            if "=" in word and not word.startswith("-"):
                index += 1
                continue
            break

        if index >= len(words) or cls._shell_command_name(words[index]) != "rm":
            return False

        has_recursive = False
        has_force = False
        has_target = False
        index += 1
        while index < len(words):
            word = words[index]
            if word.startswith("-"):
                option_recursive, option_force = cls._rm_option_flags(word)
                has_recursive = has_recursive or option_recursive
                has_force = has_force or option_force
            else:
                has_target = has_target or cls._is_destructive_rm_target(word)
            index += 1

        return has_recursive and has_force and has_target

    @classmethod
    def _destructive_rm_pattern(cls, value: str) -> bool:
        value_lower = value.lower()
        if "rm" not in value_lower:
            return False
        return any(cls._destructive_rm_segment(segment) for segment in cls._shell_command_segments(value_lower))

    @staticmethod
    def _iter_substring_positions(value: str, needle: str) -> Iterable[int]:
        start = 0
        while True:
            position = value.find(needle, start)
            if position == -1:
                return
            yield position
            start = position + 1

    @staticmethod
    def _previous_nonspace_character(value: str, position: int) -> str:
        index = position - 1
        while index >= 0 and value[index].isspace():
            index -= 1
        return value[index] if index >= 0 else ""

    @staticmethod
    def _next_nonspace_position(value: str, position: int) -> int:
        index = position
        while index < len(value) and value[index].isspace():
            index += 1
        return index

    @staticmethod
    def _has_python_identifier_boundary(value: str, position: int, token: str) -> bool:
        before = value[position - 1] if position else ""
        after_position = position + len(token)
        after = value[after_position] if after_position < len(value) else ""
        if before and (before.isalnum() or before == "_"):
            return False
        return not (after and (after.isalnum() or after == "_"))

    @classmethod
    def _standalone_python_exec_call_pattern(cls, value: str) -> str | None:
        value_lower = value.lower()
        for call_name in _GGUF_PYTHON_EXEC_CALLS:
            for position in cls._iter_substring_positions(value_lower, call_name):
                if not cls._has_python_identifier_boundary(value_lower, position, call_name):
                    continue
                if cls._previous_nonspace_character(value_lower, position) == ".":
                    continue
                open_position = cls._next_nonspace_position(value_lower, position + len(call_name))
                if open_position < len(value_lower) and value_lower[open_position] == "(":
                    return "python_command_api"
        return None

    @classmethod
    def _metadata_command_pattern(cls, value: str) -> str | None:
        value_lower = value.lower()
        if not any(marker in value_lower for marker in _GGUF_METADATA_COMMAND_API_PREFILTERS) and not (
            cls._text_may_contain_execution_sink(value_lower)
        ):
            return None
        for pattern_name, pattern in _GGUF_METADATA_COMMAND_PATTERNS:
            if pattern.search(value):
                return pattern_name
        if cls._shell_execution_command_pattern(value):
            return "shell_command"
        return cls._standalone_python_exec_call_pattern(value)

    @staticmethod
    def _shell_execution_payload_option(command: str, word: str) -> bool:
        option = word.strip("\"'").lower().split("=", 1)[0]
        if command in {"cmd", "powershell", "pwsh"}:
            return option in {"/c", "-c", "-command", "-encodedcommand"}
        return option in {"-c", "-e"}

    @classmethod
    def _shell_execution_command_pattern(cls, value: str) -> bool:
        value_lower = value.lower()
        if not any(command in value_lower for command in _GGUF_EXECUTION_SINK_COMMANDS):
            return False

        for segment in cls._shell_command_segments(value_lower):
            index = 0
            while index < len(segment):
                command_name = cls._shell_command_name(segment[index])
                if command_name in _GGUF_DESTRUCTIVE_COMMAND_PREFIXES:
                    index += 1
                    if command_name == "timeout":
                        index = cls._skip_timeout_prefix_arguments(segment, index)
                        continue
                    index = cls._skip_command_prefix_arguments(command_name, segment, index)
                    continue
                if "=" in segment[index] and not segment[index].startswith("-"):
                    index += 1
                    continue
                break

            if index + 1 < len(segment):
                command_name = cls._shell_command_name(segment[index])
                if command_name in _GGUF_EXECUTION_SINK_COMMANDS and cls._shell_execution_payload_option(
                    command_name,
                    segment[index + 1],
                ):
                    return True
        return False

    @staticmethod
    def _is_remote_url_token(word: str) -> bool:
        token = word.strip("\"'<>[]{}(),")
        return any(token.lower().startswith(scheme) for scheme in _GGUF_REMOTE_URL_SCHEMES)

    @classmethod
    def _shell_url_variable_name(cls, word: str) -> str | None:
        if "=" not in word or word.startswith("-"):
            return None
        name, value = word.split("=", 1)
        name = name.strip("\"'")
        if _GGUF_SHELL_VARIABLE_NAME_PATTERN.fullmatch(name) and cls._is_remote_url_token(value):
            return name
        return None

    @classmethod
    def _shell_url_variable_names(cls, words: list[str]) -> set[str]:
        names: set[str] = set()
        for word in words:
            name = cls._shell_url_variable_name(word)
            if name is not None:
                names.add(name)
        return names

    @staticmethod
    def _shell_word_references_variable(word: str, names: set[str]) -> bool:
        if not names:
            return False

        token = word.strip("\"'<>[](),")
        if token.startswith("${"):
            close_position = token.find("}", 2)
            if close_position == -1:
                return False
            name = token[2:close_position]
            return name in names

        if not token.startswith("$"):
            return False

        name_chars: list[str] = []
        for character in token[1:]:
            if character.isalnum() or character == "_":
                name_chars.append(character)
                continue
            break
        return "".join(name_chars) in names

    @staticmethod
    def _fetch_short_options_with_value(command: str) -> frozenset[str]:
        if command == "curl":
            return _GGUF_CURL_FETCH_SHORT_OPTIONS_WITH_VALUE
        if command == "wget":
            return _GGUF_WGET_FETCH_SHORT_OPTIONS_WITH_VALUE
        return _GGUF_POWERSHELL_FETCH_SHORT_OPTIONS_WITH_VALUE

    @classmethod
    def _fetch_option_value_mode(cls, word: str, command: str) -> str:
        if not word.startswith("-"):
            return "none"
        if word in {"-", "--"}:
            return "none"

        normalized_word = word.lower() if command in _GGUF_POWERSHELL_FETCH_COMMANDS else word
        if normalized_word.startswith("--"):
            option_name, separator, _option_value = normalized_word.partition("=")
            if option_name in _GGUF_FETCH_OPTIONS_WITH_VALUE:
                return "attached" if separator else "separate"
            return "none"

        option_name, separator, _option_value = normalized_word.partition("=")
        if option_name in _GGUF_FETCH_OPTIONS_WITH_VALUE:
            return "attached" if separator else "separate"

        short_options = normalized_word[1:]
        value_options = cls._fetch_short_options_with_value(command)
        for index, option in enumerate(short_options):
            if option not in value_options:
                continue
            return "separate" if index == len(short_options) - 1 else "attached"
        return "none"

    @staticmethod
    def _is_fetch_destination_option_with_value(word: str, command: str) -> bool:
        option_name = word.split("=", 1)[0]
        if command in _GGUF_POWERSHELL_FETCH_COMMANDS:
            option_name = option_name.lower()
        return option_name in _GGUF_FETCH_DESTINATION_OPTIONS_WITH_VALUE

    @staticmethod
    def _is_powershell_hashtable_option(word: str, command: str) -> bool:
        return command in _GGUF_POWERSHELL_FETCH_COMMANDS and word.lower().split("=", 1)[0] == "-headers"

    @staticmethod
    def _skip_powershell_hashtable_value(words: list[str], index: int) -> int:
        if index >= len(words) or not words[index].lstrip().startswith("@{"):
            return index + 1

        depth = 0
        while index < len(words):
            word = words[index]
            depth += word.count("@{")
            depth -= word.count("}")
            index += 1
            if depth <= 0:
                return index
        return index

    @classmethod
    def _fetch_segment_has_remote_url(cls, words: list[str], command: str, shell_url_variables: set[str]) -> bool:
        same_segment_url_variables: set[str] = set()
        for command_index, word in enumerate(words):
            if cls._shell_command_name(word) != command:
                name = cls._shell_url_variable_name(word)
                if name is not None:
                    same_segment_url_variables.add(name)
                continue
            available_url_variables = shell_url_variables | same_segment_url_variables
            index = command_index + 1
            while index < len(words):
                candidate = words[index]
                if cls._is_remote_url_token(candidate) or cls._shell_word_references_variable(
                    candidate,
                    available_url_variables,
                ):
                    return True
                if candidate.startswith("-"):
                    if not any(character.isalnum() for character in candidate):
                        index += 1
                        continue
                    value_mode = cls._fetch_option_value_mode(candidate, command)
                    if value_mode == "none" and any(scheme in candidate.lower() for scheme in _GGUF_REMOTE_URL_SCHEMES):
                        return True
                    if value_mode != "none":
                        if "=" in candidate:
                            _option_name, option_value = candidate.split("=", 1)
                            if cls._is_fetch_destination_option_with_value(candidate, command) and (
                                cls._is_remote_url_token(option_value)
                                or cls._shell_word_references_variable(option_value, available_url_variables)
                            ):
                                return True
                            index += 1
                            continue
                        if value_mode == "separate":
                            index += 1
                        if (
                            value_mode == "separate"
                            and cls._is_fetch_destination_option_with_value(candidate, command)
                            and index < len(words)
                            and (
                                cls._is_remote_url_token(words[index])
                                or cls._shell_word_references_variable(words[index], available_url_variables)
                            )
                        ):
                            return True
                        if value_mode == "separate" and cls._is_powershell_hashtable_option(candidate, command):
                            index = cls._skip_powershell_hashtable_value(words, index)
                            continue
                        if value_mode == "attached":
                            index += 1
                            continue
                    index += 1
                    continue
                break
        return False

    @classmethod
    def _has_fetch_command_with_url(cls, value: str, commands: tuple[str, ...]) -> bool:
        shell_url_variables: set[str] = set()
        for segment in cls._shell_command_segments(value):
            for command in commands:
                if cls._fetch_segment_has_remote_url(segment, command, shell_url_variables):
                    return True
            shell_url_variables.update(cls._shell_url_variable_names(segment))
        return False

    @staticmethod
    def _has_remote_url(value: str) -> bool:
        value_lower = value.lower()
        return any(scheme in value_lower for scheme in _GGUF_REMOTE_URL_SCHEMES)

    @staticmethod
    def _remote_url_positions(value_lower: str) -> tuple[int, ...]:
        positions: list[int] = []
        for match in _GGUF_REMOTE_URL_PATTERN.finditer(value_lower):
            positions.append(match.start())
            if len(positions) >= _GGUF_REMOTE_URL_POSITION_LIMIT:
                break
        return tuple(positions)

    @staticmethod
    def _remote_url_positions_intersect_window(
        value_lower: str,
        positions: tuple[int, ...],
        start: int,
        end: int,
    ) -> bool:
        index = bisect_left(positions, start)
        if index < len(positions) and positions[index] < end:
            return True
        if len(positions) < _GGUF_REMOTE_URL_POSITION_LIMIT:
            return False
        return _GGUF_REMOTE_URL_PATTERN.search(value_lower, start, end) is not None

    @staticmethod
    def _has_token_boundary(value: str, position: int, token: str) -> bool:
        before = value[position - 1] if position else ""
        after_position = position + len(token)
        after = value[after_position] if after_position < len(value) else ""
        if before and (before.isalnum() or before in "._-"):
            return False
        return not (after and (after.isalnum() or after in "._-"))

    @classmethod
    def _has_network_api_boundary(cls, value: str, position: int, token: str) -> bool:
        if token == "fetch" and position > 0 and value[position - 1] == ".":
            after_position = position + len(token)
            after = value[after_position] if after_position < len(value) else ""
            return not (after and (after.isalnum() or after in "._-"))
        return cls._has_token_boundary(value, position, token)

    @staticmethod
    def _api_argument_window(value: str, after_position: int) -> str | None:
        open_position = after_position
        while open_position < len(value) and value[open_position].isspace():
            open_position += 1
        if open_position >= len(value) or value[open_position] != "(":
            return None
        end_limit = min(len(value), open_position + 2048)
        depth = 0
        quote: str | None = None
        escaped = False
        for index in range(open_position, end_limit):
            character = value[index]
            if quote is not None:
                if escaped:
                    escaped = False
                    continue
                if character == "\\":
                    escaped = True
                    continue
                if character == quote:
                    quote = None
                continue
            if character in {"'", '"'}:
                quote = character
                continue
            if character == "(":
                depth += 1
                continue
            if character == ")":
                depth -= 1
                if depth == 0:
                    return value[open_position : index + 1]
        return value[open_position:end_limit]

    @staticmethod
    def _remote_url_variable_assignments(value: str) -> _GgufRemoteUrlAssignments:
        assignments: list[tuple[int, str]] = []
        for match in _GGUF_NETWORK_URL_ASSIGNMENT_PATTERN.finditer(value):
            if len(assignments) >= _GGUF_NETWORK_REFERENCE_LIMIT:
                return _GgufRemoteUrlAssignments(tuple(assignments), match.start())
            assignments.append((match.start(), match.group("name")))
        return _GgufRemoteUrlAssignments(tuple(assignments), None)

    @staticmethod
    def _remote_url_variable_names_before(assignments: _GgufRemoteUrlAssignments, position: int) -> set[str]:
        return {name for assignment_position, name in assignments.items if assignment_position < position}

    @staticmethod
    def _remote_url_assignments_truncated_before(assignments: _GgufRemoteUrlAssignments, position: int) -> bool:
        return assignments.truncated_after_position is not None and assignments.truncated_after_position < position

    @classmethod
    def _argument_window_uses_variable(cls, argument_window: str, names: set[str]) -> bool:
        for name in names:
            if not name:
                continue
            for position in cls._iter_substring_positions(argument_window, name):
                if cls._has_token_boundary(argument_window, position, name):
                    return True
        return False

    @staticmethod
    def _argument_window_variable_names(argument_window: str) -> set[str]:
        names: set[str] = set()
        quote: str | None = None
        escaped = False
        cursor = 0
        for match in re.finditer(r"\b[a-z_][a-z0-9_]*\b", argument_window):
            for character in argument_window[cursor : match.start()]:
                if quote is not None:
                    if escaped:
                        escaped = False
                        continue
                    if character == "\\":
                        escaped = True
                        continue
                    if character == quote:
                        quote = None
                    continue
                if character in {"'", '"'}:
                    quote = character
            if quote is not None:
                cursor = match.end()
                continue
            name = match.group(0)
            if name in {"false", "none", "true"}:
                cursor = match.end()
                continue
            next_position = match.end()
            while next_position < len(argument_window) and argument_window[next_position].isspace():
                next_position += 1
            if next_position < len(argument_window) and argument_window[next_position] in {"=", "("}:
                cursor = match.end()
                continue
            names.add(name)
            cursor = match.end()
        return names

    @staticmethod
    def _hidden_remote_url_variable_assigned_before(
        value: str,
        names: set[str],
        start: int | None,
        end: int,
    ) -> bool:
        if start is None or start >= end:
            return False
        search_window = value[start:end]
        for name in names:
            pattern = re.compile(
                rf"""(?is)\b{re.escape(name)}\s*=\s*(?:[rubf]{{0,2}})?(?P<quote>['"])(?:https?|ftp)://[^'"\s<>]+(?P=quote)""",
            )
            if pattern.search(search_window):
                return True
        return False

    @staticmethod
    def _network_api_alias_tokens(value: str) -> _GgufNetworkApiAliases:
        tokens: list[str] = []
        truncated_after_position: int | None = None
        truncated_tokens: list[str] = []
        truncated_client_aliases: list[tuple[str, tuple[str, ...]]] = []
        truncated_function_aliases: list[str] = []

        def add_token(position: int, token: str) -> bool:
            nonlocal truncated_after_position
            if len(tokens) < _GGUF_NETWORK_REFERENCE_LIMIT:
                tokens.append(token)
                return False
            if truncated_after_position is None:
                truncated_after_position = position
            if len(truncated_tokens) < _GGUF_NETWORK_REFERENCE_LIMIT:
                truncated_tokens.append(token)
            return True

        for match in _GGUF_NETWORK_CLIENT_ALIAS_PATTERN.finditer(value):
            module = match.group("module")
            alias = match.group("alias")
            alias_was_truncated = False
            for method in _GGUF_NETWORK_CLIENT_ALIAS_METHODS[module]:
                alias_was_truncated = add_token(match.start(), f"{alias}.{method}") or alias_was_truncated
            if alias_was_truncated and len(truncated_client_aliases) < _GGUF_NETWORK_REFERENCE_LIMIT:
                truncated_client_aliases.append((alias, _GGUF_NETWORK_CLIENT_ALIAS_METHODS[module]))

        for match in _GGUF_URLLIB_REQUEST_ALIAS_PATTERN.finditer(value):
            alias = match.group("alias")
            alias_was_truncated = False
            for method in _GGUF_NETWORK_CLIENT_ALIAS_METHODS["urllib.request"]:
                alias_was_truncated = add_token(match.start(), f"{alias}.{method}") or alias_was_truncated
            if alias_was_truncated and len(truncated_client_aliases) < _GGUF_NETWORK_REFERENCE_LIMIT:
                truncated_client_aliases.append((alias, _GGUF_NETWORK_CLIENT_ALIAS_METHODS["urllib.request"]))

        for match in _GGUF_NETWORK_FUNCTION_IMPORT_PATTERN.finditer(value):
            module = match.group("module")
            methods = _GGUF_NETWORK_CLIENT_ALIAS_METHODS[module]
            for imported_name in match.group("imports").split(","):
                parts = imported_name.strip().split()
                if not parts:
                    continue
                function_name = parts[0]
                alias = parts[2] if len(parts) >= 3 and parts[1] == "as" else function_name
                if (
                    function_name in methods
                    and _GGUF_SHELL_VARIABLE_NAME_PATTERN.fullmatch(alias)
                    and add_token(match.start(), alias)
                    and len(truncated_function_aliases) < _GGUF_NETWORK_REFERENCE_LIMIT
                ):
                    truncated_function_aliases.append(alias)
        return _GgufNetworkApiAliases(
            tuple(tokens),
            truncated_after_position,
            tuple(truncated_tokens),
            tuple(truncated_client_aliases),
            tuple(truncated_function_aliases),
        )

    @classmethod
    def _argument_window_has_remote_variable_evidence(
        cls,
        value: str,
        argument_window: str,
        assignments: _GgufRemoteUrlAssignments,
        api_position: int,
    ) -> bool:
        remote_url_variables = cls._remote_url_variable_names_before(assignments, api_position)
        if remote_url_variables and cls._argument_window_uses_variable(argument_window, remote_url_variables):
            return True
        if not cls._remote_url_assignments_truncated_before(assignments, api_position):
            return False
        return cls._hidden_remote_url_variable_assigned_before(
            value,
            cls._argument_window_variable_names(argument_window),
            assignments.truncated_after_position,
            api_position,
        )

    @classmethod
    def _truncated_alias_remote_fetch_pattern(
        cls,
        value: str,
        aliases: _GgufNetworkApiAliases,
        assignments: _GgufRemoteUrlAssignments,
    ) -> bool:
        if aliases.truncated_after_position is None:
            return False

        for api_name in aliases.truncated_tokens:
            for api_position in cls._iter_substring_positions(value, api_name):
                if api_position < aliases.truncated_after_position:
                    continue
                if not cls._has_network_api_boundary(value, api_position, api_name):
                    continue
                argument_window = cls._api_argument_window(value, api_position + len(api_name))
                if argument_window is None:
                    continue
                if cls._has_remote_url(argument_window):
                    return True
                if cls._argument_window_has_remote_variable_evidence(value, argument_window, assignments, api_position):
                    return True
        return cls._truncated_alias_call_remote_fetch_pattern(value, aliases, assignments)

    @classmethod
    def _truncated_alias_call_remote_fetch_pattern(
        cls,
        value: str,
        aliases: _GgufNetworkApiAliases,
        assignments: _GgufRemoteUrlAssignments,
    ) -> bool:
        if aliases.truncated_after_position is None:
            return False

        checked_calls = 0
        patterns: list[re.Pattern[str]] = []
        for alias, methods in aliases.truncated_client_aliases:
            client_method_pattern = "|".join(re.escape(method) for method in methods)
            patterns.append(
                re.compile(
                    rf"""(?is)\b{re.escape(alias)}\s*\.\s*(?:{client_method_pattern})\s*\(""",
                )
            )
        if aliases.truncated_function_aliases:
            function_alias_pattern = "|".join(re.escape(alias) for alias in aliases.truncated_function_aliases)
            patterns.append(
                re.compile(
                    rf"""(?is)\b(?:{function_alias_pattern})\s*\(""",
                )
            )

        for pattern in patterns:
            for match in pattern.finditer(value, aliases.truncated_after_position):
                checked_calls += 1
                if checked_calls > _GGUF_NETWORK_REFERENCE_LIMIT:
                    return False
                argument_window = cls._api_argument_window(value, match.end() - 1)
                if argument_window is None:
                    continue
                if cls._has_remote_url(argument_window):
                    return True
                if cls._argument_window_has_remote_variable_evidence(
                    value, argument_window, assignments, match.start()
                ):
                    return True
        return False

    @classmethod
    def _shell_remote_fetch_pattern(cls, value: str) -> str | None:
        value_lower = value.lower()
        if not cls._has_remote_url(value_lower):
            return None
        if not _GGUF_SHELL_FETCH_COMMAND_PATTERN.search(value):
            return None

        for pattern_name, commands in _GGUF_METADATA_SHELL_FETCH_COMMANDS:
            if cls._has_fetch_command_with_url(value, commands):
                return pattern_name
        return None

    @classmethod
    def _network_api_remote_fetch_pattern(cls, value: str) -> str | None:
        value_lower = value.lower()
        if not cls._has_remote_url(value_lower):
            return None
        if not any(marker in value_lower for marker in _GGUF_NETWORK_API_PREFILTERS):
            return None

        remote_url_assignments = cls._remote_url_variable_assignments(value_lower)
        api_aliases = cls._network_api_alias_tokens(value_lower)
        remote_url_positions = cls._remote_url_positions(value_lower)
        for api_name in (*_GGUF_METADATA_NETWORK_APIS, *api_aliases.tokens):
            for api_position in cls._iter_substring_positions(value_lower, api_name):
                if not cls._has_network_api_boundary(value_lower, api_position, api_name):
                    continue
                after_position = api_position + len(api_name)
                has_prior_remote_assignment = bool(
                    remote_url_assignments.items and remote_url_assignments.items[0][0] < api_position
                ) or cls._remote_url_assignments_truncated_before(remote_url_assignments, api_position)
                if not has_prior_remote_assignment and not cls._remote_url_positions_intersect_window(
                    value_lower,
                    remote_url_positions,
                    after_position,
                    min(len(value_lower), after_position + 2048),
                ):
                    continue
                argument_window = cls._api_argument_window(value_lower, after_position)
                if argument_window is None:
                    continue
                if cls._has_remote_url(argument_window):
                    return "network_api"
                if cls._argument_window_has_remote_variable_evidence(
                    value_lower,
                    argument_window,
                    remote_url_assignments,
                    api_position,
                ):
                    return "network_api"
        if cls._truncated_alias_remote_fetch_pattern(value_lower, api_aliases, remote_url_assignments):
            return "network_api"
        return None

    @staticmethod
    def _oversized_chat_template_security_evidence(value: str) -> list[dict[str, Any]]:
        from .jinja2_template_scanner import Jinja2TemplateScanner

        for category, pattern in _GGUF_CHAT_TEMPLATE_METADATA_PATTERNS:
            match = pattern.search(value)
            if match is None:
                continue

            stronger = _GGUF_TEMPLATE_PROSE_PATTERNS.get(pattern.pattern)
            # Captured text can be compiled again, including through an aliased method.
            if stronger is not None and not _GGUF_TEMPLATE_COMPILER.search(value):
                # Preserve the broad signature in executable expressions, where whitespace
                # after a dot or before a call is legal. A lone quoted string is output.
                if strong_match := stronger.search(value):
                    match = pattern.search(value, strong_match.start(), strong_match.end())
                else:
                    match = None
                    for start, end in Jinja2TemplateScanner.iter_executable_tag_bounds(value):
                        match = pattern.search(value, start, end)
                        if match is None:
                            continue
                        opening = _GGUF_LITERAL_OUTPUT_START.match(value, start, end)
                        if opening is not None:
                            quote_end = Jinja2TemplateScanner.quoted_string_end(value, opening.end())
                            if value[quote_end:end].strip() in {"}}", "-}}", "+}}"}:
                                match = None
                                continue
                        break

            if match:
                return [
                    {
                        "evidence_type": "template_injection",
                        "pattern": f"jinja2_{category}",
                        "matched_pattern": pattern.pattern,
                        "match_offset": match.start(),
                    }
                ]
        return []

    @classmethod
    def _metadata_value_has_only_benign_documentation_urls(cls, key: str, value: str) -> bool:
        if not cls._is_documentation_metadata_key(key):
            return False
        if not cls._text_contains_only_documentation_reference_urls(value):
            return False
        if _GGUF_SHELL_FETCH_COMMAND_PATTERN.search(value):
            return False

        value_lower = value.lower()
        if any(marker in value_lower for marker in _GGUF_NETWORK_API_PREFILTERS):
            return False
        if cls._contains_path_traversal(value) or cls._destructive_rm_pattern(value):
            return False
        if cls._metadata_command_pattern(value) is not None:
            return False

        return not (
            "|" in value
            and cls._text_may_contain_execution_sink(value_lower)
            and cls._text_pipes_to_execution_sink(value)
        )

    @classmethod
    def _metadata_value_security_evidence(
        cls,
        key: str,
        value: str,
        *,
        max_template_size: int = _GGUF_DEFAULT_MAX_TEMPLATE_SIZE,
    ) -> list[dict[str, Any]]:
        if cls._metadata_value_looks_like_documentation(key, value):
            return []
        if cls._metadata_value_has_only_benign_documentation_urls(key, value):
            return []

        if cls._is_chat_template_key(key):
            if len(value) <= max_template_size:
                return []
            return cls._oversized_chat_template_security_evidence(value)

        evidence: list[dict[str, str]] = []
        if cls._contains_path_traversal(value):
            evidence.append({"evidence_type": "path_traversal", "pattern": "dot_dot_path_segment"})

        if cls._destructive_rm_pattern(value):
            evidence.append({"evidence_type": "command_execution", "pattern": "destructive_rm"})
        else:
            command_pattern = cls._metadata_command_pattern(value)
            if command_pattern is not None:
                evidence.append({"evidence_type": "command_execution", "pattern": command_pattern})

        shell_remote_fetch_pattern = cls._shell_remote_fetch_pattern(value)
        if shell_remote_fetch_pattern is not None:
            evidence.append({"evidence_type": "remote_fetch", "pattern": shell_remote_fetch_pattern})
            return evidence

        network_remote_fetch_pattern = cls._network_api_remote_fetch_pattern(value)
        if network_remote_fetch_pattern is not None:
            evidence.append({"evidence_type": "remote_fetch", "pattern": network_remote_fetch_pattern})

        return evidence

    @classmethod
    def _iter_metadata_strings(cls, value: Any) -> Iterable[tuple[str, str]]:
        stack: list[tuple[str, Any]] = [("", value)]
        while stack:
            path, current = stack.pop()
            if isinstance(current, str):
                yield path, current
                continue
            if isinstance(current, list):
                for index in range(len(current) - 1, -1, -1):
                    item = current[index]
                    item_path = f"{path}[{index}]" if path else f"[{index}]"
                    stack.append((item_path, item))

    def _report_metadata_value_security_checks(self, key: str, value: Any, result: ScanResult) -> None:
        if self._is_inert_tokenizer_array_key(key, value):
            return

        reported = sum(
            1
            for check in result.checks
            if check.name == "Metadata Value Security Check" and check.status.value == "failed"
        )
        max_template_size = self.config.get("max_template_size", _GGUF_DEFAULT_MAX_TEMPLATE_SIZE)

        for value_path, string_value in self._iter_metadata_strings(value):
            for evidence in self._metadata_value_security_evidence(
                key,
                string_value,
                max_template_size=max_template_size,
            ):
                if reported >= _GGUF_MAX_METADATA_VALUE_SECURITY_CHECKS:
                    result.metadata["metadata_value_security_checks_truncated"] = True
                    result.metadata["max_metadata_value_security_checks"] = _GGUF_MAX_METADATA_VALUE_SECURITY_CHECKS
                    return
                result.add_check(
                    name="Metadata Value Security Check",
                    passed=False,
                    message=(
                        f"Suspicious metadata value for key '{key}' contains "
                        f"{evidence['evidence_type'].replace('_', ' ')} evidence"
                    ),
                    severity=IssueSeverity.INFO,
                    location=self.current_file_path,
                    details={
                        "key": key,
                        "value_path": value_path,
                        "value": string_value[:200],
                        **evidence,
                    },
                    rule_code="S902",
                )
                reported += 1

    @staticmethod
    def _record_chat_template_occurrence(
        templates: dict[str, str],
        key: str,
        value: str,
        occurrence: int,
    ) -> None:
        """Retain every parsed template even when GGUF metadata keys collide."""
        location = key if occurrence == 1 else f"{key} [metadata occurrence {occurrence}]"
        while location in templates:
            location = f"{location} [duplicate]"
        templates[location] = value

    def _report_duplicate_metadata_keys(self, occurrences: dict[str, int], result: ScanResult) -> None:
        duplicate_keys = {key: count for key, count in occurrences.items() if count > 1}
        if not duplicate_keys:
            return

        self._mark_inconclusive(result, GGUF_DUPLICATE_METADATA_INCONCLUSIVE_REASON)
        result.add_check(
            name="GGUF Duplicate Metadata Keys",
            passed=False,
            message="Duplicate metadata keys have ambiguous consumer interpretation",
            severity=IssueSeverity.INFO,
            location=self.current_file_path,
            details={
                "duplicate_keys": sorted(duplicate_keys),
                "occurrences": duplicate_keys,
                "analysis_incomplete": True,
                "scan_outcome_reason": GGUF_DUPLICATE_METADATA_INCONCLUSIVE_REASON,
            },
            rule_code=None,
        )

    def _report_metadata_limit(self, result: ScanResult, message: str, **details: Any) -> None:
        self._mark_inconclusive(result, GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON)
        result.add_check(
            name="GGUF Metadata Resource Limits",
            passed=False,
            message=message,
            severity=IssueSeverity.INFO,
            location=self.current_file_path,
            details={
                "max_metadata_keys": self.max_metadata_keys,
                "max_metadata_bytes": self.max_metadata_bytes,
                "max_metadata_array_items": self.max_metadata_array_items,
                "max_total_metadata_array_items": self.max_total_metadata_array_items,
                "max_metadata_array_depth": self.max_metadata_array_depth,
                "analysis_incomplete": True,
                "scan_outcome_reason": GGUF_METADATA_LIMIT_INCONCLUSIVE_REASON,
                **details,
            },
            rule_code=None,
        )

    def _report_tensor_limit(self, result: ScanResult, declared_tensors: int, *, message: str | None = None) -> None:
        self._mark_inconclusive(result, GGUF_TENSOR_LIMIT_INCONCLUSIVE_REASON)
        result.add_check(
            name="GGUF Tensor Resource Limits",
            passed=False,
            message=message or f"File declares {declared_tensors} tensors, exceeding limit {self.max_tensors}",
            severity=IssueSeverity.INFO,
            location=self.current_file_path,
            details={
                "declared_tensors": declared_tensors,
                "max_tensors": self.max_tensors,
                "max_tensor_info_bytes": self.max_tensor_info_bytes,
                "analysis_incomplete": True,
                "scan_outcome_reason": GGUF_TENSOR_LIMIT_INCONCLUSIVE_REASON,
            },
            rule_code=None,
        )

    def _scan_embedded_chat_templates(self, templates: dict[str, str], result: ScanResult) -> None:
        if not templates:
            return

        from .jinja2_template_scanner import Jinja2TemplateScanner

        result.merge(
            Jinja2TemplateScanner(config=self.config).scan_extracted_templates(
                self.current_file_path,
                templates,
            )
        )

    def extract_metadata(self, file_path: str) -> dict[str, Any]:
        """Extract GGUF metadata."""
        metadata = super().extract_metadata(file_path)

        try:
            with open(file_path, "rb") as f:
                # Read GGUF header
                magic = f.read(4)
                if magic != b"GGUF":
                    metadata["error"] = "Invalid GGUF magic bytes"
                    return metadata

                version = struct.unpack("<I", f.read(4))[0]
                tensor_count = struct.unpack("<Q", f.read(8))[0]
                metadata_count = struct.unpack("<Q", f.read(8))[0]

                metadata.update(
                    {
                        "gguf_version": version,
                        "tensor_count": tensor_count,
                        "metadata_count": metadata_count,
                    }
                )

                # Read metadata fields
                gguf_metadata = {}
                if metadata_count > self.max_metadata_keys:
                    metadata["error_reading_metadata"] = (
                        f"File declares {metadata_count} metadata keys, exceeding limit {self.max_metadata_keys}"
                    )
                    return metadata
                metadata_array_items_read = [0]
                metadata_byte_budget = _GgufByteBudget(
                    self.max_metadata_bytes,
                    "metadata",
                    _GgufMetadataLimitExceeded,
                )
                for _ in range(metadata_count):
                    try:
                        # Read key
                        key = self._read_string(f, budget=metadata_byte_budget)

                        # Read value type
                        vtype = struct.unpack("<I", self._read_bytes(f, 4, metadata_byte_budget))[0]

                        # Read value
                        value = self._read_value(
                            f,
                            vtype,
                            array_items_read=metadata_array_items_read,
                            byte_budget=metadata_byte_budget,
                        )
                        gguf_metadata[key] = value

                    except Exception as e:
                        metadata["error_reading_metadata"] = str(e)
                        break

                reported_gguf_metadata, truncation = self._metadata_report_view(gguf_metadata)
                if truncation:
                    metadata["metadata_arrays_truncated"] = True
                    metadata["metadata_array_truncation"] = truncation
                    metadata["max_reported_tokenizer_metadata_array_items"] = (
                        self.max_reported_tokenizer_metadata_array_items
                    )

                # Extract key model information
                model_info = {}

                # Common GGUF metadata keys
                key_fields = [
                    "general.name",
                    "general.architecture",
                    "general.quantization_version",
                    "general.file_type",
                    "general.parameter_count",
                    "general.context_length",
                    "tokenizer.ggml.model",
                    "tokenizer.ggml.tokens",
                    "tokenizer.chat_template",
                ]

                for field in key_fields:
                    if field in reported_gguf_metadata:
                        model_info[field.replace(".", "_")] = reported_gguf_metadata[field]

                if model_info:
                    metadata["model_info"] = model_info

                # Summary info
                metadata.update(
                    {
                        "has_model_name": "general.name" in gguf_metadata,
                        "has_tokenizer": any(key.startswith("tokenizer.") for key in gguf_metadata),
                        "has_chat_template": "tokenizer.chat_template" in gguf_metadata,
                        "architecture": gguf_metadata.get("general.architecture", "unknown"),
                        "parameter_count": gguf_metadata.get("general.parameter_count", "unknown"),
                    }
                )

                # Security relevant info
                if "tokenizer.chat_template" in gguf_metadata:
                    template = gguf_metadata["tokenizer.chat_template"]
                    if isinstance(template, str) and len(template) > 1000:
                        metadata["large_chat_template"] = True
                        metadata["chat_template_size"] = len(template)

        except Exception as e:
            metadata["extraction_error"] = str(e)

        return metadata
