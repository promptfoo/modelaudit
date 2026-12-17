"""Scanner for MXNet symbol/params model artifacts."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterator
from io import BytesIO
from pathlib import Path
from typing import Any, ClassVar, Literal

from modelaudit.detectors.suspicious_symbols import EXECUTABLE_SIGNATURES
from modelaudit.scanner_selection import add_scanner_selection_skip_check, policy_from_config
from modelaudit.utils.file.detection import (
    MXNET_SYMBOL_ROUTING_INCONCLUSIVE_FORMAT,
    MXNET_SYMBOL_SIGNATURE_READ_BYTES,
    detect_mxnet_symbol_content_route,
    has_mxnet_symbol_graph_structure,
    inspect_mxnet_symbol_root_keys,
)

from ._json_overlap import scan_json_overlaps
from .base import INCONCLUSIVE_SCAN_OUTCOME, BaseScanner, IssueSeverity, ScanResult

MAX_SYMBOL_READ_BYTES = MXNET_SYMBOL_SIGNATURE_READ_BYTES
MAX_PARAMS_READ_BYTES = 10 * 1024 * 1024
MIN_PARAMS_SIZE_BYTES = 16
MAX_PREVIEW_SIGNATURE_OFFSET = 4096
MXNET_PREFERRED_XGBOOST_SKIP_PATH_CONFIG_KEY = "_mxnet_preferred_xgboost_skip_path"

PARAMS_NAME_RE = re.compile(r"^(?P<prefix>.+)-(?P<epoch>\d{1,8})\.params$", re.IGNORECASE)
ABSOLUTE_PATH_RE = re.compile(r"^(?:[a-zA-Z]:[\\/]|/|~)")
PATH_TRAVERSAL_RE = re.compile(r"(^|[\\/])\.\.([\\/]|$)")
NETWORK_REFERENCE_RE = re.compile(r"(?i)^(?:https?|ftp|s3|gs|file)://")
COMMAND_INJECTION_RE = re.compile(r"[;&|`]")
PRINTABLE_TEXT_RE = re.compile(rb"[ -~]{24,}")
BASE64_BLOB_RE = re.compile(r"^[A-Za-z0-9+/=\s]+$")
SUSPICIOUS_DECODED_PAYLOAD_RE = re.compile(
    r"(?i)(?:os\.system|subprocess\.(?:popen|run|call|check_output)|eval\(|exec\(|__import__|ctypes\.(?:cdll|windll)|dlopen\(|loadlibrary)"
)
MXNET_CVE_2022_24294_ID = "CVE-2022-24294"
MXNET_CVE_2022_24294_MIN_LENGTH = 1024
MXNET_CVE_2022_24294_MIN_META_CHARS = 128
MXNET_CVE_2022_24294_META_CHARS = frozenset("<>()[]{}*+?|\\")

# Keep this list conservative to avoid flagging normal graph attributes.
LOAD_AFFECTING_ATTR_KEYS = frozenset(
    {
        "library",
        "lib",
        "lib_path",
        "dll",
        "plugin",
        "module",
        "op_type",
        "path",
        "filename",
        "uri",
        "url",
        "symbol_file",
        "params_file",
        "config_path",
        "source",
    }
)

METADATA_ATTR_KEYS = frozenset(
    {
        "metadata",
        "description",
        "doc",
        "notes",
        "payload",
        "extra",
        "annotation",
    }
)

SAFE_MXNET_OPERATORS = frozenset(
    {
        "null",
        "convolution",
        "deconvolution",
        "batchnorm",
        "activation",
        "pooling",
        "fullyconnected",
        "flatten",
        "reshape",
        "softmaxoutput",
        "softmaxactivation",
        "dropout",
        "concat",
        "slicechannel",
        "slice_axis",
        "elemwise_add",
        "broadcast_add",
        "broadcast_mul",
        "broadcast_sub",
        "broadcast_div",
        "_plus_scalar",
        "_minus_scalar",
        "_mul_scalar",
        "_div_scalar",
        "relu",
        "leakyrelu",
        "sigmoid",
        "tanh",
        "embedding",
        "clip",
        "cast",
        "transpose",
        "upsampling",
        "pad",
        "mean",
        "sum",
        "max",
        "min",
        "expand_dims",
        "squeeze",
    }
)

SUSPICIOUS_TEXT_TOKENS = (
    "os.system",
    "subprocess.popen",
    "subprocess.call",
    "subprocess.run",
    "import os",
    "import subprocess",
    "__import__",
    "eval(",
    "exec(",
    "ctypes.cdll",
    "ctypes.windll",
    "dlopen(",
    "loadlibrary",
)


class MXNetScanner(BaseScanner):
    """Scanner for MXNet symbol graph and params artifacts."""

    name = "mxnet"
    description = "Scans MXNet symbol/params artifacts for suspicious references and embedded payloads"
    supported_extensions: ClassVar[list[str]] = [".json", ".params"]

    @classmethod
    def can_handle(cls, path: str) -> bool:
        path_obj = Path(path)
        if not path_obj.is_file():
            return False

        suffix = path_obj.suffix.lower()
        if suffix == ".params":
            return cls._is_mxnet_params_filename(path_obj.name)

        # Content-routed renamed symbols are selected by trusted format detection.
        return suffix == ".json" and path_obj.name.lower().endswith("-symbol.json")

    @classmethod
    def _is_mxnet_params_filename(cls, filename: str) -> bool:
        return bool(PARAMS_NAME_RE.match(filename))

    def scan(self, path: str) -> ScanResult:
        result = self._run_preflight_checks(path)
        if not result.success or result.has_errors:
            return result

        self.current_file_path = path
        self.add_file_integrity_check(path, result)

        if Path(path).suffix.lower() == ".params" and detect_mxnet_symbol_content_route(path) not in {
            "mxnet",
            MXNET_SYMBOL_ROUTING_INCONCLUSIVE_FORMAT,
        }:
            analysis_complete = self._scan_params_blob(path, result)
        else:
            analysis_complete = self._scan_symbol_graph(path, result)

        # Incomplete coverage alone fails closed. Keep any recovered warnings actionable.
        complete = analysis_complete and result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME
        result.finish(success=not result.has_errors and (complete or result.has_warnings))
        return result

    @staticmethod
    def _incomplete(path: str, result: ScanResult, reason: str, name: str, message: str, **details: Any) -> None:
        """Keep failed checks and aggregate exit-code handling in sync."""
        result.add_check(name, False, message, IssueSeverity.INFO, path, details=details)
        BaseScanner._mark_inconclusive_reason_first(result, reason, INCONCLUSIVE_SCAN_OUTCOME)

    def _read_artifact(
        self, path: str, result: ScanResult, kind: Literal["symbol", "params", "overlap"]
    ) -> bytes | None:
        symbol = kind == "symbol"
        limit = MAX_SYMBOL_READ_BYTES if symbol else MAX_PARAMS_READ_BYTES
        label = "Symbol graph" if symbol else "Params blob"
        prefix = "MXNet Symbol" if symbol else "MXNet Params"
        reason = "mxnet_symbol" if symbol else "mxnet_params"
        try:
            data, truncated = self._read_bounded_bytes(path, limit)
        except OSError as exc:
            context = " during overlap analysis" if kind == "overlap" else ""
            self._incomplete(
                path,
                result,
                f"{reason}_read_failed",
                f"{prefix} Read",
                f"Failed to read MXNet {label.lower()}{context}: {exc!s}",
                exception=str(exc),
                exception_type=type(exc).__name__,
                analysis_incomplete=True,
                scan_outcome_reason=f"{reason}_read_failed",
            )
            return None

        # An overlapping format owns the size checks and byte accounting.
        if kind == "overlap":
            return data
        result.bytes_scanned += len(data)
        if truncated:
            self._incomplete(
                path,
                result,
                f"{reason}_truncated",
                f"{prefix} Size Guard",
                f"{label} exceeded bounded read size ({limit} bytes); scanned prefix only",
                max_bytes=limit,
            )
        if not data:
            self._incomplete(
                path,
                result,
                f"{reason}_empty",
                "MXNet Symbol Parse" if symbol else "MXNet Params Corruption Check",
                f"MXNet {label.lower()} is empty",
            )
        return data

    def _scan_symbol_graph(self, path: str, result: ScanResult) -> bool:
        raw_bytes = self._read_artifact(path, result, "symbol")
        if raw_bytes is None:
            return False
        if not raw_bytes:
            scan_json_overlaps(path, result, self.config, from_xgboost=False)
            return False

        path_obj = Path(path)
        if path_obj.suffix.lower() == ".params":
            self.scan_params_content_security(path, raw_bytes, result)

        duplicate_root_keys = inspect_mxnet_symbol_root_keys(BytesIO(raw_bytes))
        self._record_symbol_root_key_ambiguity(path, result, duplicate_root_keys)

        try:
            payload = json.loads(raw_bytes.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError, TypeError) as exc:
            self._incomplete(
                path,
                result,
                "mxnet_symbol_parse_failed",
                "MXNet Symbol Parse",
                f"Invalid MXNet symbol JSON: {exc!s}",
                exception=str(exc),
                exception_type=type(exc).__name__,
            )
            scan_json_overlaps(path, result, self.config, from_xgboost=False)
            return False

        if not has_mxnet_symbol_graph_structure(payload):
            self._incomplete(
                path,
                result,
                "mxnet_symbol_invalid_structure",
                "MXNet Symbol Structure",
                "Symbol file does not match expected MXNet graph contract",
            )
            scan_json_overlaps(path, result, self.config, from_xgboost=False)
            return False

        nodes = payload.get("nodes", [])
        result.metadata["node_count"] = len(nodes) if isinstance(nodes, list) else 0

        params_candidates = self._find_params_companions(path_obj)
        result.metadata["has_params_companion"] = bool(params_candidates)
        if params_candidates:
            result.metadata["params_companion"] = str(params_candidates[0])
            result.metadata["params_companion_count"] = len(params_candidates)
        else:
            result.add_check(
                name="MXNet Companion Artifact Check",
                passed=False,
                message="No matching MXNet params companion file found",
                severity=IssueSeverity.INFO,
                location=path,
                details={"expected_pattern": f"{path_obj.stem[:-7]}-<epoch>.params"},
            )

        self.scan_parsed_symbol_security(path, payload, result)
        self._scan_xgboost_overlap(path, payload, result)
        scan_json_overlaps(path, result, self.config, payload, from_xgboost=False)
        return True

    def _record_symbol_root_key_ambiguity(
        self,
        path: str,
        result: ScanResult,
        duplicate_keys: set[str],
    ) -> None:
        """Fail closed when JSON decoding could hide MXNet graph root content."""
        if duplicate_keys:
            reason = "mxnet_symbol_duplicate_root_keys"
            self._incomplete(
                path,
                result,
                reason,
                "MXNet Symbol JSON Analysis",
                "Symbol graph contains duplicate root graph keys; shadowed content cannot be safely analyzed",
                analysis_incomplete=True,
                scan_outcome_reason=reason,
                duplicate_root_keys=sorted(duplicate_keys),
            )

    def scan_params_content_security(self, path: str, raw_bytes: bytes, result: ScanResult) -> None:
        """Apply bounded byte-level params checks on a content-routed overlap."""
        self._scan_params_signatures(path, raw_bytes, result)
        self._scan_params_text_payloads(path, raw_bytes, result)

    def scan_params_file_security(self, path: str, result: ScanResult) -> None:
        """Read and apply bounded params checks when another scanner owns routing."""
        if Path(path).suffix.lower() == ".params":
            data = self._read_artifact(path, result, "overlap")
            if data is not None:
                self.scan_params_content_security(path, data, result)

    def _scan_xgboost_overlap(self, path: str, payload: dict[str, Any], result: ScanResult) -> None:
        """Run XGBoost checks when a filename-owned symbol is also XGBoost JSON."""
        from .xgboost_scanner import XGBoostScanner

        version = payload.get("version")
        learner = payload.get("learner")
        is_structural_overlap = isinstance(version, list | tuple) and len(version) >= 2 and isinstance(learner, dict)
        is_probable_overlap = XGBoostScanner._is_probable_parsed_mxnet_overlap(payload)
        if not is_structural_overlap and not is_probable_overlap:
            return

        scanner_selection = policy_from_config(self.config)
        if scanner_selection.allows("xgboost"):
            XGBoostScanner(config=self.config).scan_parsed_json_security(path, payload, result)
        elif self.config.get(MXNET_PREFERRED_XGBOOST_SKIP_PATH_CONFIG_KEY) != str(Path(path).resolve()):
            add_scanner_selection_skip_check(
                result,
                path,
                "xgboost",
                scanner_selection,
                context="overlapping JSON analysis",
            )

    def _scan_params_blob(self, path: str, result: ScanResult) -> bool:
        path_obj = Path(path)
        match = PARAMS_NAME_RE.match(path_obj.name)

        symbol_path: Path | None = None
        if match:
            symbol_path = path_obj.with_name(f"{match.group('prefix')}-symbol.json")
        else:
            result.add_check(
                name="MXNet Params Naming Check",
                passed=False,
                message="MXNet params filename does not match '<prefix>-<epoch>.params' pattern",
                severity=IssueSeverity.INFO,
                location=path,
            )

        has_symbol_companion = bool(symbol_path and symbol_path.is_file())
        result.metadata["has_symbol_companion"] = has_symbol_companion
        if symbol_path:
            result.metadata["symbol_companion"] = str(symbol_path)

        if symbol_path and not has_symbol_companion:
            result.add_check(
                name="MXNet Companion Artifact Check",
                passed=False,
                message="No matching MXNet symbol companion file found",
                severity=IssueSeverity.INFO,
                location=path,
                details={"expected_file": str(symbol_path)},
            )

        raw_bytes = self._read_artifact(path, result, "params")
        if not raw_bytes:
            return False
        if len(raw_bytes) < MIN_PARAMS_SIZE_BYTES:
            self._incomplete(
                path,
                result,
                "mxnet_params_truncated",
                "MXNet Params Corruption Check",
                "MXNet params blob appears truncated (unexpectedly small payload)",
                size_bytes=len(raw_bytes),
                minimum_expected_bytes=MIN_PARAMS_SIZE_BYTES,
            )
        self._scan_params_signatures(path, raw_bytes, result)
        self._scan_params_text_payloads(path, raw_bytes, result)
        return True

    def scan_parsed_symbol_security(self, path: str, payload: dict[str, Any], result: ScanResult) -> None:
        """Check references and operators before metadata on both owned and overlapping graphs."""
        nodes = payload.get("nodes")
        if not isinstance(nodes, list):
            nodes = []
        count = 0
        findings: list[dict[str, Any]] = []
        for index, raw_node in enumerate(nodes):
            if not isinstance(raw_node, dict):
                continue
            node_name = str(raw_node.get("name", f"node_{index}"))
            op_name = str(raw_node.get("op", "")).strip()
            if self._is_cve_2022_24294_operator_name(op_name):
                count += 1
                if count <= 10:
                    findings.append(
                        {
                            "node_name": node_name,
                            "op_name_preview": op_name[:160],
                            "op_name_length": len(op_name),
                            "metacharacter_count": sum(
                                1 for char in op_name if char in MXNET_CVE_2022_24294_META_CHARS
                            ),
                        }
                    )
            attrs = raw_node.get("attrs")
            if not isinstance(attrs, dict):
                continue

            for raw_key, raw_value in attrs.items():
                if not isinstance(raw_key, str):
                    continue
                key = raw_key.lower()
                if key not in LOAD_AFFECTING_ATTR_KEYS:
                    continue

                value = self._normalize_reference_value(raw_value)
                if not value:
                    continue

                reference_type = self._classify_reference(key, value)
                if reference_type is None:
                    continue

                severity = IssueSeverity.CRITICAL if reference_type == "command" else IssueSeverity.WARNING
                is_custom_operator = op_name.lower() not in SAFE_MXNET_OPERATORS
                check_name = (
                    "MXNet Custom Operator Reference Check" if is_custom_operator else "MXNet External Reference Check"
                )

                result.add_check(
                    name=check_name,
                    passed=False,
                    message=f"Suspicious {reference_type} reference in MXNet graph attributes",
                    severity=severity,
                    location=f"{path} (node: {node_name}, attr: {raw_key})",
                    details={
                        "node_name": node_name,
                        "op_name": op_name,
                        "attribute": raw_key,
                        "reference": value,
                        "reference_type": reference_type,
                    },
                )

        if findings:
            self._report_pathological_operators(path, result, count, findings)
        self._scan_graph_metadata_payloads(path, payload, result)

    @staticmethod
    def _report_pathological_operators(
        path: str, result: ScanResult, count: int, findings: list[dict[str, Any]]
    ) -> None:
        result.add_check(
            name="CVE-2022-24294: MXNet Operator Name ReDoS",
            passed=False,
            message=(
                "Detected MXNet operator name shape associated with CVE-2022-24294 "
                f"({count} node{'s' if count != 1 else ''} affected)"
            ),
            severity=IssueSeverity.WARNING,
            location=path,
            details={
                "cve_id": MXNET_CVE_2022_24294_ID,
                "cvss": 7.5,
                "cwe": "CWE-400",
                "description": (
                    "Apache MXNet versions before 1.9.1 used a vulnerable regular expression when loading "
                    "models with specially crafted operator names, causing excessive resource consumption."
                ),
                "remediation": (
                    "Upgrade MXNet to >= 1.9.1 and reject model graphs containing pathological operator names."
                ),
                "findings": findings,
                "finding_count": count,
            },
            why=(
                "The operator name is not merely long; it combines extreme length with a dense, regex-active "
                "delimiter pattern that matches the CVE-2022-24294 denial-of-service risk class."
            ),
        )

    @staticmethod
    def _is_cve_2022_24294_operator_name(op_name: str) -> bool:
        """Return True for pathological operator names, avoiding long benign names."""
        if len(op_name) < MXNET_CVE_2022_24294_MIN_LENGTH:
            return False

        metacharacter_count = sum(1 for char in op_name if char in MXNET_CVE_2022_24294_META_CHARS)
        if metacharacter_count < MXNET_CVE_2022_24294_MIN_META_CHARS:
            return False

        # Require repeated regex-active bracket/quantifier runs so long namespace-like
        # custom operator names do not become noisy findings.
        return any(
            re.search(pattern, op_name)
            for pattern in (r"(?:<[^<>]{0,64}){16,}", r"(?:\([^()]{0,64}){16,}", r"[+*?]{16,}")
        )

    def _scan_graph_metadata_payloads(self, path: str, payload: dict[str, Any], result: ScanResult) -> None:
        seen_payloads: set[str] = set()
        # Keep one iterator per level. Build the full path only for a new finding.
        stack = [("", self._metadata_fields(payload), 0)]
        ancestors: set[int] = set()
        while stack:
            for part, item in stack[-1][1]:
                if isinstance(item, dict | list | tuple):
                    if id(item) in ancestors:
                        raise RecursionError("Cycle in MXNet metadata")
                    ancestors.add(id(item))
                    stack.append((part, self._children(item), id(item)))
                    break
                if not isinstance(item, str):
                    continue
                text = item.strip()
                encoded = not SUSPICIOUS_DECODED_PAYLOAD_RE.search(text)
                if encoded:
                    decoded = self._decode_base64_blob(text)
                    if not decoded or not SUSPICIOUS_DECODED_PAYLOAD_RE.search(decoded):
                        continue
                    text = decoded
                if text not in seen_payloads:
                    seen_payloads.add(text)
                    context = "".join(prefix for prefix, _, _ in stack) + part
                    self._report_metadata_payload(path, result, context, text, encoded)
            else:
                ancestors.discard(stack.pop()[2])

    @staticmethod
    def _children(value: Any) -> Iterator[tuple[str, Any]]:
        if isinstance(value, dict):
            for key, child in value.items():
                yield f".{key}", child
        else:
            for index, child in enumerate(value):
                yield f"[{index}]", child

    @staticmethod
    def _report_metadata_payload(path: str, result: ScanResult, context: str, text: str, encoded: bool) -> None:
        result.add_check(
            name="MXNet Encoded Metadata Payload Check" if encoded else "MXNet Metadata Payload Check",
            passed=False,
            message="Base64-encoded metadata decodes to suspicious executable content"
            if encoded
            else "Suspicious executable pattern found in MXNet metadata field",
            severity=IssueSeverity.WARNING,
            location=f"{path} ({context})",
            details={"context": context, "decoded_preview": text[:200]} if encoded else {"context": context},
        )

    def _scan_params_signatures(self, path: str, raw_bytes: bytes, result: ScanResult) -> None:
        reported: set[tuple[str, int]] = set()
        for signature, description in EXECUTABLE_SIGNATURES.items():
            position = raw_bytes.find(signature, 0, MAX_PREVIEW_SIGNATURE_OFFSET + len(signature))
            if position == -1:
                continue

            marker = (description, position)
            if marker in reported:
                continue
            reported.add(marker)

            result.add_check(
                name="MXNet Params Embedded Signature Check",
                passed=False,
                message=f"Potential executable signature found in params blob: {description}",
                severity=IssueSeverity.WARNING,
                location=f"{path} (offset: {position})",
                details={
                    "signature_description": description,
                    "signature_hex": signature.hex(),
                    "offset": position,
                },
            )

    def _scan_params_text_payloads(self, path: str, raw_bytes: bytes, result: ScanResult) -> None:
        seen_tokens: set[str] = set()

        for match in PRINTABLE_TEXT_RE.finditer(raw_bytes):
            text = match.group().decode("ascii", errors="ignore")
            text_lower = text.lower()
            for token in SUSPICIOUS_TEXT_TOKENS:
                if token in seen_tokens:
                    continue
                relative_offset = text_lower.find(token)
                if relative_offset == -1:
                    continue
                seen_tokens.add(token)
                absolute_offset = match.start() + relative_offset

                result.add_check(
                    name="MXNet Params Suspicious Text Check",
                    passed=False,
                    message="Suspicious executable token found in printable params content",
                    severity=IssueSeverity.WARNING,
                    location=f"{path} (offset: {absolute_offset})",
                    details={
                        "token": token,
                        "offset": absolute_offset,
                        "preview": text[:200],
                    },
                )

    @staticmethod
    def _read_bounded_bytes(path: str, max_bytes: int) -> tuple[bytes, bool]:
        with open(path, "rb") as handle:
            data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            return data[:max_bytes], True
        return data, False

    @staticmethod
    def _normalize_reference_value(value: Any) -> str:
        if isinstance(value, str):
            return value.strip()
        if isinstance(value, list | tuple) and value and isinstance(value[0], str):
            return value[0].strip()
        if isinstance(value, dict):
            for candidate_key in ("value", "path", "uri", "url"):
                candidate = value.get(candidate_key)
                if isinstance(candidate, str):
                    return candidate.strip()
        return ""

    @staticmethod
    def _classify_reference(attribute_key: str, reference: str) -> str | None:
        normalized = reference.strip()
        lowered = normalized.lower()

        if not normalized:
            return None

        if NETWORK_REFERENCE_RE.match(normalized):
            return "network"

        if COMMAND_INJECTION_RE.search(normalized) and any(
            indicator in lowered for indicator in ("bash", "powershell", "cmd", "python", "curl", "wget")
        ):
            return "command"

        is_library_key = attribute_key in {"library", "lib", "lib_path", "dll", "plugin"}
        has_library_suffix = lowered.endswith((".so", ".dll", ".dylib"))
        if is_library_key and (has_library_suffix or "/" in normalized or "\\" in normalized):
            return "library"

        if PATH_TRAVERSAL_RE.search(normalized) or ABSOLUTE_PATH_RE.match(normalized) or normalized.startswith("$"):
            return "path"

        return None

    def _find_params_companions(self, symbol_path: Path) -> list[Path]:
        name_lower = symbol_path.name.lower()
        if not name_lower.endswith("-symbol.json"):
            return []

        prefix = symbol_path.name[: -len("-symbol.json")]
        candidates: list[tuple[int, Path]] = []
        for candidate in symbol_path.parent.glob(f"{prefix}-*.params"):
            match = PARAMS_NAME_RE.match(candidate.name)
            if not match:
                continue
            if match.group("prefix") != prefix:
                continue
            epoch = int(match.group("epoch"))
            candidates.append((epoch, candidate))

        candidates.sort(key=lambda item: item[0], reverse=True)
        return [path for _epoch, path in candidates]

    @staticmethod
    def _metadata_fields(payload: dict[str, Any]) -> Iterator[tuple[str, Any]]:
        def fields(owner: dict[str, Any], label: str) -> Iterator[tuple[str, Any]]:
            attrs = owner.get("attrs")
            if isinstance(attrs, dict):
                for key, value in attrs.items():
                    if isinstance(key, str) and key.lower() in METADATA_ATTR_KEYS:
                        yield f"{label}.attrs.{key}", value

        yield from fields(payload, "graph")
        nodes = payload.get("nodes")
        if isinstance(nodes, list):
            for index, node in enumerate(nodes):
                if isinstance(node, dict):
                    name = str(node.get("name", f"node_{index}"))
                    yield from fields(node, f"node:{name}")

    @staticmethod
    def _decode_base64_blob(text: str) -> str | None:
        normalized = re.sub(r"\s+", "", text)
        if not 24 <= len(normalized) <= 8192 or len(normalized) % 4 or not BASE64_BLOB_RE.fullmatch(normalized):
            return None
        try:
            decoded = base64.b64decode(normalized, validate=True)
        except (ValueError, TypeError):
            return None
        return decoded.decode("utf-8", errors="ignore")
