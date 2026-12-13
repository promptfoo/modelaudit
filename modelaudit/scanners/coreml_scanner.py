"""Scanner for Apple CoreML model files (.mlmodel)."""

from __future__ import annotations

import base64
import binascii
import ntpath
import os
import re
from collections.abc import Iterator, Mapping
from pathlib import Path, PurePosixPath
from typing import ClassVar, NamedTuple

from ..detectors.network_comm import METADATA_NETWORK_CALL_PATTERN, iter_credential_urls
from ..scanner_results import INCONCLUSIVE_SCAN_OUTCOME, mark_inconclusive_scan_result
from ..utils.file.detection import (
    _COREML_DESCRIPTION_FIELD_HINTS,
    _COREML_MAX_DESCRIPTION_PREFIX_FIELDS,
    _COREML_MAX_SPECIFICATION_VERSION,
    _COREML_MODEL_TYPE_FIELDS,
    PROTOBUF_MODEL_CANDIDATE_FORMAT,
)
from ..utils.file.detection import _read_proto_varint as _read_varint
from ._read_errors import ReadFailure
from .base import FORMAT_VALIDATION_CONFIG_KEY, BaseScanner, IssueSeverity, ScanResult

_NETWORK_TARGET_PATTERN = re.compile(
    r"(?i)\b(?:https?://|wss?://|ftp://|file://|s3://|gs://|[a-z0-9.-]+\.(?:com|net|org|io|ai)(?:/|\b))"
)
_COMMAND_PATTERN = re.compile(
    r"(?i)(?:"
    r"\bos\.system\b|\bos\.popen\b|"
    r"\bsubprocess\.(?:Popen|run|call|check_call|check_output)\b|"
    r"(?:^|[\s\"'])(?:bash|sh|zsh|pwsh(?:\.exe)?|powershell(?:\.exe)?|cmd(?:\.exe)?)[ \t]+[^\s]+|"
    r"\b(?:curl|wget)\b\s+https?://|"
    r"\b(?:rm\s+-rf|chmod\s+\+x|python(?:\d+(?:\.\d+)*)?(?:\.exe)?\s+-c)\b|"
    r"(?:^|[\s\"'|;&])/bin/(?:sh|bash)\b"
    r")"
)
_BASE64_PATTERN = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


class _ProtoField(NamedTuple):
    field_number: int
    wire_type: int
    value: int | bytes

    truncated: bool = False


def _parse_message(
    data: bytes,
    *,
    max_fields: int,
    allow_truncated: bool = False,
) -> tuple[list[_ProtoField], str | None]:
    """Parse bounded protobuf fields without loading a schema.

    Unknown groups share the enclosing field budget. Track their nesting without
    recursion and skip their values without copying them into the parsed message.
    """
    fields: list[_ProtoField] = []
    groups: list[int] = []
    offset = 0
    fields_seen = 0

    while offset < len(data):
        if fields_seen >= max_fields:
            return fields, f"field count exceeded limit ({max_fields})"

        key_info = _read_varint(data, offset)
        if key_info is None:
            context = f" in group field {groups[0]}" if groups else ""
            return fields, f"truncated or invalid field key{context}"
        key, offset = key_info
        fields_seen += 1

        field_number = key >> 3
        wire_type = key & 0x07
        if field_number == 0:
            return fields, "invalid field number 0"

        if wire_type == 0:  # varint
            value_info = _read_varint(data, offset)
            if value_info is None:
                if groups and allow_truncated:
                    return fields, None
                return fields, f"invalid varint value for field {field_number}"
            value, offset = value_info
            if not groups:
                fields.append(_ProtoField(field_number, wire_type, value))
        elif wire_type in (1, 5):  # fixed64 or fixed32
            width = 8 if wire_type == 1 else 4
            end = offset + width
            if end > len(data):
                if allow_truncated:
                    return fields, None
                return fields, f"truncated fixed{width * 8} field {field_number}"
            if not groups:
                value = int.from_bytes(data[offset:end], "little")
                fields.append(_ProtoField(field_number, wire_type, value))
            offset = end
        elif wire_type == 2:  # length-delimited
            length_info = _read_varint(data, offset)
            if length_info is None:
                if groups and allow_truncated:
                    return fields, None
                return fields, f"invalid length varint for field {field_number}"
            declared_length, offset = length_info
            end = offset + declared_length
            truncated = end > len(data)
            if truncated and not allow_truncated:
                return fields, f"truncated length-delimited field {field_number}"
            if not groups:
                fields.append(_ProtoField(field_number, wire_type, data[offset:end], truncated=truncated))
            offset = end
        elif wire_type == 3:
            groups.append(field_number)
        elif wire_type == 4:
            if not groups:
                return fields, f"unexpected end group field {field_number}"
            if groups.pop() != field_number:
                return fields, f"mismatched end group field {field_number}"
        else:
            return fields, f"unsupported wire type {wire_type} for field {field_number}"

    if groups and not allow_truncated:
        return fields, f"truncated group field {groups[0]}"
    return fields, None


def _len_fields(fields: list[_ProtoField], field_number: int) -> list[_ProtoField]:
    return [f for f in fields if f.field_number == field_number and f.wire_type == 2 and isinstance(f.value, bytes)]


def _first_varint(fields: list[_ProtoField], field_number: int) -> int | None:
    for field in fields:
        if field.field_number == field_number and field.wire_type == 0 and isinstance(field.value, int):
            return field.value
    return None


def _first_text(fields: list[_ProtoField], field_number: int, max_bytes: int) -> str | None:
    """Decode the first length-delimited value, preserving empty strings."""
    for field in fields:
        if field.field_number == field_number and field.wire_type == 2 and isinstance(field.value, bytes):
            return field.value[:max_bytes].decode("utf-8", errors="ignore").strip()
    return None


class CoreMLScanner(BaseScanner):
    """Scanner for CoreML protobuf models."""

    name = "coreml"
    description = "Scans CoreML .mlmodel files for custom code paths and suspicious metadata"
    supported_extensions: ClassVar[list[str]] = [".mlmodel"]
    _finish_read_failure = ReadFailure("coreml_read_failed", "CoreML File Read", "Failed to read CoreML file: {error}")

    # Bounded parse limits to avoid large-memory processing spikes
    MAX_PARSE_BYTES: ClassVar[int] = 10 * 1024 * 1024  # 10 MB
    CAN_HANDLE_READ_BYTES: ClassVar[int] = 1024 * 1024  # 1 MB
    MAX_TOP_LEVEL_FIELDS: ClassVar[int] = 10000
    MAX_NESTED_FIELDS: ClassVar[int] = 4000
    MAX_USER_METADATA_ENTRIES: ClassVar[int] = 512
    MAX_RECURSIVE_MESSAGE_DEPTH: ClassVar[int] = 16
    MAX_RECURSIVE_PROTOBUF_DEPTH: ClassVar[int] = 64

    MODEL_TYPE_FIELDS: ClassVar[frozenset[int]] = _COREML_MODEL_TYPE_FIELDS
    NEURAL_NETWORK_FIELDS: ClassVar[frozenset[int]] = frozenset({303, 403, 500})
    CUSTOM_MODEL_FIELD: ClassVar[int] = 555
    LINKED_MODEL_FIELD: ClassVar[int] = 556
    RECURSIVE_CONTAINER_FIELDS: ClassVar[frozenset[int]] = MODEL_TYPE_FIELDS | frozenset({1})

    SAFE_USER_METADATA_KEYS: ClassVar[frozenset[str]] = frozenset(
        {
            "com.github.apple.coremltools.version",
            "com.github.apple.coremltools.source",
            "com.github.apple.coremltools.source_dialect",
            "com.github.apple.coremltools.converter",
            "com.apple.coreml.model.preview.type",
            "com.apple.coreml.model.preview.params",
            "coremltools-version",
            "coremltools-source-dialect",
        }
    )

    EXECUTABLE_METADATA_KEY_HINTS: ClassVar[tuple[str, ...]] = (
        "script",
        "command",
        "entrypoint",
        "hook",
        "callback",
        "loader",
        "plugin",
        "runtime",
        "url",
        "endpoint",
        "download",
    )

    SAFE_LINKED_PATH_PREFIXES: ClassVar[tuple[str, ...]] = ("$BUNDLE_MAIN", "$BUNDLE_IDENTIFIER(")

    def _is_tentative_protobuf_route(self) -> bool:
        format_validation = self.config.get(FORMAT_VALIDATION_CONFIG_KEY)
        return isinstance(format_validation, dict) and (
            format_validation.get("routed_format") == PROTOBUF_MODEL_CANDIDATE_FORMAT
        )

    @classmethod
    def can_handle(cls, path: str) -> bool:
        if not os.path.isfile(path):
            return False
        if os.path.splitext(path)[1].lower() not in cls.supported_extensions:
            return False

        try:
            file_size = os.path.getsize(path)
            if file_size < 8:
                return False

            read_size = min(file_size, cls.CAN_HANDLE_READ_BYTES)
            with open(path, "rb") as handle:
                prefix = handle.read(read_size)

            top_fields, parse_error = _parse_message(
                prefix,
                max_fields=cls.MAX_TOP_LEVEL_FIELDS,
                allow_truncated=file_size > cls.CAN_HANDLE_READ_BYTES,
            )
            if parse_error:
                return False

            return cls._has_coreml_structure(top_fields)
        except OSError:
            return True
        except Exception:
            return False

    @classmethod
    def _has_coreml_structure(cls, fields: list[_ProtoField]) -> bool:
        spec_version = _first_varint(fields, 1)
        if spec_version is None or not 0 < spec_version <= _COREML_MAX_SPECIFICATION_VERSION:
            return False

        description_fields = _len_fields(fields, 2)
        if not description_fields:
            return False

        has_model_type = any(
            field.field_number in cls.MODEL_TYPE_FIELDS
            and field.wire_type == 2
            and isinstance(field.value, bytes)
            and len(field.value) > 0
            for field in fields
        )
        if not has_model_type:
            return False

        # Description should decode as a protobuf message with expected field IDs.
        desc_message = description_fields[0].value
        if not isinstance(desc_message, bytes):
            return False

        parsed_desc, desc_error = _parse_message(
            desc_message, max_fields=_COREML_MAX_DESCRIPTION_PREFIX_FIELDS, allow_truncated=True
        )
        if desc_error:
            return False

        return any(field.field_number in _COREML_DESCRIPTION_FIELD_HINTS for field in parsed_desc)

    def scan(self, path: str) -> ScanResult:
        result = self._run_preflight_checks(path, on_unreadable=self._finish_read_failure)
        if not result.success or result.has_errors:
            return result

        self.current_file_path = path
        file_size = self.get_file_size(path)
        result.metadata["file_size"] = file_size

        # Add file integrity check for compliance.
        self.add_file_integrity_check(path, result)

        try:
            read_limit = min(file_size, self.MAX_PARSE_BYTES)
            with open(path, "rb") as handle:
                data = handle.read(read_limit)
            result.bytes_scanned = len(data)
        except OSError as exc:
            return self._finish_read_failure(result, path, exc)
        except Exception as exc:
            result.add_check(
                name="CoreML File Read",
                passed=False,
                message=f"Failed to read CoreML file: {exc}",
                severity=IssueSeverity.CRITICAL,
                location=path,
                details={"exception": str(exc), "exception_type": type(exc).__name__},
            )
            result.finish(success=False)
            return result

        if file_size > self.MAX_PARSE_BYTES:
            result.metadata["coreml_bounded_read_truncated"] = True
            mark_inconclusive_scan_result(result, "coreml_bounded_parse_incomplete")
            result.add_check(
                name="CoreML Bounded Parse Window",
                passed=True,
                message=(
                    f"CoreML analysis bounded to first {self.MAX_PARSE_BYTES:,} bytes of "
                    f"{file_size:,} bytes for safe static parsing"
                ),
                location=path,
                details={
                    "bytes_scanned": len(data),
                    "file_size": file_size,
                    "max_parse_bytes": self.MAX_PARSE_BYTES,
                },
            )

        top_fields, parse_error = _parse_message(
            data,
            max_fields=self.MAX_TOP_LEVEL_FIELDS,
            allow_truncated=file_size > self.MAX_PARSE_BYTES,
        )
        if parse_error or not self._has_coreml_structure(top_fields):
            if parse_error and parse_error.startswith("field count exceeded limit"):
                mark_inconclusive_scan_result(result, "coreml_top_level_field_limit")

            # A tentative route may fall back only after a complete rejection.
            tentative = self._is_tentative_protobuf_route()
            if tentative and result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME:
                result.scanner_name = "unknown"
                result.metadata["tentative_protobuf_candidate_rejected"] = True
                result.finish(success=True)
                return result

            if parse_error:
                result.add_check(
                    name="CoreML Protobuf Parse",
                    passed=False,
                    message=f"Invalid CoreML protobuf structure: {parse_error}",
                    severity=IssueSeverity.INFO,
                    location=path,
                    details={"parse_error": parse_error},
                )
            else:
                result.add_check(
                    name="CoreML Structural Validation",
                    passed=False,
                    message="File does not match expected CoreML .mlmodel protobuf structure",
                    severity=IssueSeverity.INFO,
                    location=path,
                )
            if tentative:
                result.scanner_name = "unknown"
                result.metadata["tentative_protobuf_candidate_unresolved"] = "coreml_analysis_incomplete"
            result.finish(success=False)
            return result

        result.add_check(
            name="CoreML Structural Validation",
            passed=True,
            message="CoreML protobuf structure validated",
            location=path,
        )

        spec_version = _first_varint(top_fields, 1)
        if spec_version is not None:
            result.metadata["specification_version"] = spec_version

        model_type_fields = sorted(
            {
                field.field_number
                for field in top_fields
                if field.wire_type == 2 and field.field_number in self.MODEL_TYPE_FIELDS
            }
        )
        result.metadata["model_type_fields"] = model_type_fields

        metadata_findings = 0
        custom_findings = 0
        linked_path_findings = 0
        for model_fields, model_path in self._iter_model_messages(top_fields, path=path, result=result):
            metadata_findings += self._analyze_description(model_fields, path, result, model_path=model_path)
            custom_findings += self._analyze_custom_blocks(model_fields, path, result, model_path=model_path)
            linked_path_findings += self._analyze_linked_model_paths(
                model_fields,
                path,
                result,
                model_path=model_path,
            )

        if result.metadata.get("coreml_bounded_read_truncated") or result.metadata.get("coreml_traversal_truncated"):
            mark_inconclusive_scan_result(result, "coreml_analysis_incomplete")
        else:
            # Suppressing a failed check must not turn it into a clean summary.
            for findings, name, message in (
                (
                    metadata_findings,
                    "CoreML Metadata Security Check",
                    "No suspicious CoreML metadata patterns detected",
                ),
                (
                    custom_findings,
                    "CoreML Custom Code Path Check",
                    "No custom layer or custom model code paths detected",
                ),
                (
                    linked_path_findings,
                    "CoreML Linked Model Path Check",
                    "No unsafe linked-model path references detected",
                ),
            ):
                if findings == 0:
                    result.add_check(name=name, passed=True, message=message, location=path)

        result.finish(
            success=result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME and not result.has_errors,
        )
        return result

    def _iter_model_messages(
        self,
        fields: list[_ProtoField],
        *,
        path: str,
        result: ScanResult,
        model_path: str = "model",
        model_depth: int = 0,
        message_depth: int = 0,
    ) -> Iterator[tuple[list[_ProtoField], str]]:
        if message_depth == 0:
            yield fields, model_path

        if message_depth >= self.MAX_RECURSIVE_PROTOBUF_DEPTH:
            self._add_traversal_limit_check(
                path=path, result=result, message_path=model_path, model_depth=model_depth, message_depth=message_depth
            )
            return

        for field_index, field in enumerate(fields):
            if field.wire_type != 2 or not isinstance(field.value, bytes):
                continue
            if field.field_number not in self.RECURSIVE_CONTAINER_FIELDS:
                continue

            nested_fields, nested_error = _parse_message(
                field.value,
                max_fields=self.MAX_NESTED_FIELDS,
                allow_truncated=True,
            )
            if nested_error or not nested_fields:
                continue

            child_path = f"{model_path}[{field.field_number}:{field_index}]"
            child_depth = model_depth
            if self._has_coreml_structure(nested_fields):
                if model_depth >= self.MAX_RECURSIVE_MESSAGE_DEPTH:
                    self._add_traversal_limit_check(
                        path=path,
                        result=result,
                        message_path=child_path,
                        model_depth=model_depth,
                        message_depth=message_depth + 1,
                    )
                    continue

                yield nested_fields, child_path
                child_depth += 1

            yield from self._iter_model_messages(
                nested_fields,
                path=path,
                result=result,
                model_path=child_path,
                model_depth=child_depth,
                message_depth=message_depth + 1,
            )

    def _add_traversal_limit_check(
        self,
        *,
        path: str,
        result: ScanResult,
        message_path: str,
        model_depth: int,
        message_depth: int,
    ) -> None:
        if result.metadata.get("coreml_traversal_truncated"):
            return

        result.metadata["coreml_traversal_truncated"] = True
        result.add_check(
            name="CoreML Recursive Traversal Limit",
            passed=False,
            message="CoreML nested-message traversal reached the safe depth limit; scan is incomplete",
            severity=IssueSeverity.CRITICAL,
            location=path,
            details={
                "field_path": message_path,
                "max_recursive_message_depth": self.MAX_RECURSIVE_MESSAGE_DEPTH,
                "model_depth": model_depth,
                "message_depth": message_depth,
            },
            why=(
                "Deeply nested protobuf wrappers can hide custom models, custom layers, or linked-model paths. "
                "Failing closed on recursion limits avoids silently skipping nested payloads."
            ),
        )

    @staticmethod
    def _store_model_metadata(result: ScanResult, key: str, model_path: str, value: Mapping[str, object]) -> None:
        metadata_by_model = result.metadata.get(key)
        if not isinstance(metadata_by_model, dict):
            metadata_by_model = {}
            result.metadata[key] = metadata_by_model
        metadata_by_model[model_path] = value

    @staticmethod
    def _parse_field_message(
        field: _ProtoField, result: ScanResult, max_fields: int
    ) -> tuple[list[_ProtoField], str | None]:
        if not isinstance(field.value, bytes):
            return [], None

        # Wrapper discovery accepts prefixes even for complete files. A nested
        # field is allowed to be short only when this scan actually hit its cap.
        return _parse_message(
            field.value,
            max_fields=max_fields,
            allow_truncated=bool(result.metadata.get("coreml_bounded_read_truncated")) and field.truncated,
        )

    def _checked_message(
        self,
        field: _ProtoField,
        path: str,
        result: ScanResult,
        *,
        name: str,
        message: str,
        field_path: str,
        max_fields: int | None = None,
        parameter_key: str | None = None,
    ) -> list[_ProtoField] | None:
        """Report malformed blocks and distinguish them from valid empty messages."""
        fields, error = self._parse_field_message(
            field, result, self.MAX_NESTED_FIELDS if max_fields is None else max_fields
        )
        if error is None:
            return fields

        details = {"field_path": field_path}
        if parameter_key is not None:
            details["parameter_key"] = parameter_key
        details["parse_error"] = error
        result.add_check(
            name=name,
            passed=False,
            message=f"{message}: {error}",
            severity=IssueSeverity.CRITICAL,
            location=path,
            details=details,
        )
        return None

    def _analyze_description(
        self,
        top_fields: list[_ProtoField],
        path: str,
        result: ScanResult,
        *,
        model_path: str = "model",
    ) -> int:
        findings = 0
        description_path = "description" if model_path == "model" else f"{model_path}.description"
        description_messages = _len_fields(top_fields, 2)
        if not description_messages:
            return findings

        desc_fields = self._checked_message(
            description_messages[0],
            path,
            result,
            name="CoreML Description Parse",
            message="Unable to parse CoreML model description",
            field_path=description_path,
        )
        if desc_fields is None:
            return 1

        metadata_messages = _len_fields(desc_fields, 100)
        if not metadata_messages:
            return 0

        metadata_fields = self._checked_message(
            metadata_messages[0],
            path,
            result,
            name="CoreML Metadata Parse",
            message="Unable to parse CoreML metadata section",
            field_path=f"{description_path}.metadata",
        )
        if metadata_fields is None:
            return 1

        builtin_metadata_fields = {
            1: "shortDescription",
            2: "versionString",
            3: "author",
            4: "license",
        }
        model_metadata: dict[str, str] = {}

        for field_number, field_name in builtin_metadata_fields.items():
            text_value = _first_text(metadata_fields, field_number, 8192)
            if text_value:
                model_metadata[field_name] = text_value
                findings += self._scan_metadata_value(
                    key=field_name,
                    value=text_value,
                    path=path,
                    result=result,
                    field_path=f"{description_path}.metadata.{field_name}",
                    user_defined=False,
                )

        if model_metadata:
            self._store_model_metadata(result, "coreml_metadata_by_model", model_path, model_metadata)
            if model_path == "model":
                result.metadata["coreml_metadata"] = model_metadata

        user_defined: dict[str, str] = {}
        user_defined_fields = _len_fields(metadata_fields, 100)[: self.MAX_USER_METADATA_ENTRIES]
        for index, entry_field in enumerate(user_defined_fields):
            entry_fields = self._checked_message(
                entry_field,
                path,
                result,
                name="CoreML User Metadata Entry Parse",
                message=f"Malformed user-defined metadata entry at index {index}",
                field_path=f"{description_path}.metadata.userDefined[{index}]",
                max_fields=32,
            )
            if entry_fields is None:
                findings += 1
                continue

            key = _first_text(entry_fields, 1, 512)
            value = _first_text(entry_fields, 2, 8192)
            if key is None or value is None:
                continue
            if not key:
                key = f"<empty-key-{index}>"

            user_defined[key] = value
            findings += self._scan_metadata_value(
                key=key,
                value=value,
                path=path,
                result=result,
                field_path=f"{description_path}.metadata.userDefined[{key}]",
                user_defined=True,
            )

        if user_defined:
            self._store_model_metadata(result, "user_defined_metadata_by_model", model_path, user_defined)
            if model_path == "model":
                result.metadata["user_defined_metadata"] = user_defined

        return findings

    def _scan_metadata_value(
        self,
        *,
        key: str,
        value: str,
        path: str,
        result: ScanResult,
        field_path: str,
        user_defined: bool,
    ) -> int:
        findings = 0
        key_lower = key.lower()
        value_for_scan = value.strip()
        executable_context = any(hint in key_lower for hint in self.EXECUTABLE_METADATA_KEY_HINTS)

        has_command_pattern = bool(_COMMAND_PATTERN.search(value_for_scan))
        has_network_pattern = bool(METADATA_NETWORK_CALL_PATTERN.search(value_for_scan))
        credential_url = next(iter_credential_urls(value_for_scan), None)
        if credential_url is not None:
            result.add_check(
                name="CoreML Metadata URL Credential Check",
                passed=False,
                message="Credential material found in a CoreML metadata URL",
                severity=IssueSeverity.WARNING,
                location=path,
                details={"metadata_key": key, "field_path": field_path, "url": credential_url},
            )
            findings += 1
        decoded_payload = self._decode_base64_payload(value_for_scan)

        if has_command_pattern or has_network_pattern:
            severity = IssueSeverity.CRITICAL if (has_command_pattern and executable_context) else IssueSeverity.WARNING
            pattern_type = "command" if has_command_pattern else "network"
            result.add_check(
                name="CoreML Metadata Pattern Check",
                passed=False,
                message=f"Suspicious {pattern_type} pattern in CoreML metadata key '{key}'",
                severity=severity,
                location=path,
                details={
                    "metadata_key": key,
                    "field_path": field_path,
                    "pattern_type": pattern_type,
                    "user_defined": user_defined,
                },
                why="Model metadata should not contain command execution or untrusted network invocation directives.",
            )
            findings += 1

        if decoded_payload is not None:
            decoded_has_command = bool(_COMMAND_PATTERN.search(decoded_payload))
            decoded_has_network = bool(METADATA_NETWORK_CALL_PATTERN.search(decoded_payload))
            severity = IssueSeverity.WARNING
            if decoded_has_command and (executable_context or has_command_pattern):
                severity = IssueSeverity.CRITICAL

            result.add_check(
                name="CoreML Encoded Metadata Payload Check",
                passed=False,
                message=f"Encoded metadata payload detected for key '{key}'",
                severity=severity,
                location=path,
                details={
                    "metadata_key": key,
                    "field_path": field_path,
                    "decoded_preview": decoded_payload[:200],
                    "decoded_has_command": decoded_has_command,
                    "decoded_has_network": decoded_has_network,
                    "user_defined": user_defined,
                },
                why=(
                    "Encoded blobs in metadata can hide payloads. They are warning-level by default and are elevated "
                    "only when combined with additional execution signals."
                ),
            )
            findings += 1

        return findings

    def _decode_base64_payload(self, value: str) -> str | None:
        compact = "".join(value.split())
        if len(compact) < 120 or len(compact) > 8192:
            return None
        if len(compact) % 4 != 0:
            return None
        if not _BASE64_PATTERN.fullmatch(compact):
            return None

        try:
            decoded = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError):
            return None

        if len(decoded) < 32:
            return None

        text = decoded.decode("utf-8", errors="ignore")
        if not text:
            return None

        printable = sum(1 for ch in text if ch.isprintable() or ch in {"\n", "\r", "\t"})
        if printable / len(text) < 0.75:
            return None

        return text

    def _analyze_custom_blocks(
        self,
        top_fields: list[_ProtoField],
        path: str,
        result: ScanResult,
        *,
        model_path: str = "model",
    ) -> int:
        findings = 0
        layer_count = 0
        custom_layer_count = 0

        for model_field in top_fields:
            if model_field.field_number not in self.NEURAL_NETWORK_FIELDS or model_field.wire_type != 2:
                continue
            network_path = f"{model_path}[{model_field.field_number}]"
            network_fields = self._checked_message(
                model_field,
                path,
                result,
                name="CoreML Neural Network Parse",
                message="Unable to parse CoreML neural network block",
                field_path=network_path,
            )
            if network_fields is None:
                findings += 1
                continue

            for layer_index, layer_field in enumerate(_len_fields(network_fields, 1)):
                layer_count += 1
                layer_path = f"{network_path}.layers[{layer_index}]"
                parsed_layer = self._checked_message(
                    layer_field,
                    path,
                    result,
                    name="CoreML Layer Parse",
                    message="Unable to parse CoreML layer definition",
                    field_path=layer_path,
                )
                if parsed_layer is None:
                    findings += 1
                    continue

                layer_name = _first_text(parsed_layer, 1, 256) or f"layer_{layer_index}"
                for custom_field in _len_fields(parsed_layer, 500):
                    custom_layer_count += 1
                    field_path = f"{layer_path}.custom"
                    parsed_custom = self._checked_message(
                        custom_field,
                        path,
                        result,
                        name="CoreML Custom Layer Parse",
                        message="Unable to parse CoreML custom layer block",
                        field_path=field_path,
                    )
                    if parsed_custom is None:
                        findings += 1
                        continue

                    class_name = _first_text(parsed_custom, 10, 256)
                    if not class_name:
                        field_path += "(<unnamed>)"
                    result.add_check(
                        name="CoreML Custom Layer Check",
                        passed=False,
                        message=f"Custom CoreML layer detected: '{class_name or 'unknown'}' in layer '{layer_name}'",
                        severity=IssueSeverity.CRITICAL,
                        location=path,
                        details={
                            "field_path": f"{field_path}.className",
                            "layer_name": layer_name,
                            "class_name": class_name or "<unknown>",
                            "model_type_field": model_field.field_number,
                        },
                        why=(
                            "CoreML custom layers can load project-specific code paths and should be treated as "
                            "untrusted."
                        ),
                    )
                    findings += 1

                    findings += self._scan_custom_parameter_map(
                        parsed_custom,
                        path=path,
                        result=result,
                        field_path=f"{field_path}.parameters",
                    )

        custom_model_fields = _len_fields(top_fields, self.CUSTOM_MODEL_FIELD)
        for custom_model_field in custom_model_fields:
            custom_model = self._checked_message(
                custom_model_field,
                path,
                result,
                name="CoreML Custom Model Parse",
                message="Unable to parse CoreML custom model block",
                field_path=f"{model_path}[555]",
            )
            if custom_model is None:
                findings += 1
                continue

            class_name = _first_text(custom_model, 10, 256)
            result.add_check(
                name="CoreML Custom Model Class Check",
                passed=False,
                message=f"CoreML custom model class detected: '{class_name or 'unknown'}'",
                severity=IssueSeverity.CRITICAL,
                location=path,
                details={
                    "field_path": f"{model_path}[555].className",
                    "class_name": class_name or "<unknown>",
                },
                why="CoreML custom models execute host application code during model use and require trust validation.",
            )
            findings += 1

            findings += self._scan_custom_parameter_map(
                custom_model,
                path=path,
                result=result,
                field_path=f"{model_path}[555].parameters",
            )

        stats = {
            "layer_count": layer_count,
            "custom_layer_count": custom_layer_count,
            "has_custom_model": bool(custom_model_fields),
        }
        self._store_model_metadata(result, "coreml_custom_block_stats", model_path, stats)
        if model_path == "model":
            result.metadata.update(stats)
        return findings

    def _scan_custom_parameter_map(
        self,
        message_fields: list[_ProtoField],
        *,
        path: str,
        result: ScanResult,
        field_path: str,
    ) -> int:
        findings = 0

        parameter_entries = _len_fields(message_fields, 30)
        for entry_index, parameter_entry in enumerate(parameter_entries):
            entry_path = f"{field_path}[{entry_index}]"
            entry_fields = self._checked_message(
                parameter_entry,
                path,
                result,
                name="CoreML Custom Parameter Entry Parse",
                message="Unable to parse CoreML custom parameter entry",
                field_path=entry_path,
                max_fields=32,
            )
            if entry_fields is None:
                findings += 1
                continue

            param_key = _first_text(entry_fields, 1, 256)
            value_fields = _len_fields(entry_fields, 2)
            if param_key is None or not value_fields:
                continue

            value_message_fields = self._checked_message(
                value_fields[0],
                path,
                result,
                name="CoreML Custom Parameter Value Parse",
                message="Unable to parse CoreML custom parameter value",
                field_path=f"{entry_path}.{param_key or '<unnamed>'}",
                max_fields=32,
                parameter_key=param_key or "<unnamed>",
            )
            if value_message_fields is None:
                findings += 1
                continue

            string_value = _first_text(value_message_fields, 20, 8192)
            if not string_value:
                continue

            has_command = bool(_COMMAND_PATTERN.search(string_value))
            has_network = bool(
                _NETWORK_TARGET_PATTERN.search(string_value) or METADATA_NETWORK_CALL_PATTERN.search(string_value)
            )
            if not (has_command or has_network):
                continue

            severity = IssueSeverity.CRITICAL if has_command else IssueSeverity.WARNING
            result.add_check(
                name="CoreML Custom Parameter Pattern Check",
                passed=False,
                message=f"Suspicious content in custom CoreML parameter '{param_key}'",
                severity=severity,
                location=path,
                details={
                    "field_path": entry_path,
                    "parameter_key": param_key,
                    "has_command_pattern": has_command,
                    "has_network_pattern": has_network,
                },
                why="Custom layer/model parameters should not include command execution or remote fetch directives.",
            )
            findings += 1

        return findings

    def _analyze_linked_model_paths(
        self,
        top_fields: list[_ProtoField],
        path: str,
        result: ScanResult,
        *,
        model_path: str = "model",
    ) -> int:
        findings = 0
        linked_model_fields = _len_fields(top_fields, self.LINKED_MODEL_FIELD)
        if not linked_model_fields:
            return findings

        base_dir = Path(path).resolve().parent
        linked_path = f"{model_path}[556]"
        file_path = f"{linked_path}.linkedModelFile"
        for linked_model_field in linked_model_fields:
            linked_model_message = self._checked_message(
                linked_model_field,
                path,
                result,
                name="CoreML Linked Model Parse",
                message="Unable to parse CoreML linked-model block",
                field_path=linked_path,
                max_fields=64,
            )
            if linked_model_message is None:
                findings += 1
                continue

            for linked_model_file_field in _len_fields(linked_model_message, 1):
                linked_model_file = self._checked_message(
                    linked_model_file_field,
                    path,
                    result,
                    name="CoreML Linked Model File Parse",
                    message="Unable to parse CoreML linked-model file entry",
                    field_path=file_path,
                    max_fields=64,
                )
                if linked_model_file is None:
                    findings += 1
                    continue

                file_name = self._extract_string_parameter(linked_model_file, result, field_number=1)
                search_path = self._extract_string_parameter(linked_model_file, result, field_number=2)

                if file_name:
                    findings += self._evaluate_linked_path(
                        raw_value=file_name,
                        field_path=f"{file_path}.linkedModelFileName.defaultValue",
                        base_dir=base_dir,
                        path=path,
                        result=result,
                    )

                if search_path:
                    segments = self._split_linked_search_path(search_path)
                    for index, segment in enumerate(segments):
                        findings += self._evaluate_linked_path(
                            raw_value=segment,
                            field_path=(f"{file_path}.linkedModelSearchPath.defaultValue[{index}]"),
                            base_dir=base_dir,
                            path=path,
                            result=result,
                        )

        return findings

    def _extract_string_parameter(
        self, message_fields: list[_ProtoField], result: ScanResult, field_number: int
    ) -> str | None:
        parameter_fields = _len_fields(message_fields, field_number)
        if not parameter_fields:
            return None

        parsed_parameter, parse_error = self._parse_field_message(parameter_fields[0], result, max_fields=16)
        if parse_error:
            return None

        return _first_text(parsed_parameter, 1, 512) or None

    @staticmethod
    def _split_linked_search_path(search_path: str) -> list[str]:
        segments = [segment.strip() for segment in re.split(r"[:;]", search_path) if segment.strip()]
        merged_segments: list[str] = []
        index = 0
        while index < len(segments):
            segment = segments[index]
            if (
                len(segment) == 1
                and segment.isalpha()
                and index + 1 < len(segments)
                and segments[index + 1].startswith(("\\", "/"))
            ):
                merged_segments.append(f"{segment}:{segments[index + 1]}")
                index += 2
                continue
            merged_segments.append(segment)
            index += 1
        return merged_segments

    @staticmethod
    def _split_safe_linked_path_suffix(normalized_value: str) -> tuple[bool, str | None]:
        if normalized_value.startswith("$BUNDLE_MAIN"):
            return True, normalized_value[len("$BUNDLE_MAIN") :].lstrip("/\\")

        prefix = "$BUNDLE_IDENTIFIER("
        if not normalized_value.startswith(prefix):
            return False, normalized_value

        close_index = normalized_value.find(")", len(prefix))
        if close_index == -1:
            return True, None

        return True, normalized_value[close_index + 1 :].lstrip("/\\")

    @staticmethod
    def _has_windows_absolute_or_drive_path(path_value: str) -> bool:
        normalized_path = path_value.replace("/", "\\")
        return bool(ntpath.splitdrive(normalized_path)[0]) or ntpath.isabs(normalized_path)

    def _evaluate_linked_path(
        self,
        *,
        raw_value: str,
        field_path: str,
        base_dir: Path,
        path: str,
        result: ScanResult,
    ) -> int:
        normalized_value = raw_value.strip()
        has_macro, value = self._split_safe_linked_path_suffix(normalized_value)
        reason: str | None = None
        if value is None:
            reason = "malformed bundle macro in linked model path"
        elif not value:
            return 0
        elif value.startswith("~"):
            reason = "home-path expansion in linked model reference"
        elif os.path.isabs(value) or self._has_windows_absolute_or_drive_path(value):
            reason = "absolute linked model path"
        elif ".." in PurePosixPath(value.replace("\\", "/")).parts:
            reason = "path traversal segments in linked model path"
        elif not has_macro and not (base_dir / value).resolve().is_relative_to(base_dir):
            reason = "linked model path resolves outside model directory"

        if reason is None:
            return 0

        result.add_check(
            name="CoreML Linked Model Path Check",
            passed=False,
            message=f"Unsafe CoreML linked-model path reference: {normalized_value}",
            severity=IssueSeverity.CRITICAL,
            location=path,
            details={
                "field_path": field_path,
                "raw_path": normalized_value,
                "reason": reason,
            },
            why=(
                "Linked model references should stay within trusted model directories and avoid "
                "traversal/absolute paths."
            ),
        )
        return 1
